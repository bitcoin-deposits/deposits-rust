//! A predicate or function given fewer arguments than it takes (`older()`) is an evaluation error
//! where it is reached. The grammar admits one, and the calculus indexes past the end of its
//! arguments, which panics; so such a term is evaluated as one that is ill-typed instead.

use bitcoin::PublicKey;
use miniscript::calculus::ast::{BTerm, Obligation, Scheme, VTerm};
use miniscript::calculus::eval::Budget;
use miniscript::calculus::{
    eval_b, operation_preimage, Descriptor, EvalError, LedgerState, OperationData, StatePred,
    Value, ValueFn, Verifier, Witness,
};

/// Steps an evaluation may take before it authorizes nothing. A consensus rule (DEP-16 §cost unit).
pub const MAX_EVALUATION_STEPS: u64 = 100_000;

/// How many arguments `f` reads.
fn value_fn_arity(f: ValueFn) -> usize {
    use ValueFn::*;
    match f {
        Add | Sub | Mul | Div | Min | Max | Pct | Bps | RollingWindow => 2,
        OperationArg | CumulativeSpentVia | AstRef | AstShapeAt => 1,
        OperationType | OperationPath | OperationSubtree | BlocksSinceActivity
        | BlocksSinceOpen | BlocksSinceReceived | DepositBalance | Path => 0,
    }
}

/// How many arguments `p` reads.
fn state_pred_arity(p: StatePred) -> usize {
    use StatePred::*;
    match p {
        AmountInRange | RollingAmountBelow | RollingAmountBelowPct | SubtreeAt => 2,
        Older
        | After
        | AmountAtMost
        | AmountAtMostPct
        | DestinationIs
        | DestinationIn
        | BalanceAtLeast
        | BalanceAtMost
        | BlocksSinceActivityAtLeast
        | BlocksSinceOpenBelow
        | BlocksSinceOpenAtLeast
        | BlocksSinceReceivedAtLeast => 1,
    }
}

/// Evaluate `d`, as `miniscript::calculus::evaluate` does, with a short argument list an error.
pub(super) fn evaluate<L: LedgerState, V: Verifier<PublicKey>>(
    d: &Descriptor<PublicKey>,
    op: &OperationData<PublicKey>,
    st: &L,
    w: &Witness<PublicKey>,
    verifier: &V,
) -> Result<bool, EvalError> {
    if let Scheme::Tr { internal_key, .. } = &d.scheme {
        let signed = w
            .signatures
            .get(internal_key)
            .is_some_and(|s| verifier.verify_signature(internal_key, s, &operation_preimage(op)));
        if signed {
            return Ok(true);
        }
    }
    let Some(body) = d.body() else {
        return Ok(false);
    };
    // `d` itself stays the root that `ast_ref` and `subtree_at` look into.
    let body = checked(body);
    eval_b(
        &body,
        &d.constants,
        d,
        op,
        st,
        w,
        verifier,
        &mut Budget::with_cap(MAX_EVALUATION_STEPS),
    )
}

/// `t` with every term whose arguments are short replaced by an ill-typed one.
fn checked(t: &BTerm<PublicKey>) -> BTerm<PublicKey> {
    let all = |ts: &[BTerm<PublicKey>]| ts.iter().map(checked).collect();
    let boxed = |t: &BTerm<PublicKey>| Box::new(checked(t));
    match t {
        BTerm::Const(b) => BTerm::Const(*b),
        BTerm::And(ts) => BTerm::And(all(ts)),
        BTerm::Or(ts) => BTerm::Or(all(ts)),
        BTerm::Thresh(k, ts) => BTerm::Thresh(*k, all(ts)),
        BTerm::Not(t) => BTerm::Not(boxed(t)),
        BTerm::If(c, t, e) => BTerm::If(boxed(c), boxed(t), boxed(e)),
        BTerm::Match {
            scrutinee,
            arms,
            default,
        } => BTerm::Match {
            scrutinee: value(scrutinee),
            arms: arms.iter().map(|(s, b)| (s.clone(), checked(b))).collect(),
            default: boxed(default),
        },
        BTerm::Cmp(o, a, b) => BTerm::Cmp(*o, value(a), value(b)),
        BTerm::State(p, args) if args.len() < state_pred_arity(*p) => {
            BTerm::Prove(Obligation::Pk(VTerm::Lit(Value::Int(0))))
        }
        BTerm::State(p, args) => BTerm::State(*p, args.iter().map(value).collect()),
        BTerm::Prove(o) => BTerm::Prove(match o {
            Obligation::Pk(v) => Obligation::Pk(value(v)),
            Obligation::PkH(v) => Obligation::PkH(value(v)),
            Obligation::PkAny(v) => Obligation::PkAny(value(v)),
            Obligation::Multi(k, v) => Obligation::Multi(*k, value(v)),
            Obligation::Hashlock(v) => Obligation::Hashlock(value(v)),
            Obligation::Pointlock(v) => Obligation::Pointlock(value(v)),
            Obligation::Attest(v, s) => Obligation::Attest(value(v), s.clone()),
        }),
    }
}

fn value(t: &VTerm<PublicKey>) -> VTerm<PublicKey> {
    match t {
        VTerm::Lit(_) | VTerm::Var(_) => t.clone(),
        VTerm::Op(f, args) if args.len() < value_fn_arity(*f) => {
            VTerm::Op(ValueFn::OperationArg, vec![VTerm::Lit(Value::Int(0))])
        }
        VTerm::Op(f, args) => VTerm::Op(*f, args.iter().map(value).collect()),
    }
}
