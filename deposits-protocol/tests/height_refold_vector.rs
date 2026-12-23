//! A re-stage folds the same message at a later header height (DEP-03, decision 57 (f)), over the
//! steps of the shared balance-commitment vector (`vectors/balance_commitments.txt`): every kind of
//! deposit operation, a pending exit that expires at 160, locks timing out at 150..400. At each step
//! the declared operation is folded on the state before it at its own height and at the other
//! heights a re-stage pair could carry (from the update before it up: either side of every edge
//! the state holds), and the operator's refill of its commitments
//! at the later height is compared with its refill at its own.  The differences, by field, are the
//! ones this test names: anything else fails it.  Mirrors cl-deposits' inspect/height-refold.lisp
//! (over recorded ledgers) on the same vector steps (commitment-test.lisp, "height refold").

use deposits_protocol::types::{with_apply_ctx, ApplyCtx, LedgerState};
use deposits_protocol::{LedgerOperation, TlvDecode, TlvEncode};
use std::collections::BTreeSet;

fn ctx(height: u32, seq: u64) -> ApplyCtx {
    ApplyCtx {
        height,
        seq,
        ..ApplyCtx::default()
    }
}

fn kind(op: &LedgerOperation) -> String {
    format!("{op:?}").split([' ', '(', '{']).next().unwrap().to_string()
}

#[test]
fn the_vectors_steps_folded_later_differ_only_where_named() {
    let pk = {
        use std::str::FromStr;
        bitcoin::secp256k1::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap()
    };
    let mut state = LedgerState::new(pk, String::new(), 0);
    let mut seq = 0u64;
    // A draft is dated no lower than the update before it: a re-stage pair is any two heights
    // from there up, so the heights between it and the step's own are probed too.
    let mut prev = 0u32;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for line in include_str!("vectors/balance_commitments.txt").lines() {
        let w: Vec<&str> = line.split(' ').collect();
        if w[0] != "step" {
            continue;
        }
        let h: u32 = w[1].parse().unwrap();
        let first = LedgerOperation::tlv_decode(&hex::decode(w[2]).unwrap()).unwrap();
        let declared = LedgerOperation::tlv_decode(&hex::decode(w[3]).unwrap()).unwrap();
        let k = kind(&declared);
        let fold = |p: u32| with_apply_ctx(ctx(p, seq), || state.apply(&declared));
        let refill = |p: u32| state.fill_balance_commitments_at(first.clone(), p).tlv_encode();
        let here = fold(h).expect("the vector's own step applies");
        let mut edges = vec![prev, h + 1, h + 6, h + 144];
        edges.extend(state.pending_transfers.values().map(|t| t.timeout_height));
        edges.extend(state.open_invoice_locks.values().filter_map(|l| l.timeout_height));
        edges.extend(state.pending_exits.values().filter_map(|e| e.expires_at));
        let probes: BTreeSet<u32> = edges
            .into_iter()
            .flat_map(|e| [e.saturating_sub(1), e, e + 1])
            .filter(|p| *p > 0 && *p >= prev && *p != h)
            .collect();
        for p in probes {
            match fold(p) {
                Err(e) => {
                    seen.insert(format!("{k} refused: {}", e.to_string().split(':').next().unwrap()));
                }
                Ok(s) => {
                    for (name, differs) in [
                        ("pending_exits", s.pending_exits != here.pending_exits),
                        ("pending_transfers", s.pending_transfers != here.pending_transfers),
                        ("open_invoice_locks", s.open_invoice_locks != here.open_invoice_locks),
                        ("pending_withdrawals", s.pending_withdrawals != here.pending_withdrawals),
                        ("fees_accumulated", s.fees_accumulated != here.fees_accumulated),
                        (
                            "deposit balance or locked",
                            s.deposits.iter().any(|(id, d)| {
                                here.deposits.get(id).is_none_or(|x| {
                                    (x.balance, x.locked_balance) != (d.balance, d.locked_balance)
                                })
                            }),
                        ),
                    ] {
                        if differs {
                            seen.insert(format!("{k} {name}"));
                        }
                    }
                    if refill(p) != refill(h) {
                        seen.insert(format!("{k} remessaged"));
                    }
                }
            }
        }
        state = fold(h).unwrap();
        seq += 1;
        prev = h;
    }
    let named: BTreeSet<String> = [
        // the request's own height is recorded with it (DEP-20 §3: which cut-off settles it)
        "ExitRequest pending_exits",
        // a draft at 159 and its re-stage at 160 straddle the exit's expiry: the lock is released
        // before the re-stage's operation, so the deposit's locked balance differs and so does the
        // commitment the operator declares -- the re-stage is another message
        "InvoiceCredit deposit balance or locked",
        "InvoiceCredit pending_exits",
        "InvoiceCredit remessaged",
        // dated below its lock's timeout
        "TransferFail refused: Protocol violation",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(seen, named, "the differences a later height makes");
}
