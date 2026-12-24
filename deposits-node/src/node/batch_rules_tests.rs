//! DEP-02 §Batch: every inner operation is judged exactly as if it stood alone, in order, against
//! the state the ones before it left. The theft these tests are named for: a `Batch` of an
//! `InvoiceLock` the depositor never signed and the `InvoiceFulfill` that spends it.

use super::test_net::{Chain, TestNet};
use super::verified_inbound_tests::{
    arrived, disputed, id, kp, last, member, request, state_of, until, OP,
};
use super::*;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::Keypair;
use deposits_core::dep16::Dep16Authorizer;
use deposits_core::fraud::{
    find_non_conforming_update, verify_non_conforming_update, FraudEvidence, FraudProof,
    FraudProofType,
};
use deposits_core::messages::LedgerOperation as Op;
use deposits_core::types::{DepositId, DescriptorWitness};
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

pub(super) const VICTIM: u8 = 60;
/// The height the updates under test carry.
pub(super) const H: u32 = 100;

pub(super) fn deposit_of(seed: u8) -> (String, DepositId) {
    let d = format!("pk({})", hex::encode(kp(seed).public_key().serialize()));
    let id = deposits_core::types::compute_deposit_id(&d);
    (d, id)
}

pub(super) fn open(seed: u8) -> Op {
    let (descriptor, deposit_id) = deposit_of(seed);
    Op::DepositOpen {
        deposit_id,
        descriptor,
        fees: None,
        transfer_fees: None,
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: None,
    }
}

pub(super) fn credit(seed: u8, amount: u64, invoice: &str) -> Op {
    Op::InvoiceCredit {
        payment_hash: sha256::Hash::hash(invoice.as_bytes()).to_byte_array(),
        deposit_id: deposit_of(seed).1,
        amount,
        invoice_id: invoice.into(),
        sequence_number: 0,
        wallet_authorization: None,
        commitment: None,
    }
}

/// An `InvoiceLock` of the victim's deposit that nobody signed.
fn lock(amount: u64, preimage: [u8; 32], nonce: u64) -> Op {
    Op::InvoiceLock {
        deposit_id: deposit_of(VICTIM).1,
        amount,
        payment_id: sha256::Hash::hash(&preimage).to_byte_array(),
        sequence_number: 0,
        nonce,
        expiry: H + 144,
        timeout_height: None,
        fee: None,
        witness: DescriptorWitness { stack: Vec::new() },
        commitment: None,
    }
}

fn signed(op: Op) -> Op {
    deposits_core::signing::sign_op(op, &kp(VICTIM).secret_key()).unwrap()
}

fn fulfill(amount: u64, preimage: [u8; 32]) -> Op {
    Op::InvoiceFulfill {
        deposit_id: deposit_of(VICTIM).1,
        amount,
        payment_id: sha256::Hash::hash(&preimage).to_byte_array(),
        sequence_number: 0,
        witness: DescriptorWitness { stack: Vec::new() },
        preimage,
        commitment: None,
    }
}

/// `op` with the balances an honest operator declares after `c` (inside a Batch: on each
/// inner operation).
pub(super) fn declared(c: &Chain, op: Op) -> Op {
    state_of(&c.updates).fill_balance_commitments_at(op, H)
}

/// `c` with the victim's deposit opened and holding 5000 sats, cosigned by `quorum`.
pub(super) fn funded(c: &mut Chain, quorum: &[&Keypair]) {
    for op in [open(VICTIM), credit(VICTIM, 5_000_000, "paid-in")] {
        let op = declared(c, op);
        c.push(&kp(OP), op, H, quorum);
    }
}

/// What the cosigner `m` answers the operator asking it to cosign `op` next on `c`.
pub(super) async fn cosign(m: &super::test_net::TestNode, c: &Chain, op: &Op) -> Result<(), String> {
    let mut next = c.clone();
    next.push(&kp(OP), op.clone(), H, &[]);
    let u = last(&next);
    let params = serde_json::json!({
        "sequence_number": u.sequence_number,
        "cosign_data_hex": hex::encode(u.cosign_data()),
        "content_hash_hex": hex::encode(u.content_hash),
        "message_type": u.message_type,
    });
    let mut req = request("cosign_update", c, params);
    req.sender = kp(OP).x_only_public_key().0.to_string();
    let (ok, _, e) = m.node.process_cosign_request(&req).await;
    if ok {
        Ok(())
    } else {
        Err(e.unwrap_or_default())
    }
}

fn proof_of(u: &SignedLedgerUpdate) -> FraudProof {
    FraudProof {
        proof_type: FraudProofType::NonConformingUpdate,
        accused: hex::encode(u.operator_id.serialize()),
        ledger_id: u.ledger_id_hex(),
        evidence: FraudEvidence::NonConformingUpdate {
            fault_sequence: u.sequence_number,
            fault_update_hex: hex::encode(u.tlv_encode()),
        },
    }
}

/// Whether the last update of `c` conforms: what a cosigner asked for it answers, and what a
/// verifier of the whole history finds once it is committed. The two always agree.
pub(super) fn conforms(c: &Chain) -> Result<(), String> {
    let auth = Dep16Authorizer::new();
    let u = last(c);
    let before = state_of(&c.updates[..c.updates.len() - 1]);
    let asked = match Op::tlv_decode(&u.message) {
        Ok(op) => before.check_speculative_at(&op, &auth, u.block_height, u.block_height),
        Err(e) => panic!("{e}"),
    };
    let found = find_non_conforming_update(&c.updates, &kp(OP).public_key(), &auth);
    let proven = verify_non_conforming_update(&proof_of(&u), &c.updates, &auth);
    assert_eq!(asked.is_empty(), found.is_none(), "{asked:?} / {found:?}");
    assert_eq!(found.is_some(), proven.is_ok(), "{found:?} / {proven:?}");
    match found {
        None => Ok(()),
        Some((seq, why)) => {
            assert_eq!(seq, u.sequence_number);
            Err(why)
        }
    }
}

/// The theft, on whole nodes: a member asked to cosign it refuses, and a member that sees it
/// committed by the rest of the quorum disputes it; the update is a `NonConformingUpdate`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_cannot_carry_a_lock_its_depositor_never_signed() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    m.hold(&c);
    m.start().await;
    let theft = declared(
        &c,
        Op::Batch(vec![
            lock(4_000_000, [7; 32], 1),
            fulfill(4_000_000, [7; 32]),
        ]),
    );

    let refused = cosign(&m, &c, &theft).await.unwrap_err();
    assert!(refused.contains("InvalidWitness"), "{refused}");
    assert_eq!(m.ledger(&id(&c)).state.total_deposit_balance(), 5_000_000);

    // The other two members collude and commit it.
    let mut stolen = c.clone();
    stolen.push(&kp(OP), theft, H, &[&kp(11), &kp(12)]);
    let why = conforms(&stolen).unwrap_err();
    assert!(why.contains("InvalidWitness"), "{why}");
    m.node.handle_ledger_update(arrived(&last(&stolen))).await;
    assert!(until(20, || disputed(&m, &c)).await);
}

/// The same batch with the depositor's signature on the lock is cosigned: what the buffer drain
/// builds (`internal_buffer_drain`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_whose_lock_is_signed_is_cosigned() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    m.hold(&c);
    m.start().await;
    let paid = Op::Batch(vec![
        signed(lock(4_000_000, [7; 32], 1)),
        fulfill(4_000_000, [7; 32]),
    ]);
    // An operator that declares no balances on the inner operations is refused, as for a
    // bare one under this ruleset.
    let undeclared = cosign(&m, &c, &paid).await.unwrap_err();
    assert!(
        undeclared.contains("MissingBalanceCommitment"),
        "{undeclared}"
    );
    cosign(&m, &c, &declared(&c, paid)).await.unwrap();
    // And what `internal_buffer_open_and_fund` builds.
    let net = TestNet::new(H).await;
    let (mut m, c) = member(&net, 0, 0).await;
    m.start().await;
    let opened = Op::Batch(vec![open(VICTIM), credit(VICTIM, 5_000_000, "paid-in")]);
    cosign(&m, &c, &declared(&c, opened)).await.unwrap();
}

/// A lock's limits are a member's to refuse whether or not it rides in a batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_applies_its_lock_limits_inside_a_batch() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    m.hold(&c);
    m.start().await;
    let with = |f: &dyn Fn(&mut Option<u32>, &mut u32)| {
        let Op::InvoiceLock {
            deposit_id,
            amount,
            payment_id,
            sequence_number,
            nonce,
            mut expiry,
            mut timeout_height,
            fee,
            witness,
            commitment,
        } = lock(1_000_000, [7; 32], 1)
        else {
            unreachable!()
        };
        f(&mut timeout_height, &mut expiry);
        signed(Op::InvoiceLock {
            deposit_id,
            amount,
            payment_id,
            sequence_number,
            nonce,
            expiry,
            timeout_height,
            fee,
            witness,
            commitment,
        })
    };
    // held longer than any member agreed to (max_transfer_timeout_blocks, default 1008)
    let long = with(&|timeout, _| *timeout = Some(H + 5000));
    for op in [long.clone(), Op::Batch(vec![long])] {
        let why = cosign(&m, &c, &declared(&c, op)).await.unwrap_err();
        assert!(
            why.contains("lock_timeout_exceeds_max") || why.contains("exceeds quorum max"),
            "{why}"
        );
    }
    // signed for longer than the quorum's operation expiry window, when it records one
    if let Some(window) = m.ledger(&id(&c)).state.max_op_expiry_blocks {
        let far = with(&|_, expiry| *expiry = H + window + 1);
        for op in [far.clone(), Op::Batch(vec![far])] {
            let why = cosign(&m, &c, &declared(&c, op)).await.unwrap_err();
            assert!(why.contains("past the quorum's window"), "{why}");
        }
    }
}

/// The cases of `batch_rules.json`, each a run of updates after the funded ledger; all but
/// the last conform, and the last is what the case is about.
fn cases(c: &Chain) -> Vec<(&'static str, Vec<Op>, bool)> {
    let p = [7; 32];
    let q = [8; 32];
    let pay = |nonce| signed(lock(1_000_000, p, nonce));
    let batch = |ops: Vec<Op>| Op::Batch(ops);
    let other = Op::InvoiceFail {
        deposit_id: deposit_of(VICTIM).1,
        payment_id: sha256::Hash::hash(&p).to_byte_array(),
        sequence_number: 0,
        commitment: None,
    };
    let _ = c;
    vec![
        (
            "a lock the depositor never signed, and its fulfill",
            vec![batch(vec![lock(4_000_000, p, 1), fulfill(4_000_000, p)])],
            false,
        ),
        (
            "the same with the depositor's signature",
            vec![batch(vec![
                signed(lock(4_000_000, p, 1)),
                fulfill(4_000_000, p),
            ])],
            true,
        ),
        (
            "a deposit opened and credited",
            vec![batch(vec![open(61), credit(61, 1_000_000, "first")])],
            true,
        ),
        (
            "a signed lock for more than the deposit holds",
            vec![batch(vec![
                signed(lock(6_000_000, p, 1)),
                fulfill(6_000_000, p),
            ])],
            false,
        ),
        (
            "a fulfill whose preimage is not the lock's",
            vec![batch(vec![pay(1), fulfill(1_000_000, q)])],
            false,
        ),
        (
            "one signed lock twice in a batch",
            vec![batch(vec![pay(1), pay(1)])],
            false,
        ),
        (
            "a signed lock in a batch, then again alone",
            vec![batch(vec![pay(1), fulfill(1_000_000, p)]), pay(1)],
            false,
        ),
        (
            "a signed lock alone, then again in a batch",
            vec![pay(1), batch(vec![pay(1)])],
            false,
        ),
        (
            "one payment credited twice in a batch",
            vec![batch(vec![
                credit(VICTIM, 1_000_000, "one"),
                credit(VICTIM, 1_000_000, "one"),
            ])],
            false,
        ),
        (
            "one payment credited by two batches",
            vec![
                batch(vec![credit(VICTIM, 1_000_000, "one")]),
                batch(vec![credit(VICTIM, 1_000_000, "one")]),
            ],
            false,
        ),
        (
            "one payment credited by a batch, then alone",
            vec![
                batch(vec![credit(VICTIM, 1_000_000, "one")]),
                credit(VICTIM, 1_000_000, "one"),
            ],
            false,
        ),
        (
            "one payment credited alone, then by a batch",
            vec![
                credit(VICTIM, 1_000_000, "one"),
                batch(vec![credit(VICTIM, 1_000_000, "one")]),
            ],
            false,
        ),
        (
            "two different payments credited in a batch",
            vec![batch(vec![
                credit(VICTIM, 1_000_000, "one"),
                credit(VICTIM, 1_000_000, "two"),
            ])],
            true,
        ),
        (
            "one lock fulfilled twice in a batch",
            vec![batch(vec![
                pay(1),
                fulfill(1_000_000, p),
                fulfill(1_000_000, p),
            ])],
            false,
        ),
        (
            "one lock fulfilled by a batch, then alone",
            vec![
                batch(vec![pay(1), fulfill(1_000_000, p)]),
                fulfill(1_000_000, p),
            ],
            false,
        ),
        (
            "two signed locks that together exceed the deposit",
            vec![batch(vec![
                signed(lock(3_000_000, p, 1)),
                signed(lock(3_000_000, q, 2)),
            ])],
            false,
        ),
        (
            "an operation a batch may not carry",
            vec![batch(vec![pay(1), other])],
            false,
        ),
    ]
}

/// `c` after `ops`, each declared as an honest operator would and cosigned by the quorum.
pub(super) fn run(c: &Chain, ops: &[Op], quorum: &[&Keypair]) -> Chain {
    let mut c = c.clone();
    for op in ops {
        let op = declared(&c, op.clone());
        c.push(&kp(OP), op, H, quorum);
    }
    c
}

pub(super) fn vector_chain(net: &TestNet) -> (Chain, [Keypair; 3]) {
    let ms = [kp(10), kp(11), kp(12)];
    let mut c = super::verified_inbound_tests::ledger(net, &ms, 0);
    funded(&mut c, &[&ms[0], &ms[1], &ms[2]]);
    (c, ms)
}

const VECTOR: &str = include_str!("../../tests/vectors/batch_rules.json");

/// `batch_rules.json`, shared with cl-deposits and the spec.
#[test]
fn batch_rules_vector() {
    let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let update = |h: &serde_json::Value| {
        SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
    };
    let base: Vec<_> = v["chain"].as_array().unwrap().iter().map(update).collect();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 19);
    for case in cases {
        let mut c = Chain {
            id: base[0].ledger_id,
            opener: base[0].operator_id,
            reserves: String::new(),
            updates: base.clone(),
        };
        c.updates
            .extend(case["updates"].as_array().unwrap().iter().map(update));
        let got = conforms(&c);
        assert_eq!(
            got.is_ok(),
            case["conforms"].as_bool().unwrap(),
            "{}: {got:?}",
            case["name"]
        );
        // Everything before the last update conforms.
        c.updates.pop();
        if c.updates.len() > base.len() {
            conforms(&c).unwrap();
        }
    }
}

/// Write the vector: `cargo test -p deposits-node --lib write_batch_rules -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes tests/vectors/batch_rules.json"]
async fn write_batch_rules_vector() {
    let net = TestNet::new(H).await;
    let (c, ms) = vector_chain(&net);
    let quorum = [&ms[0], &ms[1], &ms[2]];
    let hexes = |us: &[SignedLedgerUpdate]| -> Vec<String> {
        us.iter().map(|u| hex::encode(u.tlv_encode())).collect()
    };
    let mut out = Vec::new();
    for (name, ops, ok) in cases(&c) {
        let after = run(&c, &ops, &quorum);
        assert_eq!(
            conforms(&after).is_ok(),
            ok,
            "{name}: {:?}",
            conforms(&after)
        );
        out.push(serde_json::json!({
            "name": name, "updates": hexes(&after.updates[c.updates.len()..]), "conforms": ok,
        }));
    }
    // Declarations an honest operator would not make.
    let paid = Op::Batch(vec![
        signed(lock(1_000_000, [7; 32], 1)),
        fulfill(1_000_000, [7; 32]),
    ]);
    let mut bare = c.clone();
    bare.push(&kp(OP), paid.clone(), H, &quorum);
    assert!(conforms(&bare)
        .unwrap_err()
        .contains("MissingBalanceCommitment"));
    out.push(serde_json::json!({
        "name": "inner operations that declare no balances",
        "updates": hexes(&bare.updates[c.updates.len()..]), "conforms": false,
    }));
    let Op::Batch(mut inner) = declared(&c, paid) else {
        unreachable!()
    };
    // the lock declares the state after the whole batch, not the state right after itself
    let after = match &inner[1] {
        Op::InvoiceFulfill { commitment, .. } => *commitment,
        _ => unreachable!(),
    };
    if let Op::InvoiceLock { commitment, .. } = &mut inner[0] {
        assert_ne!(*commitment, after);
        *commitment = after;
    }
    let mut wrong = c.clone();
    wrong.push(&kp(OP), Op::Batch(inner), H, &quorum);
    assert!(conforms(&wrong)
        .unwrap_err()
        .contains("BalanceCommitmentMismatch"));
    out.push(serde_json::json!({
        "name": "a lock that declares the balances after the whole batch",
        "updates": hexes(&wrong.updates[c.updates.len()..]), "conforms": false,
    }));
    let v = serde_json::json!({
        "description": "DEP-02 Batch: every inner operation is judged exactly as if it stood alone, in order, against the state the ones before it left. `chain` is a ledger under yield-evidence-v9 whose quorum is seated, with one deposit (descriptor pk of the key 3c repeated 32 times) holding 5000000 msat. Each case appends `updates` (hex SignedLedgerUpdate TLV, cosigned by the whole quorum): all but the last conform, and `conforms` says whether the last does. One that does not is refused by a cosigner and, once committed, is a NonConformingUpdate.",
        "chain": hexes(&c.updates),
        "cases": out,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/batch_rules.json"
    );
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

/// The theft committed by the rest of the quorum, on `c` held by a started `m`.
fn committed_theft(c: &Chain) -> Chain {
    let theft = declared(
        c,
        Op::Batch(vec![
            lock(4_000_000, [7; 32], 1),
            fulfill(4_000_000, [7; 32]),
        ]),
    );
    let mut stolen = c.clone();
    stolen.push(&kp(OP), theft, H, &[&kp(11), &kp(12)]);
    stolen
}

/// Every way a cosigned non-conforming update reaches the ledger's actor starts the dispute, not only
/// the one where `handle_ledger_update` reads the ledger before the actor applies it. Here the actor
/// applies it first, as a busy node may: the check that read the ledger afterwards found the update
/// already applied, skipped it, and the member never disputed (found 2026-12-22, the batch_rules and
/// fault_search flakes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fault_the_actor_applied_first_is_still_disputed() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    m.hold(&c);
    m.start().await;
    let stolen = committed_theft(&c);
    let fault = last(&stolen);
    assert!(m.node.deliver_update(&id(&c), fault.clone()));
    let at = fault.sequence_number;
    assert!(until(20, || m.ledger(&id(&c)).state.sequence == at).await);
    m.node.handle_ledger_update(arrived(&fault)).await;
    assert!(until(20, || disputed(&m, &c)).await);
}

/// The same fault read off the relay (catch-up, a cosign request's history): no `handle_ledger_update`
/// at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fault_delivered_from_the_relay_is_disputed() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    m.hold(&c);
    m.start().await;
    let stolen = committed_theft(&c);
    assert!(m.node.deliver_update(&id(&c), last(&stolen)));
    assert!(until(20, || disputed(&m, &c)).await);
}

/// The fault arrives before the update ahead of it and waits for the gap to close: it is disputed
/// once the gap closes and the actor applies it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fault_applied_when_a_gap_closes_is_disputed() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let mut short = c.clone();
    let credit = short.updates.pop().unwrap();
    m.hold(&short);
    m.start().await;
    let stolen = committed_theft(&c);
    let fault = last(&stolen);
    m.node.handle_ledger_update(arrived(&fault)).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!disputed(&m, &c), "nothing to judge it on yet");
    m.node.handle_ledger_update(arrived(&credit)).await;
    assert!(until(20, || m.ledger(&id(&c)).state.sequence == fault.sequence_number).await);
    assert!(until(20, || disputed(&m, &c)).await);
}

/// The fault fetched by a catch-up (`apply_updates_to_ledger`, a re-import after the actor dropped
/// what it could not take): applied without the actor, and disputed all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fault_a_catch_up_applies_is_disputed() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    m.hold(&c);
    m.start().await;
    let stolen = committed_theft(&c);
    let applied = m.node.handler.apply_updates_to_ledger(&id(&c), vec![last(&stolen)]);
    assert_eq!(applied, Ok(1));
    assert_eq!(m.node.handler.flagged_non_conforming(&id(&c)), Some(last(&stolen).sequence_number));
    assert!(until(20, || disputed(&m, &c)).await);
}

/// A fault noted before a restart and never disputed (the node stopped between the two): the
/// replica is past it, so nothing applies it again; the node disputes it when it starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fault_noted_before_a_restart_is_disputed_when_the_node_starts() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let stolen = committed_theft(&c);
    m.hold(&stolen);
    m.node.handler.note_non_conforming(&id(&c), last(&stolen).sequence_number);
    m.start().await;
    assert!(until(20, || disputed(&m, &c)).await);
}

/// A cosigned update whose header breaks DEP-02 §Block height and hash (a height below its
/// predecessor's) is as provable as a rule its operation breaks: disputed, not only noted. cl reports
/// it at the apply as it does any other refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_fault_is_disputed() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    m.hold(&c);
    m.start().await;
    let mut late = c.clone();
    late.push(&kp(OP), declared(&c, credit(VICTIM, 1_000, "late")), H - 50, &[&kp(11), &kp(12)]);
    m.node.handle_ledger_update(arrived(&last(&late))).await;
    assert!(until(20, || disputed(&m, &c)).await);
}

/// What a start does with faults noted long ago: a ledger it no longer holds is left; one whose
/// quorum it was no member of is judged and nothing more; one whose vault is spent is proven (its
/// proof and the contagion need no vault unspent) but nothing is armed or pledged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_faults_noted_before_a_restart_are_proven_and_not_armed() {
    use super::inbound::AtStart;
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let stolen = committed_theft(&c);
    let at = last(&stolen).sequence_number;
    m.hold(&stolen);
    m.node.handler.note_non_conforming(&id(&c), at);
    // a ledger long gone from this node
    m.node.handler.note_non_conforming(&"ab".repeat(32), 9);
    // the vault of the disputed ledger, spent on the chain since
    let (vault, _) = super::vault_watch::current_vault(&stolen.updates).unwrap();
    net.chain.confirm(bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: vault,
            ..Default::default()
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: bitcoin::ScriptBuf::new(),
        }],
    });
    // and a node that holds the ledger but was no member of its quorum
    let reader = net.node(13).await;
    reader.hold(&stolen);
    reader.node.handler.note_non_conforming(&id(&c), at);

    let found = m.node.faults_to_judge_at_start().await;
    let why: Vec<_> = found.iter().map(|(f, w)| (f.ledger_id.clone(), *w)).collect();
    assert_eq!(why, vec![(id(&c), AtStart::ProveOnly("its vault is spent"))]);
    let found = reader.node.faults_to_judge_at_start().await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].1, AtStart::JudgeOnly("we were no member of the quorum it was signed under"));

    m.start().await;
    // the proof goes out; no dispute is entered or armed
    let client = m.node.nostr.fetch_client();
    let proofs = || {
        let f = nostr_sdk::Filter::new().kind(nostr_sdk::Kind::Custom(9101));
        let client = client.clone();
        async move {
            let wait = Some(std::time::Duration::from_secs(5));
            client.fetch_events(vec![f], wait).await.unwrap().len()
        }
    };
    let mut n = 0;
    for _ in 0..40 {
        n = proofs().await;
        if n > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    assert!(n > 0, "the proof of the fault is published");
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(!disputed(&m, &c));
}

/// Membership is judged at the fault, not now: colluders who cosign a theft and then a rotation that
/// leaves us out (here: our replica's quorum without us, as such a rotation leaves it) must not leave
/// it undisputed by a member that restarts in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_left_out_after_the_fault_still_disputes_it_at_start() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let stolen = committed_theft(&c);
    m.hold(&stolen);
    m.node.handler.note_non_conforming(&id(&c), last(&stolen).sequence_number);
    {
        let l = m.node.handler.ledgers.lock().unwrap()[&id(&c)].clone();
        let me = m.node.node_id;
        l.write().unwrap().state.quorum_members.retain(|q| q.pubkey != me);
    }
    m.start().await;
    assert!(until(20, || disputed(&m, &c)).await);
}

/// One note that turned out wrong, at an honest sequence, below the real fault: the start judges every
/// note, drops the wrong one and disputes the fault (the reviewer's
/// `review_a_stale_low_flag_masks_a_real_fault_at_start`: the sweep saw only the lowest note, and the
/// flag stayed at it, so the member also refused to cosign the ledger for good).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_note_below_a_real_fault_hides_nothing() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let honest = last(&c).sequence_number;
    let stolen = committed_theft(&c);
    let at = last(&stolen).sequence_number;
    m.hold(&stolen);
    m.node.handler.note_non_conforming(&id(&c), honest);
    m.node.handler.note_non_conforming(&id(&c), at);
    m.start().await;
    assert!(until(20, || disputed(&m, &c)).await, "the real fault is disputed");
    assert!(
        until(20, || m.node.handler.flagged_non_conforming(&id(&c)) == Some(at)).await,
        "the wrong note is dropped: {:?}",
        m.node.handler.noted_faults(&id(&c))
    );
}

/// The noted update as the replica no longer holds it, in memory or on disk (past the in-memory
/// cap, a log rewritten since): a start reads it off the relays and judges it.
async fn noted_and_gone(net: &TestNet) -> (super::test_net::TestNode, Chain, SignedLedgerUpdate) {
    let (m, mut c) = member(net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let stolen = committed_theft(&c);
    m.hold(&stolen);
    let fault = last(&stolen);
    m.node.handler.note_fault(&id(&c), fault.sequence_number, Some(fault.content_hash));
    let l = m.node.handler.ledgers.lock().unwrap()[&id(&c)].clone();
    l.write().unwrap().history.pop();
    (m, c, fault)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_noted_fault_gone_from_the_history_is_judged_off_the_relays() {
    let net = TestNet::new(H).await;
    let (mut m, c, fault) = noted_and_gone(&net).await;
    let p = crate::nostr::NostrTransport::new(kp(77).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap();
    p.broadcast_ledger_update(&fault).await.unwrap();
    m.start().await;
    assert!(until(20, || disputed(&m, &c)).await);
}

/// The same with no relay holding it: the note is dropped, so it does not stop our cosigning on the
/// ledger for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_noted_fault_nobody_holds_is_dropped() {
    let net = TestNet::new(H).await;
    let (mut m, c, fault) = noted_and_gone(&net).await;
    assert_eq!(m.node.handler.flagged_non_conforming(&id(&c)), Some(fault.sequence_number));
    m.start().await;
    assert!(until(20, || m.node.handler.flagged_non_conforming(&id(&c)).is_none()).await);
    assert!(!disputed(&m, &c));
}

/// A fault found, then its update taken from our history and our log (a repair that rewrites it from
/// relays the colluders run), and relays that answer without it: the copy kept beside the note still
/// proves it, and the restarted member disputes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fault_whose_update_is_gone_from_history_and_relays_is_still_disputed() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let stolen = committed_theft(&c);
    let fault = last(&stolen);
    m.hold(&stolen);
    // found as the actor finds it: noted, the update kept
    m.node.handler.note_fault_kept(&id(&c), &fault);
    // the log rewritten without it, and no relay holds it
    let l = m.node.handler.ledgers.lock().unwrap()[&id(&c)].clone();
    l.write().unwrap().history.pop();
    super::test_net::lose(&net.relay, |_| true);
    m.start().await;
    assert!(until(20, || disputed(&m, &c)).await);
    assert_eq!(m.node.handler.flagged_non_conforming(&id(&c)), Some(fault.sequence_number));
}

/// A copy kept under one ledger's notes that is another ledger's update proves nothing about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_copy_of_another_ledgers_update_is_not_read() {
    let net = TestNet::new(H).await;
    let (m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let fault = last(&committed_theft(&c));
    let other = "ff".repeat(32);
    m.node.handler.note_fault_kept(&other, &fault);
    let (seq, hash) = (fault.sequence_number, Some(fault.content_hash));
    assert!(m.node.handler.kept_fault(&other, seq, hash).is_none());
    assert!(m.node.handler.kept_fault(&id(&c), seq, hash).is_none());
}

/// A note of an older build, without a hash, whose update has left the history; the operator
/// signed two at that sequence and the relays hold both: the honest one is not taken for the one
/// noted, and the fault is still disputed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hashless_note_is_judged_against_every_update_the_relays_hold_at_it() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let stolen = committed_theft(&c);
    let fault = last(&stolen);
    let honest = last(&run(&c, &[credit(VICTIM, 1_000, "more")], &[&m.kp, &kp(11), &kp(12)]));
    assert_eq!(honest.sequence_number, fault.sequence_number);
    m.hold(&stolen);
    m.node.handler.note_non_conforming(&id(&c), fault.sequence_number);
    let l = m.node.handler.ledgers.lock().unwrap()[&id(&c)].clone();
    l.write().unwrap().history.pop();
    let p = crate::nostr::NostrTransport::new(kp(77).secret_key(), vec![net.relay.clone()])
        .await
        .unwrap();
    let now = nostr_sdk::Timestamp::now().as_u64();
    p.broadcast_ledger_update_at(&fault, Some(now - 60)).await.unwrap();
    p.broadcast_ledger_update_at(&honest, Some(now - 30)).await.unwrap();
    m.start().await;
    assert!(until(20, || disputed(&m, &c)).await);
    assert_eq!(m.node.handler.noted_faults(&id(&c)), vec![(fault.sequence_number, Some(fault.content_hash))]);
}

// ---- A parity copy of a noted fault (review of fault-notes-keyed, 2026-12-23; the reviewer's `review_*` tests,
// made to assert).  A copy of a faulty update with its operator key's parity byte flipped is that update
// (DEP-02 "Keys are compared by x").  Read off the relays or kept on disk in place of the update, it built a
// proof that named the other form as the accused; the proof failed, and the note was dropped for good: the
// fault was never disputed.  Anyone who can publish makes the copy.
fn parity_copy(u: &SignedLedgerUpdate) -> SignedLedgerUpdate {
    let mut f = u.clone();
    let mut b = f.operator_id.serialize();
    b[0] ^= 1;
    f.operator_id = bitcoin::secp256k1::PublicKey::from_slice(&b).unwrap();
    assert!(f.verify_authentic().is_ok() && f.content_hash == u.content_hash && f.chain_hash() == u.chain_hash());
    f
}

/// A member with a hashless note (an older build's) of a fault that has left its history.
async fn hashless_and_gone(net: &TestNet) -> (super::test_net::TestNode, Chain, SignedLedgerUpdate) {
    let (m, mut c) = member(net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let stolen = committed_theft(&c);
    let fault = last(&stolen);
    m.hold(&stolen);
    m.node.handler.note_non_conforming(&id(&c), fault.sequence_number);
    let l = m.node.handler.ledgers.lock().unwrap()[&id(&c)].clone();
    l.write().unwrap().history.pop();
    (m, c, fault)
}

/// How many events the relay holds.
fn on_the_relay(net: &TestNet) -> usize {
    let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let m = n.clone();
    super::test_net::lose(&net.relay, move |_| {
        m.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        false
    });
    n.load(std::sync::atomic::Ordering::Relaxed)
}

/// Wait until the relay holds `more` events than the `before` it held: sent is not stored, and a
/// member that starts before the relay holds the update finds nothing there and drops its note
/// (a whole-lib run under load, 2026-12-23).
async fn stored(net: &TestNet, before: usize, more: usize) {
    assert!(until(300, || on_the_relay(net) >= before + more).await, "the relay holds what was sent");
}

async fn publisher(net: &TestNet) -> crate::nostr::NostrTransport {
    crate::nostr::NostrTransport::new(kp(77).secret_key(), vec![net.relay.clone()]).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_parity_copy_on_the_relays_hides_no_noted_fault() {
    let net = TestNet::new(H).await;
    let (mut m, c, fault) = noted_and_gone(&net).await;
    let before = on_the_relay(&net);
    let p = publisher(&net).await;
    let now = nostr_sdk::Timestamp::now().as_u64();
    p.broadcast_ledger_update_at(&fault, Some(now - 60)).await.unwrap();
    p.broadcast_ledger_update_at(&parity_copy(&fault), Some(now - 30)).await.unwrap();
    stored(&net, before, 2).await;
    m.start().await;
    assert!(until(300, || disputed(&m, &c)).await, "the fault is disputed");
    assert_eq!(m.node.handler.noted_faults(&id(&c)), vec![(fault.sequence_number, Some(fault.content_hash))]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_parity_copy_on_the_relays_hides_no_noted_fault() {
    let net = TestNet::new(H).await;
    let (mut m, c, fault) = noted_and_gone(&net).await;
    let before = on_the_relay(&net);
    let p = publisher(&net).await;
    let now = nostr_sdk::Timestamp::now().as_u64();
    p.broadcast_ledger_update_at(&parity_copy(&fault), Some(now - 60)).await.unwrap();
    p.broadcast_ledger_update_at(&fault, Some(now - 30)).await.unwrap();
    stored(&net, before, 2).await;
    m.start().await;
    assert!(until(300, || disputed(&m, &c)).await, "the fault is disputed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_parity_copy_on_the_relays_is_the_noted_fault() {
    let net = TestNet::new(H).await;
    let (mut m, c, fault) = noted_and_gone(&net).await;
    let before = on_the_relay(&net);
    // kept until the relay holds it: one dropped at once can take its unconfirmed event with it
    let p = publisher(&net).await;
    p.broadcast_ledger_update(&parity_copy(&fault)).await.unwrap();
    stored(&net, before, 1).await;
    m.start().await;
    assert!(until(300, || disputed(&m, &c)).await, "the fault is disputed from its copy");
    assert_eq!(m.node.handler.noted_faults(&id(&c)), vec![(fault.sequence_number, Some(fault.content_hash))]);
    // what is kept is the update, not the copy
    let kept = m.node.handler.kept_fault(&id(&c), fault.sequence_number, Some(fault.content_hash));
    assert_eq!(kept.map(|k| k.operator_id), Some(fault.operator_id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_parity_copy_on_the_relays_hides_no_fault_of_a_hashless_note() {
    let net = TestNet::new(H).await;
    let (mut m, c, fault) = hashless_and_gone(&net).await;
    let before = on_the_relay(&net);
    let p = publisher(&net).await;
    let now = nostr_sdk::Timestamp::now().as_u64();
    p.broadcast_ledger_update_at(&fault, Some(now - 60)).await.unwrap();
    p.broadcast_ledger_update_at(&parity_copy(&fault), Some(now - 30)).await.unwrap();
    stored(&net, before, 2).await;
    m.start().await;
    assert!(until(300, || disputed(&m, &c)).await, "the fault is disputed");
    assert_eq!(m.node.handler.noted_faults(&id(&c)), vec![(fault.sequence_number, Some(fault.content_hash))]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parity_copy_kept_before_the_update_is_one_note_and_is_disputed() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let stolen = committed_theft(&c);
    let fault = last(&stolen);
    m.hold(&stolen);
    // the copy reached the actor first and was kept; then the update, and the same twice
    m.node.handler.note_fault_kept(&id(&c), &parity_copy(&fault));
    m.node.handler.note_fault_kept(&id(&c), &fault);
    m.node.handler.note_fault_kept(&id(&c), &fault);
    assert_eq!(m.node.handler.noted_faults(&id(&c)).len(), 1, "one note of one update");
    let l = m.node.handler.ledgers.lock().unwrap()[&id(&c)].clone();
    l.write().unwrap().history.pop();
    super::test_net::lose(&net.relay, |_| true);
    m.start().await;
    assert!(until(300, || disputed(&m, &c)).await, "the fault is disputed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_parity_copy_kept_and_the_relays_lost_is_the_noted_fault() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let stolen = committed_theft(&c);
    let fault = last(&stolen);
    m.hold(&stolen);
    m.node.handler.note_fault_kept(&id(&c), &parity_copy(&fault));
    let l = m.node.handler.ledgers.lock().unwrap()[&id(&c)].clone();
    l.write().unwrap().history.pop();
    super::test_net::lose(&net.relay, |_| true);
    m.start().await;
    assert!(until(300, || disputed(&m, &c)).await, "the fault is disputed from the copy kept");
}

// The reviewer's two tests of a note that is no fault (no parity copy in them), kept as they found it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_note_of_an_honest_update_beside_a_real_one_stops_no_dispute() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let stolen = committed_theft(&c);
    let fault = last(&stolen);
    let honest = last(&run(&c, &[credit(VICTIM, 1_000, "more")], &[&m.kp, &kp(11), &kp(12)]));
    m.hold(&stolen);
    m.node.handler.note_fault_kept(&id(&c), &honest);
    m.node.handler.note_fault_kept(&id(&c), &fault);
    assert_eq!(m.node.handler.noted_faults(&id(&c)).len(), 2);
    m.start().await;
    assert!(until(300, || disputed(&m, &c)).await, "the real fault is disputed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_note_of_an_honest_update_is_cleared_and_disputes_nothing() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    let honest = last(&run(&c, &[credit(VICTIM, 1_000, "more")], &[&m.kp, &kp(11), &kp(12)]));
    m.node.handler.note_fault_kept(&id(&c), &honest);
    m.start().await;
    assert!(until(300, || m.node.handler.flagged_non_conforming(&id(&c)).is_none()).await, "the note is cleared");
    assert!(!disputed(&m, &c));
}
