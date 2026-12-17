//! DEP-05 §Obligation Limits: a ledger's obligations never exceed its reserves. Judged after
//! every operation that raises the one or sets the other, and by an operator before it promises
//! a credit (DEP-10): never after the payer has paid.

use super::acquisition_rules::VaultSpec;
use super::acquisition_tests::{add, begin};
use super::batch_rules_tests::{
    conforms, credit, deposit_of, open, run, vector_chain, H, VICTIM,
};
use super::promise_policy::refuse_promise;
use super::test_net::{Chain, TestNet};
use super::verified_inbound_tests::{kp, state_of, OP};
use super::acquisition_tests::swept_migration_tests::migrated;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::{LedgerOperation as Op, QuorumMemberRef};
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

/// The vault of `vector_chain`: 20000 sats of reserves, of which the victim's deposit holds 5000.
const RESERVES: u64 = 20_000_000;
const ROOM: u64 = RESERVES - 5_000_000;

pub(super) fn onchain(seed: u8, amount: u64, n: u8) -> Op {
    Op::OnchainCredit {
        txid: [n; 32],
        vout: 0,
        deposit_id: deposit_of(seed).1,
        amount,
        funding_address: "bcrt1qfund".into(),
        commitment: None,
    }
}

/// `c`'s quorum seated again in a vault declared to hold `amount` of reserves.
fn rotated(net: &TestNet, c: &Chain, ms: &[Keypair; 3], amount: u64) -> Chain {
    let mut c = c.clone();
    let mut sorted = ms.to_vec();
    sorted.sort_by_key(|k| k.public_key().serialize());
    let quorum: Vec<&Keypair> = sorted.iter().collect();
    let lid = |k: &Keypair| hex::encode(Chain::open(k, "bcrt1qown", 0, 0).id);
    for m in &sorted {
        let op = add(&c, &kp(OP), m, &lid(m), None);
        c.push(&kp(OP), op, H, &quorum);
    }
    let spec = VaultSpec {
        members: sorted.iter().map(|m| m.public_key().to_string()).collect(),
        quorum_expiry: 2000,
        ledger_hash: hex::encode(c.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let out = spec
        .output(&kp(OP).public_key(), bitcoin::Network::Regtest)
        .unwrap();
    let collateral = 30_000_000;
    let vault = net
        .chain
        .fund(out.script_pubkey(), (amount + collateral) / 1000);
    let refs = sorted
        .iter()
        .map(|m| QuorumMemberRef::new(m.public_key(), lid(m)))
        .collect();
    let op = begin(
        out.address.to_string(),
        vault,
        &spec,
        refs,
        amount,
        collateral,
    );
    c.push(&kp(OP), op, H, &quorum);
    c
}

fn cases() -> Vec<(&'static str, &'static str, Vec<Op>, bool)> {
    let batch = |ops: Vec<Op>| Op::Batch(ops);
    vec![
        (
            "an invoice credit up to the reserves",
            "funded",
            vec![credit(VICTIM, ROOM, "one")],
            true,
        ),
        (
            "an invoice credit one msat past them",
            "funded",
            vec![credit(VICTIM, ROOM + 1, "one")],
            false,
        ),
        (
            "an on-chain credit up to the reserves",
            "funded",
            vec![onchain(VICTIM, ROOM, 1)],
            true,
        ),
        (
            "an on-chain credit one msat past them",
            "funded",
            vec![onchain(VICTIM, ROOM + 1, 1)],
            false,
        ),
        (
            "a second invoice credit that no longer fits",
            "funded",
            vec![credit(VICTIM, ROOM - 10, "one"), credit(VICTIM, 11, "two")],
            false,
        ),
        (
            "an invoice credit after an on-chain one took the room",
            "funded",
            vec![onchain(VICTIM, ROOM, 1), credit(VICTIM, 1, "one")],
            false,
        ),
        (
            "a batch whose second credit no longer fits",
            "funded",
            vec![batch(vec![
                credit(VICTIM, 10_000_000, "one"),
                credit(VICTIM, 10_000_000, "two"),
            ])],
            false,
        ),
        (
            "a batch of credits that fit together",
            "funded",
            vec![batch(vec![
                credit(VICTIM, ROOM - 1, "one"),
                credit(VICTIM, 1, "two"),
            ])],
            true,
        ),
    ]
}

/// `funded` taken over its reserves by updates that all conform: an accept of a migration of 3000
/// sats, whose reservation lapses; credits that then fill the reserves; and the MigrationCredit it
/// still owes (DEP-20 §8.3), made while the accept stood. Then a transfer of 1000 sats is locked.
/// 23000000 msat are owed against 20000000.
fn over(funded: &Chain, quorum: &[&Keypair]) -> (Chain, [u8; 32]) {
    let mut c = funded.clone();
    let op = kp(OP);
    let (descriptor, deposit_id) = deposit_of(VICTIM + 2);
    let entry = deposits_core::messages::ManifestEntry {
        deposit_id,
        amount: 3_000_000,
        fees: Default::default(),
        descriptor,
    };
    let manifest_hash = sha256::Hash::hash(&deposits_core::messages::encode_manifest(
        std::slice::from_ref(&entry),
    ))
    .to_byte_array();
    let mut push = |o: Op, h: u32| {
        let o = state_of(&c.updates).fill_balance_commitments_at(o, h);
        c.push(&op, o, h, quorum);
        c.updates.last().unwrap().clone()
    };
    push(open(VICTIM + 1), H);
    let accept = push(
        Op::DormancyAccept {
            premium_deposit: None,
            exit_address: [vec![0x51, 0x20], vec![1; 32]].concat(),
            expires_at_height: H + 20,
            manifest_hash,
            offer_event_id: [0; 32],
            accepted_total: entry.amount,
            source_ledger_id: Some(Chain::open(&kp(40), "bcrt1qsource", 0, 0).id),
        },
        H,
    );
    let made = bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array([0x3d; 32]), 1);
    let src = migrated(&accept, op.public_key(), manifest_hash, &entry, made, H);
    // the reservation stands until 6 blocks past expires_at_height
    push(credit(VICTIM, ROOM, "fills the reserves"), H + 27);
    let n = src.updates.len();
    push(
        Op::MigrationCredit {
            source_notice_update: src.updates[n - 2].tlv_encode(),
            source_qb_update: src.updates[n - 1].tlv_encode(),
            confiscation_tx: None,
        },
        H + 27,
    );
    let preimage = [0x5e; 32];
    let lock = Op::TransferLock {
        transfer_nonce: [0x11; 32],
        source_deposit_id: deposit_of(VICTIM).1,
        destination_deposit_id: deposit_of(VICTIM + 1).1,
        amount: 1_000_000,
        fee: 0,
        completion_script: format!("sha256({})", hex::encode(sha256::Hash::hash(&preimage))),
        timeout_height: H + 100,
        transfer_id: [0x22; 32],
        nonce: 1,
        expiry: H + 144,
        witness: deposits_core::types::DescriptorWitness { stack: Vec::new() },
        commitment: None,
    };
    let lock = deposits_core::signing::sign_op(lock, &kp(VICTIM).secret_key()).unwrap();
    push(lock, H + 27);
    (c, preimage)
}

/// On `over`: the lock completes, and nothing that raises what is owed is let in.
fn over_cases(preimage: [u8; 32]) -> Vec<(&'static str, Op, bool)> {
    let complete = Op::TransferComplete {
        transfer_id: [0x22; 32],
        script_witness: deposits_core::types::DescriptorWitness {
            stack: vec![preimage.to_vec()],
        },
        commitment: None,
        dest_commitment: None,
    };
    vec![
        (
            "a ledger over its reserves completes a transfer",
            complete,
            true,
        ),
        (
            "but takes no on-chain credit of a msat",
            onchain(VICTIM, 1, 1),
            false,
        ),
        (
            "nor an invoice credit of a msat",
            credit(VICTIM, 1, "one"),
            false,
        ),
    ]
}

/// What an operator may promise (an invoice, an offer): `(reserves, owed, promised, more, refused)`.
const PROMISES: [(u64, u64, u64, u64, bool); 7] = [
    (20_000_000, 5_000_000, 0, 15_000_000, false),
    (20_000_000, 5_000_000, 0, 15_000_001, true),
    // an invoice already out for the room: the second is refused before anyone pays it
    (20_000_000, 5_000_000, 15_000_000, 1, true),
    (20_000_000, 5_000_000, 14_999_999, 1, false),
    (20_000_000, 20_000_000, 0, 1, true),
    (0, 0, 0, 1, true),
    (0, 0, 0, 0, false),
];

const VECTOR: &str = include_str!("../../tests/vectors/reserve_rules.json");

/// `reserve_rules.json`, shared with cl-deposits and the spec.
#[test]
fn reserve_rules_vector() {
    let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let update = |h: &serde_json::Value| {
        SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
    };
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    for case in cases {
        let base: Vec<_> = v["chains"][case["after"].as_str().unwrap()]
            .as_array()
            .unwrap()
            .iter()
            .map(update)
            .collect();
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
        c.updates.pop();
        if c.updates.len() > base.len() {
            conforms(&c).unwrap();
        }
    }
    let promises = v["promises"].as_array().unwrap();
    assert_eq!(promises.len(), PROMISES.len());
    for p in promises {
        let n = |k: &str| p[k].as_u64().unwrap();
        let refused = refuse_promise(
            "invoice",
            n("reserves"),
            n("owed"),
            n("promised"),
            n("more"),
        );
        assert_eq!(refused.is_some(), p["refused"].as_bool().unwrap(), "{p}");
    }
}

/// Write the vector: `cargo test -p deposits-node --lib write_reserve_rules -- --ignored`.
/// Written under yield-evidence-v9, the current ruleset of the branch it was written on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes tests/vectors/reserve_rules.json"]
async fn write_reserve_rules_vector() {
    let net = TestNet::new(H).await;
    let (funded, ms) = vector_chain(&net);
    let quorum = [&ms[0], &ms[1], &ms[2]];
    let hexes = |us: &[SignedLedgerUpdate]| -> Vec<String> {
        us.iter().map(|u| hex::encode(u.tlv_encode())).collect()
    };
    let mut out = Vec::new();
    for (name, after, ops, ok) in cases() {
        let base = &funded;
        let c = run(base, &ops, &quorum);
        assert_eq!(conforms(&c).is_ok(), ok, "{name}: {:?}", conforms(&c));
        out.push(serde_json::json!({
            "name": name, "after": after,
            "updates": hexes(&c.updates[base.updates.len()..]), "conforms": ok,
        }));
    }
    // A QuorumBegin sets the reserves: at what the ledger owes it conforms, a msat under it does not.
    for (name, amount, ok) in [
        (
            "a QuorumBegin whose reserves equal what the ledger owes",
            5_000_000,
            true,
        ),
        (
            "a QuorumBegin whose reserves are a msat under what the ledger owes",
            4_999_999,
            false,
        ),
    ] {
        let c = rotated(&net, &funded, &ms, amount);
        assert_eq!(conforms(&c).is_ok(), ok, "{name}: {:?}", conforms(&c));
        out.push(serde_json::json!({
            "name": name, "after": "funded",
            "updates": hexes(&c.updates[funded.updates.len()..]), "conforms": ok,
        }));
    }
    let (over, preimage) = over(&funded, &quorum);
    for n in funded.updates.len()..over.updates.len() {
        let mut c = over.clone();
        c.updates.truncate(n + 1);
        conforms(&c).unwrap();
    }
    assert_eq!(state_of(&over.updates).total_deposit_balance(), 23_000_000);
    for (name, op, ok) in over_cases(preimage) {
        let mut c = over.clone();
        let op = state_of(&c.updates).fill_balance_commitments_at(op, H + 27);
        c.push(&kp(OP), op, H + 27, &quorum);
        assert_eq!(conforms(&c).is_ok(), ok, "{name}: {:?}", conforms(&c));
        out.push(serde_json::json!({
            "name": name, "after": "over",
            "updates": hexes(&c.updates[over.updates.len()..]), "conforms": ok,
        }));
    }
    // What was settled once is not settled again: the lock and the accept are gone from the state.
    let complete = over_cases(preimage).remove(0).1;
    let migration = over
        .updates
        .iter()
        .filter_map(|u| Op::tlv_decode(&u.message).ok())
        .find(|op| matches!(op, Op::MigrationCredit { .. }))
        .unwrap();
    for (name, ops) in [
        ("a transfer completed twice", vec![complete.clone(), complete]),
        ("a migration credited twice", vec![migration]),
    ] {
        let mut c = over.clone();
        for op in ops {
            let op = state_of(&c.updates).fill_balance_commitments_at(op, H + 27);
            c.push(&kp(OP), op, H + 27, &quorum);
        }
        assert!(conforms(&c).is_err(), "{name}");
        out.push(serde_json::json!({
            "name": name, "after": "over",
            "updates": hexes(&c.updates[over.updates.len()..]), "conforms": false,
        }));
    }
    let promises: Vec<_> = PROMISES
        .iter()
        .map(|(reserves, owed, promised, more, refused)| {
            serde_json::json!({
                "reserves": reserves, "owed": owed, "promised": promised, "more": more,
                "refused": refused,
            })
        })
        .collect();
    let v = serde_json::json!({
        "description": "DEP-05 Obligation Limits: obligations (the sum of every deposit's balance) never exceed reserves. `chains.funded` is a ledger under yield-evidence-v9 whose quorum is seated over 20000000 msat of reserves, with one deposit holding 5000000 msat. `chains.over` continues it until 23000000 msat are owed against those reserves, every update conforming (a MigrationCredit made after its accept's reservation lapsed and credits took the room), with a transfer locked. Each case appends `updates` (hex SignedLedgerUpdate TLV) to the chain `after` names: all but the last conform, and `conforms` says whether the last does. One that does not is refused by a cosigner and, once committed, is a NonConformingUpdate. `promises` (DEP-10 Obligation Limits): an operator asked for an invoice or an offer of `more` msat, on a ledger with `reserves`, `owed` to its deposits and `promised` in invoices and offers still open, refuses iff owed + promised + more > reserves.",
        "chains": { "funded": hexes(&funded.updates), "over": hexes(&over.updates) },
        "cases": out,
        "promises": promises,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/reserve_rules.json"
    );
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

// ---------------------------------------------------------------------------------------------
// DEP-09 §Transfer Timeout Limits: the cap on a lock's timeout_height.
// ---------------------------------------------------------------------------------------------

fn invoice_lock(timeout: Option<u32>) -> Op {
    Op::InvoiceLock {
        deposit_id: deposit_of(VICTIM).1,
        amount: 1000,
        payment_id: [0xab; 32],
        sequence_number: 0,
        nonce: 1,
        expiry: H + 144,
        timeout_height: timeout,
        fee: None,
        witness: deposits_core::types::DescriptorWitness { stack: Vec::new() },
        commitment: None,
    }
}

fn transfer_lock(timeout: u32) -> Op {
    Op::TransferLock {
        transfer_nonce: [0x11; 32],
        source_deposit_id: deposit_of(VICTIM).1,
        destination_deposit_id: deposit_of(VICTIM + 1).1,
        amount: 1000,
        fee: 0,
        completion_script: "sha256(00)".into(),
        timeout_height: timeout,
        transfer_id: [0x22; 32],
        nonce: 1,
        expiry: H + 144,
        witness: deposits_core::types::DescriptorWitness { stack: Vec::new() },
        commitment: None,
    }
}

/// `(name, what the seated members declared, block_height, operation, refused)`.
fn timeout_cases() -> Vec<(&'static str, Vec<Option<u32>>, u32, Op, bool)> {
    let h = 100_000;
    vec![
        (
            "a transfer lock at the default cap",
            vec![None, None, None],
            h,
            transfer_lock(h + 1008),
            false,
        ),
        (
            "a transfer lock a block past it",
            vec![None, None, None],
            h,
            transfer_lock(h + 1009),
            true,
        ),
        (
            "an invoice lock at the default cap",
            vec![None, None, None],
            h,
            invoice_lock(Some(h + 1008)),
            false,
        ),
        (
            "an invoice lock a block past it",
            vec![None, None, None],
            h,
            invoice_lock(Some(h + 1009)),
            true,
        ),
        (
            "an invoice lock that names no timeout",
            vec![None, None, None],
            h,
            invoice_lock(None),
            false,
        ),
        (
            "the least declared cap binds",
            vec![Some(2016), Some(144), None],
            h,
            transfer_lock(h + 145),
            true,
        ),
        (
            "and allows up to itself",
            vec![Some(2016), Some(144), None],
            h,
            transfer_lock(h + 144),
            false,
        ),
        (
            "a declared cap above the default is the cap",
            vec![Some(2016), Some(2016), Some(2016)],
            h,
            transfer_lock(h + 2016),
            false,
        ),
        (
            "no seated member: the default",
            vec![],
            h,
            transfer_lock(h + 1009),
            true,
        ),
        (
            "a batch is refused for any lock in it",
            vec![None, None, None],
            h,
            Op::Batch(vec![
                invoice_lock(Some(h + 10)),
                invoice_lock(Some(h + 1009)),
            ]),
            true,
        ),
        (
            "a batch of locks within the cap",
            vec![None, None, None],
            h,
            Op::Batch(vec![
                invoice_lock(Some(h + 10)),
                invoice_lock(Some(h + 1008)),
            ]),
            false,
        ),
        (
            "a timeout already past is not this rule's",
            vec![None],
            h,
            transfer_lock(h - 1),
            false,
        ),
        (
            "no chain view objects to nothing",
            vec![None],
            0,
            transfer_lock(5000),
            false,
        ),
        (
            "an operation that locks nothing",
            vec![None],
            h,
            credit(VICTIM, 1, "one"),
            false,
        ),
    ]
}

const TIMEOUT_VECTOR: &str = include_str!("../../tests/vectors/lock_timeout_cap.json");

/// `lock_timeout_cap.json`, shared with cl-deposits and the spec.
#[test]
fn lock_timeout_cap_vector() {
    use deposits_core::types::{lock_timeout_cap, lock_timeout_refusal};
    let v: serde_json::Value = serde_json::from_str(TIMEOUT_VECTOR).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), timeout_cases().len());
    for case in cases {
        let declared: Vec<Option<u32>> = case["declared"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_u64().map(|d| d as u32))
            .collect();
        let cap = lock_timeout_cap(declared);
        assert_eq!(
            cap as u64,
            case["cap"].as_u64().unwrap(),
            "{}",
            case["name"]
        );
        let op =
            Op::tlv_decode(&hex::decode(case["operation"].as_str().unwrap()).unwrap()).unwrap();
        let height = case["block_height"].as_u64().unwrap() as u32;
        assert_eq!(
            lock_timeout_refusal(&op, cap, height).is_some(),
            case["refused"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

/// Write the vector: `cargo test -p deposits-node --lib write_lock_timeout -- --ignored`.
#[test]
#[ignore = "writes tests/vectors/lock_timeout_cap.json"]
fn write_lock_timeout_cap_vector() {
    use deposits_core::types::{lock_timeout_cap, lock_timeout_refusal};
    let cases: Vec<_> = timeout_cases()
        .into_iter()
        .map(|(name, declared, height, op, refused)| {
            let cap = lock_timeout_cap(declared.clone());
            assert_eq!(
                lock_timeout_refusal(&op, cap, height).is_some(),
                refused,
                "{name}"
            );
            serde_json::json!({
                "name": name, "declared": declared, "cap": cap, "block_height": height,
                "operation": hex::encode(op.tlv_encode()), "refused": refused,
            })
        })
        .collect();
    let v = serde_json::json!({
        "description": "DEP-09 Transfer Timeout Limits: a lock's timeout_height is at most the block_height of the update that carries it plus the quorum's cap. `declared` is each seated member's max_transfer_timeout_blocks (null: none declared); `cap` is the least declared, or 1008 when none is. `operation` (hex LedgerOperation TLV) carried in an update at `block_height` is `refused` (by a member asked to cosign it, and by the operator before it builds it) iff any TransferLock, or InvoiceLock naming a timeout, in it (a Batch: any of its operations) has timeout_height > block_height + cap. A refusal only: a lock the quorum cosigned anyway conforms.",
        "cases": cases,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/lock_timeout_cap.json"
    );
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

/// DEP-10 §Obligation Limits on a whole node: an invoice already out holds its room, so the
/// next request that no longer fits is refused when it is asked for (not after it was paid),
/// and so is a funding offer. An offer awaiting its funding holds its maximum the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_counts_what_it_has_promised() {
    let net = TestNet::new(H).await;
    let (c, _ms) = vector_chain(&net);
    let n = net.node(40).await;
    n.hold(&c);
    let id = hex::encode(c.id);
    // asked by the deposit's own key, which holds 5000000 msat: the policy on unbacked promises
    // is promise_policy_tests'; here only the room
    let ask = |msats: u64| {
        n.node
            .check_promise_room(&id, "invoice", deposit_of(VICTIM).1, msats, true, None)
            .filter(|why| why.contains("would exceed reserves"))
    };
    // less the slack kept for payments nobody was promised (promise_policy)
    const ROOM: u64 = RESERVES - 5_000_000 - crate::node::promise_policy::DEFAULT_REPEAT_CREDIT_SLACK_MSAT;
    assert!(ask(ROOM).is_none(), "the whole room may be promised once");
    assert!(ask(ROOM + 1).is_some());
    n.node.pending_invoices.lock().unwrap().insert(
        [7; 32],
        super::PendingInvoice {
            ledger_id: id.clone(),
            deposit_id: deposit_of(VICTIM).1,
            descriptor: deposit_of(VICTIM).0,
            amount_msat: 10_000_000,
            invoice: "lnbcrt1".into(),
            created_at: 0,
            payment_hash_hex: hex::encode([7u8; 32]),
            expires_at: u64::MAX / 2,
            by_owner: true,
        },
    );
    assert!(
        ask(ROOM - 10_000_000 + 1).is_some(),
        "a second invoice that fits alone but not beside the first is refused before payment"
    );
    assert!(
        ask(ROOM - 10_000_000).is_none(),
        "one for the room left is made"
    );
    // An invoice on another ledger holds nothing here.
    n.node
        .pending_invoices
        .lock()
        .unwrap()
        .get_mut(&[7; 32])
        .unwrap()
        .ledger_id = "other".into();
    assert!(ask(ROOM).is_none());
}
