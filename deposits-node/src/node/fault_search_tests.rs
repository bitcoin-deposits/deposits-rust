//! What a rule judges from the state before an update, the search finds as the verifier does
//! (`LedgerState::before`). `fault_search.json`, shared with cl-deposits and the spec.

use super::batch_rules_tests::{
    conforms, cosign, credit, declared, deposit_of, funded, open, vector_chain, H, VICTIM,
};
use super::reserve_rules_tests::onchain;
use super::test_net::{Chain, TestNet};
use super::verified_inbound_tests::{arrived, disputed, id, kp, last, member, state_of, until, OP};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::LedgerOperation as Op;
use deposits_core::types::{DescriptorWitness, FeeStructure};
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

/// A second deposit, with a schedule: 2016 blocks at 10% a year.
const PAYS: u8 = VICTIM + 1;
const PERIOD: u32 = 2016;

fn fee(seed: u8, amount: u64, height: u32) -> Op {
    Op::FeeCollect {
        deposit_id: deposit_of(seed).1,
        amount,
        block_height: height,
        commitment: None,
    }
}

fn complete(preimage: [u8; 32]) -> Op {
    Op::TransferComplete {
        fee: None,
        transfer_id: [0x22; 32],
        script_witness: DescriptorWitness {
            stack: vec![preimage.to_vec()],
        },
        commitment: None,
        dest_commitment: None,
    }
}

fn upgrade(to: &str) -> Op {
    Op::QuorumUpgrade {
        new_protocol_version: to.into(),
    }
}

/// A conforming ledger with a deposit without a schedule, one with, and a transfer locked.
fn chain(net: &TestNet) -> (Chain, [Keypair; 3]) {
    let (mut c, ms) = vector_chain(net);
    let quorum = [&ms[0], &ms[1], &ms[2]];
    let mut scheduled = open(PAYS);
    if let Op::DepositOpen { fees, .. } = &mut scheduled {
        *fees = Some(FeeStructure {
            annualized_msats: 0,
            annualized_bps: 1000,
            frequency_blocks: PERIOD,
        });
    }
    let lock = Op::TransferLock {
        transfer_nonce: [0x11; 32],
        source_deposit_id: deposit_of(VICTIM).1,
        destination_deposit_id: deposit_of(PAYS).1,
        amount: 1_000_000,
        fee: 0,
        completion_script: format!("sha256({})", hex::encode(sha256::Hash::hash(&[0x5e; 32]))),
        timeout_height: H + 100,
        transfer_id: [0x22; 32],
        nonce: 1,
        expiry: H + 144,
        witness: DescriptorWitness { stack: Vec::new() },
        commitment: None,
    };
    let lock = deposits_core::signing::sign_op(lock, &kp(VICTIM).secret_key()).unwrap();
    let paid = onchain(VICTIM, 1_000_000, 7);
    for op in [scheduled, credit(PAYS, 5_000_000, "pays"), lock, paid] {
        let op = state_of(&c.updates).fill_balance_commitments_at(op, H);
        c.push(&kp(OP), op, H, &quorum);
    }
    (c, ms)
}

/// `(name, operation, height, declares its balances, conforms)`.
fn cases() -> Vec<(&'static str, Op, u32, bool, bool)> {
    let due = H + PERIOD;
    let fail = || Op::TransferFail {
        transfer_id: [0x22; 32],
        block_hash: [0; 32],
        reason: 1,
        commitment: None,
    };
    // 5 000 000 msat at 10% a year, for 2016 of its 52 560 blocks
    let most = FeeStructure {
        annualized_msats: 0,
        annualized_bps: 1000,
        frequency_blocks: PERIOD,
    }
    .calculate_fee(5_000_000, PERIOD);
    vec![
        (
            "a fee of 1000 sats on a deposit with no schedule",
            fee(VICTIM, 1_000_000, H),
            H,
            true,
            false,
        ),
        (
            "the fee a schedule allows",
            fee(PAYS, most, due),
            due,
            true,
            true,
        ),
        ("a msat more", fee(PAYS, most + 1, due), due, true, false),
        (
            "the fee a schedule allows, a block before its window",
            fee(PAYS, most, due - 1),
            due - 1,
            true,
            false,
        ),
        (
            "a transfer completed by its preimage",
            complete([0x5e; 32]),
            H,
            true,
            true,
        ),
        (
            "a transfer completed by another",
            complete([0x5f; 32]),
            H,
            true,
            false,
        ),
        (
            "a transfer completed, its balances not declared",
            complete([0x5e; 32]),
            H,
            false,
            false,
        ),
        (
            "a transfer failed at its timeout",
            fail(),
            H + 100,
            true,
            true,
        ),
        (
            "a transfer failed, its balance not declared",
            fail(),
            H + 100,
            false,
            false,
        ),
        (
            "an upgrade to a ruleset nobody knows",
            upgrade("no-such-v1"),
            H,
            true,
            false,
        ),
        (
            "an upgrade to one its members declared",
            upgrade("fee-cap-v3"),
            H,
            true,
            true,
        ),
        // Repeats: an invoice is credited once, by rule. An output credited twice is no rule break
        // (recorded ledgers hold hundreds): its members refuse the second (DEP-10 §Completion).
        (
            "an invoice credited twice",
            credit(PAYS, 5_000_000, "pays"),
            H,
            true,
            false,
        ),
        (
            "an output credited twice",
            onchain(VICTIM, 1_000_000, 7),
            H,
            true,
            true,
        ),
    ]
}

fn hexes(us: &[SignedLedgerUpdate]) -> Vec<String> {
    us.iter().map(|u| hex::encode(u.tlv_encode())).collect()
}

/// `cargo test -p deposits-node --lib write_fault_search -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes tests/vectors/fault_search.json"]
async fn write_fault_search_vector() {
    let net = TestNet::new(H).await;
    let (base, ms) = chain(&net);
    let quorum = [&ms[0], &ms[1], &ms[2]];
    conforms(&base).unwrap();
    let mut out = Vec::new();
    for (name, op, height, declares, ok) in cases() {
        let mut c = base.clone();
        let op = if declares {
            state_of(&c.updates).fill_balance_commitments_at(op, height)
        } else {
            op
        };
        c.push(&kp(OP), op, height, &quorum);
        let got = conforms(&c);
        assert_eq!(got.is_ok(), ok, "{name}: {got:?}");
        out.push(serde_json::json!({
            "name": name, "update": hexes(&c.updates[base.updates.len()..])[0], "conforms": ok,
        }));
    }
    let v = serde_json::json!({
        "description": "DEP-06 NonConformingUpdate: rules judged from the state before an update (a fee against the deposit's schedule and last assessment, a completion's witness and a failure's balance against the lock it resolves, an upgrade against the ruleset and the members' declarations). `chain` is a conforming ledger whose deposits are one with no fee schedule and one that pays 1000 bps a year every 2016 blocks, with a transfer locked between them and one output credited. Each case appends `update` (hex SignedLedgerUpdate TLV, cosigned by the whole quorum) to it; `conforms` says whether it does. One that does not is refused by a cosigner, proven by a NonConformingUpdate, and found by whoever searches the ledger for one.",
        "chain": hexes(&base.updates),
        "cases": out,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/fault_search.json"
    );
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

#[test]
fn fault_search_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/fault_search.json")).unwrap();
    let update = |h: &serde_json::Value| {
        SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
    };
    let base: Vec<_> = v["chain"].as_array().unwrap().iter().map(update).collect();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 13);
    for case in cases {
        let mut c = Chain {
            id: base[0].ledger_id,
            opener: base[0].operator_id,
            reserves: String::new(),
            updates: base.clone(),
        };
        conforms(&c).unwrap();
        c.updates.push(update(&case["update"]));
        // a cosigner, the search and the verifier, which must agree
        let got = conforms(&c);
        let want = case["conforms"].as_bool().unwrap();
        assert_eq!(got.is_ok(), want, "{}: {got:?}", case["name"]);
        // and the search for what its quorum cosigned
        let found = deposits_core::fraud::find_non_conforming_cosignature(
            &c.updates,
            &base[0].operator_id,
            &deposits_core::dep16::Dep16Authorizer::new(),
        );
        assert_eq!(found.is_none(), want, "{}: {found:?}", case["name"]);
    }
}

/// Who sees such a fee, on whole nodes. Asked to cosign it, a member refuses. Committed by the rest
/// of the quorum, a member that follows the ledger judges it as it applies it, and disputes. One
/// that loads the ledger with it already in (the log is replayed, not judged) searches it: that
/// is what decides where its dispute forks, and whether it signs a confiscation nobody sent it a
/// proof for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fee_nobody_owes_is_refused_disputed_and_found() {
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    funded(&mut c, &[&m.kp, &kp(11), &kp(12)]);
    m.hold(&c);
    m.start().await;
    let theft = declared(&c, fee(VICTIM, 1_000_000, H));
    let refused = cosign(&m, &c, &theft).await.unwrap_err();
    assert!(refused.contains("FeeExceedsAssessment"), "{refused}");

    let mut stolen = c.clone();
    stolen.push(&kp(OP), theft, H, &[&kp(11), &kp(12)]);
    let at = last(&stolen).sequence_number;
    let late = net.node(12).await;
    late.hold(&stolen);
    assert_eq!(late.node.handler.first_non_conforming(&id(&c)), Some(at));

    m.node.handle_ledger_update(arrived(&last(&stolen))).await;
    assert!(until(20, || disputed(&m, &c)).await);
}
