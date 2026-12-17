//! DEP-10 §Obligation Limits as operator policy: what an operator MAY refuse to promise, so that
//! a stranger's free request cannot hold a ledger's room against its depositors.

use super::promise_policy::{promise_policy_refusal, Promise, MAX_OFFER_BLOCKS};
use super::test_net::{Chain, TestNet};
use super::verified_inbound_tests::{kp, request};
use deposits_core::types::DepositId;

const D1: DepositId = [1; 16]; // holds 4 000 000 msat
const D2: DepositId = [2; 16]; // open, empty
const D3: DepositId = [3; 16]; // not on the ledger

type Case = (
    &'static str,                // name
    &'static str,                // what
    (u64, u64, u64),             // reserves, owed, accepted
    Vec<(DepositId, u64, bool)>, // open promises
    (DepositId, u64, bool),      // the request
    Option<u64>,                 // blocks_valid
    Option<&'static str>,        // refusal
);

fn cases() -> Vec<Case> {
    let l = (20_000_000, 4_000_000, 0); // 16 000 000 free: 8 000 000 for unbacked promises
    let full = vec![(D3, 8_000_000, false)];
    vec![
        ("a stranger asks for all the room", "offer", l, vec![], (D3, 16_000_000, false), Some(144),
         Some("offer refused: 16000000 msat would be held for deposits that do not hold as much, the most is 8000000")),
        ("a stranger is given half of it", "offer", l, vec![], (D3, 8_000_000, false), Some(144), None),
        ("and not a msat more", "offer", l, vec![], (D3, 8_000_001, false), Some(144),
         Some("offer refused: 8000001 msat would be held for deposits that do not hold as much, the most is 8000000")),
        ("an offer open for more than a week", "offer", l, vec![], (D3, 1000, false), Some(1009),
         Some("offer refused: open for 1009 blocks, the most is 1008")),
        ("the lifetime is refused before anything else", "offer", l, vec![], (D3, 99_000_000, false), Some(100_000),
         Some("offer refused: open for 100000 blocks, the most is 1008")),
        ("an offer open for a week", "offer", l, vec![], (D3, 1000, false), Some(1008), None),
        ("the unbacked half is held: another stranger", "offer", l, full.clone(), (D3, 1, false), Some(6),
         Some("offer refused: 8000001 msat would be held for deposits that do not hold as much, the most is 8000000")),
        ("the unbacked half is held: the owner of an empty deposit", "invoice", l, full.clone(), (D2, 1, true), None,
         Some("invoice refused: 8000001 msat would be held for deposits that do not hold as much, the most is 8000000")),
        ("the unbacked half is held: a stranger naming a funded deposit", "invoice", l, full.clone(), (D1, 1, false), None,
         Some("invoice refused: 8000001 msat would be held for deposits that do not hold as much, the most is 8000000")),
        ("the unbacked half is held: a funded deposit's own key still has its balance's worth", "invoice", l, full.clone(),
         (D1, 4_000_000, true), None, None),
        ("and not a msat past its balance", "invoice", l, full.clone(), (D1, 4_000_001, true), None,
         Some("invoice refused: 8000001 msat would be held for deposits that do not hold as much, the most is 8000000")),
        ("its backing is used once", "offer", l, vec![(D3, 8_000_000, false), (D1, 4_000_000, true)], (D1, 1, true), Some(6),
         Some("offer refused: 8000001 msat would be held for deposits that do not hold as much, the most is 8000000")),
        ("a stranger's promise to it does not use its backing", "invoice", l, vec![(D3, 4_000_000, false), (D1, 4_000_000, false)],
         (D1, 4_000_000, true), None, None),
        ("an owner past its balance draws on the unbacked half", "invoice", l, vec![], (D1, 12_000_000, true), None, None),
        ("which then is held", "invoice", l, vec![], (D1, 12_000_001, true), None,
         Some("invoice refused: 8000001 msat would be held for deposits that do not hold as much, the most is 8000000")),
        ("never more than can be credited, whoever asks", "invoice", l, vec![(D3, 8_000_000, false), (D1, 4_000_000, true)],
         (D1, 4_000_001, true), None,
         Some("invoice refused: would exceed reserves: 4000000 owed + 12000000 promised + 4000001 > 20000000 msat")),
        ("an accepted migration is not free room", "offer", (20_000_000, 4_000_000, 6_000_000), vec![], (D3, 5_000_001, false), Some(6),
         Some("offer refused: 5000001 msat would be held for deposits that do not hold as much, the most is 5000000")),
        ("nor promised twice", "offer", (20_000_000, 4_000_000, 6_000_000), vec![], (D1, 10_000_001, true), Some(6),
         Some("offer refused: would exceed reserves: 4000000 owed + 6000000 promised + 10000001 > 20000000 msat")),
        ("a full ledger promises nothing", "invoice", (4_000_000, 4_000_000, 0), vec![], (D1, 1, true), None,
         Some("invoice refused: would exceed reserves: 4000000 owed + 0 promised + 1 > 4000000 msat")),
    ]
}

fn balance(d: &DepositId) -> u64 {
    if *d == D1 {
        4_000_000
    } else {
        0
    }
}

const VECTOR: &str = include_str!("../../tests/vectors/promise_policy.json");

/// `promise_policy.json`, shared with cl-deposits and the spec.
#[test]
fn promise_policy_vector() {
    let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), self::cases().len());
    assert_eq!(v["max_offer_blocks"].as_u64(), Some(MAX_OFFER_BLOCKS));
    let dep = |h: &serde_json::Value| -> DepositId {
        hex::decode(h.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let promise = |p: &serde_json::Value| Promise {
        deposit: dep(&p["deposit"]),
        amount: p["amount"].as_u64().unwrap(),
        owner: p["owner"].as_bool().unwrap(),
    };
    for c in cases {
        let balances = c["balances"].as_object().unwrap();
        let balance_of = |d: &DepositId| {
            balances
                .get(&hex::encode(d))
                .and_then(|b| b.as_u64())
                .unwrap_or(0)
        };
        let open: Vec<Promise> = c["open"].as_array().unwrap().iter().map(promise).collect();
        let got = promise_policy_refusal(
            c["what"].as_str().unwrap(),
            c["reserves"].as_u64().unwrap(),
            c["owed"].as_u64().unwrap(),
            c["accepted"].as_u64().unwrap(),
            &open,
            &balance_of,
            &promise(&c["request"]),
            c["blocks_valid"].as_u64(),
        );
        assert_eq!(got.as_deref(), c["refusal"].as_str(), "{}", c["name"]);
    }
}

/// Write the vector: `cargo test -p deposits-node --lib write_promise_policy -- --ignored`.
#[test]
#[ignore = "writes tests/vectors/promise_policy.json"]
fn write_promise_policy_vector() {
    let out: Vec<_> = cases()
        .into_iter()
        .map(|(name, what, (reserves, owed, accepted), open, (d, amount, owner), blocks, refusal)| {
            let open: Vec<Promise> = open
                .into_iter()
                .map(|(deposit, amount, owner)| Promise { deposit, amount, owner })
                .collect();
            let request = Promise { deposit: d, amount, owner };
            let got = promise_policy_refusal(what, reserves, owed, accepted, &open, &balance, &request, blocks);
            assert_eq!(got.as_deref(), refusal, "{name}");
            let j = |p: &Promise| serde_json::json!({"deposit": hex::encode(p.deposit), "amount": p.amount, "owner": p.owner});
            serde_json::json!({
                "name": name, "what": what, "reserves": reserves, "owed": owed, "accepted": accepted,
                "balances": { hex::encode(D1): 4_000_000u64, hex::encode(D2): 0 },
                "open": open.iter().map(j).collect::<Vec<_>>(), "request": j(&request),
                "blocks_valid": blocks, "refusal": refusal,
            })
        })
        .collect();
    let v = serde_json::json!({
        "description": "DEP-10 Obligation Limits, operator policy (an operator MAY refuse on these grounds; nothing here is judged). A ledger has `reserves`, `owed` to its deposits (`balances`: msat per deposit id, absent = 0 or not on the ledger) and `accepted` for an outstanding DormancyAccept, and `open` promises (unpaid invoices, open offers at their maximum), each `amount` msat to `deposit`, `owner` true when a key of that deposit's descriptor asked for it. `request` is one more, `what` an offer (open for `blocks_valid` blocks) or an invoice. `refusal` is the exact text the operator answers, or null. In order: (1) blocks_valid > max_offer_blocks; (2) owed + accepted + sum(open) + amount > reserves; (3) with unbacked(P) = sum(P) - sum over deposits of min(balance, what its owner asked for in P), and cap = floor((reserves - owed - accepted) * unbacked_share_bps / 10000): the request is refused when unbacked(open + request) > unbacked(open) and unbacked(open + request) > cap.",
        "max_offer_blocks": MAX_OFFER_BLOCKS,
        "unbacked_share_bps": super::promise_policy::UNBACKED_SHARE_BPS,
        "cases": out,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/promise_policy.json"
    );
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

fn offer_request(
    c: &Chain,
    seed: u8,
    sender: u8,
    max_sats: u64,
    blocks: u64,
) -> crate::nostr::LedgerRequest {
    let mut r = request(
        "make_offer",
        c,
        serde_json::json!({
            "descriptor": format!("pk({})", kp(seed).public_key()),
            "max_sats": max_sats, "min_sats": 1, "blocks_valid": blocks,
        }),
    );
    r.sender = kp(sender).x_only_public_key().0.to_string();
    r
}

/// On a whole node. A stranger, for nothing, asks for an offer worth all the room, open for
/// years: before this policy it was given, and every later deposit and invoice on the ledger was
/// refused until its deadline. Now it is refused for its lifetime; asked again for a day it is
/// refused for its size; and when strangers hold all they can have, a depositor that holds a
/// balance is still given an offer up to that balance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_offer_does_not_block_a_depositor() {
    let net = TestNet::new(100).await;
    let mut m = net.node(10).await;
    // 20 000 000 sats of reserves; the depositor (key 50) holds 4 000 000 of them
    let mut mine = Chain::open(&m.kp, "bcrt1qmine", 20_000_000_000, 30_000_000_000);
    use super::batch_rules_tests::{declared, deposit_of, open};
    let op = declared(&mine, open(50));
    mine.push(&m.kp, op, 100, &[]);
    let op = declared(
        &mine,
        deposits_core::messages::LedgerOperation::OnchainCredit {
            txid: [9; 32],
            vout: 0,
            deposit_id: deposit_of(50).1,
            amount: 4_000_000_000,
            funding_address: "bcrt1qfund".into(),
            commitment: None,
        },
    );
    mine.push(&m.kp, op, 100, &[]);
    m.hold(&mine);
    m.start().await;
    let ask = |seed: u8, sender: u8, sats: u64, blocks: u64| {
        let r = offer_request(&mine, seed, sender, sats, blocks);
        let node = m.node.clone();
        async move { node.process_make_offer_request(&r).await.2 }
    };
    // What the handler does with a request it does not refuse, less its wallet sync and the
    // members' cosignature (the harness has no Esplora): the same check, then the offer.
    let grant = |seed: u8, sender: u8, sats: u64| {
        let r = offer_request(&mine, seed, sender, sats, 144);
        let (node, id) = (m.node.clone(), hex::encode(mine.id));
        async move {
            let descriptor = format!("pk({})", kp(seed).public_key());
            let owner = node.requester_owns(&r, &descriptor).await;
            let deposit = deposits_core::compute_deposit_id(&descriptor);
            if let Some(why) =
                node.check_promise_room(&id, "offer", deposit, sats * 1000, owner, Some(144))
            {
                return Err(why);
            }
            let offer = node
                .create_deposit_offer(&id, &descriptor, sats, 1, 144, None)
                .unwrap();
            if owner {
                node.offers_by_owner.lock().unwrap().insert(offer.offer_id);
            }
            Ok(())
        }
    };
    // the attack as it was: all 16 000 000 sats of room, for two years
    let why = ask(60, 60, 16_000_000, 100_000).await;
    assert_eq!(
        why.as_deref(),
        Some("offer refused: open for 100000 blocks, the most is 1008")
    );
    // for a day: not all of it (all but the 1000 sats of slack no promise may take)
    let why = ask(60, 60, 15_999_000, 144).await.unwrap();
    assert!(
        why.contains("would be held for deposits that do not hold as much"),
        "{why}"
    );
    // strangers take the half they can have, under as many keys as they like
    grant(60, 60, 4_000_000).await.unwrap();
    grant(61, 61, 4_000_000).await.unwrap();
    let why = ask(62, 62, 2, 144).await.unwrap();
    assert!(
        why.contains("do not hold as much"),
        "the unbacked half is held: {why}"
    );
    // naming the depositor's deposit does not help a stranger
    let why = ask(50, 63, 1000, 144).await.unwrap();
    assert!(
        why.contains("do not hold as much"),
        "a stranger naming a funded deposit: {why}"
    );
    // the depositor itself is not blocked: an offer up to its balance
    grant(50, 50, 4_000_000).await.unwrap();
    let why = ask(50, 50, 2, 144).await.unwrap();
    assert!(
        why.contains("do not hold as much"),
        "past it, it stands with the strangers: {why}"
    );
    // never more than can be credited: 12 000 000 sats are promised, 4 000 000 are left
    assert_eq!(
        m.node
            .open_promises(&hex::encode(mine.id))
            .iter()
            .map(|p| p.amount)
            .sum::<u64>(),
        12_000_000_000
    );
    // an operator's own credit may not take promised room either, nor the slack kept for
    // payments nobody was promised
    const SLACK: u64 = crate::node::promise_policy::DEFAULT_REPEAT_CREDIT_SLACK_MSAT;
    assert!(m
        .node
        .check_direct_credit_room(&hex::encode(mine.id), 4_000_000_001 - SLACK)
        .is_some());
    assert!(m
        .node
        .check_direct_credit_room(&hex::encode(mine.id), 4_000_000_000 - SLACK)
        .is_none());
}

/// DEP-10 §Completion: "An offer the operator holds completed, expired or cancelled still owes
/// a payment that confirmed by its deadline. Only the deadline ends an offer." So it holds its
/// room until then whatever its status (cancelling or expiring one early freed room that a
/// payment could still claim), and no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_its_deadline_frees_an_offers_room() {
    use deposits_core::types::DepositOfferStatus as S;
    let net = TestNet::new(100).await;
    let mut m = net.node(10).await;
    let mine = Chain::open(&m.kp, "bcrt1qmine", 20_000_000_000, 30_000_000_000);
    m.hold(&mine);
    m.start().await;
    let id = hex::encode(mine.id);
    let held = || {
        m.node
            .open_promises(&id)
            .iter()
            .map(|p| p.amount)
            .sum::<u64>()
    };
    let statuses = [
        S::Pending,
        S::Cancelled,
        S::Expired {
            expired_at_block: 100,
        },
        S::Completed {
            txid: "00".repeat(32),
            amount_sats: 9000,
            confirmed_at_block: 100,
        },
    ];
    for (i, status) in statuses.into_iter().enumerate() {
        // max 50 000 sats, deadline 110
        super::offer_evidence_tests::offered(&m, &mine, [i as u8 + 1; 32], status);
    }
    assert_eq!(
        held(),
        4 * 50_000_000,
        "before the deadline every one holds its maximum"
    );
    net.mine(16, &[&m]); // tip 116: the deadline and its grace still cover it
    assert_eq!(held(), 4 * 50_000_000);
    net.mine(1, &[&m]); // tip 117, and the watch has read past 110
    m.node.auto_complete_deposits().await;
    assert_eq!(held(), 0, "past the deadline, read by the watch, none does");
}

/// The slack is a setting, and the operator is told when half of it is gone, then at each half of
/// what was left. Mirrors cl-deposits' inspect/offer-evidence-test.lisp.
#[test]
fn the_slack_is_a_setting_and_said_to_run_out_at_half() {
    use crate::node::promise_policy::{note_slack, slack_alarm, slack_setting, SAID};
    for t in [
        None,
        Some(""),
        Some("x"),
        Some("-1"),
        Some("18446744073709551616"),
    ] {
        assert_eq!(slack_setting(t), 1_000_000, "{t:?}");
    }
    for n in [0, 1000, u64::MAX] {
        assert_eq!(slack_setting(Some(&n.to_string())), n);
    }
    let (mut last, mut said) = (None, vec![]);
    for left in (0..=10).rev() {
        if slack_alarm(10, left, last) {
            last = Some(left);
            said.push(left);
        }
    }
    assert_eq!(said, [5, 2, 1, 0]);
    assert!(!slack_alarm(0, 0, None));

    let id = "a ledger of this test's own";
    let says: Vec<bool> = [500_001, 500_000, 499_999, 250_000, 600_000, 500_000]
        .map(|left| note_slack(id, left))
        .into();
    // room made in between: it starts again
    assert_eq!(says, [false, true, false, true, false, true]);
    assert_eq!(SAID.lock().unwrap().get(id), Some(&500_000));
}

/// Raised under a promise already made (or an upgrade from 1000 msat): whoever pays what was
/// promised is credited it, not 999 sats less, and the operator is told what is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slack_raised_after_a_promise_does_not_cut_it_short() {
    paid_on_a_full_ledger(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_read_after_its_offer_closed_is_credited_whole() {
    paid_on_a_full_ledger(true).await;
}

async fn paid_on_a_full_ledger(late: bool) {
    use deposits_core::types::DepositOfferStatus::Pending;
    const RES: u64 = 20_000_000_000;
    let net = TestNet::new(100).await;
    let mut m = net.node(10).await;
    // a ledger id of its own: what was last said of a ledger is kept by its id, for the whole process
    let vault = format!("bcrt1qslack{late}");
    let mine = Chain::open(&m.kp, &vault, RES, 30_000_000_000);
    m.hold(&mine);
    m.start().await;
    let id = hex::encode(mine.id);
    let open = super::offer_evidence_tests::offered(&m, &mine, [5; 32], Pending);
    // the rest of the room, as 1000 msat of slack allowed it
    let other = format!("pk({})", super::acquisition_tests::kp(98).public_key());
    m.node
        .open_deposit(&id, &other, None, None, false)
        .await
        .unwrap();
    m.node
        .credit_deposit_onchain(
            &id,
            &other,
            RES - 50_000_000 - 1000,
            [7; 32],
            0,
            String::new(),
        )
        .await
        .unwrap();
    let deposit = deposits_core::compute_deposit_id(&format!(
        "pk({})",
        super::acquisition_tests::kp(99).public_key()
    ));
    let balance = || m.ledger(&id).state.deposits[&deposit].balance;
    net.mine(1, &[&m]);
    if late {
        // Its credit failed when it was read, and is tried again after the offer closed (deadline
        // 110): the payment is held as a promise, and that room is its own to use.
        let paid = net.chain.fund(open.script_pubkey(), 50_000);
        let height = net.chain.tip();
        net.mine(60, &[&m]);
        let offer_id = hex::encode(m.node.list_deposit_offers()[0].0.offer_id);
        m.node
            .save_offer_watch(&super::auto_tasks::OfferWatch {
                scanned: Some(net.chain.tip()),
                owed: vec![super::auto_tasks::OwedPayment {
                    offer_id,
                    txid: paid.txid.to_string(),
                    vout: paid.vout,
                    sats: 50_000,
                    height,
                }],
                ..Default::default()
            })
            .unwrap();
        m.node.auto_complete_deposits().await;
        assert_eq!(
            balance(),
            50_000_000,
            "a late payment counted against itself"
        );
        return;
    }
    net.chain.fund(open.script_pubkey(), 50_000);
    m.node.auto_complete_deposits().await;
    assert_eq!(balance(), 50_000_000, "the first payment is cut short");
    let said = || {
        crate::node::promise_policy::SAID
            .lock()
            .unwrap()
            .get(&id)
            .copied()
    };
    assert_eq!(said(), Some(1000));
    net.mine(1, &[&m]);
    net.chain.fund(open.script_pubkey(), 50_000);
    m.node.auto_complete_deposits().await;
    assert_eq!(balance(), 50_000_001, "a second takes 1 msat of the slack");
}
