//! DEP-12 §What a member embeds: a depositor's signed request its operator could serve, once and
//! within budgets; DEP-08 §A budget for opening. Mirrors cl-deposits' gate `embed-limits`.

use super::batch_rules_tests::{deposit_of, vector_chain, H, VICTIM};
use super::test_net::{Chain, TestNet};
use super::verified_inbound_tests::{id, kp, request, OP};
use base64::Engine;
use bitcoin::hashes::{sha256, Hash};
use deposits_core::messages::LedgerOperation as Op;
use deposits_core::types::DescriptorWitness;
use deposits_core::TlvEncode;

/// After a window of looks: the height the requests are made at.
const T: u32 = H + 144;

/// The depositor's signed TransferLock `n` of `amount`, as the request event its operator ignored.
fn ignored_lock(c: &Chain, n: u8, amount: u64) -> (nostr_sdk::Event, Op) {
    lock_of(c, VICTIM, n, amount, T + 144)
}

/// Depositor `seed`'s signed TransferLock `n`, servable until `expiry`.
fn lock_of(c: &Chain, seed: u8, n: u8, amount: u64, expiry: u32) -> (nostr_sdk::Event, Op) {
    let lock = Op::TransferLock {
        transfer_nonce: [n; 32],
        source_deposit_id: deposit_of(seed).1,
        destination_deposit_id: deposit_of(VICTIM + 1).1,
        amount,
        fee: 0,
        completion_script: format!("sha256({})", hex::encode([0u8; 32])),
        timeout_height: T + 100,
        transfer_id: [n; 32],
        nonce: u64::from(n),
        expiry,
        witness: DescriptorWitness { stack: Vec::new() },
        commitment: None,
    };
    let lock = deposits_core::signing::sign_op(lock, &kp(seed).secret_key()).unwrap();
    let content = serde_json::json!({
        "operation": base64::engine::general_purpose::STANDARD.encode(lock.tlv_encode()),
    })
    .to_string();
    let keys = nostr_sdk::Keys::new(nostr_sdk::SecretKey::from_slice(&[seed; 32]).unwrap());
    let event = nostr_sdk::EventBuilder::new(nostr_sdk::Kind::Custom(20101), content)
        .tags([
            nostr_sdk::Tag::parse(["l", &id(c)]).unwrap(),
            nostr_sdk::Tag::parse(["action", "transfer_lock"]).unwrap(),
        ])
        .sign_with_keys(&keys)
        .unwrap();
    (event, lock)
}

fn asked(own: &Chain, target: &Chain, event: Option<&nostr_sdk::Event>, hash: Option<[u8; 32]>) -> crate::nostr::LedgerRequest {
    let hash = hash.unwrap_or_else(|| sha256::Hash::hash(event.unwrap().content.as_bytes()).to_byte_array());
    let mut params = serde_json::json!({
        "request_hash": hex::encode(hash),
        "target_ledger_id": id(target),
        "target_operator": kp(OP).public_key().to_string(),
    });
    if let Some(e) = event {
        params["request"] = serde_json::to_value(e).unwrap();
    }
    request("delivery_embed", own, params)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_embeds_a_servable_request_once_and_within_budgets() {
    let net = TestNet::new(H).await;
    let (mut c, ms) = vector_chain(&net);
    let m = net.node(10).await;
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    own.push(
        &m.kp,
        Op::QuorumJoin { operator_id: kp(OP).public_key(), ledger_id: id(&c), membership_expires: 9500 },
        H,
        &[],
    );
    m.hold(&own);
    m.hold(&c);
    m.node.embed_ceiling_percent.store(100, std::sync::atomic::Ordering::Relaxed);
    // a window of our looks: the depositor's deposit held the floor for it
    assert!(m.node.note_aged(None), "a first look notes the funded deposit");
    net.mine(T - H, &[&m]);
    let judge = |own: &Chain, target: &Chain, event: Option<&nostr_sdk::Event>, hash: Option<[u8; 32]>| {
        let r = asked(own, target, event, hash);
        let h: [u8; 32] = hex::decode(r.params["request_hash"].as_str().unwrap()).unwrap().try_into().unwrap();
        m.node.embed_refusal(&id(own), &r, &h, &id(target), &kp(OP).public_key()).map(|s| (h, s))
    };
    // what the handler does with a request it takes: the embed on our ledger, its source on disk
    let take = |own: &mut Chain, (h, source): ([u8; 32], String)| {
        let embed = Op::DeliveryEmbed {
            request_hash: h,
            target_ledger_id: c.id,
            target_operator: kp(OP).public_key(),
        };
        own.push(&m.kp, embed, T, &[]);
        m.hold(own);
        m.node.note_embed_source(&h, &source);
    };
    let refused = |r: Result<([u8; 32], String), String>, what: &str| r.err().filter(|e| e.contains(what));

    let (r1, _) = ignored_lock(&c, 1, 1000);
    assert!(refused(judge(&own, &c, None, Some([1; 32])), "EmbedRequest").is_some(), "a bare hash");
    assert!(refused(judge(&own, &c, Some(&r1), Some([2; 32])), "EmbedRequest").is_some(), "another hash");
    assert!(refused(judge(&own, &own, Some(&r1), None), "EmbedNotOurs").is_some(), "a ledger we do not cosign");
    let first = judge(&own, &c, Some(&r1), None).expect("the depositor's signed request is embedded");
    assert_eq!(first.1, hex::encode(deposit_of(VICTIM).1), "its source deposit");
    take(&mut own, first);
    assert!(refused(judge(&own, &c, Some(&r1), None), "EmbedAgain").is_some(), "once");
    let (r2, _) = ignored_lock(&c, 2, 1000);
    let second = judge(&own, &c, Some(&r2), None).expect("a second of the same deposit's");
    take(&mut own, second);
    let (r3, _) = ignored_lock(&c, 3, 1000);
    let third = judge(&own, &c, Some(&r3), None).unwrap_err();
    assert!(third.contains("EmbedBudget") && third.contains(&format!("room from block {}", T + 144)), "{third}");
    // the sources are on disk: a node started again counts the same
    assert_eq!(m.node.embed_sources().len(), 2);

    // servable through the response window (72 blocks by default), or nothing is owed
    let (short, _) = lock_of(&c, VICTIM, 6, 1000, T + 71);
    let why = judge(&own, &c, Some(&short), None).unwrap_err();
    assert!(why.contains("EmbedExpiry") && why.contains(&format!("before block {}", T + 72)), "{why}");
    let (r4, _) = ignored_lock(&c, 4, 99_000_000_000);
    assert!(refused(judge(&own, &c, Some(&r4), None), "EmbedNotConforming").is_some(), "one it could not serve");
    // served meanwhile
    let (r5, o5) = ignored_lock(&c, 5, 1000);
    let o5 = super::batch_rules_tests::declared(&c, o5);
    c.push(&kp(OP), o5, H, &[&ms[0], &ms[1], &ms[2]]);
    m.hold(&c);
    let served = judge(&own, &c, Some(&r5), None);
    assert!(refused(served.clone(), "EmbedNotConforming").is_some(), "a request its operator served: {served:?}");
}

/// The reviewer's censor (el-censor, against 00bff47 / 57102e1): sock deposits of 1 sat fill no
/// pool, there is none, and under the floor they are embedded nowhere; the depositor's is, and a
/// deposit's first embed of a window passes the ceiling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_censor_cannot_fill_a_members_room_for_the_depositor_it_censors() {
    let net = TestNet::new(H).await;
    let (mut c, ms) = vector_chain(&net);
    let socks = [VICTIM + 2, VICTIM + 3, VICTIM + 4];
    for s in socks {
        for op in [super::batch_rules_tests::open(s), super::batch_rules_tests::credit(s, 1000, &format!("sock {s}"))] {
            let op = super::batch_rules_tests::declared(&c, op);
            c.push(&kp(OP), op, H, &[&ms[0], &ms[1], &ms[2]]);
        }
    }
    let m = net.node(10).await;
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    own.push(
        &m.kp,
        Op::QuorumJoin { operator_id: kp(OP).public_key(), ledger_id: id(&c), membership_expires: 9500 },
        H,
        &[],
    );
    m.hold(&own);
    m.hold(&c);
    m.node.note_aged(None);
    net.mine(T - H, &[&m]);
    let judge = |own: &Chain, event: &nostr_sdk::Event| {
        let r = asked(own, &c, Some(event), None);
        let h: [u8; 32] = hex::decode(r.params["request_hash"].as_str().unwrap()).unwrap().try_into().unwrap();
        m.node.embed_refusal(&id(own), &r, &h, &id(&c), &kp(OP).public_key()).map(|s| (h, s))
    };
    for (i, s) in socks.into_iter().enumerate() {
        for k in 0..2u8 {
            let (r, _) = lock_of(&c, s, 20 + 2 * i as u8 + k, 1, T + 144);
            let why = judge(&own, &r).unwrap_err();
            assert!(why.contains("EmbedFloor") && why.contains("1000 sats"), "a sock of 1 sat: {why}");
        }
    }
    let (r, _) = ignored_lock(&c, 1, 1000);
    let (h, source) = judge(&own, &r).expect("the censored depositor's request is embedded");
    own.push(&m.kp, Op::DeliveryEmbed { request_hash: h, target_ledger_id: c.id, target_operator: kp(OP).public_key() }, T, &[]);
    m.hold(&own);
    m.node.note_embed_source(&h, &source);
    // the ceiling (10%): our own ledger is three updates long, so the deposit's second waits
    let (r2, _) = ignored_lock(&c, 2, 1000);
    let why = judge(&own, &r2).unwrap_err();
    assert!(why.contains("EmbedCeiling"), "{why}");
}

/// DEP-08 §A budget for opening: counted from the ledger's chain, the refusal names the block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deposits_a_request_opens_have_a_budget() {
    let net = TestNet::new(H).await;
    let (c, _) = vector_chain(&net);
    let m = net.node(10).await;
    m.hold(&c);
    assert_eq!(m.node.deposit_open_refusal_with(&id(&c), 2), None, "one is open: room for another");
    let why = m.node.deposit_open_refusal_with(&id(&c), 1).expect("at the budget");
    assert!(why.contains("DepositOpenBudget") && why.contains(&format!("room from block {}", H + 144)), "{why}");
    assert_eq!(m.node.deposit_open_refusal(&id(&c)), None, "144 by default");
}

/// Sats that hop from sock to sock between looks age none of them: every look reads a ledger's
/// deposits at one tip, so at each the sats are at one sock and the others are seen under the floor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sats_that_hop_between_looks_age_no_sock() {
    let net = TestNet::new(H).await;
    let (mut c, ms) = vector_chain(&net);
    let socks = [VICTIM + 2, VICTIM + 3, VICTIM + 4];
    for s in socks {
        let op = super::batch_rules_tests::declared(&c, super::batch_rules_tests::open(s));
        c.push(&kp(OP), op, H, &[&ms[0], &ms[1], &ms[2]]);
    }
    let m = net.node(10).await;
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    own.push(
        &m.kp,
        Op::QuorumJoin { operator_id: kp(OP).public_key(), ledger_id: id(&c), membership_expires: 9500 },
        H,
        &[],
    );
    m.hold(&own);
    m.hold(&c);
    let put = |at: Option<usize>| {
        let arc = m.node.handler.ledgers.lock().unwrap().get(&id(&c)).cloned().unwrap();
        let mut l = arc.write().unwrap();
        for (k, s) in socks.iter().enumerate() {
            if let Some(d) = l.state.deposits.get_mut(&deposit_of(*s).1) {
                d.balance = if Some(k) == at { 1_000_000 } else { 0 };
            }
        }
    };
    let aged = |tip: u32| {
        socks
            .iter()
            .filter(|s| deposits_core::request_budgets::aged(m.node.embed_aged_since(&id(&c), &hex::encode(deposit_of(**s).1)), tip, 144))
            .count()
    };
    for i in 0..300u32 {
        put(Some(i as usize % 3));
        m.node.note_aged(None);
        net.mine(1, &[&m]);
    }
    assert_eq!(aged(H + 300), 0, "no sock is aged after 300 blocks of hops");
    put(Some(0));
    for _ in 0..145 {
        m.node.note_aged(None);
        net.mine(1, &[&m]);
    }
    assert_eq!(aged(H + 445), 1, "the sats held still for a window age the one sock they are in");
}

/// Depositor `seed`'s request event of `action` carrying `op`.
fn request_event(c: &Chain, seed: u8, action: &str, op: &Op) -> nostr_sdk::Event {
    let content = serde_json::json!({
        "operation": base64::engine::general_purpose::STANDARD.encode(op.tlv_encode()),
    })
    .to_string();
    let keys = nostr_sdk::Keys::new(nostr_sdk::SecretKey::from_slice(&[seed; 32]).unwrap());
    nostr_sdk::EventBuilder::new(nostr_sdk::Kind::Custom(20101), content)
        .tags([nostr_sdk::Tag::parse(["l", &id(c)]).unwrap(), nostr_sdk::Tag::parse(["action", action]).unwrap()])
        .sign_with_keys(&keys)
        .unwrap()
}

/// The reviewer's F1 (eb-attack, on d65d0b3): a payee's `transfer_complete` was charged to the payer's
/// deposit, so a censor's sock of 0 sats spent the victim's room by withholding its completions. A
/// completion is the payee's request: its deposit is charged, and must hold the floor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_completion_is_charged_to_the_payee() {
    let net = TestNet::new(H).await;
    let (mut c, ms) = vector_chain(&net);
    let sock = VICTIM + 2;
    let op = super::batch_rules_tests::declared(&c, super::batch_rules_tests::open(sock));
    c.push(&kp(OP), op, H, &[&ms[0], &ms[1], &ms[2]]);
    let x = [7u8; 32];
    let lock = Op::TransferLock {
        transfer_nonce: [9; 32],
        source_deposit_id: deposit_of(VICTIM).1,
        destination_deposit_id: deposit_of(sock).1,
        amount: 1000,
        fee: 0,
        completion_script: format!("sha256({})", hex::encode(sha256::Hash::hash(&x).to_byte_array())),
        timeout_height: H + 1000,
        transfer_id: [9; 32],
        nonce: 50,
        expiry: H + 500,
        witness: DescriptorWitness { stack: Vec::new() },
        commitment: None,
    };
    let lock = deposits_core::signing::sign_op(lock, &kp(VICTIM).secret_key()).unwrap();
    let lock = super::batch_rules_tests::declared(&c, lock);
    c.push(&kp(OP), lock, H, &[&ms[0], &ms[1], &ms[2]]);
    let m = net.node(10).await;
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    own.push(
        &m.kp,
        Op::QuorumJoin { operator_id: kp(OP).public_key(), ledger_id: id(&c), membership_expires: 9500 },
        H,
        &[],
    );
    m.hold(&own);
    m.hold(&c);
    m.node.note_aged(None);
    net.mine(T - H, &[&m]);
    let complete = Op::TransferComplete {
        transfer_id: [9; 32],
        script_witness: DescriptorWitness { stack: vec![x.to_vec()] },
        commitment: None,
        dest_commitment: None,
    };
    let r = asked(&own, &c, Some(&request_event(&c, sock, "transfer_complete", &complete)), None);
    let h: [u8; 32] = hex::decode(r.params["request_hash"].as_str().unwrap()).unwrap().try_into().unwrap();
    let why = m.node.embed_refusal(&id(&own), &r, &h, &id(&c), &kp(OP).public_key()).unwrap_err();
    assert!(why.contains("EmbedFloor") && why.contains(&hex::encode(deposit_of(sock).1)), "charged to the payee's empty sock: {why}");
}

/// F2: one member's `service_response_blocks` is every window its accused is given, and the embed's.
/// Past the cap, it is not seated: a real QuorumAddMember declaring 289 is refused at cosign, and one
/// already seated counts as the cap in the embed check.
#[test]
fn service_terms_past_the_cap_are_refused() {
    use deposits_core::request_budgets::{service_terms_refusal, SERVICE_RESPONSE_CAP};
    assert_eq!(SERVICE_RESPONSE_CAP, 288);
    let net = tokio::runtime::Runtime::new().unwrap().block_on(TestNet::new(H));
    let (c, _) = vector_chain(&net);
    let state = super::verified_inbound_tests::state_of(&c.updates);
    // as an operator writes it, the declaration with no member's response under it (Rust accepts that)
    let add = |v: Option<u32>| {
        let mut op = super::acquisition_tests::add(&c, &kp(OP), &kp(70), &"ab".repeat(32), None);
        if let Op::QuorumAddMember { service_response_blocks, member_response, .. } = &mut op {
            *service_response_blocks = v;
            *member_response = None;
        }
        op
    };
    assert_eq!(crate::node::Node::service_terms_refusal(&state, &add(Some(289))), Some(289));
    assert_eq!(crate::node::Node::service_terms_refusal(&state, &add(Some(288))), None);
    assert_eq!(crate::node::Node::service_terms_refusal(&state, &add(None)), None);
    // nor under the floor: a member's 1 would make every proof against its operator mature at once
    assert_eq!(crate::node::Node::service_terms_refusal(&state, &add(Some(35))), Some(35));
    assert_eq!(crate::node::Node::service_terms_refusal(&state, &add(Some(36))), None);
    assert_eq!(crate::node::Node::service_terms_refusal(&state, &add(Some(0))), Some(0));
    assert_eq!(service_terms_refusal(&[None, Some(72), Some(10_000)]), Some(10_000));
}
