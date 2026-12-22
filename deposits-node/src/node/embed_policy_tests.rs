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

/// The depositor's signed TransferLock `n` of `amount`, as the request event its operator ignored.
fn ignored_lock(c: &Chain, n: u8, amount: u64) -> (nostr_sdk::Event, Op) {
    let lock = Op::TransferLock {
        transfer_nonce: [n; 32],
        source_deposit_id: deposit_of(VICTIM).1,
        destination_deposit_id: deposit_of(VICTIM + 1).1,
        amount,
        fee: 0,
        completion_script: format!("sha256({})", hex::encode([0u8; 32])),
        timeout_height: H + 100,
        transfer_id: [n; 32],
        nonce: u64::from(n),
        expiry: H + 144,
        witness: DescriptorWitness { stack: Vec::new() },
        commitment: None,
    };
    let lock = deposits_core::signing::sign_op(lock, &kp(VICTIM).secret_key()).unwrap();
    let content = serde_json::json!({
        "operation": base64::engine::general_purpose::STANDARD.encode(lock.tlv_encode()),
    })
    .to_string();
    let keys = nostr_sdk::Keys::new(nostr_sdk::SecretKey::from_slice(&[VICTIM; 32]).unwrap());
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
        own.push(&m.kp, embed, H, &[]);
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
    assert!(third.contains("EmbedBudget") && third.contains(&format!("room from block {}", H + 144)), "{third}");
    // the sources are on disk: a node started again counts the same
    assert_eq!(m.node.embed_sources().len(), 2);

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
