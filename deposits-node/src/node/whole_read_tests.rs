//! Reads that decide whether someone is accused, or whether we sign, over a relay of limited speed
//! that holds what anyone can publish.

use super::test_net::{spawn_slow_relay, Chain, TestNet};
use nostr_sdk::{Event, EventBuilder, Filter, Keys, Kind, Tag};

/// 120 kB a second, and nearly the 70 KiB an event may have: a page of twenty takes ten seconds.
const RATE: u64 = 120_000;
const LARGE: usize = 60_000;

fn dated(keys: &Keys, kind: u16, l: &str, n: u64, at: u64, content: String) -> Event {
    EventBuilder::new(Kind::Custom(kind), content)
        .tag(Tag::parse(["l", l]).unwrap())
        .tag(Tag::parse(["d", &l[..16]]).unwrap())
        .tag(Tag::parse(["n", &n.to_string()]).unwrap())
        .custom_created_at(at.into())
        .sign_with_keys(keys)
        .unwrap()
}

/// Anyone can publish large answers under a ledger's tag, and so can the thief, who sat on it. An
/// honest signer's small one is read all the same: a judge that misses it accuses the signer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_answers_hide_no_members_answer() {
    let l = "ab".repeat(32);
    let (honest, thief, stranger) = (Keys::generate(), Keys::generate(), Keys::generate());
    let answer = |n: usize| {
        serde_json::json!({"challenged_ledger_id": l, "updates": ["x".repeat(n)]}).to_string()
    };
    let mut held = Vec::new();
    for i in 0..32 {
        held.push(dated(&stranger, 9112, &l, 0, 5_000 + i, answer(LARGE)));
    }
    for i in 0..40 {
        // half of them in one second
        held.push(dated(&thief, 9112, &l, i, 4_000 + (i / 20) * i, answer(LARGE)));
    }
    held.push(dated(&honest, 9112, &l, 0, 1_000, answer(10)));
    let mut net = TestNet::new(100).await;
    net.relay = spawn_slow_relay(held, RATE).await;
    let m = net.node(10).await;
    let seats = [&thief, &honest].map(|k| k.public_key().to_bytes());
    let got = m.node.nostr.fetch_challenge_answers(&l, &seats, None).await.unwrap();
    assert!(
        got.iter().any(|(who, _)| *who == honest.public_key()),
        "{} answers, none the signer's",
        got.len()
    );
}

/// Where the answers cannot be read, the arm manifests among them are not "none published": the
/// judge is told. So it is where we know nobody to ask for by name and there is more than we read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manifests_that_cannot_be_read_are_not_none() {
    let l = "ab".repeat(32);
    let stranger = Keys::generate();
    let body = serde_json::json!({"challenged_ledger_id": l, "updates": ["x".repeat(LARGE)]});
    let held = (0..8).map(|i| dated(&stranger, 9112, &l, 0, 5_000 + i, body.to_string()));
    let mut net = TestNet::new(100).await;
    net.relay = spawn_slow_relay(held.collect(), 1_000).await;
    let m = net.node(10).await;
    assert!(m.node.arm_manifests(&l, 1, &[], None).await.is_none());
}

/// A signer that misses a challenge does not answer it, and is accused when it lapses. Large ones
/// of a stranger's, or 600 in one second, do not hide it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_hides_no_challenge() {
    let l = "ab".repeat(32);
    let (judge, stranger) = (Keys::generate(), Keys::generate());
    let body = |n: usize| serde_json::json!({"challenged_ledger_id": l, "update": "x".repeat(n)});
    let heaps = [(32, LARGE, RATE, 1), (600, 10, 50_000_000, 0)];
    for (count, size, rate, step) in heaps {
        let mut held: Vec<Event> = (0..count)
            .map(|i| dated(&stranger, 9111, &l, i, 5_000 + i * step, body(size).to_string()))
            .collect();
        let real = serde_json::json!({"challenged_ledger_id": l, "txid": "11".repeat(32)});
        held.push(dated(&judge, 9111, &l, 0, 1_000, real.to_string()));
        let mut net = TestNet::new(100).await;
        net.relay = spawn_slow_relay(held, rate).await;
        let m = net.node(10).await;
        let (got, _) = m.node.nostr.fetch_spend_challenges(&l, None).await.unwrap();
        assert!(got.iter().any(|c| c.get("txid").is_some()), "{} read, not the judge's", got.len());
    }
}

/// Challenged over 70 other spends, an honest signer answers every one. Its answer to the spend
/// that is judged is found all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_signers_other_answers_do_not_bury_the_one_that_matters() {
    let l = "ab".repeat(32);
    let honest = Keys::generate();
    let answer = |spend: String, at: u64| {
        let body = serde_json::json!({"challenged_ledger_id": l, "txid": spend, "updates": []});
        EventBuilder::new(Kind::Custom(9112), body.to_string())
            .tag(Tag::parse(["l", &l]).unwrap())
            .tag(Tag::parse(["x", &spend]).unwrap())
            .custom_created_at(at.into())
            .sign_with_keys(&honest)
            .unwrap()
    };
    let spend = "11".repeat(32);
    let mut held: Vec<Event> =
        (0..70u64).map(|i| answer(format!("{:064x}", i + 1), 5_000 + i)).collect();
    held.push(answer(spend.clone(), 1_000));
    let mut net = TestNet::new(100).await;
    net.relay = spawn_slow_relay(held, 1_000_000).await;
    let m = net.node(10).await;
    let seats = [honest.public_key().to_bytes()];
    let got = m.node.nostr.fetch_challenge_answers(&l, &seats, Some(&spend)).await.unwrap();
    assert!(got.iter().any(|(_, a)| a["txid"] == spend.as_str()), "{} answers", got.len());
}

/// A tag that is missing or wrong, and an answer in parts: the tag only helps to find an answer.
/// Shared with cl-deposits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn challenge_answer_tags_vector() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvDecode;
    let text = include_str!("../../tests/vectors/challenge_answer_tags.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let (l, spend) = (v["ledger"].as_str().unwrap(), v["spend"].as_str().unwrap());
    let signer = Keys::parse(v["signer_secret"].as_str().unwrap()).unwrap();
    let at = |i: &serde_json::Value| v["updates"][i.as_u64().unwrap() as usize].clone();
    let hash = |i: &serde_json::Value| {
        let bytes = STANDARD.decode(at(i).as_str().unwrap()).unwrap();
        deposits_core::SignedLedgerUpdate::tlv_decode(&bytes).unwrap().chain_hash()
    };
    let say = |txid: &str, tag: Option<&str>, updates: Vec<serde_json::Value>, at: u64| {
        let body = serde_json::json!({"challenged_ledger_id": l, "txid": txid, "updates": updates});
        let mut e = EventBuilder::new(Kind::Custom(9112), body.to_string())
            .tag(Tag::parse(["l", l]).unwrap())
            .custom_created_at(at.into());
        if let Some(t) = tag {
            e = e.tag(Tag::parse(["x", t]).unwrap());
        }
        e.sign_with_keys(&signer).unwrap()
    };
    for c in v["cases"].as_array().unwrap() {
        let mut held: Vec<Event> = (c["answers"].as_array().unwrap().iter())
            .map(|a| {
                let updates = a["updates"].as_array().unwrap().iter().map(at).collect();
                say(a["txid"].as_str().unwrap(), a["tag"].as_str(), updates, a["at"].as_u64().unwrap())
            })
            .collect();
        for i in 0..c["others"].as_u64().unwrap() {
            let t = format!("{:064x}", i + 1);
            held.push(say(&t, Some(&t), vec![], 5_000 + i));
        }
        let mut net = TestNet::new(100).await;
        net.relay = super::test_net::spawn_relay_with(held).await;
        let m = net.node(10).await;
        let seats = [signer.public_key().to_bytes()];
        let got = m.node.nostr.fetch_challenge_answers(l, &seats, Some(spend)).await.unwrap();
        m.node.keep_challenge_answers(l, &got, &seats);
        let mut found: Vec<_> =
            m.node.handler.spend_answers_for(l).iter().map(|u| u.chain_hash()).collect();
        let mut want: Vec<_> = c["found"].as_array().unwrap().iter().map(hash).collect();
        found.sort();
        want.sort();
        assert_eq!(found, want, "{}", c["name"]);
    }
}

/// A stranger can publish an honest signer's own old updates as answers. They are the stranger's:
/// what the signer published stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_cannot_push_out_an_answer_with_the_signers_own_updates() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let net = TestNet::new(100).await;
    let (me, m) = (net.node(10).await.kp, net.node(11).await);
    let mut c = Chain::open(&me, "bcrt1qanswers", 0, 0);
    for _ in 0..600 {
        c.push(&me, deposits_core::messages::LedgerOperation::LedgerClose, 100, &[]);
    }
    m.hold(&c);
    let id = hex::encode(c.id);
    let b64 = |u: &deposits_core::SignedLedgerUpdate| STANDARD.encode(u.tlv_encode());
    let says = |by: [u8; 32], updates: Vec<String>| {
        let by = nostr_sdk::PublicKey::from_slice(&by).unwrap();
        (by, serde_json::json!({"updates": updates}))
    };
    let honest = me.x_only_public_key().0.serialize();
    let stranger = Keys::generate().public_key().to_bytes();
    let answers = [
        says(honest, vec![b64(&c.updates[1])]),
        says(stranger, c.updates[2..].iter().map(b64).collect()),
    ];
    m.node.keep_challenge_answers(&id, &answers, &m.node.parties_held(&id));
    let kept = m.node.handler.spend_answers_for(&id);
    assert!(kept.iter().any(|u| u.chain_hash() == c.updates[1].chain_hash()), "{}", kept.len());
}

/// A stranger's large updates hide neither the operator's next one, which says that we are behind
/// and its quorum has not lapsed, nor a member's DisputeEnter, without which it is reported for
/// sitting idle. Where the relay cannot say, we do not know.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_makes_no_member_lapsed_or_idle() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvEncode;
    let mut net = TestNet::new(100).await;
    let (me, member) = (net.node(10).await.kp, net.node(12).await.kp);
    let mut c = Chain::open(&me, "bcrt1qlapse", 0, 0);
    c.push(&me, LedgerOperation::LedgerClose, 100, &[]);
    c.push(
        &member,
        LedgerOperation::DisputeEnter {
            last_valid_sequence: 0,
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof: None,
            reason: "quorum_expired".into(),
            fraud_proof_hash: None,
        },
        100,
        &[],
    );
    let id = hex::encode(c.id);
    let stranger = Keys::generate();
    let event = |by: &Keys, n: u64, t: &str, at: u64, content: String| {
        EventBuilder::new(Kind::Custom(9100), content)
            .tag(Tag::parse(["d", &id[..16]]).unwrap())
            .tag(Tag::parse(["n", &n.to_string()]).unwrap())
            .tag(Tag::parse(["t", t]).unwrap())
            .custom_created_at(at.into())
            .sign_with_keys(by)
            .unwrap()
    };
    let mut held = Vec::new();
    for i in 0..32 {
        held.push(event(&stranger, 1 + i % 2, "54", 5_000 + i, "x".repeat(LARGE)));
    }
    held.push(event(&stranger, 1, "1", 1_000, STANDARD.encode(c.updates[1].tlv_encode())));
    // the member's own, under its key; and one that heaps its own on top
    let key = |k: &bitcoin::secp256k1::Keypair| Keys::new(k.secret_key().into());
    held.push(event(&key(&member), 2, "54", 1_001, STANDARD.encode(c.updates[2].tlv_encode())));
    let idle = Keys::generate();
    for i in 0..32 {
        held.push(event(&idle, 2, "57", 6_000 + i, format!("{i}{}", "x".repeat(LARGE))));
    }
    net.relay = spawn_slow_relay(held, RATE).await;
    let m = net.node(11).await;
    let mut behind = None;
    for _ in 0..12 {
        behind = m.node.behind_operator(&id, &me.public_key(), 0).await;
        if behind.is_some() {
            break;
        }
    }
    assert_eq!(behind, Some(true), "the operator's next update");
    let of = |k: nostr_sdk::PublicKey| [k.to_bytes()];
    let nostr = &m.node.nostr;
    let acts = nostr.fetch_dispute_acts(&id, &of(key(&member).public_key()), &[]).await.unwrap();
    assert!(acts.iter().any(|u| u.operator_id == member.public_key()), "the member acted");
    // it holds off no verdict on itself
    nostr.fetch_dispute_acts(&id, &of(idle.public_key()), &[]).await.unwrap();
    m.node.nostr.fetch_client().disconnect().await.unwrap();
    assert_eq!(m.node.behind_operator(&id, &me.public_key(), 0).await, None);
    assert!(nostr.fetch_dispute_acts(&id, &of(idle.public_key()), &[]).await.is_err());
}

/// A judge that was away when the accused entered the dispute asks the relays before it convicts it of
/// sitting it out; while they cannot say, it has no verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_is_convicted_of_idleness_on_what_one_judge_heard() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../deposits-core/tests/vectors/dereliction.json"
    ))
    .unwrap();
    let updates = |x: &serde_json::Value| -> Vec<SignedLedgerUpdate> {
        (x.as_array().unwrap().iter())
            .map(|u| SignedLedgerUpdate::tlv_decode(&hex::decode(u.as_str().unwrap()).unwrap()))
            .map(Result::unwrap)
            .collect()
    };
    let name = "rebutted: the accused disputed within its window";
    let case = v["cases"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();
    let proof: deposits_core::fraud::FraudProof =
        serde_json::from_value(case["proof"].clone()).unwrap();
    let all = updates(&v["defrauded_updates"]);
    let chain = |mut updates: Vec<SignedLedgerUpdate>| {
        let opener = updates.iter().find(|u| u.sequence_number == 0).unwrap().operator_id;
        updates.retain(|u| u.operator_id == opener);
        updates.sort_by_key(|u| u.sequence_number);
        updates.dedup_by_key(|u| u.sequence_number);
        Chain { id: updates[0].ledger_id, opener, reserves: String::new(), updates }
    };
    let stranger = Keys::generate();
    let held = (all.iter().enumerate())
        .map(|(i, u)| {
            let l = hex::encode(u.ledger_id);
            let op = deposits_core::messages::LedgerOperation::tlv_decode(&u.message).unwrap();
            EventBuilder::new(Kind::Custom(9100), STANDARD.encode(u.tlv_encode()))
                .tag(Tag::parse(["d", &l[..16]]).unwrap())
                .tag(Tag::parse(["n", &u.sequence_number.to_string()]).unwrap())
                .tag(Tag::parse(["t", &op.discriminant().to_string()]).unwrap())
                .custom_created_at((1_000 + i as u64).into())
                .sign_with_keys(&stranger)
                .unwrap()
        })
        .collect();
    let mut net = TestNet::new(1100).await;
    net.relay = super::test_net::spawn_relay_with(held).await;
    let m = net.node(10).await;
    m.hold(&chain(all));
    m.hold(&chain(updates(&case["member_ledger"])));
    let broadcast = deposits_core::fraud::FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof,
    };
    let no = m.node.verify_fraud_grounds(&broadcast, u64::MAX).await.unwrap_err();
    assert!(no.contains("disputed") || no.contains("acted"), "{no}");
    m.node.nostr.fetch_client().disconnect().await.unwrap();
    let no = m.node.verify_fraud_grounds(&broadcast, u64::MAX).await.unwrap_err();
    assert!(deposits_core::fraud::is_no_verdict(&no), "{no}");
}

/// What we signed at a sequence is found below what a stranger published there, by the node and by
/// the recovery commands, and neither signs when it cannot tell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_we_signed_is_found_below_a_flood_or_nothing_is_signed() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let mut net = TestNet::new(100).await;
    let me = net.node(10).await.kp;
    let mut c = Chain::open(&me, "bcrt1qsignonce", 0, 0);
    c.push(&me, deposits_core::messages::LedgerOperation::LedgerClose, 100, &[]);
    let ours = c.updates[1].clone();
    let l = hex::encode(c.id);
    let stranger = Keys::generate();
    let mut held: Vec<_> = (0..40)
        .map(|i| dated(&stranger, 9100, &l, 1, 5_000 + i, "x".repeat(LARGE)))
        .collect();
    held.push(dated(&stranger, 9100, &l, 1, 1_000, STANDARD.encode(ours.tlv_encode())));
    net.relay = spawn_slow_relay(held, RATE).await;
    let m = net.node(11).await;
    let found = m.node.nostr.fetch_ledger_updates_at_seq(&l, 1).await.unwrap();
    assert_eq!(found, [ours.clone()]);

    let mut draft = ours.clone();
    draft.block_height += 1;
    let client = nostr_sdk::Client::new(Keys::generate());
    client.add_relay(&net.relay).await.unwrap();
    client.connect().await;
    let guard = crate::node_cli::recovery::not_signed_on_relay;
    let no = guard(&client, &l, &draft).await.unwrap_err();
    assert!(no.contains("we already signed seq 1"), "{no}");
    // elsewhere we may
    draft.sequence_number = 2;
    draft.previous_hash = [9; 32];
    guard(&client, &l, &draft).await.unwrap();
    // no relay to ask
    client.disconnect().await.unwrap();
    let no = guard(&client, &l, &draft).await.unwrap_err();
    assert!(no.contains("cannot tell"), "{no}");
    m.node.nostr.fetch_client().disconnect().await.unwrap();
    assert!(m.node.nostr.fetch_ledger_updates_at_seq(&l, 1).await.is_err());
}

/// The bounds are said when they end a read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bounded_read_says_so() {
    let (l, who) = ("ab".repeat(32), Keys::generate());
    let held = (0..40).map(|i| dated(&who, 9100, &l, 1, 5_000 + i, "x".into())).collect();
    let mut net = TestNet::new(100).await;
    net.relay = super::test_net::spawn_relay_with(held).await;
    let m = net.node(10).await;
    let f = Filter::new().kind(Kind::Custom(9100));
    let read = |n, bytes| crate::nostr::read_whole(m.node.nostr.fetch_client(), &f, n, bytes);
    let all = read(5_000, 1 << 20).await.unwrap();
    assert!(all.finished && all.events.len() == 40);
    assert!(!read(10, 1 << 20).await.unwrap().finished);
    assert!(!read(5_000, 10).await.unwrap().finished);
    // a bound, and a relay's cap, inside one crowded second
    let held = (0..700).map(|i| dated(&who, 9100, &l, i, 5_000, "x".into())).collect();
    net.relay = spawn_slow_relay(held, 50_000_000).await;
    let m = net.node(11).await;
    for n in [10, 300, 5_000] {
        let got = crate::nostr::read_whole(m.node.nostr.fetch_client(), &f, n, 1 << 20);
        let got = tokio::time::timeout(std::time::Duration::from_secs(30), got).await;
        let got = got.expect("it ends").unwrap();
        assert!(!got.finished && got.events.len() >= n.min(500), "{} of {n}", got.events.len());
    }
}

/// A node's own updates are published under its operator key, whatever signer holds it, and its live
/// forks again at a start: a member's are asked for by that key, and those an older build published
/// are under its messaging key. Another's, passed on, says nothing by who sent it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn our_own_updates_are_published_under_our_operator_key() {
    use deposits_core::messages::LedgerOperation;
    let net = TestNet::new(100).await;
    let (n, other) = (net.node(10).await, net.node(12).await.kp);
    let mut c = Chain::open(&n.kp, "bcrt1qown", 0, 0);
    c.push(&n.kp, LedgerOperation::LedgerClose, 100, &[]);
    c.push(&other, LedgerOperation::LedgerClose, 100, &[]);
    let signer = deposits_signer_api::LocalSigner::new(n.kp.secret_key());
    let messaging = bitcoin::secp256k1::SecretKey::from_slice(&[0x5a; 32]).unwrap();
    let nostr = crate::nostr::NostrTransportBuilder::new(messaging)
        .relay(&net.relay)
        .build()
        .await
        .unwrap();
    nostr.set_signer(std::sync::Arc::new(signer));
    for u in &c.updates {
        nostr.broadcast_ledger_update(u).await.unwrap();
    }
    let own = Keys::new(n.kp.secret_key().into()).public_key();
    let got = |f: Filter| async {
        let wait = Some(std::time::Duration::from_secs(5));
        n.node.nostr.fetch_client().fetch_events(vec![f], wait).await.unwrap().len()
    };
    let all = Filter::new().kind(Kind::Custom(9100));
    for _ in 0..50 {
        if got(all.clone()).await == 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(got(all.clone()).await, 3);
    assert_eq!(got(all.clone().author(own)).await, 2, "ours, and not the other's");
    // Labelled by who signed it, on every path (DEP-03, A re-sent update is labelled): the other's,
    // passed on and sent again by the relay repair (publish_update_to), is re-sent; ours, and a
    // copy of ours whose operator key has the other parity, are not.
    let flipped = {
        let mut u = c.updates[1].clone();
        let (x, parity) = u.operator_id.x_only_public_key();
        u.operator_id = bitcoin::secp256k1::PublicKey::from_x_only_public_key(x, if parity == bitcoin::secp256k1::Parity::Even { bitcoin::secp256k1::Parity::Odd } else { bitcoin::secp256k1::Parity::Even });
        u
    };
    assert_ne!(flipped.operator_id, c.updates[1].operator_id);
    nostr.publish_update_to(&net.relay, &c.updates[2]).await.unwrap();
    nostr.publish_update_to(&net.relay, &flipped).await.unwrap();
    let wait = Some(std::time::Duration::from_secs(5));
    let events = n.node.nostr.fetch_client().fetch_events(vec![all.clone()], wait).await.unwrap();
    let label = |e: &Event| e.tags.iter().find(|t| t.as_slice()[0] == "t").map(|t| t.as_slice()[1].clone());
    let at = |seq: u64| -> Vec<(String, bool)> {
        let of = events.iter().filter(|e| e.tags.iter().any(|t| t.as_slice()[0] == "n" && t.as_slice()[1] == seq.to_string()));
        let mut l: Vec<_> = of.map(|e| (label(e).unwrap(), e.pubkey == own)).collect();
        l.sort();
        l
    };
    let close = LedgerOperation::LedgerClose.discriminant().to_string();
    assert_eq!(at(1), [(close.clone(), true), (close.clone(), true)], "ours, and its flipped copy, as ours");
    assert!(at(2).iter().all(|(t, _)| *t == format!("r{close}")), "the other's, passed on or healed: {:?}", at(2));
}

/// DEP-06 "A read cut short found nothing out": whom a judge asks for by name, its replica or the relay
/// telling it who sat on the ledger, and whether what anyone else publishes there leaves it an answer.
/// Shared with cl-deposits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answer_parties_vector() {
    use deposits_core::TlvDecode;
    let text = include_str!("../../tests/vectors/answer_parties.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let (l, spend) = (v["ledger"].as_str().unwrap(), v["spend"].as_str().unwrap());
    let updates: Vec<deposits_core::SignedLedgerUpdate> = (v["updates"].as_array().unwrap().iter())
        .map(|u| hex::decode(u.as_str().unwrap()).unwrap())
        .map(|b| deposits_core::SignedLedgerUpdate::tlv_decode(&b).unwrap())
        .collect();
    let member = Keys::parse(v["member_secret"].as_str().unwrap()).unwrap();
    let stranger = Keys::generate();
    for c in v["cases"].as_array().unwrap() {
        let n = |k: &str| c[k].as_u64().unwrap() as usize;
        let say = |by: &Keys, at: usize| {
            let body = serde_json::json!({"challenged_ledger_id": l, "txid": spend, "updates": [], "at": at});
            let e = EventBuilder::new(Kind::Custom(9112), body.to_string())
                .tag(Tag::parse(["d", &l[..16]]).unwrap())
                .tag(Tag::parse(["l", l]).unwrap())
                .tag(Tag::parse(["x", spend]).unwrap())
                .custom_created_at((at as u64).into());
            e.sign_with_keys(by).unwrap()
        };
        let mut held = vec![say(&member, 1_000)];
        held.extend((0..n("strangers")).map(|i| say(&stranger, 5_000 + i)));
        let mut net = TestNet::new(1_010).await;
        net.relay = super::test_net::spawn_relay_with(held).await;
        let m = net.node(77).await;
        if n("held") > 0 {
            m.hold(&Chain {
                id: updates[0].ledger_id,
                opener: updates[0].operator_id,
                reserves: String::new(),
                updates: updates[..n("held")].to_vec(),
            });
        }
        let parties = m.node.parties_known(l, &updates[..n("read")]);
        let mut named: Vec<String> = parties.iter().map(hex::encode).collect();
        named.sort();
        let want: Vec<String> = serde_json::from_value(c["parties"].clone()).unwrap();
        assert_eq!(named, want, "{}", c["name"]);
        let got = m.node.nostr.fetch_challenge_answers(l, &parties, Some(spend)).await;
        assert_eq!(got.is_ok(), c["finished"].as_bool().unwrap(), "{}", c["name"]);
        if let Ok(got) = got {
            assert!(got.iter().any(|(by, _)| *by == member.public_key()), "{}", c["name"]);
        }
    }
}

/// A ledger closed by `me`, one `DisputeEnter` of `member` on it, and another ledger of the same id
/// with `n` entries of `other`'s: what a member re-sends in a long dispute (the arms exchange).
fn entered_and_others(
    me: &bitcoin::secp256k1::Keypair,
    member: &bitcoin::secp256k1::Keypair,
    other: &bitcoin::secp256k1::Keypair,
    n: usize,
) -> (Chain, Chain) {
    use deposits_core::messages::LedgerOperation;
    let enter = || LedgerOperation::DisputeEnter {
        last_valid_sequence: 0,
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof: None,
        reason: "quorum_expired".into(),
        fraud_proof_hash: None,
    };
    let mut c = Chain::open(me, "bcrt1qlapse", 0, 0);
    c.push(me, LedgerOperation::LedgerClose, 100, &[]);
    c.push(member, enter(), 100, &[]);
    let mut theirs = Chain::open(me, "bcrt1qlapse", 0, 0);
    theirs.push(me, LedgerOperation::LedgerClose, 100, &[]);
    for _ in 0..n {
        theirs.push(other, enter(), 100, &[]);
    }
    (c, theirs)
}

/// Review 2026-12-22 (`review_re_sent_arms_hide_the_senders_own_entry`): what a member re-sends of
/// another's under its own key (the arms exchange) was tagged as its own acts, and a judge that asks
/// for a member's newest 64 found only the re-sent: "102 acts, 0 the member's own". A re-sent update
/// is labelled apart (DEP-03 §"When builder and voter hold different arms"), and a read by author is of
/// that author's own acts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn re_sent_arms_hide_no_senders_own_entry() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let mut net = TestNet::new(100).await;
    let (me, other) = (net.node(10).await.kp, net.node(13).await.kp);
    net.relay = spawn_slow_relay(Vec::new(), RATE).await;
    let member = net.node(12).await;
    let (c, theirs) = entered_and_others(&me, &member.kp, &other, 300);
    let id = hex::encode(c.id);
    assert_eq!(id, hex::encode(theirs.id), "one ledger");
    // a stranger's 500 small events under the tag, newer than any of the dispute's
    let stranger = Keys::generate();
    let junk: Vec<Event> = (0..500u64)
        .map(|i| {
            EventBuilder::new(Kind::Custom(9100), format!("{i}"))
                .tag(Tag::parse(["d", &id[..16]]).unwrap())
                .tag(Tag::parse(["t", "54"]).unwrap())
                .custom_created_at((3_000 + i).into())
                .sign_with_keys(&stranger)
                .unwrap()
        })
        .collect();
    let close = EventBuilder::new(Kind::Custom(9100), STANDARD.encode(c.updates[1].tlv_encode()))
        .tag(Tag::parse(["d", &id[..16]]).unwrap())
        .tag(Tag::parse(["n", "1"]).unwrap())
        .tag(Tag::parse(["t", "1"]).unwrap())
        .custom_created_at(1_000u64.into())
        .sign_with_keys(&Keys::new(me.secret_key().into()))
        .unwrap();
    super::test_net::give(&net.relay, vec![close]);
    super::test_net::give(&net.relay, junk);
    // the member's own entry, then the 300 of another's it re-sends, as the exchange sends them
    member.node.nostr.broadcast_ledger_update_at(&c.updates[2], Some(1_001)).await.unwrap();
    for u in &theirs.updates[2..] {
        member.node.nostr.broadcast_update_of_another(u).await.unwrap();
    }
    let k = Keys::new(member.kp.secret_key().into()).public_key();
    let reader = net.node(11).await;
    let mut held = 0;
    for _ in 0..50 {
        held = reader.node.nostr.client().fetch_events(vec![Filter::new().author(k)], Some(std::time::Duration::from_secs(5))).await.unwrap().len();
        if held > 300 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(held, 301, "the relay holds the member's entry and its 300 re-sent");
    let acts = reader.node.nostr.fetch_dispute_acts(&id, &[k.to_bytes()], &[]).await;
    let acts = acts.expect("the member's own acts are read to their end");
    let own = acts.iter().filter(|u| u.operator_id == member.pk()).count();
    let others = acts.iter().filter(|u| u.operator_id == other.public_key()).count();
    assert_eq!(own, 1, "the member's own DisputeEnter is read: {own} of its own, {others} re-sent");
}

/// Another's updates under a member's key with the plain label (an operator republishing its chain
/// publishes those) are read past, and none counts as the member's: its entry below 600 is found.
/// Past COPIES_READ what it heaps there hides only its own: the judge answers without it. Beside it,
/// an honest member that armed in many rounds: each kind is read on its own, and its entry is found
/// below a hundred of its own arms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn others_updates_under_a_key_are_read_past_and_a_heap_hides_only_its_own() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvEncode;
    let mut net = TestNet::new(100).await;
    let (me, member, other) = (net.node(10).await.kp, net.node(12).await.kp, net.node(13).await.kp);
    let honest = net.node(14).await.kp;
    // more than a judge reads of it by name, and of everyone
    let (c, theirs) = entered_and_others(&me, &member, &other, 600);
    let id = hex::encode(c.id);
    let as_event = |by: &bitcoin::secp256k1::Keypair, u: &deposits_core::SignedLedgerUpdate, t: &str, at: u64| {
        EventBuilder::new(Kind::Custom(9100), STANDARD.encode(u.tlv_encode()))
            .tag(Tag::parse(["d", &id[..16]]).unwrap())
            .tag(Tag::parse(["n", &u.sequence_number.to_string()]).unwrap())
            .tag(Tag::parse(["t", t]).unwrap())
            .custom_created_at(at.into())
            .sign_with_keys(&Keys::new(by.secret_key().into()))
            .unwrap()
    };
    let entry = |u: &deposits_core::SignedLedgerUpdate| deposits_core::vault_spend::op_is(&u.message, 54);
    let mut held = vec![as_event(&me, &c.updates[1], "1", 1_000), as_event(&member, &c.updates[2], "54", 1_001)];
    held.extend(theirs.updates[2..].iter().enumerate().map(|(i, u)| as_event(&member, u, "54", 2_000 + i as u64)));
    // the honest one: its entry, then an arm in each of a hundred rounds, all its own
    let (h, _) = entered_and_others(&me, &honest, &other, 0);
    let mut h = h;
    let armed = |i: u32| LedgerOperation::DisputeArmed {
        armed_block: 100,
        commitment_hash: [7; 20],
        target_reserves: "bcrt1qhonest".into(),
        replacement_collateral: None,
        rearm_round: Some(i + 1),
    };
    for i in 0..100 {
        h.push(&honest, armed(i), 100, &[]);
    }
    assert_eq!(hex::encode(h.id), id, "one ledger");
    held.push(as_event(&honest, &h.updates[2], "54", 1_002));
    held.extend(h.updates[3..].iter().enumerate().map(|(i, u)| as_event(&honest, u, "57", 3_000 + i as u64)));
    net.relay = spawn_slow_relay(held, 10 * RATE).await;
    let reader = net.node(11).await;
    let k = |kp: &bitcoin::secp256k1::Keypair| Keys::new(kp.secret_key().into()).public_key().to_bytes();
    let acts = reader.node.nostr.fetch_dispute_acts(&id, &[k(&member)], &[]).await.expect("an answer");
    let own = |acts: &[deposits_core::SignedLedgerUpdate]| acts.iter().filter(|u| u.operator_id == member.public_key()).count();
    assert_eq!(own(&acts), 1, "its entry, read past 600 of another's under its key");
    // 2,100 more: past what a judge reads, at its own loss
    let (_, more) = entered_and_others(&me, &member, &other, 2_100);
    let more: Vec<Event> = more.updates[2..].iter().enumerate().map(|(i, u)| as_event(&member, u, "54", 9_000 + i as u64)).collect();
    super::test_net::give(&net.relay, more);
    let acts = reader.node.nostr.fetch_dispute_acts(&id, &[k(&member)], &[]).await.expect("an answer");
    assert_eq!(own(&acts), 0, "its heap hid its own entry, and only its own");
    let acts = reader.node.nostr.fetch_dispute_acts(&id, &[k(&honest)], &[]).await.expect("an answer");
    assert!(acts.iter().any(|u| u.operator_id == honest.public_key() && entry(u)), "the honest member's entry, below its hundred arms");
}

/// The reviewer's break of member-fill (2026-12-23): a member's entry is not on the relay under its
/// own key; another seated key filled it, labelled re-sent (r54). Behind a stranger's junk
/// events labelled r54 the read of everyone's did not reach it, and the read said it had finished:
/// the member "did not act". Each filler is read by name now. A hostile filler that heaps junk under
/// its own key over its fill leaves no answer, never an absence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_filled_act_is_read_by_name_behind_a_strangers_flood() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let mut net = TestNet::new(100).await;
    let (me, member, filler) = (net.node(10).await.kp, net.node(12).await.kp, net.node(13).await.kp);
    let (c, _) = entered_and_others(&me, &member, &filler, 0);
    let id = hex::encode(c.id);
    let ev = |by: &Keys, content: String, n: &str, t: &str, at: u64| {
        EventBuilder::new(Kind::Custom(9100), content)
            .tag(Tag::parse(["d", &id[..16]]).unwrap())
            .tag(Tag::parse(["n", n]).unwrap())
            .tag(Tag::parse(["t", t]).unwrap())
            .custom_created_at(at.into())
            .sign_with_keys(by)
            .unwrap()
    };
    let keys = |kp: &bitcoin::secp256k1::Keypair| Keys::new(kp.secret_key().into());
    let entry = c.updates[2].clone();
    assert!(deposits_core::vault_spend::op_is(&entry.message, 54));
    // the ledger, and the member's entry only as the filler's copy
    let mut held = vec![
        ev(&keys(&me), STANDARD.encode(c.updates[1].tlv_encode()), "1", "1", 1_000),
        ev(&keys(&filler), STANDARD.encode(entry.tlv_encode()), "2", "r54", 1_001),
    ];
    let stranger = Keys::generate();
    // more than the 500 the read of everyone's asks for (cl asks for 400)
    held.extend((0..600u64).map(|i| ev(&stranger, format!("junk {i}"), "2", "r54", 5_000 + i)));
    net.relay = spawn_slow_relay(held, 10 * RATE).await;
    let reader = net.node(11).await;
    let k = |kp: &bitcoin::secp256k1::Keypair| keys(kp).public_key().to_bytes();
    let found = |acts: &[deposits_core::SignedLedgerUpdate]| acts.iter().any(|u| u.chain_hash() == entry.chain_hash());
    // nobody named: the everyone-read is best effort, and here it did not reach the fill
    let acts = reader.node.nostr.fetch_dispute_acts(&id, &[k(&member)], &[]).await.expect("an answer");
    assert!(!found(&acts), "behind 600 junk the read of everyone's does not reach the fill");
    // the filler named, as the ledger's parties name it: the fill is read
    let acts = reader.node.nostr.fetch_dispute_acts(&id, &[k(&member)], &[k(&filler)]).await.expect("an answer");
    assert!(found(&acts), "the filler read by name: the member's entry is found");
    // the filler, hostile, heaps 600 junk under its own key over its fill: no answer
    let heap: Vec<Event> = (0..600u64).map(|i| ev(&keys(&filler), format!("heap {i}"), "2", "r54", 9_000 + i)).collect();
    super::test_net::give(&net.relay, heap);
    let acts = reader.node.nostr.fetch_dispute_acts(&id, &[k(&member)], &[k(&filler)]).await;
    assert!(acts.is_err(), "a filler's full read is no answer, never an absence: {:?}", acts.map(|a| found(&a)));
}

/// A member's lottery reveal behind a stranger's 600 newer events of the reveal kind under the
/// ledger's tag, on a relay that answers 500 at most: one capped answer left the reveal unread, and
/// an unread reveal counts against its member (review 2026-12-23). Read page by page now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reveal_is_read_behind_a_strangers_flood() {
    let mut net = TestNet::new(100).await;
    let member = net.node(12).await;
    let id = hex::encode([0x5au8; 32]);
    let stranger = Keys::generate();
    let junk: Vec<Event> = (0..600u64)
        .map(|i| {
            EventBuilder::new(Kind::Custom(crate::nostr::KIND_CUSTODY_LOTTERY_REVEAL), format!("{{\"junk\":{i}}}"))
                .tag(Tag::parse(["d", &id[..16]]).unwrap())
                .custom_created_at((4_000_000_000 + i).into())
                .sign_with_keys(&stranger)
                .unwrap()
        })
        .collect();
    net.relay = super::test_net::spawn_relay_with(junk).await;
    super::test_net::cap(&net.relay, 500);
    let publisher = net.node(13).await;
    let preimage = [9u8; 20];
    publisher.node.nostr.publish_custody_lottery_reveal(&id, &preimage, &member.kp).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let reader = net.node(11).await;
    let reveals = reader.node.nostr.fetch_custody_lottery_reveals(&id).await.expect("best effort, never Err");
    assert!(reveals.iter().any(|r| r.preimage_hex == hex::encode(preimage)), "the member's reveal, behind 600 newer");
}

/// 600 of a stranger's events of the reveal kind under the ledger's tags, all dated into one second.
fn one_second_of_junk(id: &str) -> Vec<Event> {
    one_second_of_junk_by(id, &Keys::generate())
}

fn one_second_of_junk_by(id: &str, stranger: &Keys) -> Vec<Event> {
    let junk = (0..600u64).map(|i| {
        EventBuilder::new(Kind::Custom(crate::nostr::KIND_CUSTODY_LOTTERY_REVEAL), format!("{{\"junk\":{i}}}"))
            .tag(Tag::parse(["d", &id[..16]]).unwrap())
            .tag(Tag::parse(["l", id]).unwrap())
            .custom_created_at(4_000_000_000u64.into())
            .sign_with_keys(stranger)
            .unwrap()
    });
    junk.collect()
}

fn nostr_key(n: &super::test_net::TestNode) -> nostr_sdk::PublicKey {
    nostr_sdk::PublicKey::from_slice(&n.kp.x_only_public_key().0.serialize()).unwrap()
}

/// `n`'s reveal of `preimage` as an event under `n`'s own key (as cl-deposits publishes its), with
/// `tags` of the ledger.
fn reveal_under_own_key(n: &super::test_net::TestNode, id: &str, preimage: &[u8], tags: &[&str]) -> Event {
    let content = serde_json::json!({
        "member_pubkey": hex::encode(n.kp.public_key().serialize()), "ledger_id": id,
        "preimage_hex": hex::encode(preimage), "signature": hex::encode([0u8; 64]), "event_id": "", "timestamp": 0,
    });
    let keys = Keys::new(nostr_sdk::SecretKey::from_slice(&n.kp.secret_bytes()).unwrap());
    let mut b = EventBuilder::new(Kind::Custom(crate::nostr::KIND_CUSTODY_LOTTERY_REVEAL), content.to_string());
    for t in tags {
        b = b.tag(Tag::parse([*t, if *t == "d" { &id[..16] } else { id }]).unwrap());
    }
    let e = b.sign_with_keys(&keys).unwrap();
    assert_eq!(e.pubkey, nostr_key(n));
    e
}

/// The reviewer's break (2026-12-23): a relay that gives 500, a stranger's 600 events of the reveal
/// kind under the ledger's tags all dated into ONE second. A relay's pages are by time and no page
/// gets past such a second: the read of everyone's cannot say it saw everything, for as long as the
/// relay keeps the events, and taken for "no answer" that left the lottery without one for good.
/// A disputant whose reveal is under its own key is read by name: the burst costs it nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_second_of_a_strangers_events_does_not_hold_the_reveals() {
    let mut net = TestNet::new(100).await;
    let id = hex::encode([0x5bu8; 32]);
    let (member, other) = (net.node(12).await, net.node(14).await);
    let preimage = [9u8; 20];
    let mut events = one_second_of_junk(&id);
    events.push(reveal_under_own_key(&member, &id, &preimage, &["d", "l"]));
    net.relay = super::test_net::spawn_relay_with(events).await;
    super::test_net::cap(&net.relay, 500);
    let reader = net.node(11).await;
    let has = |r: &[crate::nostr::CustodyLotteryReveal], p: &[u8]| r.iter().any(|r| r.preimage_hex == hex::encode(p));
    // nobody named: best effort, never Err, and it says it did not reach the end
    let (unnamed, finished) = reader.node.nostr.read_custody_lottery_reveals(&id, &[]).await;
    println!("REVEALS nobody named: has {} finished {finished}", has(&unnamed, &preimage));
    assert!(!finished, "600 in one second on a relay that gives 500: everyone's read does not reach the end");
    assert!(reader.node.nostr.fetch_custody_lottery_reveals(&id).await.is_ok(), "best effort is never Err");
    // the disputant named: its reveal is in hand, and the burst holds nothing
    let (named, finished) = reader.node.nostr.read_custody_lottery_reveals(&id, &[nostr_key(&member)]).await;
    println!("REVEALS the disputant named: has {} finished {finished}", has(&named, &preimage));
    assert!(has(&named, &preimage) && finished, "the member's reveal is read by its name, whatever a stranger dated into one second");
    // a second disputant with no reveal under its key: behind the burst it is unheard, not "did not reveal"
    let (both, finished) = reader.node.nostr.read_custody_lottery_reveals(&id, &[nostr_key(&member), nostr_key(&other)]).await;
    println!("REVEALS a second disputant with none under its key: has {} finished {finished}", has(&both, &preimage));
    assert!(has(&both, &preimage) && !finished, "one whose reveal is not in hand, behind a read that did not reach the end, is unheard");
    // A deposits-rust node publishes its reveal under its messaging key, which no record binds: no
    // read by its name finds it. It is read with everyone's, and whether that armer revealed is told
    // by its commitment (`revealed_lottery_preimages`), not by this `finished`.
    let theirs = [4u8; 20];
    let rust = net.node(15).await; // (made now: it publishes to the relay with the burst)
    rust.node.nostr.publish_custody_lottery_reveal(&id, &theirs, &rust.kp).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let (both, finished) = reader.node.nostr.read_custody_lottery_reveals(&id, &[nostr_key(&member), nostr_key(&rust)]).await;
    println!("REVEALS the second published as deposits-rust does: has {} finished {finished}", has(&both, &theirs));
    assert!(has(&both, &theirs), "read with everyone's");
    assert!(!finished, "not under its own key: by name it is not in hand");
}

/// A reveal that carries only the `d` tag (cl-deposits' carry only `l`): its disputant's read by
/// name asks under both tags.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reveal_tagged_d_alone_is_read_by_its_disputants_name() {
    let mut net = TestNet::new(100).await;
    let id = hex::encode([0x5cu8; 32]);
    let member = net.node(12).await;
    let preimage = [7u8; 20];
    for tag in ["d", "l"] {
        let mut events = one_second_of_junk(&id);
        events.push(reveal_under_own_key(&member, &id, &preimage, &[tag]));
        net.relay = super::test_net::spawn_relay_with(events).await;
        super::test_net::cap(&net.relay, 500);
        let reader = net.node(11).await;
        let (reveals, finished) = reader.node.nostr.read_custody_lottery_reveals(&id, &[nostr_key(&member)]).await;
        let has = reveals.iter().any(|r| r.preimage_hex == hex::encode(preimage));
        println!("REVEALS tagged {tag} alone: has {has} finished {finished}");
        assert!(has && finished, "a reveal tagged {tag} alone, by a disputant, is read by its name");
    }
}

/// The burst, and one disputant's read by name cut (the relay does not answer it): that disputant
/// is unheard, whatever came of everyone's read; the other's reveal is in hand all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_read_by_name_is_no_answer_for_that_disputant() {
    let mut net = TestNet::new(100).await;
    let id = hex::encode([0x5du8; 32]);
    let (heard, cut) = (net.node(12).await, net.node(14).await);
    let preimage = [5u8; 20];
    let mut events = one_second_of_junk(&id);
    events.push(reveal_under_own_key(&heard, &id, &preimage, &["d", "l"]));
    events.push(reveal_under_own_key(&cut, &id, &[6u8; 20], &["d", "l"]));
    static CUT: std::sync::OnceLock<nostr_sdk::PublicKey> = std::sync::OnceLock::new();
    CUT.set(nostr_key(&cut)).ok();
    // the relay answers everything but a request for the one disputant's own
    let (relay, _) = super::test_net::spawn_relay_that(events, |_, filters| {
        !filters.iter().any(|f| f.authors.as_ref().is_some_and(|a| a.contains(CUT.get().unwrap())))
    })
    .await;
    net.relay = relay;
    super::test_net::cap(&net.relay, 500);
    let reader = net.node(11).await;
    let (reveals, finished) = reader.node.nostr.read_custody_lottery_reveals(&id, &[nostr_key(&heard), nostr_key(&cut)]).await;
    let has = reveals.iter().any(|r| r.preimage_hex == hex::encode(preimage));
    println!("REVEALS one read by name cut: the other's in hand {has}, finished {finished}");
    assert!(has, "the other disputant's reveal is in hand");
    assert!(!finished, "a disputant whose read by name was cut is unheard, never 'did not reveal'");
    // alone and answered, the same reader finishes
    let (_, alone) = reader.node.nostr.read_custody_lottery_reveals(&id, &[nostr_key(&heard)]).await;
    assert!(alone);
}

/// How each read by name ended, the three ways, and what `armers_unheard` makes of them: behind a
/// stranger's second an armer whose read by name finished with nothing did not reveal (unheard
/// only by the exception for reveals under other keys); an armer's own heap is its own loss; a
/// read the relay did not answer is unheard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_armers_read_by_name_says_how_it_ended() {
    use crate::node::lottery_recovery::armers_unheard;
    use crate::nostr::NameRead;
    let mut net = TestNet::new(100).await;
    let id = hex::encode([0x5eu8; 32]);
    let (revealed, withheld, heaper, cut) = (net.node(12).await, net.node(14).await, net.node(15).await, net.node(16).await);
    let preimage = [8u8; 20];
    let mut events = one_second_of_junk(&id);
    events.push(reveal_under_own_key(&revealed, &id, &preimage, &["d", "l"]));
    let heapers = Keys::new(nostr_sdk::SecretKey::from_slice(&heaper.kp.secret_bytes()).unwrap());
    events.extend(one_second_of_junk_by(&id, &heapers));
    static CUT: std::sync::OnceLock<nostr_sdk::PublicKey> = std::sync::OnceLock::new();
    CUT.set(nostr_key(&cut)).ok();
    let (relay, _) = super::test_net::spawn_relay_that(events, |_, filters| {
        !filters.iter().any(|f| f.authors.as_ref().is_some_and(|a| a.contains(CUT.get().unwrap())))
    })
    .await;
    net.relay = relay;
    super::test_net::cap(&net.relay, 500);
    let reader = net.node(11).await;
    let named = [nostr_key(&revealed), nostr_key(&withheld), nostr_key(&heaper), nostr_key(&cut)];
    let read = reader.node.nostr.read_custody_lottery_reveals_by_name(&id, &named).await;
    let ends: Vec<NameRead> = read.by_name.iter().map(|(_, e)| *e).collect();
    println!("BY NAME revealed, withheld, own heap, unanswered: {ends:?}; everyone's whole {}", read.everyones_whole);
    assert_eq!(ends, [NameRead::Finished, NameRead::Finished, NameRead::Capped, NameRead::Cut]);
    assert!(!read.everyones_whole, "the stranger's second keeps everyone's read from its end");
    use bitcoin::hashes::{hash160, Hash as _};
    let c = |p: &[u8]| hash160::Hash::hash(p).to_byte_array();
    let in_hand: Vec<Vec<u8>> = read.reveals.iter().map(|r| hex::decode(&r.preimage_hex).unwrap()).collect();
    assert!(in_hand.contains(&preimage.to_vec()));
    let armers: Vec<_> = [c(&preimage), c(&[1u8; 20]), c(&[2u8; 20]), c(&[3u8; 20])].into_iter().zip(ends).collect();
    let by_name = armers_unheard(&armers, &in_hand, read.everyones_whole, false);
    let exception = armers_unheard(&armers, &in_hand, read.everyones_whole, true);
    println!("BY NAME unheard: {by_name} (reveals under other keys not read), {exception} (read: the exception)");
    assert_eq!(by_name, 1, "only the armer whose read the relay did not answer is unheard");
    assert_eq!(exception, 3, "while reveals under other keys are read, every armer with none in hand is");
}

/// The cap per author, each side of it, through a relay: a reveal under 63 later events of its
/// author's own is read by name and the read finishes; under 64 it is not read and the author is
/// capped: its own loss. The same number in cl-deposits (gate hidden-reveal; reveals_read.json).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_armers_reveal_is_read_among_its_newest_64_and_not_below() {
    use crate::nostr::NameRead;
    let mut net = TestNet::new(100).await;
    let id = hex::encode([0x5fu8; 32]);
    let armer = net.node(12).await;
    let keys = Keys::new(nostr_sdk::SecretKey::from_slice(&armer.kp.secret_bytes()).unwrap());
    let preimage = [3u8; 20];
    for (later, want_read, want_end) in [(63u64, true, NameRead::Finished), (64, false, NameRead::Capped)] {
        // a stranger's second beside the reveal; the armer's own are later
        let mut events = one_second_of_junk(&id);
        let reveal = {
            let e = reveal_under_own_key(&armer, &id, &preimage, &["d", "l"]);
            EventBuilder::new(e.kind, e.content.clone())
                .tags(e.tags.clone())
                .custom_created_at(4_000_000_000u64.into())
                .sign_with_keys(&keys)
                .unwrap()
        };
        events.push(reveal);
        events.extend((0..later).map(|i| {
            EventBuilder::new(Kind::Custom(crate::nostr::KIND_CUSTODY_LOTTERY_REVEAL), format!("{{\"own\":{i}}}"))
                .tag(Tag::parse(["d", &id[..16]]).unwrap())
                .tag(Tag::parse(["l", &id]).unwrap())
                .custom_created_at((4_000_000_001u64 + i).into())
                .sign_with_keys(&keys)
                .unwrap()
        }));
        // the relay answers only what is asked by author: what is in hand here came by name
        let (relay, _) =
            super::test_net::spawn_relay_that(events, |_, filters| filters.iter().all(|f| f.authors.is_some())).await;
        net.relay = relay;
        super::test_net::cap(&net.relay, 500);
        let reader = net.node(11).await;
        let read = reader.node.nostr.read_custody_lottery_reveals_by_name(&id, &[nostr_key(&armer)]).await;
        let has = read.reveals.iter().any(|r| r.preimage_hex == hex::encode(preimage));
        println!("CAP {} events under its key: reveal read {has}, by name {:?}, everyone's whole {}", later + 1, read.by_name[0].1, read.everyones_whole);
        assert_eq!((has, read.by_name[0].1), (want_read, want_end));
    }
}

