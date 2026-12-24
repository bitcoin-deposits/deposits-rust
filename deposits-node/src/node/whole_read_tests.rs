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
    let opened = c.updates[0].chain_hash();
    let mut behind = None;
    for _ in 0..12 {
        behind = m.node.operator_follows(&id, &me.public_key(), 0, opened).await;
        if behind.is_some() {
            break;
        }
    }
    assert_eq!(behind, Some(true), "the operator's next update");
    let of = |k: nostr_sdk::PublicKey| [k.to_bytes()];
    let nostr = &m.node.nostr;
    let acts = nostr.fetch_dispute_acts(&id, &of(key(&member).public_key())).await.unwrap();
    assert!(acts.iter().any(|u| u.operator_id == member.public_key()), "the member acted");
    // it holds off no verdict on itself
    nostr.fetch_dispute_acts(&id, &of(idle.public_key())).await.unwrap();
    m.node.nostr.fetch_client().disconnect().await.unwrap();
    assert_eq!(m.node.operator_follows(&id, &me.public_key(), 0, opened).await, None);
    assert!(nostr.fetch_dispute_acts(&id, &of(idle.public_key())).await.is_err());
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
    // no relay to ask. `disconnect` only asks the relay's task to stop: until it has, the relay
    // is connected and answers, and a read that finished then is an answer (it failed this way
    // once in a loaded run). Drops at every point of a read: `a_dropped_read_is_no_answer_...`.
    client.disconnect().await.unwrap();
    gone(&client).await;
    let no = guard(&client, &l, &draft).await.unwrap_err();
    assert!(no.contains("cannot tell"), "{no}");
    m.node.nostr.fetch_client().disconnect().await.unwrap();
    gone(m.node.nostr.fetch_client()).await;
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
    assert_eq!(got(all.author(own)).await, 2, "ours, and not the other's");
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

/// Until no relay of `client` is connected.
async fn gone(client: &nostr_sdk::Client) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while client.relays().await.values().any(|r| r.is_connected()) {
        assert!(std::time::Instant::now() < end, "still connected");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// How a scripted relay drops a read of what we signed.
#[derive(Clone, Copy, Debug)]
enum Drop {
    /// Closes as soon as it is connected, before a request comes.
    OnConnect,
    /// Takes the request, answers nothing, closes.
    AtRequest,
    /// Sends some of what it holds, closes.
    MidStream,
    /// Sends all it holds, closes before saying that was all.
    BeforeEose,
    /// Sends all it holds and never says that was all.
    NoEose,
    /// Drops nothing: sends all it holds, then EOSE.
    Never,
}

/// A relay that holds `held` (our signed update the oldest), answers every request on every
/// connection with all of it, newest first, whatever was asked, and drops each read as `how`.
async fn spawn_dropping_relay(held: Vec<Event>, how: Drop) -> String {
    use futures_util::{SinkExt, StreamExt};
    use nostr_sdk::{ClientMessage, JsonUtil, RelayMessage};
    use tokio_tungstenite::tungstenite::Message as Ws;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let held = std::sync::Arc::new(held);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let held = held.clone();
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                let (mut out, mut inp) = ws.split();
                if let Drop::OnConnect = how {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    let _ = out.close().await;
                    return;
                }
                while let Some(Ok(m)) = inp.next().await {
                    let Ws::Text(text) = m else { continue };
                    let Ok(ClientMessage::Req { subscription_id, filters }) =
                        ClientMessage::from_json(text.as_str())
                    else {
                        continue;
                    };
                    // What it holds of the filters, newest first, at most their limit (NIP-01): a
                    // relay that gave everything whatever was asked showed a reader that asks below
                    // a page something there.
                    let mut hits: Vec<&Event> =
                        held.iter().filter(|e| filters.iter().any(|f| f.match_event(e))).collect();
                    hits.sort_by_key(|e| (std::cmp::Reverse(e.created_at), e.id));
                    hits.truncate(filters.iter().filter_map(|f| f.limit).max().unwrap_or(usize::MAX));
                    let n = match how {
                        Drop::AtRequest => 0,
                        Drop::MidStream => hits.len() / 2,
                        _ => hits.len(),
                    };
                    for e in hits.into_iter().take(n) {
                        let m = RelayMessage::event(subscription_id.clone(), e.clone());
                        if out.send(Ws::Text(m.as_json().into())).await.is_err() {
                            return;
                        }
                    }
                    match how {
                        Drop::NoEose => continue,
                        Drop::Never => {
                            let m = RelayMessage::eose(subscription_id.clone());
                            if out.send(Ws::Text(m.as_json().into())).await.is_err() {
                                return;
                            }
                        }
                        _ => {
                            let _ = out.close().await;
                            return;
                        }
                    }
                }
            });
        }
    });
    url
}

/// A read the relay never finished is no answer, wherever the connection went: before the
/// request, after it, in the middle of the events, after the last and before EOSE, or never
/// EOSE. Each time the guard says it cannot tell, and does not let us sign.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_read_is_no_answer_wherever_it_drops() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let me = bitcoin::secp256k1::Keypair::new(
        &bitcoin::secp256k1::Secp256k1::new(),
        &mut bitcoin::secp256k1::rand::thread_rng(),
    );
    let mut c = Chain::open(&me, "bcrt1qsigndrop", 0, 0);
    c.push(&me, deposits_core::messages::LedgerOperation::LedgerClose, 100, &[]);
    let ours = c.updates[1].clone();
    let l = hex::encode(c.id);
    let stranger = Keys::generate();
    let mut held: Vec<_> =
        (0..6).map(|i| dated(&stranger, 9100, &l, 1, 5_000 - i, "x".repeat(100))).collect();
    held.push(dated(&stranger, 9100, &l, 1, 1_000, STANDARD.encode(ours.tlv_encode())));
    let mut draft = ours.clone();
    draft.block_height += 1;
    let guard = crate::node_cli::recovery::not_signed_on_relay;
    for how in [Drop::OnConnect, Drop::AtRequest, Drop::MidStream, Drop::BeforeEose, Drop::NoEose] {
        let url = spawn_dropping_relay(held.clone(), how).await;
        let client = nostr_sdk::Client::new(Keys::generate());
        client.add_relay(&url).await.unwrap();
        client.connect().await;
        let got = guard(&client, &l, &draft).await;
        let no = got.expect_err(&format!("{how:?}: the guard let us sign"));
        assert!(no.contains("cannot tell"), "{how:?}: {no}");
        let _ = client.disconnect().await;
    }
    // and one that finishes is an answer: we signed there
    let url = spawn_dropping_relay(held.clone(), Drop::Never).await;
    let client = nostr_sdk::Client::new(Keys::generate());
    client.add_relay(&url).await.unwrap();
    client.connect().await;
    let no = guard(&client, &l, &draft).await.unwrap_err();
    assert!(no.contains("we already signed seq 1"), "{no}");
}
