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

