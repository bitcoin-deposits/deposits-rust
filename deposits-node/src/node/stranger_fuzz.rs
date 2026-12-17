//! Whatever a stranger can publish, a node reads it and goes on. Each case is one that did not
//! hold; `fuzz` looks for more (ignored: `FUZZ_SECS=600 FUZZ_SEED=1 cargo test ... -- --ignored`).

use super::reader_poison_tests::{open, tip};
use super::test_net::{Chain, TestNet, TestNode};
use super::verified_inbound_tests::{id, kp, member, publisher, until, OP};
use nostr_sdk::{Client, EventBuilder, Keys, Kind, Tag};

fn stranger() -> Keys {
    Keys::new(nostr_sdk::SecretKey::from_slice(&[99; 32]).unwrap())
}

async fn stranger_client(net: &TestNet) -> Client {
    // What a log line says is worked out only when the line is wanted, as a running node's is.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();
    let client = Client::new(stranger());
    client.add_relay(&net.relay).await.unwrap();
    client.connect().await;
    client
}

fn event(kind: u16, content: &str, tags: &[Vec<String>]) -> EventBuilder {
    let tags: Vec<Tag> = tags.iter().filter_map(|t| Tag::parse(t).ok()).collect();
    EventBuilder::new(Kind::Custom(kind), content).tags(tags)
}

fn xonly(m: &TestNode) -> String {
    hex::encode(m.pk().x_only_public_key().0.serialize())
}

/// The operator's next update reaches `m` live.
async fn still_follows(net: &TestNet, m: &TestNode, c: &mut Chain, seed: u8) -> bool {
    c.push(&kp(OP), open(seed), 100, &[&kp(11), &kp(12)]);
    let p = publisher(net).await;
    p.broadcast_ledger_update(c.updates.last().unwrap()).await.unwrap();
    let lid = id(c);
    until(15, || tip(m, &lid).as_ref() == c.updates.last()).await
}

/// Ids and keys in tags are cut to a prefix for lookups and logs: not through a character.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tag_of_any_letters_stops_nobody() {
    let net = TestNet::new(100).await;
    let (mut m, mut c) = member(&net, 3, 0).await;
    m.start().await;
    let client = stranger_client(&net).await;
    let t = |s: &[&str]| s.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let lid = id(&c);
    for odd in ["\u{20ac}".repeat(12), format!("{}\u{e9}{}", &lid[..15], &lid[16..]), "\u{1f600}".repeat(9)] {
        for kind in [9100, 9101, 9103, 9106, 9107, 9111, 9112, 20101, 20102] {
            let tags = [
                t(&["d", &odd]), t(&["l", &odd]), t(&["d", &lid[..16]]), t(&["l", &lid]),
                t(&["p", &xonly(&m)]), t(&["action", &odd]), t(&["e", &odd]), t(&["v", &odd]), t(&["va", &odd]),
            ];
            // addressed to us, and not: the two are sorted by different tags
            for tags in [&tags[..], &[&tags[..4], &tags[5..]].concat()] {
                let _ = client.send_event_builder(event(kind, "{}", tags)).await;
            }
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(still_follows(&net, &m, &mut c, 42).await);
}

/// A direct message declares how much follows: that much is not set aside before it is there,
/// and a batch in a batch is not followed down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_message_of_any_bytes_stops_nobody() {
    use deposits_core::messages::*;
    let net = TestNet::new(100).await;
    let (mut m, mut c) = member(&net, 3, 0).await;
    m.start().await;
    let client = stranger_client(&net).await;
    let mut bodies = Vec::new();
    for (kind, head) in [(SYNC_RESPONSE, 64), (SYNC_RESPONSE, 32), (LEDGER_UPDATE, 33), (LEDGER_UPDATE_RESPONSE, 33)] {
        let mut b = kind.to_be_bytes().to_vec();
        if head == 33 {
            b.extend_from_slice(&kp(99).public_key().serialize());
        } else {
            b.extend(vec![0u8; head]);
        }
        b.extend_from_slice(&[0xff; 4]);
        b.extend_from_slice(&[0xff; 200]);
        bodies.push(b);
    }
    let mut op = vec![60u8];
    for _ in 0..8_000 {
        let mut o = vec![90u8, 0, 1];
        o.extend_from_slice(&(op.len() as u32).to_be_bytes());
        o.extend_from_slice(&op);
        op = o;
    }
    let mut b = LEDGER_UPDATE.to_be_bytes().to_vec();
    b.extend_from_slice(&kp(99).public_key().serialize());
    b.extend_from_slice(&[0; 4]);
    b.extend_from_slice(&op);
    bodies.push(b);
    let to = nostr_sdk::PublicKey::from_hex(&xonly(&m)).unwrap();
    for b in bodies {
        let dm = nostr_sdk::nips::nip04::encrypt(stranger().secret_key(), &to, hex::encode(b)).unwrap();
        let tags = [vec!["p".to_string(), xonly(&m)]];
        client.send_event_builder(event(4, &dm, &tags)).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(still_follows(&net, &m, &mut c, 42).await);
}

/// Seeded, so a find can be run again.
struct Rng(u64);
impl Rng {
    fn n(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n.max(1)
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        let i = self.n(v.len());
        &v[i]
    }
}

const INTS: [u64; 16] = [
    0, 1, 2, 127, 255, 256, 65_535, 65_536, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x1_0000_0000,
    0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, 0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff,
];

fn mutate_bytes(r: &mut Rng, b: &[u8]) -> Vec<u8> {
    let mut b = b.to_vec();
    if b.is_empty() {
        return (0..r.n(40)).map(|_| r.n(256) as u8).collect();
    }
    let i = r.n(b.len());
    match r.n(6) {
        0 => b[i] = r.n(256) as u8,
        1 => b.truncate(i),
        2 => b.extend((0..r.n(64)).map(|_| 0xa5)),
        3 => {
            let v = INTS[r.n(INTS.len())].to_be_bytes();
            for (k, x) in v.iter().enumerate() {
                if i + k < b.len() {
                    b[i + k] = *x;
                }
            }
        }
        4 => b[i] = *r.pick(&[0, 1, 127, 128, 252, 253, 254, 255]),
        _ => {
            let j = i + r.n(b.len() - i);
            let piece = b[i..j].to_vec();
            b.splice(j..j, piece);
        }
    }
    b
}

/// A TLV stream with one of its records changed, at any depth, its lengths made right again.
fn mutate_tlv(r: &mut Rng, b: &[u8], depth: usize) -> Vec<u8> {
    use deposits_core::tlv::{TlvBuilder, TlvStream};
    let Ok(s) = TlvStream::decode(b) else { return mutate_bytes(r, b) };
    let mut fields: Vec<(u64, Vec<u8>)> = s.iter().map(|(k, v)| (k, v.to_vec())).collect();
    if fields.is_empty() || depth > 4 || r.n(6) == 0 {
        return mutate_bytes(r, b);
    }
    let i = r.n(fields.len());
    match r.n(5) {
        0 => {
            fields.remove(i);
        }
        1 => {
            let n = fields[i].1.len().min(8);
            let v = INTS[r.n(INTS.len())].to_be_bytes();
            fields[i].1 = v[8 - n..].to_vec();
        }
        2 => fields.push((r.n(400) as u64, vec![r.n(256) as u8; r.n(40)])),
        _ => fields[i].1 = mutate_tlv(r, &fields[i].1.clone(), depth + 1),
    }
    fields.sort_by_key(|f| f.0);
    fields.dedup_by_key(|f| f.0);
    fields
        .iter()
        .fold(TlvBuilder::new(), |t, (k, v)| t.bytes_field(*k, v))
        .build()
}

fn odd_string(r: &mut Rng) -> String {
    match r.n(16) {
        14 => format!("0\u{e9}{}", "a".repeat(63)),
        15 => format!("{}\u{e9}{}", "a".repeat(63), "a".repeat(1)),
        0 => String::new(),
        1 => "\u{20ac}".repeat(30),
        2 => format!("{}\u{e9}{}", "a".repeat(r.n(33)), "a".repeat(40)),
        3 => "0".repeat(r.n(140)),
        4 => "f".repeat(r.n(140)),
        5 => format!("02{}", "f".repeat(64)),
        6 => "\0".into(),
        7 => "-1".into(),
        8 => "9".repeat(5_000),
        9 => format!("{}:{}", "ab".repeat(32), INTS[r.n(INTS.len())]),
        10 => "ab:".into(),
        11 => "wpkh(".repeat(r.n(400)),
        12 => "lnbcrt1".into(),
        _ => INTS[r.n(INTS.len())].to_string(),
    }
}

fn odd_value(r: &mut Rng, depth: usize) -> serde_json::Value {
    use serde_json::json;
    match r.n(12) {
        0 => json!(null),
        1 => json!(true),
        2 => json!(-1),
        3 => json!(1.5e300),
        4 => json!([]),
        5 => json!({}),
        6 if depth < 3 => json!([odd_value(r, depth + 1), odd_value(r, depth + 1)]),
        7 if depth < 3 => json!({ (odd_string(r)): odd_value(r, depth + 1) }),
        8 => json!(vec!["00"; 2_000]),
        9 | 10 => json!(INTS[r.n(INTS.len())]),
        _ => json!(odd_string(r)),
    }
}

fn mutate_string(r: &mut Rng, s: &str) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    if r.n(7) == 0 {
        return odd_string(r);
    }
    if let (Ok(b), true) = (hex::decode(s), s.len() > 1) {
        let b = if b.len() > 60 { mutate_update(r, &b) } else { mutate_bytes(r, &b) };
        return hex::encode(b);
    }
    if let (Ok(b), true) = (B64.decode(s), s.len() > 80) {
        return B64.encode(mutate_update(r, &b));
    }
    let cut = s.char_indices().map(|c| c.0).nth(r.n(s.len())).unwrap_or(0);
    format!("{}{}{}", &s[..cut], r.pick(&["", "x", ":", "/", "(", "#", "\u{e9}"]), &s[cut..])
}

fn mutate_json(r: &mut Rng, v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    if r.n(12) == 0 {
        return odd_value(r, 0);
    }
    match v {
        Value::Object(m) if !m.is_empty() => {
            let mut m = m.clone();
            let k = m.keys().nth(r.n(m.len())).unwrap().clone();
            match r.n(6) {
                0 => {
                    m.remove(&k);
                }
                _ => {
                    let x = mutate_json(r, &m[&k]);
                    m.insert(k, x);
                }
            }
            Value::Object(m)
        }
        Value::Array(a) if !a.is_empty() => {
            let mut a = a.clone();
            let i = r.n(a.len());
            match r.n(5) {
                0 => a.extend(a.clone()),
                1 => {
                    a.remove(i);
                }
                _ => a[i] = mutate_json(r, &a[i]),
            }
            Value::Array(a)
        }
        Value::String(s) => Value::String(mutate_string(r, s)),
        _ => odd_value(r, 0),
    }
}

/// An update changed and signed again by a member, the operator or a stranger, so that it is
/// judged and not thrown out; or any other bytes, changed.
fn mutate_update(r: &mut Rng, b: &[u8]) -> Vec<u8> {
    use bitcoin::secp256k1::{Message, Secp256k1};
    use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};
    let Ok(mut u) = SignedLedgerUpdate::tlv_decode(b) else { return mutate_tlv(r, b, 0) };
    if r.n(5) == 0 {
        return mutate_tlv(r, b, 0);
    }
    match r.n(6) {
        0 => u.sequence_number = INTS[r.n(INTS.len())],
        1 => u.previous_hash = [r.n(256) as u8; 32],
        2 => u.cosignatures.reverse(),
        3 => u.cosignatures.clear(),
        _ => u.message = mutate_tlv(r, &u.message.clone(), 0),
    }
    let by = kp(*r.pick(&[OP, OP, 10, 11, 12, 99]));
    u.operator_id = by.public_key();
    u.operator_signature = Secp256k1::new()
        .sign_schnorr_no_aux_rand(&Message::from_digest(u.operator_digest()), &by)
        .serialize();
    u.tlv_encode()
}

/// Something a parameter called `k` could hold, from `c`.
fn plausible(r: &mut Rng, k: &str, c: &Chain, ledgers: &[String]) -> serde_json::Value {
    use deposits_core::TlvEncode;
    use serde_json::json;
    let u = r.pick(&c.updates).clone();
    let wire = |u: &deposits_core::SignedLedgerUpdate| hex::encode(u.tlv_encode());
    let has = |s: &str| k.contains(s);
    let tx = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint::new(bitcoin::hashes::Hash::from_byte_array(u.content_hash), 0),
            ..Default::default()
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let spent = || json!([{"value": 1_000, "amount_sats": 1_000, "script_pubkey": "51", "scriptpubkey": "51"}]);
    match k {
        "descriptor" => json!(format!("pk({})", hex::encode(kp(40 + r.n(4) as u8).public_key().serialize()))),
        "operation" => json!(hex::encode(&u.message)),
        "invoice" | "bolt11" => json!("lnbcrt1u1p"),
        "address" => json!("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"),
        _ if has("ledger_history") => json!([wire(&u)]),
        _ if has("updates") => json!(c.updates.iter().map(wire).collect::<Vec<_>>()),
        _ if has("prevouts") || has("inputs") => spent(),
        _ if has("_tx") || has("rungs") => match r.n(2) {
            0 => json!(bitcoin::consensus::encode::serialize_hex(&tx)),
            _ => json!([bitcoin::consensus::encode::serialize_hex(&tx)]),
        },
        _ if has("signature") || has("witness") || has("_sig") => json!(hex::encode(u.operator_signature)),
        _ if has("pubkey") || has("operator_id") || has("operator") || has("member") && !has("ledger") && !has("until") => {
            json!(hex::encode(kp(*r.pick(&[OP, 10, 11, 12, 99])).public_key().serialize()))
        }
        _ if has("ledger") => json!(r.pick(ledgers)),
        _ if has("sats") || has("msat") || has("amount") || has("fee") || has("bps") || has("blocks") || has("index")
            || has("vout") || has("expir") || has("nonce") || has("seq") || has("until") || has("height") => json!(r.n(200)),
        _ if has("arms") || has("manifest") || has("revealers") => json!([hex::encode(u.content_hash)]),
        _ => json!(hex::encode(u.content_hash)),
    }
}

/// Every parameter the handlers read, plausible, so that a request gets past "missing".
fn params(r: &mut Rng, c: &Chain, ledgers: &[String]) -> serde_json::Value {
    const NAMES: &str = include_str!("stranger_fuzz_params.txt");
    let mut m = serde_json::Map::new();
    let left_out = r.n(30);
    for (i, k) in NAMES.split_whitespace().enumerate() {
        if left_out != 0 && i % 30 == left_out && r.n(2) == 0 {
            continue;
        }
        let v = plausible(r, k, c, ledgers);
        m.insert(k.into(), v);
    }
    for _ in 0..r.n(3) {
        let k = m.keys().nth(r.n(m.len())).unwrap().clone();
        let v = if r.n(2) == 0 { odd_value(r, 0) } else { mutate_json(r, &m[&k]) };
        m.insert(k, v);
    }
    serde_json::Value::Object(m)
}

/// Recorded events and made-up requests, changed and sent to a live member. Prints each place
/// that panicked, once. `FUZZ_CORPUS` names files of recorded events (`{"event": {...}}` lines).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "runs for FUZZ_SECS"]
async fn fuzz() {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use deposits_core::TlvEncode;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    let env = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let mut r = Rng(env("FUZZ_SEED", 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let found: Arc<Mutex<BTreeMap<String, usize>>> = Default::default();
    let seen = found.clone();
    std::panic::set_hook(Box::new(move |p| {
        let at = p.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        let why = p.payload().downcast_ref::<String>().cloned()
            .or_else(|| p.payload().downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        let why: String = why.chars().take(160).collect();
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        let ours: Vec<String> = bt.lines().map(str::trim)
            .filter(|l| l.starts_with("at ./deposits-") || l.starts_with("at deposits-") || l.contains("/deposits-"))
            .filter(|l| !l.contains("stranger_fuzz")).take(4).map(String::from).collect();
        let n = { let mut f = seen.lock().unwrap(); let e = f.entry(format!("{at} {}", ours.join(" < "))).or_default(); *e += 1; *e };
        if n == 1 {
            eprintln!("FOUND panic at {at}: {why}\n   {}", ours.join("\n   "));
        }
    }));
    let corpus: Vec<serde_json::Value> = std::env::var("FUZZ_CORPUS").unwrap_or_default().split(':')
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .flat_map(|t| t.lines().filter_map(|l| serde_json::from_str(l).ok()).collect::<Vec<serde_json::Value>>())
        .map(|v| v["event"].clone()).collect();
    let source = include_str!("inbound.rs");
    let actions: Vec<&str> = source.lines().map(str::trim)
        .filter(|l| l.starts_with('"') && l.contains("\" =>"))
        .flat_map(|l| l.split(" =>").next().unwrap().split(" | "))
        .map(|a| a.trim_matches('"'))
        .filter(|a| a.len() > 3 && a.chars().all(|c| c.is_ascii_lowercase() || c == '_')).collect();
    eprintln!("corpus {} actions {}", corpus.len(), actions.len());
    let end = std::time::Instant::now() + std::time::Duration::from_secs(env("FUZZ_SECS", 30));
    let (mut sent, mut round) = (0u64, 0u8);
    let mut said: BTreeMap<String, usize> = BTreeMap::new();
    while std::time::Instant::now() < end {
        // a fresh member every so often: a mutated update may rightly have ended the ledger
        round = round.wrapping_add(1);
        let net = TestNet::new(100).await;
        let (mut m, mut c) = member(&net, 3, 0).await;
        m.start().await;
        // (what the node's loop hands on and the test node's pump does not)
        let node = m.node.clone();
        let judged: Arc<Mutex<[usize; 2]>> = Default::default();
        let count = judged.clone();
        let proofs = tokio::spawn(async move {
            loop {
                while let Some(fp) = node.nostr.try_recv_fraud_proof() {
                    count.lock().unwrap()[0] += 1;
                    let node = node.clone();
                    let _ = tokio::spawn(async move { node.handle_fraud_proof(fp).await }).await;
                }
                while let Some(d) = node.nostr.try_recv_dispute() {
                    count.lock().unwrap()[1] += 1;
                    let node = node.clone();
                    let _ = tokio::spawn(async move { node.handle_dispute(d).await }).await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        });
        let client = stranger_client(&net).await;
        let (lid, me) = (id(&c), xonly(&m));
        let own = { let l = m.node.handler.ledgers.lock().unwrap(); l.keys().find(|k| **k != lid).cloned().unwrap_or_default() };
        let mut batch = Vec::new();
        let mut of_kind: BTreeMap<u16, usize> = BTreeMap::new();
        let (mut requests, mut sent_at) = (0, std::collections::HashMap::new());
        for _ in 0..1_536 {
            let on = if r.n(3) == 0 { &own } else { &lid };
            let (kind, content, mut tags): (u16, String, Vec<Vec<String>>) = match r.n(4) {
                0 if !corpus.is_empty() => {
                    let e = r.pick(&corpus).clone();
                    let content = e["content"].as_str().unwrap_or_default();
                    // another ledger's, made this one's: else a judge passes it by
                    let of = e["tags"].as_array().into_iter().flatten()
                        .filter_map(|t| t[1].as_str().filter(|v| v.len() == 64 && t[0] == "l")).next();
                    let mut content = of.map_or(content.to_string(), |of| content.replace(of, on));
                    if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&content) {
                        if v["challenged_ledger_id"].is_string() {
                            v["challenged_ledger_id"] = on.clone().into();
                        }
                        if r.n(2) == 0 && v["updates"].is_array() {
                            let some: Vec<String> = (0..1 + r.n(6)).map(|_| {
                                let u = r.pick(&c.updates).tlv_encode();
                                B64.encode(if r.n(2) == 0 { mutate_update(&mut r, &u) } else { u })
                            }).collect();
                            v["updates"] = some.into();
                        }
                        content = v.to_string();
                    }
                    let content = match serde_json::from_str(&content) {
                        Ok(v) if r.n(8) == 0 => serde_json::Value::to_string(&v),
                        Ok(v) => mutate_json(&mut r, &v).to_string(),
                        Err(_) => mutate_string(&mut r, &content),
                    };
                    let tags = e["tags"].as_array().into_iter().flatten()
                        .map(|t| t.as_array().into_iter().flatten().filter_map(|s| s.as_str().map(String::from)).collect::<Vec<_>>())
                        .map(|mut t: Vec<String>| { if t.len() > 1 && (t[0] == "d" || t[0] == "l") { t[1] = if t[1].len() > 16 { on.clone() } else { on[..16].into() }; } t })
                        .collect();
                    (e["kind"].as_u64().unwrap_or(0) as u16, content, tags)
                }
                1 => {
                    let u = r.pick(&c.updates).tlv_encode();
                    let u = mutate_update(&mut r, &u);
                    (9100, B64.encode(u), vec![vec!["d".into(), lid[..16].into()], vec!["n".into(), "1".into()]])
                }
                _ => {
                    let p = params(&mut r, &c, &[lid.clone(), own.clone()]);
                    (20101, p.to_string(), vec![vec!["l".into(), on.clone()], vec!["action".into(), r.pick(&actions).to_string()], vec!["p".into(), me.clone()]])
                }
            };
            if !tags.is_empty() && r.n(8) == 0 {
                let i = r.n(tags.len());
                let last = tags[i].len() - 1;
                tags[i][last] = mutate_string(&mut r, &tags[i][last].clone());
            }
            let action = tags.iter().find(|t| t[0] == "action").map(|t| t.last().unwrap().clone()).unwrap_or_default();
            let keys = Keys::new(nostr_sdk::SecretKey::from_slice(&[*r.pick(&[99, 99, OP, 11]); 32]).unwrap());
            let tags: Vec<Tag> = tags.iter().filter_map(|t| Tag::parse(t).ok()).collect();
            let Ok(e) = EventBuilder::new(Kind::Custom(kind), content).tags(tags).sign_with_keys(&keys) else { continue };
            if kind == 20101 {
                requests += 1;
                sent_at.insert(e.id.to_hex(), (e.created_at.as_u64(), action));
            }
            *of_kind.entry(kind).or_default() += 1usize;
            batch.push(e);
            sent += 1;
            if batch.len() == 64 {
                futures_util::future::join_all(batch.drain(..).map(|e| client.send_event(e))).await;
            }
        }
        // how far the requests got, by what was answered, once no more answers come
        let (asked, mut had) = (std::time::Instant::now(), usize::MAX);
        let answers = loop {
            let answers = client
                .fetch_events(
                    vec![nostr_sdk::Filter::new().kind(Kind::Custom(20102))],
                    Some(std::time::Duration::from_secs(5)),
                )
                .await
                .unwrap();
            if answers.len() == had || asked.elapsed().as_secs() > 60 {
                break answers;
            }
            had = answers.len();
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        };
        eprintln!("round {round}: {requests} requests, {} answers, the last within {:?}", answers.len(), asked.elapsed());
        let mut slow: Vec<(u64, String)> = answers.iter().filter_map(|a| {
            let tag = |k: &str| a.tags.iter().find(|t| t.as_slice().first().is_some_and(|x| x == k)).and_then(|t| t.content().map(String::from));
            let (at, action) = sent_at.get(&tag("e")?)?;
            Some((a.created_at.as_u64().saturating_sub(*at), action.clone()))
        }).collect();
        slow.sort_by(|a, b| b.cmp(a));
        // what only a judge fetches
        for l in [&lid, &own] {
            let n = &m.node.nostr;
            let keys = [kp(OP), kp(11), kp(99)].map(|k| k.x_only_public_key().0.serialize());
            let answers = n.fetch_challenge_answers(l, &keys, None).await.unwrap_or_default();
            let fetched = [
                answers.len(),
                n.fetch_rotation_txs(l).await.map_or(0, |v| v.len()),
                n.fetch_disputes(l).await.map_or(0, |v| v.len()),
                n.fetch_ledger_updates(l).await.map_or(0, |v| v.len()),
                n.fetch_ledger_advertisement(l).await.map_or(0, |v| v.is_some() as usize),
            ];
            let node = m.node.clone();
            let l = l.clone();
            let _ = tokio::spawn(async move { node.keep_challenge_answers(&l, &answers, &keys) }).await;
            eprintln!("round {round}: fetched answers, rotations, disputes, updates, ad: {fetched:?}");
        }
        eprintln!("round {round}: sent by kind {of_kind:?}; at the decoders (kind, read): {:?}; proofs and disputes judged {:?}",
            m.node.nostr.events_decoded(), judged.lock().unwrap());
        proofs.abort();
        eprintln!("round {round}: slowest answers {:?}", &slow[..slow.len().min(5)]);
        for a in answers.iter() {
            let v: serde_json::Value = serde_json::from_str(&a.content).unwrap_or_default();
            let why: String = v["error"].as_str().unwrap_or("(granted)").chars()
                .map(|c| if c.is_ascii_digit() { '#' } else { c }).take(70).collect();
            *said.entry(why).or_default() += 1;
        }
        let started = std::time::Instant::now();
        let p = publisher(&net).await;
        let _ = p.broadcast_ledger_update(c.updates.last().unwrap()).await;
        // alive: it still answers what only it can
        let alive = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            let poisoned = m.node.handler.ledgers.is_poisoned();
            !poisoned && still_follows(&net, &m, &mut c, 42).await
        }).await;
        eprintln!("round {round}: sent {sent}, goes on: {alive:?} ({:?}) poisoned: {}", started.elapsed(), m.node.handler.ledgers.is_poisoned());
        client.disconnect().await.unwrap();
    }
    let mut said: Vec<_> = said.into_iter().collect();
    said.sort_by_key(|s| std::cmp::Reverse(s.1));
    for (why, n) in said.iter().take(150) {
        eprintln!("SAID {n} {why:?}");
    }
    let f = found.lock().unwrap();
    eprintln!("panicked at {} places: {:#?}", f.len(), *f);
}
