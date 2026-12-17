//! [`deposits_core::custody_read`]: what a reader that reads only a ledger's custody updates makes of it.

use deposits_core::custody_read::{custody_of, CustodyRead, Unread, CUSTODY_OPS, NEWEST};
use deposits_core::tlv::TlvDecode;
use deposits_core::SignedLedgerUpdate as U;

fn kind(u: &U) -> u8 {
    u.message[2]
}

fn unbase64(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut n) = (Vec::with_capacity(s.len() * 3 / 4), 0u32, 0);
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | v as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    Some(out)
}

/// The id and the authentic updates of the ledger a file of recorded Nostr events is about.
fn recorded(p: &std::path::Path) -> Option<(String, Vec<U>)> {
    let name = p.file_stem()?.to_str()?;
    let mut ups: Vec<U> = Vec::new();
    for l in std::fs::read_to_string(p).unwrap().lines() {
        let content = l.split_once("\"content\":\"").and_then(|(_, c)| c.split_once('"'));
        let u = content.and_then(|c| U::tlv_decode(&unbase64(c.0)?).ok());
        ups.extend(u.filter(|u| u.verify_authentic().is_ok() && u.message.len() > 2));
    }
    let id = (ups.iter().map(|u| hex::encode(u.ledger_id))).find(|id| id.starts_with(&name[..16]))?;
    ups.retain(|u| hex::encode(u.ledger_id) == id);
    Some((id, ups))
}

/// What a wallet that asks `relay` gets and makes of it: the custody updates, each writer's newest,
/// and what those want; with how many updates it read.
fn read(relay: &[U], id: &str) -> (Result<CustodyRead, Unread>, usize) {
    let mut got: Vec<U> = relay
        .iter()
        .filter(|u| CUSTODY_OPS.contains(&kind(u)))
        .cloned()
        .collect();
    let mut authors: Vec<_> = got.iter().map(|u| u.operator_id).collect();
    authors.sort();
    authors.dedup();
    for a in authors {
        let mut of: Vec<&U> = relay.iter().filter(|u| u.operator_id == a).collect();
        of.sort_by_key(|u| std::cmp::Reverse(u.sequence_number));
        got.extend(of.into_iter().take(NEWEST).cloned());
    }
    let mut asked = std::collections::BTreeSet::new();
    loop {
        match custody_of(&got, id, &asked) {
            Err(Unread::Wants(seqs)) => {
                let wanted = |u: &&U| seqs.contains(&u.sequence_number) && !got.contains(u);
                let more: Vec<U> = relay.iter().filter(wanted).cloned().collect();
                got.extend(more);
                asked.extend(seqs);
            }
            out => return (out, got.len()),
        }
    }
}

/// Every ledger in `$RELAY` (a directory of Nostr events, a ledger a file), read whole and by its
/// custody: who operates it, who sits in its quorum and until when must be the same.
/// `RELAY=/…/relay cargo test -p deposits-core --test custody_read -- --ignored --nocapture`
#[test]
#[ignore]
fn recorded_ledgers_read_the_same() {
    let dir = std::env::var("RELAY").unwrap();
    let only = std::env::var("ONLY").unwrap_or_default();
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with(&only))
        .collect();
    files.sort();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let tally = std::sync::Mutex::new(std::collections::BTreeMap::<&str, usize>::new());
    std::thread::scope(|s| {
        for _ in 0..24 {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(p) = files.get(i) else { break };
                let Some((id, ups)) = recorded(p) else {
                    continue;
                };
                let name = &id[..16];
                let whole = deposits_core::chain::verified_ledger(&ups, &id).map(|l| l.state);
                let (custody, n) = read(&ups, &id);
                // as cl-deposits' inspect/recorded-custody.lisp prints it
                match &custody {
                    Ok(c) => {
                        let mut seats: Vec<String> = (c.state.quorum_members.iter())
                            .map(|m| m.pubkey.to_string()[..10].to_string())
                            .collect();
                        seats.sort();
                        let or = |s: String| if s.is_empty() { "-".into() } else { s };
                        println!(
                            "CUSTODY {name} {} {} {} {} {}",
                            c.operator(),
                            seats.join(","),
                            c.state.quorum_expiry.map_or("-".into(), |e| e.to_string()),
                            or(c.state.active_ruleset_name.clone()),
                            c.state.sequence
                        );
                    }
                    Err(e) => {
                        let e = e.to_string();
                        let why = [("missing", "missing"), ("both", "two")];
                        let why = why.iter().find(|(w, _)| e.contains(w));
                        println!("CUSTODY {name} UNREAD {}", why.map_or("other", |w| w.1));
                    }
                }
                let of = |s: &deposits_core::types::LedgerState| {
                    let mut m: Vec<_> = s.quorum_members.iter().map(|m| m.pubkey).collect();
                    m.sort();
                    (s.parent_pubkey, m, s.quorum_expiry, s.active_ruleset_name.clone())
                };
                let verdict = match (&whole, &custody) {
                    (Ok(w), Ok(c)) if of(w) == of(&c.state) => "same",
                    (Ok(_), Ok(_)) => "DIFFERENT",
                    (Err(_), Err(_)) => "neither reads it",
                    (Ok(_), Err(_)) => "only the whole chain",
                    (Err(_), Ok(_)) => "ONLY THE CUSTODY",
                };
                *tally.lock().unwrap().entry(verdict).or_default() += 1;
                if verdict != "same" && verdict != "neither reads it" {
                    let say = |s: &deposits_core::types::LedgerState| {
                        let (o, m, e, _) = of(s);
                        format!(
                            "{} seats {} until {e:?} at {} {:?}",
                            &o.to_string()[..10],
                            m.len(),
                            s.sequence,
                            s.dispute_state
                        )
                    };
                    println!(
                        "{name} {verdict}: {} updates, {n} read; whole {}; custody {}",
                        ups.len(),
                        whole.as_ref().map_or_else(|e| e.clone(), say),
                        custody.as_ref().map_or_else(|e| e.to_string(), |c| say(&c.state))
                    );
                }
            });
        }
    });
    println!("{:?}", tally.lock().unwrap());
}

/// The recorded ledgers in `$RELAY`, read a piece at a time: after each, the same as of all so far.
/// `MOST`: no file larger than this.
#[test]
#[ignore]
fn recorded_ledgers_grow_the_same() {
    let dir = std::env::var("RELAY").unwrap();
    let only = std::env::var("ONLY").unwrap_or_default();
    let most: u64 = std::env::var("MOST").map_or(2_000_000, |m| m.parse().unwrap());
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with(&only))
        .filter(|p| p.metadata().unwrap().len() < most)
        .collect();
    files.sort();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let tally = std::sync::Mutex::new((0, 0, 0));
    std::thread::scope(|s| {
        for _ in 0..24 {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(p) = files.get(i) else { break };
                let Some((id, mut ups)) = recorded(p) else {
                    continue;
                };
                let name = &id[..16];
                let mut rand = (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                let mut pick = |n: usize| {
                    rand ^= rand << 13;
                    rand ^= rand >> 7;
                    rand ^= rand << 17;
                    (rand % n as u64) as usize
                };
                for order in 0..2 {
                    if order == 1 {
                        // mostly in order, as a relay has them; some late
                        ups.sort_by_key(|u| u.sequence_number);
                        for _ in 0..ups.len() / 10 {
                            let (a, b) = (pick(ups.len()), pick(ups.len()));
                            ups.swap(a, b);
                        }
                    }
                    let mut g = deposits_core::chain::Growing::new(&id);
                    let mut given = 0;
                    while given < ups.len() {
                        let n = (1 + pick(1 + ups.len() / 8)).min(ups.len() - given);
                        let again = g.add(ups[given..given + n].to_vec());
                        given += n;
                        // of two branches that rank the same it keeps the one it has
                        let mut all = g.ledger().map_or(Vec::new(), |l| l.history.clone());
                        all.extend(g.others().iter().cloned());
                        assert_eq!(all.len(), given, "{name}");
                        let whole = deposits_core::chain::verified_ledger(&all, &id);
                        let same = match (&whole, g.ledger()) {
                            (Ok(w), Ok(g)) => w.history == g.history && w.state == g.state,
                            (Err(_), Err(_)) => true,
                            _ => false,
                        };
                        let mut t = tally.lock().unwrap();
                        t.0 += 1;
                        t.1 += again as usize;
                        t.2 += !same as usize;
                        if !same {
                            let tip = |l: Option<&deposits_core::ledger::Ledger>| {
                                l.map(|l| (l.state.sequence, l.state.parent_pubkey))
                            };
                            let (w, g) = (tip(whole.as_ref().ok()), tip(g.ledger().ok()));
                            println!("{name} DIFFERENT after {given}: {w:?}, grown {g:?}");
                        }
                        if let (Ok(l), true) = (&whole, same) {
                            // kept in a file and taken up again
                            let kept = serde_json::to_vec(&l.state).unwrap();
                            let kept = serde_json::from_slice(&kept).unwrap();
                            let tip = l.state.chain_tip_hash;
                            let r = ups[..given].to_vec();
                            let r = deposits_core::chain::Growing::resume(&id, kept, &tip, r);
                            let r = r.expect("taken up again");
                            assert_eq!(r.ledger().unwrap().state, l.state, "{name}");
                            assert_eq!(r.ledger().unwrap().history, l.history, "{name}");
                        }
                    }
                }
            });
        }
    });
    println!("(steps, judged anew, different): {:?}", tally.lock().unwrap());
}

/// `custody_read.json`, shared with cl-deposits and the spec.
#[test]
fn custody_read_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/custody_read.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    for c in cases {
        assert_eq!(deposits_core::custody_read::vector_result(c), c["expect"], "{}", c["name"]);
        let mut back = c.clone();
        back["updates"].as_array_mut().unwrap().reverse();
        assert_eq!(deposits_core::custody_read::vector_result(&back), c["expect"], "{}, reversed", c["name"]);
    }
}
