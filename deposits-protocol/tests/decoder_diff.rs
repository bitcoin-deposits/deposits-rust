//! What the decoders say of the lines of `DIFF_IN` (`op HEX`, `update HEX`, or `text HEX`, an
//! update's base64 as bytes), one line each, to
//! be compared with cl-deposits' (`inspect/decoder-diff.lisp`).

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::{TlvDecode, TlvEncode};
use deposits_protocol::types::SignedLedgerUpdate;

#[test]
#[ignore = "reads DIFF_IN, writes DIFF_OUT"]
fn decoder_diff() {
    let text = std::fs::read_to_string(std::env::var("DIFF_IN").unwrap()).unwrap();
    let mut out = String::new();
    for line in text.lines() {
        let (what, h) = line.split_once(' ').unwrap();
        let b = hex::decode(h).unwrap();
        let again = match what {
            "op" => LedgerOperation::tlv_decode(&b).map(|o| o.tlv_encode()).map_err(|e| e.to_string()),
            "text" => BASE64
                .decode(&b)
                .map_err(|e| e.to_string())
                .and_then(|b| SignedLedgerUpdate::tlv_decode(&b).map(|u| u.tlv_encode()).map_err(|e| e.to_string())),
            _ => SignedLedgerUpdate::tlv_decode(&b).map(|u| u.tlv_encode()).map_err(|e| e.to_string()),
        };
        out += &match again {
            Ok(a) => format!("ok {}\n", hex::encode(a)),
            Err(e) => format!("no {}\n", e.replace('\n', " ")),
        };
    }
    std::fs::write(std::env::var("DIFF_OUT").unwrap(), out).unwrap();
}

fn base64(s: &str) -> Vec<u8> {
    let (mut out, mut held, mut bits) = (Vec::with_capacity(s.len() * 3 / 4), 0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue, // padding, and JSON's backslashes
        };
        (held, bits) = (held << 6 | v as u32, bits + 6);
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
        }
    }
    out
}

/// Every update in the relay logs `RECORDED_LOGS` (`:` between them), decoded: how many do, which
/// do not, and a digest of what they decode to, to compare two builds.
#[test]
#[ignore = "reads RECORDED_LOGS"]
fn recorded_events_decode() {
    use bitcoin::hashes::{sha256, Hash};
    use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
    for log in std::env::var("RECORDED_LOGS").unwrap().split(':') {
        let size = std::fs::metadata(log).unwrap().len();
        let parts = 24u64;
        let seen: Vec<(u64, u64, [u8; 32])> = std::thread::scope(|s| {
            (0..parts)
                .map(|i| {
                    s.spawn(move || {
                        let (from, to) = (size * i / parts, size * (i + 1) / parts);
                        let mut f = BufReader::with_capacity(1 << 20, std::fs::File::open(log).unwrap());
                        f.seek(SeekFrom::Start(from)).unwrap();
                        let (mut at, mut n, mut no, mut sum) = (from, 0, 0, [0u8; 32]);
                        let mut piece = Vec::new();
                        // each event starts `{"id":"`; a piece runs to the next `{`
                        while at < to {
                            piece.clear();
                            let got = f.by_ref().take(8 << 20).read_until(b'{', &mut piece).unwrap();
                            if got == 0 {
                                break;
                            }
                            at += got as u64;
                            let text = String::from_utf8_lossy(&piece);
                            if !text.contains("\"kind\":9100,") {
                                continue;
                            }
                            let Some(c) = text.split("\"content\":\"").nth(1).and_then(|c| c.split('"').next()) else { continue };
                            let b = base64(c);
                            n += 1;
                            let what = match SignedLedgerUpdate::tlv_decode(&b) {
                                Ok(u) => format!("{u:?} {:?}", LedgerOperation::tlv_decode(&u.message)),
                                Err(e) => format!("{e:?}"),
                            };
                            // (older builds had no such field; one that is not empty must show)
                            let what = what.replace(", skipped: []", "");
                            if what.contains("Err(") || SignedLedgerUpdate::tlv_decode(&b).is_err() {
                                no += 1;
                                if no < 4 {
                                    println!("NO {} {}", hex::encode(&b[..b.len().min(60)]), &what[what.len().saturating_sub(200)..]);
                                }
                            }
                            for (a, b) in sum.iter_mut().zip(sha256::Hash::hash(what.as_bytes()).to_byte_array()) {
                                *a ^= b;
                            }
                        }
                        (n, no, sum)
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect()
        });
        let mut sum = [0u8; 32];
        seen.iter().for_each(|s| sum.iter_mut().zip(s.2).for_each(|(a, b)| *a ^= b));
        println!("DECODED {log}: {} updates, {} do not decode, {}", seen.iter().map(|s| s.0).sum::<u64>(), seen.iter().map(|s| s.1).sum::<u64>(), hex::encode(sum));
    }
}
