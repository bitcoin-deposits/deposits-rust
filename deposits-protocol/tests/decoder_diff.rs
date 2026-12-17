//! What the decoders say of the lines of `DIFF_IN` (`op HEX` or `update HEX`), one line each, to
//! be compared with cl-deposits' (`inspect/decoder-diff.lisp`).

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
            _ => SignedLedgerUpdate::tlv_decode(&b).map(|u| u.tlv_encode()).map_err(|e| e.to_string()),
        };
        out += &match again {
            Ok(a) => format!("ok {}\n", hex::encode(a)),
            Err(e) => format!("no {}\n", e.replace('\n', " ")),
        };
    }
    std::fs::write(std::env::var("DIFF_OUT").unwrap(), out).unwrap();
}
