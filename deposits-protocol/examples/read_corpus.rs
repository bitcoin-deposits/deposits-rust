//! Reads a file of updates, one base64 text a line, and names each that is refused.
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::{TlvDecode, TlvEncode};
use deposits_protocol::types::SignedLedgerUpdate;
fn main() {
    let text = std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap();
    let (mut n, mut bad) = (0, 0);
    for (i, l) in text.lines().enumerate() {
        n += 1;
        let why = (|| {
            let b = BASE64.decode(l).map_err(|e| e.to_string())?;
            let u = SignedLedgerUpdate::tlv_decode(&b).map_err(|e| format!("update {e:?}"))?;
            let op = LedgerOperation::tlv_decode(&u.message).map_err(|e| format!("op {e:?}"))?;
            if op.tlv_encode() != u.message { return Err(format!("encodes otherwise {} {}", hex::encode(&u.message), hex::encode(op.tlv_encode()))); }
            Ok::<_, String>(())
        })();
        if let Err(e) = why { bad += 1; if bad < 12 { println!("{i}: {e}") } }
    }
    println!("rust {n} read, {bad} refused or altered");
}
