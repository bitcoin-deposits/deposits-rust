//! `cargo run -p deposits-wallet --example custody -- RELAY < ids`: what the wallet's custody reading
//! makes of each ledger, as cl-deposits' inspect/relay-custody.lisp prints it, and how long it took.

use deposits_wallet::wallet_cli::view::LedgerView;
use std::io::BufRead;

#[tokio::main]
async fn main() {
    let relays: Vec<String> = std::env::args().skip(1).collect();
    let key = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
    let t = deposits_nostr::NostrTransport::new(key, relays)
        .await
        .unwrap();
    for id in std::io::stdin().lock().lines().map_while(Result::ok) {
        let at = std::time::Instant::now();
        let v = LedgerView::read_custody(&t, &id).await;
        let s = match v.verified() {
            Some(l) => {
                let mut seats: Vec<String> = (l.state.quorum_members.iter())
                    .map(|m| m.pubkey.to_string()[..10].to_string())
                    .collect();
                seats.sort();
                let expiry = l.state.quorum_expiry.map_or("-".into(), |e| e.to_string());
                let operator = l.state.parent_pubkey;
                format!("{operator} {} {expiry} {}", seats.join(","), l.state.sequence)
            }
            None => format!("UNREAD {}", v.standing()),
        };
        println!("CUSTODY {} {s}", &id[..16]);
        eprintln!("TIME {} {:.2}", &id[..16], at.elapsed().as_secs_f32());
    }
}
