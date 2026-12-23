//! Thin CLI wrapper around [`Dep16Authorizer::authorize_receive`] for the
//! round-trip cross-implementation test in
//! `deposits-web/wallet/tests/round-trip-receive.test.mjs`.
//!
//! Usage:
//!   authorize-receive --descriptor <desc> --deposit-id <hex16>
//!                     --ledger-id <hex32> --network <mainnet|testnet|testnet4|signet|regtest>
//!                     (--invoice <amount_msats>
//!                      | --offer <max_sats>,<min_sats>,<blocks_valid>
//!                      | --transfer-id <hex>) <<< '<ReceiveWitness JSON>'
//!
//! A witness signs one request on one ledger of one network (DEP-08 §Receive Authorization):
//! an invoice's amount, an offer's terms with the deposit's descriptor, or a transfer's id.
//! Reads a `ReceiveWitness` JSON object from stdin, runs
//! `Dep16Authorizer::authorize_receive`, and exits:
//!   0 — authorized
//!   1 — rejected
//!   2 — usage / parse error (bad args, malformed JSON, etc.)
//!
//! It judges the signature only: the expiry window and the nonce an operator has spent are
//! the operator's. No stdout output on success or rejection. Errors go to stderr.

use deposits_core::dep16::operations::{ReceiveRequest, ReceiveScope};
use deposits_core::dep16::{Dep16Authorizer, ReceiveWitness};
use std::io::Read;

fn fail(why: impl std::fmt::Display) -> ! {
    eprintln!("{why}");
    std::process::exit(2)
}

fn hex_of(s: &str, len: Option<usize>, name: &str) -> Vec<u8> {
    let bytes = hex::decode(s).unwrap_or_else(|e| fail(format!("--{name} hex decode: {e}")));
    if let Some(n) = len {
        if bytes.len() != n {
            fail(format!("--{name}: expected {n} bytes, got {}", bytes.len()));
        }
    }
    bytes
}

fn main() {
    let mut arg = std::collections::BTreeMap::<String, String>::new();
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                eprintln!(
                    "Usage: authorize-receive --descriptor <desc> --deposit-id <hex16> --ledger-id <hex32> \
                     --network <name> (--invoice <msats> | --offer <max>,<min>,<blocks> | --transfer-id <hex>) \
                     <<< '<ReceiveWitness JSON>'"
                );
                std::process::exit(0);
            }
            k @ ("--descriptor" | "--deposit-id" | "--ledger-id" | "--network" | "--invoice"
            | "--offer" | "--transfer-id")
                if i + 1 < args.len() =>
            {
                arg.insert(k[2..].to_string(), args[i + 1].clone());
                i += 2;
            }
            other => fail(format!("unknown arg: {other}")),
        }
    }
    let need = |k: &str| {
        arg.get(k)
            .cloned()
            .unwrap_or_else(|| fail(format!("missing --{k}")))
    };
    let descriptor = need("descriptor");
    let deposit_id: [u8; 16] = hex_of(&need("deposit-id"), Some(16), "deposit-id")
        .try_into()
        .unwrap();
    let ledger_id: [u8; 32] = hex_of(&need("ledger-id"), Some(32), "ledger-id")
        .try_into()
        .unwrap();
    let network = need("network");
    let transfer_id = arg
        .get("transfer-id")
        .map(|t| hex_of(t, None, "transfer-id"));
    let request = match (arg.get("invoice"), arg.get("offer"), &transfer_id) {
        (Some(m), None, None) => ReceiveRequest::Invoice {
            amount_msats: m
                .parse()
                .unwrap_or_else(|e| fail(format!("--invoice: {e}"))),
        },
        (None, Some(o), None) => {
            let n: Vec<u64> = o
                .split(',')
                .map(|x| x.parse().unwrap_or_else(|e| fail(format!("--offer: {e}"))))
                .collect();
            if n.len() != 3 {
                fail("--offer: max_sats,min_sats,blocks_valid");
            }
            ReceiveRequest::Offer {
                max_sats: n[0],
                min_sats: n[1],
                blocks_valid: n[2],
                descriptor: &descriptor,
            }
        }
        (None, None, Some(t)) => ReceiveRequest::Transfer { transfer_id: t },
        _ => fail("one of --invoice, --offer, --transfer-id"),
    };
    let scope = ReceiveScope {
        ledger_id,
        network: &network,
        request,
    };

    let mut stdin_buf = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut stdin_buf) {
        fail(format!("stdin read: {e}"));
    }
    let witness: ReceiveWitness = serde_json::from_str(&stdin_buf)
        .unwrap_or_else(|e| fail(format!("receive_witness JSON parse: {e}")));
    let ok = Dep16Authorizer::new().authorize_receive(&descriptor, &deposit_id, &scope, &witness);
    std::process::exit(if ok { 0 } else { 1 });
}
