//! The shared vector `receive_witness.json` (DEP-08 §Receive Authorization), read the one way the
//! deposits-core and deposits-node tests read it: a case's deposit, ledger, network, window and
//! request, judged by [`crate::dep16::receive_refusal`].
#![doc(hidden)]

use crate::dep16::operations::{ReceiveRequest, ReceiveScope};
use deposits_protocol::types::Readings;

/// A request of the vector.
pub fn request(r: &serde_json::Value) -> ReceiveRequest<'_> {
    let int = |k: &str| r[k].as_u64().expect(k);
    match r["kind"].as_str().expect("kind") {
        "invoice" => ReceiveRequest::Invoice {
            amount_msats: int("amount_msats"),
        },
        "offer" => ReceiveRequest::Offer {
            max_sats: int("max_sats"),
            min_sats: int("min_sats"),
            blocks_valid: int("blocks_valid"),
            descriptor: r["descriptor"].as_str().expect("descriptor"),
        },
        "transfer" => ReceiveRequest::Transfer {
            transfer_id: Box::leak(
                hex::decode(r["transfer_id"].as_str().unwrap())
                    .unwrap()
                    .into_boxed_slice(),
            ),
        },
        k => panic!("no request kind {k}"),
    }
}

/// Why case `c` (its deposit, ledger, network, window, readings) refuses `witness` for `asked`
/// at `height`, or `None`.
pub fn refusal(
    c: &serde_json::Value,
    asked: &serde_json::Value,
    witness: &serde_json::Value,
    height: u32,
) -> Option<String> {
    let id: [u8; 16] = hex::decode(c["deposit_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let scope = ReceiveScope {
        ledger_id: hex::decode(c["ledger_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        network: c["network"].as_str().unwrap(),
        request: request(asked),
    };
    let r = &c["readings"];
    let readings = Readings::Deposit {
        balance: r["balance"].as_u64().unwrap(),
        last_signed_activity: r["last_signed_activity"].as_u64().unwrap() as u32,
        opened_at_block: r["opened_at_block"].as_u64().unwrap() as u32,
        height,
    };
    let witness = match witness {
        serde_json::Value::Null => None,
        w => Some(w),
    };
    crate::dep16::receive_refusal(
        c["descriptor"].as_str().unwrap(),
        &id,
        &scope,
        witness,
        height,
        c["window"].as_u64().unwrap() as u32,
        &readings,
    )
}
