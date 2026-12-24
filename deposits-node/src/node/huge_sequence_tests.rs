//! One update at a huge sequence on the relay, and a whole node (test_net.rs) that gathers the
//! evidence of an equivocation there.

use super::acquisition_tests::kp;
use super::test_net::{Chain, TestNet};
use bitcoin::secp256k1::Keypair;
use deposits_core::fraud::FraudProofType;
use deposits_core::messages::LedgerOperation;

/// `c` with one more update on it, signed by `by`.
fn then(c: &Chain, by: &Keypair, height: u32) -> Chain {
    let mut c = Chain {
        id: c.id,
        opener: c.opener,
        reserves: c.reserves.clone(),
        updates: c.updates.clone(),
    };
    c.push(by, LedgerOperation::LedgerClose, height, &[]);
    c
}

