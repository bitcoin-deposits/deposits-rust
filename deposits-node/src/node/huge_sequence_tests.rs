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

/// The judge behind it went through every number up to the highest sequence it was given: the node
/// never had its evidence, and the operator that signed twice was never confiscated for it (found
/// 2026-12-17). Whoever signs the huge one, and at the top number too, which no decoder takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_equivocation_is_found_beside_a_huge_sequence() {
    let op = kp(1);
    for (by, seq) in [(kp(1), u64::MAX - 1), (kp(77), u64::MAX - 1), (kp(1), u64::MAX)] {
        let net = TestNet::new(100).await;
        let m = net.node(11).await;
        let opened = Chain::open(&op, "bcrt1qtwice", 0, 0);
        let (a, b) = (then(&opened, &op, 50), then(&opened, &op, 51));
        let mut before = a.updates[1].clone();
        before.sequence_number = seq - 1;
        let far = then(&Chain { updates: vec![before], ..then(&opened, &op, 52) }, &by, 60);
        let all = [&a.updates[0], &a.updates[1], &b.updates[1], &far.updates[1]];
        assert_eq!(all[3].sequence_number, seq);
        for u in all {
            m.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
        }
        let (node, id) = (m.node.clone(), hex::encode(opened.id));
        // until the relay holds all four
        let at = nostr_sdk::Filter::new().kind(nostr_sdk::Kind::Custom(9100));
        for _ in 0..100 {
            let held = node.nostr.fetch_client().fetch_events(vec![at.clone()], None).await;
            if held.is_ok_and(|e| e.len() == 4) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let asked = tokio::spawn(async move { node.fetch_equivocation_inline_evidence(&id).await });
        let found = tokio::time::timeout(std::time::Duration::from_secs(20), asked).await;
        let found = found.expect("an answer").unwrap().unwrap();
        assert!(matches!(found, Some(FraudProofType::Equivocation)), "{seq}: {found:?}");
    }
}
