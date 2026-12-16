//! DEP-03 "MUST sign at most one update per parent": the node signs only the update it just
//! appended (by sequence and content hash), unsigned, under our key; never a second signature
//! on an update of ours already signed (BIP-340 signatures are randomized, so a re-signed
//! update is a second update at that sequence).

use super::test_net::{Chain, TestNet};
use deposits_core::messages::LedgerOperation;

fn deposit_open(n: u8) -> LedgerOperation {
    LedgerOperation::DepositOpen {
        deposit_id: [n; 16],
        descriptor: "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)"
            .to_string(),
        fees: None,
        transfer_fees: None,
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_update_just_appended_is_signed_and_only_once() {
    let net = TestNet::new(100).await;
    let a = net.node(1).await;
    let chain = Chain::open(&a.kp, "bcrt1qsignonce", 1_000_000, 300_000);
    a.hold(&chain);
    let id = hex::encode(chain.id);
    let arc = a.node.handler.ledgers.lock().unwrap()[&id].clone();

    let appended = {
        let mut l = arc.write().unwrap();
        l.append_operation_with_block(deposit_open(1), 20, [7; 32])
            .unwrap();
        let k = super::Node::appended_key(&l).unwrap();
        // not the update appended: refused, nothing signed
        assert!(a
            .node
            .sign_appended_held(&mut l, &id, (k.0, [9; 32]))
            .is_err());
        assert_eq!(l.history.last().unwrap().operator_signature, [0u8; 64]);
        a.node.sign_appended_held(&mut l, &id, k).unwrap();
        k
    };
    let first = arc
        .read()
        .unwrap()
        .history
        .last()
        .unwrap()
        .operator_signature;
    assert_ne!(first, [0u8; 64]);

    // a pass that appended nothing: the old update is never signed again
    let again = {
        let mut l = arc.write().unwrap();
        a.node.sign_appended_held(&mut l, &id, appended)
    };
    assert!(again.unwrap_err().to_string().contains("already signed"));
    assert!(a.node.sign_last_update(&id).is_err());
    assert_eq!(
        arc.read()
            .unwrap()
            .history
            .last()
            .unwrap()
            .operator_signature,
        first
    );

    // an update naming another operator_id is not ours to sign
    let mut l = arc.write().unwrap();
    l.append_operation_with_block(deposit_open(2), 21, [8; 32])
        .unwrap();
    l.history.last_mut().unwrap().operator_id = net.node(2).await.pk();
    assert!(a
        .node
        .sign_last_update_held(&mut l, &id)
        .unwrap_err()
        .to_string()
        .contains("another operator_id"));
}

/// Many passes race to sign the one appended update: exactly one signature is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn racing_signers_sign_an_update_once() {
    let net = TestNet::new(100).await;
    let a = net.node(1).await;
    let chain = Chain::open(&a.kp, "bcrt1qsignrace", 1_000_000, 300_000);
    a.hold(&chain);
    let id = hex::encode(chain.id);
    {
        let arc = a.node.handler.ledgers.lock().unwrap()[&id].clone();
        let mut l = arc.write().unwrap();
        l.append_operation_with_block(deposit_open(3), 20, [7; 32])
            .unwrap();
    }
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let node = a.node.clone();
            let id = id.clone();
            let b = barrier.clone();
            std::thread::spawn(move || {
                b.wait();
                node.sign_last_update(&id).is_ok()
            })
        })
        .collect();
    let ok = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|x| *x)
        .count();
    assert_eq!(ok, 1, "exactly one signer signs the appended update");
}
