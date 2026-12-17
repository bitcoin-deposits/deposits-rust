//! An entry signed after a confiscation hides what it was built from, and then only its manifest
//! shows it was honest (regtest c57e78a0: none on the relay, and its signers stand accused). The
//! relay here loses every manifest; whoever signed brings it back.

use super::named_dispute_tests::{enter_lower_late, judged, Spread};
use super::test_net::{lose, mute};
use super::*;
use bitcoin::hashes::Hash;
use std::time::Duration;

fn is_manifest(e: &nostr_sdk::Event) -> bool {
    e.kind.as_u16() == deposits_nostr::KIND_CHALLENGE_ANSWER && e.content.contains("\"arms\"")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_manifest_the_relay_lost_comes_back_from_whoever_signed() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    let judge = s.net.node(77).await;
    let ups = judge.node.fetch_settled_updates(&s.id).await;
    enter_lower_late(&s, &ups).await;
    assert_eq!(judged(&s, &judge, &tx, h).await, (true, false));
    lose(&s.net.relay, is_manifest);
    assert_eq!(
        judged(&s, &judge, &tx, h).await,
        (false, false),
        "nothing else excuses it"
    );

    // every signer, not only its builder, puts back what is missing, and nothing that is not
    let holders: Vec<_> =
        s.ms.iter()
            .filter(|m| !m.node.kept_manifests.lock().unwrap().is_empty())
            .collect();
    assert!(holders.len() > 1, "{}", holders.len());
    for m in &holders {
        lose(&s.net.relay, is_manifest);
        mute(&s.net.relay, true);
        assert_eq!(m.node.mend_manifests(true).await, 0, "an unfinished read");
        mute(&s.net.relay, false);
        assert!(m.node.mend_manifests(true).await > 0);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(judged(&s, &judge, &tx, h).await, (true, false));
        assert_eq!(m.node.mend_manifests(true).await, 0, "all there");
        lose(&s.net.relay, is_manifest);
        assert_eq!(m.node.mend_manifests(false).await, 0, "within the hour");
    }

    // and one that restarted answers the challenge of the spend with it
    let mut again = None;
    for seed in 10..40 {
        let dir = s.net.config(seed).data_dir;
        if !super::manifests::load(&dir).is_empty() {
            again = Some(s.net.node(seed).await);
            break;
        }
    }
    let again = again.expect("it is on disk");
    again.hold(&s.chain);
    lose(&s.net.relay, is_manifest);
    assert_eq!(judged(&s, &judge, &tx, h).await, (false, false));
    let anchor = deposits_core::tapscript_reserves::anchor_of(&tx).unwrap();
    judge
        .node
        .nostr
        .publish_spend_challenge_event(
            deposits_nostr::KIND_SPEND_CHALLENGE,
            &s.id,
            &hex::encode(tx.compute_txid().to_byte_array()),
            &hex::encode(anchor),
            &[],
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    again.node.answer_spend_challenges().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        judged(&s, &judge, &tx, h).await,
        (true, false),
        "its signer answered with its manifest"
    );
}
