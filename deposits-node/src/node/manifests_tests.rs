//! An entry signed after a confiscation hides what it was built from, and then only its manifest
//! shows it was honest (regtest c57e78a0: none on the relay, and its signers stand accused). The
//! relay here loses every manifest; whoever signed brings it back.

use super::named_dispute_tests::{enter_lower_late, judged, Spread};
use super::test_net::{lose, mute};
use super::verified_inbound_tests::kp;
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
    // a send does not wait for the relay to have it
    for _ in 0..100 {
        if judge.node.fetch_settled_updates(&s.id).await.len() > ups.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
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

/// Anyone signs an operation that does not decode, under any ledger's id: its type is its first bytes.
/// In cl-deposits one made every judge fail, and an honest confiscation nobody could judge was taken for
/// one nobody answered for. Here it changes nothing, whoever signed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_that_does_not_decode_stops_no_judge() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.mine(1);
    let ups = s.ms[1].node.fetch_dispute_whole(&s.id).await.unwrap();
    let mut n = 0;
    for kind in [12u8, 54, 57, 32] {
        let Some(like) = ups
            .iter()
            .find(|u| u.message.get(2) == Some(&kind) || u.message.first() == Some(&kind))
        else {
            continue;
        };
        for by in [kp(200), s.ms[2].kp, kp(1)] {
            let mut u = like.clone();
            u.operator_id = by.public_key();
            u.message.truncate(6);
            u.cosignatures.clear();
            u.operator_signature = bitcoin::secp256k1::Secp256k1::new()
                .sign_schnorr_no_aux_rand(
                    &bitcoin::secp256k1::Message::from_digest(u.operator_digest()),
                    &by,
                )
                .serialize();
            u.content_hash = u.compute_hash();
            assert!(
                <deposits_core::messages::LedgerOperation as deposits_core::TlvDecode>::tlv_decode(
                    &u.message
                )
                .is_err()
            );
            s.publish(&s.ms[1], &u).await;
            n += 1;
        }
    }
    assert!(n >= 9, "{n}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    // it neither keeps the members from confiscating, nor a judge from excusing it
    let (tx, h) = s.confiscate(0).await;
    let judge = s.net.node(77).await;
    assert_eq!(judged(&s, &judge, &tx, h).await, (true, true));
    assert!(s.excused(&judge, &tx, h).await);
}
