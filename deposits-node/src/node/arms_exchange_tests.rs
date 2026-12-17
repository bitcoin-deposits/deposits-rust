//! Builder and voters that hold different arms (arms_exchange.rs), by whole nodes. Every member's
//! signature is needed here, so one that holds other arms than the builder stops the confiscation.

use super::named_dispute_tests::{arms_by_hand, convicts, Spread};
use super::test_net::{cap, give};
use super::*;
use deposits_core::vault_spend::op_is;
use deposits_core::SignedLedgerUpdate;
use nostr_sdk::{EventBuilder, Keys, Kind, Tag, Timestamp};
use std::time::Duration;

/// What member `i` signed in the dispute, entry first.
async fn chain_by(s: &Spread, i: usize) -> Vec<SignedLedgerUpdate> {
    for _ in 0..50 {
        let ups = s.ms[0].node.fetch_settled_updates(&s.id).await;
        let mut out: Vec<_> = (ups.into_iter())
            .filter(|u| u.operator_id == s.ms[i].pk())
            .filter(|u| op_is(&u.message, 54) || op_is(&u.message, 57))
            .collect();
        out.sort_by_key(|u| u.sequence_number);
        if out.iter().any(|u| op_is(&u.message, 57)) {
            return out;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("member {i} has not armed");
}

/// The relays keep `ups` from member `i`.
fn hide(s: &Spread, i: usize, ups: &[SignedLedgerUpdate]) {
    let mut ex = s.ms[i].node.arms_exchange.lock().unwrap();
    ex.hidden.extend(ups.iter().map(|u| u.chain_hash()));
}

/// Three members in the dispute.
async fn entered() -> Spread {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    s
}

/// Member `by` proposes and collects until the vault is spent, for at most `secs`: the spend, and
/// how many proposals it took.
async fn proposes(s: &Spread, by: usize, secs: u64) -> (Option<bitcoin::Transaction>, usize) {
    let n = &s.ms[by].node;
    let mut asked = std::collections::HashSet::new();
    let until = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < until {
        n.initiate_confiscations().await;
        asked.extend(
            (n.pending_confiscations.lock().unwrap().values()).map(|p| p.request_id.clone()),
        );
        n.collect_confiscation_signatures().await;
        if let Some(tx) = s.net.chain.spender(s.vault) {
            return (Some(tx), asked.len());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (None, asked.len())
}

/// The vault is spent within the two minutes a proposal waits, over all three arms, and excused.
async fn all_three(s: &Spread, by: usize, proposals: usize) {
    let (tx, n) = proposes(s, by, 110).await;
    let tx = tx.expect("confiscated without waiting for the proposal to lapse");
    assert_eq!(n, proposals, "proposals");
    s.mine(1);
    let h = s.net.chain.tip();
    let judge = s.net.node(77).await;
    assert!(s.excused(&judge, &tx, h).await);
    assert!(!convicts(s, &judge, &tx, h, &s.ms[by]).await);
    assert_eq!(s.drawn(&judge, &tx, h).await, 3);
}

/// A relay keeps the third member's arm from the builder, from a voter, or a different one from each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_lacks_an_arm_is_sent_it() {
    // (kept from the builder, kept from a voter, proposals)
    for (builder, voter, proposals) in [
        (vec![2], vec![], 2),
        (vec![], vec![2], 2),
        (vec![2], vec![1], 2),
    ] {
        let s = entered().await;
        for (who, whose) in [(0, &builder), (if voter == [1] { 2 } else { 1 }, &voter)] {
            for i in whose {
                let c = chain_by(&s, *i).await;
                hide(&s, who, &c);
            }
        }
        s.mine(5);
        // the third case: the voter lacks member 1's arm, the builder member 2's
        let proposals = if builder == [2] && voter == [1] { 3 } else { proposals };
        all_three(&s, 0, proposals).await;
    }
}

/// A member left behind enters again, and the relays keep that from the builder, which would draw
/// without it from the same fork point. A voter sends it. The arm window ends where it did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_that_entered_again_unseen_is_in_the_next_proposal() {
    let s = Spread::new().await;
    for (i, lvs) in [(0, s.low), (1, s.tip), (2, s.tip)] {
        s.dispute(i, lvs).await;
    }
    s.settle().await;
    let first = chain_by(&s, 0).await;
    let n = &s.ms[2].node;
    let closes = n.arm_window_closes(&s.id, &n.fetch_settled_updates(&s.id).await);
    assert!(closes.is_some());
    s.ms[0].node.auto_rearm_disputes().await;
    s.settle().await;
    let mut again = chain_by(&s, 0).await;
    again.retain(|u| first.iter().all(|f| f.chain_hash() != u.chain_hash()));
    assert!(again.iter().any(|u| op_is(&u.message, 57)));
    let after = n.arm_window_closes(&s.id, &n.fetch_settled_updates(&s.id).await);
    assert_eq!(after, closes);
    hide(&s, 1, &again);
    s.mine(6);
    all_three(&s, 1, 2).await;
}

/// One member signs two arms at one sequence, and shows the builder one and a voter the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_arms_of_one_member_hold_nobody_up() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    let first = chain_by(&s, 2).await;
    arms_by_hand(&s, 2, s.tip, s.net.chain.tip()).await;
    let both = chain_by(&s, 2).await;
    let (a, b): (Vec<_>, Vec<_>) = (both.iter().cloned())
        .partition(|u| first.iter().any(|f| f.chain_hash() == u.chain_hash()));
    assert!(a.iter().any(|u| op_is(&u.message, 57)) && b.iter().any(|u| op_is(&u.message, 57)));
    hide(&s, 0, &b);
    hide(&s, 1, &a);
    s.mine(6);
    all_three(&s, 0, 2).await;
}

/// The third member publishes without end. A builder that reads what it signed before the flood and
/// voters that read it after do not hold the same, and the other way round; what either had, the
/// other is sent, and the arm counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_between_two_reads_takes_nobodys_arm() {
    for had in [vec![0], vec![1], vec![0, 1]] {
        let s = entered().await;
        let arm = chain_by(&s, 2).await;
        let keys = Keys::new(s.ms[2].kp.secret_key().into());
        let now = Timestamp::now().as_u64();
        let junk = |n: u64| {
            EventBuilder::new(Kind::Custom(9100), format!("{n}"))
                .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
                .tag(Tag::parse(["t", "57"]).unwrap())
                .custom_created_at(Timestamp::from(now + 10 + n / 600))
                .sign_with_keys(&keys)
                .unwrap()
        };
        give(&s.net.relay, (0..3_000).map(junk).collect());
        cap(&s.net.relay, 500);
        // how much of a flood a read gets through is a matter of luck: these got to the arm, the other not
        for i in (0..2).filter(|i| !had.contains(i)) {
            hide(&s, i, &arm);
        }
        let holds = |ups: &[SignedLedgerUpdate]| {
            ups.iter()
                .any(|u| op_is(&u.message, 57) && u.operator_id == s.ms[2].pk())
        };
        for i in 0..2 {
            let ups = s.ms[i].node.fetch_dispute_whole(&s.id).await.unwrap();
            assert_eq!(holds(&ups), had.contains(&i), "member {i}");
        }
        s.mine(5);
        let (tx, _) = proposes(&s, 0, 110).await;
        let tx = tx.expect("confiscated");
        s.mine(1);
        let h = s.net.chain.tip();
        // whoever names the arm of a member that floods publishes it, under its own key
        let signed = s.ms[1].node.nostr.client();
        let about = nostr_sdk::Filter::new()
            .kind(Kind::Custom(9100))
            .custom_tag(crate::nostr::TAG_SEQUENCE, [arm[0].sequence_number.to_string()]);
        let copies = signed
            .fetch_events(vec![about], Some(Duration::from_secs(5)))
            .await
            .unwrap();
        let entry = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .encode(deposits_core::TlvEncode::tlv_encode(&arm[0]))
        };
        let by: std::collections::HashSet<_> =
            copies.iter().filter(|e| e.content == entry).map(|e| e.pubkey).collect();
        let builder = s.ms[0].pk().x_only_public_key().0.serialize();
        assert!(by.iter().any(|k| k.to_bytes() == builder), "{by:?}");
        let judge = s.net.node(77).await;
        judge.hold(&s.chain);
        let ups = judge.node.fetch_dispute_whole(&s.id).await.unwrap();
        assert!(holds(&ups));
        let ups = judge.node.with_held(&s.id, ups);
        let m = judge.node.arm_manifests(&s.id, 1, &ups, None).await.unwrap();
        assert!(m.iter().any(|m| m.len() == 3), "{m:?}");
        let named = judge.node.named_disputes(&ups, &m, Some(h)).await;
        super::confiscation_rebuild::rebuild_matching_manifest(
            &*judge.node.wallet.chain_backend(),
            &s.chain.id,
            bitcoin::Network::Regtest,
            &tx,
            Some(h),
            &named,
        )
        .unwrap();
    }
}

/// A quorum whose builder, or one of whose voters, runs a build from before the exchange confiscates
/// as it did, where all hold the same arms; and where they don't, it waits as it did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_from_before_signs_and_is_signed_for() {
    for old in [0, 1] {
        let s = entered().await;
        s.ms[old].node.arms_exchange.lock().unwrap().before = true;
        let c = chain_by(&s, 2).await;
        hide(&s, 0, &c);
        s.mine(5);
        let (tx, _) = proposes(&s, 0, 15).await;
        // an old builder doesn't read the answer; a new one hears the new voter's
        if old == 0 {
            assert!(tx.is_none(), "it proposes without the arm");
            s.ms[0].node.arms_exchange.lock().unwrap().hidden.clear();
            s.ms[0].node.pending_confiscations.lock().unwrap().clear();
            all_three(&s, 0, 1).await;
        } else {
            let tx = tx.expect("the other voter sends the arm");
            s.mine(1);
            assert!(s.excused(&s.ms[2], &tx, s.net.chain.tip()).await);
        }
    }
}

/// A voter signs nothing while the arm window is open by its own chain, whoever proposes: an arm
/// dated back could come in until then. Two blocks are allowed for a tip that lags.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposal_before_the_window_closes_is_not_signed() {
    let s = entered().await;
    let n = &s.ms[1].node;
    let ups = n.fetch_dispute_whole(&s.id).await.unwrap();
    let closes = n.arm_window_closes(&s.id, &ups).unwrap();
    let all: Vec<_> = (ups.iter())
        .filter(|u| op_is(&u.message, 57))
        .map(|u| (u.operator_id, u.sequence_number, Some(u.operator_digest())))
        .collect();
    while s.net.chain.tip() < closes {
        let vote = n.dispute_proposed(&ups, &all).await;
        let early = s.net.chain.tip() + 2 < closes;
        assert_eq!(vote.is_err(), early, "{:?}", vote.err());
        if let Err(e) = n.dispute_proposed(&ups, &all).await {
            assert!(e.why.starts_with("not yet: the arm window"), "{}", e.why);
        }
        s.mine(1);
    }
}

/// An attachment is held to its size before anything in it is read, and one voter is heeded once for
/// each proposal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attachment_is_bounded() {
    use super::arms_exchange::{read_attached, MOST_ATTACHED};
    use base64::Engine;
    let s = entered().await;
    let b64 = |u: &SignedLedgerUpdate| {
        base64::engine::general_purpose::STANDARD.encode(deposits_core::TlvEncode::tlv_encode(u))
    };
    let chain: Vec<String> = chain_by(&s, 2).await.iter().map(b64).collect();
    assert_eq!(read_attached(&serde_json::json!(chain), &s.id).len(), chain.len());
    assert!(read_attached(&serde_json::json!(chain), &"00".repeat(32)).is_empty());
    let mut large = chain.clone();
    large.push("A".repeat(MOST_ATTACHED * 4 / 3 + 8));
    assert!(read_attached(&serde_json::json!(large), &s.id).is_empty());
    let many = vec![chain[0].clone(); 129];
    assert!(read_attached(&serde_json::json!(many), &s.id).is_empty());
    // a voter that lacks what it was just sent, or says nothing new, has us propose nothing at once
    let n = &s.ms[0].node;
    let arm = (s.ms[2].pk(), 9, Some([1; 32]));
    let says = serde_json::json!({ "lacks": super::armers::manifest_json(&[arm]) });
    assert!(n.heed_refusal(&s.id, &says, &[arm], &[]));
    assert!(!n.heed_refusal(&s.id, &says, &[arm], &[arm]));
    assert!(!n.heed_refusal(&s.id, &serde_json::json!({}), &[arm], &[]));
    let again = (0..40).filter(|_| n.heed_refusal(&s.id, &says, &[arm], &[])).count();
    assert!(again < 20, "{again} proposals at once");
}

/// After a flood, the rounds after the first go on: the drawn winner never claims, and it publishes
/// without end. The two others arm round 2, one of them lacks the other's arm, is sent it, and the
/// round is drawn between both and claimed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_round_after_a_flood_counts_every_arm() {
    let s = Spread::new().await;
    let (w, tx, h) = super::named_dispute_tests::unclaimed(&s).await;
    let lottery = bitcoin::OutPoint::new(tx.compute_txid(), 0);
    let others: Vec<usize> = (0..3).filter(|i| *i != w).collect();
    let keys = Keys::new(s.ms[w].kp.secret_key().into());
    let now = Timestamp::now().as_u64();
    let junk = |n: u64| {
        EventBuilder::new(Kind::Custom(9100), format!("{n}"))
            .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
            .tag(Tag::parse(["t", "57"]).unwrap())
            .custom_created_at(Timestamp::from(now + 10 + n / 50))
            .sign_with_keys(&keys)
            .unwrap()
    };
    give(&s.net.relay, (0..800).map(junk).collect());
    cap(&s.net.relay, 100);
    s.mine(h + 145 - s.net.chain.tip());
    let second = |u: &&SignedLedgerUpdate| {
        use deposits_core::messages::LedgerOperation;
        matches!(
            deposits_core::TlvDecode::tlv_decode(&u.message),
            Ok(LedgerOperation::DisputeArmed { rearm_round: Some(2), .. })
        )
    };
    let before = s.ms[w].node.fetch_dispute_whole(&s.id).await.unwrap();
    let closes = s.ms[w].node.arm_window_closes(&s.id, &before);
    assert!(closes.is_some());
    let until = std::time::Instant::now() + Duration::from_secs(500);
    let (mut arms, mut proposed) = (Vec::new(), None);
    while proposed.is_none() && std::time::Instant::now() < until {
        // what a node has proposed is kept per process, which here is every node's: one proposes
        for i in &others[..if arms.len() == 2 { 1 } else { 2 }] {
            let _ = s.ms[*i].node.drive_rearm(&s.id).await;
            super::rearm::rearm_done().lock().unwrap().clear();
        }
        if arms.len() < 2 {
            let ups = s.ms[w].node.fetch_dispute_whole(&s.id).await.unwrap();
            arms = ups.iter().filter(second).cloned().collect();
            let theirs: Vec<_> = (arms.iter().cloned())
                .filter(|u| u.operator_id == s.ms[others[1]].pk())
                .collect();
            hide(&s, others[0], &theirs);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        s.mine(1);
        proposed = s.net.chain.spender(lottery);
    }
    let round2 = proposed.expect("the round is drawn");
    assert_eq!(arms.len(), 2);
    let ups = s.ms[w].node.fetch_dispute_whole(&s.id).await.unwrap();
    assert_eq!(
        s.ms[w].node.arm_window_closes(&s.id, &ups),
        closes,
        "an arm of a later round does not open the dispute's own window again"
    );
    let named = (s.ms[w].node)
        .arm_manifests(&s.id, 2, &ups, Some(round2.compute_txid()))
        .await
        .unwrap();
    assert!(!named.is_empty() && named.iter().all(|m| m.len() == 2), "{named:?}");
}
