//! A confiscation over entries that name different sequences, by whole nodes (test_net.rs): the
//! proposer, the voters and every judge read the dispute the proposer's arm manifest names
//! (DEP-03 §Arm manifests). The builder and the voter each took the amount from their own fork
//! once, and nothing ran them.

use super::acquisition_tests::{kp, with_vault};
use super::test_net::{Chain, FakeChain, TestNet, TestNode};
use super::*;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Keypair;
use bitcoin::{OutPoint, Transaction};
use deposits_core::messages::LedgerOperation;
use deposits_core::SignedLedgerUpdate;

const RES: u64 = 20_000_000_000;
const COL: u64 = 30_000_000_000;

/// `c`'s state at its tip.
pub(super) fn state(c: &Chain) -> deposits_core::types::LedgerState {
    deposits_core::ledger::Ledger::from_export(deposits_core::validation::LedgerExport::new(
        c.id,
        0,
        c.opener,
        c.reserves.clone(),
        c.updates.clone(),
        c.updates.last().unwrap().block_height,
    ))
    .unwrap()
    .state
}

/// An expired ledger owing 2,000 sats, then 8,000, all of it cosigned: its three members run
/// nodes, the first disputing it at the first credit and the others at its tip.
pub(super) struct Spread {
    pub net: TestNet,
    pub chain: Chain,
    pub id: String,
    pub ms: Vec<TestNode>,
    pub low: u64,
    pub tip: u64,
    pub vault: OutPoint,
}

impl Spread {
    pub async fn new() -> Spread {
        Self::with_behind(&[]).await
    }

    /// The same, where the members `behind` hold the chain only to `low`, and so does the relay:
    /// the operator has kept the finished credit from them.
    pub async fn with_behind(behind: &[usize]) -> Spread {
        Self::sized(behind, 3).await
    }

    /// The same, of `size` members.
    pub async fn sized(behind: &[usize], size: usize) -> Spread {
        // A ledger and coins of its own each time: what a node published, what it excused and what it
        // found of a pledge are remembered by txid for the whole process, and two equal worlds would
        // answer for each other.
        static WORLDS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
        let n = WORLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let net = TestNet::new(1010).await;
        net.chain
            .world
            .store(n, std::sync::atomic::Ordering::Relaxed);
        let mut ms = Vec::new();
        // of even keys, the only ones a cl-deposits node has (confiscation_proposal.json)
        for seed in 10.. {
            let m = net.node(seed).await;
            if m.pk().serialize()[0] == 2 {
                ms.push(m);
            }
            if ms.len() == size {
                break;
            }
        }
        let op = kp(1);
        let own = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
        let quorum: Vec<(Keypair, String)> =
            ms.iter().map(|m| (m.kp, hex::encode(own(m).id))).collect();
        let mut c = with_vault(
            &net,
            &op,
            &format!("bcrt1qspread{n}"),
            &quorum,
            1000,
            RES,
            COL,
        );
        let signers: Vec<&Keypair> = quorum.iter().map(|(k, _)| k).collect();
        let (mut low, mut h) = (0, 300);
        for (seed, sats) in [(99u8, 2_000u64), (98, 6_000)] {
            low = c.updates.len() as u64 - 1;
            let descriptor = format!("pk({})", kp(seed).public_key());
            let deposit_id = deposits_core::compute_deposit_id(&descriptor);
            for step in [
                LedgerOperation::DepositOpen {
                    deposit_id,
                    descriptor,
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
                },
                LedgerOperation::OnchainCredit {
                    txid: [seed; 32],
                    vout: 0,
                    deposit_id,
                    amount: sats * 1000,
                    funding_address: "bcrt1qfund".into(),
                    commitment: None,
                },
            ] {
                let step = state(&c).fill_balance_commitments_at(step, h);
                c.push(&op, step, h, &signers);
                h += 1;
            }
        }
        let vault = c
            .ops()
            .into_iter()
            .find_map(|o| match o {
                LedgerOperation::QuorumBegin {
                    new_outpoint_txid,
                    new_outpoint_vout,
                    ..
                } => Some(OutPoint::new(
                    bitcoin::Txid::from_byte_array(new_outpoint_txid),
                    new_outpoint_vout,
                )),
                _ => None,
            })
            .unwrap();
        let mut early = c.clone();
        early.updates.truncate(low as usize + 1);
        for (i, m) in ms.iter_mut().enumerate() {
            net.chain.fund(m.script(), 60_000_000);
            m.hold(&own(m));
            m.hold(if behind.contains(&i) { &early } else { &c });
            m.start().await;
            m.node
                .subscribe_to_ledger(&hex::encode(c.id))
                .await
                .unwrap();
        }
        let s = Spread {
            id: hex::encode(c.id),
            low,
            tip: c.updates.len() as u64 - 1,
            chain: c,
            net,
            ms,
            vault,
        };
        let out = if behind.is_empty() { &s.chain } else { &early };
        for u in &out.updates {
            s.publish(&s.ms[0], u).await;
        }
        s.mine(1);
        s
    }

    pub fn mine(&self, n: u32) {
        self.net.mine(n, &self.ms.iter().collect::<Vec<_>>());
    }

    pub async fn publish(&self, by: &TestNode, u: &SignedLedgerUpdate) {
        by.node
            .nostr
            .broadcast_ledger_update_at(u, None)
            .await
            .unwrap();
    }

    /// Member `i` disputes the lapsed quorum at `lvs` and arms, as `auto_dispute_expired_quorums`
    /// has it do at its tip.
    pub async fn dispute(&self, i: usize, lvs: u64) {
        let at = self.ms[i].node.wallet.fetch_block_info().unwrap();
        self.ms[i]
            .node
            .auto_arm_for_dispute_with_anchor(&self.id, lvs, Some((at.1, at.0)))
            .await
            .unwrap();
    }

    /// Member `by` confiscates and the others sign, until the vault is spent and the spend
    /// confirmed. On a starved host a member signs half a minute after it is asked, and a proposal
    /// made before the third arm was read is refused, and made again two minutes later.
    pub async fn confiscate(&self, by: usize) -> (Transaction, u32) {
        // once the arm window has closed, six blocks after the first entry
        self.mine(5);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(300);
        while self.net.chain.spender(self.vault).is_none() && std::time::Instant::now() < until {
            self.ms[by].node.initiate_confiscations().await;
            self.ms[by].node.collect_confiscation_signatures().await;
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        let tx = self.net.chain.spender(self.vault).expect("confiscated");
        self.mine(1);
        (tx, self.net.chain.tip())
    }

    /// Whether `judge`, reading only the relay and the chain, finds `tx` an honest confiscation.
    pub async fn excused(&self, judge: &TestNode, tx: &Transaction, h: u32) -> bool {
        judge
            .node
            .authorised_confiscation_spend(&self.id, tx, Some(h))
            .await
    }
}

impl Spread {
    /// Where member `i`'s entry that counts forks from, and what the ledger owes on that fork: what
    /// it would operate if it won.
    fn would_win(&self, i: usize) -> (u64, u64) {
        let h = &self.ms[i].node.handler;
        let k = h.find_our_fork(&self.id).expect("it entered");
        let owed = h.ledgers.lock().unwrap()[&k]
            .read()
            .unwrap()
            .state
            .total_deposit_balance();
        (
            super::fork_publish::fork_key_last_valid_seq(&k).unwrap(),
            owed / 1000,
        )
    }

    pub(super) async fn settle(&self) {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        self.mine(1);
    }

    /// Whether some proposal of `by` is signed and broadcast within a few tries.
    async fn confiscates(&self, by: usize) -> bool {
        for _ in 0..8 {
            self.ms[by].node.initiate_confiscations().await;
            self.ms[by].node.collect_confiscation_signatures().await;
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            if self.net.chain.spender(self.vault).is_some() {
                return true;
            }
        }
        false
    }

    /// How many arms the published manifest that rebuilds `tx` names.
    pub(super) async fn drawn(&self, judge: &TestNode, tx: &Transaction, h: u32) -> usize {
        let n = &judge.node;
        let ups = n.fetch_settled_updates(&self.id).await;
        let manifests = n.arm_manifests(&self.id, 1, &ups, None).await.unwrap();
        let named = n.named_disputes(&ups, &manifests, Some(h)).await;
        let i = super::confiscation_rebuild::rebuild_matching_manifest(
            &*n.wallet.chain_backend(),
            &self.chain.id,
            bitcoin::Network::Regtest,
            tx,
            Some(h),
            &named,
        )
        .unwrap();
        named[i].manifest.len()
    }
}

/// Two members at the tip and one that names the credit before: it enters again at the tip, and
/// whoever proposes, all three may win, each owing every sat that was cosigned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_behind_enters_again_and_may_win() {
    for by in [0, 1] {
        let s = Spread::new().await;
        for (i, lvs) in [(0, s.low), (1, s.tip), (2, s.tip)] {
            s.dispute(i, lvs).await;
        }
        s.settle().await;
        assert_eq!(s.would_win(0), (s.low, 2_000));
        s.ms[0].node.auto_rearm_disputes().await;
        s.settle().await;
        let (tx, h) = s.confiscate(by).await;
        assert_eq!(tx.output[0].value.to_sat(), 8_000, "owed at the fork point");
        assert_eq!(
            s.drawn(&s.ms[1], &tx, h).await,
            3,
            "all three are in the draw"
        );
        for i in 0..3 {
            assert_eq!(s.would_win(i), (s.tip, 8_000));
            assert!(s.excused(&s.ms[i], &tx, h).await);
        }
    }
}

/// The others wait for a member left behind from when it saw that, not from when it is first asked to
/// sign: that is after the arm window, and they would wait through a second one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_time_to_enter_again_counts_from_when_it_is_seen() {
    let s = Spread::new().await;
    for (i, lvs) in [(0, s.low), (1, s.tip), (2, s.tip)] {
        s.dispute(i, lvs).await;
    }
    s.settle().await;
    let seen = s.net.chain.tip();
    s.ms[0].node.auto_rearm_disputes().await;
    let kept = std::fs::read(s.ms[0].node.data_dir.join("outrun_waits.json")).expect("noted");
    let kept: std::collections::BTreeMap<String, Vec<(String, u32)>> =
        serde_json::from_slice(&kept).unwrap();
    let since: Vec<u32> = kept.values().flatten().map(|w| w.1).collect();
    assert_eq!(since, [seen]);
}

/// The same member never enters again: its low entry moves nothing and is in no draw. It signs
/// nothing for `dispute_arm_blocks`, the time it would need, and then it does. Its own pass never runs
/// here, so it sees that it was left behind when it is first asked: the test asks once the arm window
/// has closed, and mines past that wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_stays_behind_loses_and_holds_nobody_up_for_good() {
    let s = Spread::new().await;
    for (i, lvs) in [(0, s.low), (1, s.tip), (2, s.tip)] {
        s.dispute(i, lvs).await;
    }
    s.settle().await;
    s.mine(6); // the arm window has closed, and it is asked
    assert!(
        !s.confiscates(1).await,
        "member 0 is given time to enter again"
    );
    s.mine(super::rearm::DEFAULT_DISPUTE_ARM_BLOCKS);
    // the proposer gives up on unanswered requests after two minutes, and asks again
    s.ms[1].node.pending_confiscations.lock().unwrap().clear();
    // a voter signs from nowhere but the highest entry it holds
    let ups = s.ms[2].node.fetch_settled_updates(&s.id).await;
    let low = arms_of(&ups, &[&s.ms[0]]);
    let e = s.ms[2].node.dispute_proposed(&ups, &low).await.unwrap_err().why;
    assert!(
        e.contains(&format!("the proposal forks from {}", s.low)),
        "{e}"
    );
    let (tx, h) = s.confiscate(1).await;
    assert_eq!(tx.output[0].value.to_sat(), 8_000);
    assert_eq!(
        s.drawn(&s.ms[2], &tx, h).await,
        2,
        "the low entry is in no draw"
    );
    // a judge that knows only the reading before the rule: by the manifest it excuses this, by
    // every entry it does not (the register's "A node from before the rule")
    let chain = s.ms[2].node.wallet.chain_backend();
    let ups = s.ms[2].node.fetch_settled_updates(&s.id).await;
    let manifests = s.ms[2]
        .node
        .arm_manifests(&s.id, 1, &ups, None)
        .await
        .unwrap();
    let mut named = s.ms[2].node.named_disputes(&ups, &manifests, Some(h)).await;
    named.retain(|d| !d.reading.supported);
    let net = bitcoin::Network::Regtest;
    let lid = &s.chain.id;
    let by_manifest = super::confiscation_rebuild::rebuild_matching_manifest(
        &*chain,
        lid,
        net,
        &tx,
        Some(h),
        &named,
    );
    assert!(by_manifest.is_ok(), "{by_manifest:?}");
    let old = deposits_core::fork_support::lowest_of_every_entry(&ups).unwrap();
    let grounds = s.ms[2].node.grounds_verdicts(&old).await;
    let by_all = super::confiscation_rebuild::rebuild_set_in(
        &*chain,
        lid,
        &old,
        net,
        &tx,
        Some(h),
        &grounds,
        None,
    );
    assert!(by_all.is_err());
    for i in [1, 2] {
        assert_eq!(s.would_win(i), (s.tip, 8_000));
    }
    for m in &s.ms {
        assert!(s.excused(m, &tx, h).await);
    }
}

/// The operator keeps the finished credit from two members until the arm window of their dispute
/// is long over; the third, which it told, then enters there and proposes alone. Nobody signs: not
/// while they do not hold the credit, nor once it is published, until they have entered again, also
/// when they restart meanwhile. Then all three are in the draw.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withheld_update_shuts_nobody_out() {
    let s = Spread::with_behind(&[0, 1]).await;
    for i in [0, 1] {
        s.dispute(i, s.low).await;
    }
    s.settle().await;
    s.mine(super::rearm::DEFAULT_DISPUTE_ARM_BLOCKS + 2);
    s.dispute(2, s.tip).await;
    s.settle().await;
    // what the third member would send: its own arm and no other
    let ups = s.ms[0].node.fetch_settled_updates(&s.id).await;
    let alone = arms_of(&ups, &[&s.ms[2]]);
    for i in [0, 1] {
        let e = s.ms[i]
            .node
            .dispute_proposed(&ups, &alone)
            .await
            .unwrap_err().why;
        assert!(
            !e.contains("enter again"),
            "it does not hold the credit: {e}"
        );
    }
    // the third runs our software: it publishes what its entry rests on
    s.ms[2].node.auto_rearm_disputes().await;
    s.settle().await;
    let ups = s.ms[0].node.fetch_settled_updates(&s.id).await;
    for i in [0, 1] {
        let e = s.ms[i]
            .node
            .dispute_proposed(&ups, &alone)
            .await
            .unwrap_err().why;
        assert!(
            e.contains("enter again"),
            "it signs its own place away: {e}"
        );
        let until = e.split("before ").nth(1).unwrap()[..4].to_string();
        s.mine(1);
        // the wait is the one on disk, not one that starts over
        let again = s.ms[i]
            .node
            .dispute_proposed(&ups, &alone)
            .await
            .unwrap_err().why;
        assert!(
            again.contains(&format!("before {until}")),
            "{e}; then {again}"
        );
        let kept = std::fs::read_to_string(s.ms[i].node.data_dir.join("outrun_waits.json"));
        assert!(kept.unwrap().contains(&s.id));
    }
    for i in [0, 1] {
        for _ in 0..20 {
            s.ms[i].node.auto_rearm_disputes().await;
            if s.would_win(i).0 == s.tip {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
        assert_eq!(s.would_win(i), (s.tip, 8_000));
    }
    s.settle().await;
    let (tx, h) = s.confiscate(2).await;
    assert_eq!(tx.output[0].value.to_sat(), 8_000);
    assert_eq!(s.drawn(&s.ms[0], &tx, h).await, 3);
}

/// The manifest that names the arm of each of `who` and no other.
fn arms_of(ups: &[SignedLedgerUpdate], who: &[&TestNode]) -> Vec<super::armers::NamedArm> {
    let arm = |m: &&TestNode| {
        let u = ups.iter().find(|u| {
            u.operator_id == m.pk()
                && matches!(
                    deposits_core::TlvDecode::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeArmed { .. })
                )
        });
        let u = u.expect("armed");
        (u.operator_id, u.sequence_number, Some(u.operator_digest()))
    };
    who.iter().map(arm).collect()
}

/// A member whose entry stands at the fork point is not outrun by a proposal that leaves its arm
/// out: it has nothing to enter again for, and refuses for what is wrong with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_left_out_at_the_fork_point_does_not_wait() {
    let s = Spread::new().await;
    for i in [0, 1] {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    s.mine(super::rearm::DEFAULT_DISPUTE_ARM_BLOCKS + 2);
    s.dispute(2, s.tip).await;
    s.settle().await;
    let ups = s.ms[2].node.fetch_settled_updates(&s.id).await;
    let two = arms_of(&ups, &[&s.ms[0], &s.ms[1]]);
    let e = s.ms[2].node.dispute_proposed(&ups, &two).await.unwrap_err().why;
    assert!(e.contains("leaves out the armer"), "{e}");
    assert!(!s.ms[2].node.data_dir.join("outrun_waits.json").exists());
}

/// Finished updates released one at a time: a member waits for two of them, never for a third.
#[test]
fn updates_released_one_by_one_stall_nobody() {
    use super::confiscation_rebuild::outrun_until;
    let mut seen = Vec::new();
    assert_eq!(outrun_until(&mut seen, "a", 100, 6), Some(106));
    assert_eq!(
        outrun_until(&mut seen, "a", 104, 6),
        Some(106),
        "no new wait"
    );
    assert_eq!(outrun_until(&mut seen, "b", 105, 6), Some(111));
    assert_eq!(outrun_until(&mut seen, "c", 110, 6), None, "two is all");
    assert_eq!(outrun_until(&mut seen, "b", 110, 6), Some(111));
    assert_eq!(seen.len(), 2);
}

/// The operator alone signs a second update below 6,000 sats of cosigned deposits. Every member
/// forks from its own cosigned tip, so whoever wins owes them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncosigned_sibling_takes_no_deposit_out() {
    let s = Spread::new().await;
    let mut sibling = s.chain.clone();
    sibling.updates.truncate(s.low as usize + 1);
    let op = super::fork_support_tests::credit(97, 1)[0].clone();
    let op = state(&sibling).fill_balance_commitments_at(op, 300);
    sibling.push(&kp(1), op, 300, &[]);
    let ours = s.chain.updates[s.low as usize + 1].clone();
    let theirs = sibling.updates.last().unwrap().clone();
    s.publish(&s.ms[0], &theirs).await;
    for m in &s.ms {
        m.node
            .emit_equivocation_proof(ours.clone(), theirs.clone())
            .await;
    }
    s.settle().await;
    for i in 0..3 {
        assert_eq!(s.would_win(i), (s.tip, 8_000), "member {i}");
    }
    let (tx, h) = s.confiscate(0).await;
    assert_eq!(s.drawn(&s.ms[1], &tx, h).await, 3);
    let judge = s.net.node(77).await;
    assert!(s.excused(&judge, &tx, h).await);
}

/// What a judge that reads the relays afresh makes of `tx`: by their manifests, and without one.
pub(super) async fn judged(s: &Spread, judge: &TestNode, tx: &Transaction, h: u32) -> (bool, bool) {
    let n = &judge.node;
    let ups = n.fetch_settled_updates(&s.id).await;
    let manifests = n.arm_manifests(&s.id, 1, &ups, None).await.unwrap();
    let named = n.named_disputes(&ups, &manifests, Some(h)).await;
    let scope = deposits_core::rotation_order::dispute_scope_final(&ups, Some(h));
    let grounds = n.grounds_verdicts(&scope).await;
    let chain = n.wallet.chain_backend();
    let net = bitcoin::Network::Regtest;
    use super::confiscation_rebuild::{rebuild_matching, rebuild_matching_manifest};
    (
        rebuild_matching_manifest(&*chain, &s.chain.id, net, tx, Some(h), &named).is_ok(),
        rebuild_matching(&*chain, &s.chain.id, &ups, net, tx, Some(h), &grounds).is_ok(),
    )
}

/// An event `by` publishes: a manifest of `arms` as a Challenge Answer.
async fn publish_manifest(s: &Spread, by: &Keypair, arms: serde_json::Value, n: u64) {
    use nostr_sdk::{EventBuilder, Keys, Kind, SecretKey, Tag, Timestamp};
    let content = serde_json::json!({
        "challenged_ledger_id": s.id, "txid": hex::encode([n as u8; 32]), "anchor": "",
        "updates": [], "round": 1, "arms": arms,
    });
    let keys = Keys::new(SecretKey::from_slice(&by.secret_bytes()).unwrap());
    let event = EventBuilder::new(
        Kind::Custom(deposits_nostr::KIND_CHALLENGE_ANSWER),
        content.to_string(),
    )
    .tags([
        Tag::parse(["l", &s.id]).unwrap(),
        Tag::parse(["d", &s.id[..16]]).unwrap(),
    ])
    // newer than anything an honest signer published
    .custom_created_at(Timestamp::from(Timestamp::now().as_u64() + 10 + n))
    .sign_with_keys(&keys)
    .unwrap();
    s.ms[0].node.nostr.client().send_event(event).await.unwrap();
}

/// The first member signs, after the fact, a lower entry dated before the confiscation.
pub(super) async fn enter_lower_late(s: &Spread, ups: &[SignedLedgerUpdate]) {
    let mallory = &s.ms[0].kp;
    let mut late = Chain {
        updates: ups
            .iter()
            .filter(|u| u.operator_id == s.chain.opener && u.sequence_number <= s.low)
            .cloned()
            .collect(),
        ..s.chain.clone()
    };
    late.updates.sort_by_key(|u| u.sequence_number);
    let enter = ups
        .iter()
        .find(|u| {
            u.operator_id == mallory.public_key()
                && matches!(
                    deposits_core::TlvDecode::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeEnter { .. })
                )
        })
        .unwrap();
    let Ok(LedgerOperation::DisputeEnter {
        reason,
        anchor_block_hash,
        anchor_block_height,
        ..
    }) = deposits_core::TlvDecode::tlv_decode(&enter.message)
    else {
        unreachable!()
    };
    let op = LedgerOperation::DisputeEnter {
        last_valid_sequence: s.low,
        reason,
        anchor_block_hash,
        anchor_block_height,
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    late.push(mallory, op, enter.block_height, &[]);
    // At a sequence above all it signed, so that it is its latest.
    let u = late.updates.last_mut().unwrap();
    u.sequence_number = s.tip + 10;
    u.operator_signature = bitcoin::secp256k1::Secp256k1::new()
        .sign_schnorr_no_aux_rand(
            &bitcoin::secp256k1::Message::from_digest(u.operator_digest()),
            mallory,
        )
        .serialize();
    u.content_hash = u.compute_hash();
    let late = late.updates.last().unwrap().clone();
    s.publish(&s.ms[0], &late).await;
    // A send does not wait for the relay to store it (it is kept until confirmed): a judge that
    // read at once could read without it (1 run in 5, batch 4, 2026-12-22).
    relay_holds(&s.ms[1], &s.id, |ups| {
        ups.iter().any(|u| u.content_hash == late.content_hash)
    })
    .await;
}

/// Until `by` reads, of `ledger_id` on the relay, what `holds` asks for (at most 30 s).
pub(super) async fn relay_holds(
    by: &TestNode,
    ledger_id: &str,
    holds: impl Fn(&[SignedLedgerUpdate]) -> bool,
) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let ups = by.node.fetch_all_ledger_updates_paginated(ledger_id).await;
        if holds(&ups) {
            return;
        }
        assert!(std::time::Instant::now() < until, "the relay never held it");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// After an honest confiscation confirmed, one of its members signs a lower entry dated before
/// it, and it and a stranger each flood the relay with newer manifests: digestless ones of the
/// same arms and ones naming no arm. A judge that starts now still reads an honest signer's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_entry_and_a_flood_of_manifests_convict_nobody() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    assert_eq!(tx.output[0].value.to_sat(), 8_000);
    let judge = s.net.node(77).await;
    assert_eq!(judged(&s, &judge, &tx, h).await, (true, true));

    let ups = judge.node.fetch_settled_updates(&s.id).await;
    enter_lower_late(&s, &ups).await;
    let mallory = &s.ms[0].kp;

    let arms: Vec<(String, u64)> = ups
        .iter()
        .filter(|u| {
            matches!(
                deposits_core::TlvDecode::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeArmed { .. })
            )
        })
        .map(|u| (u.operator_id.to_string(), u.sequence_number))
        .collect();
    assert_eq!(arms.len(), 3);
    for by in [*mallory, kp(200)] {
        for n in 0..200u64 {
            // the same arms with no digest, then arms nobody signed
            let seq = |q: u64| if n == 0 { q } else { q + 1000 + n };
            let m: Vec<_> = arms
                .iter()
                .map(|(k, q)| serde_json::json!({"armer": k, "seq": seq(*q)}))
                .collect();
            publish_manifest(&s, &by, m.into(), n).await;
        }
    }
    assert_eq!(
        judged(&s, &judge, &tx, h).await,
        (true, false),
        "its manifest answers for it; every entry's reading no longer does"
    );
}

/// A recorded proposal: the chain it was made on and every update a node held.
struct Recorded {
    v: serde_json::Value,
    net: TestNet,
    ups: Vec<SignedLedgerUpdate>,
    height: u32,
}

impl Recorded {
    async fn read(text: &str) -> Recorded {
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        let bytes = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
        let height = v["height"].as_u64().unwrap() as u32;
        let net = TestNet::new(height).await;
        for c in v["transactions"].as_array().unwrap() {
            net.chain.confirm_at(
                bitcoin::consensus::deserialize(&bytes(&c["tx"])).unwrap(),
                c["height"].as_u64().unwrap() as u32,
            );
        }
        let ups = v["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| deposits_core::TlvDecode::tlv_decode(&bytes(u)).unwrap())
            .collect();
        Recorded {
            v,
            net,
            ups,
            height,
        }
    }

    /// The relay's events recorded under `key`.
    fn events(&self, key: &str) -> Vec<nostr_sdk::Event> {
        serde_json::from_value(self.v[key].clone()).unwrap()
    }

    fn rungs(&self) -> Vec<Transaction> {
        let rungs = self.v["request"]["unsigned_rungs"].as_array().unwrap();
        rungs
            .iter()
            .map(|r| {
                bitcoin::consensus::deserialize(&hex::decode(r.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect()
    }

    /// Member `i` as a node of ours, holding the ledger and its own latest fork.
    async fn member(&self, i: usize) -> TestNode {
        let want = self.v["member_keys"][i].as_str().unwrap();
        let mut seed = 10;
        let m = loop {
            let m = self.net.node(seed).await;
            if hex::encode(m.kp.secret_bytes()) == want {
                break m;
            }
            seed += 1;
        };
        let open = self.ups.iter().find(|u| u.sequence_number == 0).unwrap();
        let opener = open.operator_id;
        let Ok(LedgerOperation::LedgerOpen { reserves_id, .. }) =
            deposits_core::TlvDecode::tlv_decode(&open.message)
        else {
            unreachable!()
        };
        let mut chain = Chain {
            id: self.ups[0].ledger_id,
            opener,
            reserves: reserves_id,
            updates: self
                .ups
                .iter()
                .filter(|u| u.operator_id == opener)
                .cloned()
                .collect(),
        };
        chain.updates.sort_by_key(|u| u.sequence_number);
        m.hold(&chain);
        let id = hex::encode(chain.id);
        let tip = chain.updates.len() as u64 - 1;
        let k = m.node.create_dispute_fork(&id, tip, false).unwrap();
        let mut mine: Vec<_> = self
            .ups
            .iter()
            .filter(|u| u.operator_id == m.pk() && u.sequence_number > tip)
            .cloned()
            .collect();
        mine.sort_by_key(|u| u.sequence_number);
        {
            let ledgers = m.node.handler.ledgers.lock().unwrap();
            let mut f = ledgers[&k].write().unwrap();
            for u in mine {
                f.state.apply_update_in_place(&u).unwrap();
                f.history.push(u);
            }
            f.state.parent_pubkey = m.pk();
        }
        for u in &self.ups {
            m.node
                .nostr
                .broadcast_ledger_update_at(u, None)
                .await
                .unwrap();
        }
        // what it votes on is read from the relay, which may not have stored them yet: a vote on
        // part of it refused, "only 0 of 1 armers are lottery participants" (batch 4, 2026-12-22)
        let want: std::collections::HashSet<[u8; 32]> =
            self.ups.iter().map(|u| u.content_hash).collect();
        relay_holds(&m, &id, |ups| {
            let got: std::collections::HashSet<[u8; 32]> =
                ups.iter().map(|u| u.content_hash).collect();
            want.is_subset(&got)
        })
        .await;
        m
    }

    /// What member `i` answers the recorded request.
    async fn vote(&self, i: usize) -> (bool, Option<String>, Option<String>) {
        let m = self.member(i).await;
        let request: crate::nostr::LedgerRequest = serde_json::from_value(serde_json::json!({
            "action": "confiscation_sign",
            "ledger_id": self.v["ledger"],
            "params": self.v["request"],
        }))
        .unwrap();
        // a member that could not read the ledger in time refuses for now: a busy host, not its vote
        for _ in 0..9 {
            let vote = m.node.process_confiscation_sign_request(&request).await;
            if vote.2.as_deref() != Some("could not find ledger genesis") {
                return vote;
            }
        }
        m.node.process_confiscation_sign_request(&request).await
    }

    /// Whether a judge excuses every rung by the manifest the request carries, under the rule's
    /// readings or under the one before it alone.
    async fn excused(&self, before_the_rule: bool) -> bool {
        let judge = self.net.node(77).await;
        let m = super::armers::parse_manifest(&self.v["request"]["arms"]).unwrap();
        assert!(m.iter().all(|a| a.2.is_some()), "each arm by its digest");
        let h = Some(self.height);
        let mut named = judge.node.named_disputes(&self.ups, &[m], h).await;
        named.retain(|d| d.reading.supported != before_the_rule);
        self.rungs().iter().all(|tx| {
            super::confiscation_rebuild::rebuild_matching_manifest(
                &*judge.node.wallet.chain_backend(),
                &self.ups[0].ledger_id,
                bitcoin::Network::Regtest,
                tx,
                h,
                &named,
            )
            .is_ok()
        })
    }
}

const PROPOSAL: &str = include_str!("../../tests/vectors/confiscation_proposal.json");
const PROPOSAL_CL: &str = include_str!("../../tests/vectors/confiscation_proposal_cl.json");
const PROPOSAL_UNPROVED: &str =
    include_str!("../../tests/vectors/confiscation_unproved_entry.json");
const PROPOSAL_BEFORE: &str = include_str!("../../tests/vectors/confiscation_proposal_before.json");
const PROPOSAL_UNARMED: &str = include_str!("../../tests/vectors/confiscation_unarmed_voter.json");

/// The accused signs a `QuorumBegin` of its own keys beside its chain, cosigned by nobody, while its
/// members dispute it, and one of those keys enters on it. It governed: one message stopped the
/// confiscation, or had its honest signers convicted (cl-deposits inspect/reader-poison-test.lisp).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quorum_begin_signed_during_the_dispute_stops_no_confiscation() {
    for (beside, after) in [(0, false), (0, true), (1, false)] {
        strange_quorum_during(beside, after).await;
    }
}

/// `beside`: 0, the strange `QuorumBegin` stands at the fork point; 1, past it. `after` the arms, or
/// before them.
async fn strange_quorum_during(beside: u64, after: bool) {
    let s = Spread::new().await;
    let (op, stooge) = (kp(1), kp(201));
    let mut strange = Chain {
        updates: s.chain.updates[..(s.tip + beside) as usize].to_vec(),
        ..s.chain.clone()
    };
    let mut qb = strange
        .ops()
        .into_iter()
        .rfind(|o| matches!(o, LedgerOperation::QuorumBegin { .. }))
        .unwrap();
    if let LedgerOperation::QuorumBegin { quorum_members, .. } = &mut qb {
        for (i, m) in quorum_members.iter_mut().enumerate() {
            m.pubkey = kp(201 + i as u8).public_key();
        }
    }
    strange.push(&op, qb, 310, &[]);
    let at = s.net.chain.tip();
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: s.tip + beside,
        reason: "quorum_expired".into(),
        anchor_block_hash: Some(super::test_net::FakeChain::hash_at(at)),
        anchor_block_height: Some(at),
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    strange.push(&stooge, enter, at, &[]);
    let n = strange.updates.len();
    for arms in [false, true] {
        if arms == after {
            for u in &strange.updates[n - 2..] {
                s.publish(&s.ms[0], u).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        if !arms {
            for i in 0..3 {
                s.dispute(i, s.tip).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    assert_eq!(tx.output[0].value.to_sat(), 8_000, "{beside} {after}");
    for m in &s.ms {
        assert!(s.excused(m, &tx, h).await, "{beside} {after}");
    }
    // one that held none of it and reads only the relay
    let judge = s.net.node(77).await;
    assert_eq!(
        judged(&s, &judge, &tx, h).await,
        (true, true),
        "{beside} {after}"
    );
}

/// An acquisition whose claim never landed moves nothing: no member follows it, and one that enters
/// and arms on it is in no builder's cut, as it is in no judge's. A November build took two armers that
/// stood on one, and no judge rebuilds that (regtest cb8c96d5).
/// Nor does it keep the others from confiscating: in cl-deposits every other member's reading followed
/// it, and found no arm of the dispute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_that_never_landed_seats_nobody_a_builder_counts() {
    let s = Spread::new().await;
    s.dispute(0, s.tip).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let ear = s.net.node(78).await;
    let opener = s.chain.opener;
    let mut dead = s.chain.clone();
    let mut own: Vec<_> = ear
        .node
        .fetch_dispute_whole(&s.id)
        .await
        .unwrap()
        .into_iter()
        .filter(|u| u.operator_id == s.ms[0].pk() && u.operator_id != opener)
        .filter(|u| u.sequence_number > s.tip)
        .collect();
    own.sort_by_key(|u| u.sequence_number);
    assert!(own.len() >= 2, "entered and armed");
    dead.updates.truncate(s.tip as usize + 1);
    dead.updates.extend(own);
    let at = s.net.chain.tip();
    dead.push(
        &s.ms[0].kp,
        LedgerOperation::DisputeAcquire {
            new_custodian: s.ms[0].pk(),
            claim_txid: [9; 32],
            new_reserves_address: "bcrt1qneverlanded".into(),
            confiscation_txid: None,
        },
        at,
        &[],
    );
    s.publish(&s.ms[0], dead.updates.last().unwrap()).await;
    let top = dead.updates.last().unwrap().sequence_number;
    // its own QuorumBegin past it, which would seat it in every reading, were the claim counted
    let mut seated = dead.clone();
    let begin = s
        .chain
        .updates
        .iter()
        .rev()
        .find_map(|u| match deposits_core::TlvDecode::tlv_decode(&u.message) {
            Ok(op @ LedgerOperation::QuorumBegin { .. }) => Some(op),
            _ => None,
        })
        .unwrap();
    seated.push(&s.ms[0].kp, begin, at, &[]);
    s.publish(&s.ms[0], seated.updates.last().unwrap()).await;
    // the third member enters on it, whatever its own node would do
    let coin = s.net.chain.fund(s.ms[2].script(), 70_000_000);
    for op in [
        LedgerOperation::DisputeEnter {
            last_valid_sequence: top,
            reason: "quorum_expired".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        },
        LedgerOperation::DisputeArmed {
            armed_block: at,
            commitment_hash: [7; 20],
            target_reserves: "bcrt1qondeadground".into(),
            replacement_collateral: Some(deposits_core::messages::ReplacementCollateral {
                txid: coin.txid.to_byte_array(),
                vout: coin.vout,
                amount: 70_000_000,
            }),
            rearm_round: None,
        },
    ] {
        dead.push(&s.ms[2].kp, op, at, &[]);
        s.publish(&s.ms[2], dead.updates.last().unwrap()).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    // the second's node has heard it all and stands where it stood
    let held = {
        let ledgers = s.ms[1].node.handler.ledgers.lock().unwrap();
        let l = ledgers[&s.id].read().unwrap();
        l.history.last().unwrap().sequence_number
    };
    assert_eq!(held, s.tip, "it did not follow the acquisition");
    s.dispute(1, s.tip).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    // the first tier wants three signatures, and the third member's own node never entered
    s.mine(720);
    let (tx, h) = s.confiscate(1).await;
    let judge = s.net.node(77).await;
    assert_eq!(judged(&s, &judge, &tx, h).await, (true, true));
    assert!(s.excused(&judge, &tx, h).await);
}

/// A proposal of ours with everything it was built from, as cl-deposits votes on it and builds it
/// itself (`confiscation_proposal.json`, in both repositories; WRITE_PROPOSAL=<file> records a new
/// one), and the one a cl-deposits member made of the same state: the other members sign both, and
/// a judge excuses both, also one that knows only the reading before the rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confiscation_proposal_vector() {
    if let Ok(file) = std::env::var("WRITE_PROPOSAL") {
        return write_proposal(&file, Entries::OneAgain).await;
    }
    for text in [PROPOSAL, PROPOSAL_CL] {
        let r = Recorded::read(text).await;
        assert!(r
            .rungs()
            .iter()
            .all(|t| t.output[0].value.to_sat() == 8_000));
        assert!(r.excused(false).await);
        assert!(
            r.excused(true).await,
            "every arm named entered at the fork point"
        );
        for i in [0, 2] {
            let r = Recorded::read(text).await;
            let (ok, result, e) = r.vote(i).await;
            assert!(ok, "member {i}: {e:?}");
            let v: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
            let sigs = v["rung_signatures"].as_array().unwrap().len();
            assert_eq!(sigs, r.rungs().len());
        }
    }
}

/// What a node from before the rule proposes, over entries naming 6, 8 and 8: nobody who knows the
/// rule signs it, and whoever judges it once it confirmed still excuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposal_from_before_the_rule_is_excused_but_not_signed() {
    let r = Recorded::read(PROPOSAL_BEFORE).await;
    assert!(r
        .rungs()
        .iter()
        .all(|t| t.output[0].value.to_sat() == 2_000));
    assert!(!r.excused(false).await);
    assert!(r.excused(true).await);
    let (ok, _, e) = r.vote(2).await;
    assert!(!ok && e.as_ref().unwrap().contains("participant"), "{e:?}");
}

/// A confiscation from before arms were named by digest: the only manifest published for it has
/// none. Once somebody challenges the spend, a member publishes the arms again by digest, and an
/// armer that then signs another arm at the sequence named takes nothing from it. Without the
/// answer that arm convicts the honest signers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_challenge_brings_an_old_manifest_back_by_digest() {
    for answered in [true, false] {
        let r = Recorded::read(PROPOSAL).await;
        let id = r.v["ledger"].as_str().unwrap().to_string();
        let member = r.member(1).await;
        let tx = r.rungs()[0].clone();
        r.net.chain.confirm_at(tx.clone(), r.height);
        let txid = bitcoin::hashes::Hash::to_byte_array(tx.compute_txid());
        let anchor = deposits_core::tapscript_reserves::anchor_of(&tx).unwrap();
        let mut arms = r.v["request"]["arms"].as_array().unwrap().clone();
        for a in &mut arms {
            a.as_object_mut().unwrap().remove("digest").unwrap();
        }
        let (t, a) = (hex::encode(txid), hex::encode(anchor));
        let nostr = &member.node.nostr;
        let old = nostr.arm_manifest_event(&id, &t, &a, 1, &arms).await;
        nostr
            .send_kept_event(&id, old.unwrap(), None)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        if answered {
            let n = &member.node;
            assert!(
                n.answer_confiscation_challenge(&id, &txid, &anchor[..])
                    .await
            );
        }

        // the third member signs another arm at the sequence named
        let guilty = r.member(2).await;
        let of = |q| {
            let mut us = r.ups.iter().filter(|u| u.operator_id == guilty.pk());
            us.rfind(|u| u.sequence_number == q).unwrap().clone()
        };
        let (enter, arm) = (of(9), of(10));
        let Ok::<LedgerOperation, _>(op) = deposits_core::TlvDecode::tlv_decode(&arm.message)
        else {
            unreachable!()
        };
        let late = (0u8..=255)
            .find_map(|n| {
                let mut op = op.clone();
                if let LedgerOperation::DisputeArmed {
                    commitment_hash, ..
                } = &mut op
                {
                    *commitment_hash = [n; 20];
                }
                let mut f = Chain {
                    id: enter.ledger_id,
                    opener: enter.operator_id,
                    reserves: String::new(),
                    updates: vec![enter.clone()],
                };
                f.push(&guilty.kp, op, arm.block_height, &[]);
                let u = f.updates.pop().unwrap();
                (u.operator_digest() < arm.operator_digest()).then_some(u)
            })
            .unwrap();
        assert_eq!(late.sequence_number, arm.sequence_number);
        guilty
            .node
            .nostr
            .broadcast_ledger_update_at(&late, None)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        let judge = r.net.node(77).await;
        let heard = judge.node.judge_updates(&id).await;
        let is_late = |u: &SignedLedgerUpdate| u.chain_hash() == late.chain_hash();
        assert!(heard.iter().any(is_late));
        // a relay returns the two arms in either order; with no digest the verdict hangs on it
        let mut excused = Vec::new();
        for late_first in [true, false] {
            let mut ups = heard.clone();
            ups.sort_by_key(|u| is_late(u) != late_first);
            let manifests = judge.node.arm_manifests(&id, 1, &ups, None).await.unwrap();
            let published = (ups, manifests);
            let h = Some(r.height);
            let v = judge
                .node
                .judge_with(enter.ledger_id, &published, &tx, h, true, super::confiscation_rebuild::Asker::Watch)
                .await;
            excused.push(v == super::confiscation_rebuild::Judged::Yes);
        }
        assert_eq!(
            excused.iter().all(|e| *e),
            answered,
            "{answered}: {excused:?}"
        );
    }
}

/// Member `i` enters at `lvs` on a fault it gives no proof of, and arms: it has no grounds.
async fn enter_unproved(s: &Spread, i: usize, lvs: u64) {
    let by = &s.ms[i].kp;
    let mut c = Chain {
        updates: s.chain.updates[..=lvs as usize].to_vec(),
        ..s.chain.clone()
    };
    let at = s.net.chain.tip();
    let coin = s.net.chain.fund(s.ms[i].script(), 70_000_000);
    c.push(
        by,
        LedgerOperation::DisputeEnter {
            last_valid_sequence: lvs,
            reason: "equivocation".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        },
        at,
        &[],
    );
    c.push(
        by,
        LedgerOperation::DisputeArmed {
            armed_block: at,
            commitment_hash: [7; 20],
            target_reserves: "bcrt1qunproved".into(),
            replacement_collateral: Some(deposits_core::messages::ReplacementCollateral {
                txid: coin.txid.to_byte_array(),
                vout: coin.vout,
                amount: 70_000_000,
            }),
            rearm_round: None,
        },
        at,
        &[],
    );
    for u in &c.updates[lvs as usize + 1..] {
        s.publish(&s.ms[i], u).await;
    }
}

/// A builder's anchor and what it pays the operator's depositors are read at one sequence. Over a
/// member's older entry with no proof, naming 6, and two at 8, a build of November took the anchor at
/// 6 and the sum at 8: no judge rebuilds that (regtest c25946c6, 8f85e70f). The same proposal in both
/// repositories; `WRITE_UNPROVED=<file>` records it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unproved_lower_entry_moves_neither_the_anchor_nor_the_sum() {
    if let Ok(file) = std::env::var("WRITE_UNPROVED") {
        return write_proposal(&file, Entries::OneUnproved).await;
    }
    let r = Recorded::read(PROPOSAL_UNPROVED).await;
    assert_eq!(r.v["request"]["arms"].as_array().unwrap().len(), 2);
    let opener = r
        .ups
        .iter()
        .find(|u| u.sequence_number == 0)
        .unwrap()
        .operator_id;
    let at = |q: u64| {
        let mut of = r.ups.iter().filter(|u| u.operator_id == opener);
        of.find(|u| u.sequence_number == q).unwrap()
    };
    for tx in r.rungs() {
        let anchor = deposits_core::tapscript_reserves::anchor_of(&tx).unwrap();
        assert_eq!(
            anchor,
            deposits_core::rotation_order::fork_point_anchor(at(8)),
            "the anchor is 8's"
        );
        assert_ne!(
            anchor,
            deposits_core::rotation_order::fork_point_anchor(at(6))
        );
        assert_eq!(tx.output[0].value.to_sat(), 8_000, "and so is the sum");
    }
    assert!(r.excused(false).await);
    let (ok, _, e) = r.vote(2).await;
    assert!(ok, "{e:?}");

    // and what our own builder makes of the same today
    let s = Spread::new().await;
    enter_unproved(&s, 0, s.low).await;
    for i in [1, 2] {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    s.mine(720);
    let (tx, h) = s.confiscate(1).await;
    let of = |q: u64| {
        let u = &s.chain.updates[q as usize];
        deposits_core::rotation_order::fork_point_anchor(u)
    };
    let anchor = deposits_core::tapscript_reserves::anchor_of(&tx).unwrap();
    assert_eq!(
        (anchor == of(s.tip), anchor == of(s.low)),
        (true, false),
        "the tip's anchor"
    );
    assert_eq!(tx.output[0].value.to_sat(), 8_000, "and the tip's sum");
    let judge = s.net.node(77).await;
    assert!(s.excused(&judge, &tx, h).await);
}

async fn write_proposal(file: &str, entries: Entries) {
    use nostr_sdk::{Filter, Kind, RelayPoolNotification};
    let s = Spread::new().await;
    match entries {
        Entries::OneUnproved => enter_unproved(&s, 0, s.low).await,
        Entries::OneUnarmed => s.dispute(0, s.tip).await,
        _ => s.dispute(0, s.low).await,
    }
    if entries == Entries::OneBackdated {
        s.dispute(1, s.low).await;
        enter_backdated(&s, 2).await;
    } else if entries == Entries::OneUnarmed {
        s.dispute(1, s.tip).await;
        enter_unarmed(&s, 2).await;
    } else {
        for i in [1, 2] {
            s.dispute(i, s.tip).await;
        }
    }
    s.settle().await;
    let again: &[usize] = match entries {
        Entries::OneUnproved | Entries::OneUnarmed => &[],
        Entries::OneAgain => &[0],
        Entries::OneBackdated => &[0, 1],
    };
    for i in again {
        s.ms[*i].node.auto_rearm_disputes().await;
    }
    s.settle().await;
    s.mine(6);
    // DEP-03 §Signing: asked once the arm window has closed, as every voter counts it (the proposals
    // recorded before this were made four blocks short of it, and are asked at 1018 now)
    if entries == Entries::OneUnarmed {
        let whole = s.ms[1].node.fetch_dispute_whole(&s.id).await.unwrap();
        let closes = s.ms[1].node.arm_window_closes(&s.id, &whole).unwrap();
        s.mine((closes + 1).saturating_sub(s.net.chain.tip()));
    }
    let ear = s.net.node(78).await;
    let client = ear.node.nostr.client();
    let requests = Filter::new().kind(Kind::Custom(deposits_nostr::KIND_LEDGER_REQUEST));
    client.subscribe(vec![requests], None).await.unwrap();
    let mut heard = client.notifications();
    let height = s.net.chain.tip();
    s.ms[1].node.initiate_confiscations().await;
    let params = loop {
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), heard.recv()).await;
        if let RelayPoolNotification::Event { event, .. } = n.unwrap().unwrap() {
            let v: serde_json::Value = serde_json::from_str(&event.content).unwrap_or_default();
            if v.get("unsigned_rungs").is_some() {
                break v;
            }
        }
    };
    let ups = ear.node.fetch_settled_updates(&s.id).await;
    let txs: Vec<_> = s
        .net
        .chain
        .confirmed()
        .into_iter()
        .map(|(t, h)| {
            serde_json::json!({"tx": bitcoin::consensus::encode::serialize_hex(&t), "height": h})
        })
        .collect();
    let hexes: Vec<String> = ups
        .iter()
        .map(|u| hex::encode(deposits_core::TlvEncode::tlv_encode(u)))
        .collect();
    let keys: Vec<String> =
        s.ms.iter()
            .map(|m| hex::encode(m.kp.secret_bytes()))
            .collect();
    let note = if entries == Entries::OneUnarmed {
        "A confiscation_sign request a deposits-rust node sent (named_dispute_tests.rs): of a lapsed \
         quorum of three, two entered at 8 and armed; the third entered at 8 and did not arm. Proposed \
         by the second once the arm window had closed. Every member signs it, the one that did not arm \
         too (DEP-03 §Signing, ruling 50)."
    } else if entries == Entries::OneBackdated {
        "A confiscation_sign request a deposits-rust node sent (named_dispute_tests.rs): of a lapsed \
         quorum of three two entered at 6, and the third at 8 on an entry dated below the update it \
         follows, which a replica may refuse and a judge counts. The two entered again at 8; proposed \
         by the second."
    } else if entries == Entries::OneUnproved {
        "A confiscation_sign request a deposits-rust node sent (named_dispute_tests.rs): of a lapsed \
         quorum of three the first entered naming 6 on a fault it gives no proof of, and armed; the \
         others entered at 8. Proposed by the second. Its anchor and its sum are both 8's."
    } else {
        "A confiscation_sign request a deposits-rust node sent (named_dispute_tests.rs): a \
         lapsed quorum of three that entered naming sequences 6, 8 and 8, the first again at \
         8, proposed by the second member. A voter of either implementation signs it, and builds the same."
    };
    let v = serde_json::json!({
        "note": note,
        "ledger": s.id, "height": height, "proposer": 1, "member_keys": keys,
        "fork_point": s.tip, "transactions": txs, "updates": hexes, "request": params,
    });
    std::fs::write(file, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

/// How the three members of a recorded dispute entered.
#[derive(PartialEq, Clone, Copy)]
enum Entries {
    OneAgain,
    OneUnproved,
    OneBackdated,
    OneUnarmed,
}

/// Member `i`'s `DisputeEnter` at the chain's last update, at the tip, and no arm.
async fn enter_unarmed(s: &Spread, i: usize) {
    let mut c = s.chain.clone();
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: s.tip,
        reason: "quorum_expired".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    c.push(&s.ms[i].kp, enter, s.net.chain.tip(), &[]);
    s.publish(&s.ms[i], c.updates.last().unwrap()).await;
}

/// DEP-03 §Signing, ruling 50 (2026-12-22): a member that entered and did not arm signs a confiscation,
/// as cl-deposits' does; ours refused it ("Not armed for this dispute"), so where a tier needs every
/// member, as tier 0 of three does, nothing was confiscated until + 720. `confiscation_unarmed_voter.json`
/// (both repositories; `WRITE_UNARMED=<file>` records it); cl-deposits' gate votes on it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_entered_and_did_not_arm_signs() {
    if let Ok(file) = std::env::var("WRITE_UNARMED") {
        return write_proposal(&file, Entries::OneUnarmed).await;
    }
    for i in [0, 2] {
        let r = Recorded::read(PROPOSAL_UNARMED).await;
        let (ok, result, e) = r.vote(i).await;
        assert!(ok, "member {i}: {e:?}");
        let v: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(
            v["rung_signatures"].as_array().unwrap().len(),
            r.rungs().len()
        );
    }
    let r = Recorded::read(PROPOSAL_UNARMED).await;
    assert!(r.excused(false).await);
}

/// Member `i`'s `DisputeEnter` at the chain's last update, dated below that update.
async fn enter_backdated(s: &Spread, i: usize) {
    let mut c = s.chain.clone();
    let below = c.updates[s.tip as usize].block_height - 1;
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: s.tip,
        reason: "quorum_expired".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: None,
        fraud_proof: None,
    };
    c.push(&s.ms[i].kp, enter, below, &[]);
    s.publish(&s.ms[i], c.updates.last().unwrap()).await;
}

/// An entry dated below the update it follows is in a judge's reading, so it is in a builder's and a
/// voter's, whatever a replica makes of it: cl-deposits' refused it, and its members started the
/// dispute at 6 where ours started at 8 (found 2026-12-17). Our request over it, cl-deposits' of the
/// same state, and a vote on each; `WRITE_BACKDATED=<file>` records ours, and cl-deposits' gate reads both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_dated_below_what_it_follows_counts_for_everybody() {
    if let Ok(file) = std::env::var("WRITE_BACKDATED") {
        return write_proposal(&file, Entries::OneBackdated).await;
    }
    for text in [
        include_str!("../../tests/vectors/confiscation_backdated_entry.json"),
        include_str!("../../tests/vectors/confiscation_backdated_entry_cl.json"),
    ] {
        let r = Recorded::read(text).await;
        // before the others enter again, it alone says where the dispute starts
        let colluder = r.ups.iter().find(|u| {
            let before = |p: &&SignedLedgerUpdate| p.chain_hash() == u.previous_hash;
            (r.ups.iter().find(before)).is_some_and(|p| p.block_height > u.block_height)
        });
        let colluder = colluder.unwrap().operator_id;
        let opener = r.ups.iter().find(|u| u.sequence_number == 0);
        let opener = opener.unwrap().operator_id;
        let first: Vec<_> = (r.ups.iter())
            .filter(|u| {
                u.operator_id == colluder || u.operator_id == opener || u.sequence_number <= 8
            })
            .cloned()
            .collect();
        let starts =
            deposits_core::fork_support::dispute_readings(&first, None, Some(r.height), None);
        assert_eq!(starts.unwrap()[0].fork.0, 8);
        assert!(r.excused(false).await);
        let (ok, _, e) = r.vote(0).await;
        assert!(ok, "{e:?}");
    }
}

/// A judge of a ledger longer than its in-memory history, on a relay that gives it the dispute and
/// not the ledger's start: the honest confiscation is one, read from its own log. From memory alone
/// it had no LedgerOpen and the confiscation's signers were thieves (ledgers A and C, signet
/// rehearsal 2026-12-17).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_judge_reads_its_log_past_the_updates_kept_in_memory() {
    let mut s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    let all = s.ms[0].node.fetch_settled_updates(&s.id).await;

    s.net.relay = super::test_net::spawn_relay().await;
    let judge = s.net.node(60).await;
    judge.hold(&s.chain);
    judge.keep_only_the_newest(&s.id);
    let op = s.chain.updates[0].operator_id;
    for u in all.iter().filter(|u| u.operator_id != op) {
        s.publish(&judge, u).await;
    }
    let n = &judge.node;
    assert!(n
        .fetch_settled_updates(&s.id)
        .await
        .iter()
        .all(|u| u.sequence_number != 0));
    let ups = n.judge_updates(&s.id).await;
    assert!(ups.iter().any(|u| u.sequence_number == 0), "no LedgerOpen");
    let scope = deposits_core::rotation_order::dispute_scope_final(&ups, Some(h));
    let grounds = n.grounds_verdicts(&scope).await;
    super::confiscation_rebuild::rebuild_matching(
        &*n.wallet.chain_backend(),
        &s.chain.id,
        &ups,
        bitcoin::Network::Regtest,
        &tx,
        Some(h),
        &grounds,
    )
    .unwrap();
}

/// `by`'s `DisputeEnter` beside member 0's, `past` its sequence, on a proof about a ledger nobody
/// holds: no verdict on it, now or later.
async fn unjudgeable_entry(s: &Spread, by: &Keypair, past: u64) {
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
    let ups = s.ms[0].node.fetch_settled_updates(&s.id).await;
    let mut u = ups
        .iter()
        .filter(|u| u.operator_id == s.ms[0].pk())
        .min_by_key(|u| u.sequence_number)
        .unwrap()
        .clone();
    let proof = FraudProof {
        proof_type: FraudProofType::UncreditedOnchainPayment,
        accused: s.chain.opener.to_string(),
        ledger_id: hex::encode([0x0b; 32]),
        evidence: FraudEvidence::UncreditedMigration {
            source_notice_update: String::new(),
            source_qb_update: "00".into(),
            proof_update: String::new(),
            confirmed_at_block_hash: [1; 32],
            source_chain: Vec::new(),
        },
    };
    let op = LedgerOperation::DisputeEnter {
        last_valid_sequence: s.tip,
        reason: "uncredited_onchain_payment".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: Some(proof.proof_hash()),
        fraud_proof: Some(
            serde_json::to_string(&FraudBroadcast {
                embedding: None,
                causal_chain: vec![],
                proof,
            })
            .unwrap(),
        ),
    };
    u.operator_id = by.public_key();
    u.sequence_number += past;
    u.message = deposits_core::TlvEncode::tlv_encode(&op);
    u.operator_signature = bitcoin::secp256k1::Secp256k1::new()
        .sign_schnorr_no_aux_rand(
            &bitcoin::secp256k1::Message::from_digest(u.operator_digest()),
            by,
        )
        .serialize();
    u.content_hash = u.compute_hash();
    s.publish(&s.ms[0], &u).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
}

/// `judge`'s verdict on `tx` once it has tried what the grounds it cannot judge can come to.
async fn settled(s: &Spread, judge: &TestNode, tx: &Transaction, h: u32) -> Option<bool> {
    let verdict = judge
        .node
        .confiscation_verdict(
            &s.id,
            tx,
            Some(h),
            super::confiscation_rebuild::Asker::Watch,
        )
        .await;
    super::confiscation_rebuild::outcomes_judged().await;
    let again = judge
        .node
        .confiscation_verdict(
            &s.id,
            tx,
            Some(h),
            super::confiscation_rebuild::Asker::Watch,
        )
        .await;
    assert!(verdict == again || verdict.is_none());
    again
}

/// Whether a lapsed challenge of `tx`, the confiscation confirmed at `h`, convicts `signer`: what
/// any node makes of the proof that a lapse publishes against each of its signers. One without an anchor
/// needs no challenge.
pub(super) async fn convicts(
    s: &Spread,
    judge: &TestNode,
    tx: &Transaction,
    h: u32,
    signer: &TestNode,
) -> bool {
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
    use deposits_core::TlvEncode;
    let challenger = kp(181);
    let anchor = deposits_core::tapscript_reserves::anchor_of(tx);
    let mut own = Chain::open(&challenger, "bcrt1qchallenger", 0, 0);
    let challenge = LedgerOperation::QuorumChallenge {
        challenged_ledger_id: s.chain.id,
        challenged_txid: tx.compute_txid().to_byte_array(),
        challenged_anchor: anchor.unwrap_or_default(),
    };
    own.push(&challenger, challenge, h, &[]);
    let qb = s.chain.updates.iter().rfind(|u| {
        matches!(
            deposits_core::TlvDecode::tlv_decode(&u.message),
            Ok(LedgerOperation::QuorumBegin { .. })
        )
    });
    let spent = |i: &bitcoin::TxIn| {
        let o = i.previous_output;
        let (from, _) = (s.net.chain.confirmed().into_iter())
            .find(|(t, _)| t.compute_txid() == o.txid)
            .unwrap();
        let out = &from.output[o.vout as usize];
        format!(
            "{}:{}",
            out.value.to_sat(),
            out.script_pubkey.to_hex_string()
        )
    };
    s.mine(80);
    let proof = FraudProof {
        proof_type: FraudProofType::UnauthorizedVaultSpend,
        accused: signer.pk().to_string(),
        ledger_id: hex::encode(Chain::open(&signer.kp, "bcrt1qown", 0, 0).id),
        evidence: FraudEvidence::UnauthorizedVaultSpend {
            spent_ledger_id: s.id.clone(),
            governing_quorumbegin_seq: qb.unwrap().sequence_number,
            spend_tx_hex: bitcoin::consensus::encode::serialize_hex(tx),
            spend_block_hash: FakeChain::hash_at(h),
            prevouts: tx.input.iter().map(spent).collect(),
            challenge_update: anchor.map(|_| hex::encode(own.updates[1].tlv_encode())),
            lapse_block_hash: anchor.map(|_| FakeChain::hash_at(h + 79)),
        },
    };
    let broadcast = FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof,
    };
    let verdict = judge.node.verify_fraud_grounds(&broadcast, u64::MAX).await;
    eprintln!("the lapsed challenge against an honest signer: {verdict:?}");
    verdict.is_ok()
}

/// One signed message, on a proof that can never be judged, left an honest confiscation with no
/// judge to excuse it, and convicted its signers (found 2026-12-16): a stranger's, signed at any time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_entry_nobody_can_judge_convicts_no_signer() {
    for stranger in [false, true] {
        let s = Spread::new().await;
        for i in 0..3 {
            s.dispute(i, s.tip).await;
        }
        if stranger {
            unjudgeable_entry(&s, &kp(180), 0).await;
        }
        s.mine(1);
        let (tx, h) = s.confiscate(0).await;
        let judge = s.net.node(77).await;
        let excused = judged(&s, &judge, &tx, h).await.0;
        let convicted = convicts(&s, &judge, &tx, h, &s.ms[0]).await;
        assert_eq!(
            (excused, convicted),
            (true, false),
            "(excused, a signer convicted), with the entry: {stranger}"
        );
    }
}

/// A member's own entry on a proof this judge cannot judge, signed after the spend and dated before it:
/// the judge reaches no verdict (DEP-03 §Grounded arms), where the lapsed challenge convicted an honest
/// signer (found 2026-12-16). A spend no reading of that entry builds is still proven.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ground_the_judge_cannot_judge_is_no_verdict() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    unjudgeable_entry(&s, &s.ms[2].kp, 10).await;
    let judge = s.net.node(77).await;
    let verdict = settled(&s, &judge, &tx, h).await;
    let convicted = convicts(&s, &judge, &tx, h, &s.ms[0]).await;
    assert_eq!(
        (verdict, convicted),
        (None, false),
        "(excused, a signer convicted)"
    );
    let mut theft = tx.clone();
    theft.output[0].value -= bitcoin::Amount::from_sat(1);
    let verdict = settled(&s, &judge, &theft, h).await;
    assert_eq!(verdict, Some(false), "a spend no reading builds");
    // nor do nine entries of one member hide it
    for past in 11..19 {
        unjudgeable_entry(&s, &s.ms[2].kp, past).await;
    }
    let judge = s.net.node(78).await;
    for (spend, want) in [(&tx, None), (&theft, Some(false))] {
        let verdict = settled(&s, &judge, spend, h).await;
        assert_eq!(verdict, want, "under nine entries");
    }
    let ups = judge.node.fetch_settled_updates(&s.id).await;
    let grounds = judge.node.grounds_verdicts(&ups).await;
    let readings = grounds.readings(&ups, None);
    assert_eq!(readings.len(), 2);
    let (chain, net) = (judge.node.wallet.chain_backend(), bitcoin::Network::Regtest);
    let t = std::time::Instant::now();
    for g in &readings {
        use super::confiscation_rebuild::rebuild_matching;
        assert!(rebuild_matching(&*chain, &s.chain.id, &ups, net, &theft, Some(h), g).is_err());
    }
    eprintln!("two readings of {} updates: {:?}", ups.len(), t.elapsed());
}

/// `tx` paying one satoshi less, signed anew by whoever signed it: a theft its signers really made.
pub(super) fn resigned(s: &Spread, tx: &Transaction) -> Transaction {
    let less = |t: &mut Transaction| t.output[0].value -= bitcoin::Amount::from_sat(1);
    resigned_as(s, tx, less)
}

/// `tx` as `change` makes it, signed anew by whoever signed it.
fn resigned_as(s: &Spread, tx: &Transaction, change: impl Fn(&mut Transaction)) -> Transaction {
    use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    use bitcoin::taproot::{LeafVersion, TapLeafHash};
    let mut theft = tx.clone();
    change(&mut theft);
    let at = (tx.input.iter())
        .position(|i| i.previous_output == s.vault)
        .unwrap();
    let confirmed = s.net.chain.confirmed();
    let prevouts: Vec<bitcoin::TxOut> = (tx.input.iter())
        .map(|i| {
            let o = i.previous_output;
            let from = confirmed.iter().find(|(t, _)| t.compute_txid() == o.txid);
            from.unwrap().0.output[o.vout as usize].clone()
        })
        .collect();
    let stack: Vec<Vec<u8>> = tx.input[at].witness.iter().map(|w| w.to_vec()).collect();
    let n = stack.len();
    let leaf = bitcoin::ScriptBuf::from_bytes(stack[n - 2].clone());
    let keys: Vec<Vec<u8>> = (leaf.instructions())
        .filter_map(|i| match i {
            Ok(bitcoin::script::Instruction::PushBytes(b)) if b.len() == 32 => {
                Some(b.as_bytes().to_vec())
            }
            _ => None,
        })
        .collect();
    let digest = SighashCache::new(&theft)
        .taproot_script_spend_signature_hash(
            at,
            &Prevouts::All(&prevouts),
            TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .unwrap();
    let msg = bitcoin::secp256k1::Message::from_digest(digest.to_byte_array());
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let mut witness = bitcoin::Witness::new();
    for (key, sig) in keys.iter().rev().zip(&stack[..n - 2]) {
        let signer = (s.ms.iter())
            .map(|m| m.kp)
            .find(|k| k.x_only_public_key().0.serialize()[..] == key[..]);
        match signer.filter(|_| !sig.is_empty()) {
            Some(k) => witness.push(secp.sign_schnorr_no_aux_rand(&msg, &k).serialize()),
            None => witness.push([0u8; 0]),
        }
    }
    witness.push(&stack[n - 2]);
    witness.push(&stack[n - 1]);
    theft.input[at].witness = witness;
    theft
}

/// DEP-06 §"Arm-and-reveal forfeiture" has a punitive confiscation pay each armer a share, and
/// `recovery confiscate` builds one. No node does, and no judge reads one: whoever signs it is convicted.
/// At the tier where one signature is enough, that command needs nobody else's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confiscation_that_pays_armer_shares_convicts_its_signers() {
    use deposits_core::tapscript_reserves::build_armer_share_output;
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    let (honest, _) = s.confiscate(0).await;
    let ctx = s.ms[0].node.lottery_context(&s.id).await.unwrap();
    let owed = bitcoin::Amount::from_sat(8_000);
    let shares = |t: &mut Transaction| {
        let (n, fee) = (ctx.participants.len() as u64, 400);
        let each = ((RES + COL) / 1000 - fee - owed.to_sat()) / n;
        t.output.truncate(1);
        t.output[0].value = owed;
        for (_, p) in &ctx.participants {
            let net = bitcoin::Network::Regtest;
            let (voters, of) = (&ctx.recovery_voters, ctx.recovery_threshold);
            let o =
                build_armer_share_output(&p.pubkey, &p.commitment_hash, voters, of, net).unwrap();
            t.output.push(bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(each),
                script_pubkey: o.script_pubkey(),
            });
        }
    };
    let tx = resigned_as(&s, &honest, shares);
    s.net.chain.swap(&honest, &tx);
    let h = s.net.chain.tip();
    let judge = s.net.node(77).await;
    assert!(!s.excused(&judge, &tx, h).await);
    for m in &s.ms {
        assert!(convicts(&s, &judge, &tx, h, m).await);
    }
}

/// `reserves spend` (dangerous-testing only) builds its spend with `ReservesSpendBuilder`: the vault
/// alone, to an address and splits, with no anchor. Whoever signs one is convicted, with no challenge to
/// answer: that is why the command is not in a release build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reserves_spend_to_an_address_convicts_its_signers() {
    use deposits_core::tapscript_reserves::{anchor_of, ReservesSpendBuilder, SpendTxParams};
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    let (honest, _) = s.confiscate(0).await;
    let confirmed = s.net.chain.confirmed();
    let (from, _) = (confirmed.iter())
        .find(|(t, _)| t.compute_txid() == s.vault.txid)
        .unwrap();
    let address = |seed: u8| {
        let key = bitcoin::PublicKey::new(kp(seed).public_key());
        let key = bitcoin::CompressedPublicKey::try_from(key).unwrap();
        bitcoin::Address::p2wpkh(&key, bitcoin::Network::Regtest).script_pubkey()
    };
    let params = SpendTxParams {
        reserves_outpoint: s.vault,
        reserves_amount: from.output[s.vault.vout as usize].value.to_sat(),
        destination_script: address(191),
        splits: vec![(address(192), 12_000), (address(193), 12_000)],
        fee_rate_sat_vbyte: 2,
        lock_time: honest.lock_time.to_consensus_u32(),
    };
    let mut shaped =
        ReservesSpendBuilder::build_spend_transaction(&params, &Default::default()).unwrap();
    let at = (honest.input.iter())
        .position(|i| i.previous_output == s.vault)
        .unwrap();
    shaped.input[0].witness = honest.input[at].witness.clone();
    let tx = resigned_as(&s, &shaped, |_| {});
    assert_eq!((tx.input.len(), anchor_of(&tx)), (1, None));
    s.net.chain.swap(&honest, &tx);
    let h = s.net.chain.tip();
    let judge = s.net.node(78).await;
    assert!(!s.excused(&judge, &tx, h).await);
    for m in &s.ms {
        assert!(convicts(&s, &judge, &tx, h, m).await);
    }
}

/// A theft on its face (no anchor) by members whose own ledgers nobody advertised and the watcher does
/// not hold: it is proven against the ledger the vault's own `QuorumAddMember` seated each signer with
/// (regtest 2026-12-22: every member saw such a theft and none proved it, and the owed record was
/// counted complete with nothing sent).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_is_proven_against_the_ledger_its_signer_was_seated_with() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    let theft = resigned_as(&s, &tx, |t| t.output.truncate(1));
    assert_eq!(deposits_core::tapscript_reserves::anchor_of(&theft), None);
    s.net.chain.swap(&tx, &theft);
    let w = s.net.node(79).await;
    w.hold(&s.chain);
    *w.node.vault_scanned.lock().unwrap() = Some(h - 1);
    let nodes: Vec<&TestNode> = s.ms.iter().chain([&w]).collect();
    for _ in 0..3 {
        s.net.mine(10, &nodes);
        w.node.drive_vault_watch().await;
    }
    use nostr_sdk::{Filter, Kind};
    let proofs = Filter::new().kind(Kind::Custom(deposits_nostr::KIND_FRAUD_PROOF));
    let wait = Some(std::time::Duration::from_secs(5));
    let got = w
        .node
        .nostr
        .client()
        .fetch_events(vec![proofs], wait)
        .await
        .unwrap();
    let mut against: Vec<String> = got
        .iter()
        .filter_map(|e| serde_json::from_str::<serde_json::Value>(&e.content).ok())
        .filter_map(|v| v["proof"]["ledger_id"].as_str().map(String::from))
        .collect();
    against.sort();
    let mut seated: Vec<String> = (s.ms.iter())
        .map(|m| hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id))
        .collect();
    seated.sort();
    assert_eq!(
        against, seated,
        "one proof against each signer's seated ledger"
    );
    // a signer of whom no ledger is known: its theft stays owed, never reported with nothing sent
    let key = super::vault_watch::vault_spend_key(&s.id, &theft);
    let owed = (w.node.owed_vault_spends.lock().unwrap().get(&key).cloned()).expect("owed");
    let mut stranger = owed.theft().unwrap();
    stranger.signers = vec![kp(222).x_only_public_key().0];
    let mut published = std::collections::BTreeSet::new();
    let complete = w
        .node
        .report_vault_spend(&stranger, &mut published, None)
        .await;
    assert!(!complete && published.is_empty());
}

/// What a theft costs a member whose own vault's quorum has lapsed, the usual case on signet (where the
/// ledger a member is seated with has no quorum at all, and the vaults it operates are found by their
/// advertisements). The proof reaches that vault's members, who still hold keys in its script: alive, joined
/// and with a coin to pledge each, they confiscate it. Nothing else makes a theft cost its signer anything
/// (a member's stake is not checked when it is seated: docs/ADVERSARIAL.md).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_costs_its_signer_the_vault_its_lapsed_quorum_confiscates() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    // member 0's own vault, guarded by three others; its quorum lapsed ten blocks ago
    let mut guards = Vec::new();
    for seed in 150..153 {
        guards.push(s.net.node(seed).await);
    }
    let quorum: Vec<(Keypair, String)> = (guards.iter())
        .map(|g| (g.kp, hex::encode(Chain::open(&g.kp, "bcrt1qown", 0, 0).id)))
        .collect();
    let thief = &s.ms[0];
    let lapsed = s.net.chain.tip() - 10;
    let own = with_vault(&s.net, &thief.kp, "bcrt1qthief", &quorum, lapsed, RES, COL);
    let own_id = hex::encode(own.id);
    for g in &guards {
        g.hold(&own);
        let join = LedgerOperation::QuorumJoin {
            operator_id: own.opener,
            ledger_id: own_id.clone(),
            membership_expires: 9000,
        };
        let mut theirs = Chain::open(&g.kp, "bcrt1qown", 0, 0);
        theirs.push(&g.kp, join, 1000, &[]);
        g.hold(&theirs);
    }
    for g in guards.iter_mut() {
        g.start().await;
    }
    let ad = crate::nostr::LedgerAdvertisement::new(
        own_id.clone(),
        thief.pk().to_string(),
        String::new(),
        "regtest".into(),
    );
    (thief.node.nostr.publish_ledger_advertisement(&ad).await).unwrap();
    // the theft, and a watcher that holds the vault it took
    let theft = resigned_as(&s, &tx, |t| t.output.truncate(1));
    s.net.chain.swap(&tx, &theft);
    let w = s.net.node(79).await;
    w.hold(&s.chain);
    *w.node.vault_scanned.lock().unwrap() = Some(h - 1);
    let mut nodes: Vec<&TestNode> = s.ms.iter().chain([&w]).collect();
    nodes.extend(guards.iter());
    for _ in 0..3 {
        s.net.mine(10, &nodes);
        w.node.drive_vault_watch().await;
    }
    use nostr_sdk::{Filter, Kind};
    let proofs = Filter::new().kind(Kind::Custom(deposits_nostr::KIND_FRAUD_PROOF));
    let wait = Some(std::time::Duration::from_secs(5));
    let got = w
        .node
        .nostr
        .client()
        .fetch_events(vec![proofs], wait)
        .await
        .unwrap();
    let against_own: Vec<deposits_core::fraud::FraudBroadcast> = got
        .iter()
        .filter_map(|e| {
            serde_json::from_str::<deposits_core::fraud::FraudBroadcast>(&e.content).ok()
        })
        .filter(|b| b.proof.ledger_id == own_id)
        .collect();
    assert_eq!(
        against_own.len(),
        1,
        "one proof against the thief's own vault"
    );
    // its guards take the proof, enter and arm on it, and confiscate
    for g in &guards {
        s.net.chain.fund(g.script(), 70_000_000);
    }
    s.net.mine(1, &nodes);
    for g in &guards {
        g.node
            .handle_fraud_proof(crate::nostr::FraudProofEvent {
                broadcast: against_own[0].clone(),
                event_id: "0".repeat(64),
                sender: "0".repeat(64),
            })
            .await;
    }
    let entered = (guards.iter())
        .filter(|g| g.node.handler.find_our_fork(&own_id).is_some())
        .count();
    s.net.mine(7, &nodes);
    let vault = super::vault_watch::current_vault(&own.updates).unwrap().0;
    assert_eq!(entered, 3);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while s.net.chain.spender(vault).is_none() && std::time::Instant::now() < until {
        for g in &guards {
            g.node.initiate_confiscations().await;
            g.node.collect_confiscation_signatures().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    let spent = s.net.chain.spender(vault);
    assert!(
        spent.is_some(),
        "its lapsed quorum confiscates the thief's own vault"
    );
}

/// DEP-03 §Signing: a voter signs only after the arm window closes, as it counts it. Its builder's own
/// drive waits for that; a hostile one does not (cl, found 2026-12-22: entered members that had not
/// armed signed a lottery of the accomplice alone five blocks early). The recorded proposal, asked of
/// its members while their chain is a few blocks short of the close (it was recorded four blocks
/// short, by a builder from before the wait, and every voter signed it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_signs_no_confiscation_before_the_arm_window_closes() {
    for text in [PROPOSAL, PROPOSAL_CL] {
        let r = Recorded::read(text).await;
        let id = r.v["ledger"].as_str().unwrap().to_string();
        let closes = r
            .member(1)
            .await
            .node
            .arm_window_closes(&id, &r.ups)
            .unwrap();
        assert!(
            r.height >= closes,
            "the vector is asked once the window has closed"
        );
        for (short, signs) in [(5, false), (3, false), (2, true)] {
            let mut v: serde_json::Value = serde_json::from_str(text).unwrap();
            v["height"] = (closes - short).into();
            let early = Recorded::read(&v.to_string()).await;
            // member 0 entered again a block later: by its own entry, the window closes a block later
            for i in [0, 2] {
                let (ok, _, e) = early.vote(i).await;
                let wait = e.as_ref().is_some_and(|e| e.contains("arm window closes"));
                assert_eq!(
                    (ok, wait),
                    (signs && i == 2, !(signs && i == 2)),
                    "member {i}, {short} short: {e:?}"
                );
            }
        }
    }
}

/// The whole path, from the judge through the challenge watch to the accusation: a node that keeps the
/// watch challenges a spend it cannot judge, and accuses nobody when that lapses (it accused every
/// honest signer, found 2026-12-16). A spend no way of judging it builds is still proven.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_vault_watch_accuses_nobody_of_a_spend_it_cannot_judge() {
    for (entry, stolen, want) in [
        (false, false, (false, 0)),
        (true, false, (true, 0)),
        (true, true, (true, 3)),
    ] {
        let s = Spread::new().await;
        for i in 0..3 {
            s.dispute(i, s.tip).await;
        }
        s.mine(1);
        let (mut tx, h) = s.confiscate(0).await;
        if entry {
            unjudgeable_entry(&s, &s.ms[2].kp, 10).await;
        }
        if stolen {
            let theft = resigned(&s, &tx);
            s.net.chain.swap(&tx, &theft);
            tx = theft;
        }
        // the watching node, with a ledger of its own to record its challenge on
        let mut w = s.net.node(79).await;
        let quorum: Vec<_> = (s.ms.iter()).map(|m| (m.kp, "cd".repeat(32))).collect();
        let own = with_vault(&s.net, &w.kp, "bcrt1qwatcher", &quorum, 9000, RES, COL);
        w.hold(&own);
        w.hold(&s.chain);
        for m in &s.ms {
            m.hold(&own);
            let join = LedgerOperation::QuorumJoin {
                operator_id: own.opener,
                ledger_id: hex::encode(own.id),
                membership_expires: 9000,
            };
            let mut theirs = Chain::open(&m.kp, "bcrt1qown", 0, 0);
            theirs.push(&m.kp, join, 1000, &[]);
            m.hold(&theirs);
            (m.node.subscribe_to_ledger(&hex::encode(own.id)).await).unwrap();
            let ad = crate::nostr::LedgerAdvertisement::new(
                hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id),
                m.pk().to_string(),
                String::new(),
                "regtest".into(),
            );
            m.node
                .nostr
                .publish_ledger_advertisement(&ad)
                .await
                .unwrap();
        }
        w.start().await;
        *w.node.vault_scanned.lock().unwrap() = Some(h - 1);
        let nodes: Vec<&TestNode> = s.ms.iter().chain([&w]).collect();
        let accused = || async {
            use nostr_sdk::{Filter, Kind};
            let kind = Kind::Custom(deposits_nostr::KIND_FRAUD_PROOF);
            let proofs = Filter::new().kind(kind);
            let wait = Some(std::time::Duration::from_secs(5));
            let client = w.node.nostr.client();
            client.fetch_events(vec![proofs], wait).await.unwrap().len()
        };
        let key = super::vault_watch::vault_spend_key(&s.id, &tx);
        let mut challenged = false;
        for blocks in [10, 100, 1, 100] {
            s.net.mine(blocks, &nodes);
            w.node.drive_vault_watch().await;
            super::confiscation_rebuild::outcomes_judged().await;
            let owed = w.node.owed_vault_spends.lock().unwrap().get(&key).cloned();
            challenged |= owed.is_some_and(|o| o.challenge_update.is_some());
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let got = (challenged, accused().await);
        assert_eq!(
            got, want,
            "entry {entry}, stolen {stolen}: (challenged, accused)"
        );
        if want == (true, 0) {
            let owed = w.node.owed_vault_spends.lock().unwrap();
            assert!(owed.contains_key(&key), "judged again later");
        }
    }
}

/// Nodes, each with a ledger, that a test lets judge every proof an entry there carries good, as
/// holders of its evidence would.
static HOLDERS: std::sync::Mutex<Vec<(bitcoin::secp256k1::PublicKey, [u8; 32])>> =
    std::sync::Mutex::new(Vec::new());

pub(super) fn holds_the_evidence(
    node: &bitcoin::secp256k1::PublicKey,
    updates: &[SignedLedgerUpdate],
) -> bool {
    let held = |u: &SignedLedgerUpdate| HOLDERS.lock().unwrap().contains(&(*node, u.ledger_id));
    updates.first().is_some_and(held)
}

/// A stranger's arm counts under the rulesets in use, its entry gives neither shape nor accused. Signers
/// that could judge its ground drew among its arm too; a judge that could not dropped that arm, and
/// convicted them. Five recorded confiscations draw among the arm of a node their quorum does not seat.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_arm_the_judge_cannot_judge_is_no_verdict() {
    use bitcoin::hashes::{hash160, Hash as _};
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let stranger = kp(183);
    unjudgeable_entry(&s, &stranger, 0).await;
    let ups = s.ms[0].node.fetch_settled_updates(&s.id).await;
    let of = |by: bitcoin::secp256k1::PublicKey, arm: bool| {
        let is = |u: &&SignedLedgerUpdate| {
            let op = <LedgerOperation as deposits_core::TlvDecode>::tlv_decode(&u.message);
            u.operator_id == by
                && matches!(op.unwrap(), LedgerOperation::DisputeArmed { .. }) == arm
        };
        ups.iter().find(is).unwrap().clone()
    };
    let (enter, mut arm) = (of(stranger.public_key(), false), of(s.ms[0].pk(), true));
    let mut op = <LedgerOperation as deposits_core::TlvDecode>::tlv_decode(&arm.message).unwrap();
    let secp = bitcoin::secp256k1::Secp256k1::new();
    if let LedgerOperation::DisputeArmed {
        commitment_hash,
        replacement_collateral: Some(pledge),
        ..
    } = &mut op
    {
        let own = bitcoin::ScriptBuf::new_p2tr(&secp, stranger.x_only_public_key().0, None);
        let coin = (s.net.chain).fund_at(arm.block_height - 1, own, pledge.amount);
        (pledge.txid, pledge.vout) = (coin.txid.to_byte_array(), coin.vout);
        *commitment_hash = hash160::Hash::hash(&[7; 17]).to_byte_array();
    }
    arm.operator_id = stranger.public_key();
    arm.sequence_number = enter.sequence_number + 1;
    arm.previous_hash = enter.chain_hash();
    arm.message = deposits_core::TlvEncode::tlv_encode(&op);
    let digest = bitcoin::secp256k1::Message::from_digest(arm.operator_digest());
    arm.operator_signature = secp
        .sign_schnorr_no_aux_rand(&digest, &stranger)
        .serialize();
    arm.content_hash = arm.compute_hash();
    s.publish(&s.ms[0], &arm).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    HOLDERS
        .lock()
        .unwrap()
        .extend(s.ms.iter().map(|m| (m.pk(), s.chain.id)));
    let (tx, h) = s.confiscate(0).await;
    let set = async |m: &TestNode| {
        let ups = m.node.fetch_settled_updates(&s.id).await;
        let grounds = m.node.grounds_verdicts(&ups).await;
        let (chain, net) = (m.node.wallet.chain_backend(), bitcoin::Network::Regtest);
        use super::confiscation_rebuild::rebuild_arm_set;
        rebuild_arm_set(&*chain, &s.chain.id, &ups, net, &tx, Some(h), &grounds)
            .map(|arms| arms.len())
    };
    assert_eq!(set(&s.ms[0]).await, Ok(4), "the signers drew among four");
    let judge = s.net.node(77).await;
    let verdict = settled(&s, &judge, &tx, h).await;
    let convicted = convicts(&s, &judge, &tx, h, &s.ms[0]).await;
    assert_eq!(
        (verdict, convicted),
        (None, false),
        "(excused, a signer convicted)"
    );
    let theft = resigned(&s, &tx);
    let verdict = settled(&s, &judge, &theft, h).await;
    assert_eq!(verdict, Some(false), "a spend no reading builds");
}

/// Entries go on arriving while the outcomes of the earlier ones are tried: the verdict is of what was
/// published when the judge first asked. Judged afresh each time, one message a minute from anybody kept
/// a theft without a verdict for good (found 2026-12-16).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_entries_do_not_put_off_a_verdict() {
    use super::confiscation_rebuild::{outcomes_judged, Asker};
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    let theft = resigned(&s, &tx);
    let judge = s.net.node(77).await;
    for asker in [Asker::Watch, Asker::Lapse, Asker::Proof] {
        let mut verdict = None;
        for asked in 0..4 {
            // one more before each time it asks, of a member's and of a stranger's
            let n = asker as u64 * 10 + asked;
            unjudgeable_entry(&s, &s.ms[2].kp, 10 + n).await;
            unjudgeable_entry(&s, &kp(180 + n as u8), 0).await;
            verdict = (judge.node)
                .confiscation_verdict(&s.id, &theft, Some(h), asker)
                .await;
            if verdict.is_some() {
                break;
            }
            outcomes_judged().await;
        }
        assert_eq!(verdict, Some(false), "a theft, to {asker:?}");
    }
    // and what came later still excuses
    let verdict = settled(&s, &judge, &tx, h).await;
    assert_eq!(verdict, None, "the confiscation, under those entries");
}

/// A chain that does not answer for a member's pledge says nothing of it: the judge took the arm for
/// one that does not count, and an honest confiscation for none (found 2026-12-16).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pledge_the_chain_does_not_answer_for_is_no_verdict() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    let ups = s.ms[0].node.fetch_settled_updates(&s.id).await;
    let pledges: Vec<bitcoin::Txid> = (ups.iter())
        .filter_map(|u| {
            match <LedgerOperation as deposits_core::TlvDecode>::tlv_decode(&u.message) {
                Ok(LedgerOperation::DisputeArmed {
                    replacement_collateral: Some(c),
                    ..
                }) => Some(bitcoin::Txid::from_byte_array(c.txid)),
                _ => None,
            }
        })
        .collect();
    let judge = s.net.node(77).await;
    s.net.chain.unread.lock().unwrap().extend(&pledges);
    super::armers::forget_pledge_verdicts();
    let verdict = settled(&s, &judge, &tx, h).await;
    s.net.chain.unread.lock().unwrap().clear();
    assert_eq!(verdict, None, "unread");
    let verdict = settled(&s, &judge, &tx, h).await;
    assert_eq!(verdict, Some(true), "read again");
}

/// Members whose chains fail some lookups leave nobody out of the lottery: one unanswered call took an
/// honest armer's pledge for none in cl-deposits (found 2026-12-16).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_whose_chains_drop_calls_leave_nobody_out() {
    use std::sync::atomic::Ordering::Relaxed;
    for flaky in [0, 5, 20] {
        super::armers::forget_pledge_verdicts();
        let s = Spread::new().await;
        for i in 0..3 {
            s.dispute(i, s.tip).await;
        }
        s.mine(6); // the arm window closes
        s.net.chain.flaky.store(flaky, Relaxed);
        for pass in 0..300 {
            if s.net.chain.spender(s.vault).is_some() {
                break;
            }
            for m in &s.ms {
                m.node.initiate_confiscations().await;
                m.node.collect_confiscation_signatures().await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            // A proposal its voters could not judge yet is made again after two minutes.
            for m in s.ms.iter().filter(|_| pass % 5 == 4) {
                for p in m.node.pending_confiscations.lock().unwrap().values_mut() {
                    p.created_at -= std::time::Duration::from_secs(121);
                }
            }
        }
        s.net.chain.flaky.store(0, Relaxed);
        let tx = s.net.chain.spender(s.vault).expect("confiscated");
        s.mine(1);
        let h = s.net.chain.tip();
        let ups = s.ms[0].node.fetch_settled_updates(&s.id).await;
        let grounds = s.ms[0].node.grounds_verdicts(&ups).await;
        let arms = super::confiscation_rebuild::rebuild_arm_set(
            &*s.net.chain,
            &s.chain.id,
            &ups,
            bitcoin::Network::Regtest,
            &tx,
            Some(h),
            &grounds,
        );
        assert_eq!(arms.map(|a| a.len()), Ok(3), "{flaky} in a hundred fail");
    }
}

/// A block the chain does not give neither hides the spend in it nor those after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_not_read_hides_no_spend() {
    use super::vault_watch::spends_in_blocks;
    use std::sync::atomic::Ordering::Relaxed;
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (_, h) = s.confiscate(0).await;
    s.mine(5);
    let watched = std::collections::HashSet::from([s.vault]);
    let scan = |missing, tip| {
        s.net.chain.missing.store(missing, Relaxed);
        let of = spends_in_blocks(&*s.net.chain, (h - 2, h + 2, tip), &watched);
        let at = |b: Option<(u32, String)>| b.map(|b| b.0);
        (of.spends.len(), at(of.hold), at(of.blind))
    };
    assert_eq!(scan(0, h + 5), (1, None, None));
    assert_eq!(scan(h - 1, h + 5), (1, Some(h - 1), None));
    assert_eq!(scan(h, h + 5), (0, Some(h), None));
    // pruned for good: said, and not waited for
    assert_eq!(scan(h - 1, h + 400), (1, None, Some(h - 1)));
    // a chain that gives nothing is waited for, however far back the scan is
    s.net.chain.flaky.store(100, Relaxed);
    assert_eq!(scan(0, h + 400), (0, Some(h - 2), None));
}

/// A syncing bitcoind answers every question without an error, of a chain long past.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_chain_is_syncing_holds_back() {
    use std::sync::atomic::Ordering::Relaxed;
    let s = Spread::new().await;
    let sync = |ahead| {
        s.net.chain.ahead.store(ahead, Relaxed);
        s.ms.iter().for_each(|m| m.node.ask_chain_again());
    };
    let at = s.ms[0].node.wallet.fetch_block_info().unwrap();
    // On regtest nobody mines between scenarios: a tip days old holds back nothing below.
    s.net.chain.age.store(3 * 86_400, Relaxed);
    sync(50);
    let dispute = s.ms[0]
        .node
        .auto_arm_for_dispute_with_anchor(&s.id, s.tip, Some((at.1, at.0)));
    let refused = dispute.await.unwrap_err().to_string();
    assert!(refused.contains("bitcoind is syncing"), "{refused}");
    sync(0);
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(6); // the arm window closes: only the syncing holds it back
    sync(50);
    for _ in 0..5 {
        s.ms[0].node.initiate_confiscations().await;
        s.ms[0].node.collect_confiscation_signatures().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(s.ms[0]
        .node
        .pending_confiscations
        .lock()
        .unwrap()
        .is_empty());
    assert!(s.net.chain.spender(s.vault).is_none());
    sync(0);
    s.confiscate(0).await;
}

/// What judging a theft costs under the most outcomes entries can have, with `arms` that count in all of
/// them: run it with --release --ignored --nocapture.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn the_cost_of_the_most_outcomes() {
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
    let net = TestNet::new(1010).await;
    let members: Vec<(Keypair, String)> = (10..17).map(|i| (kp(i), "cd".repeat(32))).collect();
    let c = with_vault(&net, &kp(1), "bcrt1qcost", &members, 1000, RES, COL);
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let lvs = c.updates.len() as u64 - 1;
    let enters = |by: &Keypair, accused: Option<&Keypair>| {
        // the operator's two updates at one sequence, both cosigned by the accused
        let proof = accused.map(|a| {
            let of = |n: u8| {
                let mut f = Chain::open(&kp(1), "bcrt1qother", 0, 0);
                let join = LedgerOperation::QuorumJoin {
                    operator_id: kp(n).public_key(),
                    ledger_id: "ab".repeat(32),
                    membership_expires: 9000,
                };
                f.push(&kp(1), join, 1000, &[a]);
                hex::encode(deposits_core::TlvEncode::tlv_encode(&f.updates[1]))
            };
            FraudProof {
                proof_type: FraudProofType::Equivocation,
                accused: kp(1).public_key().to_string(),
                ledger_id: hex::encode(c.id),
                evidence: FraudEvidence::Equivocation {
                    sequence: 1,
                    update_a_hex: of(50),
                    update_b_hex: of(51),
                },
            }
        });
        let reason = match accused {
            Some(_) => "equivocation",
            None => "quorum_expired",
        };
        let mut f = c.clone();
        let enter = LedgerOperation::DisputeEnter {
            last_valid_sequence: lvs,
            reason: reason.into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: proof.as_ref().map(|p| p.proof_hash()),
            fraud_proof: proof.map(|proof| {
                let (embedding, causal_chain) = (None, vec![]);
                let b = FraudBroadcast {
                    proof,
                    embedding,
                    causal_chain,
                };
                serde_json::to_string(&b).unwrap()
            }),
        };
        f.push(by, enter, 1001, &[]);
        let own = bitcoin::ScriptBuf::new_p2tr(&secp, by.x_only_public_key().0, None);
        let coin = net.chain.fund_at(900, own, 50_000_000);
        let arm = LedgerOperation::DisputeArmed {
            armed_block: 1002,
            commitment_hash: [by.public_key().serialize()[5]; 20],
            target_reserves: "t".into(),
            replacement_collateral: Some(deposits_core::messages::ReplacementCollateral {
                txid: coin.txid.to_byte_array(),
                vout: coin.vout,
                amount: 50_000_000,
            }),
            rearm_round: None,
        };
        f.push(by, arm, 1002, &[]);
        f.updates.split_off(c.updates.len())
    };
    let config = deposits_core::ruleset::lookup(deposits_core::ruleset::CURRENT).unwrap();
    let mut theft = net.chain.confirmed().pop().unwrap().0;
    theft.input[0].previous_output = (c.ops().iter())
        .find_map(|o| match o {
            LedgerOperation::QuorumBegin {
                new_outpoint_txid,
                new_outpoint_vout,
                ..
            } => Some(OutPoint::new(
                bitcoin::Txid::from_byte_array(*new_outpoint_txid),
                *new_outpoint_vout,
            )),
            _ => None,
        })
        .unwrap();
    let tier = (config.tier_config_factory)(8, 1000).tiers[0].timelock_blocks;
    theft.lock_time = bitcoin::absolute::LockTime::from_consensus(tier);
    // keys past the 255 that `kp` names
    let stranger = |i: u16| {
        let mut sk = [9u8; 32];
        sk[..2].copy_from_slice(&i.to_be_bytes());
        Keypair::from_seckey_slice(&secp, &sk).unwrap()
    };
    for strangers in [0, 1, 2, 4, 8, 10, 50, 200u16] {
        let mut ups = c.updates.clone();
        for i in 0..7 {
            ups.extend(enters(&members[i].0, Some(&members[(i + 1) % 7].0)));
        }
        for i in 0..strangers {
            ups.extend(enters(&stranger(i), None));
        }
        let grounds = super::armers::GroundsVerdicts::pure(&ups);
        let readings = grounds.readings(&ups, None);
        let t = std::time::Instant::now();
        let mut last = String::new();
        for g in &readings {
            use super::confiscation_rebuild::rebuild_matching;
            let net_ = bitcoin::Network::Regtest;
            last = rebuild_matching(&*net.chain, &c.id, &ups, net_, &theft, Some(1010), g)
                .unwrap_err();
        }
        eprintln!(
            "COST {strangers} strangers: {} readings in {:?}; {}",
            readings.len(),
            t.elapsed(),
            &last[..last.len().min(120)]
        );
    }
}

/// What a member takes for the end of a lottery (`lottery_completed`, which keeps it from disputing
/// and from trying again) is the chain's word: nothing while the confiscation is unconfirmed. And
/// the winner's own claim, marked so once broadcast, is sent again when it falls out of the mempool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lottery_is_over_by_the_chain_and_a_lost_claim_is_sent_again() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    s.mine(6); // the arm window closes
    let marked = || {
        s.ms.iter()
            .filter(|m| m.node.lottery_completed(&s.id))
            .count()
    };
    let claim_pass = async || {
        for m in &s.ms {
            m.node.auto_reveal_on_confiscation().await;
            m.node.auto_lottery_claim_or_yield().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    for _ in 0..60 {
        if s.net.chain.spender(s.vault).is_some() {
            break;
        }
        s.ms[0].node.initiate_confiscations().await;
        s.ms[0].node.collect_confiscation_signatures().await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let confiscation = s
        .net
        .chain
        .spender(s.vault)
        .expect("confiscated")
        .compute_txid();
    for _ in 0..3 {
        claim_pass().await;
    }
    assert_eq!(marked(), 0, "over while the confiscation is in the mempool");
    for m in &s.ms {
        assert_ne!(m.node.dispute_vault_spent(&s.id, s.tip).await, Some(true));
    }

    let output = OutPoint::new(confiscation, 0);
    let mut claim = None;
    for _ in 0..40 {
        s.mine(1);
        claim_pass().await;
        claim = s.net.chain.spender(output);
        if claim.is_some() {
            break;
        }
    }
    let claim = claim.expect("somebody won").compute_txid();
    let path = format!("lottery_claim_{claim}.hex");
    let w =
        s.ms.iter()
            .find(|m| m.node.data_dir.join(&path).exists())
            .unwrap();
    assert!(w.node.lottery_completed(&s.id));
    w.node.auto_post_win_cleanup().await;
    s.net.chain.evict(claim);
    let e = w.node.drive_acquired(&s.id).await.unwrap_err();
    assert_eq!(
        s.net.chain.spender(output).map(|t| t.compute_txid()),
        Some(claim),
        "the win is lost: {e}"
    );
}

/// Member `i` enters the lapsed quorum at `lvs` by hand and arms, both dated `at`.
pub(super) async fn arms_by_hand(s: &Spread, i: usize, lvs: u64, at: u32) {
    let by = &s.ms[i].kp;
    let (tip, hash) = s.ms[i].node.wallet.fetch_block_info().unwrap();
    let coin = s.net.chain.fund(s.ms[i].script(), 70_000_000);
    let target = bitcoin::Address::from_script(&s.ms[i].script(), bitcoin::Network::Regtest);
    let mut c = Chain {
        updates: s.chain.updates[..=lvs as usize].to_vec(),
        ..s.chain.clone()
    };
    c.push(
        by,
        LedgerOperation::DisputeEnter {
            last_valid_sequence: lvs,
            reason: "quorum_expired".into(),
            anchor_block_hash: Some(hash),
            anchor_block_height: Some(tip),
            fraud_proof_hash: None,
            fraud_proof: None,
        },
        at,
        &[],
    );
    c.push(
        by,
        LedgerOperation::DisputeArmed {
            armed_block: at,
            commitment_hash: [7; 20],
            target_reserves: target.unwrap().to_string(),
            replacement_collateral: Some(deposits_core::messages::ReplacementCollateral {
                txid: coin.txid.to_byte_array(),
                vout: coin.vout,
                amount: 70_000_000,
            }),
            rearm_round: None,
        },
        at,
        &[],
    );
    for u in &c.updates[lvs as usize + 1..] {
        s.publish(&s.ms[i], u).await;
    }
    s.settle().await;
}

/// A judge counts nothing dated above the spend's block. Builders and voters did: one member whose arm
/// was dated ahead of the chain was in the lottery, no judge could rebuild the spend, and its honest
/// signers were convicted at the lapse (found 2026-12-17, live until then). As cl-deposits' gate
/// "nothing dated above our tip is in what we build or sign".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_arm_dated_ahead_of_the_chain_is_in_no_lottery() {
    for ahead in [0, 2000] {
        let s = Spread::new().await;
        for i in 0..2 {
            s.dispute(i, s.tip).await;
        }
        s.mine(1);
        arms_by_hand(&s, 2, s.tip, s.net.chain.tip() + ahead).await;
        let n = &s.ms[0].node;
        let ups = n.fetch_dispute_whole(&s.id).await.unwrap();
        let arms = n.dispute_to_confiscate(&ups).await.unwrap().2;
        assert_eq!(arms.len(), if ahead == 0 { 3 } else { 2 });
        // what a build from before proposed
        let all: Vec<_> = (ups.iter())
            .filter(|u| deposits_core::vault_spend::op_is(&u.message, 57))
            .map(|u| (u.operator_id, u.sequence_number, Some(u.operator_digest())))
            .collect();
        assert_eq!(all.len(), 3);
        // a voter signs once the arm window has closed (sign-after-window)
        s.mine(4);
        let vote = s.ms[1].node.dispute_proposed(&ups, &all).await;
        assert_eq!(vote.is_ok(), ahead == 0, "{:?}", vote.err());
        // one signature is enough: its builder answers for the spend alone
        s.mine(760);
        let (tx, h) = s.confiscate(0).await;
        let judge = s.net.node(77).await;
        assert!(s.excused(&judge, &tx, h).await, "{ahead} ahead");
        assert!(!convicts(&s, &judge, &tx, h, &s.ms[0]).await);
    }
}

/// The block a spend confirms in lies above the tip it is built at, and a judge counts the entries up to
/// it: while one dated a few blocks ahead would change the dispute, nobody builds or signs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_dated_a_few_blocks_ahead_is_waited_for() {
    for (ahead, lvs_up, waits) in [(3, true, true), (3, false, false), (7, true, false)] {
        let s = Spread::new().await;
        for i in 0..2 {
            s.dispute(i, s.low).await;
        }
        let lvs = if lvs_up { s.tip } else { s.low };
        arms_by_hand(&s, 2, lvs, s.net.chain.tip() + 1 + ahead).await;
        let n = &s.ms[0].node;
        let ups = n.fetch_dispute_whole(&s.id).await.unwrap();
        let built = |r: Result<(_, _, Vec<_>), String>| r.map(|d| d.2.len());
        let now = built(n.dispute_to_confiscate(&ups).await);
        println!("{ahead} ahead, higher: {lvs_up}: {now:?}");
        assert_eq!(now.as_ref().is_err_and(|e| e.contains("not yet")), waits);
        s.mine(ahead);
        let then = built(n.dispute_to_confiscate(&ups).await);
        assert!(
            !then.as_ref().is_err_and(|e| e.contains("not yet")),
            "{then:?}"
        );
    }
}

/// Past `quorum_expiry + 720` one member's cosignature is enough to change the quorum, so the operator
/// and one member date such a change there while the chain is short of it, and that member enters on it.
/// Built one block before and confirmed at that height, the spend is still the one a judge rebuilds: the
/// arms it names chain to the entries it was built from.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quorum_change_dated_ahead_moves_no_spend() {
    const LAST: u32 = 1000 + 720;
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    let mut beside = s.chain.clone();
    let out = LedgerOperation::QuorumRemoveMember {
        quorum_member: s.ms[0].pk(),
        operator_signature: [0; 64],
    };
    beside.push(&kp(1), out, LAST, &[&s.ms[2].kp]);
    let change = beside.updates.last().unwrap().clone();
    s.publish(&s.ms[2], &change).await;
    let by = &s.ms[2].kp;
    beside.push(
        by,
        LedgerOperation::DisputeEnter {
            last_valid_sequence: s.tip + 1,
            reason: "quorum_expired".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        },
        s.net.chain.tip(),
        &[],
    );
    let enter = beside.updates.last().unwrap().clone();
    s.publish(&s.ms[2], &enter).await;
    s.settle().await;
    s.mine(LAST - 1 - s.net.chain.tip());
    let n = &s.ms[0].node;
    let ups = n.fetch_all_ledger_updates_paginated(&s.id).await;
    for u in [&change, &enter] {
        assert!(ups.iter().any(|x| x.chain_hash() == u.chain_hash()));
    }
    let fork = |closes| {
        let r = deposits_core::fork_support::dispute_readings(&ups, None, Some(closes), None);
        r.unwrap()[0].fork.0
    };
    assert_eq!((fork(LAST - 1), fork(LAST)), (s.tip, s.tip + 1));
    for _ in 0..300 {
        if s.net.chain.spender(s.vault).is_some() {
            break;
        }
        n.initiate_confiscations().await;
        n.collect_confiscation_signatures().await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let tx = s.net.chain.spender(s.vault).expect("confiscated");
    s.mine(1);
    let h = s.net.chain.tip();
    assert_eq!(h, LAST);
    let judge = s.net.node(77).await;
    assert!(s.excused(&judge, &tx, h).await);
    assert!(!convicts(&s, &judge, &tx, h, &s.ms[0]).await);
}

/// The operator signs one more update past the dispute's fork point, with nobody's cosignature. Every
/// voter took that for the chain's tip, found the entries stale and the dispute without evidence, and
/// nobody confiscated while more than one signature was needed (found 2026-12-17, live until then).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_the_operator_signs_alone_stops_no_confiscation() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    let mut past = s.chain.clone();
    let op = super::fork_support_tests::credit(97, 1)[0].clone();
    let op = state(&past).fill_balance_commitments_at(op, s.net.chain.tip());
    past.push(&kp(1), op, s.net.chain.tip(), &[]);
    s.publish(&s.ms[0], past.updates.last().unwrap()).await;
    s.settle().await;
    // what a ruleset whose entries need no grounds asks for
    let found = s.ms[1].node.fetch_quorum_expired_inline_evidence(&s.id);
    assert!(found.await.is_some());
    let (tx, h) = s.confiscate(0).await;
    assert_eq!(tx.lock_time.to_consensus_u32(), 0, "by its majority");
    let judge = s.net.node(77).await;
    assert!(s.excused(&judge, &tx, h).await);
}

/// The entries of this dispute are dated 1011: the same five tips as in cl-deposits'
/// confiscation-vote-test.lisp.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entries_a_few_blocks_ahead_are_waited_for_in_both() {
    for (tip, waits) in [
        (1004, false),
        (1005, true),
        (1010, true),
        (1011, false),
        (1013, false),
    ] {
        let mut v: serde_json::Value = serde_json::from_str(PROPOSAL).unwrap();
        v["height"] = tip.into();
        let r = Recorded::read(&v.to_string()).await;
        let m = r.member(0).await;
        assert_eq!(
            m.node.entry_ahead(&r.ups).await.is_some(),
            waits,
            "at {tip}"
        );
    }
}

/// Every member reveals, and the one the draw picks never claims: its machine is gone, or its coin is.
/// Who the draw picked, and the confiscation and its height.
pub(super) async fn unclaimed(s: &Spread) -> (usize, Transaction, u32) {
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    let (tx, h) = s.confiscate(0).await;
    s.mine(3);
    for m in &s.ms {
        m.node.auto_reveal_on_confiscation().await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let ctx = s.ms[0].node.lottery_context(&s.id).await.unwrap();
    let path = super::lottery_recovery::lottery_claim_path(&ctx.preimages, false);
    let super::lottery_recovery::LotteryClaimPath::Full(pre) = path else {
        panic!("all have revealed");
    };
    let w = deposits_core::tapscript_reserves::LotteryOutput::calculate_winner(&pre).unwrap();
    let w = ctx.participants[w].0.x_only_public_key().0;
    let w = (s.ms.iter()).position(|m| m.pk().x_only_public_key().0 == w);
    (w.unwrap(), tx, h)
}

/// The drawn winner can't claim: it goes away after revealing, or the coin it pledged is gone (it may
/// have pledged another's: nothing asks for the owner's signature). DEP-06 gives the others a new arm
/// round 144 blocks after the confiscation, and they win and claim it. Until `DEPOSITS_REARM_DRIVE` was
/// on by default none of our nodes took part in one, and the lottery of a quorum of ours stayed where it
/// was for as long as the winner didn't come back (found 2026-12-17).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lottery_its_winner_cannot_claim_is_armed_again() {
    for coin_gone in [false, true] {
        let s = Spread::new().await;
        let (w, tx, h) = unclaimed(&s).await;
        let lottery = bitcoin::OutPoint::new(tx.compute_txid(), 0);
        let others: Vec<usize> = (0..3).filter(|i| *i != w).collect();
        if coin_gone {
            let ups = s.ms[w].node.fetch_dispute_whole(&s.id).await.unwrap();
            let arm =
                ups.iter()
                    .find_map(|u| match deposits_core::TlvDecode::tlv_decode(&u.message) {
                        Ok(LedgerOperation::DisputeArmed {
                            replacement_collateral: Some(c),
                            ..
                        }) if u.operator_id == s.ms[w].pk() => Some(c),
                        _ => None,
                    });
            let c = arm.unwrap();
            let coin = bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array(c.txid), c.vout);
            let mut spend = tx.clone();
            spend.input.truncate(1);
            spend.input[0].previous_output = coin;
            s.net.chain.confirm(spend);
            s.ms[w].node.auto_lottery_claim_or_yield().await;
            s.mine(1);
        }
        for i in &others {
            s.ms[*i].node.auto_lottery_claim_or_yield().await;
        }
        s.mine(h + 145 - s.net.chain.tip());
        assert!(s.net.chain.spender(lottery).is_none(), "{coin_gone}");
        // as it runs, unless it is turned off: no member had to be told
        for i in &others {
            s.ms[*i].node.drive_rearms().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let ups = s.ms[w].node.fetch_dispute_whole(&s.id).await.unwrap();
        let again = |u: &&SignedLedgerUpdate| {
            matches!(
                deposits_core::TlvDecode::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeArmed {
                    rearm_round: Some(2),
                    ..
                })
            )
        };
        assert_eq!(ups.iter().filter(again).count(), 2, "each of the others");
        // its later passes, which it makes half a minute apart
        let mut claimed = false;
        for _ in 0..40 {
            for i in &others {
                let _ = s.ms[*i].node.drive_rearm(&s.id).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            s.mine(1);
            let round2 = s.net.chain.spender(lottery);
            let round2 = round2.map(|t| bitcoin::OutPoint::new(t.compute_txid(), 0));
            if let Some(claim) = round2.and_then(|o| s.net.chain.spender(o)) {
                assert_eq!(claim.input.len(), 2, "with the claimant's own coin");
                claimed = true;
                break;
            }
        }
        assert!(claimed, "{coin_gone}");
    }
}

/// The watch behind by hundreds of blocks (an outage, or blocks mined at once) reads them in one
/// pass, not 50 a pass: on regtest a theft 720 blocks back waited 850 s (2026-12-22).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_deep_in_a_long_catch_up_is_found_in_one_pass() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    let theft = resigned_as(&s, &tx, |t| t.output.truncate(1));
    s.net.chain.swap(&tx, &theft);
    let w = s.net.node(79).await;
    w.hold(&s.chain);
    *w.node.vault_scanned.lock().unwrap() = Some(h - 300);
    s.net.mine(400, &[&w]);
    w.node.drive_vault_watch().await;
    let key = super::vault_watch::vault_spend_key(&s.id, &theft);
    assert!(
        w.node.owed_vault_spends.lock().unwrap().contains_key(&key),
        "the theft 300 blocks into the gap is owed after one pass"
    );
}

/// A dispute under way: the relay loses a member's `DisputeEnter` and arms after confirming them. They
/// are on the member's fork, which the fill never looked at: nobody sent them again, and the member
/// stood to be convicted of sitting the dispute out (cl-deposits, run 2026-12-23). Its signer sends
/// them again under its own name; with the signer gone, a member that read them when they came sends
/// its copy, labelled re-sent, and a judge's read by name gives the entry either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forks_dispute_acts_a_relay_lost_are_sent_again_by_the_signer_or_a_member() {
    use super::test_net::{held_by, lose};
    let s = Spread::new().await;
    s.dispute(0, s.tip).await;
    let url = s.net.relay.clone();
    let signer = s.ms[0].kp.x_only_public_key().0.serialize();
    let label = |e: &nostr_sdk::Event| -> String {
        let t = e.tags.iter().find(|t| t.as_slice().first().map(String::as_str) == Some("t"));
        t.and_then(|t| t.as_slice().get(1).cloned()).unwrap_or_default()
    };
    let acts = |by: &[u8; 32], labels: &[&str]| -> Vec<nostr_sdk::Event> {
        let all = held_by(&url).into_iter();
        all.filter(|e| e.kind.as_u16() == 9100 && e.pubkey.to_bytes() == *by && labels.contains(&label(e).as_str())).collect()
    };
    let wait = |what: &'static str, done: &dyn Fn() -> bool| {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !done() {
            assert!(std::time::Instant::now() < until, "{what}");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    wait("the relay never had the entry", &|| !acts(&signer, &["54"]).is_empty());
    let fork_of = |m: &TestNode| -> Option<Vec<SignedLedgerUpdate>> {
        let ledgers = m.node.handler.ledgers.lock().unwrap();
        let fork = ledgers.iter().find(|(k, l)| {
            k.len() > 64 && k.starts_with(&s.id) && {
                let h = &l.read().unwrap().history;
                h.last().is_some_and(|u| u.operator_id == s.ms[0].kp.public_key())
            }
        });
        fork.map(|(_, l)| l.read().unwrap().history.clone())
    };
    let entry = (fork_of(&s.ms[0]).unwrap().into_iter()).find(|u| u.message.get(2) == Some(&54)).unwrap();
    let parties: Vec<[u8; 32]> = (s.ms.iter()).map(|m| m.kp.x_only_public_key().0.serialize()).collect();
    let read = || {
        let nostr = &s.ms[2].node.nostr;
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(nostr.update_read_by_name(&url, &entry, &parties))
        })
    };
    // the relay loses every dispute act of the fork
    let before = acts(&signer, &["54", "57"]).len();
    lose(&url, |e| e.kind.as_u16() == 9100 && e.pubkey.to_bytes() == signer);
    assert_eq!(acts(&signer, &["54", "57"]).len(), 0);
    assert_eq!(read().ok(), Some(false), "lost: no read by name gives the entry");
    // its signer's pass
    s.ms[0].node.fill_relay_gaps().await;
    wait("its signer never sent its entry again", &|| !acts(&signer, &["54"]).is_empty());
    println!("FORK the signer sent again {} of {before} acts", acts(&signer, &["54", "57"]).len());
    assert_eq!(read().ok(), Some(true), "a judge's read by name gives the entry again");
    // Lost again, the signer gone. Another member read the entry when it came and kept it
    // (`keep_acts`: deposits-rust holds no replica of another's fork): it sends its copy, labelled
    // re-sent, at its turn, and a judge's read gives the entry by the filler's name. As cl-deposits
    // does from the fork it holds (gate live-fork-fill).
    let other = s.ms[1].kp.x_only_public_key().0.serialize();
    let kept = || {
        let held = s.ms[1].node.handler.acts_held.lock().unwrap();
        let of_signer = held.as_ref().and_then(|h| h.get(&s.id)).and_then(|l| l.get(&hex::encode(signer)));
        of_signer.map_or(0, |a| a.len())
    };
    wait("another member never kept the entry it read", &|| kept() >= 1);
    lose(&url, |e| e.kind.as_u16() == 9100 && e.pubkey.to_bytes() == signer);
    assert_eq!(read().ok(), Some(false));
    s.ms[1].node.handler.relay_checks.lock().await.member_wait = Some((1, 1));
    for _ in 0..8 {
        s.ms[1].node.fill_relay_gaps().await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if !acts(&other, &["r54"]).is_empty() {
            break;
        }
    }
    println!("FORK a member kept {} acts, sent {} labelled r54, {} labelled r57", kept(), acts(&other, &["r54"]).len(), acts(&other, &["r57"]).len());
    assert_eq!(acts(&other, &["r54"]).len(), 1, "with its signer gone a member sends its copy of the entry, labelled re-sent");
    assert!(acts(&signer, &["54", "57"]).is_empty(), "the signer sent nothing meanwhile");
    assert_eq!(read().ok(), Some(true), "a judge's read gives the entry by the filler's name");
    // what is kept is bounded: a stranger's act, another ledger's, and a seventeenth of one signer
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let stranger = bitcoin::secp256k1::SecretKey::from_slice(&[7u8; 32]).unwrap().public_key(&secp);
    let mut strangers = entry.clone();
    strangers.operator_id = stranger;
    let before = kept();
    s.ms[1].node.keep_acts(&s.id, &[strangers, entry.clone()]);
    assert_eq!(kept(), before, "a key that is no party's, and an act already kept, add nothing");
    // the entry's copy under the other parity byte authenticates, with the entry's chain hash: it
    // is the entry, kept once and in its seated form (review 2026-12-23)
    let mut flipped = entry.clone();
    let mut key = flipped.operator_id.serialize();
    key[0] ^= 1;
    flipped.operator_id = PublicKey::from_slice(&key).unwrap();
    assert!(flipped.verify_authentic().is_ok() && flipped.chain_hash() == entry.chain_hash() && flipped != entry);
    s.ms[1].node.keep_acts(&s.id, &[flipped.clone()]);
    assert_eq!(kept(), before, "the flipped copy of an act kept was kept as another");
    let restored = super::heal::in_seated_form(&flipped, &[s.ms[0].kp.public_key()]);
    assert!(restored == [entry.clone()], "restored, it is the entry as its signer is seated");
    // A ledger that seats the party under both parity bytes (the other one first): the act is kept
    // and sent in each, so whichever form a judge's quorum seats the accused in is there.
    let both = super::heal::in_seated_form(&entry, &[flipped.operator_id, s.ms[0].kp.public_key(), flipped.operator_id]);
    assert_eq!(both.len(), 2);
    assert!(both.contains(&entry) && both.contains(&flipped), "seated in both forms, both go");
    let mut of_both = Vec::new();
    assert!(both.iter().all(|u| super::heal::act_kept(&mut of_both, u)) && of_both.len() == 2);
    assert!(!super::heal::act_kept(&mut of_both, &entry) && !super::heal::act_kept(&mut of_both, &flipped));
    let held = s.ms[1].node.handler.acts_held.lock().unwrap().clone().unwrap();
    {
        use deposits_core::TlvDecode;
        let of_signer = &held[&s.id][&hex::encode(signer)];
        let forms = of_signer.iter().map(|e| SignedLedgerUpdate::tlv_decode(&hex::decode(e).unwrap()).unwrap().operator_id);
        assert!(forms.into_iter().all(|k| k == s.ms[0].kp.public_key()), "kept in another form than the seated one");
    }
    assert_eq!(held.keys().collect::<Vec<_>>(), [&s.id]);
    assert!(held[&s.id].keys().all(|k| parties.iter().any(|p| hex::encode(p) == *k)), "only parties of the ledger");
}

/// One world (review 2026-12-23): a member enters, then arms forty rounds more; a fellow member reads
/// all of it as it comes; the signer goes; the relay loses the entry. The fellow still has the entry
/// (no number of arms pushes it out of what it keeps) and sends it again at its turn, and a judge's
/// read by name gives it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_forty_arm_rounds_a_member_still_sends_the_entry_a_relay_lost() {
    use super::test_net::{held_by, lose};
    use bitcoin::secp256k1::{Message, Secp256k1};
    let s = Spread::new().await;
    s.dispute(0, s.tip).await;
    let url = s.net.relay.clone();
    let signer = s.ms[0].kp.x_only_public_key().0.serialize();
    let other = s.ms[1].kp.x_only_public_key().0.serialize();
    let fork: Vec<SignedLedgerUpdate> = {
        let ledgers = s.ms[0].node.handler.ledgers.lock().unwrap();
        let fork = ledgers.iter().find(|(k, _)| k.len() > 64 && k.starts_with(&s.id)).expect("the signer's fork");
        let history = fork.1.read().unwrap().history.clone();
        history
    };
    let entry = fork.iter().find(|u| u.message.get(2) == Some(&54)).unwrap().clone();
    let arm = fork.iter().rev().find(|u| u.message.get(2) == Some(&57)).expect("an arm").clone();
    // forty rounds more: the signer's own arms, each after the last, each signed
    let secp = Secp256k1::new();
    let mut arms = vec![arm.clone()];
    for _ in 0..40 {
        let last = arms.last().unwrap();
        let mut u = arm.clone();
        u.sequence_number = last.sequence_number + 1;
        u.previous_hash = last.chain_hash();
        u.cosignatures.clear();
        u.operator_signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(u.operator_digest()), &s.ms[0].kp).serialize();
        u.content_hash = u.compute_hash();
        assert!(u.verify_authentic().is_ok(), "the round's arm is its signer's");
        arms.push(u);
    }
    // the fellow reads the entry and every arm, as they come
    s.ms[1].node.handle_ledger_update(super::verified_inbound_tests::arrived(&entry)).await;
    for u in &arms {
        s.ms[1].node.handle_ledger_update(super::verified_inbound_tests::arrived(u)).await;
    }
    let kept: Vec<SignedLedgerUpdate> = {
        use deposits_core::TlvDecode;
        let held = s.ms[1].node.handler.acts_held.lock().unwrap();
        let of_signer = held.as_ref().and_then(|h| h.get(&s.id)).and_then(|l| l.get(&hex::encode(signer))).cloned();
        (of_signer.unwrap_or_default().iter()).map(|e| SignedLedgerUpdate::tlv_decode(&hex::decode(e).unwrap()).unwrap()).collect()
    };
    let (entries, armed) = (kept.iter().filter(|u| *u == &entry).count(), kept.iter().filter(|u| u.message.get(2) == Some(&57)).count());
    println!("ROUNDS the fellow keeps {entries} entry and {armed} arms after {} arms read", arms.len());
    assert_eq!((entries, armed), (1, super::heal::ARMS_PER_SIGNER), "the entry is kept, and the newest arms");
    // the signer is gone; the relay loses everything of its
    lose(&url, |e| e.kind.as_u16() == 9100 && e.pubkey.to_bytes() == signer);
    let parties: Vec<[u8; 32]> = (s.ms.iter()).map(|m| m.kp.x_only_public_key().0.serialize()).collect();
    assert_eq!(s.ms[2].node.nostr.update_read_by_name(&url, &entry, &parties).await.ok(), Some(false), "lost");
    s.ms[1].node.handler.relay_checks.lock().await.member_wait = Some((1, 1));
    let resent = || {
        use base64::Engine;
        let mine = held_by(&url).into_iter().filter(|e| e.kind.as_u16() == 9100 && e.pubkey.to_bytes() == other);
        let decoded = mine.filter_map(|e| base64::engine::general_purpose::STANDARD.decode(&e.content).ok());
        decoded.filter_map(|b| SignedLedgerUpdate::decode_authentic(&b).ok()).collect::<Vec<_>>()
    };
    for _ in 0..10 {
        s.ms[1].node.fill_relay_gaps().await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if resent().contains(&entry) {
            break;
        }
    }
    let sent = resent();
    println!("ROUNDS the fellow sent {} acts again, the entry among them: {}", sent.len(), sent.contains(&entry));
    assert!(sent.contains(&entry), "after forty arm rounds nobody has the entry to send");
    assert_eq!(s.ms[2].node.nostr.update_read_by_name(&url, &entry, &parties).await.ok(), Some(true), "a judge's read by name gives the entry");
}

/// A chain backend that gives its blocks, empty, and has no answer on an output: a theft goes
/// unreported, and until 2026-12-23 behind a line in the log alone. The vault is unheard: a verdict
/// not reached, in the node's status, for as long as it lasts. And when the backend answers again,
/// the vault is one we know, never saw unspent, and whose blocks were read (empty): it is found
/// confirmed, spent and unread, and its blocks are read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backend_silent_on_our_vaults_leaves_them_unheard_and_the_theft_is_found_after() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    let theft = resigned_as(&s, &tx, |t| t.output.truncate(1));
    s.net.chain.swap(&tx, &theft);
    let w = s.net.node(79).await;
    w.hold(&s.chain);
    *w.node.vault_scanned.lock().unwrap() = Some(h - 5);
    s.net.mine(20, &[&w]);
    let deaf = &s.net.chain.deaf;
    deaf.store(true, std::sync::atomic::Ordering::Relaxed);
    let unheard = |w: &TestNode| -> Vec<(String, u64, String)> {
        (w.node.awaited().into_iter()).filter(|(what, _, _)| what.starts_with("the vault ")).collect()
    };
    let key = super::vault_watch::vault_spend_key(&s.id, &theft);
    for pass in 0..40 {
        w.node.drive_vault_watch().await;
        assert!(!unheard(&w).is_empty(), "pass {pass}: no vault is held as unheard: {:?}", w.node.awaited());
        if w.node.vault_scan_marks.lock().unwrap().readback.is_none() {
            break;
        }
    }
    println!("UNHEARD {:?}", unheard(&w));
    assert!(unheard(&w)[0].2.contains("no answer"), "{:?}", unheard(&w));
    assert!(w.node.vault_scan_marks.lock().unwrap().readback.is_none(), "the first read-back is over");
    assert!(w.node.vault_scanned.lock().unwrap().unwrap() > h, "the theft's block was read, empty");
    assert!(w.node.owed_vault_spends.lock().unwrap().is_empty());
    // it answers again
    deaf.store(false, std::sync::atomic::Ordering::Relaxed);
    for _ in 0..6 {
        s.net.mine(1, &[&w]);
        w.node.drive_vault_watch().await;
    }
    assert!(
        w.node.owed_vault_spends.lock().unwrap().contains_key(&key),
        "the theft is owed once the backend answers: awaited {:?}",
        w.node.awaited()
    );
    assert!(unheard(&w).is_empty(), "and nothing is unheard: {:?}", unheard(&w));
}

/// Behind by hundreds of blocks with every vault unspent, the watch moves to the tip without reading
/// a block: the vaults themselves say nothing in them is ours. Shown on a chain that gives no block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_catch_up_over_unspent_vaults_reads_no_block() {
    let s = Spread::new().await;
    let w = s.net.node(79).await;
    w.hold(&s.chain);
    let start = s.net.chain.tip();
    *w.node.vault_scanned.lock().unwrap() = Some(start);
    s.net.mine(400, &[&w]);
    (s.net.chain.blind).store(true, std::sync::atomic::Ordering::Relaxed);
    w.node.drive_vault_watch().await;
    let scanned = *w.node.vault_scanned.lock().unwrap();
    assert_eq!(
        scanned,
        Some(s.net.chain.tip() - 3),
        "caught up to the grace depth"
    );
    let marks = w.node.vault_scan_marks.lock().unwrap().clone();
    assert!(marks.at.is_some(), "the block it stopped at is marked");
}

/// A reorganisation below the scan height puts a theft where the honest spend was. The watch had read
/// those blocks, and never read them again: it now sees that the block it read is gone, and rereads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_a_reorganisation_puts_below_the_scan_is_found() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, h) = s.confiscate(0).await;
    let w = s.net.node(79).await;
    w.hold(&s.chain);
    *w.node.vault_scanned.lock().unwrap() = Some(h - 1);
    for _ in 0..2 {
        s.net.mine(10, &[&w]);
        w.node.drive_vault_watch().await;
    }
    assert!(w.node.vault_scanned.lock().unwrap().unwrap() > h + 5);
    assert!(
        w.node.owed_vault_spends.lock().unwrap().is_empty(),
        "the confiscation is no theft"
    );
    // the honest spend is reorganised out, and a theft confirms in its place
    let theft = resigned_as(&s, &tx, |t| t.output.truncate(1));
    s.net.chain.forget(tx.compute_txid());
    s.net.chain.reorg(h, Some(theft.clone()));
    s.net.mine(1, &[&w]);
    w.node.drive_vault_watch().await;
    let key = super::vault_watch::vault_spend_key(&s.id, &theft);
    assert!(
        w.node.owed_vault_spends.lock().unwrap().contains_key(&key),
        "the theft the reorganisation confirmed below the scan height is owed"
    );
}

/// The watch's truth is the outpoint (review 2026-12-22): a reorganisation forty blocks deep, deeper than
/// the scan goes back after one, puts a theft of a vault the watch saw unspent below its scan height.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_a_deep_reorganisation_puts_below_the_scan_is_found() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, _) = s.confiscate(0).await;
    // the vault unspent again: the confiscation never happened on this chain
    s.net.chain.forget(tx.compute_txid());
    let w = s.net.node(78).await;
    w.hold(&s.chain);
    *w.node.vault_scanned.lock().unwrap() = Some(s.net.chain.tip() - 4);
    s.net.mine(2, &[&w]);
    w.node.drive_vault_watch().await;
    assert!(
        w.node.vault_scan_marks.lock().unwrap().seen.contains_key(&format!("{}:{}", s.vault.txid, s.vault.vout)),
        "the watch saw the vault unspent"
    );
    s.net.mine(45, &[&w]);
    w.node.drive_vault_watch().await;
    let theft = resigned_as(&s, &tx, |t| t.output.truncate(1));
    s.net.chain.reorg(s.net.chain.tip() - 40, Some(theft.clone()));
    for _ in 0..3 {
        s.net.mine(1, &[&w]);
        w.node.drive_vault_watch().await;
    }
    let key = super::vault_watch::vault_spend_key(&s.id, &theft);
    assert!(
        w.node.owed_vault_spends.lock().unwrap().contains_key(&key),
        "the theft forty blocks below the scan height is owed"
    );
}

/// The reviewer's other cases, by whole nodes (review 2026-12-22): a vault the watch saw unspent is
/// stolen in a block it never reads right. `how`: the chain reorganises to a shorter one and grows
/// again; the backend answers the theft's block empty once; or the watcher learns of the ledger only
/// after its scan passed the theft (it joined late, and never saw the vault unspent).
async fn theft_the_scan_misses(how: &str) {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, _) = s.confiscate(0).await;
    s.net.chain.forget(tx.compute_txid());
    let w = s.net.node(77).await;
    let theft = resigned_as(&s, &tx, |t| t.output.truncate(1));
    if how == "esplora" || how == "wrong" {
        // a backend that scans no block: it names each vault's spender
        s.net.chain.no_scans.store(true, std::sync::atomic::Ordering::Relaxed);
        if how == "wrong" {
            // review 2026-12-22: it names, once, a confirmed transaction that does not spend the vault
            let out = || bitcoin::TxOut { value: bitcoin::Amount::from_sat(5_000), script_pubkey: bitcoin::ScriptBuf::new() };
            let tx = |input: Vec<bitcoin::TxIn>| bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input,
                output: vec![out()],
            };
            let coin = s.net.chain.confirm(tx(Vec::new()));
            let wrong = tx(vec![bitcoin::TxIn { previous_output: bitcoin::OutPoint::new(coin, 0), ..Default::default() }]);
            s.net.chain.confirm(wrong.clone());
            *s.net.chain.wrong_spender.lock().unwrap() = Some((s.vault, wrong));
        }
        w.hold(&s.chain);
        *w.node.vault_scanned.lock().unwrap() = Some(s.net.chain.tip() - 4);
        s.net.mine(2, &[&w]);
        w.node.drive_vault_watch().await;
        s.net.mine(1, &[&w]);
        s.net.chain.confirm(theft.clone());
        s.net.mine(4, &[&w]);
    } else if how == "joined" {
        s.net.chain.confirm(theft.clone());
        s.net.mine(10, &[&w]);
        *w.node.vault_scanned.lock().unwrap() = Some(s.net.chain.tip() - 3);
        w.node.drive_vault_watch().await; // it holds no ledger yet: the scan passes the theft
        w.hold(&s.chain);
    } else {
        w.hold(&s.chain);
        *w.node.vault_scanned.lock().unwrap() = Some(s.net.chain.tip() - 4);
        s.net.mine(2, &[&w]);
        w.node.drive_vault_watch().await;
        let tip = s.net.chain.tip();
        match how {
            "short" => {
                // a chain 6 blocks shorter, forking 40 below the old tip with the theft 35 below it, then
                // longer again (forking within the 30 blocks a reorganisation reads again, the mark caught it)
                s.net.mine(40, &[&w]);
                w.node.drive_vault_watch().await;
                let tip = s.net.chain.tip();
                s.net.chain.shorten(tip - 40, tip - 6);
                s.net.chain.confirm_at(theft.clone(), tip - 35);
                w.node.drive_vault_watch().await;
                s.net.chain.short.store(false, std::sync::atomic::Ordering::Relaxed);
                s.net.mine(10, &[&w]);
            }
            _ => {
                s.net.mine(1, &[&w]);
                s.net.chain.confirm(theft.clone());
                let at = s.net.chain.tip();
                s.net.chain.lies.lock().unwrap().insert(at);
                s.net.mine(4, &[&w]);
            }
        }
    }
    for _ in 0..3 {
        w.node.drive_vault_watch().await;
        s.net.mine(1, &[&w]);
    }
    let key = super::vault_watch::vault_spend_key(&s.id, &theft);
    assert!(w.node.owed_vault_spends.lock().unwrap().contains_key(&key), "{how}: the theft is owed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_on_a_chain_shorter_than_the_scan_is_found() {
    theft_the_scan_misses("short").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_the_backend_answered_empty_once_is_found() {
    theft_the_scan_misses("lie").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_is_found_by_a_member_whose_backend_scans_no_block() {
    theft_the_scan_misses("esplora").await;
}

/// Review 2026-12-22: one cursor served both, and every vault newly learned of lowered it, so an
/// upgraded node read years of blocks back before it judged a theft at the tip. The read-back goes
/// beside the live watch, on its own budget: a theft at the tip is judged within a pass or two.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upgraded_node_judges_a_theft_at_the_tip_while_it_reads_back() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, _) = s.confiscate(0).await;
    s.net.chain.forget(tx.compute_txid());
    let theft = resigned_as(&s, &tx, |t| t.output.truncate(1));
    let w = s.net.node(79).await;
    // an old ledger, its QuorumBegin 600 blocks down, on a node from before the vault was known; a
    // theft at the tip
    s.net.mine(600, &[&w]);
    w.hold(&s.chain);
    s.net.chain.confirm(theft.clone());
    s.net.mine(4, &[&w]);
    *w.node.vault_scan_budget.lock().unwrap() = std::time::Duration::ZERO; // one chunk a pass, each
    *w.node.vault_scanned.lock().unwrap() = Some(s.net.chain.tip() - 8);
    let key = super::vault_watch::vault_spend_key(&s.id, &theft);
    for _ in 0..2 {
        w.node.drive_vault_watch().await;
    }
    assert!(w.node.owed_vault_spends.lock().unwrap().contains_key(&key), "the theft at the tip is owed");
    let back = w.node.vault_scan_marks.lock().unwrap().readback;
    assert!(back.is_some_and(|(n, l)| l - n > 400), "and the read-back from its QuorumBegin goes on: {back:?}");
}

/// The backend names a spender that does not spend the vault: it is no spend of it, and the vault is
/// asked for again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_is_found_when_the_backend_named_a_wrong_spender_once() {
    theft_the_scan_misses("wrong").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_theft_before_the_watcher_learned_of_the_vault_is_found() {
    theft_the_scan_misses("joined").await;
}

/// The drawn winner comes back once the others have armed again: while their window is open (and arms
/// before it claims), while the spend into the second round waits in the mempool, or after it confirmed.
/// A claim pays more than that spend, so made while it waits (a node of ours doesn't, one that missed
/// the spend does) it replaces it, and a miner may have taken either. Whoever's transaction confirms has the money, only that one is the ledger's custodian in anybody's reading, and
/// nobody stands convicted: not the winner that was late, not those who signed the second round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_winner_that_comes_back_late_takes_what_is_still_there() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Back {
        Window,
        Arming,
        Waiting,
        Outbids,
        Outmined,
        After,
    }
    for back in [
        Back::Window,
        Back::Arming,
        Back::Waiting,
        Back::Outbids,
        Back::Outmined,
        Back::After,
    ] {
        let s = Spread::new().await;
        let (w, tx, h) = unclaimed(&s).await;
        let lottery = bitcoin::OutPoint::new(tx.compute_txid(), 0);
        let others: Vec<usize> = (0..3).filter(|i| *i != w).collect();
        s.mine(h + 145 - s.net.chain.tip());
        let pass = |who: Vec<usize>| {
            let s = &s;
            async move {
                for i in who {
                    let r = s.ms[i].node.drive_rearm(&s.id).await;
                    let r = r.map(|p| match p {
                        super::rearm::RearmPass::Progress => "progress",
                        super::rearm::RearmPass::Idle(w)
                        | super::rearm::RearmPass::Quiet(w, _)
                        | super::rearm::RearmPass::NoOutput(w) => w,
                    });
                    println!("{back:?} at {} member {i}: {r:?}", s.net.chain.tip());
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        };
        pass(others.clone()).await;
        let mut waiting = None;
        if !matches!(back, Back::Window | Back::Arming) {
            s.mine(6);
            for _ in 0..20 {
                if s.net.chain.spender(lottery).is_some() {
                    break;
                }
                pass(others.clone()).await;
            }
            let spend = s.net.chain.spender(lottery).expect("the second round");
            assert_eq!(spend.input[0].sequence.0, 144);
            waiting = Some(spend);
        }
        if back == Back::After {
            s.mine(1);
        }
        // it is back: its passes, the one that arms first in `Arming`
        if back == Back::Arming {
            pass(vec![w]).await;
        }
        // it has not seen the spend that waits
        let unseen = matches!(back, Back::Outbids | Back::Outmined);
        if unseen {
            s.net.chain.forget(waiting.as_ref().unwrap().compute_txid());
        }
        for _ in 0..2 {
            s.ms[w].node.auto_lottery_claim_or_yield().await;
            pass(vec![w]).await;
        }
        // one that armed the second round first is in that one, and claims no earlier lottery
        if back == Back::Arming {
            assert!(s.net.chain.spender(lottery).is_none());
            s.mine(6);
            for _ in 0..20 {
                if s.net.chain.spender(lottery).is_some() {
                    break;
                }
                pass(vec![0, 1, 2]).await;
            }
        }
        if unseen {
            let spend = waiting.unwrap();
            let claim = s.net.chain.spender(lottery).expect("its claim");
            s.net.chain.forget(claim.compute_txid());
            s.net.chain.accept(spend.clone());
            s.ms[w].node.wallet.broadcast(&claim).unwrap();
            assert_eq!(
                s.net.chain.spender(lottery),
                Some(claim.clone()),
                "replaced"
            );
            s.ms[others[0]].node.wallet.broadcast(&spend).unwrap_err();
            pass(others.clone()).await;
            assert_eq!(s.net.chain.spender(lottery), Some(claim.clone()));
            if back == Back::Outmined {
                s.net.chain.forget(claim.compute_txid());
                s.net.chain.accept(spend);
            }
        }
        s.mine(1);
        let first = s
            .net
            .chain
            .spender(lottery)
            .expect("claimed or armed again");
        let late_won = first.input[0].sequence.0 != 144;
        println!(
            "{back:?}: {}",
            if late_won {
                "the late winner's claim"
            } else {
                "the second round"
            }
        );
        assert_eq!(late_won, matches!(back, Back::Window | Back::Outbids));
        let mut claim = late_won.then(|| first.clone());
        for _ in 0..40 {
            let over = claim.is_some();
            for i in if over { others.clone() } else { vec![0, 1, 2] } {
                s.ms[i].node.auto_lottery_claim_or_yield().await;
            }
            pass(vec![0, 1, 2]).await;
            s.mine(1);
            if over {
                break;
            }
            claim = s
                .net
                .chain
                .spender(bitcoin::OutPoint::new(first.compute_txid(), 0));
        }
        let claim = claim.expect("somebody has it");
        // custody as anybody reads it, once the claim is deep enough to be settled
        s.mine(10);
        let reader = s.net.node(77).await;
        let ups = reader.node.fetch_settled_updates(&s.id).await;
        // an acquisition binds by the claim that confirmed: one, whatever else was published
        use super::acquire_binding::{acquires_in, judge_own_acquire_on, AcquireVerdict};
        let said = acquires_in(&ups, usize::MAX, None);
        println!("{back:?}: {} acquisitions published", said.len());
        assert_eq!(said.len(), if back == Back::Outmined { 2 } else { 1 });
        let acquired: Vec<_> = (said.iter())
            .filter(|a| {
                let v = a.vault.as_ref().unwrap();
                judge_own_acquire_on(s.net.chain.as_ref(), v, &a.claim).0 == AcquireVerdict::Binds
            })
            .map(|a| (a.claim.author, a.claim.txid))
            .collect();
        assert_eq!(acquired.len(), 1, "{back:?}");
        assert_eq!(acquired[0].1, claim.compute_txid().to_byte_array());
        // in the second round of `Arming` it may win again; in the others' it has no part
        let late = acquired[0].0 == s.ms[w].pk();
        assert!(late == late_won || back == Back::Arming, "{back:?}");
        // beside any arm of its maker's the claim deviates from nothing
        let maker = acquired[0].0;
        let block = FakeChain::hash_at(
            s.net
                .chain
                .confirmed()
                .iter()
                .find(|(t, _)| *t == claim)
                .unwrap()
                .1,
        );
        let mut arms = 0;
        for u in reader.node.fetch_dispute_whole(&s.id).await.unwrap() {
            let op: LedgerOperation = deposits_core::TlvDecode::tlv_decode(&u.message).unwrap();
            if u.operator_id != maker || !matches!(op, LedgerOperation::DisputeArmed { .. }) {
                continue;
            }
            arms += 1;
            let proof = deposits_core::fraud::FraudProof {
                proof_type: deposits_core::fraud::FraudProofType::WinnerCollateralDeviation,
                accused: hex::encode(maker.serialize()),
                ledger_id: s.id.clone(),
                evidence: deposits_core::fraud::FraudEvidence::WinnerCollateralDeviation {
                    winner_armed_update_hex: hex::encode(deposits_core::TlvEncode::tlv_encode(&u)),
                    claim_txid: claim.compute_txid().to_string(),
                    claim_block_hash: block,
                },
            };
            // the step a node takes before this one reads the proof's txid backwards and finds no
            // claim at all (ADVERSARIAL.md): asked of the check itself
            let verdict = deposits_core::fraud::verify_winner_collateral_deviation(
                &proof,
                &claim,
                deposits_core::tapscript_reserves::claim_claimant_commitment(
                    &claim.input[0].witness,
                ),
                s.net
                    .chain
                    .output(claim.input[0].previous_output)
                    .value
                    .to_sat(),
                &crate::chain_backend::ChainOracle(s.net.chain.as_ref()),
            );
            println!(
                "{back:?}: the claim beside arm {}: {verdict:?}",
                u.sequence_number
            );
            let why = verdict.expect_err("no deviation");
            assert!(why.contains("no deviation found") || why.contains("not the one the claim's"));
        }
        let once = matches!(back, Back::Window | Back::Outbids);
        assert_eq!(arms, if once { 1 } else { 2 }, "{back:?}");
        for m in &s.ms {
            assert!(!convicts(&s, &reader, &tx, h, m).await, "{back:?}");
        }
        use nostr_sdk::{Filter, Kind};
        let proofs = Filter::new().kind(Kind::Custom(deposits_nostr::KIND_FRAUD_PROOF));
        let client = reader.node.nostr.client();
        let wait = Some(std::time::Duration::from_secs(5));
        for e in client
            .fetch_events(vec![proofs], wait)
            .await
            .unwrap()
            .iter()
        {
            let v: serde_json::Value = serde_json::from_str(&e.content).unwrap();
            let accused = v["proof"]["accused"].to_string();
            println!(
                "{back:?}: accused {accused} of {}",
                v["proof"]["proof_type"]
            );
            assert!(!s.ms.iter().any(|m| accused.contains(&m.pk().to_string())));
        }
    }
}

/// Our `lottery_rearm_sign` request for the second round of a lottery whose winner went away, with
/// everything it rests on, and the second round's claim (`rearm_request.json`, in both repositories):
/// cl-deposits signs the one and draws, and builds, the other, and its own request of the same state
/// (`rearm_request_cl.json`) is signed here. `WRITE_REARM=<file>` records ours.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rearm_request_vector() {
    if let Ok(file) = std::env::var("WRITE_REARM") {
        return write_rearm(&file).await;
    }
    for text in [
        include_str!("../../tests/vectors/rearm_request.json"),
        include_str!("../../tests/vectors/rearm_request_cl.json"),
    ] {
        let r = Recorded::read(text).await;
        let voter = r.v["voter"].as_u64().unwrap() as usize;
        let m = r.member(voter).await;
        super::test_net::give(&r.net.relay, r.events("events"));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let request: crate::nostr::LedgerRequest = serde_json::from_value(serde_json::json!({
            "action": "lottery_rearm_sign",
            "ledger_id": r.v["ledger"],
            "params": r.v["request"],
        }))
        .unwrap();
        let (ok, result, e) = m.node.process_lottery_rearm_sign_request(&request).await;
        assert!(ok, "{e:?}");
        assert!(result.unwrap().contains("signature"));
    }
}

async fn write_rearm(file: &str) {
    use nostr_sdk::{Filter, Kind, RelayPoolNotification};
    let s = Spread::new().await;
    let (w, tx, h) = unclaimed(&s).await;
    let others: Vec<usize> = (0..3).filter(|i| *i != w).collect();
    s.mine(h + 145 - s.net.chain.tip());
    for i in &others {
        s.ms[*i].node.drive_rearm(&s.id).await.unwrap();
    }
    s.mine(6);
    let ear = s.net.node(78).await;
    let client = ear.node.nostr.client();
    let requests = Filter::new().kind(Kind::Custom(deposits_nostr::KIND_LEDGER_REQUEST));
    client.subscribe(vec![requests], None).await.unwrap();
    let mut heard = client.notifications();
    let events = || async {
        let kinds = [
            deposits_nostr::KIND_CHALLENGE_ANSWER,
            deposits_nostr::KIND_CUSTODY_LOTTERY_REVEAL,
        ];
        let all = Filter::new().kinds(kinds.map(Kind::Custom));
        let wait = Some(std::time::Duration::from_secs(5));
        let got = client.fetch_events(vec![all], wait).await.unwrap();
        let mut got: Vec<_> = got.iter().cloned().collect();
        got.sort_by_key(|e| (e.created_at, e.id));
        serde_json::to_value(got).unwrap()
    };
    let state = || async {
        let ups = ear.node.fetch_settled_updates(&s.id).await;
        let hex = |u| hex::encode(deposits_core::TlvEncode::tlv_encode(u));
        let txs = s.net.chain.confirmed().into_iter().map(|(t, h)| {
            serde_json::json!({"tx": bitcoin::consensus::encode::serialize_hex(&t), "height": h})
        });
        (
            ups.iter().map(hex).collect::<Vec<_>>(),
            txs.collect::<Vec<_>>(),
        )
    };
    let (updates, transactions) = state().await;
    let (height, before) = (s.net.chain.tip(), events().await);
    s.ms[others[0]].node.drive_rearm(&s.id).await.unwrap();
    let request = loop {
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), heard.recv()).await;
        if let RelayPoolNotification::Event { event, .. } = n.unwrap().unwrap() {
            let v: serde_json::Value = serde_json::from_str(&event.content).unwrap_or_default();
            if v.get("unsigned_tx").is_some() && v.get("tier").is_some() {
                break v;
            }
        }
    };
    let lottery = bitcoin::OutPoint::new(tx.compute_txid(), 0);
    let mut claimed = None;
    for _ in 0..30 {
        for i in &others {
            let _ = s.ms[*i].node.drive_rearm(&s.id).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let round2 = s.net.chain.spender(lottery);
        let round2 = round2.map(|t| bitcoin::OutPoint::new(t.compute_txid(), 0));
        claimed = round2.and_then(|o| s.net.chain.spender(o));
        if claimed.is_some() {
            break;
        }
        s.mine(1);
    }
    let claim = claimed.expect("the second round is claimed");
    let (_, second) = state().await;
    let tip = s.net.chain.tip();
    let at = bitcoin::Txid::from_raw_hash(claim.input[0].previous_output.txid.to_raw_hash());
    let spend = s
        .net
        .chain
        .confirmed()
        .into_iter()
        .find(|(t, _)| t.compute_txid() == at);
    let arms = ear.node.fetch_settled_updates(&s.id).await;
    let claimant =
        arms.iter()
            .find_map(|u| match deposits_core::TlvDecode::tlv_decode(&u.message) {
                Ok(LedgerOperation::DisputeArmed {
                    replacement_collateral: Some(c),
                    rearm_round: Some(2),
                    ..
                }) if c.txid == claim.input[1].previous_output.txid.to_byte_array() => {
                    Some(u.operator_id)
                }
                _ => None,
            });
    let claimant = s.ms.iter().position(|m| Some(m.pk()) == claimant).unwrap();
    let keys = s.ms.iter().map(|m| hex::encode(m.kp.secret_bytes()));
    let v = serde_json::json!({
        "note": "A lottery_rearm_sign request a deposits-rust node sent (named_dispute_tests.rs): all three members of a lapsed quorum revealed, the one the draw picked (`gone`) never claimed, the two others armed the second round. `proposer` asks `voter`. Then the second round's spend as it confirmed, what was revealed, and the claim of the one it drew.",
        "ledger": s.id, "height": height, "member_keys": keys.collect::<Vec<_>>(),
        "gone": w, "proposer": others[0], "voter": others[1],
        "transactions": transactions, "updates": updates, "events": before, "request": request,
        "second_round": {
            "height": tip, "spend_height": spend.map(|(_, h)| h), "transactions": second,
            "events": events().await, "claimant": claimant,
            "claim": bitcoin::consensus::encode::serialize_hex(&claim),
        },
    });
    std::fs::write(file, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

/// A node comes back with 200 old disputes, and one whose second round is open: the driver arms that
/// one first, and while it works through the others the node's other tasks go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_node_with_hundreds_of_old_disputes_arms_the_open_round_first() {
    use std::time::{Duration, Instant};
    let s = Spread::new().await;
    let n = &s.ms[0];
    let quorum: Vec<(Keypair, String)> = (s.ms.iter())
        .map(|m| (m.kp, hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id)))
        .collect();
    let mut old = Vec::new();
    for i in 0..200 {
        let c = with_vault(
            &s.net,
            &kp(1),
            &format!("bcrt1qold{i}x{}", s.id),
            &quorum,
            1000,
            RES,
            COL,
        );
        n.hold(&c);
        let id = hex::encode(c.id);
        for u in &c.updates {
            s.publish(n, u).await;
        }
        n.node
            .create_dispute_fork(&id, c.updates.len() as u64 - 1, false)
            .unwrap();
        old.push(id);
    }
    let (w, _, h) = unclaimed(&s).await;
    let me = (0..3).find(|i| *i != w && *i == 0).unwrap_or(0);
    s.mine(h + 145 - s.net.chain.tip());
    if me == w {
        // the winner itself: it would claim, and has not yet
        println!("the node with the old disputes is the winner");
    }
    let node = n.node.clone();
    let start = Instant::now();
    let pass = tokio::spawn(async move {
        node.drive_rearms().await;
        start.elapsed()
    });
    let (mut longest, mut armed) = (Duration::ZERO, None);
    while !pass.is_finished() {
        let t = Instant::now();
        tokio::time::sleep(Duration::from_millis(20)).await;
        longest = longest.max(t.elapsed());
        if armed.is_none() {
            let k = n.node.handler.find_our_fork(&s.id).unwrap();
            let l = n
                .node
                .handler
                .ledgers
                .lock()
                .unwrap()
                .get(&k)
                .cloned()
                .unwrap();
            let history = l.read().unwrap().history.clone();
            if super::rearm::our_round_arm(&history, &n.pk(), 2).is_some() {
                armed = Some(start.elapsed());
            }
        }
    }
    let all = pass.await.unwrap();
    println!("armed after {armed:?}, all in {all:?}, a 20 ms sleep took {longest:?} at most");
    assert!(armed.expect("armed") < all / 10);
    assert!(longest < Duration::from_secs(2));
    // and at the next pass only what can be due is visited
    let start = Instant::now();
    s.mine(1);
    n.node.drive_rearms().await;
    println!("the next pass: {:?}", start.elapsed());
    assert!(start.elapsed() < all / 4);
}

/// A member that entered for the expiry and has no coin to arm with is sent a proof against the operator
/// that starts the dispute at the same update. It can't enter there twice, and says so at once, however
/// often the proof comes: it used to read the whole dispute first, each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_our_unarmed_entry_stands_in_the_way_of_costs_no_read() {
    use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
    let s = Spread::new().await;
    let m = &s.ms[0];
    let coins: Vec<OutPoint> = (s.net.chain.confirmed().iter())
        .flat_map(|(t, _)| {
            let id = t.compute_txid();
            let own = |(i, _): &(usize, &bitcoin::TxOut)| t.output[*i].script_pubkey == m.script();
            let outs: Vec<_> = t.output.iter().enumerate().filter(own).collect();
            outs.into_iter()
                .map(move |(i, _)| OutPoint::new(id, i as u32))
                .collect::<Vec<_>>()
        })
        .collect();
    let mut gone = s.net.chain.confirmed()[0].0.clone();
    for c in coins {
        gone.input[0].previous_output = c;
        gone.output[0].script_pubkey = bitcoin::ScriptBuf::new();
        s.net.chain.confirm(gone.clone());
    }
    let at = m.node.wallet.fetch_block_info().unwrap();
    let dispute = m
        .node
        .auto_arm_for_dispute_with_anchor(&s.id, s.tip, Some((at.1, at.0)));
    dispute.await.expect_err("no coin to arm with");
    let fork = m.node.handler.find_our_fork(&s.id).expect("entered");
    let length = || {
        m.node.handler.ledgers.lock().unwrap()[&fork]
            .read()
            .unwrap()
            .history
            .len()
    };
    let before = length();
    assert_eq!(before as u64, s.tip + 2, "entered, and not armed");
    let of = |n: u8| {
        let mut c = s.chain.clone();
        let join = LedgerOperation::QuorumJoin {
            operator_id: kp(n).public_key(),
            ledger_id: "ab".repeat(32),
            membership_expires: 9000,
        };
        c.push(&kp(1), join, 990, &[]);
        hex::encode(deposits_core::TlvEncode::tlv_encode(
            c.updates.last().unwrap(),
        ))
    };
    let broadcast = FraudBroadcast {
        proof: FraudProof {
            proof_type: FraudProofType::Equivocation,
            accused: hex::encode(kp(1).public_key().serialize()),
            ledger_id: s.id.clone(),
            evidence: FraudEvidence::Equivocation {
                sequence: s.tip + 1,
                update_a_hex: of(50),
                update_b_hex: of(51),
            },
        },
        embedding: None,
        causal_chain: vec![],
    };
    assert_eq!(
        m.node.verify_fraud_broadcast_locally(&broadcast).await,
        Ok(())
    );
    for n in 0..3 {
        // after the first, a read of the relay takes as long as a node waits for one
        if n == 1 {
            super::test_net::stall(&s.net.relay, Some(|_| false), false);
        }
        let t = std::time::Instant::now();
        let sent = crate::nostr::FraudProofEvent {
            event_id: "ab".repeat(32),
            broadcast: broadcast.clone(),
            sender: "ab".repeat(32),
        };
        m.node.handle_fraud_proof(sent).await;
        println!("answered in {:?}", t.elapsed());
        assert!(n == 0 || t.elapsed() < std::time::Duration::from_secs(3));
    }
    super::test_net::stall(&s.net.relay, None, false);
    assert_eq!(length(), before);
}

/// Voters that entered after the proposer refuse until their own entry's window has passed, and say
/// when: the proposer asks again at that height, not two minutes later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposer_asks_again_when_its_voters_said_they_sign() {
    assert_eq!(
        super::dispute::window_closes_named(
            "confiscation tx verification: not yet: the arm window closes at 2031, we are at 2025"
        ),
        Some(2031)
    );
    let s = Spread::new().await;
    s.dispute(0, s.tip).await;
    s.mine(3);
    for i in 1..3 {
        s.dispute(i, s.tip).await;
    }
    // member 0's own window has closed; the others' closes three blocks later
    s.mine(3);
    let start = std::time::Instant::now();
    let mut mined = 0;
    while s.net.chain.spender(s.vault).is_none() && start.elapsed().as_secs() < 60 {
        s.ms[0].node.initiate_confiscations().await;
        s.ms[0].node.collect_confiscation_signatures().await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        if mined < 3 && start.elapsed().as_secs() > 3 * (mined + 1) {
            s.mine(1);
            mined += 1;
        }
    }
    assert!(
        s.net.chain.spender(s.vault).is_some(),
        "confiscated within a minute, at the close the voters named"
    );
}

/// Whose place a spend takes in the line of outcomes: a member of the vault spent is seated on it;
/// a judge that only reads the ledger, and so holds no replica of it, is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_is_seated_on_the_vault_spent_and_a_reader_is_not() {
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.mine(1);
    let (tx, _) = s.confiscate(0).await;
    assert!(s.ms[1].node.seated_on_spent_vault(&s.id, &tx));
    let judge = s.net.node(77).await;
    assert!(!judge.node.seated_on_spent_vault(&s.id, &tx));
    // nor one that holds the ledger and is no member of its quorum
    judge.hold(&s.chain);
    assert!(!judge.node.seated_on_spent_vault(&s.id, &tx));
    // nor on a spend of something else
    let mut other = tx.clone();
    other.input[0].previous_output.vout += 1;
    assert!(!s.ms[1].node.seated_on_spent_vault(&s.id, &other));
}

/// What there is of the third armer's on the relay, in the second a burst fills (`reveals_world`).
#[derive(Clone, Copy, PartialEq, Debug)]
enum Third {
    /// Its reveal under a key that is no party's (as deposits-rust published its own).
    Stray,
    /// Its reveal under its own key.
    Own,
    /// Nothing: it withheld.
    Nothing,
    /// Nothing, and the burst is its own, under its own key.
    OwnHeap,
}

/// The world of cl-deposits' gate hidden-reveal, run to the claim: three members arm and confiscate,
/// two reveal; the relay gives 500 at once and holds 1,200 events of the reveal kind under the
/// ledger's tags in one second, and no node hears a reveal of the third's live. `by_name`: the ledger
/// is under a ruleset that carries `ruleset_reveals_by_name`. Whether the lottery was claimed with
/// the burst on the relay, how many preimages the first member holds, and what it says when it has
/// no answer.
async fn reveals_world(third: Third, by_name: bool) -> (bool, usize, Option<String>) {
    use nostr_sdk::{EventBuilder, Keys, Kind, SecretKey, Tag};
    let s = Spread::new().await;
    if by_name {
        super::lottery_recovery::by_name_for_test().lock().unwrap().insert(s.id.clone());
    }
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    let (tx, h) = s.confiscate(0).await;
    s.mine(3);
    for m in &s.ms[..2] {
        m.node.auto_reveal_on_confiscation().await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let c = &s.ms[2];
    let own = Keys::new(SecretKey::from_slice(&c.kp.secret_bytes()).unwrap());
    let stranger = Keys::generate();
    let second = 4_000_000_000u64;
    let event = |by: &Keys, content: String| {
        EventBuilder::new(Kind::Custom(crate::nostr::KIND_CUSTODY_LOTTERY_REVEAL), content)
            .tag(Tag::parse(["d", &s.id[..16]]).unwrap())
            .tag(Tag::parse(["l", &s.id]).unwrap())
            .custom_created_at(second.into())
            .sign_with_keys(by)
            .unwrap()
    };
    let heaper = if third == Third::OwnHeap { &own } else { &stranger };
    let mut events: Vec<_> = (0..1200).map(|i| event(heaper, format!("{{\"junk\":{i}}}"))).collect();
    if matches!(third, Third::Stray | Third::Own) {
        let pre = c.node.own_lottery_preimage(&s.id).expect("it armed");
        // Behind the burst for good: a relay gives the newest, and of one second the lower ids
        // first, so the reveal's id is made to sort after 600 of the 1,200 (its `timestamp`, which
        // no reader looks at, is varied until it does). Left to chance it is among the 500 the relay
        // gives of 1,201 about two times in five, and the world then shows nothing: it did so twice
        // running on 2026-12-23 (claimed, three preimages in hand, under the exception).
        let mut ids: Vec<_> = events.iter().map(|e| e.id).collect();
        ids.sort_unstable();
        let carrier = Keys::generate();
        let hidden = (0u64..)
            .map(|n| {
                let content = serde_json::json!({
                    "member_pubkey": hex::encode(c.pk().serialize()), "ledger_id": s.id,
                    "preimage_hex": hex::encode(&pre), "signature": hex::encode([0u8; 64]), "event_id": "", "timestamp": n,
                });
                event(if third == Third::Own { &own } else { &carrier }, content.to_string())
            })
            .find(|e| e.id > ids[600])
            .unwrap();
        events.push(hidden);
    }
    super::test_net::give(&s.net.relay, events);
    super::test_net::cap(&s.net.relay, 500);
    // past the reveal deadline
    let lottery = OutPoint::new(tx.compute_txid(), 0);
    s.mine(h + deposits_core::tapscript_reserves::LOTTERY_REVEAL_CSV_BLOCKS + 1 - s.net.chain.tip());
    // (the third acts for itself only where its reveal is under its own key)
    let driven = if third == Third::Own { 3 } else { 2 };
    let mut claimed = false;
    for _ in 0..10 {
        for m in &s.ms[..driven] {
            m.node.auto_lottery_claim_or_yield().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        s.mine(1);
        if s.net.chain.spender(lottery).is_some() {
            claimed = true;
            break;
        }
    }
    let (held, said) = match s.ms[0].node.lottery_context(&s.id).await {
        Ok(ctx) => (ctx.preimages.iter().flatten().count(), None),
        Err(e) => (0, Some(e.to_string())),
    };
    println!("WORLD {third:?} by-name ruleset {by_name}: claimed behind the burst {claimed}; the first member holds {held} preimages; says {said:?}");
    (claimed, held, said)
}

/// A reveal under its armer's own key behind a stranger's second: read by name, claimed, nobody
/// held, under either ruleset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reveal_under_its_armers_own_key_behind_a_burst_is_read_and_the_lottery_claimed() {
    for by_name in [false, true] {
        let (claimed, _, said) = reveals_world(Third::Own, by_name).await;
        assert!(claimed && said.is_none(), "by-name ruleset {by_name}: {said:?}");
    }
}

/// An armer that withheld, behind a stranger's second: under `ruleset_reveals_by_name` its read by
/// name ended, it did not reveal, and the revealers claim past the deadline; under the exception
/// nobody can tell, and the claim is held for as long as the relay keeps the burst.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withheld_reveal_behind_a_burst_holds_nobody_once_reveals_are_by_name() {
    let (claimed, _, said) = reveals_world(Third::Nothing, true).await;
    assert!(claimed, "by name: {said:?}");
    let (claimed, _, said) = reveals_world(Third::Nothing, false).await;
    assert!(!claimed && said.is_some_and(|e| e.contains("not all read")), "the exception: held");
}

/// An armer's own heap under its own key: it did not reveal, at its own loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_armers_own_heap_under_its_own_key_holds_nobody() {
    let (claimed, _, said) = reveals_world(Third::OwnHeap, true).await;
    assert!(claimed, "{said:?}");
}

/// A reveal under a key that is no party's, hidden in a stranger's second: under the exception its
/// armer is unheard and the claim held; under `ruleset_reveals_by_name` it is not read for and the
/// revealers claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reveal_under_no_partys_key_behind_a_burst_is_unheard_only_by_the_exception() {
    let (claimed, _, said) = reveals_world(Third::Stray, false).await;
    assert!(!claimed && said.is_some_and(|e| e.contains("not all read")), "the exception: held");
    let (claimed, _, said) = reveals_world(Third::Stray, true).await;
    assert!(claimed, "by name: {said:?}");
}

/// What `handover_world` saw.
#[derive(Debug)]
struct Handover {
    /// Whether the lacker's own draw, over the two reveals it holds, is its own (it then asks for
    /// subset attestations) or its fellow's (it then asks nobody).
    own_draw: bool,
    lacker_held_at_first: usize,
    claimed_past_the_deadline: bool,
    refused: bool,
    copies_on_the_relay: usize,
    claimed_at_the_end: bool,
    lacker_holds_at_the_end: usize,
    full_leaf: bool,
}

/// Condition 115 (2026-12-23), cl-deposits' gate reveal-handover: three honest members arm,
/// confiscate and reveal. One reveal then is where only its armer and one fellow (the holder) have
/// it: the relay lost it, and the member the draw over all three picks (the lacker) never had it.
/// The lacker cannot claim the full-set leaf, and its claim over the two it holds is refused by the
/// others, who hold all three. `handover`: [`super::lottery_recovery::REVEAL_HANDOVER`] (process
/// wide: these tests take `HANDOVER_SWITCH`). `want_own_draw`: see [`Handover::own_draw`]; `None`
/// when no choice of armer gives that. `x_gone`: the reveal's armer's node is not there afterwards.
async fn handover_world(handover: bool, want_own_draw: bool, x_gone: bool) -> Option<Handover> {
    use deposits_core::tapscript_reserves::{LotteryOutput, LOTTERY_REVEAL_CSV_BLOCKS};
    use std::sync::atomic::Ordering::Relaxed;
    let s = Spread::new().await;
    for i in 0..3 {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    let (tx, h) = s.confiscate(0).await;
    s.mine(3);
    for m in &s.ms {
        m.node.auto_reveal_on_confiscation().await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // every node reads them (and keeps what their armers signed)
    let mut ctx = None;
    for m in &s.ms {
        ctx = Some(m.node.lottery_context(&s.id).await.unwrap());
    }
    let ctx = ctx.unwrap();
    let pres: Vec<Vec<u8>> = ctx.preimages.iter().map(|p| p.clone().expect("all revealed")).collect();
    let node_of = |k: usize| {
        let x = ctx.participants[k].0.x_only_public_key().0;
        s.ms.iter().position(|m| m.pk().x_only_public_key().0 == x).unwrap()
    };
    let w = LotteryOutput::calculate_winner(&pres).unwrap();
    // whose reveal goes missing: one of the two others, such that the lacker's own draw is as wanted
    let x = (0..3).filter(|k| *k != w).find(|x| {
        let idx: Vec<usize> = (0..3).filter(|k| k != x).collect();
        let two: Vec<Vec<u8>> = idx.iter().map(|k| pres[*k].clone()).collect();
        // (the winner's index among all the participants)
        (LotteryOutput::subset_winner(&idx, &two).unwrap() == w) == want_own_draw
    })?;
    let holder = (0..3).find(|k| *k != w && *k != x).unwrap();
    let (lacker, x_node) = (&s.ms[node_of(w)], &s.ms[node_of(x)]);
    let _ = holder;
    // the relay loses it, and the lacker never had it
    let gone = hex::encode(&pres[x]);
    super::test_net::lose(&s.net.relay, |e| e.content.contains(&gone));
    lacker.node.forget_reveal(&s.id, &pres[x]);
    super::lottery_recovery::REVEAL_HANDOVER.store(handover, Relaxed);
    let held = |m: &TestNode| {
        let (node, id) = (m.node.clone(), s.id.clone());
        async move { node.lottery_context(&id).await.map(|c| c.preimages.iter().flatten().count()).unwrap_or(0) }
    };
    let lacker_held_at_first = held(lacker).await;
    let lottery = OutPoint::new(tx.compute_txid(), 0);
    s.mine(h + LOTTERY_REVEAL_CSV_BLOCKS + 1 - s.net.chain.tip());
    let there: Vec<&TestNode> = s.ms.iter().filter(|m| !(x_gone && std::ptr::eq(*m, x_node))).collect();
    let pass = |rounds: usize| {
        let (s, there) = (&s, &there);
        async move {
            for _ in 0..rounds {
                for m in there.iter() {
                    m.node.auto_lottery_claim_or_yield().await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                s.mine(1);
                if s.net.chain.spender(lottery).is_some() {
                    return true;
                }
            }
            false
        }
    };
    let claimed_past_the_deadline = pass(8).await;
    // the relays are looked at: every member's turn has come
    for m in &there {
        m.node.fill_reveals(1_000_000, 0, 0).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let copies_on_the_relay = (super::test_net::held_by(&s.net.relay).iter())
        .filter(|e| e.kind.as_u16() == 9106 && e.content.contains(&gone))
        .filter(|e| e.tags.iter().any(|t| t.as_slice() == ["t", "r9106"]))
        .count();
    let claimed_at_the_end = claimed_past_the_deadline || pass(8).await;
    let out = Handover {
        own_draw: want_own_draw,
        lacker_held_at_first,
        claimed_past_the_deadline,
        refused: false,
        copies_on_the_relay,
        claimed_at_the_end,
        lacker_holds_at_the_end: held(lacker).await,
        // the full-set leaf opens three preimages: its witness is longer than a subset's
        full_leaf: s.net.chain.spender(lottery).is_some_and(|t| t.input[0].witness.len() >= 6),
    };
    super::lottery_recovery::REVEAL_HANDOVER.store(true, Relaxed);
    println!("HANDOVER {handover} x gone {x_gone}: {out:?}");
    Some(out)
}

/// One of these worlds at a time: the switch is the process's.
static HANDOVER_SWITCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn a_handover_world(handover: bool, own_draw: bool, x_gone: bool) -> Handover {
    for _ in 0..8 {
        if let Some(w) = handover_world(handover, own_draw, x_gone).await {
            return w;
        }
    }
    panic!("no draw gave such a world in eight");
}

/// As until 2026-12-23: the lacker holds two of three and round 1 is not claimed, whether it asks
/// for attestations (and is refused) or asks nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reveal_the_drawn_winner_lacks_loses_round_one_when_nobody_passes_it_on() {
    let _one = HANDOVER_SWITCH.lock().await;
    for own in [true, false] {
        let w = a_handover_world(false, own, false).await;
        assert_eq!((w.lacker_held_at_first, w.claimed_at_the_end, w.lacker_holds_at_the_end, w.copies_on_the_relay), (2, false, 2, 0), "{w:?}");
    }
}

/// The lacker's subset is refused by a member that holds the missing reveal: the reveal is handed
/// over with the refusal, and the lottery is claimed over all three, before any relay was looked at.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_subset_brings_the_missing_reveal_and_the_lottery_is_claimed_over_all() {
    let _one = HANDOVER_SWITCH.lock().await;
    let w = a_handover_world(true, true, false).await;
    assert_eq!((w.lacker_held_at_first, w.claimed_past_the_deadline, w.full_leaf), (2, true, true), "{w:?}");
}

/// The lacker asks nobody (its own draw is its fellow's): a relay that does not give the reveal is
/// sent a copy by the fellow that holds it, the armer's node gone; the lacker reads it and claims.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_lacks_a_reveal_is_sent_a_copy_by_a_fellow_that_holds_it() {
    let _one = HANDOVER_SWITCH.lock().await;
    let w = a_handover_world(true, false, true).await;
    assert!(!w.claimed_past_the_deadline, "nobody asks anybody: {w:?}");
    assert!(w.copies_on_the_relay >= 1, "{w:?}");
    assert_eq!((w.claimed_at_the_end, w.lacker_holds_at_the_end, w.full_leaf), (true, 3, true), "{w:?}");
}

/// What `five_world` saw.
#[derive(Debug)]
struct Five {
    /// Whose the draw is over all five, and over the four the lackers hold: "x", "holder", "lacker".
    draw_over_five: &'static str,
    draw_over_four: &'static str,
    voters: usize,
    threshold: usize,
    sent_before: usize,
    claimed: bool,
    /// How many preimages the claim opened (5: the full-set leaf; 4: a subset that omits X).
    opens: Option<usize>,
    held_at_the_end: Vec<usize>,
}

/// Five honest armers, five recovery voters. All reveal; X's reveal is then held by X and one
/// fellow (the holder) only: the relay lost it and three members (the lackers) never had it.
/// `fill_first`: the relays are looked at before the reveal deadline, as a running node does in
/// every relay-gap pass. `holder_gone`: the holder's node is not there after the reveals.
async fn five_world(handover: bool, holder_gone: bool, fill_first: bool) -> Five {
    use deposits_core::tapscript_reserves::{LotteryOutput, LOTTERY_REVEAL_CSV_BLOCKS};
    use std::sync::atomic::Ordering::Relaxed;
    let s = Spread::sized(&[], 5).await;
    for i in 0..5 {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    let (tx, h) = s.confiscate(0).await;
    s.mine(3);
    for m in &s.ms {
        m.node.auto_reveal_on_confiscation().await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut ctx = None;
    for m in &s.ms {
        ctx = Some(m.node.lottery_context(&s.id).await.unwrap());
    }
    let ctx = ctx.unwrap();
    assert_eq!(ctx.participants.len(), 5, "five armed");
    let pres: Vec<Vec<u8>> = ctx.preimages.iter().map(|p| p.clone().expect("all revealed")).collect();
    let node_of = |k: usize| {
        let x = ctx.participants[k].0.x_only_public_key().0;
        s.ms.iter().position(|m| m.pk().x_only_public_key().0 == x).unwrap()
    };
    let (x, holder) = (0usize, 1usize);
    let role = |k: usize| if k == x { "x" } else if k == holder { "holder" } else { "lacker" };
    let four: Vec<usize> = (0..5).filter(|k| *k != x).collect();
    let four_pre: Vec<Vec<u8>> = four.iter().map(|k| pres[*k].clone()).collect();
    let gone = hex::encode(&pres[x]);
    super::test_net::lose(&s.net.relay, |e| e.content.contains(&gone));
    for k in (0..5).filter(|k| *k != x && *k != holder) {
        s.ms[node_of(k)].node.forget_reveal(&s.id, &pres[x]);
    }
    super::lottery_recovery::REVEAL_HANDOVER.store(handover, Relaxed);
    let holder_node = &s.ms[node_of(holder)];
    let there: Vec<&TestNode> = s.ms.iter().filter(|m| !(holder_gone && std::ptr::eq(*m, holder_node))).collect();
    let mut sent_before = 0;
    if fill_first {
        for m in &there {
            sent_before += m.node.fill_reveals(1_000_000, 0, 0).await.len();
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    let lottery = OutPoint::new(tx.compute_txid(), 0);
    s.mine(h + LOTTERY_REVEAL_CSV_BLOCKS + 1 - s.net.chain.tip());
    let mut claimed = false;
    for _ in 0..8 {
        for m in &there {
            m.node.auto_lottery_claim_or_yield().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        s.mine(1);
        if s.net.chain.spender(lottery).is_some() {
            claimed = true;
            break;
        }
    }
    let mut held_at_the_end = Vec::new();
    for m in &s.ms {
        held_at_the_end.push(m.node.lottery_context(&s.id).await.map(|c| c.preimages.iter().flatten().count()).unwrap_or(0));
    }
    // a claim's witness carries each opened preimage: count the stack items that are one
    let opens = s.net.chain.spender(lottery).map(|t| t.input[0].witness.iter().filter(|i| pres.iter().any(|p| p.as_slice() == *i)).count());
    let out = Five {
        draw_over_five: role(LotteryOutput::calculate_winner(&pres).unwrap()),
        draw_over_four: role(LotteryOutput::subset_winner(&four, &four_pre).unwrap()),
        voters: ctx.recovery_voters.len(),
        threshold: ctx.recovery_threshold as usize,
        sent_before,
        claimed,
        opens,
        held_at_the_end,
    };
    super::lottery_recovery::REVEAL_HANDOVER.store(true, Relaxed);
    println!("FIVE handover {handover} holder gone {holder_gone} relays first {fill_first}: {out:?}");
    out
}

/// Condition 115 with five voters, run to see (ADVERSARIAL.md, deposits-rust and cl-deposits): the
/// three that lack X's reveal reach the attestation threshold by themselves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a probe that prints: cargo test five_voters -- --ignored --nocapture"]
async fn five_voters_and_a_reveal_three_of_them_lack() {
    let _one = HANDOVER_SWITCH.lock().await;
    for (handover, holder_gone, first) in
        [(false, false, false), (true, false, false), (true, false, true), (true, true, true), (false, true, false)]
    {
        for _ in 0..3 {
            five_world(handover, holder_gone, first).await;
        }
    }
}

