//! A confiscation over entries that name different sequences, by whole nodes (test_net.rs): the
//! proposer, the voters and every judge read the dispute the proposer's arm manifest names
//! (DEP-03 §Arm manifests). The builder and the voter each took the amount from their own fork
//! once, and nothing ran them.

use super::acquisition_tests::{kp, with_vault};
use super::test_net::{Chain, TestNet, TestNode};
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
        let net = TestNet::new(1010).await;
        let mut ms = Vec::new();
        // of even keys, the only ones a cl-deposits node has (confiscation_proposal.json)
        for seed in 10.. {
            let m = net.node(seed).await;
            if m.pk().serialize()[0] == 2 {
                ms.push(m);
            }
            if ms.len() == 3 {
                break;
            }
        }
        let op = kp(1);
        let own = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
        let quorum: Vec<(Keypair, String)> =
            ms.iter().map(|m| (m.kp, hex::encode(own(m).id))).collect();
        // A ledger of its own each time: what a node published and what it excused are remembered by
        // txid for the whole process, and two equal worlds would answer for each other.
        static WORLDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = WORLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
    /// confirmed.
    pub async fn confiscate(&self, by: usize) -> (Transaction, u32) {
        for _ in 0..60 {
            if self.net.chain.spender(self.vault).is_some() {
                break;
            }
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

    async fn settle(&self) {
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
    async fn drawn(&self, judge: &TestNode, tx: &Transaction, h: u32) -> usize {
        let n = &judge.node;
        let ups = n.fetch_settled_updates(&self.id).await;
        let manifests = n.arm_manifests(&self.id, 1, &ups).await;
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

/// The same member never enters again: its low entry moves nothing and is in no draw. It signs
/// nothing for `dispute_arm_blocks`, the time it would need, and then it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_stays_behind_loses_and_holds_nobody_up_for_good() {
    let s = Spread::new().await;
    for (i, lvs) in [(0, s.low), (1, s.tip), (2, s.tip)] {
        s.dispute(i, lvs).await;
    }
    s.settle().await;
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
    let e = s.ms[2].node.dispute_proposed(&ups, &low).await.unwrap_err();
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
    let manifests = s.ms[2].node.arm_manifests(&s.id, 1, &ups).await;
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
            .unwrap_err();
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
            .unwrap_err();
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
            .unwrap_err();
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
    let e = s.ms[2].node.dispute_proposed(&ups, &two).await.unwrap_err();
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
    let manifests = n.arm_manifests(&s.id, 1, &ups).await;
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
    s.publish(&s.ms[0], late.updates.last().unwrap()).await;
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

/// A proposal of ours with everything it was built from, as cl-deposits votes on it and builds it
/// itself (`confiscation_proposal.json`, in both repositories; WRITE_PROPOSAL=<file> records a new
/// one), and the one a cl-deposits member made of the same state: the other members sign both, and
/// a judge excuses both, also one that knows only the reading before the rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confiscation_proposal_vector() {
    if let Ok(file) = std::env::var("WRITE_PROPOSAL") {
        return write_proposal(&file, false).await;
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
    assert!(!ok && e.as_ref().unwrap().contains("participants"), "{e:?}");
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
        nostr.send_kept_event(old.unwrap()).await.unwrap();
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
            let cache = Default::default();
            let ok = judge.node.judge_with(
                &id,
                enter.ledger_id,
                ups,
                judge.node.wallet.chain_backend(),
                bitcoin::Network::Regtest,
                tx.clone(),
                Some(r.height),
                tx.compute_txid(),
                &cache,
            );
            excused.push(ok.await);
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
        return write_proposal(&file, true).await;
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

async fn write_proposal(file: &str, unproved: bool) {
    use nostr_sdk::{Filter, Kind, RelayPoolNotification};
    let s = Spread::new().await;
    if unproved {
        enter_unproved(&s, 0, s.low).await;
    } else {
        s.dispute(0, s.low).await;
    }
    for i in [1, 2] {
        s.dispute(i, s.tip).await;
    }
    s.settle().await;
    if !unproved {
        s.ms[0].node.auto_rearm_disputes().await;
    }
    s.settle().await;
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
    let note = if unproved {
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
