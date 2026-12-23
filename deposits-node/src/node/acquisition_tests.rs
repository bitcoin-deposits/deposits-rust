//! DEP-06 §Phase 4 "The acquirer's rotation" over whole nodes (test_net.rs): the winner, the
//! members and the strangers each answer through their request handlers.

use super::acquisition_rules::VaultSpec;
use super::test_net::{ops, Chain, TestNet, TestNode};
use super::*;
use crate::chain_backend::ChainBackend as _;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Keypair;
use bitcoin::{OutPoint, ScriptBuf, Txid};
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};

#[path = "residue_tests.rs"]
mod residue_tests;
#[path = "swept_migration_tests.rs"]
pub(super) mod swept_migration_tests;

const RES: u64 = 20_000_000_000;
const COL: u64 = 30_000_000_000;

/// `kp`'s consent to a seat in `c`'s next quorum under `by`.
pub(super) fn add(
    c: &Chain,
    by: &Keypair,
    kp: &Keypair,
    lid: &str,
    until: Option<u32>,
) -> LedgerOperation {
    use bitcoin::secp256k1::{Message, Secp256k1};
    use deposits_core::types::{
        quorum_member_response_digest, QuorumMemberResponse, QUORUM_MEMBER_RESPONSE_VERSION,
    };
    use deposits_core::TlvEncode;
    let blob = QuorumMemberResponse {
        response_version: QUORUM_MEMBER_RESPONSE_VERSION,
        member_pubkey: kp.public_key(),
        operator_pubkey: by.public_key(),
        operator_ledger_id: hex::encode(c.id),
        chosen_ruleset: deposits_core::ruleset::CURRENT.into(),
        supported_rulesets: deposits_core::ruleset::all_supported_names()
            .iter()
            .map(|s| s.to_string())
            .collect(),
        member_ledger_id: lid.into(),
        min_fee_bps: None,
        min_fee_fixed: None,
        max_fee_period: None,
        membership_until: until,
        dispute_response_blocks: None,
        dispute_arm_blocks: None,
        service_response_blocks: None,
        max_transfer_timeout_blocks: None,
        max_descriptor_bytes: None,
        compensation_bps: None,
        compensation_deposit_id: None,
        compensation_frequency_blocks: None,
    }
    .tlv_encode();
    let sig = Secp256k1::new()
        .sign_schnorr_no_aux_rand(
            &Message::from_digest(quorum_member_response_digest(&blob)),
            kp,
        )
        .serialize();
    LedgerOperation::QuorumAddMember {
        quorum_member: kp.public_key(),
        quorum_member_signature: [0; 64],
        member_ledger_id: lid.into(),
        min_fee_bps: None,
        min_fee_fixed: None,
        max_fee_period: None,
        membership_until: until,
        dispute_response_blocks: None,
        dispute_arm_blocks: None,
        service_response_blocks: None,
        max_transfer_timeout_blocks: None,
        max_descriptor_bytes: None,
        compensation_bps: None,
        compensation_deposit_id: None,
        compensation_frequency_blocks: None,
        min_collateral_bps: None,
        dormancy_blocks: None,
        dormancy_notice_blocks: None,
        member_response: Some(blob),
        member_signature: Some(sig),
    }
}

pub(super) fn begin(
    reserves_id: String,
    vault: OutPoint,
    spec: &VaultSpec,
    refs: Vec<QuorumMemberRef>,
    amount: u64,
    collateral: u64,
) -> LedgerOperation {
    LedgerOperation::QuorumBegin {
        exit_cutoff_height: None,
        exit_outputs: Vec::new(),
        splice_in_outpoint: None,
        splice_in_amount: None,
        reference_feerate: None,
        dormancy_outputs: Vec::new(),
        migration_manifest: Vec::new(),
        migration_receiver: None,
        migration_vout: None,
        consumed_notice: None,
        rotation_rungs: vec![],
        max_op_expiry_blocks: None,
        reserves_id,
        spending_txid: *vault.txid.as_ref(),
        new_outpoint_txid: *vault.txid.as_ref(),
        new_outpoint_vout: vault.vout,
        amount,
        quorum_expiry: spec.quorum_expiry,
        ledger_hash: spec.hash().unwrap(),
        quorum_members: refs,
        collateral_amount: collateral,
        protocol_version: Some(spec.protocol_version.clone()),
    }
}

pub(crate) fn kp(seed: u8) -> Keypair {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[seed; 32]).unwrap(),
    )
}

/// A chain of `by`'s with a funded vault of `members`, until `expiry`.
pub(crate) fn with_vault(
    net: &TestNet,
    by: &Keypair,
    name: &str,
    members: &[(Keypair, String)],
    expiry: u32,
    amount: u64,
    collateral: u64,
) -> Chain {
    let mut c = Chain::open(by, name, amount, collateral);
    for (m, lid) in members {
        let op = add(&c, by, m, lid, None);
        c.push(by, op, 20, &[]);
    }
    let spec = VaultSpec {
        members: members
            .iter()
            .map(|(m, _)| m.public_key().to_string())
            .collect(),
        quorum_expiry: expiry,
        ledger_hash: hex::encode(c.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let out = spec
        .output(&by.public_key(), bitcoin::Network::Regtest)
        .unwrap();
    let vault = net
        .chain
        .fund(out.script_pubkey(), (amount + collateral) / 1000);
    let refs = members
        .iter()
        .map(|(m, l)| QuorumMemberRef::new(m.public_key(), l.clone()))
        .collect();
    let op = begin(
        out.address.to_string(),
        vault,
        &spec,
        refs,
        amount,
        collateral,
    );
    let signers: Vec<&Keypair> = members.iter().map(|(m, _)| m).collect();
    c.push(by, op, 21, &signers);
    c
}

/// The confiscation of `vault` and of `also`, `sats` in a lottery's output, confirmed.
fn confiscated(net: &TestNet, vault: OutPoint, also: &[OutPoint], sats: u64) -> OutPoint {
    let mut tx = spend_of(
        vault,
        bitcoin::Witness::new(),
        kp(97).x_only_public_key().0,
        sats,
    );
    for o in also {
        let mut i = tx.input[0].clone();
        i.previous_output = *o;
        tx.input.push(i);
    }
    OutPoint::new(net.chain.confirm(tx), 0)
}

fn spend_of(
    from: OutPoint,
    witness: bitcoin::Witness,
    to: bitcoin::secp256k1::XOnlyPublicKey,
    sats: u64,
) -> bitcoin::Transaction {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: from,
            witness,
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..Default::default()
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(sats),
            script_pubkey: ScriptBuf::new_p2tr(&secp, to, None),
        }],
    }
}

/// `by`'s claim of `lottery` as its sole participant, paying `to`, confirmed: its output 0.
fn claimed(net: &TestNet, lottery: OutPoint, by: &Keypair, to: ScriptBuf, sats: u64) -> OutPoint {
    claimed_keeping(net, lottery, by, to, sats, 0)
}

/// The same, `kept` sats of the lottery going to an address of its own beside it.
fn claimed_keeping(
    net: &TestNet,
    lottery: OutPoint,
    by: &Keypair,
    to: ScriptBuf,
    sats: u64,
    kept: u64,
) -> OutPoint {
    let key = by.x_only_public_key().0;
    let leaf = bitcoin::script::Builder::new()
        .push_x_only_key(&key)
        .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
        .into_script();
    let witness = bitcoin::Witness::from_slice(&[&[7; 64][..], leaf.as_bytes(), &[0xc0; 33][..]]);
    let mut tx = spend_of(lottery, witness, key, sats);
    tx.output[0].script_pubkey = to;
    if kept > 0 {
        tx.output.push(
            spend_of(lottery, bitcoin::Witness::new(), key, kept)
                .output
                .remove(0),
        );
    }
    OutPoint::new(net.chain.confirm(tx), 0)
}

/// A ledger whose operator's quorum lapsed, disputed and won by `w`, nothing more: its members
/// `ms` and the winner each run a node and hold the chain the winner acquired.
struct World {
    net: TestNet,
    id: String,
    claim: OutPoint,
    chain: Chain,
    w: TestNode,
    ms: Vec<TestNode>,
    outs: Vec<TestNode>,
}

impl World {
    /// `members` former members beside the winner; `owed` msats to one depositor; `sats` in the
    /// claim's output.
    async fn new(members: u8, owed: u64, sats: u64) -> World {
        Self::with(members, owed, sats, Vec::new()).await
    }

    /// The same, the winner having recorded `alone` on it since its acquire.
    async fn with(members: u8, owed: u64, sats: u64, alone: Vec<LedgerOperation>) -> World {
        Self::owing(members, owed, sats, &[], |_| alone).await
    }

    /// The same, its deposed operator having left `residue` uncredited, each a payment of so many
    /// sats to a deposit of the key of that seed, proven and recorded by the winner before it
    /// armed; `alone` is made of their proofs.
    async fn owing(
        members: u8,
        owed: u64,
        sats: u64,
        residue: &[(u8, u64)],
        alone: impl FnOnce(&[deposits_core::fraud::FraudProof]) -> Vec<LedgerOperation>,
    ) -> World {
        Self::after(members, owed, sats, residue, |_, _, _, _| Vec::new(), alone).await
    }

    /// The same after what `before` has the deposed operator record with its quorum, whose outputs
    /// it returns the confiscation swept too.
    async fn after(
        members: u8,
        owed: u64,
        sats: u64,
        residue: &[(u8, u64)],
        before: impl FnOnce(&TestNet, &mut Chain, &Keypair, &[&Keypair]) -> Vec<OutPoint>,
        alone: impl FnOnce(&[deposits_core::fraud::FraudProof]) -> Vec<LedgerOperation>,
    ) -> World {
        Self::keeping(members, owed, sats, 0, residue, before, alone).await
    }

    /// The same, the winner's claim having kept `kept` sats of the lottery for itself.
    async fn keeping(
        members: u8,
        owed: u64,
        sats: u64,
        kept: u64,
        residue: &[(u8, u64)],
        before: impl FnOnce(&TestNet, &mut Chain, &Keypair, &[&Keypair]) -> Vec<OutPoint>,
        alone: impl FnOnce(&[deposits_core::fraud::FraudProof]) -> Vec<LedgerOperation>,
    ) -> World {
        let net = TestNet::new(2000).await;
        let w = net.node(2).await;
        let mut ms = Vec::new();
        for i in 0..members {
            ms.push(net.node(10 + i).await);
        }
        let op = kp(1);
        let own = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
        let mut quorum = vec![(w.kp, hex::encode(own(&w).id))];
        quorum.extend(ms.iter().map(|m| (m.kp, hex::encode(own(m).id))));
        let mut c = with_vault(&net, &op, "bcrt1qopen", &quorum, 1000, RES, COL);
        let signers: Vec<&Keypair> = quorum.iter().map(|(k, _)| k).collect();
        let descriptor = format!("pk({})", kp(99).public_key());
        let deposit_id = deposits_core::compute_deposit_id(&descriptor);
        c.push(
            &op,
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
            300,
            &signers,
        );
        let paid = net.chain.fund_at(40, offered().script_pubkey(), OFFERED);
        c.push(
            &op,
            LedgerOperation::OnchainCredit {
                txid: paid.txid.to_byte_array(),
                vout: 0,
                deposit_id,
                amount: owed,
                funding_address: "bcrt1qfund".into(),
                commitment: None,
            },
            // well after block 40, where `offer_proof`'s payments confirm
            301,
            &signers,
        );
        let swept = before(&net, &mut c, &op, &signers);
        let lvs = c.updates.len() as u64 - 1;
        let proofs: Vec<_> = residue
            .iter()
            .map(|(to, sats)| {
                let paid = net.chain.fund_at(40, offered().script_pubkey(), *sats);
                offer_proof_of(&c, &op, &ms[0].kp, *paid.txid.as_ref(), lvs, *to, *sats)
            })
            .collect();
        let lottery = confiscated(
            &net,
            OutPoint::new(c_vault(&c), 0),
            &swept,
            sats + kept + 500,
        );
        let claim = claimed_keeping(&net, lottery, &w.kp, w.script(), sats, kept);
        let mut steps = vec![
            (
                LedgerOperation::DisputeEnter {
                    last_valid_sequence: lvs,
                    reason: "quorum_expired".into(),
                    anchor_block_hash: None,
                    anchor_block_height: None,
                    fraud_proof_hash: None,
                    fraud_proof: None,
                },
                1800,
            ),
            // A row the winner's dispute fork carried: no consent, and it must be unstaged.
            (add(&c, &w.kp, &kp(98), &"ab".repeat(32), None), 1801),
            (
                LedgerOperation::DisputeArmed {
                    armed_block: 1802,
                    commitment_hash: [1; 20],
                    target_reserves: "t".into(),
                    replacement_collateral: None,
                    rearm_round: None,
                },
                1802,
            ),
            (
                LedgerOperation::DisputeAcquire {
                    new_custodian: w.pk(),
                    claim_txid: *claim.txid.as_ref(),
                    new_reserves_address: "bcrt1qclaim".into(),
                    confiscation_txid: Some(*lottery.txid.as_ref()),
                },
                1990,
            ),
        ];
        for p in proofs.iter().rev() {
            let record = LedgerOperation::ObligationRecord {
                source_notice_update: None,
                source_qb_update: None,
                uncredited_proof: Some(serde_json::to_vec(p).unwrap()),
            };
            steps.insert(1, (record, 1800));
        }
        for (op, h) in steps {
            c.push(&w.kp, op, h, &[]);
        }
        for op in alone(&proofs) {
            c.push(&w.kp, op, 1995, &[]);
        }
        let mut all = vec![w];
        all.append(&mut ms);
        for t in &mut all {
            t.hold(&own(t));
            t.hold(&c);
            t.start().await;
        }
        let w = all.remove(0);
        let world = World {
            id: hex::encode(c.id),
            net,
            claim,
            chain: c,
            w,
            ms: all,
            outs: Vec::new(),
        };
        for u in &world.chain.updates {
            world.publish(&world.w, u).await;
        }
        world
    }

    async fn publish(&self, by: &TestNode, u: &deposits_core::SignedLedgerUpdate) {
        by.node
            .nostr
            .broadcast_ledger_update_at(u, None)
            .await
            .unwrap();
    }

    /// An operator of other ledgers the winner knows of, with `stake` msats of collateral in one
    /// of them, advertised.
    async fn stranger(&mut self, seed: u8, stake: u64) -> usize {
        let mut t = self.net.node(seed).await;
        let own = Chain::open(&t.kp, "bcrt1qown", 0, 0);
        t.hold(&own);
        self.w.hold(&own);
        t.start().await;
        if stake > 0 {
            let quorum: Vec<_> = (100..103).map(|s| (kp(s), "cd".repeat(32))).collect();
            let c = with_vault(&self.net, &t.kp, "bcrt1qstake", &quorum, 9000, 0, stake);
            for u in &c.updates {
                self.publish(&t, u).await;
            }
            let mut ad = crate::nostr::LedgerAdvertisement::new(
                hex::encode(c.id),
                t.pk().to_string(),
                String::new(),
                "regtest".into(),
            );
            ad.operator_name = Some("stranger".into());
            t.node
                .nostr
                .publish_ledger_advertisement(&ad)
                .await
                .unwrap();
        }
        self.outs.push(t);
        self.outs.len() - 1
    }

    /// An operator the winner knows from an advertisement alone, and that never answers: no node
    /// runs for it. With `stake` msats of collateral in the ledger advertised, on chain.
    async fn lead(&self, seed: u8, stake: u64) -> PublicKey {
        let k = kp(seed);
        let mut id = hex::encode([seed; 32]);
        if stake > 0 {
            let quorum: Vec<_> = (100..103).map(|s| (kp(s), "cd".repeat(32))).collect();
            let c = with_vault(&self.net, &k, "bcrt1qlead", &quorum, 9000, 0, stake);
            for u in &c.updates {
                self.publish(&self.w, u).await;
            }
            id = hex::encode(c.id);
        }
        let ad = crate::nostr::LedgerAdvertisement::new(
            id,
            k.public_key().to_string(),
            String::new(),
            "regtest".into(),
        );
        self.w
            .node
            .nostr
            .publish_ledger_advertisement(&ad)
            .await
            .unwrap();
        k.public_key()
    }

    fn asked(&self) -> std::collections::HashSet<PublicKey> {
        let all = self.w.node.acquisition_asked.lock().unwrap();
        all.get(&self.id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect()
    }

    fn everyone(&self) -> Vec<&TestNode> {
        std::iter::once(&self.w)
            .chain(&self.ms)
            .chain(&self.outs)
            .collect()
    }

    fn mine(&self, n: u32) {
        self.net.mine(n, &self.everyone());
    }

    async fn pass(&self) -> Result<(), Error> {
        self.w.node.rotate_acquired_ledger(&self.id).await
    }

    /// Drive passes, a block apart, until the `QuorumBegin` stands; the last error otherwise.
    async fn settle(&self, passes: usize) -> Result<LedgerOperation, String> {
        let mut last = "nothing recorded".to_string();
        for _ in 0..passes {
            if let Err(e) = self.pass().await {
                last = e.to_string();
                tracing::warn!("acquisition pass: {last}");
            }
            if let Some(qb) = self.recorded() {
                return Ok(qb);
            }
            self.mine(1);
        }
        Err(last)
    }

    /// The acquirer's `QuorumBegin`, once recorded.
    fn recorded(&self) -> Option<LedgerOperation> {
        // By sequence, and from the log: a node holds the newest updates only.
        let held = self.w.ledger(&self.id).history;
        let mut all = self.w.node.handler.complete_history(&self.id, held);
        all.retain(|u| u.sequence_number >= self.chain.updates.len() as u64);
        ops(&all)
            .into_iter()
            .find(|o| matches!(o, LedgerOperation::QuorumBegin { .. }))
    }

    fn vault_of(&self, qb: &LedgerOperation) -> (OutPoint, u64, u64, Vec<PublicKey>) {
        let LedgerOperation::QuorumBegin {
            new_outpoint_txid,
            amount,
            collateral_amount,
            quorum_members,
            ..
        } = qb
        else {
            panic!("not a QuorumBegin")
        };
        (
            OutPoint::new(Txid::from_byte_array(*new_outpoint_txid), 0),
            *amount,
            *collateral_amount,
            quorum_members.iter().map(|m| m.pubkey).collect(),
        )
    }

    fn claim_spent(&self) -> bool {
        self.net.chain.spender(self.claim).is_some()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_winner_seats_its_old_quorum_over_the_whole_claim() {
    let mut w = World::new(4, 2_000_000_000, 49_000_000).await;
    w.stranger(50, 40_000_000_000).await;
    let qb = w.settle(6).await.unwrap();
    let (vault, reserves, collateral, members) = w.vault_of(&qb);
    let former: Vec<_> = w.ms.iter().map(|m| m.pk()).collect();
    assert_eq!(members.len(), 3);
    assert!(
        members.iter().all(|m| former.contains(m)),
        "four former members seat three and need no stranger"
    );
    assert_eq!(
        w.net.chain.spender(w.claim).map(|t| t.compute_txid()),
        Some(vault.txid)
    );
    assert_eq!(reserves + collateral, (49_000_000 - 250) * 1000);
    assert!(!w
        .w
        .ledger(&w.id)
        .state
        .quorum_members
        .iter()
        .any(|m| m.pubkey == kp(98).public_key()));
}

/// A winner that claims with less than it should (DEP-06 type 7, which nothing proves) got a quorum all
/// the same: of 49,000,000 sats in the lottery, where the ledger's cover was 60%, it kept 46,490,000, and its
/// members cosigned a vault with a cover of 20%. They hold the first vault to what the claim should have
/// paid now. A winner that is short makes it up with a coin of its own, and is seated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_short_of_the_lottery_gets_no_quorum_until_its_winner_makes_it_up() {
    use super::acquisition_rules::least_vault_sats;
    let (owed, all) = (2_000_000_000u64, 49_000_000u64);
    let claimed = least_vault_sats(owed, 2000) + 10_000;
    for made_up in [false, true] {
        let none = |_: &TestNet, _: &mut Chain, _: &Keypair, _: &[&Keypair]| Vec::new();
        let w = World::keeping(4, owed, claimed, all - claimed, &[], none, |_| Vec::new()).await;
        if made_up {
            w.net.chain.fund(w.w.script(), all);
            w.mine(1);
        }
        let got = w.settle(6).await;
        println!("claims {claimed} of {all}, adds a coin {made_up}: {got:?}");
        assert_eq!(got.is_ok(), made_up);
        if let Ok(qb) = got {
            let (_, reserves, collateral, _) = w.vault_of(&qb);
            assert!(reserves >= owed);
            assert!((reserves + collateral) / 1000 >= all - all / 50);
            assert!(collateral * 100 / (reserves + collateral) >= 59);
        } else {
            assert!(
                !w.claim_spent(),
                "nothing is moved that could not be recorded"
            );
        }
    }
}

/// The same where the winner's own node checks nothing: no member cosigns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_cosign_no_vault_short_of_what_the_claim_should_have_paid() {
    let (owed, all, claimed) = (2_000_000_000, 49_000_000u64, 10_000_000);
    let none = |_: &TestNet, _: &mut Chain, _: &Keypair, _: &[&Keypair]| Vec::new();
    let w = World::keeping(4, owed, claimed, all - claimed, &[], none, |_| Vec::new()).await;
    w.net.chain.fund(w.w.script(), all);
    w.mine(1);
    w.pass().await.unwrap();
    let plan = w.w.node.load_acquisition(&w.id).unwrap();
    let honest: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(&plan.txs[0]).unwrap()).unwrap();
    assert!(honest.output[0].value.to_sat() >= all - all / 50);
    // instead of it, the claim alone
    w.net.chain.evict(honest.compute_txid());
    let key = w.w.kp.x_only_public_key().0;
    let mut short = spend_of(w.claim, bitcoin::Witness::new(), key, claimed - 1000);
    short.output[0].script_pubkey = honest.output[0].script_pubkey.clone();
    let at = OutPoint::new(w.net.chain.confirm(short), 0);
    w.mine(1);
    in_step(&w).await;
    let e = cosign_refusal(&w, &drafted(&w, at, claimed - 1000))
        .await
        .unwrap();
    assert!(e.contains("declared pledge come to"), "{e}");
}

/// And a claim exactly as declared buys no more: its output is the winner's key alone, which spends it
/// where it likes. No vault can follow the claim then (`members_cosign_only_the_claims_own_vault_whole`),
/// so the ledger has none, and the depositors nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_winner_that_spends_its_claim_elsewhere_leaves_the_ledger_without_a_vault() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    let key = w.w.kp.x_only_public_key().0;
    w.net
        .chain
        .confirm(spend_of(w.claim, bitcoin::Witness::new(), key, 48_999_000));
    w.mine(1);
    assert!(w.settle(4).await.is_err());
    assert!(w.recorded().is_none() && w.claim_spent());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_fill_only_what_the_old_quorum_leaves_short_of_three() {
    let mut w = World::new(2, 2_000_000_000, 49_000_000).await;
    for s in 50..54 {
        w.stranger(s, 40_000_000_000).await;
    }
    let qb = w.settle(6).await.unwrap();
    let (_, _, _, members) = w.vault_of(&qb);
    let strange = |ms: &[PublicKey]| {
        ms.iter()
            .filter(|m| w.outs.iter().any(|o| o.pk() == **m))
            .count()
    };
    assert_eq!((members.len(), strange(&members)), (3, 1));
}

/// An operator signs, for ledgers that do not exist, `QuorumBegin`s of its real vault that call its
/// depositors' reserves its own collateral: each id added the whole vault to its stake (found
/// 2026-12-17). Only the ledger's own chain says what a vault holds, and it counts once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stake_is_what_the_ledgers_own_chain_declares() {
    let w = World::new(2, 2_000_000_000, 49_000_000).await;
    let k = kp(60);
    let quorum: Vec<_> = (100..103).map(|s| (kp(s), "cd".repeat(32))).collect();
    let (reserves, stake) = (4_000_000_000, 4_000_000_000);
    let real = with_vault(&w.net, &k, "bcrt1qreal", &quorum, 9000, reserves, stake);
    let advertise = |id: [u8; 32]| {
        crate::nostr::LedgerAdvertisement::new(
            hex::encode(id),
            k.public_key().to_string(),
            String::new(),
            "regtest".into(),
        )
    };
    let nostr = &w.w.node.nostr;
    let begin = real.updates.iter().rev().find_map(|u| {
        let op = LedgerOperation::tlv_decode(&u.message).ok()?;
        matches!(op, LedgerOperation::QuorumBegin { .. }).then_some(op)
    });
    for seed in 1..4 {
        let mut op = begin.clone().unwrap();
        if let LedgerOperation::QuorumBegin {
            amount,
            collateral_amount,
            ..
        } = &mut op
        {
            (*amount, *collateral_amount) = (0, reserves + stake);
        }
        let mut made_up = Chain::open(&k, "bcrt1qno", 0, 0);
        made_up.id = [seed; 32];
        made_up.push(&k, op, 1000, &[]);
        w.publish(&w.w, made_up.updates.last().unwrap()).await;
        let ad = advertise(made_up.id);
        nostr.publish_ledger_advertisement(&ad).await.unwrap();
    }
    let proven = deposits_core::chain::verified_ledger(&real.updates, &hex::encode(real.id));
    let proven = proven.unwrap().history;
    assert_eq!(proven.len(), real.updates.len());
    let pk = k.public_key();
    let counted = || w.w.node.operator_collateral(&pk, "");
    assert_eq!(counted().await, 0, "no such ledgers");
    for u in &real.updates {
        w.publish(&w.w, u).await;
    }
    let ad = advertise(real.id);
    nostr.publish_ledger_advertisement(&ad).await.unwrap();
    assert_eq!(counted().await, stake, "what its own chain declares");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_without_collateral_on_chain_or_without_a_former_member_are_not_seated() {
    let mut w = World::new(2, 2_000_000_000, 49_000_000).await;
    w.stranger(50, 0).await;
    w.stranger(51, 1_000_000_000).await; // a third of the claim is 16.3e9
    let e = w.settle(2).await.unwrap_err();
    assert!(e.contains("msat of collateral"), "{e}");
    assert!(
        !w.claim_spent(),
        "nothing is spent for a quorum that cannot be seated"
    );
    assert_eq!(
        w.w.node.operator_collateral(&w.outs[1].pk(), "").await,
        1_000_000_000
    );
    w.stranger(52, 20_000_000_000).await;
    w.settle(6).await.unwrap();

    // Nobody of the old quorum answers: however many strangers do, nobody is seated.
    let mut w = World::new(2, 2_000_000_000, 49_000_000).await;
    for s in 50..54 {
        w.stranger(s, 40_000_000_000).await;
    }
    w.ms.clear();
    w.w.node
        .acquisition_asked
        .lock()
        .unwrap()
        .insert(w.id.clone(), Default::default());
    let e = tokio::time::timeout(std::time::Duration::from_secs(90), w.pass())
        .await
        .unwrap()
        .unwrap_err()
        .to_string();
    assert!(e.contains("strangers alone would control the vault"), "{e}");
    assert!(!w.claim_spent());
}

/// regtest 1216-smoke2, quorum-freeze-outsider: the relays advertised 568 operators, nearly all
/// long stopped, and the winner never asked the live one whose ledger it held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn among_many_advertised_strangers_those_whose_ledger_we_hold_come_first() {
    // Forty that only an advertisement names, none with collateral: eight a pass, none twice.
    let w = World::new(2, 2_000_000_000, 49_000_000).await;
    let mut leads = Vec::new();
    for s in 120..160 {
        leads.push(w.lead(s, 0).await);
    }
    for pass in 1..=5 {
        let e = w.pass().await.unwrap_err().to_string();
        assert!(e.contains("msat of collateral"), "{e}");
        let seen = leads.iter().filter(|l| w.asked().contains(l)).count();
        assert_eq!(seen, 8 * pass, "after pass {pass}");
    }

    // One whose ledger the winner holds, among them: asked in the first pass, and seated.
    let mut w = World::new(2, 2_000_000_000, 49_000_000).await;
    for s in 120..160 {
        w.lead(s, 0).await;
    }
    let good = w.stranger(50, 40_000_000_000).await;
    let good = w.outs[good].pk();
    let _ = w.pass().await;
    assert!(w.asked().contains(&good), "not asked in the first pass");
    let qb = w.settle(6).await.unwrap();
    assert!(w.vault_of(&qb).3.contains(&good));
}

/// Strangers that have the collateral and never answer are asked together with the one that does:
/// a pass waits out one consent (60 s), not one after another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_that_never_answer_do_not_take_the_pass() {
    let mut w = World::new(2, 2_000_000_000, 49_000_000).await;
    let good = w.stranger(50, 40_000_000_000).await;
    let good = w.outs[good].pk();
    for s in 120..123 {
        w.lead(s, 40_000_000_000).await;
    }
    // every one of the four is in this pass, whatever the order
    let t0 = std::time::Instant::now();
    let _ = w.pass().await;
    let took = t0.elapsed().as_secs();
    assert!(w.asked().len() >= 4, "{:?}", w.asked().len());
    // and it ends when the one seat is filled, not when the silent ones time out (60 s each;
    // regtest 1216-smoke4: a pass with its seats filled waited the whole timeout)
    assert!(took < 30, "the pass took {took} s");
    let staged = w.w.node.ledger_state(&w.id).unwrap().next_quorum_members;
    assert!(
        staged.iter().any(|m| m.pubkey == good),
        "the one that answered is not staged"
    );
}

/// A claim that cannot spare the fee: 20% collateral, everything else owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_coin_of_ours_pays_what_the_claim_cannot_spare() {
    let w = World::new(4, RES, 25_000_000).await;
    let e = w.settle(2).await.unwrap_err();
    assert!(e.contains("a coin of ours must pay the rest"), "{e}");
    assert!(
        !w.claim_spent(),
        "nothing is spent into a vault that could not be recorded"
    );
    let coin = w.net.chain.fund(w.w.script(), 5_000);
    let qb = w.settle(6).await.unwrap();
    let (vault, reserves, collateral, _) = w.vault_of(&qb);
    // the least vault for it: what it owes and the slack are 80% of it, the floor 20%
    assert_eq!(reserves + collateral, 25_001_250_000);
    assert!(
        reserves >= RES + super::promise_policy::repeat_credit_slack_msat()
            && collateral * 5 >= reserves + collateral
    );
    assert_eq!(
        w.net.chain.spender(coin).map(|t| t.compute_txid()),
        Some(vault.txid)
    );
    // The slack is wanted, not owed: a coin that pays the fee and not the slack settles it all the
    // same.
    let w = World::new(4, RES, 25_000_000).await;
    w.net.chain.fund(w.w.script(), 1_000);
    let qb = w.settle(6).await.unwrap();
    let (_, reserves, _, _) = w.vault_of(&qb);
    assert!(
        (RES..RES + super::promise_policy::repeat_credit_slack_msat()).contains(&reserves),
        "{reserves}"
    );
    // Short of the least vault, the coin brings that too.
    let w = World::new(4, RES, 24_990_000).await;
    w.net.chain.fund(w.w.script(), 12_000);
    let qb = w.settle(6).await.unwrap();
    let (_, reserves, _, _) = w.vault_of(&qb);
    assert!(reserves >= RES, "{reserves}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bumps_stop_where_the_vault_could_no_longer_be_recorded() {
    let w = World::new(4, RES, 25_001_000).await;
    for _ in 0..12 {
        w.pass().await.unwrap();
        w.net.chain.skip(7);
        for t in w.everyone() {
            t.node.wallet.fetch_block_info().unwrap();
        }
    }
    let plan = w.w.node.load_acquisition(&w.id).unwrap();
    assert!(plan.txs.len() > 1 && plan.fee <= 1_000, "{plan:?}");
    w.mine(1);
    w.settle(4).await.unwrap();
}

/// The seats changed between the funding and the QuorumBegin: the planned ones are restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_planned_members_are_restored() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    w.pass().await.unwrap();
    let seats = w.w.ledger(&w.id).state.next_quorum_members;
    w.w.node.unstage(&w.id, &seats[0].pubkey).await.unwrap();
    let out =
        w.ms.iter()
            .find(|m| !seats.iter().any(|s| s.pubkey == m.pk()));
    let out = out.unwrap();
    let own = hex::encode(Chain::open(&out.kp, "bcrt1qown", 0, 0).id);
    w.w.node
        .ask_consents(&w.id, &[(out.pk(), own)], 2000)
        .await
        .unwrap();
    w.mine(1);
    let qb = w.settle(3).await.unwrap();
    let set = |v: Vec<PublicKey>| v.into_iter().collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        set(w.vault_of(&qb).3),
        set(seats.iter().map(|m| m.pubkey).collect())
    );
}

/// A former member that was not seated still holds the ledger and answers its cosign requests: its
/// signature is valid and must not be collected, or the whole QuorumBegin is refused with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_outside_the_quorum_is_not_counted_among_its_cosigners() {
    let mut w = World::new(4, 2_000_000_000, 49_000_000).await;
    w.pass().await.unwrap();
    w.mine(1);
    in_step(&w).await;
    let seats = w.w.ledger(&w.id).state.next_quorum_members;
    w.ms.retain(|m| !seats.iter().any(|s| s.pubkey == m.pk()));
    assert_eq!(w.ms.len(), 1);
    assert!(w.pass().await.is_err());
    assert_eq!(w.w.node.cosign_rounds.lock().unwrap().collected(), vec![0]);
}

/// DEP-20 §8: the depositors' dormancy terms go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dormancy_terms_are_carried() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    {
        let l = w.w.node.handler.ledgers.lock().unwrap()[&w.id].clone();
        let mut l = l.write().unwrap();
        l.state.dormancy_blocks = 40_000;
        l.state.dormancy_notice_blocks = 3_000;
    }
    w.settle(4).await.unwrap();
    let s = w.w.ledger(&w.id).state;
    assert_eq!(
        (s.dormancy_blocks, s.dormancy_notice_blocks),
        (40_000, 3_000)
    );
}

pub(crate) fn request(
    action: &str,
    ledger_id: &str,
    params: serde_json::Value,
) -> crate::nostr::LedgerRequest {
    crate::nostr::LedgerRequest {
        action: action.into(),
        ledger_id: ledger_id.into(),
        params,
        event_id: String::new(),
        sender: String::new(),
        timestamp: 0,
        gift_wrap_sender: None,
        subkey_account: None,
        subkey_attestation: None,
        addressee: None,
    }
}

/// A refusal from a member, whichever member it is, or `None` when one signs.
async fn cosign_refusal(w: &World, op: &LedgerOperation) -> Option<String> {
    let mut f = w.w.ledger(&w.id);
    let m = &w.ms[0];
    let mut c = Chain {
        updates: std::mem::take(&mut f.history),
        ..w.chain.clone()
    };
    c.push(&w.w.kp, op.clone(), w.net.chain.tip(), &[]);
    let u = c.updates.last().unwrap();
    let params = serde_json::json!({
        "sequence_number": u.sequence_number,
        "cosign_data_hex": hex::encode(u.cosign_data()),
        "content_hash_hex": hex::encode(u.content_hash),
        "message_type": u.message_type,
    });
    let mut req = request("cosign_update", &w.id, params);
    req.sender = w.w.kp.x_only_public_key().0.to_string();
    let (ok, _, e) = m.node.process_cosign_request(&req).await;
    (!ok).then(|| e.unwrap_or_default())
}

/// Until every replica is at the winner's tip.
async fn in_step(w: &World) {
    for n in 1..=500 {
        let l = w.w.ledger(&w.id);
        let tip = l.hash();
        if w.ms.iter().all(|m| m.ledger(&w.id).hash() == tip) {
            return;
        }
        // No main loop runs here to fill a gap: catch up as a member asked to cosign does.
        if n % 50 == 0 {
            for m in w.ms.iter().filter(|m| m.ledger(&w.id).hash() != tip) {
                let _ = m
                    .node
                    .cosign_catch_up_from_relay(&w.id, l.state.sequence + 1)
                    .await;
                // That spans a few updates only: one lost before a burst is the main loop's.
                let _ = m.node.reimport_joined_ledger(&w.id).await;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the members did not catch up");
}

/// What a QuorumBegin over the staged members says of a vault at `vault`, with the parts a
/// dishonest winner would change.
fn drafted(w: &World, vault: OutPoint, sats: u64) -> LedgerOperation {
    let plan = w.w.node.load_acquisition(&w.id).unwrap();
    let out = plan
        .vault
        .output(&w.w.pk(), bitcoin::Network::Regtest)
        .unwrap();
    let s = w.w.ledger(&w.id).state;
    let refs = s
        .next_quorum_members
        .iter()
        .map(|m| QuorumMemberRef::new(m.pubkey, m.ledger_id.clone()))
        .collect();
    let msats = sats * 1000;
    let c = msats / 5 * 2;
    begin(
        out.address.to_string(),
        vault,
        &plan.vault,
        refs,
        msats - c,
        c,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_cosign_only_the_claims_own_vault_whole() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    w.pass().await.unwrap();
    w.mine(1);
    in_step(&w).await;
    let plan = w.w.node.load_acquisition(&w.id).unwrap();
    let spend: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(&plan.txs[0]).unwrap()).unwrap();
    let (vault, sats) = (
        OutPoint::new(spend.compute_txid(), 0),
        spend.output[0].value.to_sat(),
    );
    let honest = drafted(&w, vault, sats);
    assert_eq!(cosign_refusal(&w, &honest).await, None);

    // A ledger longer than memory, from its DisputeAcquire on: the member reads no whole log to
    // sign (55 to 65 s of one of 2.4 GB, for a custodian that waits 30).
    {
        let l = w.ms[0].node.handler.ledgers.lock().unwrap()[&w.id].clone();
        let mut l = l.write().unwrap();
        let acquire = deposits_core::vault_spend::DISPUTE_ACQUIRE;
        let at = |u: &deposits_core::SignedLedgerUpdate| {
            deposits_core::vault_spend::op_is(&u.message, acquire)
        };
        let cut = l.history.iter().rposition(at).unwrap();
        assert!(cut > 0);
        l.drop_history(cut);
    }
    let reads = &w.ms[0].node.handler.whole_reads;
    let before = reads.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(cosign_refusal(&w, &honest).await, None);
    assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), before);

    let change = |f: &dyn Fn(&mut LedgerOperation)| {
        let mut op = honest.clone();
        f(&mut op);
        op
    };
    let own = bitcoin::Address::from_script(&w.w.script(), bitcoin::Network::Regtest)
        .unwrap()
        .to_string();
    // The claim itself, or any coin of the winner's, named as the vault.
    let mine = change(&|op| {
        if let LedgerOperation::QuorumBegin {
            reserves_id,
            new_outpoint_txid,
            amount,
            collateral_amount,
            ..
        } = op
        {
            *reserves_id = own.clone();
            *new_outpoint_txid = *w.claim.txid.as_ref();
            (*amount, *collateral_amount) = (29_000_000_000, 20_000_000_000);
        }
    });
    let e = cosign_refusal(&w, &mine).await.unwrap();
    assert!(e.contains("is not the vault of the quorum"), "{e}");
    // The right address, an outpoint that does not pay it.
    let e = cosign_refusal(&w, &drafted(&w, w.claim, 49_000_000))
        .await
        .unwrap();
    assert!(e.contains("does not pay its vault"), "{e}");
    // The right script, funded by another coin while the claim stays with the winner.
    let other = w
        .net
        .chain
        .fund(spend.output[0].script_pubkey.clone(), sats);
    let e = cosign_refusal(&w, &drafted(&w, other, sats)).await.unwrap();
    assert!(e.contains("not funded by output 0 of the claim"), "{e}");
    // Reserves below what is owed, the rest called collateral.
    let short = change(&|op| {
        if let LedgerOperation::QuorumBegin {
            amount,
            collateral_amount,
            ..
        } = op
        {
            *collateral_amount += *amount - 1_999_999_999;
            *amount = 1_999_999_999;
        }
    });
    let e = cosign_refusal(&w, &short).await.unwrap();
    // The general rule (DEP-05 §Obligation Limits, judged at every QuorumBegin) refuses it
    // before the acquisition's own check is reached; either is this refusal.
    assert!(
        e.contains("InsufficientReserves { reserves: 1999999999, obligations: 2000000000 }")
            || e.contains("below the 2000000000 msat"),
        "{e}"
    );
    // Unknown to our chain view: not now, whichever transaction it is.
    for t in [vault.txid, w.claim.txid] {
        w.net.chain.hidden.lock().unwrap().insert(t);
        let e = cosign_refusal(&w, &honest).await.unwrap();
        assert!(e.contains("not yet"), "{e}");
        w.net.chain.hidden.lock().unwrap().clear();
    }
    assert_eq!(cosign_refusal(&w, &honest).await, None);
}

/// Half the claim sent home, half into the vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_do_not_cosign_a_vault_short_of_the_claim_or_value_moved_alone() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    w.pass().await.unwrap();
    in_step(&w).await;
    let plan = w.w.node.load_acquisition(&w.id).unwrap();
    let mut spend: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(&plan.txs[0]).unwrap()).unwrap();
    spend.output[0].value = bitcoin::Amount::from_sat(24_000_000);
    spend.output.push(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(24_000_000),
        script_pubkey: w.w.script(),
    });
    let id =
        w.w.node
            .wallet
            .chain_backend()
            .broadcast_tx(&spend)
            .unwrap();
    w.mine(1);
    let e = cosign_refusal(&w, &drafted(&w, OutPoint::new(id, 0), 24_000_000))
        .await
        .unwrap();
    assert!(e.contains("less than the claim output"), "{e}");

    let op = LedgerOperation::OnchainCredit {
        txid: [0xfa; 32],
        vout: 0,
        deposit_id: deposits_core::compute_deposit_id(&format!("pk({})", kp(99).public_key())),
        amount: 5_000_000_000,
        funding_address: "bcrt1qfund".into(),
        commitment: None,
    };
    let w = World::with(4, 2_000_000_000, 49_000_000, vec![op]).await;
    w.pass().await.unwrap();
    w.mine(1);
    in_step(&w).await;
    let plan = w.w.node.load_acquisition(&w.id).unwrap();
    let spend: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(&plan.txs[0]).unwrap()).unwrap();
    let op = drafted(
        &w,
        OutPoint::new(spend.compute_txid(), 0),
        spend.output[0].value.to_sat(),
    );
    let e = cosign_refusal(&w, &op).await.unwrap();
    assert!(e.contains("with no quorum to cosign it"), "{e}");
}

/// A vault funded for a quorum that lapsed before its QuorumBegin was recorded is moved through
/// its own tiers into the next quorum's: by its members at once, or by the winner alone once a
/// later tier is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lapsed_vault_moves_through_its_tiers_into_the_next_quorums() {
    for wait in [1, 4033] {
        let w = World::new(4, 2_000_000_000, 49_000_000).await;
        w.pass().await.unwrap();
        w.mine(1);
        let first = w.w.node.load_acquisition(&w.id).unwrap();
        let lapsed = OutPoint::new(w.net.chain.spender(w.claim).unwrap().compute_txid(), 0);
        w.mine(first.vault.quorum_expiry + wait - w.net.chain.tip());
        let qb = w.settle(8).await.unwrap();
        let (vault, reserves, collateral, _) = w.vault_of(&qb);
        let spend = w.net.chain.spender(lapsed).unwrap();
        assert_eq!(spend.compute_txid(), vault.txid);
        let sigs = spend.input[0]
            .witness
            .iter()
            .filter(|e| e.len() == 64)
            .count();
        assert_eq!(sigs, if wait == 1 { 3 } else { 1 });
        assert!(reserves + collateral > 48_990_000_000);
        let LedgerOperation::QuorumBegin { quorum_expiry, .. } = qb else {
            unreachable!()
        };
        assert!(quorum_expiry > w.net.chain.tip());
    }
}

/// Its first quorum seated, the custodian rotates as any operator does: into the same members' next
/// vault. Returns that `QuorumBegin`, every replica at the tip.
async fn rotates_again(w: &World) -> LedgerOperation {
    let first = w.settle(6).await.unwrap();
    w.mine(3);
    in_step(w).await;
    rotated(w).await.unwrap();
    in_step(w).await;
    let history = w.w.ledger(&w.id).history;
    let qb = ops(&history)
        .into_iter()
        .rfind(|o| matches!(o, LedgerOperation::QuorumBegin { .. }))
        .unwrap();
    assert_ne!(w.vault_of(&qb).0, w.vault_of(&first).0);
    assert_eq!(
        w.net
            .chain
            .spender(w.vault_of(&first).0)
            .map(|t| t.compute_txid()),
        Some(w.vault_of(&qb).0.txid),
        "the first vault went whole into the second"
    );
    qb
}

/// One ordinary rotation of the winner's, into the same members' next vault.
async fn rotated(w: &World) -> Result<(), String> {
    let seated: Vec<_> =
        w.w.ledger(&w.id)
            .state
            .quorum_members
            .iter()
            .map(|m| (m.pubkey, m.ledger_id.clone()))
            .collect();
    let node = w.w.node.clone();
    node.ask_consents(&w.id, &seated, w.net.chain.tip())
        .await
        .unwrap();
    let id = w.id.clone();
    let rotation = tokio::spawn(async move {
        node.rotate_reserves_to_quorum(&id, None, None, None, None)
            .await
    });
    for _ in 0..600 {
        if rotation.is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        w.mine(1);
    }
    let done = rotation.await.unwrap();
    done.map(|_| ()).map_err(|e| e.to_string())
}

/// The rungs of a custodian's ordinary rotation, and the vault they pay, are rebuilt by every
/// cosigner under the operator in force: the custodian, not the key the ledger was opened by.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custodian_rotates_again_like_any_operator() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    let qb = rotates_again(&w).await;
    let net = bitcoin::Network::Regtest;
    let script = super::acquisition_rules::declared_vault_script(&qb, &w.w.pk(), net).unwrap();
    let vault = w.vault_of(&qb).0;
    let tx = w.net.chain.get_tx(&vault.txid).unwrap().unwrap();
    assert_eq!(tx.output[0].script_pubkey, script);
    for t in w.everyone() {
        let l = t.ledger(&w.id);
        assert_eq!(l.state.operator_key, w.w.pk());
        assert_eq!(
            super::vault_watch::current_vault(&l.history).map(|v| v.0),
            Some(vault)
        );
    }
}

/// The custodian cheats after its second rotation: every member of its quorum disputes it over its
/// latest vault and they confiscate that; nothing of the dispute it won the ledger by is in the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custodian_that_rotated_again_and_cheats_is_confiscated() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    let qb = rotates_again(&w).await;
    cheats_and_is_confiscated(&w, &qb).await;
}

/// The custodian signs two updates of one sequence; its members dispute it and confiscate the vault
/// of `qb`: that confiscation, once any judge has rebuilt it with all three armed.
async fn cheats_and_is_confiscated(w: &World, qb: &LedgerOperation) -> bitcoin::Transaction {
    let held = w.w.ledger(&w.id);
    let seated = w.vault_of(qb).3;
    let members: Vec<&TestNode> = w.ms.iter().filter(|m| seated.contains(&m.pk())).collect();
    for m in &members {
        let key = m.pk().x_only_public_key().0;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        w.net.chain.fund(m.script(), 60_000_000);
        w.net
            .chain
            .fund(ScriptBuf::new_p2tr(&secp, key, None), 60_000_000);
    }
    let fork_point = held.state.sequence;
    for n in [1u8, 2] {
        let mut c = Chain {
            updates: held.history.clone(),
            ..w.chain.clone()
        };
        let credit = LedgerOperation::OnchainCredit {
            txid: [n; 32],
            vout: 0,
            deposit_id: deposits_core::compute_deposit_id(&format!("pk({})", kp(99).public_key())),
            amount: 1_000_000,
            funding_address: "bcrt1qfund".into(),
            commitment: None,
        };
        c.push(&w.w.kp, credit, w.net.chain.tip(), &[]);
        w.publish(&w.w, c.updates.last().unwrap()).await;
        // The second once everyone holds the first: what they compare it with.
        for _ in 0..500 {
            if w.ms
                .iter()
                .all(|m| m.ledger(&w.id).state.sequence > fork_point)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    let vault = w.vault_of(qb).0;
    for m in &members {
        let key = crate::handler::DepositsHandler::fork_tracking_key(&w.id, fork_point, &m.pk());
        let mut seen = None;
        for _ in 0..200 {
            let fork = m.node.handler.ledgers.lock().unwrap().get(&key).cloned();
            seen = fork.map(|f| f.read().unwrap().clone());
            let armed = |l: &deposits_core::ledger::Ledger| {
                l.state.dispute_state == deposits_core::types::DisputeState::Armed
            };
            if seen.as_ref().is_some_and(armed) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let mut fork = seen.unwrap_or_else(|| {
            panic!(
                "no dispute of {fork_point}: {:?}",
                m.node
                    .handler
                    .ledgers
                    .lock()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>()
            )
        });
        // Whole: a node holds the newest updates only.
        fork.history = m.node.handler.complete_history(&w.id, fork.history);
        let own = super::armers::own_dispute(&fork.history, &m.pk());
        assert_eq!(
            fork.state.dispute_state,
            deposits_core::types::DisputeState::Armed
        );
        assert!(matches!(
            ops(own)[0],
            LedgerOperation::DisputeEnter { last_valid_sequence, ref reason, .. }
                if last_valid_sequence == fork_point && reason != "quorum_expired"
        ));
        let scope = deposits_core::rotation_order::dispute_scope(&fork.history);
        assert_eq!(
            deposits_core::rotation_order::vault_at_fork(&scope),
            Some(vault)
        );
        assert_eq!(
            m.node.dispute_vault_spent(&w.id, fork_point).await,
            Some(false)
        );
    }
    // Its quorum confiscates that vault.
    for _ in 0..60 {
        if w.net.chain.spender(vault).is_some() {
            break;
        }
        for m in &members {
            m.node.initiate_confiscations().await;
            m.node.collect_confiscation_signatures().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        w.mine(1);
    }
    let tx = w
        .net
        .chain
        .spender(vault)
        .expect("the members confiscate it");
    // As any judge rebuilds it, from the relays and its own view of the proofs: all three armed.
    let m = members[0];
    let ups = m.node.fetch_settled_updates(&w.id).await;
    let grounds = m
        .node
        .grounds_verdicts(&deposits_core::rotation_order::dispute_scope(&ups))
        .await;
    let chain = m.node.wallet.chain_backend();
    let at = chain.get_tx_block_height(&tx.compute_txid()).unwrap();
    let net = bitcoin::Network::Regtest;
    let arms = super::confiscation_rebuild::rebuild_arm_set(
        &*chain,
        &w.chain.id,
        &ups,
        net,
        &tx,
        at,
        &grounds,
    );
    assert_eq!(arms.map(|a| a.len()), Ok(3));
    tx
}

/// A loser of the lottery that names the winner's claim (and pays a vault out of it, as it could
/// had the winner's claim paid its address), or a spend that only looks like a claim of its own:
/// a member that holds its chain, as a build that did not judge the acquire left it, signs neither
/// its `QuorumBegin` nor the move of a vault it calls lapsed. From the relays it follows the winner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_loser_gets_no_signature_for_a_vault_of_its_own() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    let (thief, ms) = w.ms.split_first().unwrap();
    let own_id = |t: &TestNode| hex::encode(Chain::open(&t.kp, "bcrt1qown", 0, 0).id);
    let stray = w.net.chain.fund(thief.script(), 49_000_500);
    let like_a_claim = claimed(&w.net, stray, &thief.kp, thief.script(), 49_000_000);
    let lvs = w
        .chain
        .ops()
        .iter()
        .position(|o| matches!(o, LedgerOperation::DisputeEnter { .. }))
        .unwrap();
    for m in ms {
        let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
        let join = LedgerOperation::QuorumJoin {
            operator_id: w.chain.opener,
            ledger_id: w.id.clone(),
            membership_expires: 9000,
        };
        own.push(&m.kp, join, 1999, &[]);
        m.hold(&own);
    }
    for (claim, why) in [
        (w.claim, "others-claim"),
        (like_a_claim, "not-this-lottery"),
    ] {
        let mut c = w.chain.clone();
        let theirs = c.updates.split_off(lvs);
        // Its own dispute, in the winner's words.
        for op in ops(&theirs) {
            let op = match op {
                LedgerOperation::DisputeAcquire {
                    new_reserves_address,
                    confiscation_txid,
                    ..
                } => LedgerOperation::DisputeAcquire {
                    new_custodian: thief.pk(),
                    claim_txid: *claim.txid.as_ref(),
                    new_reserves_address,
                    confiscation_txid,
                },
                LedgerOperation::QuorumAddMember { .. } => continue,
                op => op,
            };
            let at = if matches!(op, LedgerOperation::DisputeAcquire { .. }) {
                1990
            } else {
                1802
            };
            c.push(&thief.kp, op, at, &[]);
        }
        for m in ms {
            let op = add(&c, &thief.kp, &m.kp, &own_id(m), Some(9000));
            c.push(&thief.kp, op, 1995, &[]);
        }
        let spec = VaultSpec {
            members: ms.iter().map(|m| m.pk().to_string()).collect(),
            quorum_expiry: 5000,
            ledger_hash: hex::encode(c.tip()),
            protocol_version: deposits_core::ruleset::CURRENT.into(),
        };
        let out = spec.output(&thief.pk(), bitcoin::Network::Regtest).unwrap();
        let mut tx = spend_of(
            claim,
            bitcoin::Witness::new(),
            thief.pk().x_only_public_key().0,
            48_999_700,
        );
        tx.output[0].script_pubkey = out.script_pubkey();
        let vault = OutPoint::new(w.net.chain.confirm(tx.clone()), 0);
        let refs = ms
            .iter()
            .map(|m| QuorumMemberRef::new(m.pk(), own_id(m)))
            .collect();
        let address = out.address.to_string();
        let qb = begin(address, vault, &spec, refs, 29_399_820_000, 19_599_880_000);
        let mut d = c.clone();
        d.push(&thief.kp, qb, w.net.chain.tip(), &[]);
        let u = d.updates.last().unwrap();
        let params = serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
        });
        tx.input[0].previous_output = vault;
        let move_ = serde_json::json!({
            "unsigned_tx": bitcoin::consensus::encode::serialize_hex(&tx),
            "tier_index": 0,
            "vault": spec,
            "next_vault": spec,
        });
        for m in ms {
            m.hold(&c);
            let mut req = request("cosign_update", &w.id, params.clone());
            req.sender = thief.kp.x_only_public_key().0.to_string();
            let (ok, _, e) = m.node.process_cosign_request(&req).await;
            let e = e.unwrap_or_default();
            assert!(!ok && e.contains("does not bind") && e.contains(why), "{e}");
            let req = request("acquisition_sign", &w.id, move_.clone());
            let (ok, _, e) = m.node.process_acquisition_sign_request(&req).await;
            let e = e.unwrap_or_default();
            assert!(!ok && e.contains("does not bind") && e.contains(why), "{e}");
        }
        for u in &c.updates[lvs..] {
            w.publish(thief, u).await;
        }
        for m in ms {
            m.node.reimport_joined_ledger(&w.id).await.unwrap();
            assert_eq!(m.ledger(&w.id).state.operator_key, w.w.pk(), "{why}");
        }
    }
}

/// What ends a member's walk back over the relay: the winner's branch, whole. Not a loser's that
/// names the winner's claim or a spend of its own, though anyone can sign and publish one, and not
/// the two together while the winner's is in part on the page to come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_winners_branch_ends_a_walk() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    let (thief, ms) = w.ms.split_first().unwrap();
    let stray = w.net.chain.fund(thief.script(), 49_000_500);
    let like_a_claim = claimed(&w.net, stray, &thief.kp, thief.script(), 49_000_000);
    let enters = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    let lvs = w.chain.ops().iter().position(enters).unwrap();
    // a member that holds the deposed operator's chain and nothing of the dispute
    let mut deposed = w.chain.clone();
    let theirs = deposed.updates.split_off(lvs);
    let acquire = ops(&theirs)
        .iter()
        .position(|o| matches!(o, LedgerOperation::DisputeAcquire { .. }))
        .unwrap();
    let winners = &theirs[..=acquire];
    let m = &ms[0];
    m.hold(&deposed);
    assert_eq!(m.ledger(&w.id).state.operator_key, w.chain.opener);
    let ends = |us: &[deposits_core::SignedLedgerUpdate]| {
        m.node.walk_reached_winner(&w.id, &w.chain.opener, us)
    };
    let branch = |by: &TestNode, custodian, claim: OutPoint| {
        let mut c = deposed.clone();
        for op in ops(winners) {
            let op = match op {
                LedgerOperation::DisputeAcquire {
                    new_reserves_address,
                    confiscation_txid,
                    ..
                } => LedgerOperation::DisputeAcquire {
                    new_custodian: custodian,
                    claim_txid: *claim.txid.as_ref(),
                    new_reserves_address,
                    confiscation_txid,
                },
                op => op,
            };
            c.push(&by.kp, op, 1990, &[]);
        }
        c.updates.split_off(lvs)
    };
    let strangers = [
        branch(thief, thief.pk(), w.claim),
        branch(thief, w.w.pk(), w.claim),
        branch(thief, thief.pk(), like_a_claim),
    ];
    for s in &strangers {
        assert!(!ends(s));
        // the winner's acquire with it, its own branch not whole yet
        let both: Vec<_> = s.iter().chain(&winners[1..]).cloned().collect();
        assert!(
            !ends(&both),
            "a stranger's branch stands in for the winner's"
        );
    }
    assert!(!ends(&winners[1..]));
    assert!(ends(winners));
    let all: Vec<_> = strangers.iter().flatten().chain(winners).cloned().collect();
    assert!(ends(&all), "nor do they keep the walk going");
}

/// A member that holds the update the dispute forks off with other cosignatures than the winner
/// does (regtest 0588521b; signet's lost rotations) follows the winner all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_holding_another_variant_of_the_fork_point_follows_the_winner() {
    let mut w = World::new(4, 2_000_000_000, 49_000_000).await;
    let enters = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    let lvs = w.chain.ops().iter().position(enters).unwrap();
    let mut deposed = w.chain.clone();
    let winners = deposed.updates.split_off(lvs);
    let theirs = deposed.updates.pop().unwrap();
    let signers: Vec<_> = w.ms.iter().take(3).map(|m| m.kp).collect();
    let op = ops(std::slice::from_ref(&theirs)).remove(0);
    let with: Vec<&Keypair> = signers.iter().collect();
    deposed.push(&kp(1), op, theirs.block_height, &with);
    let ours = deposed.updates.last().unwrap();
    assert_eq!(ours.cosign_data(), theirs.cosign_data());
    assert_ne!(ours.chain_hash(), theirs.chain_hash());
    let m = w.ms.pop().unwrap();
    m.hold(&deposed);
    let ends = |us: &[deposits_core::SignedLedgerUpdate]| {
        m.node.walk_reached_winner(&w.id, &w.chain.opener, us)
    };
    assert!(
        !ends(&winners),
        "the variant it stands on is on the next page"
    );
    let mut page = winners.clone();
    page.push(theirs.clone());
    assert!(ends(&page));
    // another update of the operator's at that sequence is no variant of ours
    let mut other = page.clone();
    other.last_mut().unwrap().block_height += 1;
    assert!(!ends(&other));
    for u in w.chain.updates[..lvs].iter().chain(&winners) {
        w.publish(&w.w, u).await;
    }
    for _ in 0..20 {
        let _ = m.node.reimport_joined_ledger(&w.id).await;
        if m.ledger(&w.id).state.operator_key == w.w.pk() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let l = m.ledger(&w.id);
    assert_eq!(l.state.operator_key, w.w.pk());
    // now as the winner's chain has it
    assert_eq!(l.history[lvs - 1].chain_hash(), theirs.chain_hash());
}

/// A relay that returns the ledger's beginning (republished late) and its newest updates, and
/// nothing between, is not taken for the ledger: a replica is never cut to that beginning, in memory
/// or on disk (signet's F, ref6: 722 081 updates became 12 423).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_is_never_cut_to_the_beginning_a_relay_returns() {
    let net = TestNet::new(1000).await;
    let (op, mut m) = (kp(1), net.node(10).await);
    let quorum: Vec<_> = [10, 11, 12].map(|s| (kp(s), "cd".repeat(32))).to_vec();
    let mut c = with_vault(&net, &op, "bcrt1qcut", &quorum, 9000, RES, COL);
    let signers: Vec<&Keypair> = quorum.iter().map(|(k, _)| k).collect();
    let spare = |seed: u8| add(&c, &op, &kp(seed), &"ef".repeat(32), None);
    let (first, other) = (spare(30), [spare(31), spare(32)]);
    let mut broken = c.clone();
    c.push(&op, first, 302, &signers);
    for o in other {
        broken.push(&op, o, 302, &signers);
    }
    let id = hex::encode(c.id);
    m.hold(&c);
    m.node.handler.persist_ledger_to_disk(&id).unwrap();
    m.start().await;
    // Its beginning, and its newest update, which stands on another than our last.
    for u in c.updates[..3].iter().chain(broken.updates.last()) {
        m.node
            .nostr
            .broadcast_ledger_update_at(u, None)
            .await
            .unwrap();
    }
    let mut refused = None;
    for _ in 0..20 {
        refused = m.node.reimport_joined_ledger(&id).await.err();
        assert_eq!(m.ledger(&id).history, c.updates);
        if refused.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let why = refused.expect("the relay shows the break").to_string();
    assert!(why.contains("not replacing"), "{why}");
    // Nor does the next save write the file anew from the window in memory.
    let arc = m.node.handler.ledgers.lock().unwrap()[&id].clone();
    arc.write().unwrap().drop_history(4);
    m.node.handler.persist_ledger_to_disk(&id).unwrap();
    let on_disk = m.node.handler.read_persisted_history_prefix(&id, 10_000);
    assert_eq!(on_disk.unwrap(), c.updates);
}

/// Custody moved: the replica follows the winner, in memory and on disk, on top of what it held,
/// though it reached further; what its log held past the fork point is set aside.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_longer_replica_follows_the_winner_and_the_rest_is_set_aside() {
    let mut w = World::new(4, 2_000_000_000, 49_000_000).await;
    let enters = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    let lvs = w.chain.ops().iter().position(enters).unwrap();
    let mut deposed = w.chain.clone();
    deposed.updates.truncate(lvs);
    let keys: Vec<Keypair> = w.ms.iter().map(|m| m.kp).chain([w.w.kp]).collect();
    let signers: Vec<&Keypair> = keys.iter().collect();
    for i in 0..9 {
        let op = add(&deposed, &kp(1), &kp(40 + i), &"ef".repeat(32), None);
        deposed.push(&kp(1), op, 302, &signers);
    }
    assert!(deposed.updates.len() > w.chain.updates.len());
    let m = w.ms.pop().unwrap();
    let dir = m.node.handler.data_dir.join("ledgers");
    m.hold(&deposed);
    let _ = std::fs::remove_file(dir.join(format!("{}.jsonl", w.id)));
    m.node.handler.forget_persisted(&w.id);
    m.node.handler.persist_ledger_to_disk(&w.id).unwrap();
    let replica = || m.node.handler.ledgers.lock().unwrap()[&w.id].clone();
    let before = replica();
    for _ in 0..20 {
        let _ = m.node.reimport_joined_ledger(&w.id).await;
        if m.ledger(&w.id).state.operator_key == w.w.pk() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    // The ledger's actor holds this very replica: on another, what it applied showed nowhere, and
    // the member refused every later cosign as stale (signet's A, G and K in a rehearsal).
    assert!(std::sync::Arc::ptr_eq(&before, &replica()));
    let chain = |us: &[deposits_core::SignedLedgerUpdate]| -> Vec<[u8; 32]> {
        us.iter().map(|u| u.chain_hash()).collect()
    };
    let on_disk = m.node.handler.read_persisted_history_prefix(&w.id, 10_000);
    assert_eq!(chain(&m.ledger(&w.id).history), chain(&w.chain.updates));
    assert_eq!(chain(&on_disk.unwrap()), chain(&w.chain.updates));
    let cut = format!("{}.jsonl.cut-{lvs}-{}-", w.id, deposed.updates.len() - 1);
    let mut names = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name());
    assert!(names.any(|n| n.to_string_lossy().starts_with(&cut)));
}

/// A member's `DisputeEnter` on the winner's own chain, at its acquire and again at its
/// `QuorumBegin`, stops nobody: the winner seats its quorum, the others cosign it, and one that held
/// only the deposed operator's chain follows. (On regtest 0d3cffdf an old build's winner entered a
/// dispute on its own fork, and never took the ledger it had won.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_dispute_on_the_winners_chain_stops_nobody_following_it() {
    let mut w = World::new(4, 2_000_000_000, 49_000_000).await;
    let late = w.ms.pop().unwrap();
    let enters = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    let lvs = w.chain.ops().iter().position(enters).unwrap();
    let mut deposed = w.chain.clone();
    deposed.updates.truncate(lvs);
    late.hold(&deposed);
    let attack = |on: &[deposits_core::SignedLedgerUpdate], reason: &str, height: u32| {
        let mut c = w.chain.clone();
        c.updates = on.to_vec();
        let op = LedgerOperation::DisputeEnter {
            last_valid_sequence: on.last().unwrap().sequence_number,
            reason: reason.into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        };
        c.push(&w.ms[2].kp, op, height, &[]);
        c.updates.pop().unwrap()
    };
    let won = w.chain.updates.len();
    for (on, reason) in [
        (won, "quorum_expired"),
        (won, "fraud"),
        (won - 1, "quorum_expired"),
        (lvs + 1, "quorum_expired"),
    ] {
        let u = attack(&w.chain.updates[..on], reason, 1996);
        w.publish(&w.ms[2], &u).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    w.settle(6).await.unwrap();
    let chain = w.w.ledger(&w.id).history;
    for reason in ["quorum_expired", "fraud"] {
        w.publish(&w.ms[2], &attack(&chain, reason, 2010)).await;
    }
    let quorum = chain.last().unwrap();
    for _ in 0..40 {
        let _ = late.node.reimport_joined_ledger(&w.id).await;
        // everyone judged below has it: the relay reaches the other members at its own pace
        let has = |m: &TestNode| {
            m.ledger(&w.id)
                .history
                .iter()
                .any(|u| u.chain_hash() == quorum.chain_hash())
        };
        if w.ms[..2].iter().chain([&late, &w.w]).all(has) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    for m in w.ms[..2].iter().chain([&late, &w.w]) {
        let l = m.ledger(&w.id);
        assert_eq!(l.state.operator_key, w.w.pk());
        assert_eq!(
            l.state.dispute_state,
            deposits_core::types::DisputeState::Normal
        );
        assert_eq!(l.history.last().unwrap().chain_hash(), quorum.chain_hash());
    }
    // and what the winner does next is cosigned
    let next = add(&w.chain, &w.w.kp, &kp(99), &"ef".repeat(32), None);
    assert_eq!(cosign_refusal(&w, &next).await, None);
}

/// What may replace a replica: one that goes on from it, one that custody moved to by an acquire
/// binding on the vault WE hold, or, custody not moved, one that reaches as far.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_bound_acquire_lets_a_shorter_chain_replace_a_replica() {
    use super::main_loop::Held;
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    let enters = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    let lvs = w.chain.ops().iter().position(enters).unwrap();
    let mut long = w.chain.clone();
    long.updates.truncate(lvs);
    let fork_vault = super::acquire_binding::vault_at(&long.updates, u64::MAX).unwrap();
    for i in 0..20 {
        let op = LedgerOperation::QuorumRemoveMember {
            quorum_member: kp(70 + i).public_key(),
            operator_signature: [0u8; 64],
        };
        long.push(&kp(1), op, 302, &[]);
    }
    let held = Held::of(&long.updates);
    let verdict = |chain: &[deposits_core::SignedLedgerUpdate], binds: bool| {
        let on = |v: &super::acquire_binding::Vault, _: &_| {
            assert_eq!(*v, fork_vault, "judged on our vault at the fork point");
            binds
        };
        held.refuses(chain, held.first_new_acquire(chain), on)
    };
    let ours = &long.updates;
    assert!(w.chain.updates.len() < ours.len());
    assert!(verdict(ours, false).is_some(), "nothing new");
    let mut further = long.clone();
    let op = add(&further, &kp(1), &kp(99), &"ef".repeat(32), None);
    further.push(&kp(1), op, 302, &[]);
    assert_eq!(verdict(&further.updates, false), None);
    // the beginning alone; nothing; the beginning and the end with a gap between
    assert!(verdict(&ours[..3], false).is_some());
    assert!(verdict(&[], false).is_some());
    let mut gap = ours[..3].to_vec();
    gap.extend_from_slice(&ours[ours.len() - 2..]);
    assert!(verdict(&gap, false).is_some());
    // the winner's shorter chain, and the same with an acquire that does not bind
    assert_eq!(verdict(&w.chain.updates, true), None);
    assert!(verdict(&w.chain.updates, false).is_some());
    // a window of ours without its beginning compares the same
    let tail = Held::of(&ours[5..]);
    let chain = &ours[..3];
    assert!(tail
        .refuses(chain, tail.first_new_acquire(chain), |_, _| true)
        .is_some());
}

/// The same, with the first spend never mined: it is outbid, and whichever confirms is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spend_still_unmined_when_its_quorum_lapses_is_outbid() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    w.pass().await.unwrap();
    let first = w.w.node.load_acquisition(&w.id).unwrap();
    w.net
        .chain
        .skip(first.vault.quorum_expiry - w.net.chain.tip());
    for t in w.everyone() {
        t.node.wallet.fetch_block_info().unwrap();
    }
    w.pass().await.unwrap();
    let second = w.w.node.load_acquisition(&w.id).unwrap();
    assert_eq!(second.replaces.as_deref(), Some(&first));
    assert!(second.fee > first.fee && second.source == first.source);
    w.mine(1);
    let qb = w.settle(4).await.unwrap();
    assert_eq!(
        w.net.chain.spender(w.claim).map(|t| t.compute_txid()),
        Some(w.vault_of(&qb).0.txid)
    );
}

/// Every signed plan is kept until a vault has its confirmations. The first spend lapses unmined
/// and is outbid; the first then confirms, once, and that block is reorganised away for one with
/// the second: the plan of the second still says whose vault it funds (review 2026-12).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reorganisation_under_the_vaults_confirmations_loses_no_plan() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    // Signet's and mainnet's wait: regtest's single confirmation leaves nothing to reorganise.
    super::acquire_rotation::TEST_CONFS
        .lock()
        .unwrap()
        .insert(w.w.node.data_dir.clone(), 3);
    let sync = || {
        for t in w.everyone() {
            t.node.wallet.fetch_block_info().unwrap();
        }
    };
    let spend = |p: &super::acquire_rotation::Plan| -> bitcoin::Transaction {
        bitcoin::consensus::deserialize(&hex::decode(&p.txs[0]).unwrap()).unwrap()
    };
    w.pass().await.unwrap();
    let first = w.w.node.load_acquisition(&w.id).unwrap();
    w.net
        .chain
        .skip(first.vault.quorum_expiry - w.net.chain.tip());
    sync();
    w.pass().await.unwrap();
    let second = w.w.node.load_acquisition(&w.id).unwrap();
    assert_eq!(second.replaces.as_deref(), Some(&first));
    let (a, b) = (spend(&first), spend(&second));

    // A block with the first spend, and a pass of the winner's.
    w.net.chain.forget(b.compute_txid());
    w.net.chain.skip(1);
    w.net.chain.confirm(a.clone());
    sync();
    let _ = w.pass().await;
    assert_eq!(
        w.w.node.load_acquisition(&w.id),
        Some(second.clone()),
        "one confirmation of the first spend let go of the second's plan"
    );

    // Reorganised: another block at that height, with the second.
    let at = w.net.chain.tip();
    if let Some(moved) = w.net.chain.spender(OutPoint::new(a.compute_txid(), 0)) {
        w.net.chain.forget(moved.compute_txid());
    }
    w.net.chain.forget(a.compute_txid());
    w.net.chain.reorg(at, Some(b.clone()));
    sync();
    let qb = w.settle(8).await.unwrap();
    assert_eq!(w.vault_of(&qb).0.txid, b.compute_txid());
    super::acquire_rotation::TEST_CONFS
        .lock()
        .unwrap()
        .remove(&w.w.node.data_dir);
}

/// `acquisition_sign` signs nothing but the move itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_signs_no_other_spend_of_a_lapsed_vault() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    w.pass().await.unwrap();
    w.mine(1);
    let first = w.w.node.load_acquisition(&w.id).unwrap();
    let spend: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(&first.txs[0]).unwrap()).unwrap();
    let sats = spend.output[0].value.to_sat();
    let lapse = first.vault.quorum_expiry;
    // Reseat, as the winner does, so that the next quorum is staged.
    w.mine(lapse - w.net.chain.tip());
    let former: Vec<_> =
        w.ms.iter()
            .map(|m| {
                (
                    m.pk(),
                    hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id),
                )
            })
            .collect();
    w.w.node
        .stage_acquisition(&w.id, &former, &[], sats, lapse)
        .await
        .unwrap();
    in_step(&w).await;
    let state = w.w.ledger(&w.id).state;
    let keys: Vec<String> = state
        .next_quorum_members
        .iter()
        .map(|m| m.pubkey.to_string())
        .collect();
    let next = VaultSpec {
        members: keys.clone(),
        quorum_expiry: lapse + 900,
        ledger_hash: hex::encode([7; 32]),
        protocol_version: first.vault.protocol_version.clone(),
    };
    let member =
        w.ms.iter()
            .find(|m| first.vault.members.contains(&m.pk().to_string()))
            .unwrap();
    let net = bitcoin::Network::Regtest;
    let script = |v: &VaultSpec| v.output(&w.w.pk(), net).unwrap().script_pubkey();
    let ask = |to: ScriptBuf, value: u64, names: VaultSpec, tier: usize| {
        let mut tx = spend.clone();
        tx.input[0].witness = Default::default();
        tx.input[0].previous_output = OutPoint::new(spend.compute_txid(), 0);
        tx.output[0] = bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(value),
            script_pubkey: to,
        };
        let params = serde_json::json!({
            "unsigned_tx": bitcoin::consensus::encode::serialize_hex(&tx),
            "tier_index": tier,
            "vault": first.vault,
            "next_vault": names,
        });
        let (node, id) = (member.node.clone(), w.id.clone());
        async move {
            let req = request("acquisition_sign", &id, params);
            let (ok, _, e) = node.process_acquisition_sign_request(&req).await;
            if ok {
                "signed".to_string()
            } else {
                e.unwrap_or_default()
            }
        }
    };
    let good = || (script(&next), sats - 300, next.clone(), 0);
    let (a, b, c, d) = good();
    assert_eq!(ask(a, b, c, d).await, "signed");
    let says = |got: String, want: &str| assert!(got.contains(want), "{got} / {want}");
    says(
        ask(w.w.script(), sats - 300, next.clone(), 0).await,
        "output 0 is not the next vault",
    );
    says(
        ask(script(&next), sats / 2, next.clone(), 0).await,
        "less than the vault",
    );
    let mut theirs = next.clone();
    theirs.members[0] = kp(98).public_key().to_string();
    says(
        ask(script(&theirs), sats - 300, theirs, 0).await,
        "not the ones staged",
    );
    let mut late = next.clone();
    late.quorum_expiry = lapse + 90_000;
    says(
        ask(script(&late), sats - 300, late, 0).await,
        "past its members' commitments",
    );
    says(
        ask(script(&next), sats - 300, next.clone(), 1).await,
        "not that of an open tier",
    );
    // Before it lapsed, its QuorumBegin could still be recorded.
    *member.node.wallet.block_height_for_test() = lapse - 1;
    let (a, b, c, d) = good();
    says(ask(a, b, c, d).await, "has not lapsed");
}

/// The `ledger_sequence` of a request is anybody's word: one no ledger has is refused before anything
/// is read, where 1 was added to it. The highest there is goes on into the checks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_names_no_sequence_a_ledger_cannot_have() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    let m = &w.ms[0];
    let own = hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id);
    let no = Some("ledger_sequence is no sequence".to_string());
    for (named, refused) in [
        ("18446744073709551615", true),
        ("1000000000000000000000000000000", true),
        ("-1", true),
        ("\"7\"", true),
        ("18446744073709551614", false),
        ("null", false),
    ] {
        let seq: serde_json::Value = serde_json::from_str(named).unwrap();
        let consent = serde_json::json!({
            "operator_pubkey": w.w.pk().to_string(),
            "operator_ledger_id": w.id,
            "ledger_sequence": seq,
        });
        let req = request("consent_request", &own, consent);
        let (ok, _, e) = m.node.process_consent_request(&req).await;
        assert_eq!(
            !ok && e == no,
            refused,
            "consent_request naming {named}: {e:?}"
        );
        let sign = serde_json::json!({"ledger_sequence": seq});
        let req = request("acquisition_sign", &w.id, sign);
        let (ok, _, e) = m.node.process_acquisition_sign_request(&req).await;
        assert!(!ok);
        assert_eq!(e == no, refused, "acquisition_sign naming {named}: {e:?}");
    }
}

/// A stranger asking about one ledger again and again reads the relays for it once in a while.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_requests_do_not_each_read_the_relays() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    let m = &w.ms[0];
    let own = hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id);
    let history: Vec<String> = {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use deposits_core::TlvEncode;
        let u = &w.chain.updates[0];
        vec![STANDARD.encode(u.tlv_encode())]
    };
    let mut said = Vec::new();
    for _ in 0..3 {
        let mut req = request(
            "consent_request",
            &own,
            serde_json::json!({
                "operator_pubkey": kp(77).public_key().to_string(),
                "operator_ledger_id": w.id,
                "ledger_history": history,
            }),
        );
        req.sender = kp(77).x_only_public_key().0.to_string();
        let (_, _, e) = m.node.process_consent_request(&req).await;
        said.push(e.unwrap_or_default());
    }
    assert!(said[0].contains("operator_pubkey mismatch"), "{said:?}");
    assert!(said[1..].iter().all(|e| e.contains("not yet")), "{said:?}");
}

/// DEP-05 §QuorumBegin on an ordinary rotation: the rungs pay `reserves_id`, so a member signs
/// neither the QuorumBegin nor the rungs when that is not the declared quorum's vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_goes_into_the_declared_quorums_vault() {
    let net = TestNet::new(2000).await;
    let op = kp(1);
    let m = net.node(10).await;
    let quorum: Vec<_> = [m.kp, kp(11), kp(12)]
        .into_iter()
        .map(|k| (k, "cd".repeat(32)))
        .collect();
    let mut c = with_vault(&net, &op, "bcrt1qopen", &quorum, 9000, RES, COL);
    for (k, lid) in &quorum {
        let a = add(&c, &op, k, lid, Some(9500));
        c.push(&op, a, 1999, &[&quorum[0].0, &quorum[1].0]);
    }
    let id = hex::encode(c.id);
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    let join = LedgerOperation::QuorumJoin {
        operator_id: op.public_key(),
        ledger_id: id.clone(),
        membership_expires: 9500,
    };
    own.push(&m.kp, join, 1999, &[]);
    m.hold(&own);
    m.hold(&c);
    let spec = VaultSpec {
        members: quorum
            .iter()
            .map(|(k, _)| k.public_key().to_string())
            .collect(),
        quorum_expiry: 9400,
        ledger_hash: hex::encode(c.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let net_ = bitcoin::Network::Regtest;
    let refs: Vec<_> = quorum
        .iter()
        .map(|(k, l)| QuorumMemberRef::new(k.public_key(), l.clone()))
        .collect();
    let theirs = bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(op.public_key()), net_);
    let right = spec.output(&op.public_key(), net_).unwrap().address;
    let rung = OutPoint::new(Txid::from_byte_array([5; 32]), 0);
    for (address, honest) in [(theirs.to_string(), false), (right.to_string(), true)] {
        let qb = begin(address, rung, &spec, refs.clone(), RES, COL);
        let mut d = c.clone();
        d.push(&op, qb, 2000, &[&quorum[0].0, &quorum[1].0]);
        let u = d.updates.last().unwrap();
        let params = serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
        });
        let mut req = request("cosign_update", &id, params);
        req.sender = op.x_only_public_key().0.to_string();
        let cosign = m.node.process_cosign_request(&req).await.2.unwrap();
        let tx = net.chain.get_tx(&c_vault(&c)).unwrap().unwrap();
        let params = serde_json::json!({
            "quorum_begin": base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                deposits_core::TlvEncode::tlv_encode(u),
            ),
            "unsigned_rungs": [bitcoin::consensus::encode::serialize_hex(&tx)],
            "tier_index": 0,
        });
        let req = request("rotation_sign", &id, params);
        let sign = m.node.process_rotation_sign_request(&req).await.2.unwrap();
        for e in [&cosign, &sign] {
            assert_eq!(e.contains("is not the vault of the quorum"), !honest, "{e}");
        }
        if !honest {
            continue;
        }
        // The QuorumBegin recorded and never executed, with more updates after it than a node keeps
        // in memory: nothing below it is there, and the answer is the one the whole chain gives.
        let qb_seq = d.updates.last().unwrap().sequence_number;
        for s in 21..25 {
            let a = add(&d, &op, &kp(s), &"cd".repeat(32), Some(9500));
            d.push(&op, a, 2001, &[&quorum[0].0, &quorum[1].0]);
        }
        m.hold(&d);
        let whole = m.node.process_rotation_sign_request(&req).await.2.unwrap();
        {
            let l = m.node.handler.ledgers.lock().unwrap()[&id].clone();
            let mut l = l.write().unwrap();
            l.history.retain(|u| u.sequence_number > qb_seq);
            l.pre_quorum_begin = None;
            assert!(!l.history.is_empty());
        }
        let windowed = m.node.process_rotation_sign_request(&req).await.2.unwrap();
        assert_eq!(windowed, whole);
        assert!(!whole.contains("empty replica"), "{whole}");
        // And its log holds another cosignature variant of the QuorumBegin's parent than the one it
        // names: the member took the QuorumBegin, so the chain is not judged again (signet B).
        let mut log = d.updates.clone();
        let parent = log
            .iter_mut()
            .find(|u| u.sequence_number + 1 == qb_seq)
            .unwrap();
        let named = parent.chain_hash();
        parent.cosignatures.pop();
        parent.content_hash = parent.compute_hash();
        assert_ne!(parent.chain_hash(), named);
        let dir = &m.node.handler.data_dir;
        let _ = std::fs::remove_file(dir.join("ledgers").join(format!("{id}.jsonl")));
        crate::handler::DepositsHandler::archive_append_updates_at(dir, &id, &log).unwrap();
        let varied = m.node.process_rotation_sign_request(&req).await.2.unwrap();
        assert_eq!(varied, whole);
    }
}

/// DEP-20 §8.3 (L4): a source member judges a migration into a ledger whose QuorumBegin has more
/// updates after it than a node keeps in memory as it does any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_migration_into_a_busy_ledger_is_judged_by_its_whole_chain() {
    let net = TestNet::new(2000).await;
    let op = kp(1);
    let m = net.node(10).await;
    let quorum: Vec<_> = [m.kp, kp(11), kp(12)]
        .into_iter()
        .map(|k| (k, "cd".repeat(32)))
        .collect();
    let mut c = with_vault(&net, &op, "bcrt1qopen", &quorum, 9000, RES, COL);
    for (k, lid) in &quorum {
        let a = add(&c, &op, k, lid, Some(9500));
        c.push(&op, a, 1999, &[&quorum[0].0, &quorum[1].0]);
    }
    let source = Chain::open(&kp(40), "bcrt1qsource", 0, 0).id;
    let accept = LedgerOperation::DormancyAccept {
        premium_deposit: None,
        exit_address: [vec![0x51, 0x20], vec![1; 32]].concat(),
        expires_at_height: 2100,
        manifest_hash: [3; 32],
        offer_event_id: [0; 32],
        accepted_total: 1000,
        source_ledger_id: Some(source),
    };
    c.push(&op, accept, 1999, &[&quorum[0].0, &quorum[1].0]);
    let source = hex::encode(source);
    let id = hex::encode(c.id);
    m.hold(&c);
    let qb = c
        .updates
        .iter()
        .rfind(|u| {
            deposits_core::vault_spend::op_is(&u.message, deposits_core::vault_spend::QUORUM_BEGIN)
        })
        .unwrap()
        .clone();
    let accept = c.updates.last().unwrap().clone();
    assert_eq!(
        m.node.check_migration_receiver(&accept, &qb, &source).await,
        Ok(())
    );
    {
        let l = m.node.handler.ledgers.lock().unwrap()[&id].clone();
        let mut l = l.write().unwrap();
        l.history.retain(|u| u.sequence_number > qb.sequence_number);
        assert!(!l.history.is_empty());
    }
    m.node.handler.latest_quorum_begins.lock().unwrap().clear();
    assert_eq!(
        m.node.check_migration_receiver(&accept, &qb, &source).await,
        Ok(())
    );
    let whole = m.node.receiver_history(&id).await;
    assert_eq!(whole.len(), c.updates.len());
}

fn c_vault(c: &Chain) -> Txid {
    c.ops()
        .into_iter()
        .find_map(|o| match o {
            LedgerOperation::QuorumBegin {
                new_outpoint_txid, ..
            } => Some(Txid::from_byte_array(new_outpoint_txid)),
            _ => None,
        })
        .unwrap()
}

/// The refresh of an ordinary quorum unstages through the handler too: four consents, three seats.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refresh_unstages_whom_it_does_not_seat() {
    let net = TestNet::new(2000).await;
    let op = net.node(1).await;
    let mut c = Chain::open(&op.kp, "bcrt1qopen", RES, COL);
    for s in 11..15 {
        let a = add(&c, &op.kp, &kp(s), &"cd".repeat(32), Some(5000));
        c.push(&op.kp, a, 1999, &[]);
    }
    let mut op = op;
    op.hold(&c);
    op.start().await;
    let id = hex::encode(c.id);
    let snap = super::auto_tasks::LedgerRefreshSnapshot {
        ledger_id: id.clone(),
        quorum_expiry: 0,
        active_members: Vec::new(),
        pending_members: Vec::new(),
        ruleset_name: String::new(),
    };
    let kept = op.node.trim_staged_to_valid_size(&snap, 2000).await;
    assert_eq!(kept, Ok(3));
    assert_eq!(op.ledger(&id).state.next_quorum_members.len(), 3);
}

/// A coin paying for an acquisition still unconfirmed is no dispute's to pledge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_coin_that_pays_is_not_pledged() {
    let w = World::new(4, RES, 25_000_000).await;
    let coin = w.net.chain.fund(w.w.script(), 5_000);
    w.pass().await.unwrap();
    assert_eq!(w.w.node.acquisition_coins(""), vec![coin]);
    assert!(w.w.node.acquisition_coins(&w.id).is_empty());
    let other = "ee".repeat(32);
    assert!(w.w.node.pledge_exclusion(&other).taken.contains(&coin));
}

/// The address `offer_proof`'s offer names, and the sats paid to it.
fn offered() -> bitcoin::Address {
    let key = kp(97).x_only_public_key().0;
    bitcoin::Address::p2tr(
        &bitcoin::secp256k1::Secp256k1::new(),
        key,
        None,
        bitcoin::Network::Regtest,
    )
}
const OFFERED: u64 = 2_000_000;

/// A cosigned offer of `cosigner`'s for a deposit on `c` paid by (`txid`, 0) in block 40, and the
/// update at `proof_sequence` that should have followed its credit.
fn offer_proof(
    c: &Chain,
    accused: &Keypair,
    cosigner: &Keypair,
    txid: [u8; 32],
    proof_sequence: u64,
) -> deposits_core::fraud::FraudProof {
    offer_proof_of(c, accused, cosigner, txid, proof_sequence, 99, OFFERED)
}

/// The same of `sats` for a deposit of the key of seed `to`.
fn offer_proof_of(
    c: &Chain,
    accused: &Keypair,
    cosigner: &Keypair,
    txid: [u8; 32],
    proof_sequence: u64,
    to: u8,
    sats: u64,
) -> deposits_core::fraud::FraudProof {
    use deposits_core::fraud::{FraudEvidence, FraudProof, FraudProofType};
    let descriptor = format!("pk({})", kp(to).public_key());
    let deposit_id = deposits_core::compute_deposit_id(&descriptor);
    let ledger_id = hex::encode(c.id);
    let mut proof = FraudProof {
        proof_type: FraudProofType::UncreditedOnchainPayment,
        accused: accused.public_key().to_string(),
        ledger_id,
        evidence: FraudEvidence::UncreditedOnchain {
            offer_id: hex::encode([3; 32]),
            deposit_id: hex::encode(deposit_id),
            descriptor,
            funding_address: offered().to_string(),
            accused_operator_pubkey: accused.public_key().to_string(),
            deadline_block: 600,
            cosigner_pubkey: String::new(),
            cosigner_ledger_hash: hex::encode([0xdd; 32]),
            cosign_signature: String::new(),
            txid: hex::encode(txid),
            vout: 0,
            amount_sats: sats,
            confirmed_at_block_hash: super::test_net::FakeChain::hash_at(40),
            required_confirmations: 6,
            proof_sequence,
            min_sats: None,
            max_sats: None,
            operator_signature: None,
        },
    };
    super::offer_evidence_tests::sign_offer_evidence(&mut proof, accused, cosigner, true);
    proof
}

/// Publish `said`, until the relay holds `n` proofs.
async fn spread(by: &TestNode, said: &deposits_core::fraud::FraudBroadcast, n: usize) {
    by.node.nostr.broadcast_fraud_proof(said).await.unwrap();
    let kind = nostr_sdk::Kind::Custom(deposits_nostr::KIND_FRAUD_PROOF);
    for _ in 0..100 {
        let of_it = vec![nostr_sdk::Filter::new().kind(kind)];
        let wait = Some(std::time::Duration::from_secs(5));
        let got = by.node.nostr.fetch_client().fetch_events(of_it, wait).await;
        if got.unwrap().len() >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the relay never had it");
}

/// `t` remembers only the updates of `id` from `seq` on, as a long-lived ledger's replica does.
fn trim(t: &TestNode, key: &str, seq: u64) {
    let l = t.node.handler.ledgers.lock().unwrap()[key].clone();
    let mut l = l.write().unwrap();
    l.history.retain(|u| u.sequence_number >= seq);
}

/// A payment whose credit is older than the updates in memory was credited: a proof that it was
/// not, true of those updates alone, is neither recorded before arming nor paid out again by the
/// custodian. One that never was is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credit_older_than_memory_is_still_a_credit() {
    for expect in [0, 1] {
        let w = World::new(3, 2_000_000_000, 49_000_000).await;
        let credited = w.chain.ops().into_iter().find_map(|o| match o {
            LedgerOperation::OnchainCredit { txid, .. } => Some(txid),
            _ => None,
        });
        let paid = match expect {
            0 => credited.unwrap(),
            _ => {
                let more = w.net.chain.fund_at(40, offered().script_pubkey(), OFFERED);
                more.txid.to_byte_array()
            }
        };
        let enter = w
            .chain
            .ops()
            .iter()
            .position(|o| matches!(o, LedgerOperation::DisputeEnter { .. }))
            .unwrap() as u64;
        let m = &w.ms[0];
        let proof = |c: &Chain, seq| offer_proof(c, &kp(1), &m.kp, paid, seq);
        let cast = |proof| deposits_core::fraud::FraudBroadcast {
            proof,
            embedding: None,
            causal_chain: vec![],
        };
        // the deposed operator's last update: what it signed without the credit
        spread(m, &cast(proof(&w.chain, enter - 1)), 1).await;
        trim(&w.w, &w.id, enter);
        let lottery = {
            let claim = w.net.chain.get_tx(&w.claim.txid).unwrap().unwrap();
            claim.input[0].previous_output.txid
        };
        let (owed, _) = w.w.node.residue_owed(&w.id).await.unwrap().unwrap();
        assert!(owed.undecided.is_empty(), "{owed:?}");
        assert_eq!(owed.items.len(), expect, "owed by the custodian");

        // The ledger as the dispute met it, its vault unspent, a while after the credits.
        w.net.chain.forget(lottery);
        let mut base = w.chain.clone();
        base.updates.truncate(enter as usize);
        let signers: Vec<Keypair> = w.everyone().iter().map(|t| t.kp).collect();
        let late = add(&base, &kp(1), &kp(13), &"ab".repeat(32), None);
        base.push(&kp(1), late, 900, &signers.iter().collect::<Vec<_>>());
        spread(m, &cast(proof(&base, enter)), 2).await;
        let obligations = |t: &TestNode| -> usize {
            let all = t.node.handler.ledgers.lock().unwrap().clone();
            all.iter()
                .filter(|(k, _)| k.starts_with(&w.id))
                .flat_map(|(_, l)| ops(&l.read().unwrap().history))
                .filter(|o| matches!(o, LedgerOperation::ObligationRecord { .. }))
                .count()
        };
        m.hold(&base);
        trim(m, &w.id, enter);
        let lapsed = Some((super::test_net::FakeChain::hash_at(1999), 1999));
        let _ = m
            .node
            .auto_arm_for_dispute_with_anchor(&w.id, enter, lapsed)
            .await;
        assert_eq!(obligations(m), expect, "recorded before arming");
    }
}

/// A log that holds the deposed operator's updates past the fork point beside the winner's, at the
/// same sequences: the history completed from it is the one the updates in memory follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_completed_history_is_one_chain() {
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    let enter = w
        .chain
        .ops()
        .iter()
        .position(|o| matches!(o, LedgerOperation::DisputeEnter { .. }))
        .unwrap();
    let mut theirs = w.chain.clone();
    theirs.updates.truncate(enter);
    for n in 0..2 {
        let op = LedgerOperation::QuorumRemoveMember {
            quorum_member: kp(98 - n).public_key(),
            operator_signature: [0; 64],
        };
        theirs.push(&kp(1), op, 900, &[]);
    }
    theirs.updates.extend_from_slice(&w.chain.updates[enter..]);
    let m = &w.ms[0];
    let dir = &m.node.handler.data_dir;
    let _ = std::fs::remove_file(dir.join("ledgers").join(format!("{}.jsonl", w.id)));
    crate::handler::DepositsHandler::archive_append_updates_at(dir, &w.id, &theirs.updates)
        .unwrap();
    let tail = w.chain.updates[enter + 2..].to_vec();
    let whole = m.node.handler.complete_history(&w.id, tail);
    let hashes = |us: &[deposits_core::SignedLedgerUpdate]| -> Vec<[u8; 32]> {
        us.iter().map(|u| u.chain_hash()).collect()
    };
    assert_eq!(hashes(&whole), hashes(&w.chain.updates));
}

/// The vault's record is replaced whole: what had it open still reads the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_vault_record_is_never_written_over() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    w.settle(4).await.unwrap();
    let wallet = w.w.node.ensure_ledger_wallet(&w.id).unwrap();
    let mut info = wallet.taproot_reserves().unwrap();
    let path = wallet.taproot_reserves_file();
    let was = std::fs::read_to_string(&path).unwrap();
    let mut open = std::fs::File::open(&path).unwrap();
    info.confirmed = !info.confirmed;
    wallet.commit_taproot_reserves(info).unwrap();
    let mut old = String::new();
    std::io::Read::read_to_string(&mut open, &mut old).unwrap();
    assert_eq!(old, was);
    assert_ne!(std::fs::read_to_string(&path).unwrap(), was);
}

/// A crash while a vault record is rewritten leaves the old one or the new one.
#[test]
fn a_record_is_replaced_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("taproot_reserves.json");
    crate::write_durably(&path, b"old").unwrap();
    // What a kill before the rename leaves: the record still reads.
    std::fs::write(dir.path().join("taproot_reserves.json.tmp"), b"ne").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"old");
    // An open handle keeps the old bytes: the file is replaced, never written over.
    let mut was = std::fs::File::open(&path).unwrap();
    crate::write_durably(&path, b"new").unwrap();
    let mut old = String::new();
    std::io::Read::read_to_string(&mut was, &mut old).unwrap();
    assert_eq!(old, "old");
    assert_eq!(std::fs::read(&path).unwrap(), b"new");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

/// A member's fork records of `id`, by key.
fn forks_of(m: &TestNode, id: &str) -> Vec<String> {
    let ledgers = m.node.handler.ledgers.lock().unwrap();
    ledgers
        .keys()
        .filter(|k| k.len() > 64 && k.starts_with(id))
        .cloned()
        .collect()
}

/// The `quorum_expired` fork an earlier build's sweep entered against a winner yet to begin.
fn entered_on_the_inherited_expiry(w: &World, m: &TestNode) -> String {
    let tip = m.ledger(&w.id).state.sequence;
    let h = w.net.chain.tip();
    let key = m.node.create_dispute_fork(&w.id, tip, false).unwrap();
    let arc = m.node.handler.ledgers.lock().unwrap()[&key].clone();
    {
        let mut f = arc.write().unwrap();
        let op = LedgerOperation::DisputeEnter {
            last_valid_sequence: tip,
            reason: "quorum_expired".into(),
            anchor_block_hash: Some(w.net.chain.hash_now(h)),
            anchor_block_height: Some(h),
            fraud_proof_hash: None,
            fraud_proof: None,
        };
        f.append_operation_with_block(op, h, w.net.chain.hash_now(h))
            .unwrap();
        f.state.parent_pubkey = m.pk();
        f.history.last_mut().unwrap().operator_id = m.pk();
        m.node.sign_last_update_held(&mut f, &key).unwrap();
    }
    m.node.write_ahead_fork(&key).unwrap();
    assert_eq!(forks_of(m, &w.id), vec![key.clone()]);
    key
}

/// DEP-06 §Phase 4: the `quorum_expiry` a custodian inherits is the ended quorum's and no ground
/// against it. A former member enters nothing on it (signet rehearsal 2026-12-16: ref6 opened 30
/// such disputes in 24 minutes), drops one an earlier build entered, and is seated by the winner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_former_member_enters_no_expiry_dispute_against_a_winner_yet_to_begin() {
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    // the quorum the dispute ended lapsed at 1000, grace and all
    assert!(w.net.chain.tip() > 1000 + crate::node::expiry_watch::auto_dispute_grace_blocks());
    for m in &w.ms {
        let l = m.ledger(&w.id);
        assert!(l.state.awaits_custodian_begin() && l.state.quorum_expiry == Some(1000));
        m.node.auto_dispute_expired_quorums().await;
        assert!(
            forks_of(m, &w.id).is_empty(),
            "a dispute entered on the ended quorum's expiry"
        );
        // nor when told to: by a peer's entry, or by a QuorumExpired proof, which anyone can make
        let (tip, h) = (l.state.sequence, w.net.chain.tip());
        let anchor = Some((w.net.chain.hash_now(h), h));
        let told = m
            .node
            .auto_arm_for_dispute_with_anchor(&w.id, tip, anchor)
            .await;
        assert!(told.is_err() && forks_of(m, &w.id).is_empty());
    }
    let m = &w.ms[0];
    let key = entered_on_the_inherited_expiry(&w, m);
    // at the node's next start, before it answers anyone or sends a live fork out
    m.node.queue_live_forks_for_publication();
    assert!(
        forks_of(m, &w.id).is_empty(),
        "the mistaken fork is dropped"
    );
    assert!(m.node.pending_fork_publications.lock().unwrap().is_empty());
    let dir = m.node.data_dir.join("wallet").join("ledgers");
    assert!(dir.join(format!("{key}.jsonl.void")).exists());
    assert!(!dir.join(format!("{key}.jsonl")).exists());
    // three former members and three seats: the winner needs this one, and it signs
    let qb = w.settle(8).await.unwrap();
    let (.., members) = w.vault_of(&qb);
    assert!(members.contains(&m.pk()), "{members:?}");
    // seated, the quorum is the winner's own and its expiry a ground again
    in_step(&w).await;
    assert!(!m.ledger(&w.id).state.awaits_custodian_begin());
}

/// A winner that has begun no quorum can still be disputed on a proof: by a member with no dispute
/// of it, and by one that holds a mistaken expiry dispute at that very base, which a punitive
/// `DisputeEnter` cannot be appended to and which used to stand in its way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_winner_yet_to_begin_is_disputed_on_a_proof() {
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    for (m, mistaken) in [(&w.ms[0], false), (&w.ms[1], true)] {
        if mistaken {
            entered_on_the_inherited_expiry(&w, m);
        }
        let tip = m.ledger(&w.id).state.sequence;
        let _ = m
            .node
            .auto_arm_for_dispute_on_proof(&w.id, tip, [7; 32], "equivocation")
            .await;
        let entered = || {
            let forks = forks_of(m, &w.id);
            assert_eq!(forks.len(), 1, "mistaken {mistaken}: {forks:?}");
            let held = m.node.handler.ledgers.lock().unwrap()[&forks[0]].clone();
            let held = held.read().unwrap();
            ops(&held.history).into_iter().rev().find_map(|o| match o {
                LedgerOperation::DisputeEnter {
                    reason,
                    fraud_proof_hash,
                    ..
                } => Some((reason, fraud_proof_hash)),
                _ => None,
            })
        };
        assert_eq!(entered(), Some(("equivocation".into(), Some([7; 32]))));
        // neither the sweep nor a restart drops it
        m.node.auto_dispute_expired_quorums().await;
        m.node.queue_live_forks_for_publication();
        assert_eq!(entered(), Some(("equivocation".into(), Some([7; 32]))));
    }
}

/// A fork of a proven fault is no expiry dispute and is not dropped.
#[test]
fn only_an_expiry_dispute_of_an_unseated_custodian_is_mistaken() {
    let (op, w, m) = (kp(1), kp(2), kp(3));
    let mut c = Chain::open(&op, "bcrt1qopen", 0, 0);
    let enter = |reason: &str, lvs: u64, proof: bool| LedgerOperation::DisputeEnter {
        last_valid_sequence: lvs,
        reason: reason.into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: proof.then_some([7; 32]),
        fraud_proof: None,
    };
    let acquire = LedgerOperation::DisputeAcquire {
        new_custodian: w.public_key(),
        claim_txid: [3; 32],
        new_reserves_address: "bcrt1qclaim".into(),
        confiscation_txid: None,
    };
    c.push(&w, enter("quorum_expired", 0, false), 10, &[]);
    c.push(&w, acquire, 11, &[]);
    let lvs = c.updates.len() as u64 - 1;
    let fork = |op: LedgerOperation| {
        let mut f = c.clone();
        f.push(&m, op, 12, &[]);
        f.updates
    };
    use crate::node::dispute::expiry_enter_of_unseated_custodian as mistaken;
    assert!(mistaken(&fork(enter("quorum_expired", lvs, false)), lvs));
    assert!(mistaken(&fork(enter("quorum-expired", lvs, false)), lvs));
    assert!(!mistaken(&fork(enter("equivocation", lvs, true)), lvs));
    assert!(!mistaken(&fork(enter("quorum_expired", lvs, true)), lvs));
    // the dispute that ended with the acquire is not one of the custodian
    assert!(!mistaken(&c.updates, 0));
}

/// B, the member's side: a consent request names the ledger to record the join on. One that
/// names a ledger we do not operate is anybody's broadcast, unless it names us: then the asker
/// is told, and can ask at a ledger we do operate (a cl winner asked at its own ledger's id).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consent_request_at_a_ledger_we_do_not_operate_is_answered_when_it_names_us() {
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    let m = &w.ms[0];
    let params = serde_json::json!({
        "operator_pubkey": w.w.pk().to_string(),
        "operator_ledger_id": w.id,
    });
    let mut req = request("consent_request", &w.id, params);
    assert_eq!(
        m.node.process_consent_request(&req).await,
        (false, None, None),
        "not ours and not named: silence"
    );
    req.addressee = Some(m.pk().x_only_public_key().0.to_string());
    let (ok, _, e) = m.node.process_consent_request(&req).await;
    assert!(
        !ok && e.as_deref().is_some_and(|e| e.contains("do not operate")),
        "{e:?}"
    );
    // and a stranger's made-up names cost one worker between them, not one each
    assert_eq!(
        m.node.worker_key(&"01".repeat(32)),
        m.node.worker_key(&"02".repeat(32))
    );
    assert_eq!(m.node.worker_key(&w.id), w.id);
    // one we follow and do not hold (we cosign it) waits behind nobody's
    let followed = "03".repeat(32);
    m.node.nostr.add_interested_ledger(followed.clone());
    assert_eq!(m.node.worker_key(&followed), followed);
    // named, at a ledger of ours: handled as before (this one fails further on, on its content)
    req.ledger_id = hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id);
    let (_, _, e) = m.node.process_consent_request(&req).await;
    assert!(e.is_some_and(|e| !e.contains("do not operate")));
}

/// C, sign-once: what a fork publishes is on our disk first, and an arm that cannot succeed
/// signs no members. ref6 signed QuorumAddMembers on forks that could not arm, the publication
/// retry sent them from memory, and each restart signed them again (53ab052b seq 7-11).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_fork_publishes_is_on_disk_first() {
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    let m = &w.ms[0];
    // a ledger of the member's own, with a quorum: the arm copies its members onto the fork
    let quorum: Vec<_> = (100..103).map(|s| (kp(s), "cd".repeat(32))).collect();
    m.hold(&with_vault(
        &w.net,
        &m.kp,
        "bcrt1qmine",
        &quorum,
        9000,
        0,
        0,
    ));
    let tip = m.ledger(&w.id).state.sequence;
    let _ = m
        .node
        .auto_arm_for_dispute_on_proof(&w.id, tip, [7; 32], "equivocation")
        .await;
    let key = forks_of(m, &w.id).pop().unwrap();
    let path = m
        .node
        .data_dir
        .join("wallet")
        .join("ledgers")
        .join(format!("{key}.jsonl"));
    let saved = |seq: u64| {
        std::fs::read_to_string(&path)
            .unwrap()
            .contains(&format!("\"sequence_number\":{seq},"))
    };
    let arc = m.node.handler.ledgers.lock().unwrap()[&key].clone();
    let held: Vec<u64> = {
        let f = arc.read().unwrap();
        let lvs = f.state.dispute_fork_sequence;
        f.history
            .iter()
            .filter(|u| u.sequence_number > lvs)
            .map(|u| u.sequence_number)
            .collect()
    };
    // the arm failed (no quorum of the custodian's to arm under): the entry alone, and saved
    assert_eq!(held.len(), 1, "members signed on a fork that cannot arm");
    assert!(saved(held[0]));
    // a signature some path left in memory only
    let seq = {
        let mut f = arc.write().unwrap();
        let h = w.net.chain.tip();
        let op = LedgerOperation::DisputeYield {
            lost_to: Some([9; 32]),
            reestablished: None,
            excluded_by: None,
            superseded_by: None,
        };
        f.append_operation_with_block(op, h, w.net.chain.hash_now(h))
            .unwrap();
        f.history.last_mut().unwrap().operator_id = m.pk();
        m.node.sign_last_update_held(&mut f, &key).unwrap();
        f.history.last().unwrap().sequence_number
    };
    assert!(!saved(seq));
    m.node.publish_fork(&key).await.unwrap();
    assert!(saved(seq), "published from memory alone");
}

/// What an older build published under its messaging key goes out again under the operator key, once:
/// the entries and arms of a dispute that has ended too, and the newest QuorumBegin of a ledger the
/// node operates. A start sends of a live fork only what the relay does not hold under that key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn our_old_updates_go_out_once_under_our_operator_key() {
    use nostr_sdk::{Filter, Keys, Kind};
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    let m = &w.ms[0];
    let by = |t: &'static str| {
        let own = Keys::new(m.kp.secret_key().into()).public_key();
        let f = Filter::new().kind(Kind::Custom(9100)).author(own);
        let f = f.custom_tag(crate::nostr::TAG_OP_TYPE, [t]);
        let client = m.node.nostr.fetch_client();
        async move {
            let wait = Some(std::time::Duration::from_secs(5));
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            client.fetch_events(vec![f], wait).await.unwrap().len()
        }
    };
    // a live fork: a start sends what the relay lacks, and then nothing
    let key = entered_on_the_inherited_expiry(&w, m);
    let was = by("54").await;
    m.node.forks_to_look_for.lock().unwrap().insert(key.clone());
    assert_eq!(m.node.publish_fork(&key).await.unwrap(), 1);
    assert_eq!(by("54").await, was + 1);
    m.node.forks_to_look_for.lock().unwrap().insert(key.clone());
    assert_eq!(
        m.node.publish_fork(&key).await.unwrap(),
        0,
        "the relay holds it"
    );
    assert_eq!(by("54").await, was + 1);
    // the dispute over, its fork is no longer live: still sent, once
    let fork = m.node.handler.ledgers.lock().unwrap()[&key].clone();
    fork.write().unwrap().state.dispute_state = deposits_core::types::DisputeState::Normal;
    m.node.handler.persist_ledger_durable(&key, true).unwrap();
    m.node.queue_live_forks_for_publication();
    assert!(
        m.node.pending_fork_publications.lock().unwrap().is_empty(),
        "not live"
    );
    assert_eq!(
        m.node.republish_under_our_operator_key().await,
        Ok(1),
        "the entry"
    );
    assert_eq!(by("54").await, was + 2);
    assert_eq!(
        m.node.republish_under_our_operator_key().await,
        Ok(0),
        "once"
    );
    assert_eq!(by("54").await, was + 2);
    // nor does it matter that we dropped the fork since
    let logs = m.node.data_dir.join("wallet").join("ledgers");
    m.node.void_fork(&key, "a test");
    assert!(logs.join(format!("{key}.jsonl.void")).exists());
    let again = m.node.data_dir.join("own-updates-under-operator-key");
    std::fs::remove_file(&again).unwrap();
    assert_eq!(
        m.node.republish_under_our_operator_key().await,
        Ok(1),
        "a dropped one"
    );
    // a ledger we operate: its newest QuorumBegin
    let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    let some = m.ledger(&w.id).history.iter().find_map(|u| {
        LedgerOperation::tlv_decode(&u.message)
            .ok()
            .filter(|o| matches!(o, LedgerOperation::QuorumBegin { .. }))
    });
    let begin = |e: u32| {
        let mut op = some.clone().unwrap();
        if let LedgerOperation::QuorumBegin { quorum_expiry, .. } = &mut op {
            *quorum_expiry = e;
        }
        op
    };
    own.push(&m.kp, begin(1100), 10, &[]);
    own.push(&m.kp, begin(1200), 20, &[]);
    m.hold(&own);
    std::fs::remove_file(&again).unwrap();
    assert_eq!(
        m.node.republish_under_our_operator_key().await,
        Ok(2),
        "the entry and one QuorumBegin"
    );
    assert_eq!(by("12").await, 1);
}

/// B, the winner's side: the ledger recorded for a member may be closed or lost since. It is
/// asked there first and then at another ledger of its own that we hold, never at the ledger it
/// is asked into.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_whose_recorded_ledger_is_gone_is_asked_at_another_of_its_ledgers() {
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    let m = &w.ms[0];
    let own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    w.w.hold(&own);
    let (gone, own) = ("ab".repeat(32), hex::encode(own.id));
    assert_eq!(
        w.w.node.member_ledgers(&m.pk(), &gone, &w.id),
        vec![gone.clone(), own.clone()]
    );
    assert_eq!(w.w.node.member_ledgers(&m.pk(), &w.id, &w.id), vec![own]);
    let h = w.net.chain.tip();
    let t0 = std::time::Instant::now();
    w.w.node
        .ask_consents(&w.id, &[(m.pk(), gone)], h)
        .await
        .unwrap();
    // the member, named in the request, says at once that it does not operate the first
    assert!(t0.elapsed().as_secs() < 30, "waited out the first ask");
    let state = w.w.node.ledger_state(&w.id).unwrap();
    assert!(
        state.next_quorum_members.iter().any(|x| x.pubkey == m.pk())
            && !super::acquire_rotation::without_consent(&state, h).contains(&m.pk()),
        "not staged with a live consent"
    );
}

/// Whose answer to a consent request counts: a consent the member signed, whoever sends it; a no
/// of the member's own, or of a key its delegation in the answer names. Anyone can answer a
/// request, whose id is public: what nobody vouches for neither ends the wait nor says no for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_member_answers_a_consent_request() {
    use bitcoin::hashes::sha256;
    use bitcoin::secp256k1::{Message, Secp256k1};
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    let (n, m) = (&w.w.node, &w.ms[0]);
    let at = "ab".repeat(32);
    let key =
        |k: &Keypair| nostr_sdk::Keys::parse(&hex::encode(k.secret_key().secret_bytes())).unwrap();
    let (member, delegate) = (key(&m.kp), key(&kp(77)));
    let word = |by: &nostr_sdk::Keys| {
        use nostr_sdk::{EventBuilder, Kind, Tag, Timestamp};
        let e = EventBuilder::new(Kind::Custom(9115), "")
            .tags([
                Tag::identifier(&at),
                Tag::public_key(delegate.public_key()),
                Tag::expiration(Timestamp::from(Timestamp::now().as_u64() + 3600)),
            ])
            .sign_with_keys(by)
            .unwrap();
        serde_json::to_value(e).unwrap()
    };
    let consent = |by: &Keypair| {
        let mut c = b"COLLATERAL_CONSENT".to_vec();
        c.extend_from_slice(&w.w.pk().serialize());
        c.extend_from_slice(w.id.as_bytes());
        let d = Message::from_digest(sha256::Hash::hash(&c).to_byte_array());
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&d, by);
        serde_json::json!({ "consent_signature": sig.to_string(), "membership_expires": 9000 })
    };
    let asked = || {
        let (tx, rx) = tokio::sync::oneshot::channel();
        n.pending_consent_requests.lock().unwrap().insert(
            "r".into(),
            ConsentWait {
                member: m.pk(),
                asked_at: at.clone(),
                ledger_id: w.id.clone(),
                tx,
            },
        );
        rx
    };
    let answer = |by: &nostr_sdk::Keys, delegation, result: Option<serde_json::Value>| {
        crate::nostr::LedgerResponse {
            success: result.is_some(),
            error: result.is_none().then(|| "no".to_string()),
            result,
            request_id: "r".into(),
            ledger_id: at.clone(),
            event_id: String::new(),
            timestamp: 0,
            responder_pubkey: Some(by.public_key()),
            delegation,
        }
    };
    let mut rx = asked();
    for r in [
        answer(&delegate, None, None),
        answer(&delegate, Some(word(&delegate)), None),
        answer(&delegate, None, Some(consent(&kp(77)))),
    ] {
        n.handle_ledger_response(r).await;
        assert!(rx.try_recv().is_err(), "a stranger's answer ended the wait");
    }
    n.handle_ledger_response(answer(&delegate, None, Some(consent(&m.kp))))
        .await;
    assert!(
        rx.try_recv().unwrap().is_ok(),
        "the member's consent was not taken"
    );
    for r in [
        answer(&member, None, None),
        answer(&delegate, Some(word(&member)), None),
    ] {
        let mut rx = asked();
        n.handle_ledger_response(r).await;
        assert_eq!(rx.try_recv().unwrap().unwrap_err(), "no");
    }
}

/// A consent that arrives after the round closed (its seats were filled) records nothing: no
/// member, no update. The member's own `QuorumJoin` stands, as for any member not seated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consent_that_comes_after_the_seats_are_filled_is_not_recorded() {
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    let m = &w.ms[0];
    let own = hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id);
    let h = w.net.chain.tip();
    let staged = || {
        let s = w.w.node.ledger_state(&w.id).unwrap();
        (
            s.next_quorum_members.iter().any(|x| x.pubkey == m.pk()),
            s.sequence,
        )
    };
    let before = staged();
    assert!(!before.0);
    // filled from the start: the ask goes out and the round closes at once
    w.w.node
        .ask_consents_until(&w.id, &[(m.pk(), own.clone())], h, &|| true)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    assert_eq!(staged(), before, "a late consent changed the ledger");
    // asked again in an open round, the same member is staged
    w.w.node
        .ask_consents(&w.id, &[(m.pk(), own)], h)
        .await
        .unwrap();
    assert!(staged().0);
}

#[test]
fn only_silence_or_the_wrong_ledger_sends_the_ask_elsewhere() {
    use super::acquire_rotation::asked_the_wrong_ledger as elsewhere;
    assert!(elsewhere(
        "Member consent failed: Protocol error: Consent request timed out after 60s"
    ));
    assert!(elsewhere(
        "Member consent failed: we do not operate ledger abab: ask at a ledger we operate"
    ));
    assert!(!elsewhere(
        "Member consent failed: Refusing consent: our log of 181ac61d... holds seq 19 short"
    ));
}

/// A winner asks for our seat while we still hold the deposed operator's chain: its custody is
/// followed before the request takes its turn, so the worker has nothing left to read, and when the
/// asker is nobody the relays are read once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_winners_custody_is_followed_before_its_request_takes_its_turn() {
    let w = World::new(4, 2_000_000_000, 49_000_000).await;
    let enters = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    let mut deposed = w.chain.clone();
    (deposed.updates).truncate(w.chain.ops().iter().position(enters).unwrap());
    crate::node::verified_inbound_tests::publish_old(&w.net, &w.chain.updates).await;
    let m = &w.ms[0];
    m.hold(&deposed);
    let own = hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id);
    let history = {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use deposits_core::TlvEncode;
        vec![STANDARD.encode(w.chain.updates[0].tlv_encode())]
    };
    let asks = |by: bitcoin::secp256k1::PublicKey, at: &str| {
        let params = serde_json::json!({
            "operator_pubkey": by.to_string(),
            "operator_ledger_id": w.id,
            "ledger_history": history,
        });
        let mut req = request("consent_request", at, params);
        req.sender = by.x_only_public_key().0.to_string();
        req
    };
    let pages = || (m.node.relay_walks.pages_read).load(std::sync::atomic::Ordering::Relaxed);
    let operator = || m.ledger(&w.id).state.operator_key;

    // a request at a ledger that is not ours is somebody else's
    m.node.follow_asker(&asks(w.w.pk(), &w.id)).await;
    assert_eq!((pages(), operator()), (0, w.chain.opener));

    m.node.follow_asker(&asks(w.w.pk(), &own)).await;
    assert_eq!(operator(), w.w.pk());
    let read = pages();
    let (_, _, e) = m.node.process_consent_request(&asks(w.w.pk(), &own)).await;
    assert!(
        !e.clone()
            .is_some_and(|e| e.contains("not yet") || e.contains("mismatch")),
        "{e:?}"
    );
    assert_eq!(pages(), read, "the worker read nothing");

    // While one ledger is read for an asker, another who asks about it waits for what that finds,
    // and takes none of the places.
    let busy = m.node.relay_walks.follow(&w.id).await;
    let second = asks(kp(78).public_key(), &own);
    let soon = std::time::Duration::from_millis(200);
    assert!(tokio::time::timeout(soon, m.node.follow_asker(&second))
        .await
        .is_err());
    assert_eq!(m.node.relay_walks.askers.available_permits(), 8);
    drop(busy);

    // a stranger: read once before its turn, and not again in it
    m.node.consent_fetches.lock().unwrap().clear();
    let stranger = asks(kp(77).public_key(), &own);
    m.node.follow_asker(&stranger).await;
    let read = pages();
    let (ok, _, e) = m.node.process_consent_request(&stranger).await;
    assert!(!ok && e.is_some_and(|e| e.contains("not yet")));
    assert_eq!(pages(), read);
}

/// A ledger of ours whose own quorum is silent holds nobody up: the request that met it is told to
/// come back, the next winner's goes on another of our ledgers at once, and so does the first once
/// its join can no longer be recorded. One seat, one join: not while it still can, and what is
/// recorded late is what the next answer names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_goes_on_a_ledger_of_ours_that_takes_it() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    let m = &w.ms[0];
    let own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
    let own_id = hex::encode(own.id);
    let quorum: Vec<_> = (11..14).map(|s| (kp(s), "cd".repeat(32))).collect();
    let silent = with_vault(&w.net, &m.kp, "bcrt1qsilent", &quorum, 9000, RES, COL);
    let silent_id = hex::encode(silent.id);
    m.hold(&silent);
    let ask = |by: bitcoin::secp256k1::PublicKey, c: &Chain| {
        let params = serde_json::json!({
            "operator_pubkey": by.to_string(),
            "operator_ledger_id": hex::encode(c.id),
            "ledger_history":
                c.updates.iter().map(|u| STANDARD.encode(u.tlv_encode())).collect::<Vec<_>>(),
        });
        let mut req = request("consent_request", &silent_id, params);
        req.sender = by.x_only_public_key().0.to_string();
        req
    };
    let answer = async |req: &crate::nostr::LedgerRequest| {
        let began = std::time::Instant::now();
        let (ok, result, e) = m.node.process_consent_request(req).await;
        let at = result.map(|r| serde_json::from_str::<serde_json::Value>(&r).unwrap());
        let at = at.map(|r| r["member_ledger_id"].as_str().unwrap().to_string());
        assert_eq!(ok, at.is_some());
        (
            at.ok_or(e.unwrap_or_default()),
            began.elapsed().as_secs_f32(),
        )
    };
    let joins = |id: &str, theirs: &str| {
        let l = m.node.get_ledger(id).unwrap();
        l.state
            .joined_quorums
            .iter()
            .filter(|j| j.ledger_id == theirs)
            .count()
    };
    let first = ask(w.w.pk(), &w.chain);
    let other = Chain::open(&kp(55), "bcrt1qother", 0, 0);
    let second = ask(kp(55).public_key(), &other);

    let (said, _) = answer(&first).await;
    assert!(said.unwrap_err().contains("not yet"));
    let (said, took) = answer(&second).await;
    assert_eq!(said.as_ref(), Ok(&own_id));
    assert!(took < 1.0, "{took}");
    // its join may still land on the silent one
    assert!(answer(&first).await.0.unwrap_err().contains("not yet"));
    assert_eq!(joins(&own_id, &w.id), 0);

    // it did not
    let long_ago = std::time::Instant::now() - std::time::Duration::from_secs(60);
    m.node
        .joins_under_way
        .lock()
        .unwrap()
        .insert(w.id.clone(), long_ago);
    assert_eq!(answer(&first).await.0.as_ref(), Ok(&own_id));
    // asked again, the same join stands
    let before = m.node.get_ledger(&own_id).unwrap().state.sequence;
    assert_eq!(answer(&first).await.0.as_ref(), Ok(&own_id));
    assert_eq!(m.node.get_ledger(&own_id).unwrap().state.sequence, before);
    assert_eq!((joins(&own_id, &w.id), joins(&silent_id, &w.id)), (1, 0));

    // it did: a third winner's join is recorded on the silent ledger after we stopped waiting
    let late = Chain::open(&kp(56), "bcrt1qlate", 0, 0);
    let (third, late_id) = (ask(kp(56).public_key(), &late), hex::encode(late.id));
    m.node
        .joins_under_way
        .lock()
        .unwrap()
        .insert(late_id.clone(), std::time::Instant::now());
    assert!(answer(&third).await.0.unwrap_err().contains("not yet"));
    let mut silent = silent.clone();
    let join = LedgerOperation::QuorumJoin {
        operator_id: kp(56).public_key(),
        ledger_id: late_id.clone(),
        membership_expires: m.node.wallet.get_block_height().unwrap() + 1000,
    };
    silent.push(
        &m.kp,
        join,
        2000,
        &quorum.iter().map(|(k, _)| k).collect::<Vec<_>>(),
    );
    m.hold(&silent);
    assert_eq!(answer(&third).await.0.as_ref(), Ok(&silent_id));
    assert_eq!(joins(&own_id, &late_id), 0);

    // none left that takes one: said at once
    let now = std::time::Instant::now();
    m.node.stalled_joins.lock().unwrap().insert(own_id, now);
    let fourth = ask(
        kp(57).public_key(),
        &Chain::open(&kp(57), "bcrt1qnone", 0, 0),
    );
    let (said, took) = answer(&fourth).await;
    assert!(said.unwrap_err().contains("no ledger of ours takes a join"));
    assert!(took < 1.0, "{took}");
}

/// The day's bound on joins and the passing over of a silent ledger, together. Each of our ledgers
/// counts the joins recorded on it: what a silent one was asked for, or holds, uses up no other's
/// room. An ask that is refused, or whose join is on record, asks no quorum and starts no wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_days_joins_are_counted_where_they_are_and_a_refusal_waits_for_nobody() {
    use super::consent_bounds::PER_ASKER;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;
    let w = World::new(3, 2_000_000_000, 49_000_000).await;
    let m = &w.ms[0];
    let own_id = hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id);
    let quorum: Vec<_> = (11..14).map(|s| (kp(s), "cd".repeat(32))).collect();
    let mut silent = with_vault(&w.net, &m.kp, "bcrt1qsilent", &quorum, 9000, RES, COL);
    let silent_id = hex::encode(silent.id);
    let asker = kp(60);
    let theirs = |i: usize| Chain::open(&asker, &format!("bcrt1qtheirs{i}"), 0, 0);
    // the silent ledger has taken the asker's full share today
    for i in 100..100 + PER_ASKER {
        let join = LedgerOperation::QuorumJoin {
            operator_id: asker.public_key(),
            ledger_id: hex::encode(theirs(i).id),
            membership_expires: m.node.wallet.get_block_height().unwrap() + 1000,
        };
        let h = m.node.wallet.get_block_height().unwrap();
        silent.push(
            &m.kp,
            join,
            h,
            &quorum.iter().map(|(k, _)| k).collect::<Vec<_>>(),
        );
    }
    m.hold(&silent);
    let answer = async |i: usize| {
        let c = theirs(i);
        let params = serde_json::json!({
            "operator_pubkey": asker.public_key().to_string(),
            "operator_ledger_id": hex::encode(c.id),
            "ledger_history":
                c.updates.iter().map(|u| STANDARD.encode(u.tlv_encode())).collect::<Vec<_>>(),
        });
        let mut req = request("consent_request", &silent_id, params);
        req.sender = asker.x_only_public_key().0.to_string();
        let began = std::time::Instant::now();
        let (ok, result, e) = m.node.process_consent_request(&req).await;
        let at = result.map(|r| serde_json::from_str::<serde_json::Value>(&r).unwrap());
        let at = at.map(|r| r["member_ledger_id"].as_str().unwrap().to_string());
        assert_eq!(ok, at.is_some());
        (
            at.ok_or(e.unwrap_or_default()),
            began.elapsed().as_secs_f32(),
        )
    };
    let waits = |i: usize| {
        let id = hex::encode(theirs(i).id);
        m.node.joins_under_way.lock().unwrap().contains_key(&id)
    };
    let seq = || m.node.get_ledger(&own_id).unwrap().state.sequence;

    // over the bound there: refused at once, and its quorum is not asked
    let (said, took) = answer(0).await;
    assert!(said.unwrap_err().starts_with("not now"));
    assert!(
        took < 1.0 && !waits(0) && !m.node.joins_stall(&silent_id),
        "{took}"
    );
    // passed over, its eight count for nothing on our other ledger, which takes a full share too
    let now = std::time::Instant::now();
    m.node
        .stalled_joins
        .lock()
        .unwrap()
        .insert(silent_id.clone(), now);
    for i in 0..PER_ASKER {
        assert_eq!(answer(i).await.0.as_ref(), Ok(&own_id), "{i}");
    }
    let before = seq();
    let (said, took) = answer(PER_ASKER).await;
    assert!(said.unwrap_err().starts_with("not now"));
    assert!(
        took < 1.0 && !waits(PER_ASKER) && !m.node.joins_stall(&own_id),
        "{took}"
    );
    // one on record is granted as it stands, the bound reached and its ledger silent since
    m.node
        .stalled_joins
        .lock()
        .unwrap()
        .insert(own_id.clone(), now);
    let (said, took) = answer(3).await;
    assert_eq!(said.as_ref(), Ok(&own_id));
    assert!(took < 1.0 && !waits(3), "{took}");
    assert_eq!(answer(101).await.0.as_ref(), Ok(&silent_id));
    assert_eq!(seq(), before);
}

/// RUN for decision 62 (seat-consent, awaits the user): the winner has staged, since its acquire, its
/// own key in the other parity and two strangers whose keys it holds (their blobs signed by those keys,
/// the consent field zero, as `add` writes it), each with a membership far ahead. What the Rust winner's
/// own rotation then seats, who cosigns it, and what a former member's replica holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_a_winner_that_staged_its_own_keys() {
    use deposits_core::TlvDecode as _;
    let dummy = Chain::open(&kp(1), "bcrt1qx", 0, 0);
    // a TestNode's key, as TestNet derives it from its seed
    let tkp = |seed: u8| {
        let sk = crate::node_cli::derive_operator_secret(&[seed; 32], bitcoin::Network::Regtest)
            .unwrap();
        Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &sk)
    };
    let flipped = |k: PublicKey| {
        let mut b = k.serialize();
        b[0] ^= 1;
        PublicKey::from_slice(&b).unwrap()
    };
    let (me, s1, s2) = (tkp(2), tkp(50), tkp(51));
    let mut own = add(&dummy, &me, &me, &"ab".repeat(32), Some(9000));
    if let LedgerOperation::QuorumAddMember { quorum_member, .. } = &mut own {
        *quorum_member = flipped(me.public_key());
    }
    let alone = vec![
        own,
        add(&dummy, &me, &s1, &"ab".repeat(32), Some(9000)),
        add(&dummy, &me, &s2, &"ab".repeat(32), Some(9000)),
    ];
    let mut w = World::with(2, 2_000_000_000, 49_000_000, alone).await;
    assert_eq!(w.w.pk(), me.public_key(), "the winner is node 2");
    w.stranger(50, 40_000_000_000).await;
    w.stranger(51, 40_000_000_000).await;
    assert_eq!(
        w.outs.iter().map(|o| o.pk()).collect::<Vec<_>>(),
        vec![s1.public_key(), s2.public_key()]
    );
    let staged: Vec<String> =
        w.w.ledger(&w.id)
            .state
            .next_quorum_members
            .iter()
            .map(|m| m.pubkey.to_string()[..10].to_string())
            .collect();
    println!("RUN staged before the rotation: {staged:?}");
    println!(
        "RUN keys: winner {} (flipped {}), strangers {} {}, former members {:?}",
        &me.public_key().to_string()[..10],
        &flipped(me.public_key()).to_string()[..10],
        &s1.public_key().to_string()[..10],
        &s2.public_key().to_string()[..10],
        w.ms.iter()
            .map(|m| m.pk().to_string()[..10].to_string())
            .collect::<Vec<_>>()
    );
    let got = w.settle(8).await;
    if let Some(plan) = w.w.node.load_acquisition(&w.id) {
        let keys: Vec<String> = plan
            .vault
            .keys()
            .unwrap_or_default()
            .iter()
            .map(|k| k.to_string()[..10].to_string())
            .collect();
        println!("RUN the winner's plan funds a vault for {keys:?}");
    }
    println!(
        "RUN the claim is spent by {:?}",
        w.net.chain.spender(w.claim).map(|t| t.compute_txid())
    );
    if let (Err(_), Some(tx)) = (&got, w.net.chain.spender(w.claim)) {
        in_step(&w).await;
        let op = drafted(
            &w,
            OutPoint::new(tx.compute_txid(), 0),
            tx.output[0].value.to_sat(),
        );
        println!(
            "RUN a former member asked to cosign that QuorumBegin: {:?}",
            cosign_refusal(&w, &op).await
        );
        // the members caught up: the winner's own rotation again
        match w.settle(4).await {
            Ok(qb) => {
                let (_, _, _, members) = w.vault_of(&qb);
                println!(
                    "RUN then the winner's QuorumBegin seats {:?}",
                    members
                        .iter()
                        .map(|m| m.to_string()[..10].to_string())
                        .collect::<Vec<_>>()
                );
                let held = w.w.ledger(&w.id).history;
                let all = w.w.node.handler.complete_history(&w.id, held);
                if let Some(u) = all.iter().rev().find(|u| {
                    matches!(
                        LedgerOperation::tlv_decode(&u.message),
                        Ok(LedgerOperation::QuorumBegin { .. })
                    )
                }) {
                    println!(
                        "RUN cosigned by {:?}",
                        u.cosignatures
                            .iter()
                            .map(|c| c.cosigner_pubkey.to_string()[..10].to_string())
                            .collect::<Vec<_>>()
                    );
                }
            }
            Err(e) => println!("RUN still no QuorumBegin: {e}"),
        }
    }
    match &got {
        Ok(qb) => {
            let (_, _, _, members) = w.vault_of(qb);
            let names: Vec<String> = members
                .iter()
                .map(|m| m.to_string()[..10].to_string())
                .collect();
            println!("RUN the winner's QuorumBegin seats {names:?}");
            println!(
                "RUN former members: {:?}",
                w.ms.iter()
                    .map(|m| m.pk().to_string()[..10].to_string())
                    .collect::<Vec<_>>()
            );
            let held = w.w.ledger(&w.id).history;
            let all = w.w.node.handler.complete_history(&w.id, held);
            if let Some(u) = all.iter().rev().find(|u| {
                matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::QuorumBegin { .. })
                )
            }) {
                println!(
                    "RUN cosigned by {:?}",
                    u.cosignatures
                        .iter()
                        .map(|c| c.cosigner_pubkey.to_string()[..10].to_string())
                        .collect::<Vec<_>>()
                );
            }
        }
        Err(e) => println!("RUN no QuorumBegin: {e}"),
    }
}
