//! DEP-06 §Phase 4 "The acquirer's rotation" over whole nodes (test_net.rs): the winner, the
//! members and the strangers each answer through their request handlers.

use super::acquisition_rules::VaultSpec;
use super::test_net::{ops, Chain, TestNet, TestNode};
use super::*;
use bitcoin::secp256k1::Keypair;
use bitcoin::{OutPoint, Txid};
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};

const RES: u64 = 20_000_000_000;
const COL: u64 = 30_000_000_000;

/// `kp`'s consent to a seat in `c`'s next quorum under `by`.
fn add(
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

fn begin(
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

fn kp(seed: u8) -> Keypair {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[seed; 32]).unwrap())
}

/// A chain of `by`'s with a funded vault of `members`, until `expiry`.
fn with_vault(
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
    let op = begin(out.address.to_string(), vault, &spec, refs, amount, collateral);
    let signers: Vec<&Keypair> = members.iter().map(|(m, _)| m).collect();
    c.push(by, op, 21, &signers);
    c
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
            30,
            &signers,
        );
        c.push(
            &op,
            LedgerOperation::OnchainCredit {
                txid: [9; 32],
                vout: 0,
                deposit_id,
                amount: owed,
                funding_address: "bcrt1qfund".into(),
                commitment: None,
            },
            31,
            &signers,
        );
        let lvs = c.updates.len() as u64 - 1;
        let claim = net.chain.fund(w.script(), sats);
        for (op, h) in [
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
                    confiscation_txid: Some([4; 32]),
                },
                1990,
            ),
        ] {
            c.push(&w.kp, op, h, &[]);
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
            t.node.nostr.publish_ledger_advertisement(&ad).await.unwrap();
        }
        self.outs.push(t);
        self.outs.len() - 1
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
        ops(&self.w.ledger(&self.id).history[self.chain.updates.len()..])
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
        use bitcoin::hashes::Hash;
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
