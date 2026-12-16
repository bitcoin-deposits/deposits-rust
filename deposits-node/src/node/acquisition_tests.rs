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

const RES: u64 = 20_000_000_000;
const COL: u64 = 30_000_000_000;

/// `kp`'s consent to a seat in `c`'s next quorum under `by`.
pub(super) fn add(c: &Chain, by: &Keypair, kp: &Keypair, lid: &str, until: Option<u32>) -> LedgerOperation {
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

fn kp(seed: u8) -> Keypair {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[seed; 32]).unwrap(),
    )
}

/// A chain of `by`'s with a funded vault of `members`, until `expiry`.
pub(super) fn with_vault(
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

/// The confiscation of `vault`, `sats` of it in a lottery's output, confirmed.
fn confiscated(net: &TestNet, vault: OutPoint, sats: u64) -> OutPoint {
    let tx = spend_of(
        vault,
        bitcoin::Witness::new(),
        kp(97).x_only_public_key().0,
        sats,
    );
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
    let key = by.x_only_public_key().0;
    let leaf = bitcoin::script::Builder::new()
        .push_x_only_key(&key)
        .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
        .into_script();
    let witness = bitcoin::Witness::from_slice(&[&[7; 64][..], leaf.as_bytes(), &[0xc0; 33][..]]);
    let mut tx = spend_of(lottery, witness, key, sats);
    tx.output[0].script_pubkey = to;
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
        let lottery = confiscated(&net, OutPoint::new(c_vault(&c), 0), sats + 500);
        let claim = claimed(&net, lottery, &w.kp, w.script(), sats);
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
                    confiscation_txid: Some(*lottery.txid.as_ref()),
                },
                1990,
            ),
        ] {
            c.push(&w.kp, op, h, &[]);
        }
        for op in alone {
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
    assert_eq!(reserves + collateral, 25_000_000_000);
    assert!(reserves >= RES && collateral * 5 >= reserves + collateral);
    assert_eq!(
        w.net.chain.spender(coin).map(|t| t.compute_txid()),
        Some(vault.txid)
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

fn request(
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
    let req = request("cosign_update", &w.id, params);
    let (ok, _, e) = m.node.process_cosign_request(&req).await;
    (!ok).then(|| e.unwrap_or_default())
}

/// Until every replica is at the winner's tip.
async fn in_step(w: &World) {
    for _ in 0..200 {
        let tip = w.w.ledger(&w.id).hash();
        if w.ms.iter().all(|m| m.ledger(&w.id).hash() == tip) {
            return;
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
    assert!(e.contains("below the 2000000000 msat"), "{e}");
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
        let req = request(
            "consent_request",
            &own,
            serde_json::json!({
                "operator_pubkey": kp(77).public_key().to_string(),
                "operator_ledger_id": w.id,
                "ledger_history": history,
            }),
        );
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
        d.push(&op, qb, 2000, &[]);
        let u = d.updates.last().unwrap();
        let params = serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
        });
        let req = request("cosign_update", &id, params);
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
    }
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
