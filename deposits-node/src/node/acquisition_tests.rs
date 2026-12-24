//! What the node tests over whole nodes (test_net.rs) share: a chain with a funded vault, a
//! member's consent to a seat, and a request as a handler takes it.

use super::test_net::{ops, Chain, TestNet};
use super::*;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, PublicKey};
use bitcoin::{Network, OutPoint, ScriptBuf, Txid};
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};

const RES: u64 = 20_000_000_000;
const COL: u64 = 30_000_000_000;

/// A vault by the fields its script is built from, as a `QuorumBegin` declares it; the operator
/// and the network complete it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct VaultSpec {
    /// 33-byte keys, hex.
    pub members: Vec<String>,
    pub quorum_expiry: u32,
    pub ledger_hash: String,
    pub protocol_version: String,
}

impl VaultSpec {
    pub(crate) fn keys(&self) -> Result<Vec<PublicKey>, String> {
        self.members
            .iter()
            .map(|m| m.parse().map_err(|e| format!("member key: {e}")))
            .collect()
    }

    pub(crate) fn hash(&self) -> Result<[u8; 32], String> {
        hex::decode(&self.ledger_hash)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| "ledger_hash is not 32 bytes of hex".into())
    }

    /// The vault it declares: DEP-23 §3's one vault of its members and the [`standbys`] that
    /// complete their shape. The operator holds no key of it.
    pub(crate) fn output(&self, _operator: &PublicKey, network: Network) -> Result<VaultOut, String> {
        let mut keys = self.keys()?;
        keys.extend(standbys(keys.len()).iter().map(|(k, _)| k.public_key()));
        let vault = deposits_core::onevault::Vault::build(&keys, self.hash()?)?;
        Ok(VaultOut {
            address: vault.address(network),
        })
    }
}

/// A vault's output: where it is paid.
pub(crate) struct VaultOut {
    pub address: bitcoin::Address,
}

impl VaultOut {
    pub(crate) fn script_pubkey(&self) -> ScriptBuf {
        self.address.script_pubkey()
    }
}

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
        role: None,
        succession_max_msats: None,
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
    let quorum_standbys = standbys(refs.len())
        .iter()
        .map(|(m, l)| QuorumMemberRef::new(m.public_key(), l.clone()))
        .collect();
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
        collateral_return: None,
        quorum_standbys,
    }
}

pub(crate) fn kp(seed: u8) -> Keypair {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[seed; 32]).unwrap(),
    )
}

/// The standbys [`with_vault`] seats beside `n` members to make a shape of DEP-23 §2: keys
/// nobody runs a node for.
pub(crate) fn standbys(n: usize) -> Vec<(Keypair, String)> {
    let count = match n {
        3 => 2,
        5 | 7 => 4,
        _ => 0,
    };
    (0..count)
        .map(|i| (kp(240 + i as u8), hex::encode([240 + i as u8; 32])))
        .collect()
}

/// Stage the [`standbys`] of a quorum of `n` on `c`, as `by` does at `height`.
pub(crate) fn stage_standbys(c: &mut Chain, by: &Keypair, n: usize, height: u32, signers: &[&Keypair]) {
    for (m, lid) in &standbys(n) {
        let mut op = add(c, by, m, lid, None);
        if let LedgerOperation::QuorumAddMember { role, .. } = &mut op {
            *role = Some(1);
        }
        c.push(by, op, height, signers);
    }
}

/// A chain of `by`'s with a funded vault of `members`, until `expiry`: the one vault of DEP-23
/// §3 over `members` and the [`standbys`] that complete their shape.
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
    stage_standbys(&mut c, by, members.len(), 20, &[]);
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

