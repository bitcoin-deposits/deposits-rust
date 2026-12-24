//! DEP-03 §Rotation ordering: the ladder a final rotating QuorumBegin records is derivable from
//! the ledger before it, so an operator that lost its plan (a restart: signet ledgers L and D,
//! 2026-12) rebuilds exactly the rungs it must sign, tier included, from the QuorumBegin alone.

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::{Network, OutPoint, Txid};
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
use deposits_core::rotation_order::{find_recorded_ladder, names_ladder};
use deposits_core::tapscript_reserves::{build_rotation_ladder, RotationTxParams, VoterSet};
use deposits_core::types::{LedgerState, SignedLedgerUpdate};
use deposits_protocol::tlv::TlvEncode;

fn pk(i: u8) -> PublicKey {
    PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[i; 32]).unwrap())
}

fn addr(i: u8) -> bitcoin::Address {
    bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(pk(i)), Network::Regtest)
}

const RULESET: &str = "cltv-offset-v2";

fn qb(expiry: u32, rungs: Vec<[u8; 32]>, reserves_id: String) -> LedgerOperation {
    LedgerOperation::QuorumBegin {
        reserves_id,
        spending_txid: rungs.first().copied().unwrap_or([0xAB; 32]),
        new_outpoint_txid: rungs.first().copied().unwrap_or([0xAB; 32]),
        new_outpoint_vout: 0,
        amount: 40_000_000_000,
        quorum_expiry: expiry,
        ledger_hash: [7; 32],
        quorum_members: [2u8, 3, 4]
            .iter()
            .map(|i| QuorumMemberRef::new(pk(*i), String::new()))
            .collect(),
        collateral_amount: 10_000_000_000,
        protocol_version: Some(RULESET.into()),
        collateral_return: None,
        quorum_standbys: Vec::new(),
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
        rotation_rungs: rungs,
        max_op_expiry_blocks: None,
    }
}

fn update(seq: u64, op: &LedgerOperation) -> SignedLedgerUpdate {
    SignedLedgerUpdate {
        message_type: 1,
        message: op.tlv_encode(),
        operator_id: pk(1),
        ledger_id: [0x12; 32],
        sequence_number: seq,
        previous_hash: [0; 32],
        content_hash: [0; 32],
        block_height: 0,
        block_hash: [0; 32],
        operator_signature: [0; 64],
        cosignatures: Vec::new(),
    }
}

#[test]
fn the_recorded_ladder_is_rebuilt_from_the_quorum_begin_alone() {
    // fixtures that open with an update not deriving their ledger id (custody::SYNTHETIC_ORIGIN)
    deposits_core::custody::SYNTHETIC_ORIGIN.store(true, std::sync::atomic::Ordering::Relaxed);
    let open = LedgerOperation::LedgerOpen {
        operator_id: pk(1),
        reserves_id: addr(9).to_string(),
        genesis_block: 0,
        reserves_amount: 0,
        collateral_amount: 0,
        protocol_version: None,
    };
    let gov_expiry = 1000;
    let gov = qb(gov_expiry, vec![], addr(9).to_string());
    let history = vec![update(0, &open), update(1, &gov)];
    let state = LedgerState::new(pk(1), addr(9).to_string(), 0);

    // The operator planned at a height where tier 1 was open (a rotation past expiry).
    let voters = VoterSet::new(pk(1), vec![pk(2), pk(3), pk(4)]);
    let config = (deposits_core::ruleset::resolve_or_current(Some(RULESET)).tier_config_factory)(
        voters.total_count(),
        gov_expiry,
    );
    assert!(config.tiers.len() >= 2);
    let tier = 1;
    let height = config.tiers[tier].timelock_blocks + 5;
    let vault = (OutPoint::new(Txid::from_byte_array([0xAB; 32]), 0), 50_000_000);
    let anchor = [0x5A; 32];
    let new_vault = addr(8);
    let planned = build_rotation_ladder(
        &RotationTxParams {
            vault: vault.0,
            vault_sats: vault.1,
            voters: voters.total_count(),
            feerate_sat_vb: state.rotation_feerate(),
            lock_time: config.tiers[tier].timelock_blocks,
            new_vault_spk: new_vault.script_pubkey(),
            splice_in: None,
            splice_vault: false,
            extra_outputs: Vec::new(),
            anchor,
            rung: 0,
        },
        10_000_000_000,
        deposits_core::tapscript_reserves::ROTATION_RUNGS,
    )
    .unwrap();
    let txids: Vec<[u8; 32]> = planned
        .iter()
        .map(|t| t.compute_txid().to_byte_array())
        .collect();
    let recorded = qb(height + 1000, txids, new_vault.to_string());
    assert!(names_ladder(&recorded, &planned));

    // After a restart: nothing but the ledger and the chain.
    let (found_tier, ladder) = find_recorded_ladder(
        &history,
        &state,
        height,
        &recorded,
        Network::Regtest,
        None,
        Some(vault),
        anchor,
    )
    .expect("the recorded ladder rebuilds");
    assert_eq!(found_tier, tier);
    assert_eq!(ladder.rungs, planned);
    assert_eq!(ladder.params.vault, vault.0);
    assert_eq!(ladder.params.lock_time, config.tiers[tier].timelock_blocks);

    // A different anchor (a QuorumBegin on another tip) names another ladder: no tier rebuilds it.
    assert!(find_recorded_ladder(
        &history,
        &state,
        height,
        &recorded,
        Network::Regtest,
        None,
        Some(vault),
        [0; 32],
    )
    .is_err());
    // A QuorumBegin that records no rotation has nothing to rebuild.
    assert!(find_recorded_ladder(
        &history,
        &state,
        height,
        &qb(height + 1000, vec![], new_vault.to_string()),
        Network::Regtest,
        None,
        Some(vault),
        anchor,
    )
    .is_err());
}
