//! DEP-23 on the wire: every update in the one-vault vectors cl-deposits generates
//! (`inspect/gen-onevault-vectors.lisp`) decodes, its operation re-encodes to the bytes it was
//! signed over, and the update re-encodes to the bytes of the file. `QuorumRemoval` (disc 120),
//! `OperatorSeat` (disc 121) and the DEP-23 fields of `QuorumBegin` and `QuorumAddMember` are all
//! among them.

use deposits_protocol::tlv::{TlvDecode, TlvEncode};
use deposits_protocol::types::SignedLedgerUpdate;
use deposits_protocol::LedgerOperation;
use serde_json::Value;
use std::collections::BTreeMap;

const FILES: &[(&str, &str)] = &[
    ("operator_seat", include_str!("vectors/operator_seat.json")),
    ("removal_fraud", include_str!("vectors/removal_fraud.json")),
    (
        "fold_passed_over",
        include_str!("vectors/fold_passed_over.json"),
    ),
    (
        "fold_staging_cosign",
        include_str!("vectors/fold_staging_cosign.json"),
    ),
    (
        "vault_signature_refusal",
        include_str!("vectors/vault_signature_refusal.json"),
    ),
    (
        "linked_dereliction",
        include_str!("vectors/linked_dereliction.json"),
    ),
    ("record_drafts", include_str!("vectors/record_drafts.json")),
    (
        "lapsed_dereliction",
        include_str!("vectors/lapsed_dereliction.json"),
    ),
];

/// Every string of the file that is a signed update: long, hex, and decoding as one.
fn updates_of(v: &Value, out: &mut Vec<Vec<u8>>) {
    match v {
        Value::String(s) if s.len() > 300 && s.len() % 2 == 0 => {
            if let Ok(bytes) = hex::decode(s) {
                if SignedLedgerUpdate::tlv_decode(&bytes).is_ok() {
                    out.push(bytes);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| updates_of(x, out)),
        Value::Object(o) => o.values().for_each(|x| updates_of(x, out)),
        _ => {}
    }
}

#[test]
fn every_update_round_trips() {
    let mut seen: BTreeMap<u8, usize> = BTreeMap::new();
    for (name, text) in FILES {
        let v: Value = serde_json::from_str(text).unwrap();
        let mut updates = Vec::new();
        updates_of(&v, &mut updates);
        assert!(!updates.is_empty(), "{name}: no updates");
        for bytes in updates {
            let u = SignedLedgerUpdate::tlv_decode(&bytes).unwrap();
            assert_eq!(
                u.tlv_encode(),
                bytes,
                "{name}: seq {} re-encodes",
                u.sequence_number
            );
            u.verify_operator_signature()
                .unwrap_or_else(|e| panic!("{name}: seq {}: {e}", u.sequence_number));
            let op = LedgerOperation::tlv_decode(&u.message)
                .unwrap_or_else(|e| panic!("{name}: seq {}: {e}", u.sequence_number));
            // The quorum operations are this test's subject. (A DepositOpen that carries
            // receive_requires_sig = false explicitly is re-encoded without it.)
            if matches!(op.discriminant(), 12 | 43 | 44 | 120 | 121) {
                assert_eq!(
                    hex::encode(op.tlv_encode()),
                    hex::encode(&u.message),
                    "{name}: seq {}: operation {} re-encodes",
                    u.sequence_number,
                    op.discriminant()
                );
            }
            *seen.entry(op.discriminant()).or_default() += 1;
        }
    }
    for disc in [12u8, 43, 44, 120, 121] {
        assert!(
            seen.contains_key(&disc),
            "no operation {disc} in the vectors"
        );
    }
}

#[test]
fn the_removal_and_the_seat_decode_to_their_fields() {
    let v: Value = serde_json::from_str(include_str!("vectors/removal_fraud.json")).unwrap();
    let u = SignedLedgerUpdate::tlv_decode(&hex::decode(v["removal"].as_str().unwrap()).unwrap())
        .unwrap();
    let LedgerOperation::QuorumRemoval {
        amount,
        collateral_amount,
        quorum_members,
        quorum_standbys,
        removed_keys,
        removal_proofs,
        vacate_reason,
        rotation_rungs,
        new_outpoint_txid,
        ..
    } = LedgerOperation::tlv_decode(&u.message).unwrap()
    else {
        panic!("not a QuorumRemoval");
    };
    let keys = |k: &str| -> Vec<String> {
        v[k].as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect()
    };
    let hexes = |ms: &[deposits_protocol::messages::QuorumMemberRef]| -> Vec<String> {
        ms.iter()
            .map(|m| hex::encode(m.pubkey.serialize()))
            .collect()
    };
    assert_eq!(
        hex::encode(u.operator_id.serialize()),
        v["recorder"].as_str().unwrap()
    );
    assert_eq!(vacate_reason, Some(1));
    assert!(removed_keys.is_empty());
    assert!(removal_proofs.is_some());
    assert_eq!(hexes(&quorum_members), keys("quorum_members"));
    assert_eq!(hexes(&quorum_standbys), keys("quorum_standbys"));
    assert!(quorum_members
        .iter()
        .chain(&quorum_standbys)
        .all(|m| m.member_ledger_id.len() == 64));
    assert_eq!(amount, v["reserves_amount_msats"].as_u64().unwrap());
    assert_eq!(
        collateral_amount,
        v["collateral_amount_msats"].as_u64().unwrap()
    );
    let rungs: Vec<String> = v["rungs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["txid"].as_str().unwrap().into())
        .collect();
    assert_eq!(
        rotation_rungs.iter().map(hex::encode).collect::<Vec<_>>(),
        rungs
    );
    assert_eq!(hex::encode(new_outpoint_txid), rungs[0]);

    let v: Value = serde_json::from_str(include_str!("vectors/operator_seat.json")).unwrap();
    let u =
        SignedLedgerUpdate::tlv_decode(&hex::decode(v["operator_seat"].as_str().unwrap()).unwrap())
            .unwrap();
    let LedgerOperation::OperatorSeat {
        removal_hash,
        deciding_block_hash,
        deciding_block_height,
    } = LedgerOperation::tlv_decode(&u.message).unwrap()
    else {
        panic!("not an OperatorSeat");
    };
    assert_eq!(
        hex::encode(removal_hash),
        v["removal_hash"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(deciding_block_hash),
        v["round_1"]["deciding_block_hash"].as_str().unwrap()
    );
    assert_eq!(
        u64::from(deciding_block_height),
        v["round_1"]["deciding_block_height"].as_u64().unwrap()
    );
    assert_eq!(
        hex::encode(u.operator_id.serialize()),
        v["round_1"]["winner"].as_str().unwrap()
    );
    let ledger = v["ledger"].as_array().unwrap();
    let removal = SignedLedgerUpdate::tlv_decode(
        &hex::decode(ledger.last().unwrap().as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        removal.compute_hash(),
        removal_hash,
        "removal_hash is the removal's content hash"
    );
}

/// DEP-23 §11 rule 3: a `TransferComplete` may name the fee collected "in the same `fee`
/// field" as the `TransferLock` (TLV 12, eight bytes). These are the bytes cl-deposits'
/// `encode-operation` gives for a completion of transfer 04…04 with the witness 07…07: with
/// no fee, with a fee of 20, of 0 (named, and not the same as none), and of 100002 beside the
/// four balance declarations. Each decodes to its fields and encodes back to the same bytes.
#[test]
fn a_completion_carries_the_fee_it_names_in_the_locks_field() {
    use deposits_protocol::messages::BalanceCommitment;
    let id = "dc20".to_owned() + &"04".repeat(32);
    let witness = "e0220120".to_owned() + &"07".repeat(32);
    let cases: [(String, Option<u64>, Option<(u64, u64)>); 4] = [
        (format!("000147{id}{witness}"), None, None),
        (format!("0001470c080000000000000014{id}{witness}"), Some(20), None),
        (format!("0001470c080000000000000000{id}{witness}"), Some(0), None),
        (
            format!(
                "0001470c0800000000000186a2{id}df08000000003e9433de{witness}\
                 e1080000000000000000e3080000000002faf080e5080000000000000000"
            ),
            Some(100_002),
            Some((1_049_899_998, 50_000_000)),
        ),
    ];
    for (hex_bytes, named, balances) in cases {
        let bytes = hex::decode(&hex_bytes).unwrap();
        let op = LedgerOperation::tlv_decode(&bytes).unwrap();
        let LedgerOperation::TransferComplete {
            transfer_id,
            script_witness,
            fee,
            commitment,
            dest_commitment,
        } = &op
        else {
            panic!("not a TransferComplete: {hex_bytes}")
        };
        assert_eq!(*transfer_id, [4; 32]);
        assert_eq!(script_witness.stack, vec![vec![7u8; 32]]);
        assert_eq!(*fee, named, "{hex_bytes}");
        let declared = |c: &Option<BalanceCommitment>| c.as_ref().map(|c| (c.balance_after, c.locked_after));
        assert_eq!(declared(commitment), balances.map(|(b, _)| (b, 0)));
        assert_eq!(declared(dest_commitment), balances.map(|(_, d)| (d, 0)));
        assert_eq!(hex::encode(op.tlv_encode()), hex_bytes.replace(' ', ""));
    }
}
