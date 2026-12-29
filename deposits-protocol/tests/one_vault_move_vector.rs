//! DEP-23 §3, §6 and §8.3 against the vectors cl-deposits generates: the vault of a quorum's
//! members and standbys, the move of a removal for fraud (every rung, byte for byte), and the
//! draw of an `OperatorSeat`. Nothing here folds a ledger: the amounts are read off the records.

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{OutPoint, Txid};
use deposits_protocol::onevault::{self, RemovalCase, Vault};
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::SignedLedgerUpdate;
use deposits_protocol::LedgerOperation;
use serde_json::Value;

fn update(v: &Value) -> SignedLedgerUpdate {
    SignedLedgerUpdate::tlv_decode(&hex::decode(v.as_str().unwrap()).unwrap()).unwrap()
}
fn h32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn key(v: &Value) -> PublicKey {
    PublicKey::from_slice(&hex::decode(v.as_str().unwrap()).unwrap()).unwrap()
}
fn keys(v: &Value) -> Vec<PublicKey> {
    v.as_array().unwrap().iter().map(key).collect()
}

#[test]
fn a_removal_for_fraud_and_its_move() {
    let v: Value = serde_json::from_str(include_str!("vectors/removal_fraud.json")).unwrap();
    let ledger: Vec<SignedLedgerUpdate> =
        v["ledger"].as_array().unwrap().iter().map(update).collect();
    let removal = update(&v["removal"]);

    // the vault the ledger's QuorumBegin made: its members and standbys, T = 3 of 5
    let (begin, vault_keys, reserves, collateral, feerate) = ledger
        .iter()
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message).unwrap() {
            LedgerOperation::QuorumBegin {
                quorum_members,
                quorum_standbys,
                ledger_hash,
                reserves_id,
                amount,
                collateral_amount,
                reference_feerate,
                ..
            } => {
                let keys: Vec<PublicKey> = quorum_members
                    .iter()
                    .chain(&quorum_standbys)
                    .map(|m| m.pubkey)
                    .collect();
                let vault = Vault::build(&keys, ledger_hash).unwrap();
                assert!(
                    vault.is_named(&reserves_id),
                    "reserves_id is the vault's address"
                );
                Some((vault, keys, amount, collateral_amount, reference_feerate))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!((begin.chain_keys.len(), begin.threshold), (5, 3));
    let sv = &v["spent_vault"];
    assert_eq!(
        hex::encode(begin.script_pubkey().as_bytes()),
        sv["script"].as_str().unwrap()
    );
    assert_eq!(1000 * sv["sats"].as_u64().unwrap(), reserves + collateral);

    let LedgerOperation::QuorumRemoval {
        quorum_members,
        quorum_standbys,
        ledger_hash,
        reserves_id,
        amount,
        collateral_amount,
        removed_keys,
        rotation_rungs,
        vacate_reason,
        ..
    } = LedgerOperation::tlv_decode(&removal.message).unwrap()
    else {
        panic!("not a QuorumRemoval");
    };
    assert_eq!(vacate_reason, Some(1));
    assert_eq!(
        ledger_hash, removal.previous_hash,
        "ledger_hash is the chain hash it extends"
    );

    // the vault of the keys left
    let left: Vec<PublicKey> = quorum_members
        .iter()
        .chain(&quorum_standbys)
        .map(|m| m.pubkey)
        .collect();
    let next = Vault::build(&left, ledger_hash).unwrap();
    assert!(
        next.is_named(&reserves_id),
        "reserves_id is the vault of the keys left"
    );

    // §6: no deposit holds anything, so nothing is owed
    let plan = onevault::ledger_removal_plan(
        RemovalCase::Fraud,
        reserves,
        collateral,
        0,
        vault_keys.len(),
        feerate,
        &[],
        vault_keys.len() - removed_keys.len(),
        0,
        None,
        0,
    )
    .unwrap();
    assert_eq!(plan.reserves_msats, amount);
    assert_eq!(plan.collateral_msats, collateral_amount);
    assert_eq!(
        plan.reserves_msats,
        v["reserves_amount_msats"].as_u64().unwrap()
    );

    let spent = OutPoint {
        txid: Txid::from_byte_array(h32(&sv["txid"])),
        vout: sv["vout"].as_u64().unwrap() as u32,
    };
    let stakes = onevault::stake_scripts(RemovalCase::Fraud, &vault_keys, &removed_keys, None);
    let want = v["rungs"].as_array().unwrap();
    assert_eq!(plan.rungs.len(), want.len());
    assert_eq!(want.len(), 4);
    for (i, (rung, w)) in plan.rungs.iter().zip(want).enumerate() {
        let tx = onevault::build_removal(
            spent,
            None,
            &next.script_pubkey(),
            &stakes,
            rung,
            &removal.previous_hash,
        )
        .unwrap();
        let outs: Vec<(u64, String)> = tx
            .output
            .iter()
            .map(|o| (o.value.to_sat(), hex::encode(o.script_pubkey.as_bytes())))
            .collect();
        let want_outs: Vec<(u64, String)> = w["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                (
                    o["sats"].as_u64().unwrap(),
                    o["script"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(outs, want_outs, "rung {i}: outputs");
        assert_eq!(
            hex::encode(onevault::txid_bytes(&tx.compute_txid())),
            w["txid"].as_str().unwrap(),
            "rung {i}: txid"
        );
        assert_eq!(rotation_rungs[i], onevault::txid_bytes(&tx.compute_txid()));
        // the file's transaction carries an empty witness per input; without them, the same bytes
        let theirs: bitcoin::Transaction =
            bitcoin::consensus::deserialize(&hex::decode(w["tx"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(serialize(&tx), {
            let mut t = theirs.clone();
            t.input.iter_mut().for_each(|i| i.witness.clear());
            serialize(&t)
        });
        assert_eq!(onevault::anchor_of(&tx), Some(removal.previous_hash));
    }
}

#[test]
fn the_draw_of_an_operator_seat() {
    let v: Value = serde_json::from_str(include_str!("vectors/operator_seat.json")).unwrap();
    let id = h32(&v["ledger_id"]);
    let (members, standbys) = (keys(&v["members"]), keys(&v["standbys"]));
    assert_eq!(
        v["succession_blocks"].as_u64().unwrap(),
        u64::from(onevault::SUCCESSION_BLOCKS)
    );
    assert_eq!(
        v["final_depth"].as_u64().unwrap(),
        u64::from(onevault::final_depth(bitcoin::Network::Bitcoin))
    );
    let r1 = &v["round_1"];
    assert_eq!(
        r1["deciding_block_height"].as_u64().unwrap(),
        v["removal_block_height"].as_u64().unwrap() + v["final_depth"].as_u64().unwrap()
    );
    let mut drawn: Vec<PublicKey> = vec![];
    for r in [r1, &v["round_2"]] {
        let hash = h32(&r["deciding_block_hash"]);
        // every key named a cap that meets the floor
        let (candidates, again) =
            onevault::succession_candidates(&members, &standbys, &drawn, &|_| u64::MAX, 0);
        assert!(!again);
        assert_eq!(candidates, keys(&r["candidates"]));
        let seed = onevault::succession_seed(&id, &hash);
        assert_eq!(seed, h32(&r["seed"]));
        let scores: Vec<String> = candidates
            .iter()
            .map(|k| hex::encode(onevault::succession_score(&seed, k)))
            .collect();
        let want: Vec<String> = r["scores"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect();
        assert_eq!(scores, want);
        let winner = onevault::draw_winner(&id, &hash, &candidates).unwrap();
        assert_eq!(winner, key(&r["winner"]));
        drawn.push(winner);
    }
    let d1 = r1["deciding_block_height"].as_u64().unwrap() as u32;
    assert_eq!(
        onevault::round_end(d1, true, false, false).map(u64::from),
        v["round_2"]["deciding_block_height"].as_u64()
    );
    let seat = update(&v["operator_seat"]);
    assert_eq!(seat.operator_id, key(&r1["winner"]));

    // a pool with no member left draws its standbys; with nobody left, the drawn again
    let (c, again) = onevault::succession_candidates(&members, &standbys, &members, &|_| 1, 0);
    assert_eq!((c, again), (standbys.clone(), false));
    let all: Vec<PublicKey> = members.iter().chain(&standbys).copied().collect();
    let (c, again) = onevault::succession_candidates(&members, &standbys, &all, &|_| 1, 0);
    assert_eq!((c, again), (members.clone(), true));
    let (c, _) = onevault::succession_candidates(&members, &standbys, &[], &|_| 1, 2);
    assert!(
        c.is_empty(),
        "no key's succession_max_msats meets the floor"
    );
}
