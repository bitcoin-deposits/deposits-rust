//! DEP-06 §Phase 4 "The acquirer's rotation": a ledger that has changed hands once, rotated by its
//! custodian and disputed again. Vector `tests/vectors/second_dispute.json`, built by cl-deposits'
//! nodes and shared byte for byte. What a judge reads from the updates alone (the operator, the
//! fork point, the vault, the voters, the anchor) and the custodian's recorded rotation.

use std::str::FromStr;

use bitcoin::hashes::Hash;
use bitcoin::{Network, OutPoint, Transaction, Txid};
use deposits_core::custody::{as_of_enter, as_of_vault, settled, Acquisition, Custody};
use deposits_core::messages::LedgerOperation;
use deposits_core::rotation_order::{
    dispute_anchor, dispute_scope, find_recorded_ladder, lottery_recovery_voters, vault_at_fork,
};
use deposits_core::tapscript_reserves::{anchor_of, TapscriptReservesBuilder, VoterSet};
use deposits_core::types::LedgerState;
use deposits_core::vault_spend::rotation_answer;
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use serde_json::Value;

fn vector() -> Value {
    serde_json::from_str(include_str!("vectors/second_dispute.json")).unwrap()
}

fn update(hex_: &Value) -> SignedLedgerUpdate {
    SignedLedgerUpdate::tlv_decode(&hex::decode(hex_.as_str().unwrap()).unwrap()).unwrap()
}

fn updates(v: &Value) -> Vec<SignedLedgerUpdate> {
    v["updates"]
        .as_array()
        .unwrap()
        .iter()
        .map(update)
        .collect()
}

/// The updates that existed when the dispute `which` had armed.
fn then(v: &Value, which: &str) -> Vec<SignedLedgerUpdate> {
    let n = v[which]["updates"].as_u64().unwrap() as usize;
    updates(v)[..n].to_vec()
}

/// The chain below `tip`, oldest first, by its hash links: a replica's history.
fn chain_below(all: &[SignedLedgerUpdate], tip: &SignedLedgerUpdate) -> Vec<SignedLedgerUpdate> {
    let mut out: Vec<SignedLedgerUpdate> = Vec::new();
    let mut want = tip.previous_hash;
    while let Some(u) = all.iter().find(|u| u.chain_hash() == want) {
        want = u.previous_hash;
        out.push(u.clone());
        if u.sequence_number == 0 {
            break;
        }
    }
    out.reverse();
    out
}

fn vault_of(e: &Value) -> OutPoint {
    OutPoint::new(
        Txid::from_str(e["vault"]["txid"].as_str().unwrap()).unwrap(),
        e["vault"]["vout"].as_u64().unwrap() as u32,
    )
}

/// The voters, the vault and the anchor `ups` give, against the vector's.
fn check_dispute(e: &Value, ups: &[SignedLedgerUpdate], name: &str) {
    let scoped = dispute_scope(ups);
    assert_eq!(vault_at_fork(&scoped), Some(vault_of(e)), "{name}: vault");
    let (voters, threshold) = lottery_recovery_voters(&scoped).expect("voters");
    let mut got: Vec<String> = voters.iter().map(|k| k.to_string()).collect();
    got.sort();
    assert_eq!(serde_json::json!(got), e["voters"], "{name}: voters");
    assert_eq!(threshold as u64, e["threshold"].as_u64().unwrap(), "{name}");
    assert_eq!(
        hex::encode(dispute_anchor(&scoped).expect("anchor")),
        e["anchor"].as_str().unwrap(),
        "{name}: anchor"
    );
}

#[test]
fn the_first_dispute_is_the_first_operators() {
    let v = vector();
    check_dispute(&v["first"], &then(&v, "first"), "first");
}

#[test]
fn the_second_dispute_is_the_custodians() {
    let v = vector();
    check_dispute(&v["second"], &then(&v, "second"), "second");
}

/// A custodian that rotated twice and then equivocated (`custodian_cycle.json`): the vault disputed
/// is the second rotation's, the key in its script the custodian's, and so from every update since.
#[test]
fn a_cheating_custodians_dispute_is_of_its_latest_vault() {
    let v: Value = serde_json::from_str(include_str!("vectors/custodian_cycle.json")).unwrap();
    let e = &v["dispute"];
    check_dispute(e, &then(&v, "dispute"), "cycle");
    assert_eq!(e["quorum_begin"], v["quorum_begins"][1]);
    let op = Custody::of(&then(&v, "dispute"))
        .unwrap()
        .operator_before(e["quorum_begin"].as_u64().unwrap());
    assert_eq!(hex::encode(op.serialize()), e["operator"].as_str().unwrap());
    assert_eq!(e["operator"], v["custodians"][0]);
}

/// The custodian's rotation, recorded and (an operator that restarted knows no more) rebuilt from
/// the ledger replayed from genesis: the very rungs the QuorumBegin names.
#[test]
fn a_custodians_recorded_rotation_is_rebuilt_after_a_restart() {
    let v = vector();
    let r = &v["rotation"];
    let all = updates(&v);
    let custodian = r["operator"].as_str().unwrap();
    let qb = all
        .iter()
        .find(|u| {
            u.sequence_number == r["quorum_begin"].as_u64().unwrap()
                && hex::encode(u.operator_id.serialize()) == custodian
        })
        .unwrap();
    let history = chain_below(&all, qb);
    let governing = r["governing"].as_u64().unwrap();
    let mut state = LedgerState::new(history[0].operator_id, String::new(), 0);
    for u in &history {
        state.apply_update_in_place(u).unwrap();
    }
    assert_eq!(hex::encode(state.operator_key.serialize()), custodian);
    let op = LedgerOperation::tlv_decode(&qb.message).unwrap();
    let (tier, ladder) = find_recorded_ladder(
        &history,
        &state,
        qb.block_height,
        &op,
        Network::Signet,
        None,
        None,
        qb.previous_hash,
    )
    .expect("the custodian's recorded ladder rebuilds");
    assert_eq!(tier, 0);
    let rungs: Vec<String> = ladder
        .rungs
        .iter()
        .map(|t| t.compute_txid().to_string())
        .collect();
    assert_eq!(serde_json::json!(rungs), r["rungs"]);

    // The vault it spends is the one its first QuorumBegin created, its own key in the script.
    let gov = &history[governing as usize];
    let LedgerOperation::QuorumBegin {
        quorum_members,
        quorum_expiry,
        ledger_hash,
        protocol_version,
        reserves_id,
        ..
    } = LedgerOperation::tlv_decode(&gov.message).unwrap()
    else {
        panic!("the governing update is a QuorumBegin")
    };
    let voters = VoterSet::new(
        qb.operator_id,
        quorum_members.iter().map(|m| m.pubkey).collect(),
    );
    let rs = deposits_core::ruleset::resolve_or_current(protocol_version.as_deref());
    let config = (rs.tier_config_factory)(voters.total_count(), quorum_expiry);
    let built = TapscriptReservesBuilder::new(voters, config, Network::Signet, ledger_hash)
        .build()
        .unwrap();
    assert_eq!(ladder.vault_spk, built.address.script_pubkey());
    assert_eq!(built.address.to_string(), reserves_id);
}

/// DEP-06 §Spend challenge: the custodian's own QuorumBegin answers its rotation's spend; the same
/// one signed by the operator it took the ledger from does not.
#[test]
fn a_custodians_rotation_answers_its_spend() {
    let v = vector();
    let r = &v["rotation"];
    let all = updates(&v);
    let spend: Transaction =
        bitcoin::consensus::deserialize(&hex::decode(r["spend"].as_str().unwrap()).unwrap())
            .unwrap();
    let anchor = anchor_of(&spend).expect("an anchored spend");
    let txid = spend.compute_txid().to_byte_array();
    let governing = r["governing"].as_u64().unwrap();
    let answer = rotation_answer(&all, &all, governing, &anchor, &txid, 0)
        .expect("the custodian's QuorumBegin answers");
    assert_eq!(answer.sequence_number, r["quorum_begin"].as_u64().unwrap());
    assert_eq!(
        hex::encode(answer.operator_id.serialize()),
        r["operator"].as_str().unwrap()
    );
    let mut deposed = answer.clone();
    deposed.operator_id = all[0].operator_id;
    assert!(rotation_answer(&[deposed], &all, governing, &anchor, &txid, 0).is_none());
}

/// The chain as the vector tells it at `height`.
fn tx_at(v: &Value, height: u64) -> impl Fn(&[u8; 32]) -> Option<Transaction> {
    let txs: Vec<Transaction> = v["txs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["height"].as_u64().unwrap() <= height)
        .map(|e| {
            bitcoin::consensus::deserialize(&hex::decode(e["hex"].as_str().unwrap()).unwrap())
                .unwrap()
        })
        .collect();
    move |t| {
        txs.iter()
            .find(|x| x.compute_txid().to_byte_array() == *t)
            .cloned()
    }
}

fn acquires(v: &Value) -> Vec<u64> {
    v["acquires"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_u64().unwrap())
        .collect()
}

/// Both disputes read the same from everything the ledger has become since, as the dispute of the
/// vault each confiscation spends, and from a list an impostor has added to.
#[test]
fn an_earlier_operator_is_judged_as_its_dispute_saw_the_ledger() {
    let v = vector();
    let custodians = v["custodians"].as_array().unwrap();
    let mut all = updates(&v);
    let custody = Custody::of(&all).unwrap();
    assert!(custody.changed());
    assert_eq!(
        hex::encode(custody.operator().serialize()),
        custodians[2].as_str().unwrap()
    );
    assert_eq!(custody.start(), acquires(&v)[1]);
    for (k, at) in [(0, 0), (0, 4), (1, 13), (1, 17), (2, custody.start() + 1)] {
        assert_eq!(
            hex::encode(custody.operator_before(at).serialize()),
            custodians[k].as_str().unwrap(),
            "the operator before {at}"
        );
    }
    for which in ["first", "second"] {
        let judged = as_of_vault(&all, &vault_of(&v[which]));
        check_dispute(&v[which], &judged, which);
        assert_eq!(
            hex::encode(Custody::of(&judged).unwrap().operator().serialize()),
            v[which]["operator"].as_str().unwrap()
        );
    }
    // The impostor's acquire names the winner's claim; that claim does not pay the impostor.
    let impostor: Vec<_> = v["impostor"]
        .as_array()
        .unwrap()
        .iter()
        .map(update)
        .collect();
    for u in &impostor {
        u.verify_operator_signature().unwrap();
    }
    all.extend(impostor.iter().cloned());
    let tx = tx_at(&v, u64::MAX);
    let pays = |a: &Acquisition| {
        let Some(claim) = tx(&a.claim_txid) else {
            return false;
        };
        all.iter().any(|u| {
            u.operator_id == a.acquire.operator_id
                && u.sequence_number < a.acquire.sequence_number
                && matches!(LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeArmed { target_reserves, .. })
                        if bitcoin::Address::from_str(&target_reserves)
                            .unwrap()
                            .assume_checked()
                            .script_pubkey() == claim.output[0].script_pubkey)
        })
    };
    let kept = settled(&all, pays);
    assert_eq!(kept.len(), all.len() - 1, "only its QuorumBegin goes");
    assert!(!kept.contains(&impostor[1]));
    for which in ["first", "second"] {
        check_dispute(&v[which], &as_of_vault(&kept, &vault_of(&v[which])), which);
    }
}

/// A judge reads a set: the order the relays answered in changes nothing.
#[test]
fn the_order_of_the_updates_does_not_matter() {
    let v = vector();
    let mut ups = then(&v, "second");
    for _ in 0..ups.len() {
        ups.rotate_left(1);
        check_dispute(&v["second"], &ups, "rotated");
    }
    ups.reverse();
    check_dispute(&v["second"], &ups, "reversed");
}

/// Between the DisputeAcquire and the custodian's first QuorumBegin: a dispute of the custodian
/// finds no vault and no voters, never those of the operator it took the ledger from. Until
/// somebody disputes it, the dispute it won is still the current one.
#[test]
fn a_custodian_without_a_quorum_has_no_vault_to_confiscate() {
    let v = vector();
    let w = &v["window"];
    let mut ups = then(&v, "window");
    assert!(!Custody::of(&ups).unwrap().changed());
    check_dispute(&v["first"], &ups, "the dispute it won");

    let enter = update(&w["enter"]);
    ups.push(enter.clone());
    let custody = Custody::of(&ups).unwrap();
    let acquire = w["acquire"].as_u64().unwrap();
    assert_eq!(
        hex::encode(custody.operator().serialize()),
        w["operator"].as_str().unwrap()
    );
    assert_eq!(custody.fork_point(&ups), Some(acquire));
    let scoped = dispute_scope(&ups);
    let disputing: Vec<_> = scoped.iter().filter(|u| !custody.on_chain(u)).collect();
    assert_eq!(disputing, [&enter]);
    assert_eq!(vault_at_fork(&scoped), None);
    assert_eq!(lottery_recovery_voters(&scoped), None);
    // and the confiscation that made the custodian is still the first operator's
    check_dispute(
        &v["first"],
        &as_of_vault(&ups, &vault_of(&v["first"])),
        "first",
    );
    let first_enter = ups
        .iter()
        .find(|u| u.sequence_number == v["first"]["fork_point"].as_u64().unwrap() + 1)
        .unwrap();
    check_dispute(&v["first"], &as_of_enter(&ups, first_enter), "first");
}
