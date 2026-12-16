//! DEP-05 §When a rotation takes effect (`confirmed-vault-v10`), pinned by the vectors shared with
//! cl-deposits (generated there, `inspect/rotation-effect.lisp`):
//!
//! - `rotation_effect.json`: updates folded in order from an empty ledger; each is applied (and the
//!   ledger then reads as `state`) or refused with the named violation and not applied. A rotating
//!   QuorumBegin is recorded pending, holds what it settles and pays, limits obligations to its
//!   reserves (the refused credit), refuses a cancel of what it settles, and takes effect only by
//!   a RotationConfirm naming one of its rungs; the yield-evidence-v9 case is the control.
//! - `rotation_confirm_cosign.json`: whether a member cosigns a RotationConfirm.

use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::{rotation_confirm_verdict, LedgerState, SignedLedgerUpdate};
use serde_json::{json, Value};

fn hexs(mut v: Vec<String>) -> Value {
    v.sort();
    json!(v)
}

fn state(l: &LedgerState) -> Value {
    let pk = |m: &deposits_protocol::types::QuorumMember| hex::encode(m.pubkey.serialize());
    let mut deps: Vec<Value> = l
        .deposits
        .iter()
        .map(|(id, d)| json!([hex::encode(id), d.balance, d.locked_balance, d.held]))
        .collect();
    deps.sort_by(|a, b| a[0].as_str().cmp(&b[0].as_str()));
    json!({
        "members": hexs(l.quorum_members.iter().map(pk).collect()),
        "staged": hexs(l.next_quorum_members.iter().map(pk).collect()),
        "quorum_expiry": l.quorum_expiry,
        "reserves": l.reserves_amount,
        "collateral": l.collateral_amount,
        "ruleset": l.active_ruleset_name,
        "effective_qb_seq": l.quorum_begin_sequence,
        "pending": hexs(l.pending_rotations.iter().map(|p| hex::encode(p.hash)).collect()),
        "deposits": deps,
        "exits": hexs(l.pending_exits.keys().map(hex::encode).collect()),
        "settling": hexs(l.settling_exit_ids().iter().map(hex::encode).collect()),
    })
}

fn verdict(e: &deposits_protocol::DepositsError) -> String {
    match e {
        deposits_protocol::DepositsError::ProtocolViolation { violation_type, .. } => {
            violation_type.clone()
        }
        other => format!("{other:?}"),
    }
}

#[test]
fn rotation_effect_matches_the_shared_vector() {
    let v: Value = serde_json::from_str(include_str!("vectors/rotation_effect.json")).unwrap();
    let mut steps = 0;
    let mut refused = Vec::new();
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let mut l: Option<LedgerState> = None;
        let mut history: Vec<SignedLedgerUpdate> = Vec::new();
        let mut history: Vec<SignedLedgerUpdate> = Vec::new();
        for s in c["steps"].as_array().unwrap() {
            steps += 1;
            let u = SignedLedgerUpdate::tlv_decode(
                &hex::decode(s["update"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
            let mut trial = l.clone().unwrap_or_else(|| {
                let LedgerOperation::LedgerOpen {
                    operator_id,
                    reserves_id,
                    genesis_block,
                    ..
                } = LedgerOperation::tlv_decode(&u.message).unwrap()
                else {
                    panic!("{name}: the first update is not a LedgerOpen")
                };
                LedgerState::new(operator_id, reserves_id, genesis_block)
            });
            let got = match trial.apply_update_in_place(&u) {
                Ok(_) => "ok".to_string(),
                Err(e) => verdict(&e),
            };
            let want = s["verdict"].as_str().unwrap();
            assert_eq!(got, want, "{name} seq {}: verdict", u.sequence_number);
            if got == "ok" {
                assert_eq!(
                    state(&trial),
                    s["state"],
                    "{name} seq {}: state",
                    u.sequence_number
                );
                history.push(u.clone());
                assert_eq!(
                    deposits_protocol::fraud::effective_quorum_begin_seq(
                        &history,
                        u.sequence_number
                    ),
                    trial.quorum_begin_sequence,
                    "{name} seq {}: the history's effective QuorumBegin is the fold's",
                    u.sequence_number
                );
                l = Some(trial);
            } else {
                refused.push(format!("{name}:{want}"));
            }
        }
    }
    assert!(steps > 40, "{steps} steps");
    for k in [
        "confirm:over_obligation",
        "confirm:exit_settling",
        "confirm:rotation_confirm",
        "supersede:rotation_confirm",
        "v9_contrast:unknown_operation",
    ] {
        assert!(refused.iter().any(|r| r == k), "the vector refuses {k}");
    }
}

#[test]
fn rotation_confirm_cosign_matches_the_shared_vector() {
    let v: Value =
        serde_json::from_str(include_str!("vectors/rotation_confirm_cosign.json")).unwrap();
    let b32 = |x: &Value| -> [u8; 32] {
        hex::decode(x.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        let pending: Vec<([u8; 32], Vec<[u8; 32]>)> = c["pending"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    b32(&p["quorum_begin"]),
                    p["rungs"].as_array().unwrap().iter().map(b32).collect(),
                )
            })
            .collect();
        let op = LedgerOperation::RotationConfirm {
            confirmed_quorum_begin: b32(&c["op"]["confirmed_quorum_begin"]),
            confirmed_rung_txid: b32(&c["op"]["confirmed_rung_txid"]),
            confirmed_block_height: c["op"]["confirmed_block_height"].as_u64().unwrap() as u32,
            confirmed_block_hash: b32(&c["op"]["confirmed_block_hash"]),
        };
        let observed = (!c["observed"].is_null()).then(|| {
            (
                c["observed"]["height"].as_u64().unwrap() as u32,
                b32(&c["observed"]["hash"]),
            )
        });
        let (got, _) = rotation_confirm_verdict(
            c["ruleset"].as_str().unwrap(),
            &pending,
            &op,
            observed,
            c["tip"].as_u64().unwrap() as u32,
            c["depth"].as_u64().unwrap() as u32,
        );
        assert_eq!(
            got.as_str(),
            c["verdict"].as_str().unwrap(),
            "{}",
            c["name"]
        );
        n += 1;
    }
    assert_eq!(n, 10);
}

/// DEP-05 §Obligation Limits meets a pending rotation: one recorded as pending is held to its own
/// reserves, not to those in effect. On the vector's "confirm" case: 700M owed, the rotation at
/// seq 13 pays 50M and sets 660M. As cl-deposits' `inspect/rotation-effect.lisp`.
#[test]
fn a_pending_rotation_is_held_to_its_own_reserves() {
    use deposits_protocol::types::{AllowAll, ConformanceViolation};
    let v: Value = serde_json::from_str(include_str!("vectors/rotation_effect.json")).unwrap();
    let steps = v["cases"][0]["steps"].as_array().unwrap();
    let updates: Vec<SignedLedgerUpdate> = steps[..14]
        .iter()
        .map(|s| {
            SignedLedgerUpdate::tlv_decode(&hex::decode(s["update"].as_str().unwrap()).unwrap())
                .unwrap()
        })
        .collect();
    let LedgerOperation::LedgerOpen {
        operator_id,
        reserves_id,
        genesis_block,
        ..
    } = LedgerOperation::tlv_decode(&updates[0].message).unwrap()
    else {
        panic!("the first update is not a LedgerOpen")
    };
    let mut before = LedgerState::new(operator_id, reserves_id, genesis_block);
    for u in &updates[..13] {
        before.apply_update_in_place(u).unwrap();
    }
    assert_eq!(before.obligation_limit(), 1_000_000_000);
    let qb = &updates[13];
    let op = LedgerOperation::tlv_decode(&qb.message).unwrap();
    for (reserves, limit) in [(1_000_000_000, 710_000_000), (640_000_000, 640_000_000)] {
        let mut pre = before.clone();
        pre.reserves_amount = reserves;
        let mut post = pre.clone();
        post.apply_update_in_place(qb).unwrap();
        assert_eq!(post.pending_rotations.len(), 1);
        assert_eq!(post.obligation_limit(), limit);
        let over: Vec<_> = post
            .check_conformance(&op, Some(&pre), &AllowAll, qb.block_height)
            .into_iter()
            .filter(|v| matches!(v, ConformanceViolation::InsufficientReserves { .. }))
            .collect();
        assert!(over.is_empty(), "reserves {reserves}: {over:?}");
    }
}
