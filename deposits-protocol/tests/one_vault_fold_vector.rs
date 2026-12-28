//! The fold's DEP-23 rules against the vectors cl-deposits generates
//! (`inspect/gen-onevault-vectors.lisp`), each judged from its file alone: a winner passed over
//! (§8.1, §8.5), who signs a drawn operator's staging (§8.4), an `OperatorSeat` and its draw
//! (§8.2-8.4), and a removal for fraud (§5, §6).

use bitcoin::secp256k1::PublicKey;
use deposits_protocol::onevault;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::{LedgerState, SignedLedgerUpdate};
use deposits_protocol::{DepositsError, LedgerOperation};
use serde_json::Value;

fn update(v: &Value) -> SignedLedgerUpdate {
    SignedLedgerUpdate::tlv_decode(&hex::decode(v.as_str().unwrap()).unwrap()).unwrap()
}
fn updates(v: &Value) -> Vec<SignedLedgerUpdate> {
    v.as_array().unwrap().iter().map(update).collect()
}
fn keys(v: &Value) -> Vec<PublicKey> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|k| PublicKey::from_slice(&hex::decode(k.as_str().unwrap()).unwrap()).unwrap())
        .collect()
}
fn sorted(mut k: Vec<PublicKey>) -> Vec<PublicKey> {
    k.sort_by_key(|k| k.serialize());
    k
}

/// A fresh ledger folded from `history` in order, as cl-deposits' `replay` does: each update
/// the next sequence, extending the tip.
fn replay(history: &[SignedLedgerUpdate]) -> LedgerState {
    let LedgerOperation::LedgerOpen {
        operator_id,
        reserves_id,
        genesis_block,
        ..
    } = LedgerOperation::tlv_decode(&history[0].message).unwrap()
    else {
        panic!("a ledger starts with its LedgerOpen");
    };
    let mut state = LedgerState::new(operator_id, reserves_id, genesis_block);
    for u in history {
        apply(&mut state, u).unwrap_or_else(|e| panic!("seq {}: {e}", u.sequence_number));
    }
    state
}

/// The rule an update breaks, as cl-deposits names it, or `Ok`.
fn apply(state: &mut LedgerState, u: &SignedLedgerUpdate) -> Result<(), String> {
    if u.sequence_number > 0 {
        assert_eq!(u.sequence_number, state.sequence + 1, "the next sequence");
        assert_eq!(u.previous_hash, state.chain_tip_hash, "extends the tip");
    }
    match state.apply_update_in_place(u) {
        Ok(_) => Ok(()),
        Err(DepositsError::ProtocolViolation { violation_type, .. }) => {
            Err(violation_type.replace('_', "-"))
        }
        Err(e) => Err(e.to_string()),
    }
}

fn op(u: &SignedLedgerUpdate) -> LedgerOperation {
    LedgerOperation::tlv_decode(&u.message).unwrap()
}

#[test]
fn passed_over_is_the_ledgers_rule() {
    let v: Value = serde_json::from_str(include_str!("vectors/fold_passed_over.json")).unwrap();
    assert_eq!(v["ruleset"], onevault::RULESET);
    assert_eq!(v["succession_blocks"], onevault::SUCCESSION_BLOCKS);
    assert_eq!(v["key_notice_blocks"], onevault::KEY_NOTICE_BLOCKS);
    let (mut n, mut late) = (0, 0);
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let u = update(&c["update"]);
        let mut l = replay(&updates(&v["prefixes"][c["prefix"].as_str().unwrap()]));
        u.verify_operator_signature()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            u64::from(u.block_height),
            c["block_height"].as_u64().unwrap(),
            "{name}"
        );
        let got = apply(&mut l, &u);
        let want = match c["conforming"].as_bool().unwrap() {
            true => Ok(()),
            false => Err(c["rule"].as_str().unwrap().to_string()),
        };
        assert_eq!(got, want, "{name} (block_height {})", u.block_height);
        n += 1;
        late += usize::from(want.is_err());
    }
    assert_eq!(
        (n, late),
        (12, 6),
        "every case, and the late ones among them"
    );
}

#[test]
fn who_signs_a_drawn_operators_staging() {
    let v: Value = serde_json::from_str(include_str!("vectors/fold_staging_cosign.json")).unwrap();
    let members = keys(&v["members"]);
    let vault: Vec<PublicKey> = members
        .iter()
        .chain(&keys(&v["standbys"]))
        .copied()
        .collect();
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let u = update(&c["update"]);
        let mut l = replay(&updates(&v["prefixes"][c["prefix"].as_str().unwrap()]));
        let need = l.cosign_requirement(&op(&u), u.block_height);
        let want_signers = if c["signers"] == "vault" {
            &vault
        } else {
            &members
        };
        assert_eq!(
            need.required as u64,
            c["required"].as_u64().unwrap(),
            "{name}: what it needs"
        );
        assert_eq!(
            sorted(need.signers.clone()),
            sorted(want_signers.clone()),
            "{name}: who signs"
        );
        let signed = u.verify_operator_signature().is_ok()
            && u.verify_cosign_signatures(&need.signers, need.required)
                .is_ok();
        assert_eq!(
            signed,
            c["final"].as_bool().unwrap(),
            "{name}: whether it is final"
        );
        assert_eq!(
            apply(&mut l, &u),
            Ok(()),
            "{name}: the ledger's rules take it either way"
        );
        n += 1;
    }
    assert_eq!(n, 10, "every case");
}

#[test]
fn an_operator_seat_and_its_draw() {
    let v: Value = serde_json::from_str(include_str!("vectors/operator_seat.json")).unwrap();
    let history = updates(&v["ledger"]);
    let mut l = replay(&history);
    let seat = update(&v["operator_seat"]);
    let id: [u8; 32] = hex::decode(v["ledger_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(l.ledger_id, id, "the ledger is the one named");
    assert!(
        l.vacant.is_some() && l.seated_operator().is_none(),
        "it is vacant"
    );
    let members: Vec<PublicKey> = l.quorum_members.iter().map(|m| m.pubkey).collect();
    let standbys: Vec<PublicKey> = l.quorum_standbys.iter().map(|m| m.pubkey).collect();
    assert_eq!(sorted(members), sorted(keys(&v["members"])));
    assert_eq!(sorted(standbys), sorted(keys(&v["standbys"])));
    assert_eq!(
        u64::from(l.vacant.unwrap().height),
        v["removal_block_height"].as_u64().unwrap(),
        "the removal's height"
    );
    let r1 = &v["round_1"];
    let winner = keys(&serde_json::json!([r1["winner"]]))[0];
    let mut drawn = vec![];
    for r in [r1, &v["round_2"]] {
        let hash: [u8; 32] = hex::decode(r["deciding_block_hash"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let (candidates, _) = l.succession_candidates(&drawn);
        assert_eq!(
            candidates,
            keys(&r["candidates"]),
            "the candidates, by cap and floor"
        );
        let w = onevault::draw_winner(&id, &hash, &candidates).unwrap();
        assert_eq!(
            w,
            keys(&serde_json::json!([r["winner"]]))[0],
            "the winner, the lowest score"
        );
        drawn.push(w);
    }
    assert_eq!(seat.operator_id, winner, "the OperatorSeat is the winner's");
    let LedgerOperation::OperatorSeat {
        removal_hash,
        deciding_block_hash,
        deciding_block_height,
    } = op(&seat)
    else {
        panic!("not an OperatorSeat");
    };
    assert_eq!(
        u64::from(deciding_block_height),
        r1["deciding_block_height"].as_u64().unwrap()
    );
    assert_eq!(
        hex::encode(deciding_block_hash),
        r1["deciding_block_hash"].as_str().unwrap()
    );
    assert_eq!(removal_hash, history.last().unwrap().compute_hash());
    let need = l.cosign_requirement(&op(&seat), seat.block_height);
    assert_eq!(
        (need.required, need.signers.len()),
        (3, 5),
        "T = 3 of the vault's five keys"
    );
    seat.verify_operator_signature().unwrap();
    seat.verify_cosign_signatures(&need.signers, need.required)
        .unwrap();
    assert!(
        seat.cosignatures
            .iter()
            .any(|c| c.cosigner_pubkey == winner),
        "the winner's own among them"
    );
    apply(&mut l, &seat).unwrap();
    assert_eq!(
        l.seated_operator(),
        Some(winner),
        "the winner is its operator"
    );
    assert_eq!(
        l.seated.as_ref().map(|s| s.height),
        Some(deciding_block_height)
    );
}

#[test]
fn a_removal_for_fraud() {
    let v: Value = serde_json::from_str(include_str!("vectors/removal_fraud.json")).unwrap();
    let history = updates(&v["ledger"]);
    let mut l = replay(&history);
    let r = update(&v["removal"]);
    assert_eq!(l.ledger_id_hex(), v["ledger_id"].as_str().unwrap());
    assert_eq!(
        r.previous_hash, l.chain_tip_hash,
        "the removal extends its last update"
    );
    assert!(
        l.vault_keys().contains(&r.operator_id),
        "recorded by a key of the vault"
    );
    let need = l.cosign_requirement(&op(&r), r.block_height);
    assert_eq!(need.required, 3);
    r.verify_operator_signature().unwrap();
    r.verify_cosign_signatures(&need.signers, need.required)
        .unwrap();
    assert_eq!(
        1000 * v["spent_vault"]["sats"].as_u64().unwrap(),
        l.reserves_amount + l.collateral_amount,
        "the vault holds the ledger's reserves and collateral"
    );
    let outpoint = l.vault_outpoint.clone().unwrap();
    assert_eq!(
        u64::from(outpoint.vout),
        v["spent_vault"]["vout"].as_u64().unwrap()
    );
    assert!(outpoint
        .txids
        .iter()
        .any(|t| hex::encode(t) == v["spent_vault"]["txid"].as_str().unwrap()));
    apply(&mut l, &r).unwrap();
    assert!(
        l.vacant.is_some() && l.seated_operator().is_none(),
        "the ledger is vacant"
    );
    assert_eq!(l.collateral_amount, 0);
    assert_eq!(
        l.reserves_amount,
        v["reserves_amount_msats"].as_u64().unwrap()
    );
    // a vacant ledger takes no operation but QuorumRemoval and OperatorSeat
    let open = history.iter().find(|u| op(u).discriminant() == 20).unwrap();
    let mut again = open.clone();
    again.sequence_number = l.sequence + 1;
    again.previous_hash = l.chain_tip_hash;
    assert_eq!(apply(&mut l, &again), Err("ledger-vacant".to_string()));
}

/// The whole check a replica runs on an update it is handed (`apply_signed`: sequence, tip,
/// who signs, content hash, signature, ledger id, then the fold) takes every vector ledger,
/// the removal a vault key records and the seat the drawn key takes.
#[test]
fn a_replica_follows_the_vector_ledgers() {
    use deposits_protocol::AllowAll;
    let follow = |history: &[SignedLedgerUpdate]| -> LedgerState {
        let LedgerOperation::LedgerOpen {
            operator_id,
            reserves_id,
            genesis_block,
            ..
        } = op(&history[0])
        else {
            panic!("a ledger starts with its LedgerOpen");
        };
        let mut state = LedgerState::new(operator_id, reserves_id, genesis_block);
        for u in history {
            state = state
                .apply_signed(u, &AllowAll)
                .unwrap_or_else(|e| panic!("seq {}: {e}", u.sequence_number));
        }
        state
    };
    let v: Value = serde_json::from_str(include_str!("vectors/removal_fraud.json")).unwrap();
    let mut history = updates(&v["ledger"]);
    history.push(update(&v["removal"]));
    assert!(follow(&history).vacant.is_some());

    let v: Value = serde_json::from_str(include_str!("vectors/operator_seat.json")).unwrap();
    let mut history = updates(&v["ledger"]);
    let seat = update(&v["operator_seat"]);
    history.push(seat.clone());
    let l = follow(&history);
    assert_eq!(l.seated_operator(), Some(seat.operator_id));
    // the removed operator signs nothing more, and an outsider records no seat
    let mut forged = seat.clone();
    forged.operator_id = history[0].operator_id;
    let before = follow(&history[..history.len() - 1]);
    assert!(before.apply_signed(&forged, &AllowAll).is_err());

    let v: Value = serde_json::from_str(include_str!("vectors/fold_passed_over.json")).unwrap();
    for (_, prefix) in v["prefixes"].as_object().unwrap() {
        follow(&updates(prefix));
    }
}

/// DEP-23 §4, §10: a record short of its signatures is a draft. It is refused and nobody is
/// accused; a record that carries its signatures and breaks a rule is non-conforming, and its
/// signers provable.
#[test]
fn a_record_short_of_its_signatures_is_a_draft() {
    use deposits_protocol::fraud::{
        record_is_draft, verify_non_conforming_cosignature, verify_non_conforming_update,
        FraudEvidence, FraudProof, FraudProofType,
    };
    use deposits_protocol::tlv::TlvEncode;
    use deposits_protocol::types::AllowAll;

    let v: Value = serde_json::from_str(include_str!("vectors/record_drafts.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    let (mut drafts, mut proven) = (0, 0);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let prefix = updates(&v["prefixes"][c["prefix"].as_str().unwrap()]);
        let state = replay(&prefix);
        let u = update(&c["update"]);
        let o = op(&u);
        let is_final = c["final"].as_bool().unwrap();
        let conforming = c["conforming"].as_bool().unwrap();
        u.verify_operator_signature()
            .unwrap_or_else(|e| panic!("{name}: signed by its recorder: {e}"));
        let record = match o {
            LedgerOperation::QuorumBegin { .. } => "quorum_begin",
            LedgerOperation::QuorumRemoval { .. } => "quorum_removal",
            LedgerOperation::OperatorSeat { .. } => "operator_seat",
            _ => "another",
        };
        assert_eq!(record, c["record"].as_str().unwrap(), "{name}");
        assert_eq!(u.block_height as u64, c["block_height"].as_u64().unwrap());
        let need = state.cosign_requirement(&o, u.block_height);
        assert_eq!(
            need.required as u64,
            c["required"].as_u64().unwrap(),
            "{name}: what it needs"
        );
        assert_eq!(
            record_is_draft(&state, &o, &u),
            !is_final,
            "{name}: a draft is one that is not final"
        );
        if is_final {
            assert_eq!(
                apply(&mut state.clone(), &u).is_ok(),
                conforming,
                "{name}: whether the ledger's rules take it"
            );
        } else {
            drafts += 1;
        }
        let Some(want) = c["operator_proof"].as_str() else {
            continue;
        };
        let mut history = prefix.clone();
        history.push(u.clone());
        let against_recorder = FraudProof {
            proof_type: FraudProofType::NonConformingUpdate,
            accused: hex::encode(u.operator_id.serialize()),
            ledger_id: hex::encode(u.ledger_id),
            evidence: FraudEvidence::NonConformingUpdate {
                fault_sequence: u.sequence_number,
                fault_update_hex: hex::encode(u.tlv_encode()),
            },
        };
        let got = verify_non_conforming_update(&against_recorder, &prefix, &AllowAll);
        assert_eq!(
            if got.is_ok() { "proven" } else { "invalid" },
            want,
            "{name}: a NonConformingUpdate against its recorder: {got:?}"
        );
        assert_eq!(
            got.is_ok(),
            is_final && !conforming,
            "{name}: proven only when it is final and breaks a rule"
        );
        if !is_final {
            assert!(
                got.as_ref().unwrap_err().contains("is a draft"),
                "{name}: {got:?}"
            );
        }
        proven += usize::from(got.is_ok());
        if let Some(cosigner) = c["cosigner"].as_str() {
            let against_cosigner = FraudProof {
                proof_type: FraudProofType::NonConformingCosignature,
                accused: cosigner.to_string(),
                ledger_id: hex::encode(u.ledger_id),
                evidence: FraudEvidence::NonConformingCosignature {
                    fault_ledger_id: hex::encode(u.ledger_id),
                    fault_sequence: u.sequence_number,
                    governing_quorumbegin_seq: c["governing_seq"].as_u64().unwrap(),
                    fault_update_hex: hex::encode(u.tlv_encode()),
                },
            };
            let got = verify_non_conforming_cosignature(&against_cosigner, &prefix, &AllowAll);
            assert_eq!(
                if got.is_ok() { "proven" } else { "invalid" },
                c["cosigner_proof"].as_str().unwrap(),
                "{name}: a NonConformingCosignature against a key that cosigned it: {got:?}"
            );
        }
    }
    assert_eq!(
        (cases.len(), drafts, proven),
        (13, 7, 1),
        "every case, the drafts among them, and the one record that convicts"
    );
}
