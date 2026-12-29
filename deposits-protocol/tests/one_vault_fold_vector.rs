//! The fold's DEP-23 rules against the vectors cl-deposits generates
//! (`inspect/gen-onevault-vectors.lisp`), each judged from its file alone: a winner passed over
//! (§8.1, §8.5), who signs a drawn operator's staging (§8.4), an `OperatorSeat` and its draw
//! (§8.2-8.4), a removal for fraud (§5, §6), and a removal from the vault a higher rung made
//! (DEP-03 §Fee ladder).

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

/// DEP-23 §5 and §6, DEP-20 §4 (`removal_splice.json`): a removal on a vacant ledger with no
/// stake, whose move takes a splice-in from the key that records it. From the file's ledger
/// and removal alone this rebuilds the rung, byte for byte, and what its signatures commit to
/// (the vault's output and the splice-in's), as cl-deposits' gate "one-vault vectors: a removal
/// with a splice-in and its move" does.
#[test]
fn a_removal_with_a_splice_in_and_its_move() {
    use bitcoin::hashes::Hash;
    use onevault::{RemovalCase, SpliceIn, Vault};
    let v: Value = serde_json::from_str(include_str!("vectors/removal_splice.json")).unwrap();
    let history = updates(&v["ledger"]);
    let mut l = replay(&history);
    let r = update(&v["removal"]);
    let (sv, sp) = (&v["spent_vault"], &v["splice_in"]);
    let h32 = |v: &Value| -> [u8; 32] {
        hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
    };
    let strs = |v: &Value| -> Vec<String> {
        (v.as_array().unwrap().iter())
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    };
    let hexes = |ks: &[PublicKey]| -> Vec<String> {
        ks.iter().map(|k| hex::encode(k.serialize())).collect()
    };
    assert_eq!(l.ledger_id_hex(), v["ledger_id"].as_str().unwrap());
    assert!(
        l.vacant.is_some() && l.seated_operator().is_none() && l.collateral_amount == 0,
        "the ledger is vacant, with no collateral"
    );
    assert_eq!(l.reserves_amount, l.total_deposit_balance(), "its reserves are what it owes");
    assert_eq!(r.previous_hash, l.chain_tip_hash, "the removal extends its last update");
    assert_eq!(hex::encode(r.operator_id.serialize()), v["recorder"].as_str().unwrap());
    assert!(l.vault_keys().contains(&r.operator_id), "recorded by a key of the vault");
    let need = l.cosign_requirement(&op(&r), r.block_height);
    assert_eq!(need.required, 3);
    r.verify_operator_signature().unwrap();
    r.verify_cosign_signatures(&need.signers, need.required).unwrap();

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
        splice_in_outpoint,
        splice_in_amount,
        new_outpoint_txid,
        ..
    } = op(&r)
    else {
        panic!("not a QuorumRemoval");
    };
    assert_eq!(vacate_reason, None, "it vacates nothing");
    assert_eq!(hexes(&removed_keys), strs(&v["removed_keys"]));
    assert!(removed_keys.iter().all(|k| l.vault_keys().contains(k)));
    let refs = |ms: &[deposits_protocol::messages::QuorumMemberRef]| -> Vec<PublicKey> {
        ms.iter().map(|m| m.pubkey).collect()
    };
    assert_eq!(hexes(&refs(&quorum_members)), strs(&v["quorum_members"]));
    assert_eq!(hexes(&refs(&quorum_standbys)), strs(&v["quorum_standbys"]));
    assert_eq!((quorum_members.len(), quorum_standbys.len()), (3, 1), "the keys left are four");
    assert_eq!(
        (amount, collateral_amount),
        (
            v["reserves_amount_msats"].as_u64().unwrap(),
            v["collateral_amount_msats"].as_u64().unwrap()
        )
    );

    // the splice-in the record names: the outpoint, its value, and a script of the recorder's key
    let splice_sats = sp["sats"].as_u64().unwrap();
    assert_eq!(
        splice_in_outpoint,
        Some((h32(&sp["txid"]), sp["vout"].as_u64().unwrap() as u32))
    );
    assert_eq!(splice_in_amount, Some(1000 * splice_sats));
    let splice_script = onevault::pay_to_key(&r.operator_id);
    assert_eq!(
        hex::encode(splice_script.as_bytes()),
        sp["script"].as_str().unwrap(),
        "the splice-in is the key-path output of the recorder's key"
    );

    // the vault the ledger names: the last record that made one
    let spent_vault = (history.iter().rev())
        .find_map(|u| match op(u) {
            LedgerOperation::QuorumBegin { quorum_members, quorum_standbys, ledger_hash, .. }
            | LedgerOperation::QuorumRemoval { quorum_members, quorum_standbys, ledger_hash, .. } => {
                let keys: Vec<PublicKey> =
                    quorum_members.iter().chain(&quorum_standbys).map(|m| m.pubkey).collect();
                Some(Vault::build(&keys, ledger_hash).unwrap())
            }
            _ => None,
        })
        .unwrap();
    let outpoint = l.vault_outpoint.clone().unwrap();
    assert_eq!(u64::from(outpoint.vout), sv["vout"].as_u64().unwrap());
    assert!(outpoint.txids.iter().any(|t| hex::encode(t) == sv["txid"].as_str().unwrap()));
    // what the move's signatures commit to: the vault's output and the splice-in's
    let prevouts = [
        ((l.reserves_amount + l.collateral_amount) / 1000, spent_vault.script_pubkey()),
        (splice_in_amount.unwrap() / 1000, splice_script.clone()),
    ];
    let want_prevouts = [sv, sp].map(|o| {
        (o["sats"].as_u64().unwrap(), o["script"].as_str().unwrap().to_string())
    });
    assert_eq!(
        prevouts.clone().map(|(sats, s)| (sats, hex::encode(s.as_bytes()))),
        want_prevouts
    );

    // §6: the amounts, and the one rung they give
    let left = quorum_members.len() + quorum_standbys.len();
    let case = l.removal_case(vacate_reason);
    assert_eq!(case, RemovalCase::Vacant);
    assert!(
        l.removal_plan(case, &[], left, 0, None).is_err(),
        "without the splice-in the vault cannot pay the fee: the amounts need one"
    );
    let plan = l.removal_plan(case, &[], left, 1000 * splice_sats, None).unwrap();
    assert_eq!((plan.reserves_msats, plan.collateral_msats), (amount, 0));
    assert!(amount >= l.total_deposit_balance(), "reserves cover what is owed");
    let want = v["rungs"].as_array().unwrap();
    assert_eq!((plan.rungs.len(), want.len()), (1, 1), "one rung");
    let left_keys: Vec<PublicKey> =
        refs(&quorum_members).into_iter().chain(refs(&quorum_standbys)).collect();
    let next = Vault::build(&left_keys, ledger_hash).unwrap();
    assert!(next.is_named(&reserves_id), "reserves_id is the vault of the keys left");
    let tx = onevault::build_removal(
        bitcoin::OutPoint {
            txid: bitcoin::Txid::from_byte_array(h32(&sv["txid"])),
            vout: sv["vout"].as_u64().unwrap() as u32,
        },
        Some(&SpliceIn {
            outpoint: bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array(h32(&sp["txid"])),
                vout: sp["vout"].as_u64().unwrap() as u32,
            },
            sats: splice_sats,
        }),
        &next.script_pubkey(),
        &[],
        &plan.rungs[0],
        &r.previous_hash,
    )
    .unwrap();
    let id = onevault::txid_bytes(&tx.compute_txid());
    assert_eq!(hex::encode(id), want[0]["txid"].as_str().unwrap());
    assert_eq!(rotation_rungs, vec![id], "rotation_rungs is its txid");
    assert_eq!(new_outpoint_txid, id);
    let outs: Vec<(u64, String)> = (tx.output.iter())
        .map(|o| (o.value.to_sat(), hex::encode(o.script_pubkey.as_bytes())))
        .collect();
    let want_outs: Vec<(u64, String)> = (want[0]["outputs"].as_array().unwrap().iter())
        .map(|o| (o["sats"].as_u64().unwrap(), o["script"].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(outs, want_outs, "the rung's outputs are the file's");
    assert_eq!(tx.input.len(), 2, "the vault and the splice-in");
    assert!(tx.input.iter().all(|i| i.sequence.0 == 0xffff_fffd), "both replaceable");
    assert_eq!(
        tx.output[0].value.to_sat(),
        prevouts[0].0 + prevouts[1].0 - 2 * (46 + 30 * 5 + 43 + 43 + 68),
        "output 0 = V + X - fee_0"
    );
    assert_eq!(onevault::anchor_of(&tx), Some(r.previous_hash));
    // the file's transaction carries an empty witness per input; without them, the same bytes
    let theirs: bitcoin::Transaction = bitcoin::consensus::deserialize(
        &hex::decode(want[0]["tx"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(bitcoin::consensus::serialize(&tx), {
        let mut t = theirs.clone();
        t.input.iter_mut().for_each(|i| i.witness.clear());
        bitcoin::consensus::serialize(&t)
    });

    // the fold takes the removal: the ledger is vacant still, and its vault the four keys left
    apply(&mut l, &r).unwrap();
    assert!(l.vacant.is_some());
    assert_eq!(l.vault_keys().len(), 4);
    assert!(!l.vault_keys().contains(&removed_keys[0]));
    assert_eq!(l.reserves_amount, amount);
}

/// DEP-23 §5, §8.4, §10; DEP-06 "For `NonConformingUpdate`": a `QuorumRemoval` or an
/// `OperatorSeat` that carries its signatures and breaks a rule is non-conforming, and a
/// `NonConformingUpdate` against its recorder convicts the recorder and every key that signed
/// it. The same file as cl-deposits' `inspect/vectors/record_faults.json`, byte for byte.
#[test]
fn a_record_that_breaks_a_rule_convicts_its_recorder_and_its_signers() {
    use deposits_protocol::fraud::{
        is_no_verdict, verify_non_conforming_cosignature, verify_non_conforming_update_with,
        FraudEvidence, FraudProof, FraudProofType,
    };
    use deposits_protocol::tlv::TlvEncode;
    use deposits_protocol::types::AllowAll;

    let v: Value = serde_json::from_str(include_str!("vectors/record_faults.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    let (mut refused, mut proven, mut unknown) = (0, 0, 0);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let prefix = updates(&v["prefixes"][c["prefix"].as_str().unwrap()]);
        let state = replay(&prefix);
        let u = update(&c["update"]);
        u.verify_operator_signature()
            .unwrap_or_else(|e| panic!("{name}: signed by its recorder: {e}"));
        let record = match op(&u) {
            LedgerOperation::QuorumRemoval { .. } => "quorum_removal",
            LedgerOperation::OperatorSeat { .. } => "operator_seat",
            _ => "another",
        };
        assert_eq!(record, c["record"].as_str().unwrap(), "{name}");
        assert_eq!(u.block_height as u64, c["block_height"].as_u64().unwrap());
        let folds = c["fold"].as_bool().unwrap();
        assert_eq!(
            apply(&mut state.clone(), &u).err(),
            c["rule"].as_str().map(str::to_string),
            "{name}: whether the fold takes it, and the rule it breaks"
        );
        assert_eq!(folds, c["rule"].is_null(), "{name}");
        refused += usize::from(!folds);
        let against = |key: String| FraudProof {
            proof_type: FraudProofType::NonConformingUpdate,
            accused: key,
            ledger_id: hex::encode(u.ledger_id),
            evidence: FraudEvidence::NonConformingUpdate {
                fault_sequence: u.sequence_number,
                fault_update_hex: hex::encode(u.tlv_encode()),
            },
        };
        let proof = against(hex::encode(u.operator_id.serialize()));
        let w = c["spend_window"].as_u64().map(|w| w as u32);
        let got = verify_non_conforming_update_with(&proof, &prefix, None, &AllowAll, Some(&|_| w));
        let verdict = match &got {
            Ok(()) => "proven",
            Err(e) if is_no_verdict(e) => "no verdict",
            Err(_) => "invalid",
        };
        assert_eq!(
            verdict,
            c["recorder_proof"].as_str().unwrap(),
            "{name}: a NonConformingUpdate against its recorder: {got:?}"
        );
        proven += usize::from(verdict == "proven");
        unknown += usize::from(verdict == "no verdict");
        if let Some(convicts) = c["convicts"].as_array() {
            let mut keys: Vec<String> = proof
                .accused_keys()
                .iter()
                .map(|k| hex::encode(k.serialize()))
                .collect();
            keys.sort();
            let want: Vec<&str> = convicts.iter().map(|k| k.as_str().unwrap()).collect();
            assert_eq!(keys, want, "{name}: it convicts its recorder and every key that signed it");
        }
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
        // a proof against a key that did not record it convicts nobody
        let other = "02".to_string() + &"11".repeat(32);
        let got = verify_non_conforming_update_with(&against(other), &prefix, None, &AllowAll, None);
        assert!(got.is_err(), "{name}: the same evidence against another key is no proof");
    }
    assert_eq!(
        (cases.len(), refused, proven, unknown),
        (21, 11, 12, 1),
        "every case; those the fold refuses, those proven and those with no verdict"
    );
}

/// The case of `record_faults.json` whose name starts with `start`: the ledger before it, and
/// its record.
fn fault_case(start: &str) -> (LedgerState, SignedLedgerUpdate) {
    let v: Value = serde_json::from_str(include_str!("vectors/record_faults.json")).unwrap();
    let c = (v["cases"].as_array().unwrap().iter())
        .find(|c| c["name"].as_str().unwrap().starts_with(start))
        .unwrap_or_else(|| panic!("no case {start}"));
    let prefix = updates(&v["prefixes"][c["prefix"].as_str().unwrap()]);
    (replay(&prefix), update(&c["update"]))
}

/// DEP-23 §5 check 1: "A removal that carries a proof that a spend challenge lapsed is signed
/// at or past the end of the window that proof states." The proof's challenge is signed at 300
/// and the spent ledger's window is 72: the removal signed at 372 is in time, the one at 371
/// is early, and a verifier that cannot tell the window says neither. The fold, which reads
/// no other ledger, takes both.
#[test]
fn a_removal_on_a_lapsed_proof_is_signed_at_or_past_the_end_of_its_window() {
    use deposits_protocol::fraud::{removal_lapse_fault, FraudProof};
    let (state, at_end) = fault_case("a QuorumRemoval of key 3 on a proof that a challenge");
    let (_, before) = fault_case("the same signed at 371, a block before the window ends");
    assert_eq!((at_end.block_height, before.block_height), (372, 371));
    for u in [&at_end, &before] {
        apply(&mut state.clone(), u).expect("the fold reads no window");
    }
    let w = |blocks: u32| move |_: &FraudProof| Some(blocks);
    assert_eq!(removal_lapse_fault(&op(&at_end), 372, Some(&w(72))), Ok(None));
    let why = removal_lapse_fault(&op(&before), 371, Some(&w(72))).unwrap().expect("early");
    assert!(why.contains("signed at 371") && why.contains("ends at 372"), "{why}");
    assert!(removal_lapse_fault(&op(&at_end), 372, Some(&w(73))).unwrap().is_some());
    assert_eq!(removal_lapse_fault(&op(&before), 371, None), Err(()), "no window told");
    assert_eq!(removal_lapse_fault(&op(&before), 371, Some(&|_| None)), Err(()));
    // a removal that carries no such proof has no window to wait for
    let (_, plain) = fault_case("a QuorumRemoval of the inactive operator, signed at 264");
    assert_eq!(removal_lapse_fault(&op(&plain), 0, None), Ok(None));
}

/// DEP-23 §5: a winner seated and convicted before it is passed over is removed as the
/// operator it is, by a removal for fraud (`vacate_reason` 1) that removes its key. The ledger
/// is vacant again from that removal, nobody is seated, the stake the removed operator left
/// stays whole (the winner brought none), and the key is in the vault no more. Passed over, it
/// is the operator no longer: its key leaves as any key does.
#[test]
fn a_seated_winner_convicted_leaves_by_a_removal_for_fraud() {
    use deposits_protocol::onevault::RemovalCase;
    let (state, u) = fault_case("a QuorumRemoval for fraud (vacate_reason 1) of the seated winner");
    let winner = state.seated.clone().expect("a winner is seated").key;
    assert!(state.vacant.is_none() && state.vault_keys().contains(&winner));
    assert_eq!(state.seated_operator(), Some(winner));
    assert_eq!(state.removal_case(Some(1)), RemovalCase::Vacant, "no stake to split");
    let LedgerOperation::QuorumRemoval {
        vacate_reason,
        removed_keys,
        collateral_amount,
        uncredited,
        ..
    } = op(&u)
    else {
        panic!("a removal");
    };
    assert_eq!((vacate_reason, removed_keys.clone()), (Some(1), vec![winner]));
    assert!(uncredited.is_empty());
    let mut after = state.clone();
    apply(&mut after, &u).expect("the fold takes it");
    let vacant = after.vacant.clone().expect("vacant again");
    assert_eq!((vacant.seq, vacant.height), (u.sequence_number, u.block_height));
    assert!(after.seated.is_none() && after.seated_operator().is_none());
    assert!(!after.vault_keys().contains(&winner), "its key left the vault");
    assert_eq!(after.vault_keys().len() + 1, state.vault_keys().len());
    assert_eq!(collateral_amount, after.collateral_amount);
    assert_eq!(after.collateral_amount, state.collateral_amount, "the stake held is not split");
    // the two ways to get it wrong, and what follows once the winner is passed over
    for (start, rule) in [
        ("the same with no vacate_reason", Some("seated-winner")),
        ("a QuorumRemoval for fraud of the seated winner that leaves its key", Some("seated-winner")),
        ("the winner passed over at 414", None),
        ("and a removal for fraud of it then finds no operator", Some("ledger-vacant")),
    ] {
        let (state, u) = fault_case(start);
        assert_eq!(apply(&mut state.clone(), &u).err().as_deref(), rule, "{start}");
    }
}

/// DEP-03 §Fee ladder, DEP-23 §6: a removal from the vault a higher rung made
/// (`removal_bumped_rung.json`). The fold keeps the rung fees of the record that made the
/// vault, reads no chain, and takes the removal whose amounts are the books less the lowest
/// rung fee that gives them; the move, rebuilt from the vault the confirmed rung left, is the
/// file's byte for byte.
#[test]
fn a_removal_from_the_vault_a_higher_rung_made() {
    use bitcoin::hashes::Hash;
    use deposits_protocol::onevault::{RemovalCase, Vault};
    let v: Value =
        serde_json::from_str(include_str!("vectors/removal_bumped_rung.json")).unwrap();
    let history = updates(&v["ledger"]);
    let mut l = replay(&history);
    let r = update(&v["removal"]);
    assert_eq!(l.ledger_id_hex(), v["ledger_id"].as_str().unwrap());
    assert_eq!(r.previous_hash, l.chain_tip_hash, "the removal extends its last update");
    let sats = |x: &Value| x.as_u64().unwrap();
    let list = |x: &Value| -> Vec<u64> { x.as_array().unwrap().iter().map(sats).collect() };
    let books = (l.reserves_amount + l.collateral_amount) / 1000;
    assert_eq!(books, sats(&v["recorded_vault_sats"]), "the books are rung 0's");
    let fees = list(&v["rung_fees_sats"]);
    assert_eq!(l.rung_fees(), fees, "the fold keeps what each rung pays above rung 0");
    let fee0 = 2 * (46 + 30 * 5 + 43 + 43);
    assert_eq!(fees, vec![0, fee0, 3 * fee0, 7 * fee0]);
    let k = sats(&v["confirmed_rung"]) as usize;
    let sv = &v["spent_vault"];
    assert_eq!(sats(&sv["sats"]), books - fees[k], "the vault holds the rung's fee less");
    let outpoint = l.vault_outpoint.clone().unwrap();
    assert_eq!(hex::encode(outpoint.txids[k]), sv["txid"].as_str().unwrap());
    assert_eq!(u64::from(outpoint.vout), sats(&sv["vout"]));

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
    } = op(&r)
    else {
        panic!("not a QuorumRemoval");
    };
    assert_eq!(vacate_reason, None, "the operator stays");
    assert_eq!(removed_keys, keys(&v["removed_keys"]));
    let need = l.cosign_requirement(&op(&r), r.block_height);
    assert_eq!(need.required, 3);
    r.verify_operator_signature().unwrap();
    r.verify_cosign_signatures(&need.signers, need.required).unwrap();
    assert_eq!(
        (amount, collateral_amount),
        (sats(&v["reserves_amount_msats"]), sats(&v["collateral_amount_msats"]))
    );

    // §6 with V the vault on chain, and with V the books
    let left = l.vault_keys().len() - removed_keys.len();
    let case = l.removal_case(vacate_reason);
    assert_eq!(case, RemovalCase::Stays);
    let plan = l.removal_plan_short(case, &[], left, 0, None, fees[k]).unwrap();
    assert_eq!((plan.reserves_msats, plan.collateral_msats), (amount, collateral_amount));
    assert_eq!(plan.reserves_msats, l.reserves_amount, "reserves are unchanged");
    assert_eq!(
        plan.collateral_msats,
        1000 * (sats(&sv["sats"]) - fee0) - l.reserves_amount,
        "collateral is what the vault holds past them, less the fee"
    );
    let at_books = l.removal_plan(case, &[], left, 0, None).unwrap();
    assert_ne!(at_books.collateral_msats, collateral_amount, "rung 0's amounts are others");
    for lower in &fees[..k] {
        let p = l.removal_plan_short(case, &[], left, 0, None, *lower).unwrap();
        assert_ne!((p.reserves_msats, p.collateral_msats), (amount, collateral_amount));
    }
    assert_eq!(onevault::plan_rung_fees(&plan), list(&v["rung_fees_after_sats"]));

    // the move, from the vault the confirmed rung left
    let next_keys: Vec<PublicKey> =
        quorum_members.iter().chain(&quorum_standbys).map(|m| m.pubkey).collect();
    let next = Vault::build(&next_keys, ledger_hash).unwrap();
    assert!(next.is_named(&reserves_id), "reserves_id is the vault of the keys left");
    let spent = bitcoin::OutPoint {
        txid: bitcoin::Txid::from_byte_array(
            hex::decode(sv["txid"].as_str().unwrap()).unwrap().try_into().unwrap(),
        ),
        vout: sats(&sv["vout"]) as u32,
    };
    let want = v["rungs"].as_array().unwrap();
    assert_eq!((plan.rungs.len(), want.len()), (4, 4));
    for (i, (rung, w)) in plan.rungs.iter().zip(want).enumerate() {
        let tx =
            onevault::build_removal(spent, None, &next.script_pubkey(), &[], rung, &r.previous_hash)
                .unwrap();
        let theirs: bitcoin::Transaction =
            bitcoin::consensus::deserialize(&hex::decode(w["tx"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(
            bitcoin::consensus::encode::serialize(&tx),
            {
                let mut t = theirs;
                t.input.iter_mut().for_each(|i| i.witness.clear());
                bitcoin::consensus::encode::serialize(&t)
            },
            "rung {i}: the transaction"
        );
        assert_eq!(rotation_rungs[i], onevault::txid_bytes(&tx.compute_txid()), "rung {i}: its id");
        assert_eq!(hex::encode(rotation_rungs[i]), w["txid"].as_str().unwrap());
        let paid: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(sats(&sv["sats"]) - paid, fee0 << i, "rung {i}: its fee, out of what the vault holds");
    }

    // the fold, which reads no chain: the recorded amounts are taken, rung 0's are not
    let mut wrong = r.clone();
    let mut o = op(&r);
    if let LedgerOperation::QuorumRemoval { collateral_amount, .. } = &mut o {
        *collateral_amount = at_books.collateral_msats + 1000;
    }
    wrong.message = deposits_protocol::tlv::TlvEncode::tlv_encode(&o);
    assert_eq!(
        l.clone().apply_update_in_place(&wrong).map(|_| ()).map_err(|e| match e {
            DepositsError::ProtocolViolation { violation_type, .. } => violation_type,
            e => e.to_string(),
        }),
        Err("removal_amounts".to_string()),
        "amounts no rung of the record gives are refused"
    );
    apply(&mut l, &r).unwrap();
    assert_eq!((l.reserves_amount, l.collateral_amount), (amount, collateral_amount));
    assert_eq!(l.rung_fees(), list(&v["rung_fees_after_sats"]));
    assert!(l.vacant.is_none() && l.seated_operator().is_some());
    assert_eq!(l.vault_keys().len(), 4);
}
