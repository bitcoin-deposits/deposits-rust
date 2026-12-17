//! DEP-06 §The payment, §The cosigner: what an uncredited payment's evidence proves against one
//! history and one chain view. `offer_evidence.json` is cl-deposits' inspect/vectors/ file, byte
//! for byte (inspect/gen-offer-evidence.lisp).
use deposits_core::fraud::{
    is_no_verdict, verify_uncredited_lightning, verify_uncredited_migration,
    verify_uncredited_onchain, BlockOracle, ChainOutput, FraudEvidence, FraudProof,
};
use deposits_core::types::SignedLedgerUpdate;
use deposits_core::TlvDecode;
use serde_json::Value;

mod common;

/// One answer, to whoever asks; of a migration, output 0 is the source's vault.
struct Says<'a>(&'a Value);
impl BlockOracle for Says<'_> {
    fn confirms(&self, _: &[u8; 32]) -> Option<u32> {
        panic!("only the payment's own block is asked for")
    }
    fn output_in_block(&self, _: &[u8; 32], vout: u32, _: &[u8; 32]) -> ChainOutput {
        let script = match self.0["vault"].as_str() {
            Some(v) if vout == 0 => v,
            _ => self.0["script"].as_str().unwrap_or(""),
        };
        let height = |k: &str| self.0[k].as_u64().unwrap() as u32;
        match self.0["answer"].as_str().expect("nothing to ask the chain") {
            "paid" => ChainOutput::Paid {
                height: height("height"),
                script: hex::decode(script).unwrap(),
                sats: self.0["sats"].as_u64().unwrap(),
            },
            "absent" => ChainOutput::Absent,
            "no_block" => ChainOutput::NoBlock(height("tip")),
            _ => ChainOutput::Unread("down".into()),
        }
    }
}

#[test]
fn offer_evidence_matches_cl() {
    let v: Value = serde_json::from_str(include_str!("vectors/offer_evidence.json")).unwrap();
    let mut wrong = Vec::new();
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let history: Vec<SignedLedgerUpdate> = v["histories"][c["history"].as_str().unwrap()]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| {
                SignedLedgerUpdate::tlv_decode(&hex::decode(u.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect();
        let proof: FraudProof = serde_json::from_value(c["proof"].clone()).unwrap();
        assert_eq!(
            hex::encode(proof.proof_hash()),
            c["hash"].as_str().unwrap(),
            "{name}"
        );
        let chain = Says(&c["chain"]);
        let got = match proof.evidence {
            FraudEvidence::UncreditedOnchain { .. } => {
                verify_uncredited_onchain(&proof, &history, &chain).map(Some)
            }
            FraudEvidence::UncreditedMigration { .. } => {
                let dec = |h: &str| {
                    SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap()
                };
                let e = &c["proof"]["evidence"]["UncreditedMigration"];
                let of = |k: &str| dec(e[k].as_str().unwrap());
                let source = vec![of("source_notice_update"), of("source_qb_update")];
                verify_uncredited_migration(
                    &proof,
                    &history,
                    &chain,
                    &common::Sources(vec![source]),
                )
                .map(|()| None)
            }
            _ => verify_uncredited_lightning(&proof, &history, &chain).map(|()| None),
        };
        let (verdict, sats) = match &got {
            Ok(sats) => ("proven", *sats),
            Err(e) if is_no_verdict(e) => ("no verdict", None),
            Err(_) => ("invalid", None),
        };
        if verdict != c["verdict"] || sats != c["sats"].as_u64() {
            wrong.push(format!("{name}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(v["cases"].as_array().unwrap().len(), 141);
    // the anchor of several proofs
    let anchors = v["anchors"].as_array().unwrap();
    assert_eq!(anchors.len(), 6);
    for a in anchors {
        use deposits_core::fraud::{anchor_root, anchor_script, anchor_tree};
        let bytes = |h: &Value| -> [u8; 32] {
            hex::decode(h.as_str().unwrap()).unwrap().try_into().unwrap()
        };
        let all = |l: &Value| l.as_array().unwrap().iter().map(bytes).collect::<Vec<_>>();
        let hashes = all(&a["hashes"]);
        let (root, paths) = anchor_tree(&hashes);
        assert_eq!(hex::encode(anchor_script(&root)), a["script"].as_str().unwrap());
        let theirs: Vec<_> = a["paths"].as_array().unwrap().iter().map(all).collect();
        assert_eq!(paths, theirs);
        for (h, path) in hashes.iter().zip(&paths) {
            assert_eq!(anchor_root(h, path), root);
        }
    }
}

/// DEP-06 §Recorded offers. `recorded_offers.json` is cl-deposits' file: the offers that convicted
/// an operator before operators signed theirs convict still, and only because they are listed.
#[test]
fn recorded_offers_match_cl() {
    use deposits_core::fraud::{check_offer_signatures, RECORDED_UNSIGNED_OFFERS};
    let v: Value = serde_json::from_str(include_str!("vectors/recorded_offers.json")).unwrap();
    let offers = v["offers"].as_array().unwrap();
    let digests: Vec<&str> = offers
        .iter()
        .map(|o| o["digest"].as_str().unwrap())
        .collect();
    assert_eq!(digests, RECORDED_UNSIGNED_OFFERS);
    for o in offers {
        let proof: FraudProof = serde_json::from_value(o["proof"].clone()).unwrap();
        let history: Vec<SignedLedgerUpdate> = v["histories"][&proof.ledger_id]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| {
                SignedLedgerUpdate::tlv_decode(&hex::decode(u.as_str().unwrap()).unwrap()).unwrap()
            })
            .collect();
        let FraudEvidence::UncreditedOnchain {
            offer_id,
            deposit_id,
            funding_address,
            accused_operator_pubkey,
            deadline_block,
            cosigner_ledger_hash,
            ..
        } = &proof.evidence
        else {
            panic!("not offer evidence")
        };
        let bytes = |h: &str| hex::decode(h).unwrap();
        let digest = deposits_core::signature_utils::offer_cosign_signing_message(
            &proof.ledger_id,
            &bytes(offer_id).try_into().unwrap(),
            &bytes(deposit_id).try_into().unwrap(),
            &accused_operator_pubkey.parse().unwrap(),
            funding_address,
            *deadline_block,
            &bytes(cosigner_ledger_hash).try_into().unwrap(),
        );
        assert_eq!(hex::encode(digest), o["digest"].as_str().unwrap());
        let script = funding_address
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .unwrap()
            .assume_checked()
            .script_pubkey();
        let paid = serde_json::json!({
            "answer": "paid", "height": o["height"], "sats": o["sats"], "script": script.to_hex_string(),
        });
        let got = verify_uncredited_onchain(&proof, &history, &Says(&paid));
        assert_eq!(got.ok(), o["sats"].as_u64());
        // the same evidence of any other offer: one block longer, say, and cosigned again
        let mut other = proof.clone();
        let FraudEvidence::UncreditedOnchain {
            deadline_block,
            cosigner_pubkey,
            cosign_signature,
            ..
        } = &mut other.evidence
        else {
            unreachable!()
        };
        *deadline_block += 1;
        let digest = deposits_core::signature_utils::offer_cosign_signing_message(
            &proof.ledger_id,
            &bytes(offer_id).try_into().unwrap(),
            &bytes(deposit_id).try_into().unwrap(),
            &accused_operator_pubkey.parse().unwrap(),
            funding_address,
            *deadline_block,
            &bytes(cosigner_ledger_hash).try_into().unwrap(),
        );
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let key = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
        *cosigner_pubkey = key.public_key().to_string();
        let msg = bitcoin::secp256k1::Message::from_digest(digest);
        *cosign_signature = hex::encode(secp.sign_schnorr_no_aux_rand(&msg, &key).serialize());
        let e = check_offer_signatures(&other, false).unwrap_err();
        assert!(e.contains("did not sign"), "{e}");
        check_offer_signatures(&other, true).unwrap();
    }
}

/// DEP-06 §Broadcast: a text is one proof or none. `proof_reading.json` is cl-deposits' file. The
/// evidence of an `ObligationRecord` is read by the fold, where two readings would be two ledgers.
#[test]
fn proofs_have_one_reading() {
    use deposits_core::fraud::FraudBroadcast;
    let v: Value = serde_json::from_str(include_str!("vectors/proof_reading.json")).unwrap();
    let read = |c: &Value| serde_json::from_str::<FraudBroadcast>(c["broadcast"].as_str().unwrap());
    let (proofs, refused) = (
        v["proofs"].as_array().unwrap(),
        v["refused"].as_array().unwrap(),
    );
    for c in proofs {
        let b = read(c).unwrap_or_else(|e| panic!("{}: {e}", c["name"]));
        assert_eq!(
            hex::encode(b.proof.proof_hash()),
            c["hash"].as_str().unwrap(),
            "{}",
            c["name"]
        );
    }
    let wrong: Vec<_> = refused
        .iter()
        .filter(|c| read(c).is_ok())
        .map(|c| &c["name"])
        .collect();
    assert!(wrong.is_empty(), "read all the same: {wrong:?}");
    assert_eq!((proofs.len(), refused.len()), (18, 39));
    // what a fold takes as the evidence of an ObligationRecord
    let records = v["records"].as_array().unwrap();
    for c in records {
        let text = |k: &str| c[k].as_str().unwrap();
        let ledger: [u8; 32] = hex::decode(text("ledger_id")).unwrap().try_into().unwrap();
        let member = text("member").parse().unwrap();
        let evidence = &hex::decode(text("evidence")).unwrap();
        let read = deposits_core::fraud::check_uncredited_record(&ledger, &[member], evidence);
        assert_eq!(
            read.is_ok(),
            c["read"].as_bool().unwrap(),
            "{}: {read:?}",
            c["name"]
        );
    }
    assert_eq!(records.len(), 13);
    // what a ledger records
    let operations = v["operations"].as_array().unwrap();
    for c in operations {
        use deposits_core::TlvDecode;
        let message = hex::decode(c["message"].as_str().unwrap()).unwrap();
        let read = deposits_core::messages::LedgerOperation::tlv_decode(&message);
        let (name, expect) = (&c["name"], c["read"].as_bool().unwrap());
        assert_eq!(read.is_ok(), expect, "{name}: {read:?}");
    }
    assert_eq!(operations.len(), 6);
}
