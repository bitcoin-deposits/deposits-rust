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
    let (mut wrong, mut unread) = (Vec::new(), 0);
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
        // DEP-06 "Hex in a proof is lower-case": what is not read as a proof is invalid, and has no
        // proof hash to compare (the vector's hash is of the text read as it was before that rule).
        let proof: FraudProof = match serde_json::from_value(c["proof"].clone()) {
            Ok(p) => p,
            Err(e) => {
                assert!(e.to_string().contains(deposits_core::fraud::UPPER_CASE_HEX), "{name}: {e}");
                if c["verdict"] != "invalid" {
                    wrong.push(format!("{name}: not read as a proof: {e}"));
                }
                unread += 1;
                continue;
            }
        };
        assert_eq!(hex::encode(proof.proof_hash()), c["hash"].as_str().unwrap(), "{name}");
        let chain = Says(&c["chain"]);
        // A migration is judged by the vault its source's QuorumBegin declares, and this
        // vector's are the tiered vaults of rulesets before DEP-23: its hashes are held, its
        // verdicts are not.
        if matches!(proof.evidence, FraudEvidence::UncreditedMigration { .. }) {
            continue;
        }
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
            _ => verify_uncredited_lightning(&proof, &history).map(|()| None),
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
    assert_eq!(v["cases"].as_array().unwrap().len(), 96);
    assert_eq!(unread, 1, "the ledger's id in capitals");
}

/// DEP-06 §Recorded offers. `recorded_offers.json` is cl-deposits' file: the offers that convicted
/// an operator before operators signed theirs convict still, and only because they are listed.
#[test]
fn recorded_offers_match_cl() {
    use deposits_core::fraud::{check_offer_signatures, RECORDED_UNSIGNED_OFFERS};
    let v: Value = serde_json::from_str(include_str!("vectors/recorded_offers.json")).unwrap();
    let offers = v["offers"].as_array().unwrap();
    let digests: Vec<&str> = offers.iter().map(|o| o["digest"].as_str().unwrap()).collect();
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
        *cosign_signature =
            hex::encode(secp.sign_schnorr_no_aux_rand(&msg, &key).serialize());
        let e = check_offer_signatures(&other, false).unwrap_err();
        assert!(e.contains("did not sign"), "{e}");
        check_offer_signatures(&other, true).unwrap();
    }
}
