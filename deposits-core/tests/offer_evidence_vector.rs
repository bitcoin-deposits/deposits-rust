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
        assert_eq!(hex::encode(proof.proof_hash()), c["hash"].as_str().unwrap(), "{name}");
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
    assert_eq!(v["cases"].as_array().unwrap().len(), 64);
}
