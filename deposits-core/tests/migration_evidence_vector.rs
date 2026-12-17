//! DEP-06 §Migration evidence: what a source's notice and `QuorumBegin` prove against an accept and
//! one reading of the chain. `migration_evidence.json` is cl-deposits' inspect/vectors/ file, byte
//! for byte (inspect/gen-sweep-3.lisp).
use deposits_core::fraud::{migration_fault, Unproven};
use deposits_core::types::{migration_evidence, AcceptState};
use deposits_core::{LedgerOperation, TlvDecode};
use serde_json::Value;

#[test]
fn migration_evidence_matches_cl() {
    let v: Value = serde_json::from_str(include_str!("vectors/migration_evidence.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let hex = |k: &str| hex::decode(c[k].as_str().unwrap()).unwrap();
        let accept = LedgerOperation::tlv_decode(&hex("accept")).unwrap();
        let ev = migration_evidence(
            &hex("ledger_id").try_into().unwrap(),
            &hex("notice"),
            &hex("qb"),
        )
        .unwrap();
        let read = |vout: u32| -> Result<(u32, Vec<u8>, u64), Unproven> {
            let Some(outs) = c["chain"].as_array() else {
                return Err(Unproven::NoVerdict("down".into()));
            };
            outs.iter()
                .find(|o| o["vout"] == vout)
                .map(|o| {
                    let script = hex::decode(o["script"].as_str().unwrap()).unwrap();
                    (260, script, o["sats"].as_u64().unwrap())
                })
                .ok_or_else(|| "the migration output is not confirmed".into())
        };
        let got = migration_fault(
            &AcceptState::of(&accept).unwrap(),
            &ev,
            &read,
            &deposits_core::vault_spend::vault_script,
        );
        let (verdict, why) = match &got {
            Ok(260) => ("counts", String::new()),
            Ok(h) => panic!("{name}: at {h}"),
            Err(Unproven::NoVerdict(_)) => ("no verdict", "no verdict".into()),
            Err(Unproven::Invalid(e)) => ("refused", e.clone()),
        };
        assert_eq!(verdict, c["verdict"].as_str().unwrap(), "{name}: {got:?}");
        assert_eq!(why, c["why"].as_str().unwrap(), "{name}");
    }
    assert_eq!(cases.len(), 23);
}
