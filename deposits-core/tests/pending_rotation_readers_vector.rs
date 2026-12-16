//! DEP-05 §When a rotation takes effect: what a whole ledger's updates, its disputants' forks among
//! them, say while a rotation is pending, against the vector cl-deposits generates
//! (inspect/rotation-effect.lisp).

use deposits_core::custody::{spendable_vaults, Custody};
use deposits_core::rotation_order::dispute_scope;
use deposits_core::{SignedLedgerUpdate, TlvDecode};

fn hexes(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn pending_rotation_readers_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/pending_rotation_readers.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let at = c["at"].as_u64().unwrap();
        let given: Vec<SignedLedgerUpdate> = hexes(&c["updates"])
            .iter()
            .map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap())
            .collect();
        let mut want_scope = hexes(&c["scope"]);
        let kept = |us: &[SignedLedgerUpdate]| -> Vec<String> {
            dispute_scope(us)
                .iter()
                .map(|u| hex::encode(u.chain_hash()))
                .collect()
        };
        assert_eq!(kept(&given), want_scope, "{name}: scope");
        want_scope.sort();
        // a function of the set: every rotation of the list, and each reversed
        for k in 0..given.len() * 2 {
            let mut us = given.clone();
            us.rotate_left(k % given.len());
            if k >= given.len() {
                us.reverse();
            }
            let mut scope = kept(&us);
            scope.sort();
            assert_eq!(scope, want_scope, "{name}: scope in order {k}");
            let custody = Custody::of(&us).unwrap();
            let qb = custody.quorum_begin_at(&us, at).unwrap();
            assert_eq!(
                qb.sequence_number,
                c["governing"].as_u64().unwrap(),
                "{name}: governing in order {k}"
            );
            let (effective, ruleset) = custody.effective_at(&us, at);
            assert_eq!(effective, Some(qb.sequence_number), "{name}: effective");
            assert_eq!(ruleset, c["ruleset"].as_str().unwrap(), "{name}: ruleset");
            let vaults: Vec<String> =
                spendable_vaults(us.iter().filter(|u| custody.on_chain(u)), qb, at)
                    .unwrap()
                    .iter()
                    .map(|o| {
                        use bitcoin::hashes::Hash as _;
                        format!("{}:{}", hex::encode(o.txid.to_byte_array()), o.vout)
                    })
                    .collect();
            assert_eq!(vaults, hexes(&c["vaults"]), "{name}: vaults in order {k}");
        }
    }
}
