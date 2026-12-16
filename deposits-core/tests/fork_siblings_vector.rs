//! DEP-03 §"Siblings on a fork", "Conflicting arms" and DEP-06 §"A fork author's equivocation"
//! (`confirmed-vault-v10`): the vector shared with cl-deposits, which generates it. The manifests are
//! judged in deposits-node (`armers.rs`).

use deposits_core::fraud::{verify_fork_equivocation, FraudBroadcast};
use deposits_core::messages::LedgerOperation;
use deposits_core::siblings::{counted_chain, counted_updates, ledger_siblings};
use deposits_core::{SignedLedgerUpdate, TlvDecode};

fn vector() -> serde_json::Value {
    serde_json::from_str(include_str!("vectors/fork_siblings.json")).unwrap()
}

fn updates(v: &serde_json::Value) -> Vec<SignedLedgerUpdate> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|h| {
            SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
        })
        .collect()
}

fn strings(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

/// The counted `DisputeEnter`: among those at or above `q`, the latest, the first in the canonical order
/// at one sequence (`dispute_scope`, vector `enter_after_yield.txt`).
fn counted_enter(updates: &[SignedLedgerUpdate], q: u64) -> SignedLedgerUpdate {
    let mut enters: Vec<&SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| {
            matches!(LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeEnter { last_valid_sequence, .. }) if last_valid_sequence >= q)
        })
        .collect();
    enters.sort_by_key(|u| (std::cmp::Reverse(u.sequence_number), u.content_hash));
    enters[0].clone()
}

#[test]
fn every_order_of_the_updates_excludes_counts_and_proves_the_same() {
    let v = vector();
    let cases = v["cases"].as_array().unwrap();
    for c in cases {
        let (name, q) = (c["name"].as_str().unwrap(), c["q"].as_u64().unwrap());
        let mut us = updates(&c["updates"]);
        us.reverse();
        for _ in 0..us.len() {
            us.rotate_left(1);
            let found = ledger_siblings(&us, q);
            assert_eq!(
                found.iter().any(|s| s.excludes()),
                c["excluded"] == 1,
                "{name}: excluded"
            );
            match found.first().and_then(|s| s.proof.as_ref()) {
                None => assert!(c["proof"].is_null(), "{name}: no proof"),
                Some((chain, low, high)) => {
                    let got: Vec<String> =
                        chain.iter().map(|u| hex::encode(u.chain_hash())).collect();
                    assert_eq!(got, strings(&c["proof"]["chain"]), "{name}: the chain");
                    assert_eq!(
                        hex::encode(low.operator_digest()),
                        c["proof"]["low"],
                        "{name}"
                    );
                    assert_eq!(
                        hex::encode(high.operator_digest()),
                        c["proof"]["high"],
                        "{name}"
                    );
                }
            }
            let refs: Vec<&SignedLedgerUpdate> = us.iter().collect();
            let got: Vec<String> = counted_chain(&refs, &counted_enter(&us, q))
                .iter()
                .map(hex::encode)
                .collect();
            assert_eq!(got, strings(&c["counted"]), "{name}: counted");
            // What a builder keeps holds the counted fork, whole, and none of its other branches.
            let kept: Vec<String> = counted_updates(&us)
                .iter()
                .map(|u| hex::encode(u.chain_hash()))
                .collect();
            assert!(got.iter().all(|h| kept.contains(h)), "{name}: kept");
        }
    }
    assert!(cases.len() >= 15, "every case ran: {}", cases.len());
}

#[test]
fn a_fork_author_s_equivocation_verifies_on_the_disputed_ledger_alone() {
    let v = vector();
    let base = |ruleset: &str| {
        let b = v["bases"].as_array().unwrap();
        updates(&b.iter().find(|b| b["ruleset"] == ruleset).unwrap()["updates"])
    };
    for p in v["proofs"].as_array().unwrap() {
        let name = p["name"].as_str().unwrap();
        let b: FraudBroadcast = serde_json::from_str(p["broadcast"].as_str().unwrap()).unwrap();
        assert_eq!(hex::encode(b.proof.proof_hash()), p["proof_hash"], "{name}");
        let got = verify_fork_equivocation(&b.proof, &base(p["ruleset"].as_str().unwrap()), None);
        assert_eq!(got.is_ok(), p["valid"] == 1, "{name}: {got:?}");
        if got.is_ok() {
            let chain = b.proof.fork_chain().unwrap();
            assert_eq!(
                b.proof.history_needs(),
                vec![(hex::encode(chain[0].ledger_id), 6)],
                "{name}: it rests on the disputed ledger's fork point"
            );
            assert_eq!(
                b.proof.accused_keys(),
                vec![chain[0].operator_id.x_only_public_key().0],
                "{name}: and convicts its author alone"
            );
            // The same proof as this implementation writes it.
            let found = ledger_siblings(
                &chain
                    .iter()
                    .cloned()
                    .chain(siblings_of(&b))
                    .collect::<Vec<_>>(),
                0,
            );
            let (c, lo, hi) = found[0].proof.clone().unwrap();
            let ours = deposits_core::fraud::FraudProof::fork_equivocation(
                &found[0].author,
                b.proof.ledger_id.clone(),
                &c,
                &lo,
                &hi,
            );
            assert!(
                verify_fork_equivocation(&ours, &base(p["ruleset"].as_str().unwrap()), None)
                    .is_ok(),
                "{name}: ours"
            );
        }
    }
}

fn siblings_of(b: &FraudBroadcast) -> Vec<SignedLedgerUpdate> {
    let deposits_core::fraud::FraudEvidence::ForkEquivocation {
        sibling_low,
        sibling_high,
        ..
    } = &b.proof.evidence
    else {
        panic!()
    };
    [sibling_low, sibling_high]
        .iter()
        .map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap())
        .collect()
}
