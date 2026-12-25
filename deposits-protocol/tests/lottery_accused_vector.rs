//! DEP-03 §Lottery, shared with cl-deposits (`tests/vectors/lottery_accused.txt`): a key the
//! dispute's own grounds convict never wins its lottery. `accused` cases check
//! [`FraudProof::accused_keys`] against the keys cl's `proof-accused-keys` derives from the same
//! proof; `cut` cases check the cut drops exactly the accused armers, keeping order (the
//! deposits-node eligibility cut applies the same filter before the snapshot).

use deposits_protocol::fraud::FraudBroadcast;

fn keys(s: &str) -> Vec<String> {
    if s == "none" {
        vec![]
    } else {
        s.split_whitespace().map(str::to_string).collect()
    }
}

#[test]
fn lottery_accused_vector() {
    let text = include_str!("vectors/lottery_accused.txt");
    let mut kind = String::new();
    let mut name = String::new();
    let mut fields: std::collections::HashMap<String, String> = Default::default();
    let mut n = 0;
    let mut superseded = 0;
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (head, rest) = line.split_once(' ').unwrap_or((line, ""));
        match head {
            "accused" if kind == "cut" || kind == "judge" => {
                fields.insert("accused".into(), rest.into());
            }
            "accused" | "cut" | "judge" => {
                kind = head.into();
                name = rest.into();
                fields.clear();
            }
            "end" => {
                n += 1;
                let expect = fields.get("expect").cloned().unwrap_or_default();
                if kind == "judge" {
                    // DEP-06 §Authorised confiscation under strict-lottery-v8.
                    let rs = fields["ruleset"].clone();
                    let rs = if rs == "-" { String::new() } else { rs };
                    let ok = deposits_protocol::types::lottery_admissible(
                        &rs,
                        &keys(&fields["participants"]),
                        &keys(&fields["accused"]),
                    );
                    let got = if ok { "admissible" } else { "inadmissible" };
                    assert_eq!(got, expect, "judge {name}");
                    kind.clear();
                    continue;
                }
                let got = if kind == "accused" {
                    let b: FraudBroadcast = serde_json::from_str(&fields["proof"])
                        .unwrap_or_else(|e| panic!("{name}: {e}"));
                    let mut k: Vec<String> = b
                        .proof
                        .accused_keys()
                        .iter()
                        .map(|k| hex::encode(k.serialize()))
                        .collect();
                    k.sort();
                    k
                } else {
                    let accused = keys(&fields["accused"]);
                    keys(&fields["armers"])
                        .into_iter()
                        .filter(|a| !accused.contains(a))
                        .collect()
                };
                let got = if got.is_empty() {
                    "none".to_string()
                } else {
                    got.join(" ")
                };
                // DEP-06 §What a signature covers (spec 58ceccc): an Equivocation convicts a
                // cosigner only across two parents. The file's equivocations are of two updates
                // on one parent and it names their common cosigners, as the rule before did:
                // the accused alone is convicted now. The file is cl-deposits' to regenerate.
                if kind == "accused" && one_parent_equivocation(&fields["proof"]) {
                    let b: FraudBroadcast = serde_json::from_str(&fields["proof"]).unwrap();
                    let accused = &b.proof.accused[2..];
                    assert_eq!(got, accused, "{kind} {name}: the operator alone");
                    assert!(keys(&expect).contains(&got), "{kind} {name}");
                    superseded += 1;
                    kind.clear();
                    continue;
                }
                assert_eq!(got, expect, "{kind} {name}");
                kind.clear();
            }
            _ => {
                fields.insert(head.into(), rest.into());
            }
        }
    }
    assert_eq!(n, 25, "every lottery_accused case ran");
    assert_eq!(superseded, 2, "the cases the two-parents rule reads otherwise");
}

/// Whether `proof` (a broadcast's JSON) is an Equivocation whose two updates extend one update.
fn one_parent_equivocation(proof: &str) -> bool {
    use deposits_protocol::fraud::FraudEvidence;
    use deposits_protocol::tlv::TlvDecode;
    use deposits_protocol::types::SignedLedgerUpdate;
    let Ok(b) = serde_json::from_str::<FraudBroadcast>(proof) else {
        return false;
    };
    let FraudEvidence::Equivocation { update_a_hex, update_b_hex, .. } = &b.proof.evidence else {
        return false;
    };
    let update = |h: &str| SignedLedgerUpdate::tlv_decode(&hex::decode(h).ok()?).ok();
    match (update(update_a_hex), update(update_b_hex)) {
        (Some(a), Some(b)) => a.previous_hash == b.previous_hash,
        _ => false,
    }
}
