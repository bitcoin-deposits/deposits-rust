//! DEP-18 gated rules per ruleset, shared with cl-deposits (`inspect/vectors/ruleset_rules.txt`,
//! generated there): every registered ruleset against every gated rule, so the two registries
//! agree rule by rule, `confirmed-vault-v10`'s four flags included. `-` is a ledger with no
//! ruleset, where every gated rule is dormant.

use deposits_protocol::types as ls;

fn rule(ruleset: &str, name: &str) -> bool {
    match name {
        "missing_balance_commitment" => ls::ruleset_requires_balance_commitments(ruleset),
        "signed_header" => ls::ruleset_requires_signed_header(ruleset),
        "born_expired" => ls::ruleset_forbids_born_expired(ruleset),
        "collateral_floor" => ls::ruleset_requires_collateral_floor(ruleset),
        "vault_spend_proofs" => ls::ruleset_proves_vault_spends(ruleset),
        "grounded_arms" => ls::ruleset_grounds_arms(ruleset),
        "strict_lottery" => ls::ruleset_strict_lottery(ruleset),
        "fraud_survives_rotation" => ls::ruleset_fraud_survives_rotation(ruleset),
        "acquire_on_confirm" => ls::ruleset_acquire_on_confirm(ruleset),
        "expiry_ends_on_spend" => ls::ruleset_expiry_ends_on_spend(ruleset),
        "recorded_threshold_answer" => ls::ruleset_recorded_threshold_answer(ruleset),
        "yield_evidence" => ls::ruleset_yield_evidence(ruleset),
        "ledger_bound_signatures" => ls::ruleset_ledger_bound_signatures(ruleset),
        "canonical_arms" => ls::ruleset_canonical_arms(ruleset),
        "confirmed_rotation" => ls::ruleset_confirmed_rotation(ruleset),
        "yield_claim_witness" => ls::ruleset_yield_claim_witness(ruleset),
        "one_pending_id" => ls::ruleset_one_pending_id(ruleset),
        other => panic!("unknown gated rule {other}"),
    }
}

#[test]
fn ruleset_rules_vector() {
    let mut n = 0;
    let mut rulesets = std::collections::BTreeSet::new();
    for line in include_str!("vectors/ruleset_rules.txt").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let w: Vec<&str> = line.split(' ').collect();
        assert_eq!(w.len(), 4, "{line}");
        assert_eq!(w[0], "rule", "{line}");
        let ruleset = if w[1] == "-" { "" } else { w[1] };
        if !ruleset.is_empty() {
            assert!(ls::ruleset_known(ruleset), "{line}: not in the registry");
            rulesets.insert(ruleset.to_string());
        }
        assert_eq!(rule(ruleset, w[2]), w[3] == "1", "{line}");
        n += 1;
    }
    assert_eq!(n, 170);
    assert!(rulesets.contains("confirmed-vault-v10"));
}
