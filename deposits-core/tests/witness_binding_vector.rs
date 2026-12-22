//! DEP-16 §The stack, pinned by the shared vector `deposits-protocol/tests/vectors/witness_binding.json`
//! (cl-deposits passes the same file): which obligations a ledger witness is bound to, and where an
//! evaluation ends.

use deposits_core::dep16::Dep16Authorizer;
use deposits_core::messages::LedgerOperation;
use deposits_core::TlvDecode;
use deposits_protocol::types::{Authority, Readings};
use deposits_protocol::Authorizer;

#[test]
fn witness_binding_vector() {
    let text = include_str!("../../deposits-protocol/tests/vectors/witness_binding.json");
    // WITNESS_CASES: a file of the same form instead, to compare the two programs on others.
    let other = std::env::var("WITNESS_CASES").map(|p| std::fs::read_to_string(p).unwrap());
    let text = other.as_deref().unwrap_or(text);
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let limits = [
        deposits_core::dep16::MAX_WITNESS_TRIALS as u64,
        deposits_core::dep16::MAX_EVALUATION_STEPS,
    ];
    assert_eq!(
        limits.map(|n| Some(n)),
        [v["max_trials"].as_u64(), v["max_steps"].as_u64()]
    );
    let text_of = |v: &serde_json::Value| v.as_str().unwrap().to_string();
    let judge = Dep16Authorizer::new();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 85);
    let mut wrong = Vec::new();
    for c in cases {
        let descriptor = match c.get("repeat") {
            Some(r) => {
                let times = c["times"].as_u64().unwrap() as usize;
                text_of(&c["prefix"]) + &text_of(r).repeat(times) + &text_of(&c["suffix"])
            }
            None => text_of(&c["descriptor"]),
        };
        let op =
            LedgerOperation::tlv_decode(&hex::decode(text_of(&c["operation"])).unwrap()).unwrap();
        // What the descriptor reads: the case's state, else nothing in the deposit at height 100.
        let n = |k: &str, d: u64| c["state"].get(k).and_then(|v| v.as_u64()).unwrap_or(d);
        let height = n("height", 100) as u32;
        let readings = match c["kind"].as_str() {
            Some("release") => Readings::Release { height },
            _ => Readings::Deposit {
                balance: n("balance", 0),
                last_signed_activity: n("last_signed_activity", 0) as u32,
                opened_at_block: n("opened_at_block", 0) as u32,
                height,
            },
        };
        let got = judge.judge_reading(&descriptor, &op, &readings);
        let want = match &c["authorized"] {
            serde_json::Value::String(s) if s == "unjudged" => {
                matches!(got, Authority::Unjudged(_))
            }
            w => {
                w.as_bool().unwrap() == (got == Authority::Granted)
                    && !matches!(got, Authority::Unjudged(_))
            }
        };
        if !want {
            wrong.push(format!(
                "{}: want {}, got {got:?}: {descriptor:.600}",
                c["name"], c["authorized"]
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} differ:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
}
