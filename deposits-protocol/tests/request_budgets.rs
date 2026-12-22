//! `request_budgets.json`, shared with cl-deposits and the spec.
use deposits_protocol::request_budgets::budget_room;

#[test]
fn the_shared_budget_vector() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/request_budgets.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for c in cases {
        let heights: Vec<u32> = c["heights"].as_array().unwrap().iter().map(|h| h.as_u64().unwrap() as u32).collect();
        let got = budget_room(
            &heights,
            c["limit"].as_u64().unwrap() as usize,
            c["window"].as_u64().unwrap() as u32,
            c["tip"].as_u64().unwrap() as u32,
        );
        assert_eq!(got.map(u64::from), c["room_from"].as_u64(), "{}", c["name"]);
    }
}
