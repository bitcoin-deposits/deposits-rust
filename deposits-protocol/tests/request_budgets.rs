//! `request_budgets.json`, shared with cl-deposits and the spec.
use deposits_protocol::request_budgets::{aged, aged_since, budget_room, embed_ceiling};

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

/// `embed_policy.json`, shared with cl-deposits and the spec: the floor and the ceiling.
#[test]
fn the_shared_floor_and_ceiling_vector() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/embed_policy.json")).unwrap();
    let n = |x: &serde_json::Value| x.as_u64().map(|v| v as u32);
    let hs = |x: &serde_json::Value| x.as_array().unwrap().iter().map(|h| h.as_u64().unwrap() as u32).collect::<Vec<_>>();
    for c in v["aged_since"].as_array().unwrap() {
        let got = aged_since(n(&c["since"]), c["held_msats"].as_u64().unwrap(), c["floor_sats"].as_u64().unwrap(), n(&c["height"]).unwrap());
        assert_eq!(got, n(&c["result"]), "{}", c["name"]);
    }
    for c in v["aged"].as_array().unwrap() {
        let got = aged(n(&c["since"]), n(&c["tip"]).unwrap(), n(&c["window"]).unwrap());
        assert_eq!(got, c["result"].as_bool().unwrap(), "{}", c["name"]);
    }
    let cases = v["ceiling"].as_array().unwrap();
    assert!(cases.len() >= 7);
    for c in cases {
        let got = embed_ceiling(&hs(&c["our_heights"]), &hs(&c["embed_heights"]), c["first"].as_bool().unwrap(),
                                n(&c["tip"]).unwrap(), n(&c["window"]).unwrap(), c["percent"].as_u64().unwrap());
        assert_eq!(got, c["refused"].as_bool().unwrap(), "{}", c["name"]);
    }
}

/// `embed_policy.json`'s `service_terms`: what a member does not seat.
#[test]
fn the_shared_service_terms_vector() {
    use deposits_protocol::request_budgets::{service_terms_refusal, SERVICE_RESPONSE_CAP, SERVICE_RESPONSE_FLOOR};
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/embed_policy.json")).unwrap();
    let cases = v["service_terms"].as_array().unwrap();
    assert!(cases.len() >= 7);
    for c in cases {
        assert_eq!(c["cap"].as_u64(), Some(u64::from(SERVICE_RESPONSE_CAP)));
        assert_eq!(c["floor"].as_u64(), Some(u64::from(SERVICE_RESPONSE_FLOOR)));
        let declared: Vec<Option<u32>> = c["declared"].as_array().unwrap().iter().map(|x| x.as_u64().map(|v| v as u32)).collect();
        assert_eq!(service_terms_refusal(&declared).map(u64::from), c["refused"].as_u64(), "{}", c["name"]);
    }
}
