//! [`deposits_core::seat_warnings`]: what a wallet warns of in the quorums a ledger's chain seats (DEP-04
//! "What a wallet warns of in a quorum"; SHOULD, no rule of validity). Vectors `seat_warnings.json` (written by
//! cl-deposits inspect/gen-seat-warnings.lisp) and `seat_consent_check.json` (seat-consent's), shared.

use deposits_core::custody_read::custody_of;
use deposits_core::seat_warnings::{seat_stage_consented, seat_warnings};
use deposits_core::tlv::TlvDecode;
use deposits_core::SignedLedgerUpdate as U;
use std::collections::BTreeSet;

fn vector(name: &str) -> serde_json::Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn plain(
    ws: &[deposits_core::seat_warnings::SeatWarning],
) -> Vec<(String, u64, Vec<String>, Option<u64>)> {
    ws.iter()
        .map(|w| {
            (
                w.kind.name().to_string(),
                w.seq,
                w.keys.iter().map(|k| hex::encode(k.serialize())).collect(),
                w.block.map(u64::from),
            )
        })
        .collect()
}

#[test]
fn whose_stage_carries_its_members_consent_and_member_response() {
    let v = vector("seat_consent_check.json");
    for c in v["consents"].as_array().unwrap() {
        let s = &c["stage"];
        let bytes = |k: &str| s[k].as_str().map(|h| hex::decode(h).unwrap());
        let key =
            |h: &str| bitcoin::secp256k1::PublicKey::from_slice(&hex::decode(h).unwrap()).unwrap();
        let got = seat_stage_consented(
            &key(c["operator"].as_str().unwrap()),
            c["ledger_id"].as_str().unwrap(),
            &key(s["member"].as_str().unwrap()),
            &bytes("consent").unwrap(),
            bytes("member_response").as_deref(),
            bytes("member_signature").as_deref(),
        );
        assert_eq!(
            got,
            c["consented_with_member_response"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn what_a_wallet_warns_of_in_the_quorums_a_chain_seats() {
    let v = vector("seat_warnings.json");
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let id = c["ledger_id"].as_str().unwrap();
        let us: Vec<U> = c["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| U::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
            .collect();
        let want: Vec<(String, u64, Vec<String>, Option<u64>)> = c["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| {
                (
                    w["kind"].as_str().unwrap().to_string(),
                    w["seq"].as_u64().unwrap(),
                    w["keys"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|k| k.as_str().unwrap().to_string())
                        .collect(),
                    w["block"].as_u64(),
                )
            })
            .collect();
        assert_eq!(plain(&seat_warnings(&us, id)), want, "{name}");
        let mut back = us.clone();
        back.reverse();
        assert_eq!(
            plain(&seat_warnings(&back, id)),
            want,
            "{name}, read in the other order"
        );
        // what a wallet holds: the custody reading of the set
        let read = custody_of(&us, id, &BTreeSet::new()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let held: Vec<U> = read.rows.iter().chain(&read.newest).cloned().collect();
        assert_eq!(
            plain(&seat_warnings(&held, id)),
            want,
            "{name}, from its custody reading"
        );
    }
}

#[test]
fn each_warning_says_what_it_is_about() {
    let v = vector("seat_warnings.json");
    let c = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            c["name"] == "a dispute winner seats its own second key and two strangers it holds"
        })
        .unwrap();
    let us: Vec<U> = c["updates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| U::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
        .collect();
    let lines: Vec<String> = seat_warnings(&us, c["ledger_id"].as_str().unwrap())
        .iter()
        .map(|w| w.line())
        .collect();
    assert_eq!(lines.len(), 3);
    assert!(
        lines[0].contains("its own key")
            && lines[1].contains("nobody can show agreed")
            && lines[2].contains("never seated")
    );
    assert!(lines.iter().all(|l| l.contains("seq 13")));
}

#[test]
fn a_custodian_alone_is_said_with_how_long() {
    let v = vector("seat_warnings.json");
    let c = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "a dispute winner that has seated no quorum since its acquire")
        .unwrap();
    let us: Vec<U> = c["updates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| U::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
        .collect();
    let block = c["warnings"][0]["block"].as_u64().unwrap() as u32;
    let ws = seat_warnings(&us, c["ledger_id"].as_str().unwrap());
    assert_eq!(ws.len(), 1);
    let line = ws[0].line_at(Some(block + 300));
    assert!(
        line.contains(&format!(
            "has not formed a quorum since block {block}, 300 blocks ago"
        )) && line.contains("your balance is held by one key"),
        "{line}"
    );
}
