//! [`deposits_core::seat_warnings`]: what a wallet warns of in the quorums a ledger's chain seats (DEP-04
//! "What a wallet warns of in a quorum"; SHOULD, no rule of validity). Vectors `seat_warnings.json` and
//! `seat_consent_check.json` (seat-consent's), shared with cl-deposits.

use deposits_core::seat_warnings::{seat_stage_consented, seat_warnings};
use deposits_core::tlv::TlvDecode;
use deposits_core::SignedLedgerUpdate as U;

fn vector(name: &str) -> serde_json::Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn plain(ws: &[deposits_core::seat_warnings::SeatWarning]) -> Vec<(String, u64, Vec<String>)> {
    ws.iter()
        .map(|w| {
            (
                w.kind.name().to_string(),
                w.seq,
                w.keys.iter().map(|k| hex::encode(k.serialize())).collect(),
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

/// The vector's ledgers are of the two-vault rulesets: what is read of them is the one warning that is
/// still one under DEP-23, a seat nobody can show was agreed to.
#[test]
fn a_seat_nobody_can_show_was_agreed_to() {
    let v = vector("seat_warnings.json");
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let mut warned = 0;
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let id = c["ledger_id"].as_str().unwrap();
        let us: Vec<U> = c["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| U::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
            .collect();
        let want: Vec<(String, u64, Vec<String>)> = c["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|w| w["kind"] == "unconsented")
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
                )
            })
            .collect();
        warned += want.len();
        assert_eq!(plain(&seat_warnings(&us, id)), want, "{name}");
        let mut back = us.clone();
        back.reverse();
        assert_eq!(
            plain(&seat_warnings(&back, id)),
            want,
            "{name}, read in the other order"
        );
        for w in seat_warnings(&us, id) {
            let line = w.line();
            assert!(
                line.contains("nobody can show agreed") && line.contains(&format!("seq {}", w.seq)),
                "{line}"
            );
        }
    }
    assert!(warned > 0);
}
