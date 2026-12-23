//! AWAITS DECISIONS 59, 60, 62 (with the user): the `ruled` checks FAIL TODAY, by design, so they are
//! `#[ignore]`d; run them with `--ignored`. The shared vector seat_consent.json (written by cl
//! inspect/gen-seat-consent.lisp): what a reader with no replica takes of each chain now (both programs agree)
//! and what it must take once ruled.
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use serde_json::Value;

const VECTOR: &str = include_str!("vectors/seat_consent.json");

fn cases() -> Vec<(Value, Result<deposits_core::ledger::Ledger, String>)> {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let updates: Vec<SignedLedgerUpdate> = c["updates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| {
                    SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap())
                        .unwrap()
                })
                .collect();
            let l =
                deposits_core::chain::verified_ledger(&updates, c["ledger_id"].as_str().unwrap());
            (c.clone(), l)
        })
        .collect()
}

#[test]
fn seat_consent_today_as_cl() {
    let all = cases();
    assert_eq!(all.len(), 3);
    for (c, l) in all {
        let got = (l.is_ok(), l.as_ref().map_or(0, |l| l.history.len()));
        let want = (
            c["today"]["verified"].as_bool().unwrap(),
            c["today"]["chain_length"].as_u64().unwrap() as usize,
        );
        assert_eq!(got, want, "{}", c["name"]);
    }
}

#[test]
#[ignore = "awaits decisions 59, 60, 62"]
fn seat_consent_ruled() {
    use deposits_protocol::messages::LedgerOperation;
    let mut failed = Vec::new();
    for (c, l) in cases() {
        let name = c["name"].as_str().unwrap().to_string();
        let cut = c["ruled"]["refused_at_or_before"].as_u64().unwrap();
        let Ok(l) = l else { continue };
        if l.history.iter().any(|u| u.sequence_number >= cut) {
            failed.push(format!(
                "AWAITS DECISION {}: {name}: an update from seq {cut} on is taken",
                c["decision"].as_str().unwrap()
            ));
        }
        if let Some((u, members)) =
            l.history
                .iter()
                .rev()
                .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                    Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) => {
                        Some((u, quorum_members))
                    }
                    _ => None,
                })
        {
            let mut xs: Vec<[u8; 32]> = std::iter::once(u.operator_id)
                .chain(members.iter().map(|m| m.pubkey))
                .map(|k| k.x_only_public_key().0.serialize())
                .collect();
            let n = xs.len();
            xs.sort();
            xs.dedup();
            if xs.len() != n {
                failed.push(format!(
                    "AWAITS DECISION 60: {name}: the vault it takes seats one party twice"
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}
