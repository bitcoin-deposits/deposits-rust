//! Who may be told "paid" (`deposits_audit::follow`), over `invoice_chain.json`: a ledger up to when an
//! invoice was made, and what was published after it.

use deposits_audit::follow::{Follow, Invoice, Paid};
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/invoice_chain.json")).unwrap()
}

fn blobs(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|b| b.as_str().unwrap().to_string()).collect()
}

fn asks<'a>(f: &'a Value, hash: &str) -> Invoice<'a> {
    Invoice {
        deposit_id: f["deposit_id"].as_str().unwrap(),
        payment_hash: f[hash].as_str().unwrap(),
        amount_msats: f["amount_msats"].as_u64().unwrap(),
        after: f["tip"].as_u64().unwrap(),
    }
}

#[test]
fn paid_is_said_of_a_credit_on_the_verified_chain_and_of_nothing_else() {
    let mut f = fixture();
    says_of_each_case(&f);
    let alone = f["alone"].take();
    for (k, v) in alone.as_object().unwrap() {
        f[k] = v.clone();
    }
    says_of_each_case(&f);
}

fn says_of_each_case(f: &Value) {
    for case in f["cases"].as_array().unwrap() {
        let (name, updates) = (case["name"].as_str().unwrap(), blobs(&case["updates"]));
        // at once, one by one, and one by one backwards
        let ways = [vec![updates.clone()], each(updates.iter()), each(updates.iter().rev())];
        for way in ways {
            let mut chain = Follow::new(f["ledger_id"].as_str().unwrap());
            chain.add_base64(&blobs(&f["chain"]));
            assert_eq!(chain.tip(), Ok(f["tip"].as_u64().unwrap()), "{name}");
            let mut said = chain.paid(&asks(f, "payment_hash"));
            assert_eq!(said, Ok(None), "{name}");
            for some in way {
                chain.add_base64(&some);
                said = chain.paid(&asks(f, "payment_hash"));
            }
            match name.split(':').next().unwrap() {
                "paid" => assert!(matches!(said, Ok(Some(Paid { by_quorum: true, .. }))), "{name}: {said:?}"),
                "word" => assert!(matches!(said, Ok(Some(Paid { by_quorum: false, .. }))), "{name}: {said:?}"),
                "unpaid" => assert_eq!(said, Ok(None), "{name}"),
                _ => assert!(said.is_err(), "{name}: {said:?}"),
            }
        }
    }
}

fn each<'a>(updates: impl Iterator<Item = &'a String>) -> Vec<Vec<String>> {
    updates.map(|u| vec![u.clone()]).collect()
}

/// The same amount to the same deposit, on the chain since before the invoice was made.
#[test]
fn an_older_credit_pays_no_invoice() {
    let f = fixture();
    let mut chain = Follow::new(f["ledger_id"].as_str().unwrap());
    chain.add_base64(&blobs(&f["chain"]));
    let mut asked = asks(&f, "older_payment_hash");
    assert_eq!(chain.paid(&asked), Ok(None));
    asked.after -= 1;
    assert!(matches!(chain.paid(&asked), Ok(Some(_))), "it is there");
}

/// An update is published by its operator first and comes again with its cosignatures.
#[test]
fn cosignatures_may_come_later() {
    let f = fixture();
    let mut chain = Follow::new(f["ledger_id"].as_str().unwrap());
    chain.add_base64(&blobs(&f["chain"]));
    let case = |name: &str| {
        let all = f["cases"].as_array().unwrap();
        blobs(&all.iter().find(|c| c["name"] == name).unwrap()["updates"])
    };
    chain.add_base64(&case("unpaid: cosigned by nobody"));
    assert_eq!(chain.paid(&asks(&f, "payment_hash")), Ok(None));
    chain.add_base64(&case("paid"));
    assert!(matches!(chain.paid(&asks(&f, "payment_hash")), Ok(Some(_))));
}
