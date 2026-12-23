//! `member_fill_read.json` (shared with cl-deposits `inspect/member-fill-verdict-test.lisp` and the
//! spec's `vectors/`): a member's `DisputeEnter` that a relay holds only as another seated key's copy,
//! labelled re-sent, read by that key's name and through to the dereliction verdict.

use super::test_net::{Chain, TestNet};
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use nostr_sdk::{Event, EventBuilder, JsonUtil, Keys, Kind, Tag};

fn chain(mut updates: Vec<SignedLedgerUpdate>) -> Chain {
    let opener = updates.iter().find(|u| u.sequence_number == 0).unwrap().operator_id;
    updates.retain(|u| u.operator_id == opener);
    updates.sort_by_key(|u| u.sequence_number);
    updates.dedup_by_key(|u| u.sequence_number);
    Chain { id: updates[0].ledger_id, opener, reserves: String::new(), updates }
}

/// Every case of the vector, on a relay: what a judge that holds the ledger and no copy of the entry
/// reads of who acted, and how it rules on the member that acted and on the one that sat idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_filled_entry_is_read_by_its_fillers_name_through_to_the_verdict() {
    let text = include_str!("../../../deposits-core/tests/vectors/member_fill_read.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let updates = |x: &serde_json::Value| -> Vec<SignedLedgerUpdate> {
        (x.as_array().unwrap().iter())
            .map(|u| SignedLedgerUpdate::tlv_decode(&hex::decode(u.as_str().unwrap()).unwrap()))
            .map(Result::unwrap)
            .collect()
    };
    let x = |k: &str| -> [u8; 32] { hex::decode(v[k].as_str().unwrap()).unwrap().try_into().unwrap() };
    let id = v["ledger"].as_str().unwrap().to_string();
    let all = updates(&v["defrauded_updates"]);
    let entry = SignedLedgerUpdate::tlv_decode(&hex::decode(v["entry"].as_str().unwrap()).unwrap()).unwrap();
    let fill = Event::from_json(v["fill_event"].to_string()).unwrap();
    fill.verify().unwrap();
    assert_eq!(fill.pubkey.to_bytes(), x("idle"));
    assert!(fill.tags.iter().any(|t| t.as_slice() == ["t", "r54"]));
    let labels: Vec<String> = [54u8, 57].iter().map(|k| deposits_nostr::resent_label(*k)).collect();
    assert_eq!(serde_json::json!(labels), v["filler_labels"]);
    let noise = |by: &Keys, n: u64, label: &str, what: &str| -> Vec<Event> {
        (0..n)
            .map(|i| {
                EventBuilder::new(Kind::Custom(9100), format!("{what} {i}"))
                    .tag(Tag::parse(["d", &id[..16]]).unwrap())
                    .tag(Tag::parse(["n", "4"]).unwrap())
                    .tag(Tag::parse(["t", label]).unwrap())
                    .custom_created_at((fill.created_at.as_u64() + 5 + i).into())
                    .sign_with_keys(by)
                    .unwrap()
            })
            .collect()
    };
    let proof = |side: &str| -> deposits_core::fraud::FraudBroadcast {
        let proof = serde_json::from_value(v["proofs"][side]["proof"].clone()).unwrap();
        deposits_core::fraud::FraudBroadcast { embedding: None, causal_chain: vec![], proof }
    };
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let label = case["label"].as_str().unwrap();
        let mut held = Vec::new();
        if case["fill"] == 1 {
            held.push(fill.clone());
        }
        let by = Keys::parse(v["secrets"][case["by"].as_str().unwrap()].as_str().unwrap()).unwrap();
        held.extend(noise(&by, case["heap"].as_u64().unwrap(), label, "heap"));
        held.extend(noise(&Keys::generate(), case["junk"].as_u64().unwrap(), label, "junk"));
        let mut net = TestNet::new(v["height"].as_u64().unwrap() as u32).await;
        net.relay = super::test_net::spawn_relay_with(held).await;
        let judge = net.node(10).await;
        judge.hold(&chain(all.clone()));
        for side in ["acted", "idle"] {
            judge.hold(&chain(updates(&v["proofs"][side]["member_ledger"])));
        }
        let mut parties: Vec<String> =
            super::confiscation_rebuild::ledger_parties(&all).iter().map(hex::encode).collect();
        parties.sort();
        assert_eq!(serde_json::json!(parties), v["parties"], "{name}: the parties read by name");
        let fillers = super::confiscation_rebuild::ledger_parties(&all);
        let acts = judge.node.nostr.fetch_dispute_acts(&id, &[x("acted")], &fillers).await;
        let found = acts.as_ref().is_ok_and(|a| a.iter().any(|u| u.chain_hash() == entry.chain_hash()));
        let mut ruled = Vec::new();
        for side in ["acted", "idle"] {
            let got = judge.node.verify_fraud_grounds(&proof(side), u64::MAX).await;
            ruled.push(match &got {
                Ok(()) => "convicted",
                Err(e) if deposits_core::fraud::is_no_verdict(e) => "no verdict",
                Err(e) => {
                    assert!(e.contains("disputed within its window"), "{name}: {side} is let off for another reason: {e}");
                    "not convicted"
                }
            });
            println!("CASE {name}: {side}: {got:?}");
        }
        println!("CASE {name}: found {found} answer {} acted {:?} idle {:?}", acts.is_ok(), ruled[0], ruled[1]);
        assert_eq!(found, case["found"] == 1, "{name}: found");
        assert_eq!(acts.is_ok(), case["answer"] == 1, "{name}: an answer");
        assert_eq!(ruled[0], case["verdict"]["acted"], "{name}: the member that acted");
        assert_eq!(ruled[1], case["verdict"]["idle"], "{name}: the member that sat idle");
    }
}
