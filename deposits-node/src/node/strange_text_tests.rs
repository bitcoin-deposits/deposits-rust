//! Text a stranger put in an event, on a running node. What we log of an id was cut at its sixteenth
//! byte, and cutting a string inside a character panics: one fraud proof whose `accused` is no key
//! ended every node that read it, and ended it again after each restart.

use super::test_net::{give, Chain, TestNet};
use super::*;
use nostr_sdk::{EventBuilder, Keys, Kind, Tag};
use std::sync::Arc;
use std::time::Duration;

/// Sixteen bytes end inside its sixth character.
const CUT: &str = "€€€€€€€€€€€€€€€€€€€€€€";

const KINDS: [u16; 17] = [
    4, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107, 9110, 9111, 9112, 20101, 20102, 20103,
    39100, 39101,
];

/// Events of `kind` about the ledger `lid`, some addressed to `to`, with text in them that is not
/// what anyone expects there.
fn strange_events(kind: u16, lid: &str, to: &str) -> Vec<nostr_sdk::Event> {
    let k = Keys::generate();
    let tag = |t: &[&str]| Tag::parse(t.iter().map(|s| s.to_string())).unwrap();
    let proof = |accused: &str, ledger: &str| {
        serde_json::json!({
            "proof": {
                "proof_type": "QuorumExpired", "accused": accused, "ledger_id": ledger,
                "evidence": {"QuorumExpired":
                    {"anchor_block_hash": "00".repeat(32), "quorum_expiry": 5}},
            },
            "causal_chain": [],
        })
    };
    let contents = [
        CUT.to_string(),
        proof(CUT, lid).to_string(),
        proof(to, CUT).to_string(),
        serde_json::json!({
            "ledger_id": CUT, "reason": CUT, "disputer_pubkey": CUT, "event_id": CUT, "timestamp": 0,
        })
        .to_string(),
        serde_json::json!({
            "success": true, "result": {}, "error": CUT, "request_id": CUT, "ledger_id": CUT,
        })
        .to_string(),
    ];
    let mut out = Vec::new();
    for content in contents {
        for (id, p) in [
            (lid.to_string(), CUT),
            (lid[..16].to_string(), CUT),
            (CUT.into(), to),
            (CUT.into(), CUT),
        ] {
            let mut tags = vec![tag(&["l", &id]), tag(&["d", &id]), tag(&["p", p])];
            tags.extend(
                ["e", "action", "t", "n", "i", "r", "status", "v", "va"].map(|n| tag(&[n, CUT])),
            );
            out.push(
                EventBuilder::new(Kind::Custom(kind), &content)
                    .tags(tags)
                    .sign_with_keys(&k)
                    .unwrap(),
            );
        }
    }
    out
}

/// A signed update of no ledger, whose `d` tag has a character across its sixteenth byte: kept by a
/// relay, it ended two nodes of a test net, and each again when it was started again.
const OF_NO_LEDGER: &str = r#"{"pubkey":"a0f71f9dc050f35cdebb5ef20e79277ca6f0814ea2279895df60c08dae766e83",
"created_at":1797504924,"kind":9100,"tags":[["d","aaaaaaaaaaaaaaa€bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]],
"content":"AAAA","id":"f32ea4caecd367d8d5fdc05836ce6b509ef5f2f3cc9820ec5f6e80824d2a279d",
"sig":"eb5b07134af6c1dee2e02fa7c5b3cddb5fdc65dd58291d90d9721e4c062f6244b08cc37c7226727220fdc9cc5a87593d5867716da336bc7f693487fd327ea5d4"}"#;

/// Runs an operator of one ledger as the program does, its main task on a thread and a runtime of its
/// own, beside the strange events `of` its ledger and key. They are published while it runs, and kept:
/// it is started again on the same data. Whether it lived, each time.
async fn lives_beside(of: impl FnOnce(&str, &str) -> Vec<nostr_sdk::Event>) -> [bool; 2] {
    let net = TestNet::new(100).await;
    let config = net.config(1);
    let events = {
        let op = net.node(1).await;
        let chain = Chain::open(&op.kp, "bcrt1qopen", 1_000_000_000, 1_000_000_000);
        op.hold(&chain);
        let to = hex::encode(op.pk().x_only_public_key().0.serialize());
        of(&hex::encode(chain.id), &to)
    };
    let mut lived = [false; 2];
    for (run, lived) in lived.iter_mut().enumerate() {
        let config = config.clone();
        let running = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let node = Arc::new(Node::new(config).await.unwrap());
                // Cut off here, it was running; else it ended by itself.
                tokio::time::timeout(Duration::from_secs(25), node.run())
                    .await
                    .is_err()
            })
        });
        if run == 0 {
            tokio::time::sleep(Duration::from_secs(8)).await;
            let c = nostr_sdk::Client::default();
            c.add_relay(&net.relay).await.unwrap();
            c.connect().await;
            for e in &events {
                let _ = c.send_event(e.clone()).await;
            }
            give(&net.relay, events.clone());
        }
        *lived = tokio::task::spawn_blocking(move || running.join().unwrap_or(false))
            .await
            .unwrap();
    }
    lived
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_text_in_an_event_takes_a_node_down() {
    // As the program logs unless told otherwise: what is not logged is not cut.
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_test_writer()
        .try_init();
    assert_eq!(lives_beside(|_, _| Vec::new()).await, [true; 2], "alone");
    let of_no_ledger = || vec![serde_json::from_str(OF_NO_LEDGER).unwrap()];
    let mut runs = vec![(
        "of no ledger".to_string(),
        tokio::spawn(lives_beside(move |_, _| of_no_ledger())),
    )];
    runs.extend(KINDS.map(|k| {
        let run = tokio::spawn(lives_beside(move |lid, to| strange_events(k, lid, to)));
        (format!("kind {k}"), run)
    }));
    let mut died = Vec::new();
    for (what, run) in runs {
        let lived = run.await.unwrap();
        if lived != [true; 2] {
            died.push(format!(
                "{what}: lived {}, started again {}",
                lived[0], lived[1]
            ));
        }
    }
    assert!(died.is_empty(), "ended by\n{}", died.join("\n"));
}
