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
    4, 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107, 9110, 9111, 9112, 20101, 20102, 20103, 39100,
    39101,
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
        for (id, p) in [(lid.to_string(), CUT), (lid[..16].to_string(), CUT), (CUT.into(), to)] {
            let mut tags = vec![tag(&["l", &id]), tag(&["d", &id]), tag(&["p", p])];
            tags.extend(["e", "action", "t", "n", "i", "r", "status", "v", "va"].map(|n| tag(&[n, CUT])));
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

/// Runs an operator of one ledger as the program does, its main task on a thread and a runtime of its
/// own, beside strange events of `kind`, `stored` before it starts or published while it runs.
/// Whether it lived.
async fn lives_beside(kind: Option<u16>, stored: bool) -> bool {
    let net = TestNet::new(100).await;
    let config = net.config(1);
    let events = {
        let op = net.node(1).await;
        let chain = Chain::open(&op.kp, "bcrt1qopen", 1_000_000_000, 1_000_000_000);
        op.hold(&chain);
        let to = hex::encode(op.pk().x_only_public_key().0.serialize());
        kind.map_or(Vec::new(), |k| strange_events(k, &hex::encode(chain.id), &to))
    };
    if stored {
        give(&net.relay, events.clone());
    }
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
    tokio::time::sleep(Duration::from_secs(8)).await;
    if !stored {
        let c = nostr_sdk::Client::default();
        c.add_relay(&net.relay).await.unwrap();
        c.connect().await;
        for e in events {
            let _ = c.send_event(e).await;
        }
    }
    tokio::task::spawn_blocking(move || running.join().unwrap_or(false))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_text_in_an_event_takes_a_node_down() {
    // As the program logs unless told otherwise: what is not logged is not cut.
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_test_writer()
        .try_init();
    assert!(lives_beside(None, false).await, "alone");
    let runs: Vec<_> = KINDS
        .iter()
        .flat_map(|k| [(*k, false), (*k, true)])
        .map(|(k, stored)| (k, stored, tokio::spawn(lives_beside(Some(k), stored))))
        .collect();
    let mut died = Vec::new();
    for (k, stored, run) in runs {
        if !run.await.unwrap() {
            died.push(format!("kind {k}, stored before it starts: {stored}"));
        }
    }
    assert!(died.is_empty(), "ended by\n{}", died.join("\n"));
}
