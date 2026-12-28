//! A command's request to its own daemon is answered by that daemon alone.

use super::test_net::spawn_relay;
use crate::node_cli::{derive_operator_secret, parse_config, send_daemon_request};
use crate::nostr::{NostrTransport, NostrTransportBuilder};
use std::time::Duration;

/// Answer every `removal_splice` request `t` sees on `ledger`, `after` it came.
fn answers(t: NostrTransport, after: Duration, success: bool) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let _ = t.process_events_with_timeout(10).await;
            while let Some(r) = t.try_recv_priority_request().or_else(|| t.try_recv_request()) {
                if r.action != "removal_splice" {
                    continue;
                }
                tokio::time::sleep(after).await;
                let (result, error) = if success {
                    (Some(serde_json::json!({ "named": true })), None)
                } else {
                    (None, Some(format!("unknown action {}", r.action)))
                };
                let sent = t.send_ledger_response(&r.event_id, &r.ledger_id, &r.action, success, result, error, None);
                sent.await.unwrap();
            }
        }
    })
}

/// A request is matched to its answer by an id everyone on the relay sees, and a ledger's request
/// reaches every node that follows the ledger. On a ledger another implementation's key operated,
/// that operator answered `quorum removal-splice` first ("unknown action removal_splice": the
/// action is our daemon's own), and the command took its word and failed, though our daemon had
/// named the outpoint (one-vault devnet, private signet, 2026-12-28).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_our_daemon_answers_a_command() {
    let relay = spawn_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let args: Vec<String> = ["--seed", &"5a".repeat(32), "--network", "regtest", "--relay", &relay, "--data-dir", dir.path().to_str().unwrap()]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let config = parse_config(&args).unwrap();
    let ledger = "c3".repeat(32);

    let ours = derive_operator_secret(&config.seed, config.network).unwrap();
    let daemon = NostrTransportBuilder::new(ours).relay(&relay).build().await.unwrap();
    let other = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
    let bystander = NostrTransportBuilder::new(other).relay(&relay).build().await.unwrap();
    for t in [&daemon, &bystander] {
        t.subscribe_to_requests(&ledger).await.unwrap();
    }
    let tasks = [
        answers(bystander, Duration::ZERO, false),
        answers(daemon, Duration::from_millis(1500), true),
    ];
    tokio::time::sleep(Duration::from_millis(300)).await;

    let took = send_daemon_request(&config, &ledger, "removal_splice", serde_json::json!({})).await;
    for t in tasks {
        t.abort();
    }
    assert_eq!(
        took.map_err(|e| e.to_string()),
        Ok(serde_json::json!({ "named": true })),
        "the command took an answer that was not its daemon's"
    );
}
