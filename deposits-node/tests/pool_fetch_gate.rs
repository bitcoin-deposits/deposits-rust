//! Static check: who reads a relay through the pool's own fetch.
//!
//! nostr-relay-pool 0.37's `fetch_events` (on a `Client` or a `Relay`) says `Ok` with whatever had
//! come when its notification channel lags or closes, when a relay times out, or when none is
//! connected: an answer that may be part of one. A read whose emptiness or wholeness means
//! something (a verdict, a winner, a signature we may not give twice, a cursor that moves past
//! what was read) goes through `deposits_nostr::fetch_page` / `fetch_whole` / `fetch_answered`,
//! which count a read only after each relay's EOSE.
//!
//! Every other caller is listed here with why a short read can only miss something whose
//! absence decides nothing (or only delays). A new caller fails this test until it is either
//! moved to those, or listed with its reason.

use std::path::{Path, PathBuf};

const POOL_FETCH: &[&str] = &[
    ".fetch_events(",
    ".fetch_events_from(",
    ".fetch_combined_events(",
    ".stream_events(",
    ".stream_events_from(",
    ".stream_events_targeted(",
];

/// (file under the workspace, enclosing fn, why a short read is harmless there)
const ALLOWED: &[(&str, &str, &str)] = &[
    ("deposits-nostr/src/lib.rs", "publish_ledger_update_confirmed", "reads back what we sent: a miss is an error to the caller"),
    ("deposits-nostr/src/lib.rs", "fetch_recovery_agreements", "agreements are counted toward a threshold: a miss delays"),
    ("deposits-nostr/src/lib.rs", "delete_ledger_advertisement", "best effort by Nostr's nature; the `a` tag covers a miss"),
    ("deposits-nostr/src/lib.rs", "get_advertisement_timestamp", "our own ad's date, to date the next after it"),
    ("deposits-nostr/src/lib.rs", "fetch_ledger_advertisements", "discovery of ledgers to offer"),
    ("deposits-nostr/src/lib.rs", "fetch_agent_advertisements", "discovery"),
    ("deposits-nostr/src/lib.rs", "fetch_swap_advertisements", "discovery"),
    ("deposits-nostr/src/lib.rs", "remirror_advertisements", "copies what it finds; a miss is copied next time"),
    ("deposits-nostr/src/lib.rs", "fetch_ledger_advertisement", "discovery: the ledger's relays and fees"),
    ("deposits-nostr/src/lib.rs", "fetch_ledger_advertisement_by", "the operator's newest ad: an older one names an older delegate, who is asked and not trusted"),
    ("deposits-nostr/src/lib.rs", "fetch_price_and_tip", "a price hint"),
    ("deposits-nostr/src/lib.rs", "fetch_disputes", "a CLI listing"),
    ("deposits-nostr/src/lib.rs", "fetch_ledger_update_by_seq", "finding one is enough; None is asked again"),
    ("deposits-nostr/src/lib.rs", "fetch_challenge_answers", "strangers' answers, bounded and read as far as they come by design (a flood must not hide or hold off the members', which are read whole by name)"),
    ("deposits-nostr/src/lib.rs", "fetch_dispute_acts", "strangers' acts, read as far as they come by design (a flood must not hold a verdict off); the members' are read whole"),
    ("deposits-nostr/src/lib.rs", "fetch_ledger_updates_range", "no caller"),
    ("deposits-nostr/src/lib.rs", "fetch_recent_requests", "polling fallback to the live subscription"),
    ("deposits-nostr/src/lib.rs", "fetch_response", "polling for one answer; None is asked again"),
    ("deposits-nostr/src/lib.rs", "fetch_responses_since", "polling fallback to the live subscription"),
    ("deposits-nostr/src/lib.rs", "poll_events", "polling fallback to the live subscription"),
    ("deposits-node/src/agent.rs", "fetch_advertisements", "discovery"),
    ("deposits-node/src/bin/transfer-simulator.rs", "fetch_advertisements", "a test tool"),
    ("deposits-node/src/bin/htlc-agent.rs", "publish_agent_advertisement", "our own previous date"),
    ("deposits-node/src/bin/bridge.rs", "publish_bridge_advertisement", "our own previous date"),
    ("deposits-node/src/node_cli/disputes.rs", "fetch_ledger_updates_from_relay", "CLI backfill over the local history"),
    ("deposits-node/src/node_cli/archive.rs", "fetch_updates_paginated", "the archivist: a copy, asked again next run"),
    ("deposits-node/src/node_cli/archive.rs", "fetch_fraud_broadcasts", "the archivist"),
    ("deposits-node/src/node_cli/bootstrap.rs", "validate_admin_profile", "finding the profile is enough"),
    ("deposits-node/src/node_cli/nostr_commands.rs", "fetch_all_events_paginated", "CLI listing"),
    ("deposits-node/src/node_cli/nostr_commands.rs", "nostr_list", "CLI listing"),
    ("deposits-node/src/node_cli/nostr_commands.rs", "nostr_events", "CLI listing"),
    ("deposits-node/src/node_cli/nostr_commands.rs", "nostr_updates", "CLI listing"),
    ("deposits-node/src/node_cli/recovery.rs", "recovery_confiscate", "signatures toward a threshold: a miss waits"),
    ("deposits-node/src/node_cli/recovery.rs", "recovery_forfeit_sweep", "signatures toward a threshold: a miss waits"),
    ("deposits-node/src/node/ledger_repair.rs", "fetch_updates_by_seq", "finding a missing update is enough; a gap is asked again"),
    ("deposits-node/src/node/lottery_recovery.rs", "fetch_sign_responses", "signatures toward a threshold"),
    ("deposits-node/src/node/dispute.rs", "have_revealed_lottery", "a miss only reveals again"),
    ("deposits-node/src/node/dispute.rs", "collect_confiscation_signatures", "signatures toward a threshold"),
    ("deposits-node/src/node/ledger_queries.rs", "check_attestation", "finding one is enough; a miss refuses"),
];

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if !(name.ends_with("tests.rs") || name == "test_net.rs" || name.ends_with("_test.rs")) {
                out.push(p);
            }
        }
    }
}

/// (file, enclosing fn, line) of every pool fetch outside test code.
fn pool_fetches() -> Vec<(String, String, usize)> {
    let root = workspace();
    let mut files = Vec::new();
    for d in ["deposits-nostr/src", "deposits-node/src"] {
        rust_files(&root.join(d), &mut files);
    }
    let mut out = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        let src = std::fs::read_to_string(&f).unwrap();
        let lines: Vec<&str> = src.lines().collect();
        let mut current = String::from("?");
        // inside a `#[cfg(test)] mod`: the brace depth still to close
        let mut in_test: Option<i64> = None;
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim_start();
            if let Some(depth) = in_test.as_mut() {
                *depth += t.matches('{').count() as i64 - t.matches('}').count() as i64;
                if *depth <= 0 && t.contains('}') {
                    in_test = None;
                }
                continue;
            }
            if t.starts_with("#[cfg(test)]")
                && lines.get(i + 1).is_some_and(|n| n.trim_start().starts_with("mod "))
            {
                let next = lines[i + 1];
                if next.trim_end().ends_with(';') {
                    continue;
                }
                in_test = Some(0);
                continue;
            }
            if t.starts_with("//") {
                continue;
            }
            if let Some(at) = t.find("fn ") {
                let before = &t[..at];
                if before.is_empty() || before.ends_with(' ') {
                    let name: String = t[at + 3..]
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if !name.is_empty() {
                        current = name;
                    }
                }
            }
            if POOL_FETCH.iter().any(|p| t.contains(p)) {
                out.push((rel.clone(), current.clone(), i + 1));
            }
        }
    }
    out
}

#[test]
fn every_pool_fetch_is_one_whose_short_read_is_harmless() {
    let found = pool_fetches();
    assert!(found.len() > 20, "the scan found too few to be scanning: {found:?}");
    let unlisted: Vec<_> = found
        .iter()
        .filter(|(f, n, _)| !ALLOWED.iter().any(|(af, an, _)| af == f && an == n))
        .collect();
    assert!(
        unlisted.is_empty(),
        "a read through the pool's fetch, which says Ok on a lagged channel or a relay that did \
         not finish: move it to deposits_nostr::fetch_whole / fetch_page, or list it here with \
         why a short read is harmless there: {unlisted:#?}"
    );
    // and nothing listed that is gone
    let stale: Vec<_> = ALLOWED
        .iter()
        .filter(|(af, an, _)| !found.iter().any(|(f, n, _)| af == f && an == n))
        .collect();
    assert!(stale.is_empty(), "listed but no longer a pool fetch: {stale:#?}");
}

/// The reads moved off the pool's fetch, by what a stranger's flood under the tag can do to each
/// (DEP-04, "A read that must be whole is by name"): a relay gives its newest 500 or so at once and
/// NIP-01 has no cursor inside one second, so 600 events of anyone's dated into one second leave a
/// tag-wide read unfinished for as long as the relay keeps them. (file, fn, class, what then)
const MOVED: &[(&str, &str, &str, &str)] = &[
    ("deposits-nostr/src/lib.rs", "updates_held_by", "by author when `ours`",
     "our own read by our keys; of everyone's, a short page is an Err and the probe says nothing"),
    ("deposits-nostr/src/lib.rs", "fetch_subkey_list", "by author (the account), replaceable: EOSE is all",
     "no answer, never \"no list\": the request waits (cut_read_tests::no_subkey_list_from_a_read_that_did_not_finish)"),
    ("deposits-nostr/src/lib.rs", "publish_subkey_list", "our own previous list, by author, replaceable",
     "unread: not published, so never dated into a tie (cut_read_tests::a_subkey_list_is_dated_past_the_previous_one)"),
    ("deposits-nostr/src/lib.rs", "read_custody_lottery_reveals", "each disputant by name (operator key, and delegates its ads name); everyone's best effort",
     "the read by name decides: a stranger's burst holds nothing; only an armer not in hand whose read by \
      name failed, or (DEPOSITS_LEGACY_REVEALS, messaging-key reveals of older nodes) while everyone's \
      read is not whole, is unheard (cut_read_tests::a_rust_reveal_is_read_by_its_disputants_name_below_a_flood)"),
    ("deposits-nostr/src/lib.rs", "fetch_rotation_txs", "best effort",
     "a rotation missed is a candidate not tried this pass; it is signed by the vault's keys and checked"),
    ("deposits-nostr/src/lib.rs", "fetch_ledger_ids_operated_by", "best effort",
     "a ledger missed is found on its next proof, which republishes its ads"),
    ("deposits-nostr/src/lib.rs", "history_pages", "tag-wide, by time (author-scoped-reads)",
     "the wallet's history says \"not in time\" and stays as merge9 left it"),
    ("deposits-node/src/node/missed.rs", "walk_relay", "best effort",
     "the mark moves only on a whole pass: a flood stops the mark, no proof is taken for absent"),
    ("deposits-node/src/node/ledger_queries.rs", "harvest_rung_signatures", "tag-wide, since a cursor (author-scoped-reads)",
     "a short page moves no cursor and the harvest waits a pass, as merge9"),
    ("deposits-node/src/node/main_loop.rs", "auto_import_joined_ledgers", "tag-wide, by time (author-scoped-reads)",
     "the import retries next pass, as merge9"),
    ("deposits-node/src/node/main_loop.rs", "fetch_ledger_updates_window", "tag-wide, by time (author-scoped-reads)",
     "the walk steps past a crowded second, `whole` false, logged \"read short\"; every caller \
      goes on with what it read, as merge9 (cut_read_tests::a_one_second_flood_leaves_the_update_walks_as_merge9_left_them)"),
    ("deposits-node/src/node/main_loop.rs", "catch_up_joined_ledger", "tag-wide, by time (author-scoped-reads)",
     "catch-up resumes next pass, as merge9"),
    ("deposits-node/src/node/main_loop.rs", "catch_up_owned_ledger", "tag-wide, by time (author-scoped-reads)",
     "catch-up resumes next pass, as merge9"),
    ("deposits-node/src/node/dispute.rs", "fetch_uncredited_payment_proofs", "best effort (decision 69)",
     "read whole within 15 s, then taken as it came and logged: a flood can hide a depositor's proof from the arm"),
    ("deposits-node/src/node/dispute.rs", "fetch_fraud_proof_type_for_ledger", "best effort (decision 69)",
     "asked again, then taken as it came: the shape then rests on the evidence the dispute carries, \
      read by its members' keys; that read unfinished is no fault (the builder waits)"),
    ("deposits-node/src/node/lottery_recovery.rs", "revealed_lottery_preimages", "as read_custody_lottery_reveals",
     "an armer unrevealed and a source unheard: no answer"),
    ("deposits-node/src/node/acquire_binding.rs", "fetch_evidence_updates", "as fetch_ledger_updates_window",
     "goes on with what it read, logged, as merge9"),
];

#[test]
fn every_moved_read_is_classed_and_still_there() {
    let root = workspace();
    for (file, f, class, then) in MOVED {
        assert!(!class.is_empty() && !then.is_empty());
        let src = std::fs::read_to_string(root.join(file)).unwrap();
        assert!(
            src.contains(&format!("fn {f}(")) || src.contains(&format!("fn {f}<")),
            "{file}: {f} is gone; class its replacement here"
        );
    }
}
