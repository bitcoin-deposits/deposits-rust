// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Nostr transport for peer-to-peer messaging
//!
//! Uses Nostr encrypted direct messages (NIP-04) to send deposits protocol
//! messages between peers, and public events for ledger updates.
//!
//! # Ledger Addressing
//!
//! All ledger-related events are addressed by **ledger_id** (a 64-char hex hash),
//! NOT by operator pubkey. This allows custody to transfer between operators
//! while maintaining the same ledger identity.
//!
//! # Custom Kinds
//!
//! - **Kind 9100**: Ledger updates (regular event, not replaceable)
//!   - Tag `d`: ledger_id (64-char hex hash)
//!   - Tag `seq`: sequence number
//!   - Tag `prev`: previous hash (hex)
//!   - Tag `hash`: current hash (hex)
//!   - Content: base64-encoded TLV wire format of SignedLedgerUpdate
//!
//! - **Kind 20101** (ephemeral): Ledger requests (transfer_lock, cosign_update, balance_query, etc.)
//!   - Tag `l`: ledger_id (64-char hex hash)
//!   - Tag `action`: action name (e.g., "transfer_lock")
//!   - Content: JSON with action parameters
//!   - Ephemeral: relays auto-delete after short TTL
//!
//! - **Kind 20102** (ephemeral): Ledger responses (replies to requests)
//!   - Tag `e`: reference to request event ID
//!   - Tag `l`: ledger_id
//!   - Tag `status`: "ok" or "error"
//!   - Content: JSON with result or error message
//!   - Ephemeral: relays auto-delete after short TTL
//!
//! - **Kind 9103**: Ledger disputes (invalid ledger detected)
//!   - Tag `d`: ledger_id
//!   - Tag `reason`: dispute reason (e.g., "hash_chain_broken")
//!   - Tag `disputer`: disputer's pubkey (hex)
//!   - Content: JSON with LedgerDispute details

use ::base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bitcoin::secp256k1::{PublicKey, SecretKey};
use deposits_protocol::messages::DepositsMessage;
use deposits_protocol::tlv::{TlvDecode, TlvEncode};
use deposits_protocol::types::SignedLedgerUpdate;
use nostr_sdk::prelude::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use tokio::sync::mpsc;

/// Install `ring` as the process-wide rustls `CryptoProvider`.
/// rustls 0.23+ refuses to auto-pick a provider even with a single
/// feature enabled — the first TLS handshake panics with
/// "Could not automatically determine the process-level CryptoProvider".
/// Every binary that uses [`NostrTransport`] over `wss://` must call
/// this once at startup, before any relay connection. It's idempotent:
/// if a provider is already installed (by this call or by the
/// consumer), the second attempt is silently ignored.
pub fn install_default_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Errors surfaced by the Nostr transport. Kept narrow on purpose —
/// the daemon's catch-all `Error` type wraps this via `#[from]`, while
/// wallet-side callers match on these variants directly without
/// pulling in the rest of `deposits-node`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Nostr error: {0}")]
    Nostr(String),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Protocol error: {0}")]
    Protocol(String),
}

/// Tiny in-crate metrics façade. Each call expands to one `metrics`
/// crate macro invocation; with no recorder registered they're cheap
/// no-ops so wallet-side consumers don't pay anything. The daemon
/// registers a `metrics-exporter-prometheus` recorder and these get
/// picked up automatically.
mod answers;
mod outbox;

mod metrics {
    use std::time::Duration;

    pub fn record_broadcast_lag(receiver: &str, dropped: u64) {
        ::metrics::counter!(
            "broadcast_channel_lag_total",
            "receiver" => receiver.to_string()
        )
        .increment(1);
        ::metrics::counter!(
            "broadcast_channel_lag_events_total",
            "receiver" => receiver.to_string()
        )
        .increment(dropped);
    }

    pub fn record_notification_drain_count(count: u32) {
        ::metrics::histogram!("notification_drain_count").record(count as f64);
    }

    pub fn record_notification_dedup_skipped(count: u32) {
        ::metrics::counter!("notification_dedup_skipped_total").increment(count as u64);
    }

    pub fn record_nostr_publish(duration: Duration) {
        ::metrics::histogram!("nostr_publish_seconds").record(duration.as_secs_f64());
    }

    pub fn record_connection() {
        ::metrics::counter!("nostr_connections_total").increment(1);
        ::metrics::gauge!("nostr_connections_active").increment(1.0);
    }

    pub fn set_active_connections(count: usize) {
        ::metrics::gauge!("nostr_connections_active").set(count as f64);
    }

    pub fn record_request_sent(action: &str) {
        ::metrics::counter!(
            "nostr_requests_sent_total",
            "action" => action.to_string()
        )
        .increment(1);
    }

    pub fn record_response_sent(action: &str, success: bool) {
        let status = if success { "success" } else { "error" };
        ::metrics::counter!(
            "nostr_responses_sent_total",
            "action" => action.to_string(),
            "status" => status
        )
        .increment(1);
    }

    pub fn record_response_received(action: &str, success: bool) {
        let status = if success { "success" } else { "error" };
        ::metrics::counter!(
            "nostr_responses_received_total",
            "action" => action.to_string(),
            "status" => status
        )
        .increment(1);
    }
}

/// A received fraud proof broadcast from a wallet.
#[derive(Clone, Debug)]
pub struct FraudProofEvent {
    /// The fraud broadcast (proof + embedding + causal chain).
    pub broadcast: deposits_protocol::fraud::FraudBroadcast,
    /// The Nostr event ID.
    pub event_id: String,
    /// Sender pubkey.
    pub sender: String,
}

/// Track last advertisement timestamp to ensure monotonic ordering.
/// NIP-33 replaceable events use created_at to determine which event is "latest".
static LAST_AD_TIMESTAMP: AtomicU64 = AtomicU64::new(0);

/// Custom Kind for ledger updates.
/// Uses range 1000-9999 (regular custom events) to ensure relay storage.
/// Each update is a separate event that relays should retain.
pub const KIND_LEDGER_UPDATE: u16 = 9100;

/// Custom Kind for ledger requests (transfer_lock, cosign_update, balance_query, etc.)
/// Uses ephemeral range 20000-29999 so relays auto-delete after a short TTL.
/// These are transient peer-to-peer messages, not durable records.
pub const KIND_LEDGER_REQUEST: u16 = 20101;

/// Custom Kind for ledger responses (replies to requests)
/// Uses ephemeral range 20000-29999 so relays auto-delete after a short TTL.
pub const KIND_LEDGER_RESPONSE: u16 = 20102;

/// Custom Kind for ledger disputes (invalid ledger detected)
/// Uses range 1000-9999 (regular custom events) for relay storage.
/// Published when a quorum member detects a non-conforming ledger.
pub const KIND_LEDGER_DISPUTE: u16 = 9103;

/// Custom Kind for recovery agreement (quorum member agrees to recovery)
/// Uses range 1000-9999 (regular custom events) for relay storage.
/// Published in response to a dispute, signaling agreement to recover.
pub const KIND_RECOVERY_AGREE: u16 = 9104;

/// Custom Kind for custody-lottery preimage reveals.
/// Uses range 1000-9999 for relay storage — other disputants must be able
/// to fetch all reveals to compute the lottery winner. Published by each
/// disputant during the reveal phase after `recovery confiscate` lands the
/// lottery output on chain. The preimage is the secret committed via the
/// `commitment_hash` field of an earlier `DisputeArmed`.
pub const KIND_CUSTODY_LOTTERY_REVEAL: u16 = 9106;

/// DEP-03 §"Rotation ordering": the signed rotation a `QuorumBegin` names,
/// `{ledger_id, sequence, tx}`, so any member or watcher can broadcast it.
pub const KIND_ROTATION_TX: u16 = 9107;
/// DEP-06 §Spend challenge: a `QuorumChallenge` update, tagged with the spent ledger.
pub const KIND_SPEND_CHALLENGE: u16 = 9111;
/// DEP-06 §Spend challenge: the signed updates answering a challenge.
pub const KIND_CHALLENGE_ANSWER: u16 = 9112;

/// Custom Kind for ledger advertisement (operator terms)
/// Uses NIP-33 parameterized replaceable events (30000-39999).
/// Tag `d` = ledger_id ensures only latest ad per ledger is kept.
/// Content: JSON with fees, limits, and metadata.
/// DEP-04 §Delegated responders: "this key answers for my ledger", signed by the ledger's
/// operator. Tags `d` (the ledger id) and `p` (the delegate's x-only key), empty content,
/// plus `expiration` (a unix time, [`DELEGATION_VALIDITY_SECS`] after `created_at`). It is
/// carried in the delegate's responses (`LedgerResponse::delegation`), never published: a ledger
/// its operator does not advertise stays unadvertised, and a relay that lost or withholds the
/// advertisement cannot make a wallet deaf to its operator.
pub const KIND_RESPONDER_DELEGATION: u16 = 9115;

pub const KIND_LEDGER_ADVERTISE: u16 = 39100;

/// How often a relay that went away is tried again, by every client of the transport.
pub const RELAY_RETRY: std::time::Duration = std::time::Duration::from_secs(5);

/// The options every relay of the transport is added with: tried again every [`RELAY_RETRY`], for ever.
///
/// The library's default tries a relay that went away again ever more rarely: 10 s times half the
/// failed attempts of the whole process so far (never reset by a success), up to every ten minutes.
/// A node that had lived through outages left a relay that was back unused for up to ten minutes:
/// its challenges, cosign requests and answers went by on it. Below 5 s the library takes its own 5.
///
/// Not settable here: the library gives every attempt after a relay's first a connect timeout of
/// 60 s of its own (nostr-relay-pool 0.37, `connect_and_run`), so one stalled handshake keeps the
/// relay away up to 65 s before the next attempt.
pub fn relay_options() -> RelayOptions {
    RelayOptions::new().retry_interval(RELAY_RETRY).adjust_retry_interval(false)
}

/// Custom Kind for agent service advertisement (HTLC routing, etc.)
/// Uses NIP-33 parameterized replaceable events (30000-39999).
/// Tag `d` = agent_pubkey ensures only latest ad per agent is kept.
/// Content: JSON with per-ledger directional fees and balances.
pub const KIND_AGENT_ADVERTISE: u16 = 39102;

/// Custom Kind for open swap advertisement (bilateral peer-swap bootstrap).
/// Uses NIP-33 parameterized replaceable events (30000-39999).
/// Tag `d` = source_deposit_id ensures one ad per deposit per author.
/// Content: JSON with source ledger/deposit, available amount, desired
/// destination ledgers (preference hint, not a whitelist), and swap fees.
pub const KIND_SWAP_ADVERTISE: u16 = 39103;

/// Ephemeral swap-request event: taker → maker, proposing a specific swap
/// against a published SwapAdvertisement. Addressed via #p = maker_pubkey.
pub const KIND_SWAP_REQUEST: u16 = 20103;

/// Ephemeral swap-response event: maker → taker, accepting or rejecting a
/// swap_request. Addressed via #p = taker_pubkey and #e = request event id.
pub const KIND_SWAP_RESPONSE: u16 = 20104;

/// Lightning-verify request: gift-wrapped ephemeral event addressed to the
/// `attestation_verifier` service. Content is JSON (lightning_address on
/// round one, `{action: "challenge", session_id}` / `{action: "verify",
/// session_id, amounts}` on later rounds).
pub const KIND_LIGHTNING_VERIFY_REQUEST: u16 = 25500;

/// Lightning-verify response: gift-wrapped reply addressed back to the
/// requester via #e tag on the outer wrap (matches the request's outer
/// event id, same convention as `send_admin_request`).
pub const KIND_LIGHTNING_VERIFY_RESPONSE: u16 = 25501;

/// Subkey-list event (DEP-04 §"Subkey Attestation"): replaceable event
/// authored by the root/account pubkey, listing currently-authorized
/// subkeys (`inbox_keys`) and revoked ones (`revoked_subkeys`). The
/// per-subkey attestation signature is carried by the subkey's own
/// events via `["va", "<sig>"]`; this event is the policy index that
/// verifiers consult to distinguish active from revoked delegations.
pub const KIND_SUBKEY_LIST: u16 = 10301;

/// Custom Kind for fraud proof broadcasts (wallet evidence of operator dishonesty)
/// Uses range 1000-9999 (regular custom events) for relay storage.
/// Published by wallets with evidence embedded in the causal chain.
pub const KIND_FRAUD_PROOF: u16 = 9101;

/// Custom Kind for price oracle (BTC/USD rate published by operators)
/// Uses NIP-33 parameterized replaceable events (30000-39999).
/// Tag `d` = "btcusd" ensures only the latest price per operator is kept.
/// Content: JSON with price, currency, and timestamp.
pub const KIND_PRICE_ORACLE: u16 = 39101;

/// Semantic Nostr tag constants (single-letter, relay-filterable per NIP-01).
/// `d` — NIP-01 identifier tag. Used as ledger ID on durable events.
pub const TAG_LEDGER_ID: SingleLetterTag = SingleLetterTag::lowercase(Alphabet::D);
/// `l` — ledger ID on ephemeral request/response events.
pub const TAG_LEDGER_REQ: SingleLetterTag = SingleLetterTag::lowercase(Alphabet::L);
/// Most values one filter's `#l` carries. A REQ is the union of its filters, and one filter
/// matching any of K tag values is the same set as K filters each matching one, so a set of
/// ledgers is asked for in filters of this many ids each rather than one filter per ledger.
///
/// One filter per ledger put 339 filters in a REQ on ref6 (regtest, 2026-12-11). beacon refuses a
/// REQ of more than its `max-filters` (100 on the devnet, 20 by default; most relays cap it) with
/// `CLOSED "invalid: too many filters"`, and nostr-relay-pool's `fetch_events` ignores CLOSED and
/// waits out its whole timeout. Every 30 s request poll therefore cost 5 s of run loop and
/// returned nothing. beacon allows 1000 values per tag (`*max-filter-values*`); 256 keeps a REQ
/// under 20 KB per filter.
pub const MAX_LEDGER_IDS_PER_FILTER: usize = 256;

/// Filters for events of `kind` tagged `#l` with any of `ledger_ids`, since `since`: one filter
/// per [`MAX_LEDGER_IDS_PER_FILTER`] ids. Empty when `ledger_ids` is.
pub fn ledger_req_filters(
    kind: Kind,
    ledger_ids: &[String],
    since: nostr_sdk::Timestamp,
) -> Vec<Filter> {
    ledger_ids
        .chunks(MAX_LEDGER_IDS_PER_FILTER)
        .map(|ids| {
            Filter::new()
                .kind(kind)
                .custom_tag(TAG_LEDGER_REQ, ids.iter().map(|s| s.as_str()))
                .since(since)
        })
        .collect()
}

/// `#x`: the txid of the spend a Challenge Answer (Kind 9112) answers, as its content writes it.
pub const TAG_SPEND: SingleLetterTag = SingleLetterTag::lowercase(Alphabet::X);
/// `DisputeEnter` and `DisputeArmed`, by their `#t`.
const DISPUTE_ACTS: [u8; 2] = [54, 57];

/// `n` — sequence number within a ledger's hash chain.
pub const TAG_SEQUENCE: SingleLetterTag = SingleLetterTag::lowercase(Alphabet::N);
/// `t` — operation type discriminant (numeric).
pub const TAG_OP_TYPE: SingleLetterTag = SingleLetterTag::lowercase(Alphabet::T);
/// `i` — affected deposit ID(s).
pub const TAG_DEPOSIT_ID: SingleLetterTag = SingleLetterTag::lowercase(Alphabet::I);
/// `e` — NIP-01 event reference (e.g. dispute event being agreed to).
pub const TAG_EVENT_REF: SingleLetterTag = SingleLetterTag::lowercase(Alphabet::E);
/// `p` — NIP-01 pubkey reference (e.g. target of a DM or ping).
pub const TAG_PUBKEY: SingleLetterTag = SingleLetterTag::lowercase(Alphabet::P);

/// Truncated ledger ID prefix length for Nostr tags (16 hex chars = 8 bytes).
/// Full ledger IDs are 64 hex chars; we truncate for compact tags while
/// maintaining collision resistance (2^64 possible values).
const LEDGER_TAG_LEN: usize = 16;

/// How long a responder delegation is valid from its `created_at` (seconds). A node reissues its
/// own before that; a leaked delegate key answers for the operator no longer than this after the
/// operator stops vouching for it.
pub const DELEGATION_VALIDITY_SECS: u64 = 3600;
/// The longest validity a wallet takes, whatever the event says, and the clock difference it
/// allows either way.
pub const DELEGATION_MAX_VALIDITY_SECS: u64 = 24 * 3600;
pub const DELEGATION_CLOCK_TOLERANCE_SECS: u64 = 300;

/// Whether `delegation` (a response's, DEP-04 §Delegated responders) is `operator`'s signed
/// statement, valid now, that `delegate` answers for `ledger_id`.
pub fn delegation_names(
    delegation: &serde_json::Value,
    operator: &nostr_sdk::PublicKey,
    ledger_id: &str,
    delegate: &nostr_sdk::PublicKey,
) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    delegation_names_at(delegation, operator, ledger_id, delegate, now)
}

/// [`delegation_names`] at the time `now` (unix seconds). The statement is valid from its
/// `created_at` to its `expiration` tag, which it must carry, no more than
/// [`DELEGATION_MAX_VALIDITY_SECS`] apart, give or take [`DELEGATION_CLOCK_TOLERANCE_SECS`].
pub fn delegation_names_at(
    delegation: &serde_json::Value,
    operator: &nostr_sdk::PublicKey,
    ledger_id: &str,
    delegate: &nostr_sdk::PublicKey,
    now: u64,
) -> bool {
    let Ok(event) = serde_json::from_value::<Event>(delegation.clone()) else {
        return false;
    };
    let tag = |name: &str| {
        event
            .tags
            .iter()
            .map(|t| t.as_slice())
            .find(|t| t.first().is_some_and(|k| k == name))
            .and_then(|t| t.get(1).cloned())
    };
    let from = event.created_at.as_u64();
    let Some(until) = tag("expiration").and_then(|t| t.parse::<u64>().ok()) else {
        return false;
    };
    let slack = DELEGATION_CLOCK_TOLERANCE_SECS;
    event.kind == Kind::Custom(KIND_RESPONDER_DELEGATION)
        && event.pubkey == *operator
        && event.verify().is_ok()
        && tag("d").as_deref() == Some(ledger_id)
        && tag("p").as_deref() == Some(delegate.to_hex().as_str())
        && until > from
        && until - from <= DELEGATION_MAX_VALIDITY_SECS
        && from <= now.saturating_add(slack)
        && now <= until.saturating_add(slack)
}

/// How many of one quorum member's challenge answers are read, newest first: a member publishes one
/// per rung of each confiscation and re-arm spend it signs.
pub const ANSWERS_PER_MEMBER: usize = 64;
/// How many are read of everyone who is not a member, together.
pub const ANSWERS_OF_OTHERS: usize = 32;
/// And at most about this much of one member's. The longest on record, all the pieces of one spend's
/// answer together, are 98 KB.
pub const ANSWER_BYTES_PER_MEMBER: usize = 16 * 1024 * 1024;

/// `events` (challenge answers) within the bounds of [`ANSWERS_PER_MEMBER`] and
/// [`ANSWERS_OF_OTHERS`], whatever a relay returned: each event once, its signature checked, the
/// newest of each member's, then of the rest.
fn bounded_answers(
    mut events: Vec<Event>,
    members: &[nostr_sdk::PublicKey],
    ledger_id: &str,
) -> Vec<(nostr_sdk::PublicKey, serde_json::Value)> {
    events.sort_by_key(|e| (std::cmp::Reverse(e.created_at), e.id));
    events.dedup_by_key(|e| e.id);
    let mut taken: std::collections::HashMap<Option<nostr_sdk::PublicKey>, usize> = Default::default();
    let (mut of_members, mut of_others) = (Vec::new(), Vec::new());
    for e in events {
        let who = members.contains(&e.pubkey).then_some(e.pubkey);
        let (cap, out) = match who {
            Some(_) => (ANSWERS_PER_MEMBER, &mut of_members),
            None => (ANSWERS_OF_OTHERS, &mut of_others),
        };
        let n = taken.entry(who).or_default();
        if *n >= cap || e.verify().is_err() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&e.content) else {
            continue;
        };
        if v.get("challenged_ledger_id").and_then(|l| l.as_str()) == Some(ledger_id) {
            *n += 1;
            out.push((e.pubkey, v));
        }
    }
    of_members.append(&mut of_others);
    of_members
}

/// Whether `update` carries `ledger_id` (a ledger id in hex, or a longer key that starts with
/// one). A relay returns whatever was published under the ledger's tag: an authentic update of
/// another ledger, tagged with this one, is not this ledger's.
pub fn update_is_of(
    update: &deposits_protocol::types::SignedLedgerUpdate,
    ledger_id: &str,
) -> bool {
    let id = hex::encode(update.ledger_id);
    ledger_id.starts_with(&id) || (ledger_id.len() < id.len() && id.starts_with(ledger_id))
}

/// A Kind 9106 `CustodyLotteryReveal` event of `content` (its JSON), unsigned: tagged `d` (the
/// 16-hex ledger tag), `l` (the full ledger id) and `member`. Signed by the member's operator key
/// (vectors/reveal_author.json).
pub fn custody_lottery_reveal_builder(
    ledger_id: &str,
    member_pubkey_hex: &str,
    content: &str,
) -> EventBuilder {
    EventBuilder::new(Kind::Custom(KIND_CUSTODY_LOTTERY_REVEAL), content)
        .tag(Tag::custom(TagKind::SingleLetter(TAG_LEDGER_ID), [ledger_tag(ledger_id)]))
        .tag(Tag::custom(TagKind::SingleLetter(TAG_LEDGER_REQ), [ledger_id]))
        .tag(Tag::custom(TagKind::custom("member"), [member_pubkey_hex]))
}

/// The advertisements (Kind 39100) of one disputant read for the delegate keys they name.
pub const ADS_PER_DISPUTANT: usize = 64;

/// What [`NostrTransport::read_custody_lottery_reveals`] read.
#[derive(Debug, Default)]
pub struct RevealRead {
    pub reveals: Vec<CustodyLotteryReveal>,
    /// The disputants whose read by name (or of whose advertisements) failed (a relay cut it, or
    /// none answered): with everyone's read not whole either, a reveal of theirs not in hand is
    /// "unheard", never "did not reveal". A read by name that reached its cap is not here: what a
    /// disputant heaps under its own name is its own loss.
    pub unheard: Vec<nostr_sdk::PublicKey>,
    /// Whether everyone's read under the tag finished.
    pub everyone_whole: bool,
}

/// The fewest events a relay a node reads MUST give in one answer to any filter (DEP-04, "A read
/// that must be whole is by name"; decision 72, cl-deposits `*least-cap*`): a page shorter than
/// asked and shorter than this is all the relay holds there. A read that sees a relay give fewer
/// where more existed is not whole (that read only: an event dated in the past that arrives
/// mid-read, or one its author deletes, looks the same, and anyone can send one).
pub const RELAY_GIVES_AT_LEAST: usize = 20;

/// Relays (by URL) seen giving fewer than [`RELAY_GIVES_AT_LEAST`] where more existed: logged once.
fn too_small() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static M: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

fn seen_too_small(url: &str, gave: usize) {
    if too_small().lock().unwrap().insert(url.to_string()) {
        tracing::warn!(
            "relay {url} gave {gave} where more existed, fewer than the {RELAY_GIVES_AT_LEAST} a \
             relay must give at once (or an event arrived or went mid-read): that read not whole"
        );
    }
}

/// What [`read_whole`] read. `finished`: there is no more; else the bounds given were reached.
pub struct WholeRead {
    pub events: Vec<Event>,
    pub finished: bool,
}

/// The stored events matching `base`, newest first, at most about `max_events` and `max_bytes` of
/// them from each connected relay. `Err` when a relay did not finish, or none is connected: that is
/// no answer. The pool's own `fetch_events` says `Ok` then, with whatever had come.
///
/// Anyone can publish events of megabytes under a ledger's tag, and a page of those never comes
/// whole in the time it has: a read starts with a small page, which grows while pages come fast and
/// shrinks when one is cut, so what is older is reached. (Not a large one first: a relay goes on
/// sending a page we gave up on, and the next waits behind it.)
pub async fn read_whole(
    client: &Client,
    base: &Filter,
    max_events: usize,
    max_bytes: usize,
) -> Result<WholeRead, Error> {
    const PAGE_TIME: std::time::Duration = std::time::Duration::from_secs(10);
    let cut = |why: &str| Error::Nostr(format!("relay read not finished: {why}"));
    let mut out = WholeRead { events: Vec::new(), finished: true };
    let mut seen = std::collections::HashSet::new();
    let mut asked = false;
    for relay in client.relays().await.into_values() {
        if !relay.is_connected() {
            continue;
        }
        asked = true;
        let url = relay.url().to_string();
        // A relay gives at least RELAY_GIVES_AT_LEAST at once; beyond that nothing is assumed, nor
        // the same to every filter or every time, and nothing it gave before decides "whole".
        // Requests to this relay in this read, and the most it may take: one too small to read
        // whole says so soon, not after thousands of pages.
        let (mut reqs, most_reqs) = (0usize, 16 + 3 * max_events.div_ceil(32));
        // The oldest seconds already asked for alone.
        let mut confirmed = std::collections::HashSet::new();
        let (mut here, mut bytes) = (std::collections::HashSet::new(), 0);
        let mut until: Option<Timestamp> = None;
        let (mut page, mut starved) = (8usize, 0);
        // A page of this many was cut: never asked for again.
        let mut too_many = usize::MAX;
        macro_rules! take {
            ($events:expr) => {
                for e in $events {
                    if here.insert(e.id) {
                        bytes += e.content.len();
                        if seen.insert(e.id) {
                            out.events.push(e);
                        }
                    }
                }
            };
        }
        loop {
            if here.len() >= max_events || bytes >= max_bytes {
                out.finished = false;
                break;
            }
            if reqs >= most_reqs {
                tracing::warn!(
                    "relay {url}: {reqs} requests did not read it whole: cannot tell"
                );
                out.finished = false;
                break;
            }
            let limit = page.min(max_events.max(1));
            let mut f = base.clone().limit(limit);
            if let Some(t) = until {
                f = f.until(t);
            }
            let asked_at = std::time::Instant::now();
            reqs += 1;
            let Ok(got) = fetch_page(&relay, f, PAGE_TIME).await else {
                // What we gave up on is still on its way, and the next page waits behind it.
                starved += usize::from(limit <= 1);
                if starved == 3 || !relay.is_connected() {
                    return Err(cut("a page was cut"));
                }
                too_many = too_many.min(limit.max(2));
                page = (limit / 4).max(1);
                continue;
            };
            let Some(oldest) = got.iter().map(|e| e.created_at).min() else {
                break;
            };
            let n = got.len();
            let took = asked_at.elapsed().as_secs_f64();
            // As many as should come in half the time a page has, at the size of these.
            let fit = ((n as f64 * PAGE_TIME.as_secs_f64() / 2.0 / took.max(0.001)) as usize).max(1);
            let more = (n * 4).min(fit * 3 / 2).min(too_many - 1);
            let before = here.len();
            take!(got);
            let fresh = here.len() > before;
            if n < limit && n < RELAY_GIVES_AT_LEAST {
                // Fewer than asked and than any relay gives at once: all it holds there. Below it
                // must be nothing; if something is, the relay gave fewer than it must.
                if oldest.as_u64() == 0 {
                    break;
                }
                reqs += 1;
                let below = base.clone().limit(1).until(oldest - 1u64);
                let Ok(older) = fetch_page(&relay, below, PAGE_TIME).await else {
                    return Err(cut("a page was cut"));
                };
                if older.is_empty() {
                    break;
                }
                // Not whole: the relay gave fewer than it must, or that event arrived since. Said at
                // once, not after a page an event; the next read asks again.
                seen_too_small(&url, n);
                out.finished = false;
                take!(older);
                break;
            } else if n < limit {
                // Fewer than asked: all there is, or cut at a cap of RELAY_GIVES_AT_LEAST or more.
                // Its oldest second, asked for alone: fewer than RELAY_GIVES_AT_LEAST, and no fewer
                // than we hold of it, is all of that second; else it may hold more than we see
                // (cl-deposits: a one-second page of *least-cap* or more is :crowded). Then what is
                // older is read on, to an empty page.
                if confirmed.insert(oldest) {
                    reqs += 1;
                    let one = base.clone().limit(limit).since(oldest).until(oldest);
                    let Ok(second) = fetch_page(&relay, one, PAGE_TIME).await else {
                        return Err(cut("a page was cut"));
                    };
                    let c = second.len();
                    let in_page = (out.events.iter())
                        .filter(|e| e.created_at == oldest && here.contains(&e.id))
                        .count();
                    take!(second);
                    // Crowded, as cl's *least-cap*: that second alone came as full as a relay must
                    // give, or with fewer than we already hold of it. Nothing remembered from
                    // earlier in the read decides it (a relay may give a one-second ask less than
                    // a page: 15 events were missed and called whole, the reviewer on d247dd0).
                    if c < in_page && c < RELAY_GIVES_AT_LEAST {
                        seen_too_small(&url, c);
                    }
                    if c >= RELAY_GIVES_AT_LEAST || c < in_page {
                        out.finished = false;
                    }
                }
                if oldest.as_u64() == 0 {
                    break;
                }
                until = Some(oldest - 1u64);
            } else if fresh {
                until = Some(oldest);
                page = (limit * 4).min(512).min(fit).max(limit).min(too_many - 1);
            } else if limit < page {
                out.finished = false; // our own bound
                break;
            } else if more > n {
                // One second fills the page: anyone can date as many events into it as they like,
                // and what else is in it must not be passed over.
                page = more;
            } else {
                // The relay gives no more of it, or more would not come in time: what is older is
                // read, and the gap is said.
                out.finished = false;
                if oldest.as_u64() == 0 {
                    break;
                }
                until = Some(oldest - 1u64);
                page = fit.min(8).min(too_many - 1).max(1);
            }
        }
    }
    if asked {
        Ok(out)
    } else {
        Err(cut("no relay is connected"))
    }
}

/// One page of what `relay` stores for `filter`: `Ok` only once the relay said that was all (EOSE).
/// The pool's own `Relay::fetch_events` (nostr-relay-pool 0.37) stops reading when its notification
/// channel lags or closes and then says `Ok` with whatever had come, as if the relay had finished:
/// a reader that fell 2048 notifications behind, on a busy host or beside other reads on the same
/// relay, took part of a page, or none of it, for all.
pub async fn fetch_page(
    relay: &nostr_sdk::Relay,
    filter: Filter,
    timeout: std::time::Duration,
) -> Result<Vec<Event>, Error> {
    fetch_page_of(relay, vec![filter], timeout).await
}

/// [`fetch_page`] of several filters in one subscription.
pub async fn fetch_page_of(
    relay: &nostr_sdk::Relay,
    filters: Vec<Filter>,
    timeout: std::time::Duration,
) -> Result<Vec<Event>, Error> {
    let mut rx = relay.notifications();
    if !relay.is_connected() {
        return Err(Error::Nostr("relay read not finished: not connected".into()));
    }
    let id = SubscriptionId::generate();
    relay
        .send_msg(nostr_sdk::ClientMessage::req(id.clone(), filters))
        .map_err(|e| Error::Nostr(format!("relay read not finished: {e}")))?;
    let got = read_page(&mut rx, &id, timeout).await;
    let _ = relay.send_msg(nostr_sdk::ClientMessage::close(id));
    got
}

/// What every connected relay of `client` holds for `filters`, newest first and each event once,
/// and whether each of them finished (EOSE, see [`fetch_page`]). Not finished also when none is
/// connected. The pool's `Client::fetch_events` says `Ok` with what had come on a lagged channel,
/// a relay that timed out, or none connected: for a read whose emptiness or wholeness means
/// something, this instead.
pub async fn fetch_answered(
    client: &Client,
    filters: Vec<Filter>,
    timeout: std::time::Duration,
) -> (Vec<Event>, bool) {
    let mut reads = tokio::task::JoinSet::new();
    for relay in client.relays().await.into_values() {
        if relay.is_connected() {
            let filters = filters.clone();
            reads.spawn(async move { fetch_page_of(&relay, filters, timeout).await });
        }
    }
    let mut finished = !reads.is_empty();
    let (mut seen, mut out) = (std::collections::HashSet::new(), Vec::new());
    while let Some(got) = reads.join_next().await {
        match got {
            Ok(Ok(events)) => {
                for e in events {
                    if seen.insert(e.id) {
                        out.push(e);
                    }
                }
            }
            _ => finished = false,
        }
    }
    out.sort_by_key(|e| (std::cmp::Reverse(e.created_at), e.id));
    (out, finished)
}

/// [`fetch_answered`] for a read that is best effort by design (what anyone may publish, whose
/// deciding authors are not known in advance): a page that did not finish (a lagged channel, a
/// relay cut off) is asked again, at most `tries` times, and then what came is taken and
/// `finished` false is returned for the caller to log as a short read. Never "nothing there"
/// from a read that failed: the events that came are kept.
pub async fn fetch_best_effort(
    client: &Client,
    filters: Vec<Filter>,
    timeout: std::time::Duration,
    tries: usize,
) -> (Vec<Event>, bool) {
    // Each filter read as [`read_whole`] reads it, at most its limit: `finished` means whole, never
    // a page as full as a relay gives. Within `timeout` times `tries` for each: a relay that never
    // finishes holds a best-effort read no longer than that.
    let (mut seen, mut out, mut whole) = (std::collections::HashSet::new(), Vec::new(), true);
    let budget = timeout * tries.max(1) as u32;
    for f in filters {
        let most = f.limit.unwrap_or(500).max(1);
        let base = f.remove_limit();
        let started = std::time::Instant::now();
        let mut done = false;
        while let Some(left) = budget.checked_sub(started.elapsed()) {
            match tokio::time::timeout(left, read_whole(client, &base, most, 64 << 20)).await {
                Ok(Ok(read)) => {
                    out.extend(read.events.into_iter().filter(|e| seen.insert(e.id)));
                    done = read.finished;
                    break;
                }
                Ok(Err(e)) => tracing::debug!("best-effort read asked again: {e}"),
                Err(_) => break,
            }
        }
        whole &= done;
    }
    out.sort_by_key(|e| (std::cmp::Reverse(e.created_at), e.id));
    (out, whole)
}

/// [`fetch_answered`], `Err` unless every connected relay sent its EOSE: one page of a walk that
/// pages on by `until` (it does not tell a page a relay cut at its cap from a short one; the walk's
/// next page does).
pub async fn fetch_eose(
    client: &Client,
    filters: Vec<Filter>,
    timeout: std::time::Duration,
) -> Result<Vec<Event>, Error> {
    match fetch_answered(client, filters, timeout).await {
        (events, true) => Ok(events),
        (_, false) => Err(Error::Nostr(
            "relay read not finished: a relay did not answer whole, or none is connected".into(),
        )),
    }
}

/// All that every connected relay holds for `filter`, at most its limit: `Err` unless
/// [`read_whole`] finished, so a page as full as a relay gives is "more may exist", never all.
/// `filter` must ask with a limit.
pub async fn fetch_whole(
    client: &Client,
    filter: Filter,
    _timeout: std::time::Duration,
) -> Result<Vec<Event>, Error> {
    let Some(limit) = filter.limit else {
        return Err(Error::Nostr("a whole read asks with a limit".into()));
    };
    let read = read_whole(client, &filter.remove_limit(), limit.max(1), 64 << 20).await?;
    if !read.finished {
        return Err(Error::Nostr(format!(
            "relay read not finished: {} read and more may exist",
            read.events.len()
        )));
    }
    let mut events = read.events;
    events.sort_by_key(|e| (std::cmp::Reverse(e.created_at), e.id));
    Ok(events)
}

/// The events of subscription `id` from `rx` until its EOSE: `Err` if the relay closed it, the
/// connection went, `rx` lagged or closed, or `timeout` passed first.
async fn read_page(
    rx: &mut tokio::sync::broadcast::Receiver<nostr_sdk::pool::RelayNotification>,
    id: &SubscriptionId,
    timeout: std::time::Duration,
) -> Result<Vec<Event>, Error> {
    use nostr_sdk::{pool::RelayNotification, RelayMessage, RelayStatus};
    use tokio::sync::broadcast::error::RecvError;
    let cut = |why: String| Error::Nostr(format!("relay read not finished: {why}"));
    let deadline = tokio::time::Instant::now() + timeout;
    let mut events = Vec::new();
    loop {
        let n = match tokio::time::timeout_at(deadline, rx.recv()).await {
            Err(_) => return Err(cut("timed out before EOSE".into())),
            Ok(Err(RecvError::Lagged(n))) => return Err(cut(format!("{n} notifications lost"))),
            Ok(Err(RecvError::Closed)) => return Err(cut("the relay's notifications ended".into())),
            Ok(Ok(n)) => n,
        };
        match n {
            RelayNotification::Message { message } => match message {
                RelayMessage::Event { subscription_id, event } if subscription_id == *id => {
                    events.push(*event)
                }
                RelayMessage::EndOfStoredEvents(s) if s == *id => return Ok(events),
                RelayMessage::Closed { subscription_id, message } if subscription_id == *id => {
                    return Err(cut(format!("the relay closed it: {message}")))
                }
                _ => (),
            },
            RelayNotification::RelayStatus { status } => {
                if matches!(status, RelayStatus::Disconnected | RelayStatus::Terminated) {
                    return Err(cut("the connection went".into()));
                }
            }
            RelayNotification::Shutdown => return Err(cut("shut down".into())),
            _ => (),
        }
    }
}

/// The updates of `ledger_id` at exactly `seq`, any signer's, among the newest `max_events` or `max_bytes` there, and
/// whether that is all of them.
pub async fn updates_at_seq(
    client: &Client,
    ledger_id: &str,
    seq: u64,
    max_events: usize,
    max_bytes: usize,
) -> Result<(Vec<deposits_protocol::types::SignedLedgerUpdate>, bool), Error> {
    updates_at_seq_by(client, ledger_id, seq, None, max_events, max_bytes).await
}

/// [`updates_at_seq`], asked by name when `author` is given (DEP-04 §A ledger's updates on its
/// relays, "A read that must be whole is by name"): only what that key published, so nobody
/// else's events crowd the answer. `Err` when a relay did not finish: that is no answer.
pub async fn updates_at_seq_by(
    client: &Client,
    ledger_id: &str,
    seq: u64,
    author: Option<bitcoin::secp256k1::XOnlyPublicKey>,
    max_events: usize,
    max_bytes: usize,
) -> Result<(Vec<deposits_protocol::types::SignedLedgerUpdate>, bool), Error> {
    use ::base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    let mut filter = Filter::new()
        .kind(Kind::Custom(KIND_LEDGER_UPDATE))
        .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)])
        .custom_tag(TAG_SEQUENCE, [seq.to_string()]);
    if let Some(x) = author {
        let name = nostr_sdk::PublicKey::from_slice(&x.serialize())
            .map_err(|e| Error::Nostr(format!("author: {e}")))?;
        filter = filter.author(name);
    }
    let read = read_whole(client, &filter, max_events, max_bytes).await?;
    let events = read.events;
    let mut updates = Vec::new();
    for event in events.iter() {
        if let Ok(bytes) = BASE64.decode(&event.content) {
            if let Ok(update) =
                deposits_protocol::types::SignedLedgerUpdate::decode_authentic(&bytes)
            {
                if update.sequence_number == seq && update_is_of(&update, ledger_id) {
                    updates.push(update);
                }
            }
        }
    }
    Ok((updates, read.finished))
}

#[cfg(feature = "signer")]
fn sign_with(signer: &dyn deposits_signer_api::Signer, builder: EventBuilder) -> Result<Event, Error> {
    let xonly_bytes = signer.xonly_pubkey().serialize();
    let operator_xonly = nostr_sdk::PublicKey::from_slice(&xonly_bytes)
        .map_err(|e| Error::Nostr(format!("operator xonly → nostr pubkey: {}", e)))?;
    let unsigned = builder.build(operator_xonly);
    let id = unsigned.id.ok_or_else(|| {
        Error::Nostr("UnsignedEvent::build did not populate id".to_string())
    })?;
    let id_bytes: [u8; 32] = id.to_bytes();
    let ctx = deposits_signer_api::SignContext::no_ledger(
        deposits_signer_api::SigPurpose::NostrEvent,
    );
    let sig_bytes = signer
        .bip340_sign(&ctx, &id_bytes)
        .map_err(|e| Error::Nostr(format!("signer bip340_sign: {}", e)))?;
    let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(&sig_bytes)
        .map_err(|e| Error::Nostr(format!("parse schnorr sig: {}", e)))?;
    unsigned
        .add_signature(sig)
        .map_err(|e| Error::Nostr(format!("attach signature: {}", e)))
}

/// The tag that makes every new ledger request its own event (DEP-04): 8 random bytes, hex.
/// Without it two requests alike in ledger, action and content, signed in one second, are one
/// event id, and a node acts on an event id once: the second would be dropped unanswered.
fn request_nonce_tag() -> Tag {
    let nonce = Keys::generate().public_key().to_hex();
    Tag::custom(
        TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::R)),
        [&nonce[..16]],
    )
}

/// What `event` says, dated now: by `operator` if it was the operator's, else by `keys`.
fn dated_anew(event: &Event, keys: &Keys, operator: impl Fn(EventBuilder) -> Option<Event>) -> Option<Event> {
    let b = EventBuilder::new(event.kind, &event.content).tags(event.tags.iter().cloned());
    if event.pubkey == keys.public_key() {
        return b.sign_with_keys(keys).ok();
    }
    operator(b).filter(|e| e.pubkey == event.pubkey)
}

/// Truncate a ledger_id hex string to the prefix length used in Nostr tags.
pub fn ledger_tag(ledger_id: &str) -> &str {
    &ledger_id[..LEDGER_TAG_LEN.min(ledger_id.len())]
}

/// Default relay URLs for the network
/// Empty by default - relays should be explicitly configured
pub const DEFAULT_RELAYS: &[&str] = &[];

/// Nostr transport for deposits protocol messages
pub struct NostrTransport {
    /// The nostr client (fast relay only — used for subscriptions and publishing)
    client: Client,

    /// Primary relay URL — used for publishing. When set, events are only sent
    /// to this relay, not broadcast to all connected relays. This distributes
    /// write load when operators connect to multiple peer relays for reads.
    primary_relay_url: Option<RelayUrl>,

    /// Separate client connected to the slow (durable) relay, used only for
    /// gap-fill `fetch_events` calls. None if no slow relay is configured.
    slow_client: Option<Client>,
    /// Client for one-shot history fetches: the same relays as `client`, but nothing drains
    /// its notifications. nostr-sdk delivers a fetch's events to the fetching client's
    /// notification stream, so fetching on `client` replayed every page of a ledger walk
    /// (60k updates on a long ledger) through the live update handlers.
    history_client: Client,

    /// Work queue for mirroring events to the durable relay in the background.
    /// Events are sent here and a background task drains them to slow_client.
    mirror_tx: Option<mpsc::UnboundedSender<Event>>,

    /// The ledger updates `client`'s relays have not confirmed.
    outbox: outbox::Outbox,
    /// Of what goes to the slow relays and is sent once ([`Self::send_lasting`]).
    slow_outbox: outbox::Outbox,

    /// Our keypair for signing/decryption
    keys: Keys,

    /// Our secp256k1 pubkey (same as deposits node ID)
    our_pubkey: PublicKey,

    /// Daemon's *delegate* Nostr pubkey. Populated via `set_delegate_pubkey`
    /// at startup. Today: filled into `LedgerAdvertisement.delegate_pubkey`
    /// before publish, so wallets discover where to address messages.
    delegate_pubkey: std::sync::Mutex<Option<PublicKey>>,

    /// Operator's protocol-level Nostr pubkey (xonly form, derived from
    /// the operator secp256k1 pubkey). Populated via
    /// `set_operator_pubkey` at startup. Used for:
    ///  - The fallback NIP-04 decrypt path (when an inbound DM is
    ///    encrypted to operator and the daemon's `self.keys` is the
    ///    delegate, the daemon asks `self.signer` for a NIP-04 shared
    ///    key against this pubkey).
    ///  - Filters that target advertisements (always operator-authored).
    operator_pubkey: std::sync::Mutex<Option<nostr_sdk::PublicKey>>,

    /// Signer for operator-key signs/ECDH. Used to sign Kind 39100
    /// advertisements (which must stay operator-authored even when
    /// `self.keys` is the delegate) and to perform the fallback NIP-04
    /// decrypt against the operator key. None when the daemon was
    /// constructed without a Signer (legacy paths in tests). Only
    /// present when the `signer` feature is enabled.
    #[cfg(feature = "signer")]
    signer: std::sync::Mutex<Option<std::sync::Arc<dyn deposits_signer_api::Signer>>>,

    /// Pending inbound messages (encrypted DMs).
    /// Wrapped in Mutex so try_recv can take &self (enables per-ledger parallel dispatch).
    inbound_rx: std::sync::Mutex<mpsc::UnboundedReceiver<InboundMessage>>,

    /// Sender for inbound messages (used by subscription task)
    inbound_tx: mpsc::UnboundedSender<InboundMessage>,

    /// Pending inbound ledger updates (broadcasts).
    /// Wrapped in Mutex so try_recv can take &self.
    ledger_rx: std::sync::Mutex<mpsc::UnboundedReceiver<InboundLedgerUpdate>>,

    /// Sender for ledger updates
    ledger_tx: mpsc::UnboundedSender<InboundLedgerUpdate>,

    /// Pending inbound ledger requests.
    /// Wrapped in Mutex so try_recv can take &self.
    request_rx: std::sync::Mutex<mpsc::UnboundedReceiver<LedgerRequest>>,

    /// Sender for ledger requests
    request_tx: mpsc::UnboundedSender<LedgerRequest>,

    /// Priority lane for time-critical quorum cosign requests (cosign_update /
    /// cosign_offer / cosign_invoice). Drained ahead of `request_rx` so a flood
    /// of wallet requests can't bury a cosign request past its ~2s staleness
    /// deadline (which would drop us to a sub-threshold cosignature count).
    priority_request_rx: std::sync::Mutex<mpsc::UnboundedReceiver<LedgerRequest>>,
    /// Sender for priority (cosign) requests.
    priority_request_tx: mpsc::UnboundedSender<LedgerRequest>,

    /// Pending inbound ledger responses.
    /// Wrapped in Mutex so try_recv can take &self.
    response_rx: std::sync::Mutex<mpsc::UnboundedReceiver<LedgerResponse>>,

    /// Sender for ledger responses
    response_tx: mpsc::UnboundedSender<LedgerResponse>,

    /// Pending inbound ledger disputes.
    /// Wrapped in Mutex so try_recv can take &self.
    dispute_rx: std::sync::Mutex<mpsc::UnboundedReceiver<LedgerDispute>>,

    /// Sender for ledger disputes
    dispute_tx: mpsc::UnboundedSender<LedgerDispute>,

    /// Pending inbound fraud proofs.
    fraud_proof_rx: std::sync::Mutex<mpsc::UnboundedReceiver<FraudProofEvent>>,

    /// Sender for fraud proofs
    fraud_proof_tx: mpsc::UnboundedSender<FraudProofEvent>,

    /// Peer pubkey mapping (secp256k1 -> nostr)
    peer_keys: RwLock<HashMap<PublicKey, nostr_sdk::PublicKey>>,

    /// Active subscriptions to prevent duplicates
    /// Key format: "type:id" e.g. "requests:abc123" or "disputes:abc123"
    active_subscriptions: RwLock<std::collections::HashSet<String>>,

    /// Ledger IDs to filter response subscriptions by (relay-side #l tag filtering).
    /// If non-empty, subscribe_to_response uses these to reduce relay fan-out.
    /// Set via set_response_ledger_filter() before calling subscribe_to_response().
    response_ledger_filter: RwLock<Vec<String>>,

    /// Who may answer: the keys a response must be signed by, per ledger id (a request about
    /// that ledger) or per addressee (a request with a `p` tag). See [`Self::expect_responders`].
    responders: RwLock<HashMap<String, (Vec<nostr_sdk::PublicKey>, bool)>>,
    /// For each request sent while its ledger or addressee had an entry above, who may answer it.
    awaited: std::sync::Mutex<HashMap<String, (Vec<nostr_sdk::PublicKey>, bool, String)>>,
    /// request id -> who answered it without the operator's word for them (DEP-04 §Delegated
    /// responders). Read when the wait for an answer ends, to say so instead of "timeout".
    unvouched: std::sync::Mutex<HashMap<String, String>>,
    /// ledger id -> our operator-signed statement that our delegate key answers for it.
    delegations: std::sync::Mutex<HashMap<String, serde_json::Value>>,

    /// Ledger IDs to filter polling requests by (relay-side #l tag filtering).
    /// If non-empty, fetch_recent_requests uses per-ledger filters.
    /// Set via set_request_ledger_filter().
    request_ledger_filter: RwLock<Vec<String>>,

    /// Persistent notification receiver for the daemon run loop.
    /// Created once at start_listening() and reused by process_events()
    /// to avoid missing events between calls (broadcast::Receiver is
    /// per-instance — each notifications() call creates a new empty receiver).
    /// Wrapped in Mutex for &self access (take/put-back pattern, not held across await).
    daemon_notification_rx:
        std::sync::Mutex<Option<tokio::sync::broadcast::Receiver<RelayPoolNotification>>>,

    /// The answers to our requests, for whoever waits for them ([`answers::Answers`]), and the task
    /// that files them there while no loop reads this transport's events ([`Self::read_answers`]).
    answers: std::sync::Arc<answers::Answers>,
    answer_reader: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Set by `start_listening`: the caller's own loop reads this transport's events.
    loop_owned: std::sync::atomic::AtomicBool,

    /// Two-generation dedup set for notification event IDs.
    /// Checked before any parsing to avoid expensive tag extraction / JSON decode
    /// on events we've already routed to channels. Uses event.id bytes (32 bytes)
    /// for O(1) lookup without string allocation.
    /// Wrapped in Mutex for &self access.
    seen_events: std::sync::Mutex<std::collections::HashSet<[u8; 32]>>,
    seen_events_prev: std::sync::Mutex<std::collections::HashSet<[u8; 32]>>,

    /// Set of ledger IDs we're interested in. Events for ledgers NOT in this set
    /// are dropped in handle_notification() before channel insertion.
    /// Empty = accept all (backwards-compatible default for CLI callers).
    interested_ledgers: RwLock<std::collections::HashSet<String>>,

    /// Local cache of our own ledger advertisements.
    /// Populated by publish_ledger_advertisement(), read by fetch_ledger_advertisement()
    /// to avoid unnecessary relay round-trips when processing deposit requests.
    ad_cache: RwLock<HashMap<String, LedgerAdvertisement>>,
    /// Ledgers whose advert the operator retracted: the mirror to the durable relay leaves them out.
    retracted_ads: RwLock<std::collections::HashSet<String>>,
}

/// An inbound message from a peer
#[derive(Debug, Clone)]
pub struct InboundMessage {
    /// The deposits protocol message
    pub message: DepositsMessage,

    /// Sender's secp256k1 public key
    pub sender: PublicKey,

    /// Timestamp
    pub timestamp: u64,
}

/// An inbound ledger update from a broadcast
#[derive(Debug, Clone)]
pub struct InboundLedgerUpdate {
    /// The signed ledger update
    pub update: SignedLedgerUpdate,

    /// Ledger identifier (64-char hex hash)
    pub ledger_id: String,

    /// Nostr event timestamp
    pub timestamp: u64,

    /// Nostr event ID for reference
    pub event_id: String,
}

/// A ledger request (e.g., deposit_open)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LedgerRequest {
    /// Action to perform
    pub action: String,

    /// Ledger identifier (64-char hex hash)
    pub ledger_id: String,

    /// Action-specific parameters as JSON
    pub params: serde_json::Value,

    /// Nostr event ID of this request
    #[serde(skip)]
    pub event_id: String,

    /// Sender's nostr pubkey (for responses)
    #[serde(skip)]
    pub sender: String,

    /// Timestamp
    #[serde(skip)]
    pub timestamp: u64,

    /// If gift-wrapped: real sender pubkey (for encrypting response back)
    #[serde(skip)]
    pub gift_wrap_sender: Option<String>,

    /// DEP-04 subkey delegation — account pubkey (xonly hex) the sender
    /// is acting on behalf of. Sourced from the event's `["v", "<hex>"]`
    /// tag. When present alongside `subkey_attestation`, handlers resolve
    /// access-control checks against this pubkey rather than `sender`.
    #[serde(skip)]
    pub subkey_account: Option<String>,

    /// DEP-04 attestation signature — BIP-340 Schnorr over
    /// `SHA256("nostr301:" + sender)`, signed by `subkey_account`.
    /// Sourced from `["va", "<hex>"]`.
    #[serde(skip)]
    pub subkey_attestation: Option<String>,

    /// `#p` tag, if present — the specific agent this request is addressed
    /// to (xonly hex). Set by `send_agent_request*` (bridge / courier
    /// envelopes, DEP-04 §"Bridge request envelopes"); plain ledger
    /// requests carry no `#p`. Daemons that are NOT the addressee must
    /// stay silent — the addressee responds.
    #[serde(skip)]
    pub addressee: Option<String>,
}

/// A ledger response (reply to a request)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LedgerResponse {
    /// Was the request successful?
    pub success: bool,

    /// Result data (if successful)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,

    /// Error message (if failed)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,

    /// Reference to the request event ID
    #[serde(skip)]
    pub request_id: String,

    /// Ledger identifier
    #[serde(skip)]
    pub ledger_id: String,

    /// Nostr event ID of this response
    #[serde(skip)]
    pub event_id: String,

    /// Timestamp
    #[serde(skip)]
    pub timestamp: u64,

    /// xonly Nostr pubkey of whoever signed this Kind 20102 event.
    /// Populated by `process_ledger_response` from the verified
    /// `event.pubkey`; let callers reject responses that didn't come
    /// from the operator (or its delegate) they sent the request to.
    /// `None` only on the legacy struct-construction fallback.
    #[serde(skip)]
    pub responder_pubkey: Option<nostr_sdk::PublicKey>,

    /// DEP-04 §Delegated responders: the operator's signed statement that the key this
    /// response is signed with answers for the ledger (a Nostr event, [`KIND_RESPONDER_DELEGATION`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<serde_json::Value>,
}

/// A ledger dispute (invalid ledger detected)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LedgerDispute {
    /// The disputer's secp256k1 pubkey (who detected the violation)
    pub disputer_pubkey: String,

    /// Ledger identifier (64-char hex hash)
    pub ledger_id: String,

    /// Reason for dispute (e.g., "hash_chain_broken", "invalid_signature", "business_rule_violation")
    pub reason: String,

    /// Detailed error message
    pub details: String,

    /// The last valid hash before the violation (hex)
    pub last_valid_hash: String,

    /// The last valid sequence number before the violation
    pub last_valid_sequence: u64,

    /// The sequence number where the violation was detected (if applicable)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub violation_sequence: Option<u64>,

    /// Schnorr signature over the dispute (hex) for verification
    pub signature: String,

    /// Nostr event ID of this dispute
    #[serde(skip)]
    pub event_id: String,

    /// Timestamp
    #[serde(skip)]
    pub timestamp: u64,
}

impl LedgerDispute {
    /// What its `signature` signs.
    pub fn signing_digest(&self) -> Result<[u8; 32], String> {
        use bitcoin::hashes::{sha256, Hash};
        let hash =
            hex::decode(&self.last_valid_hash).map_err(|e| format!("last_valid_hash: {}", e))?;
        let mut preimage = Vec::new();
        preimage.extend_from_slice(self.ledger_id.as_bytes());
        preimage.extend_from_slice(self.reason.as_bytes());
        preimage.extend_from_slice(&hash);
        preimage.extend_from_slice(&self.last_valid_sequence.to_le_bytes());
        if let Some(vs) = self.violation_sequence {
            preimage.extend_from_slice(&vs.to_le_bytes());
        }
        Ok(sha256::Hash::hash(&preimage).to_byte_array())
    }
}

/// A recovery agreement (quorum member agrees to recover a ledger)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RecoveryAgreement {
    /// The agreeing member's secp256k1 pubkey
    pub member_pubkey: String,

    /// Ledger identifier (the ledger being recovered)
    pub ledger_id: String,

    /// Reference to the dispute event ID we're agreeing with
    pub dispute_event_id: String,

    /// Our independently verified last valid sequence
    pub last_valid_sequence: u64,

    /// Our independently verified last valid hash (hex)
    pub last_valid_hash: String,

    /// Schnorr signature over the agreement (hex)
    pub signature: String,

    /// Nostr event ID of this agreement
    #[serde(skip)]
    pub event_id: String,

    /// Timestamp
    #[serde(skip)]
    pub timestamp: u64,
}

/// A custody-lottery preimage reveal (one disputant publishing their
/// secret during the reveal phase). Other disputants fetch all reveals
/// for the same dispute to compute the lottery winner via
/// `LotteryOutput::calculate_winner`.
///
/// Published as a Nostr event of `KIND_CUSTODY_LOTTERY_REVEAL` (9106).
/// The event's pubkey identifies the revealing disputant; the
/// `member_pubkey` field in the content is included for ergonomic
/// JSON parsing without needing to cross-reference event metadata.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CustodyLotteryReveal {
    /// The revealing disputant's secp256k1 pubkey (hex).
    pub member_pubkey: String,

    /// Ledger identifier this reveal applies to.
    pub ledger_id: String,

    /// The preimage bytes, hex-encoded. Length must be 17..=76; HASH160
    /// of these bytes equals the `commitment_hash` from the disputant's
    /// `DisputeArmed`.
    pub preimage_hex: String,

    /// Schnorr signature over the reveal (member binds the preimage
    /// to their identity, hex).
    pub signature: String,

    /// Nostr event ID of this reveal.
    #[serde(skip)]
    pub event_id: String,

    /// Timestamp.
    #[serde(skip)]
    pub timestamp: u64,

    /// The event's author (x-only, hex).
    #[serde(skip)]
    pub author: String,
}

impl CustodyLotteryReveal {
    /// Whether this is `member`'s own reveal of `preimage` in `ledger_id`
    /// (vectors/reveal_author.json): authored by one of `keys` (the member's operator key, or a
    /// delegate its own advertisements name), its content signed by `member` over
    /// [`custody_lottery_reveal_digest`], for this ledger, of this preimage. A reveal naming the
    /// member under anyone else's key, or of another preimage, is not: a stranger's would stop the
    /// member revealing.
    pub fn is_own(
        &self,
        member: &bitcoin::secp256k1::PublicKey,
        keys: &[nostr_sdk::PublicKey],
        ledger_id: &str,
        preimage: &[u8],
    ) -> bool {
        use bitcoin::secp256k1::{schnorr, Message, Secp256k1};
        let by = keys.iter().any(|k| k.to_hex() == self.author);
        let named = self.member_pubkey.eq_ignore_ascii_case(&hex::encode(member.serialize()));
        let same = hex::decode(&self.preimage_hex).is_ok_and(|p| p == preimage);
        let signed = hex::decode(&self.signature)
            .ok()
            .and_then(|b| schnorr::Signature::from_slice(&b).ok())
            .is_some_and(|sig| {
                let msg = Message::from_digest(custody_lottery_reveal_digest(ledger_id, preimage));
                Secp256k1::verification_only()
                    .verify_schnorr(&sig, &msg, &member.x_only_public_key().0)
                    .is_ok()
            });
        by && named && same && signed && self.ledger_id == ledger_id
    }
}

/// The digest a custody-lottery reveal's signature covers:
/// `sha256("CustodyLotteryReveal:" || ledger_id_hex || 0x00 || preimage)`
/// (cl-deposits `reveal-message`).
pub fn custody_lottery_reveal_digest(ledger_id: &str, preimage: &[u8]) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash};
    let mut input = Vec::new();
    input.extend_from_slice(b"CustodyLotteryReveal:");
    input.extend_from_slice(ledger_id.as_bytes());
    input.push(0x00);
    input.extend_from_slice(preimage);
    sha256::Hash::hash(&input).to_byte_array()
}

/// Information about a quorum member in a ledger advertisement
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QuorumMemberInfo {
    /// Member's public key (hex)
    pub pubkey: String,

    /// Amount of collateral locked by this member (sats)
    pub collateral_sats: u64,

    /// Block height when the collateral lock expires
    pub lock_expires_block: u64,
}

/// AES-256-CBC decrypt with a precomputed NIP-04 shared key.
///
/// Mirrors `nostr/nips/nip04.rs::decrypt_to_bytes` but takes the shared
/// key as input rather than deriving it from a `SecretKey`. Used by the
/// NIP-04 fallback decrypt path on `NostrTransport` — when the daemon's
/// `self.keys` (delegate) can't decrypt an inbound DM, it asks the
/// `Signer` for an operator-key NIP-04 shared key, then routes the
/// AES-CBC half through this helper.
fn nip04_decrypt_with_shared_key(
    shared_key: &[u8; 32],
    ciphertext: &str,
) -> Result<String, &'static str> {
    use ::base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use aes::cipher::block_padding::Pkcs7;
    use aes::cipher::{BlockDecryptMut, KeyIvInit};
    type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

    let parts: Vec<&str> = ciphertext.split("?iv=").collect();
    if parts.len() != 2 {
        return Err("NIP-04: invalid ciphertext format (no `?iv=`)");
    }
    let ct = B64
        .decode(parts[0])
        .map_err(|_| "NIP-04: ciphertext not base64")?;
    let iv = B64.decode(parts[1]).map_err(|_| "NIP-04: iv not base64")?;
    if iv.len() != 16 {
        return Err("NIP-04: iv must be 16 bytes");
    }
    let cipher = Aes256CbcDec::new(shared_key.into(), iv.as_slice().into());
    let plaintext_bytes = cipher
        .decrypt_padded_vec_mut::<Pkcs7>(&ct)
        .map_err(|_| "NIP-04: AES-CBC decrypt / unpadding failed")?;
    String::from_utf8(plaintext_bytes).map_err(|_| "NIP-04: plaintext not UTF-8")
}

/// The shape of a per-regime guarantee. See `GuaranteeRegime`.
///
/// Serialized as a string tag so old wallets can interpret it as opaque text
/// without dropping the regime entirely, and so future shapes (`PtlcAtomic`,
/// quorum-signed-with-tier-N) can be added without breaking the codec.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuaranteeShape {
    /// A quorum cosignature is required before the operator's commit. The
    /// credit and the receipt are tied together in a single signed update;
    /// fraud requires a quorum collusion. Used for transfers between
    /// deposits on the same ledger and (when wallet is online) for receive
    /// regimes that pre-cosign with the operator.
    SettlementAtomic,
    /// The operator commits unilaterally and the wallet's recourse is the
    /// fraud proof: uncredited-payment evidence triggers slashing post-hoc.
    /// One confirmed theft costs the operator their entire collateral, so
    /// the upside of stealing a single payment is bounded by what the
    /// payment alone produced. Default for offline receive.
    Deterrence,
    /// No protocol-level enforcement. The operation succeeds or fails by
    /// operator discretion; the wallet's only recourse is reputation /
    /// off-platform action. Used for advisory-only operations the protocol
    /// doesn't otherwise gate (e.g. routing-policy choices on outbound
    /// Lightning payments).
    Advisory,
}

/// The honesty assumption a regime depends on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HonestyAssumption {
    /// The operator alone — used when the slashing-deterrent is the entire
    /// trust story (Deterrence shapes).
    OperatorOnly,
    /// Operator plus a strict majority of the quorum. Standard for
    /// `SettlementAtomic` shapes; settlement requires the quorum to cosign
    /// the same update the operator did.
    OperatorAndQuorum,
    /// Operator + quorum + the Lightning routing network. Lightning send/
    /// receive paths add LN as a trust layer beyond the deposits protocol
    /// itself.
    OperatorAndQuorumAndLn,
    /// Operator + an HTLC/PTLC courier (and the courier's own honesty for
    /// the leg the courier carries). Cross-ledger transfers.
    OperatorAndCourier,
}

/// Time profile for a regime, in blocks.
///
/// `happy_path_blocks` is the wallet's expected wait under normal conditions
/// (quorum responsive, LN routes available). `worst_case_blocks` is the
/// bounded wait the protocol guarantees even under the degraded conditions
/// this regime tolerates — for `Deterrence` shapes that's the dispute /
/// confiscation window, for `SettlementAtomic` it's bounded by the cosig
/// deadline alone.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TimeProfile {
    pub happy_path_blocks: u32,
    pub worst_case_blocks: u32,
}

/// A single (operation-class, amount-range) → guarantee row. Operators
/// advertise a list of these so wallets can route by expected guarantee.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GuaranteeRegime {
    /// Canonical operation-class name. See the `guarantee_regimes` module
    /// for the controlled vocabulary (`onchain_credit`, `invoice_receive`,
    /// `transfer_internal`, etc.). Stored as `String` for forward-compat
    /// so future regimes can be added without breaking old decoders.
    pub regime: String,
    /// Lower bound on the amount this row applies to (msats, inclusive).
    pub min_msats: u64,
    /// Upper bound (msats, inclusive). `u64::MAX` for unbounded.
    pub max_msats: u64,
    /// The shape of the guarantee for amounts in this range.
    pub shape: GuaranteeShape,
    /// What honesty the wallet must assume.
    pub honesty: HonestyAssumption,
    /// Bounded time-to-resolution.
    pub time_profile: TimeProfile,
}

/// Canonical operation-class names for `GuaranteeRegime::regime`. Wallets key
/// off these to surface per-operation confidence. Open vocabulary — new
/// regimes can be added without breaking the codec, but wallets that don't
/// recognize a name will skip the row.
pub mod guarantee_regimes {
    /// Wallet sends bitcoin on-chain; operator credits the deposit after
    /// confirmations.
    pub const ONCHAIN_CREDIT: &str = "onchain_credit";
    /// Wallet asks operator to broadcast an on-chain withdrawal to a
    /// wallet-controlled address.
    pub const ONCHAIN_WITHDRAW: &str = "onchain_withdraw";
    /// Wallet receives a Lightning payment via an operator-issued invoice.
    pub const INVOICE_RECEIVE: &str = "invoice_receive";
    /// Wallet pays a Lightning invoice via the operator's LN node.
    pub const INVOICE_PAY: &str = "invoice_pay";
    /// Transfer between two deposits on the same ledger.
    pub const TRANSFER_INTERNAL: &str = "transfer_internal";
    /// Cross-ledger transfer via an HTLC/PTLC courier.
    pub const TRANSFER_COURIER: &str = "transfer_courier";
}

/// The wire-side projection of a DEP-16 `CapabilitySet` for inclusion in a
/// `LedgerAdvertisement`. Names match the spec text in DEP-16 §capability:
/// obligations are spelled `pk`, `pk_h`, `pk_any`, `pk_threshold`, `hashlock`,
/// `pointlock`, `attest`; state predicates use the lowercase form of the
/// `StatePred` enum variant (`older`, `after`, `amount_at_most`, …); value
/// functions use the lowercase form of `ValueFn`. The three lists are flat
/// and unordered (BTreeSet semantics on the operator side; wallets compare
/// by `contains`).
///
/// An empty `AdvertisedCapabilities` (the `Default::default()` shape) means
/// "operator did not publish capabilities" — wallets MUST treat it as the
/// protocol-mandated minimum (`pk`, `pk_h`, `hashlock`, `older`, `after`),
/// matching `CapabilitySet::minimum()`. Operators that opt into `pointlock`
/// (PTLC) or other extensions populate the relevant list.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AdvertisedCapabilities {
    /// Proof-obligation forms the operator implements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligations: Vec<String>,
    /// State predicates the operator implements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub state_preds: Vec<String>,
    /// Value functions the operator implements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub value_fns: Vec<String>,
}

impl AdvertisedCapabilities {
    /// True iff every list is empty — the wire-default that means "operator
    /// did not publish capabilities; assume the protocol-mandated minimum."
    /// Used as the serde `skip_serializing_if` predicate on the field.
    pub fn is_empty(&self) -> bool {
        self.obligations.is_empty() && self.state_preds.is_empty() && self.value_fns.is_empty()
    }

    /// Whether the operator has advertised support for the named obligation
    /// (matched case-insensitively against the spec spelling — `"pointlock"`,
    /// `"hashlock"`, `"pk_threshold"`, …). Empty `obligations` returns true
    /// only for names in the protocol-mandated minimum set.
    pub fn supports_obligation(&self, name: &str) -> bool {
        if self.obligations.is_empty() {
            return matches!(name, "pk" | "pk_h" | "hashlock" | "older" | "after");
        }
        self.obligations
            .iter()
            .any(|o| o.eq_ignore_ascii_case(name))
    }
}

/// What one relay did with an advertisement's retraction.
#[derive(Debug, Clone)]
pub struct RelayRetraction {
    pub relay: String,
    /// Its answer to the deletion: taken, or its refusal or silence.
    pub taken: Result<(), String>,
    /// Whether it serves the advertisement afterwards. `None`: it did not finish the read-back
    /// (its answer never reached its end), so nothing shows the advertisement gone there.
    pub served: Option<bool>,
}

/// What became of an advertisement's retraction ([`NostrTransport::delete_ledger_advertisement`]).
#[derive(Debug, Clone)]
pub struct Retraction {
    /// The deletion event's id.
    pub deletion_event: String,
    /// Every relay the advertisement is published to, the durable ones too, and what each did.
    pub relays: Vec<RelayRetraction>,
}

impl Retraction {
    /// Whether the ledger must still be taken for advertised: there is no relay that both took the
    /// deletion and was read to the end without the advertisement, for every relay it was sent to.
    pub fn advertised(&self) -> bool {
        self.relays.is_empty() || self.relays.iter().any(|r| r.taken.is_err() || r.served != Some(false))
    }

    /// Whether some relay still serves it; `None` when none was seen to and one was not read to the end.
    pub fn served(&self) -> Option<bool> {
        if self.relays.iter().any(|r| r.served == Some(true)) {
            Some(true)
        } else if self.relays.is_empty() || self.relays.iter().any(|r| r.served.is_none()) {
            None
        } else {
            Some(false)
        }
    }

    /// The admin reply: `advertised` as above, and each relay's word.
    pub fn reply(&self, ledger_id: &str) -> serde_json::Value {
        let relays: Vec<serde_json::Value> = (self.relays.iter())
            .map(|r| match &r.taken {
                Ok(()) => serde_json::json!({"relay": r.relay, "taken": true, "still_served": r.served}),
                Err(why) => serde_json::json!({"relay": r.relay, "taken": false, "why": why, "still_served": r.served}),
            })
            .collect();
        serde_json::json!({
            "ledger_id": ledger_id,
            "advertised": self.advertised(),
            "deletion_event": self.deletion_event,
            "relays": relays,
            "still_served": self.served(),
        })
    }
}

/// A ledger advertisement (operator terms and limits)
/// Published as a NIP-33 parameterized replaceable event.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LedgerAdvertisement {
    /// Ledger identifier (64-char hex hash)
    pub ledger_id: String,

    /// Operator's secp256k1 pubkey (hex). The trust anchor: wallets verify
    /// the advertisement's outer Nostr event signature against this key.
    /// Slashing and on-chain custody flow from this identity.
    pub operator_pubkey: String,

    /// **Delegate Nostr pubkey** (33-byte compressed secp256k1, hex). The
    /// daemon publishes this advertisement signed by `operator_pubkey`
    /// (the outer Nostr event author + sig), but every other Nostr-layer
    /// op — Kind 9100 ledger updates, NIP-04 DM recipient, gift-wrap
    /// envelopes — uses this delegate key. Wallets that follow the
    /// delegation address messages to `delegate_pubkey` while still
    /// trusting `operator_pubkey` as the protocol-level identity.
    ///
    /// Empty (`""`) on advertisements published by older daemons that
    /// haven't been moved off the "operator key for everything" model.
    /// Wallets seeing an empty `delegate_pubkey` should fall back to
    /// `operator_pubkey` for messaging — the key is always sound, just
    /// less leak-resistant on the daemon's host.
    #[serde(default)]
    pub delegate_pubkey: String,

    /// Current reserves address (for verification)
    pub reserves_address: String,

    /// Human-readable name for the operator/custodian
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_name: Option<String>,

    /// Description of the operator's service
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    // === Fee Structure (all in basis points, 100 bps = 1%) ===
    /// Annual custody fee (e.g., 50 = 0.5% per year)
    pub annual_fee_bps: u32,

    /// One-time fee on deposits (e.g., 10 = 0.1%)
    pub deposit_fee_bps: u32,

    /// Fee on withdrawals (e.g., 10 = 0.1%)
    pub withdrawal_fee_bps: u32,

    /// Fee per Lightning invoice payment (e.g., 5 = 0.05%)
    pub invoice_fee_bps: u32,

    /// Annualized fixed periodic fee in msats. Combines with
    /// `annual_fee_bps` to form the protocol-level `FeeStructure`
    /// (`annualized_msats` half). The actual quorum-join floors
    /// live on `quorum add` (`--min-fee-bps`, `--min-fee-fixed`),
    /// not here — this field is the operator's *charged* fixed fee.
    ///
    /// Hard-broken from the old `min_fee_sats` field (per-period
    /// sats with implicit ×periods/year ×1000 conversion). Old
    /// JSON ads will deserialize with this field defaulted to 0.
    #[serde(default)]
    pub annualized_fixed_msats: u64,

    /// Fee collection period in blocks
    #[serde(default)]
    pub fee_period_blocks: u32,

    /// Fixed per-transfer fee in msats
    #[serde(default)]
    pub transfer_fee_fixed_msats: u64,

    /// Proportional per-transfer fee in basis points
    #[serde(default)]
    pub transfer_fee_rate_bps: u16,

    // === Deposit Limits ===
    /// Maximum single deposit size in msats
    pub max_deposit_msats: u64,

    /// Minimum deposit size in msats
    pub min_deposit_msats: u64,

    /// Per-deposit balance cap (msats). 0 = unlimited. Operator-side
    /// enforcement of `MAX_DEPOSIT_BALANCE_MSATS`; surfaced here so
    /// wallets and lnurl gateways can clamp `maxSendable` (or refuse a
    /// credit that'd push the balance past the cap) before paying. The
    /// gateway in particular reflects this into the LNURL metadata
    /// response so a depositor sees the cap before constructing an
    /// invoice that'd be rejected.
    #[serde(default)]
    pub max_deposit_balance_msats: u64,

    // === Trust Info ===
    //
    // NOTE: historically carried `total_obligations_msats` and
    // `available_headroom_msats` too. Both were dropped — they're
    // trivially inflatable by the operator via self-paid Lightning
    // invoices (see the over-reserves bootstrap pattern), so they
    // aren't reliable trust signals. Wallets that need capacity
    // information should either (a) discover a courier who already
    // holds funds on this ledger, or (b) trust the protocol invariant
    // `reserves ≥ obligations` enforced by the quorum's co-signers.
    /// Current total reserves backing the ledger (msats). Mirrors the
    /// `reserves_amount_msats` declared on this ledger's most recent
    /// `LedgerOpen` / `QuorumBegin` (DEP-02).
    pub reserves_amount_msats: u64,

    /// Operator-declared collateral on this ledger (msats). The non-reserves
    /// portion of the operator's on-chain UTXO; forfeit on proven
    /// non-conformance (DEP-05). Mirrors `collateral_amount_msats` on the
    /// most recent `LedgerOpen` / `QuorumBegin`.
    #[serde(default)]
    pub collateral_amount_msats: u64,

    // === Connectivity ===
    /// Relay URL where this operator publishes responses
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,

    /// Whether deposit access control is enabled (deposits may require attestation).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub access_control: bool,

    /// Lightning address domains accepted for attestation-based deposit access.
    /// Empty = domain check not used (npub allowlist only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_domains: Vec<String>,

    // === Metadata ===
    /// Network (bitcoin, testnet, signet, regtest)
    pub network: String,

    /// Operator's observed Bitcoin chain tip at publish time.
    /// Lets wallets pick timeouts without a separate `balance_query` round-trip.
    #[serde(default)]
    pub current_block: u32,

    /// Current quorum state. `"PreQuorum"` for ledgers that have a
    /// `LedgerOpen` but no `QuorumBegin` yet (provisional, no on-chain
    /// commitment yet — wallets should ignore these). `"Active"` once
    /// the genesis QuorumBegin lands. `"Expired"` if the active quorum
    /// passed its expiry without a re-rotation.
    #[serde(default)]
    pub quorum_state: String,

    /// Active quorum cosigners (operator NOT included). Hex-encoded
    /// 33-byte compressed secp256k1 pubkeys. Empty when
    /// `quorum_state == PreQuorum`. `Q == quorum_members.len()`.
    /// Wallets use this to verify which operators back this ledger
    /// — quorum membership is public chain state, not a secret.
    #[serde(default)]
    pub quorum_members: Vec<String>,

    /// Per-regime guarantee matrix. Each row maps an operation class
    /// (`onchain_credit`, `invoice_receive`, `transfer_internal`, ...)
    /// over an amount range to a `(shape, honesty, time_profile)` triple.
    /// Wallets route on this: an "online receive" path may demand
    /// `SettlementAtomic`, fall back to `Deterrence` only when nothing
    /// stronger is offered for the amount. See [`GuaranteeRegime`] and
    /// the canonical regime names in [`guarantee_regimes`]. Empty for
    /// operators who haven't published their matrix yet; wallets MUST
    /// treat absence as "no commitment" rather than "no protection."
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guarantees: Vec<GuaranteeRegime>,

    /// Operator's advertised DEP-16 capability set. Wallets MUST treat the
    /// `Default::default()` value (all three lists empty) as "operator did
    /// not publish capabilities" and assume the protocol-mandated minimum
    /// (`pk`, `pk_h`, `hashlock`, `older`, `after`). Operators that opt
    /// into extended primitives — most notably `pointlock` for PTLC routes
    /// (DEP-13 §"Courier PTLC pattern") — populate the relevant list.
    /// Couriers compose this signal across both hop operators when deciding
    /// whether to advertise the `ptlc_routing` service tag (DEP-13).
    #[serde(default, skip_serializing_if = "AdvertisedCapabilities::is_empty")]
    pub capabilities: AdvertisedCapabilities,

    /// Version of the advertisement format
    #[serde(default = "default_version")]
    pub version: u8,

    /// Nostr event ID of this advertisement
    #[serde(skip)]
    pub event_id: String,

    /// Timestamp when published
    #[serde(skip)]
    pub timestamp: u64,
}

fn default_version() -> u8 {
    1
}

/// Agent service advertisement (Kind 39102)
/// Published by HTLC routing agents with per-ledger directional fees.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AgentAdvertisement {
    /// The courier's pubkey (hex): DEP-13's `courier_pubkey` ([`Self::read`]).
    pub agent_pubkey: String,

    /// Service type (e.g. "htlc_routing")
    pub service: String,

    /// Network (bitcoin, testnet, signet, regtest)
    pub network: String,

    /// Per-ledger deposit info with directional fees
    pub ledgers: Vec<AgentLedgerEntry>,

    /// Nostr event ID
    #[serde(skip)]
    pub event_id: String,

    /// Timestamp when published
    #[serde(skip)]
    pub timestamp: u64,
}

impl AgentAdvertisement {
    /// The advertisement in `content`, signed by `author` (x-only hex): its own, under DEP-13's
    /// `courier_pubkey` or the `agent_pubkey` couriers wrote before. Anyone can publish one that
    /// names someone else's key.
    pub fn read(content: &str, author: &str) -> Option<Self> {
        let mut ad: serde_json::Value = serde_json::from_str(content).ok()?;
        if let Some(key) = ad.get("courier_pubkey").cloned() {
            ad["agent_pubkey"] = key;
        }
        let ad: Self = serde_json::from_value(ad).ok()?;
        (ad.agent_pubkey.len() >= 64 && ad.agent_pubkey.ends_with(author)).then_some(ad)
    }
}

/// Per-ledger entry in an agent advertisement
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AgentLedgerEntry {
    pub ledger_id: String,
    pub deposit_id: String,
    #[serde(default)]
    pub balance_msats: u64,
    #[serde(default)]
    pub fee_in_fixed_msats: u64,
    #[serde(default)]
    pub fee_in_rate_bps: u64,
    #[serde(default)]
    pub fee_out_fixed_msats: u64,
    #[serde(default)]
    pub fee_out_rate_bps: u64,
}

/// Open swap advertisement (Kind 39103).
///
/// Published by a wallet holding a deposit on one ledger, signaling openness
/// to bilateral peer-swaps into other ledgers. Unlike `AgentAdvertisement`
/// (which frames the publisher as routing infrastructure), a swap ad is a
/// one-shot availability signal — "I have funds on X, I'd like Y or Z."
///
/// `desired_ledgers` is a preference hint, not a whitelist: a taker may still
/// ask to swap into an unlisted ledger and the maker decides at negotiation
/// time.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SwapAdvertisement {
    /// Maker's Nostr pubkey (hex).
    pub maker_pubkey: String,

    /// Network (bitcoin, testnet, signet, regtest).
    pub network: String,

    /// Ledger where the maker holds the source funds.
    pub source_ledger: String,

    /// Source deposit ID (hex, 32 chars / 16 bytes).
    pub source_deposit_id: String,

    /// How much the maker is willing to swap out of `source_deposit_id` (msats).
    pub available_msats: u64,

    /// Ledgers the maker would prefer to receive on. Empty = no preference;
    /// taker can propose any destination and maker decides at negotiation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub desired_ledgers: Vec<String>,

    /// Flat swap fee in msats (charged by the maker on top of the amount).
    #[serde(default)]
    pub fee_fixed_msats: u64,

    /// Proportional swap fee in basis points.
    #[serde(default)]
    pub fee_rate_bps: u16,

    /// Per-swap minimum (msats).
    #[serde(default)]
    pub min_swap_msats: u64,

    /// Per-swap maximum (msats). 0 = no cap.
    #[serde(default)]
    pub max_swap_msats: u64,

    /// Relay where the maker listens for `swap_request` events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,

    /// Unix timestamp after which this ad should be ignored. 0 = no expiry.
    #[serde(default)]
    pub expires_at: u64,

    /// Optional human-readable note (e.g. "offline after 5pm UTC").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,

    /// Nostr event ID of this advertisement.
    #[serde(skip)]
    pub event_id: String,

    /// Timestamp when published.
    #[serde(skip)]
    pub timestamp: u64,
}

/// A taker's proposal to execute a specific swap against a SwapAdvertisement.
/// Published as Kind 20103 (ephemeral), signed by the taker, and addressed
/// to the maker via a #p tag.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SwapRequest {
    /// Event ID of the SwapAdvertisement this request references.
    pub swap_ad_event_id: String,
    /// Amount the taker wants to swap (msats out of the ad's source deposit).
    pub amount_msats: u64,
    /// sha256(preimage) — only the taker knows the preimage until reveal.
    pub hash_hex: String,
    /// Ledger the taker is offering on their side (the "right" leg).
    pub taker_source_ledger: String,
    /// Taker's deposit on `taker_source_ledger` that will fund the right leg.
    pub taker_source_deposit_id: String,
    /// Taker's deposit on the ad's source_ledger where they want to receive.
    pub taker_dest_deposit_id: String,
    /// Relay where the taker will listen for the response.
    pub relay_url: String,
    /// Nostr event ID of this request.
    #[serde(skip)]
    pub event_id: String,
    /// Event author (= taker pubkey, hex).
    #[serde(skip)]
    pub taker_pubkey: String,
    /// Timestamp when the request was published.
    #[serde(skip)]
    pub timestamp: u64,
}

/// A maker's response to a SwapRequest. Published as Kind 20104 (ephemeral),
/// signed by the maker, addressed via #p = taker_pubkey and #e = request id.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SwapResponse {
    /// Event ID of the SwapRequest this responds to.
    pub request_event_id: String,
    /// Whether the maker accepts the proposed swap.
    pub accepted: bool,
    /// Human-readable reject reason (present when `accepted == false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Maker's deposit on the taker's source ledger (destination of the right
    /// leg). Present iff `accepted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maker_dest_deposit_id: Option<String>,
    /// Maker's intended timeout for the left leg (blocks in the future).
    /// Maker locks on source_ledger with this timeout.
    #[serde(default)]
    pub timeout_left_blocks: u32,
    /// Suggested timeout for the right leg (taker's lock). Must exceed
    /// `timeout_left_blocks` by at least the maker's safety delta.
    #[serde(default)]
    pub timeout_right_blocks: u32,
    /// Fee the maker will charge (msats). Derived from the ad's fee terms
    /// and the requested amount.
    #[serde(default)]
    pub fee_msats: u64,
    /// Nostr event ID of this response.
    #[serde(skip)]
    pub event_id: String,
    /// Timestamp when the response was published.
    #[serde(skip)]
    pub timestamp: u64,
}

impl LedgerAdvertisement {
    /// Return the xonly Nostr pubkey we expect to *sign* the operator's
    /// Kind 20102 ledger responses for this ledger. Prefer the daemon's
    /// delegate when one is published; fall back to the operator key
    /// for legacy ads. `None` if neither field is a parseable 33-byte
    /// compressed hex.
    ///
    /// Use this to gate response acceptance: a wallet that just sent
    /// a request to (delegate || operator) should reject any 20102
    /// whose `event.pubkey` doesn't match this — every other publisher
    /// on the relay is a stranger, regardless of how legitimate-looking
    /// the error text is.
    pub fn expected_responder(&self) -> Option<nostr_sdk::PublicKey> {
        let hex_compressed = if !self.delegate_pubkey.is_empty() {
            &self.delegate_pubkey
        } else {
            &self.operator_pubkey
        };
        // 33-byte compressed: drop the leading 0x02/0x03 sign byte
        // → 32-byte xonly that nostr_sdk uses internally.
        let bytes = hex::decode(hex_compressed).ok()?;
        if bytes.len() != 33 {
            return None;
        }
        nostr_sdk::PublicKey::from_slice(&bytes[1..]).ok()
    }

    /// Create a new advertisement with required fields
    pub fn new(
        ledger_id: String,
        operator_pubkey: String,
        reserves_address: String,
        network: String,
    ) -> Self {
        Self {
            ledger_id,
            operator_pubkey,
            delegate_pubkey: String::new(),
            reserves_address,
            operator_name: None,
            description: None,
            // Custody fee defaults to the project-wide 2%/yr + 120 sat/yr
            // (deposits_protocol::types::DEFAULT_*) rather than free; operators
            // override explicitly (incl. to 0). deposit/withdrawal/invoice fees
            // are separate opt-ins and stay 0 by default.
            annual_fee_bps: deposits_protocol::types::DEFAULT_ANNUAL_FEE_BPS as u32,
            annualized_fixed_msats: deposits_protocol::types::DEFAULT_ANNUALIZED_FIXED_MSATS,
            deposit_fee_bps: 0,
            withdrawal_fee_bps: 0,
            invoice_fee_bps: 0,
            fee_period_blocks: deposits_protocol::types::DEFAULT_FEE_PERIOD_BLOCKS,
            transfer_fee_fixed_msats: 0,
            transfer_fee_rate_bps: 0,
            max_deposit_msats: u64::MAX,
            min_deposit_msats: 0,
            max_deposit_balance_msats: 0,
            reserves_amount_msats: 0,
            collateral_amount_msats: 0,
            relay_url: None,
            access_control: false,
            allowed_domains: Vec::new(),
            network,
            current_block: 0,
            quorum_state: String::new(),
            quorum_members: Vec::new(),
            guarantees: Vec::new(),
            capabilities: AdvertisedCapabilities::default(),
            version: 1,
            event_id: String::new(),
            timestamp: 0,
        }
    }

    /// The canonical-case guarantee matrix for a typical deposits operator
    /// running this protocol as-of today (no PTLC, deterrence-only invoice
    /// receive, settlement-atomic on-ledger transfers, slashing-deterred
    /// on-chain and Lightning). Use it to fill `self.guarantees` on
    /// ad construction:
    ///
    /// ```ignore
    /// let mut ad = LedgerAdvertisement::new(ledger_id, op_pk, addr, "regtest".into());
    /// ad.guarantees = LedgerAdvertisement::default_guarantees();
    /// ```
    ///
    /// Operators with a different shape (e.g. settlement-atomic invoice
    /// receive via online cosign, see task #172) should override the
    /// relevant rows rather than ship the canonical defaults unchanged.
    pub fn default_guarantees() -> Vec<GuaranteeRegime> {
        use guarantee_regimes::*;
        vec![
            // On-chain credit: operator credits after confirmations. The
            // wallet has fraud-proof recourse (uncredited-onchain) if the
            // operator sees N confirmations but doesn't credit.
            GuaranteeRegime {
                regime: ONCHAIN_CREDIT.into(),
                min_msats: 0,
                max_msats: u64::MAX,
                shape: GuaranteeShape::Deterrence,
                honesty: HonestyAssumption::OperatorOnly,
                time_profile: TimeProfile {
                    happy_path_blocks: 6,
                    worst_case_blocks: 720,
                },
            },
            // On-chain withdrawal: operator broadcasts; deterrence-only.
            GuaranteeRegime {
                regime: ONCHAIN_WITHDRAW.into(),
                min_msats: 0,
                max_msats: u64::MAX,
                shape: GuaranteeShape::Deterrence,
                honesty: HonestyAssumption::OperatorOnly,
                time_profile: TimeProfile {
                    happy_path_blocks: 1,
                    worst_case_blocks: 720,
                },
            },
            // Invoice receive: today's protocol is deterrence-only. Wallets
            // hold the payer's preimage as evidence; one uncredited payment
            // is a slashable fraud proof. Task #172 will add a SettlementAtomic
            // path for online wallets.
            GuaranteeRegime {
                regime: INVOICE_RECEIVE.into(),
                min_msats: 0,
                max_msats: u64::MAX,
                shape: GuaranteeShape::Deterrence,
                honesty: HonestyAssumption::OperatorAndQuorumAndLn,
                time_profile: TimeProfile {
                    happy_path_blocks: 1,
                    worst_case_blocks: 720,
                },
            },
            // Invoice pay: operator-routed through their LN node. Advisory
            // outcome (success / fail / stuck), Deterrence on the debit
            // accounting (operator can't double-debit without a fraud proof).
            GuaranteeRegime {
                regime: INVOICE_PAY.into(),
                min_msats: 0,
                max_msats: u64::MAX,
                shape: GuaranteeShape::Deterrence,
                honesty: HonestyAssumption::OperatorAndQuorumAndLn,
                time_profile: TimeProfile {
                    happy_path_blocks: 1,
                    worst_case_blocks: 144,
                },
            },
            // Same-ledger transfer: settlement-atomic — both deposits are
            // updated in a single quorum-cosigned ledger update.
            GuaranteeRegime {
                regime: TRANSFER_INTERNAL.into(),
                min_msats: 0,
                max_msats: u64::MAX,
                shape: GuaranteeShape::SettlementAtomic,
                honesty: HonestyAssumption::OperatorAndQuorum,
                time_profile: TimeProfile {
                    happy_path_blocks: 1,
                    worst_case_blocks: 6,
                },
            },
            // Cross-ledger via courier: HTLC-style (PTLC after #171), so
            // the courier's commitment timeout bounds worst-case loss.
            GuaranteeRegime {
                regime: TRANSFER_COURIER.into(),
                min_msats: 0,
                max_msats: u64::MAX,
                shape: GuaranteeShape::Deterrence,
                honesty: HonestyAssumption::OperatorAndCourier,
                time_profile: TimeProfile {
                    happy_path_blocks: 1,
                    worst_case_blocks: 144,
                },
            },
        ]
    }

    /// As `default_guarantees`, but replaces the `invoice_receive` row with
    /// a settlement-atomic regime — for operators that have wired the
    /// tiered-receive path (DEP-07 §"Tiered receive") and accept
    /// `InvoiceCredit.wallet_authorization` to gate the credit.
    ///
    /// The atomic path requires the wallet to pre-cosign before the payment
    /// arrives, so it's only available to online wallets. Operators SHOULD
    /// publish BOTH the atomic and deterrence rows so wallets that can
    /// pre-cosign get the stronger guarantee and offline wallets still see
    /// the deterrence fallback. This builder returns both: it overrides the
    /// canonical `invoice_receive` row with the atomic one, then appends the
    /// deterrence row tagged via the `min/max_msats` split so a single
    /// `regime` name carries two regimes.
    pub fn default_guarantees_with_atomic_invoice_receive() -> Vec<GuaranteeRegime> {
        use guarantee_regimes::*;
        let mut rows: Vec<GuaranteeRegime> = Self::default_guarantees()
            .into_iter()
            .filter(|r| r.regime != INVOICE_RECEIVE)
            .collect();
        // Settlement-atomic row first (preferred by routing wallets when
        // they're online).
        rows.push(GuaranteeRegime {
            regime: INVOICE_RECEIVE.into(),
            min_msats: 0,
            max_msats: u64::MAX,
            shape: GuaranteeShape::SettlementAtomic,
            honesty: HonestyAssumption::OperatorAndQuorum,
            time_profile: TimeProfile {
                happy_path_blocks: 1,
                worst_case_blocks: 6,
            },
        });
        // Deterrence fallback for offline wallets that can't pre-cosign.
        rows.push(GuaranteeRegime {
            regime: INVOICE_RECEIVE.into(),
            min_msats: 0,
            max_msats: u64::MAX,
            shape: GuaranteeShape::Deterrence,
            honesty: HonestyAssumption::OperatorAndQuorumAndLn,
            time_profile: TimeProfile {
                happy_path_blocks: 1,
                worst_case_blocks: 720,
            },
        });
        rows
    }

    /// Convert advertisement fees to FeeStructure for new deposits.
    /// Both halves of the result map directly: `annualized_fixed_msats`
    /// → `annualized_msats`, `annual_fee_bps` → `annualized_bps`.
    /// If `fee_period_blocks` is 0, the resulting FeeStructure has
    /// `frequency_blocks=0` and the caller should treat it as unset.
    pub fn to_fee_structure(&self) -> deposits_protocol::types::FeeStructure {
        deposits_protocol::types::FeeStructure {
            annualized_msats: self.annualized_fixed_msats,
            annualized_bps: self.annual_fee_bps as u16,
            frequency_blocks: self.fee_period_blocks,
        }
    }

    /// Operator-charged fee shape, returned for member-side fee-floor
    /// validation: `(annual_bps, fixed_per_period_msats)`.
    ///
    /// The fixed half is converted from annualized to per-period (matches
    /// `OperatorPolicy::minimum_fees`). `validate_fee_minimum` compares
    /// proposed per-period against this value, so returning the raw
    /// annualized number would inflate the floor by the periods-per-year
    /// factor (~26 for the default 2016-block period).
    pub fn minimum_fees(&self) -> (u16, u64) {
        const BLOCKS_PER_YEAR: u64 = 52560;
        let period = (self.fee_period_blocks as u64).max(1);
        let periods_per_year = (BLOCKS_PER_YEAR / period).max(1);
        let fixed_per_period = self.annualized_fixed_msats / periods_per_year;
        (self.annual_fee_bps as u16, fixed_per_period)
    }
}

impl NostrTransport {
    /// Create a new Nostr transport.
    ///
    /// `relays` — fast relay URLs (used for subscriptions + publishing).
    /// `slow_relays` — durable relay URLs (used only for gap-fill `fetch_events`).
    pub async fn new(secret_key: SecretKey, relays: Vec<String>) -> Result<Self, Error> {
        Self::new_with_slow(secret_key, relays, Vec::new(), false).await
    }

    /// Create a new Nostr transport with explicit slow relay(s).
    pub async fn new_with_slow(
        secret_key: SecretKey,
        relays: Vec<String>,
        slow_relays: Vec<String>,
        skip_nostr_verify: bool,
    ) -> Result<Self, Error> {
        // Convert secp256k1 key to nostr keys
        let secret_bytes = secret_key.secret_bytes();
        let nostr_secret = nostr_sdk::SecretKey::from_slice(&secret_bytes)
            .map_err(|e| Error::Nostr(format!("Invalid secret key: {}", e)))?;
        let keys = Keys::new(nostr_secret);

        // Get our secp256k1 pubkey
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let our_pubkey = PublicKey::from_secret_key(&secp, &secret_key);

        // Create main nostr client (fast relay only) with explicit connection options
        let opts = Options::default().notification_channel_size(65536);
        let client = Client::builder().signer(keys.clone()).opts(opts).build();

        // Add fast relays only to main client
        let relay_list: Vec<String> = if relays.is_empty() {
            DEFAULT_RELAYS.iter().map(|s| s.to_string()).collect()
        } else {
            relays
        };

        // If multiple relays, the first is "primary" (used for publishing only).
        // Other relays are for subscriptions/reads (e.g., peer operator relays).
        let primary_relay_url = if relay_list.len() > 1 {
            RelayUrl::parse(&relay_list[0]).ok()
        } else {
            None // single relay: publish to all (same thing)
        };

        let relay_opts = relay_options();
        let _ = skip_nostr_verify; // reserved for future use
        for relay in &relay_list {
            client
                .pool()
                .add_relay(relay, relay_opts.clone())
                .await
                .map_err(|e| Error::Nostr(format!("Failed to add relay {}: {}", relay, e)))?;
        }

        // Also add slow relays to the main client pool so we receive
        // ephemeral requests from clients who connect to the public relay.
        for relay in &slow_relays {
            if !relay_list.contains(relay) {
                if let Err(e) = client.pool().add_relay(relay, relay_opts.clone()).await {
                    tracing::warn!("Failed to add slow relay {} to main client: {}", relay, e);
                } else {
                    tracing::info!("Added slow relay {} to main subscription pool", relay);
                }
            }
        }

        // Connect main client to relays with explicit timeout
        client
            .connect_with_timeout(std::time::Duration::from_secs(30))
            .await;

        // Wait for at least one relay to be connected (max 10 seconds)
        let max_wait = std::time::Duration::from_secs(10);
        let start = std::time::Instant::now();
        loop {
            let relays = client.relays().await;
            let connected = relays
                .values()
                .any(|r| r.status() == nostr_sdk::RelayStatus::Connected);
            if connected {
                break;
            }
            if start.elapsed() > max_wait {
                tracing::warn!("Timeout waiting for relay connection, proceeding anyway");
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        // Record connection metrics
        let relays = client.relays().await;
        let connected_count = relays
            .values()
            .filter(|r| r.status() == nostr_sdk::RelayStatus::Connected)
            .count();
        metrics::set_active_connections(connected_count);
        for _ in 0..connected_count {
            metrics::record_connection();
        }

        // Create separate slow client for gap-fill (if slow relays configured)
        let slow_client = if !slow_relays.is_empty() {
            let slow_opts = Options::default();
            let sc = Client::builder()
                .signer(keys.clone())
                .opts(slow_opts)
                .build();
            for relay in &slow_relays {
                sc.pool().add_relay(relay, relay_options()).await.map_err(|e| {
                    Error::Nostr(format!("Failed to add slow relay {}: {}", relay, e))
                })?;
            }
            sc.connect_with_timeout(std::time::Duration::from_secs(30))
                .await;
            tracing::info!("Slow relay client connected: {:?}", slow_relays);
            Some(sc)
        } else {
            None
        };

        let history_client = Client::builder().signer(keys.clone()).build();
        // Whoever waits for something on a ledger is blind while this is down.
        let history_opts = relay_options();
        for relay in relay_list.iter().chain(slow_relays.iter()) {
            history_client
                .pool()
                .add_relay(relay, history_opts.clone())
                .await
                .map_err(|e| Error::Nostr(format!("Failed to add relay {}: {}", relay, e)))?;
        }
        history_client
            .connect_with_timeout(std::time::Duration::from_secs(10))
            .await;

        // Create channels for inbound messages, ledger updates, requests, responses, and disputes
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (ledger_tx, ledger_rx) = mpsc::unbounded_channel();
        let (request_tx, request_rx) = mpsc::unbounded_channel();
        let (priority_request_tx, priority_request_rx) = mpsc::unbounded_channel();
        let (response_tx, response_rx) = mpsc::unbounded_channel();
        let (dispute_tx, dispute_rx) = mpsc::unbounded_channel();
        let (fraud_proof_tx, fraud_proof_rx) = mpsc::unbounded_channel();

        // Spawn background mirror task if we have a durable relay
        let mirror_tx = if let Some(ref sc) = slow_client {
            let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
            let sc = sc.clone();
            tokio::spawn(async move {
                while let Some(event) = rx.recv().await {
                    let seq_tag = event
                        .tags
                        .iter()
                        .find(|t| t.as_slice().first().map(|s| s.as_str()) == Some("n"))
                        .and_then(|t| t.as_slice().get(1))
                        .map(|s| s.to_string())
                        .unwrap_or_default();
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        sc.send_event(event),
                    )
                    .await
                    {
                        Ok(Ok(_)) => tracing::debug!("Mirrored seq {} to durable relay", seq_tag),
                        Ok(Err(e)) => tracing::warn!("Mirror to durable relay failed: {}", e),
                        Err(_) => {
                            tracing::warn!("Mirror to durable relay timed out (seq {})", seq_tag)
                        }
                    }
                }
            });
            Some(tx)
        } else {
            None
        };

        Ok(Self {
            delegate_pubkey: std::sync::Mutex::new(None),
            operator_pubkey: std::sync::Mutex::new(None),
            #[cfg(feature = "signer")]
            signer: std::sync::Mutex::new(None),
            client,
            outbox: outbox::Outbox::default(),
            slow_outbox: outbox::Outbox::default(),
            primary_relay_url,
            slow_client,
            history_client,
            mirror_tx,
            keys,
            our_pubkey,
            inbound_rx: std::sync::Mutex::new(inbound_rx),
            inbound_tx,
            ledger_rx: std::sync::Mutex::new(ledger_rx),
            ledger_tx,
            request_rx: std::sync::Mutex::new(request_rx),
            request_tx,
            priority_request_rx: std::sync::Mutex::new(priority_request_rx),
            priority_request_tx,
            response_rx: std::sync::Mutex::new(response_rx),
            response_tx,
            dispute_rx: std::sync::Mutex::new(dispute_rx),
            dispute_tx,
            fraud_proof_rx: std::sync::Mutex::new(fraud_proof_rx),
            fraud_proof_tx,
            peer_keys: RwLock::new(HashMap::new()),
            active_subscriptions: RwLock::new(std::collections::HashSet::new()),
            response_ledger_filter: RwLock::new(Vec::new()),
            responders: RwLock::new(HashMap::new()),
            awaited: std::sync::Mutex::new(HashMap::new()),
            unvouched: std::sync::Mutex::new(HashMap::new()),
            delegations: std::sync::Mutex::new(HashMap::new()),
            request_ledger_filter: RwLock::new(Vec::new()),
            daemon_notification_rx: std::sync::Mutex::new(None),
            answers: Default::default(),
            answer_reader: std::sync::Mutex::new(None),
            loop_owned: std::sync::atomic::AtomicBool::new(false),
            seen_events: std::sync::Mutex::new(std::collections::HashSet::new()),
            seen_events_prev: std::sync::Mutex::new(std::collections::HashSet::new()),
            interested_ledgers: RwLock::new(std::collections::HashSet::new()),
            ad_cache: RwLock::new(HashMap::new()),
            retracted_ads: RwLock::new(Default::default()),
        })
    }

    /// Get our secp256k1 public key (node ID)
    pub fn our_pubkey(&self) -> PublicKey {
        self.our_pubkey
    }

    /// Why the wait for an answer to `request_id` ended with none: nobody answered, or someone
    /// did whom the ledger's operator has not vouched for (and so we did not take their word).
    fn no_answer(&self, request_id: &str) -> Error {
        match self.unvouched.lock().unwrap().remove(request_id) {
            Some(who) => Error::Nostr(format!(
                "an answer came, signed by {who}, but the ledger's operator does not vouch for \
                 that key: it is not the operator's, no advertisement signed by the operator \
                 names it as its delegate, and the answer carries no delegation signed by the \
                 operator that is valid now (DEP-04). Not taken."
            )),
            None => Error::Nostr("Timeout waiting for response".to_string()),
        }
    }

    /// Carry `delegation` in our answers about `ledger_id` (a statement signed elsewhere, e.g. by
    /// an operator key this process does not hold).
    pub fn set_responder_delegation(&self, ledger_id: &str, delegation: serde_json::Value) {
        self.delegations
            .lock()
            .unwrap()
            .insert(ledger_id.to_string(), delegation);
    }

    /// Our statement, signed as the ledger's operator, that the key we answer with answers for
    /// `ledger_id` ([`KIND_RESPONDER_DELEGATION`]); `None` when we answer with the operator's
    /// own key, or cannot sign as it.
    pub async fn responder_delegation(&self, ledger_id: &str) -> Option<serde_json::Value> {
        let now = Timestamp::now().as_u64();
        // Ours is reissued once half its validity has gone; one set from outside is carried as
        // long as it says it is valid.
        if let Some(d) = self.delegations.lock().unwrap().get(ledger_id) {
            let until = d["tags"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|t| t[0] == "expiration")
                .and_then(|t| t[1].as_str()?.parse::<u64>().ok());
            let ours = d["pubkey"].as_str() != Some(self.keys.public_key().to_hex().as_str())
                && self.signs_as_another_key();
            let fresh = match until {
                Some(until) if ours => now + DELEGATION_VALIDITY_SECS / 2 < until,
                Some(until) => now < until,
                None => true,
            };
            if fresh {
                return Some(d.clone());
            }
        }
        let builder = EventBuilder::new(Kind::Custom(KIND_RESPONDER_DELEGATION), "").tags([
            Tag::identifier(ledger_id),
            Tag::public_key(self.keys.public_key()),
            Tag::expiration(Timestamp::from(now + DELEGATION_VALIDITY_SECS)),
        ]);
        let event = self.sign_as_operator(builder).await.ok()?;
        if event.pubkey == self.keys.public_key() {
            return None;
        }
        let json = serde_json::to_value(&event).ok()?;
        self.delegations
            .lock()
            .unwrap()
            .insert(ledger_id.to_string(), json.clone());
        Some(json)
    }

    /// Whether we sign as an operator key that is not the key we answer with.
    fn signs_as_another_key(&self) -> bool {
        #[cfg(feature = "signer")]
        {
            if let Some(signer) = self.signer.lock().ok().and_then(|g| g.clone()) {
                return signer.xonly_pubkey().serialize() != self.keys.public_key().to_bytes();
            }
        }
        false
    }

    /// From now on, a response to a request about ledger `about` (its id), or to one addressed to
    /// `about` (an x-only key, the `p` tag), counts only if one of `keys` signed it. Any other
    /// is dropped as if it never came: a response is matched to its request by an id that is
    /// public the moment the request is, so without this anyone on the relay answers for the
    /// operator (a balance, a funding address, "your exit is confirmed"). No keys: nobody may
    /// answer.
    ///
    /// `proven` says how the caller knows: `true` when `keys[0]` is the operator the ledger's
    /// verified chain names (the rest being keys that one vouched for) or the very key a
    /// request is addressed to, `false` when the keys are only what an unauthenticated
    /// advertisement says.
    pub fn expect_responders(&self, about: &str, keys: Vec<nostr_sdk::PublicKey>, proven: bool) {
        self.responders
            .write()
            .unwrap()
            .insert(about.to_string(), (keys, proven));
    }

    /// What [`Self::expect_responders`] was last told of `about`: the keys, and whether proven.
    pub fn responders(&self, about: &str) -> Option<(Vec<nostr_sdk::PublicKey>, bool)> {
        self.responders.read().unwrap().get(about).cloned()
    }

    /// Note who may answer the request `event_id`, if `about` has an entry.
    fn await_from(&self, event_id: &str, about: &str) {
        if let Some((keys, proven)) = self.responders.read().unwrap().get(about) {
            self.awaited.lock().unwrap().insert(
                event_id.to_string(),
                (keys.clone(), *proven, about.to_string()),
            );
        }
    }

    /// Set ledger IDs for response subscription filtering.
    /// When set, subscribe_to_response will use relay-side #l tag filtering
    /// to only receive responses for these ledgers, reducing fan-out.
    pub fn set_response_ledger_filter(&self, ledger_ids: Vec<String>) {
        tracing::info!("Response filter set for {} ledgers", ledger_ids.len());
        *self.response_ledger_filter.write().unwrap() = ledger_ids;
    }

    /// Set ledger IDs for request polling filter.
    /// When set, fetch_recent_requests uses per-ledger #l tag filters.
    pub fn set_request_ledger_filter(&self, ledger_ids: Vec<String>) {
        let old_len = self.request_ledger_filter.read().unwrap().len();
        if ledger_ids.len() != old_len {
            tracing::info!(
                "Request poll filter set for {} ledgers (was {})",
                ledger_ids.len(),
                old_len
            );
        }
        *self.request_ledger_filter.write().unwrap() = ledger_ids;
    }

    /// Clear the response subscription tracking flag so the next subscribe_to_response
    /// call will create a new subscription (e.g. with updated ledger filter).
    pub fn clear_response_subscription(&self) {
        self.active_subscriptions
            .write()
            .unwrap()
            .remove("responses:all");
    }

    /// Get a reference to the underlying Nostr client (fast relay)
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Get the client to use for gap-fill `fetch_events` calls.
    /// Returns the slow (durable) relay client if configured, otherwise the main client.
    pub fn fetch_client(&self) -> &Client {
        self.slow_client.as_ref().unwrap_or(&self.history_client)
    }

    /// The relays we read from that are not there now, by URL.
    pub async fn relays_gone(&self) -> std::collections::BTreeSet<String> {
        let mut gone = std::collections::BTreeSet::new();
        for client in [&self.client, &self.history_client] {
            let relays = client.relays().await;
            gone.extend(relays.iter().filter(|(_, r)| !r.is_connected()).map(|(u, _)| u.to_string()));
        }
        gone
    }

    /// Add a single ledger ID to the interested set.
    /// Stores the truncated prefix to match against tag values.
    pub fn add_interested_ledger(&self, ledger_id: String) {
        self.interested_ledgers
            .write()
            .unwrap()
            .insert(ledger_tag(&ledger_id).to_string());
    }

    /// Whether `ledger_id` is in the interested set: whether its requests reach us whoever they name.
    pub fn is_interested_in(&self, ledger_id: &str) -> bool {
        self.interested_ledgers
            .read()
            .unwrap()
            .contains(ledger_tag(ledger_id))
    }

    /// Remove a ledger ID from the interested set.
    pub fn remove_interested_ledger(&self, ledger_id: &str) {
        self.interested_ledgers
            .write()
            .unwrap()
            .remove(ledger_tag(ledger_id));
    }

    /// Set the ledger IDs we're interested in receiving events for.
    /// Events for other ledgers are dropped in handle_notification().
    /// Empty set = accept all (the default).
    /// Stores truncated prefixes to match against tag values.
    pub fn set_interested_ledgers(&self, ledger_ids: impl IntoIterator<Item = String>) {
        let new_set: std::collections::HashSet<String> = ledger_ids
            .into_iter()
            .map(|id| ledger_tag(&id).to_string())
            .collect();
        let count = new_set.len();
        *self.interested_ledgers.write().unwrap() = new_set;
        tracing::debug!("Interested ledgers set: {} ledgers", count);
    }

    /// Subscribe with compacted global filters (3 kind-based filters instead of per-ledger).
    /// Replaces subscribe_to_ledgers_batch for the daemon. Per-ledger filtering happens
    /// in-process via interested_ledgers, not at the relay level.
    /// The operator's standing inbound filters, built with a fresh `since`
    /// (short lookback to keep the on-(re)subscribe historical dump tiny).
    fn global_filters() -> Vec<Filter> {
        let since = nostr_sdk::Timestamp::now() - 5;
        vec![
            // Requests (ephemeral kind 20101)
            Filter::new()
                .kind(Kind::Custom(KIND_LEDGER_REQUEST))
                .since(since),
            // Responses (ephemeral kind 20102)
            Filter::new()
                .kind(Kind::Custom(KIND_LEDGER_RESPONSE))
                .since(since),
            // Updates (durable kind 9100)
            Filter::new()
                .kind(Kind::Custom(KIND_LEDGER_UPDATE))
                .since(since),
            // Disputes (durable kind 9103)
            Filter::new()
                .kind(Kind::Custom(KIND_LEDGER_DISPUTE))
                .since(since),
            // Fraud proofs (durable kind 9101)
            Filter::new()
                .kind(Kind::Custom(KIND_FRAUD_PROOF))
                .since(since),
        ]
    }

    /// (Re)issue the global subscription under a FIXED subscription id, so a
    /// refresh overwrites the existing REQ rather than piling up a new one each
    /// time. Always sends.
    async fn issue_global_subscription(&self) -> Result<(), Error> {
        self.client
            .subscribe_with_id(
                SubscriptionId::new("global_compacted"),
                Self::global_filters(),
                None,
            )
            .await
            .map_err(|e| Error::Nostr(format!("Failed to subscribe (global): {}", e)))?;
        self.active_subscriptions
            .write()
            .unwrap()
            .insert("global_compacted".to_string());
        Ok(())
    }

    pub async fn subscribe_global(&self) -> Result<(), Error> {
        {
            let subs = self.active_subscriptions.read().unwrap();
            if subs.contains("global_compacted") {
                return Ok(());
            }
        }
        self.issue_global_subscription().await?;
        tracing::info!(
            "Subscribed with 5 global compacted filters (requests, responses, updates, disputes, fraud)"
        );
        Ok(())
    }

    /// Re-issue the global subscription unconditionally. Heals a "relay-deaf"
    /// daemon — one whose REQ was silently dropped (relay restart, or a CLOSED
    /// the client never noticed) while the socket stayed up, so it kept
    /// publishing ads but stopped answering requests. The operator loop calls
    /// this on relay reconnect and on a slow heartbeat; `subscribe_global`
    /// alone can't self-heal because it no-ops once subscribed.
    pub async fn refresh_global_subscription(&self) -> Result<(), Error> {
        self.issue_global_subscription().await?;
        tracing::debug!("Refreshed global subscription (relay-deaf guard)");
        Ok(())
    }

    /// True if at least one fast relay is currently connected.
    pub async fn any_relay_connected(&self) -> bool {
        self.client
            .relays()
            .await
            .values()
            .any(|r| r.status() == nostr_sdk::RelayStatus::Connected)
    }

    /// How many times a connection to a relay was made, of all of them: more than before, one was
    /// lost and made again, however soon.
    pub async fn connections_made(&self) -> usize {
        self.client.relays().await.values().map(|r| r.stats().success()).sum()
    }

    /// Get our nostr keys for signing
    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    /// Get our nostr public key
    pub fn nostr_pubkey(&self) -> nostr_sdk::PublicKey {
        self.keys.public_key()
    }

    /// Is a `#p` addressee one of OUR identities? Wallets may address an
    /// agent by whichever pubkey they discovered: the daemon's Nostr key,
    /// the secp256k1 node ID (x-only form), the operator protocol key, or
    /// the advertised delegate key. Accepts 64-hex x-only or 66-hex
    /// compressed input.
    pub fn is_self_addressed(&self, addressee_hex: &str) -> bool {
        let xonly = if addressee_hex.len() == 66 {
            &addressee_hex[2..]
        } else {
            addressee_hex
        };
        if self.keys.public_key().to_hex() == xonly {
            return true;
        }
        // Node ID is compressed secp256k1; compare x coordinate only.
        let node_id_hex = self.our_pubkey.to_string();
        if node_id_hex.len() == 66 && &node_id_hex[2..] == xonly {
            return true;
        }
        if let Some(op) = *self.operator_pubkey.lock().unwrap() {
            if op.to_hex() == xonly {
                return true;
            }
        }
        if let Some(del) = *self.delegate_pubkey.lock().unwrap() {
            // Delegate is compressed secp256k1; compare x coordinate only.
            let del_hex = del.to_string();
            if del_hex.len() == 66 && &del_hex[2..] == xonly {
                return true;
            }
        }
        false
    }

    /// Convert a secp256k1 pubkey to nostr pubkey
    fn secp_to_nostr(pubkey: &PublicKey) -> Result<nostr_sdk::PublicKey, Error> {
        // secp256k1 pubkeys are 33 bytes compressed, nostr uses x-only (32 bytes)
        let serialized = pubkey.serialize();
        // Skip the first byte (0x02 or 0x03 prefix) to get x-only
        let x_only = &serialized[1..];
        nostr_sdk::PublicKey::from_slice(x_only)
            .map_err(|e| Error::Nostr(format!("Invalid pubkey conversion: {}", e)))
    }

    /// Send an event without waiting for relay acknowledgment.
    ///
    /// This is a "fire and forget" method that returns immediately after sending
    /// the message to the relay, without waiting for the OK response. This reduces
    /// latency by ~150ms per event (one full round-trip).
    ///
    /// Use this for high-throughput operations where you don't need confirmation
    /// that the relay accepted the event.
    /// Maximum time to wait for any Nostr send operation before giving up.
    /// Prevents a stuck relay WebSocket from freezing the entire node.
    const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    async fn send_event_nowait(&self, event: Event) -> Result<(), Error> {
        let urls: Vec<RelayUrl> = {
            let relays = self.client.relays().await;
            if relays.is_empty() {
                return Err(Error::Nostr("No relays connected".to_string()));
            }
            relays.keys().cloned().collect()
        };

        // Send using batch_msg which doesn't wait for OK
        let publish_start = std::time::Instant::now();
        tokio::time::timeout(
            Self::SEND_TIMEOUT,
            self.client.send_msg_to(urls, ClientMessage::event(event)),
        )
        .await
        .map_err(|_| Error::Nostr("send_event_nowait timed out".to_string()))?
        .map_err(|e| Error::Nostr(format!("Failed to send event: {}", e)))?;
        crate::metrics::record_nostr_publish(publish_start.elapsed());

        Ok(())
    }

    /// Send an event with a timeout to prevent relay hangs from freezing the node.
    async fn send_event_with_timeout(&self, event: Event) -> Result<(), Error> {
        let relays = self.client.relays().await;
        let urls: Vec<RelayUrl> = relays.keys().cloned().collect();
        tokio::time::timeout(
            Self::SEND_TIMEOUT,
            self.client.send_msg_to(urls, ClientMessage::event(event)),
        )
        .await
        .map_err(|_| Error::Nostr("send_event timed out (relay may be stuck)".to_string()))?
        .map_err(|e| Error::Nostr(format!("Failed to send event: {}", e)))?;
        Ok(())
    }

    /// Send an event nobody would find missing: a proof, a challenge, an answer, a reveal, an entry
    /// into a dispute. It is kept until each relay, the slow ones too, has said it took it, across a
    /// restart where there is a place for it ([`Self::keep_outbox`]), and is sent then whatever
    /// becomes of it now. Not sent where it waits already.
    async fn send_lasting(&self, event: Event, of: (String, u64)) -> Result<(), Error> {
        self.send_lasting_to(event, of, |_| true).await.map(|_| ())
    }

    /// [`Self::send_lasting`] to those relays `to` names; to how many it went now.
    async fn send_lasting_to(
        &self,
        event: Event,
        of: (String, u64),
        wanted: impl Fn(&str) -> bool,
    ) -> Result<usize, Error> {
        let to = [(Some(&self.client), &self.outbox), (self.slow_client.as_ref(), &self.slow_outbox)];
        let mut sent = Ok(0);
        for (client, outbox) in to.into_iter().filter_map(|(c, o)| Some((c?, o))) {
            let names = client.relays().await.into_keys().map(|u| u.to_string());
            let names: Vec<String> = names.filter(|u| wanted(u)).collect();
            let new = outbox.sent(client, &names, &event, of.clone());
            if new.is_empty() {
                continue;
            }
            sent = sent.map(|n| n + new.len());
            let urls = new.iter().map(|u| u.as_str());
            let put = client.send_msg_to(urls, ClientMessage::event(event.clone()));
            let put = match tokio::time::timeout(Self::SEND_TIMEOUT, put).await {
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => e.to_string(),
                Err(_) => "timed out (relay may be stuck)".into(),
            };
            if outbox.kept() {
                tracing::warn!("kind {} not sent yet ({put}); it is sent again", event.kind.as_u16());
            } else if sent.is_ok() && std::ptr::eq(outbox, &self.outbox) {
                outbox.not_sent(&new, &event.id);
                sent = Err(Error::Nostr(put));
            }
        }
        sent
    }

    /// Keep in `dir` what is sent once and no relay has confirmed, and go on with what an earlier run
    /// left there.
    pub async fn keep_outbox(&self, dir: &std::path::Path) {
        let names = |c: std::collections::HashMap<RelayUrl, nostr_sdk::Relay>| -> Vec<String> {
            c.keys().map(|u| u.to_string()).collect()
        };
        self.outbox.keep_in(dir.join("outbox"), &self.client, &names(self.client.relays().await));
        if let Some(slow) = &self.slow_client {
            self.slow_outbox.keep_in(dir.join("outbox-slow"), slow, &names(slow.relays().await));
        }
    }

    /// The events sent once that some relay has not confirmed, each with whether none has.
    pub async fn unconfirmed_events(&self) -> Vec<(Event, bool)> {
        let relays = self.client.relays().await.len();
        let slow = self.slow_client.as_ref().map_or(Vec::new(), |_| self.slow_outbox.lasting());
        let mut all: Vec<_> =
            self.outbox.lasting().into_iter().map(|(e, n)| (e, n >= relays)).collect();
        for (e, _) in slow {
            if !all.iter().any(|(a, _)| a.kind == e.kind && a.content == e.content) {
                all.push((e, false));
            }
        }
        all
    }

    /// Nobody needs `event` any more: it is not sent again.
    pub fn give_up(&self, event: &EventId) {
        self.outbox.give_up(event);
        self.slow_outbox.give_up(event);
    }

    /// Send an event and wait until a relay has taken it: for a command that says it is published and
    /// exits. [`Self::send_event_with_timeout`] only queues it, and a disconnect right after it lost
    /// the event (found 2026-12-16: `recovery start` said "Dispute published", and none was).
    async fn send_event_confirmed(&self, event: Event) -> Result<(), Error> {
        let sent = tokio::time::timeout(Self::SEND_TIMEOUT, self.client.send_event(event))
            .await
            .map_err(|_| Error::Nostr("no relay answered in time".to_string()))?
            .map_err(|e| Error::Nostr(e.to_string()))?;
        if sent.success.is_empty() {
            return Err(Error::Nostr(format!("no relay took it: {:?}", sent.failed)));
        }
        Ok(())
    }

    /// Publish a fraud broadcast and say which relays took it and which did not, with why: for a
    /// command that says it is published and exits. `Err` when none did.
    pub async fn publish_fraud_proof_confirmed(
        &self,
        broadcast: &deposits_protocol::fraud::FraudBroadcast,
    ) -> Result<(Vec<String>, Vec<(String, String)>), Error> {
        let content = serde_json::to_string(broadcast)
            .map_err(|e| Error::Nostr(format!("serialize fraud broadcast: {e}")))?;
        let event = EventBuilder::new(Kind::Custom(KIND_FRAUD_PROOF), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                [ledger_tag(&broadcast.proof.ledger_id).to_string()],
            ))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("sign fraud proof: {e}")))?;
        let sent = tokio::time::timeout(Self::SEND_TIMEOUT, self.client.send_event(event))
            .await
            .map_err(|_| Error::Nostr("no relay answered in time".to_string()))?
            .map_err(|e| Error::Nostr(e.to_string()))?;
        let failed: Vec<_> = sent
            .failed
            .iter()
            .map(|(url, why)| (url.to_string(), format!("{why:?}")))
            .collect();
        if sent.success.is_empty() {
            return Err(Error::Nostr(format!("no relay took it: {failed:?}")));
        }
        Ok((sent.success.iter().map(|u| u.to_string()).collect(), failed))
    }

    /// [`Self::broadcast_ledger_update`], and read it back: for a command that says it is published
    /// and exits, as [`Self::send_event_confirmed`].
    pub async fn publish_ledger_update_confirmed(
        &self,
        update: &SignedLedgerUpdate,
    ) -> Result<String, Error> {
        let id = self.broadcast_ledger_update(update).await?;
        let event = EventId::from_hex(&id).map_err(|e| Error::Nostr(e.to_string()))?;
        let held = self
            .client
            .fetch_events(vec![Filter::new().id(event)], Some(Self::SEND_TIMEOUT))
            .await
            .map_err(|e| Error::Nostr(format!("reading the update back: {e}")))?;
        if held.is_empty() {
            return Err(Error::Nostr("no relay holds the update just sent".to_string()));
        }
        Ok(id)
    }

    /// Send a message to a peer via encrypted DM (NIP-04)
    pub async fn send_message(&self, peer: PublicKey, msg: DepositsMessage) -> Result<(), Error> {
        // Convert peer pubkey to nostr pubkey
        let nostr_peer = Self::secp_to_nostr(&peer)?;

        // Serialize the message
        let bytes = msg.encode();

        // Encode as hex for transport
        let plaintext = hex::encode(&bytes);

        // Encrypt using NIP-04
        let encrypted = nip04::encrypt(self.keys.secret_key(), &nostr_peer, &plaintext)
            .map_err(|e| Error::Nostr(format!("Encryption failed: {}", e)))?;

        // Build the event (kind 4 = encrypted DM)
        let event = EventBuilder::new(Kind::EncryptedDirectMessage, encrypted)
            .tag(Tag::public_key(nostr_peer))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))?;

        // Send
        self.send_event_with_timeout(event)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send message: {}", e)))?;

        tracing::debug!("Sent message to {}", peer);
        Ok(())
    }

    /// Broadcast a ledger update to the network.
    ///
    /// Creates a parameterized replaceable event (Kind 30100) that can be
    /// subscribed to by anyone interested in this ledger.
    pub async fn broadcast_ledger_update(
        &self,
        update: &SignedLedgerUpdate,
    ) -> Result<String, Error> {
        self.broadcast_ledger_update_at(update, None)
            .await
            .map(|(id, _ts)| id)
    }

    /// Like `broadcast_ledger_update` but lets the caller pin the
    /// Nostr `created_at` (unix-seconds) — so a re-broadcast of the
    /// same SignedLedgerUpdate produces the same event id and a
    /// strfry-class relay will dedupe it instead of fanning out a
    /// fresh duplicate to every subscriber. With `None`, behaves
    /// exactly like `broadcast_ledger_update` and returns the
    /// `now()`-derived timestamp the builder picked so the caller
    /// can record it for future re-broadcasts.
    pub async fn broadcast_ledger_update_at(
        &self,
        update: &SignedLedgerUpdate,
        override_created_at: Option<u64>,
    ) -> Result<(String, u64), Error> {
        let event = self.ledger_update_event(update, override_created_at).await?;
        let ledger_id = update.ledger_id_hex();
        let event_id = event.id.to_hex();
        let used_created_at = event.created_at.as_u64();

        // Broadcast to ALL relays (fast + slow) so quorum members on any relay see it
        {
            let urls: Vec<RelayUrl> = self.client.relays().await.keys().cloned().collect();
            // Kept until each has confirmed it.
            let names: Vec<String> = urls.iter().map(|u| u.to_string()).collect();
            let of = (ledger_id.clone(), update.sequence_number);
            if outbox::urgency(&event) < 2 {
                self.send_lasting(event.clone(), of).await?;
                return Ok((event_id, used_created_at));
            }
            self.outbox.sent(&self.client, &names, &event, of);
            let sent = tokio::time::timeout(
                Self::SEND_TIMEOUT,
                self.client
                    .send_msg_to(urls, ClientMessage::event(event.clone())),
            )
            .await
            .map_err(|_| Error::Nostr("broadcast ledger update timed out".to_string()))
            .and_then(|sent| {
                sent.map_err(|e| Error::Nostr(format!("Failed to broadcast ledger update: {}", e)))
            });
            if let Err(e) = sent {
                self.outbox.not_sent(&names, &event.id);
                return Err(e);
            }
        }

        // Also enqueue mirror to durable relay (for relay-specific mirroring)
        if let Some(ref tx) = self.mirror_tx {
            let _ = tx.send(event);
        }

        tracing::debug!(
            "Broadcast ledger update: ledger={}, seq={}, hash={}",
            ledger_id,
            update.sequence_number,
            &hex::encode(update.content_hash)[..16]
        );

        Ok((event_id, used_created_at))
    }

    /// The event that carries `update`.
    async fn ledger_update_event(
        &self,
        update: &SignedLedgerUpdate,
        override_created_at: Option<u64>,
    ) -> Result<Event, Error> {
        // Use the hashed ledger_id as the identifier
        let ledger_id = update.ledger_id_hex();

        // Encode update as TLV, then base64
        let tlv_bytes = update.tlv_encode();
        let content = BASE64.encode(&tlv_bytes);

        // Build the event with appropriate tags
        // - `d`: ledger ID prefix (16 hex chars, relay-filterable)
        // - `n`: sequence number (single-letter, relay-filterable)
        // - `t`: operation type discriminant (single-letter, relay-filterable)
        // - `i`: affected deposit IDs (single-letter, relay-filterable)
        // Hash chain data (prev_hash, content_hash) is in the TLV content.
        let mut builder = EventBuilder::new(Kind::Custom(KIND_LEDGER_UPDATE), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                [ledger_tag(&ledger_id)],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_SEQUENCE),
                [update.sequence_number.to_string()],
            ));

        // Tag operation type and affected deposit IDs for relay-side filtering
        if let Ok(op) = deposits_protocol::messages::LedgerOperation::tlv_decode(&update.message) {
            // Operation type tag (e.g. "QuorumAddMember", "TransferLock")
            builder = builder.tag(Tag::custom(
                TagKind::SingleLetter(TAG_OP_TYPE),
                [op.discriminant().to_string()],
            ));

            for dep_id in op.affected_deposit_ids() {
                builder = builder.tag(Tag::custom(
                    TagKind::SingleLetter(TAG_DEPOSIT_ID),
                    [hex::encode(dep_id)],
                ));
            }

            // Payment-hash tag for InvoiceCredit. Lets clients (e.g. the
            // LNURL gateway publishing NIP-57 zap receipts, third-party
            // monitoring) match a credit back to the originating BOLT11
            // without TLV-decoding the body.
            for payment_hash in credited_payment_hashes(&op) {
                builder = builder.tag(Tag::custom(
                    TagKind::custom("payment_hash"),
                    [hex::encode(payment_hash)],
                ));
            }
        }

        if let Some(ts) = override_created_at {
            builder = builder.custom_created_at(nostr_sdk::Timestamp::from(ts));
        }

        // Our own goes out under our operator key. Who entered a dispute, armed in it or changed a
        // quorum is asked for by that key, or any stranger's flood could hide it
        // ([`Self::fetch_dispute_acts`]), and whoever asks does not know our messaging key.
        let own = self.operator_author_pubkey()?.to_bytes()
            == update.operator_id.x_only_public_key().0.serialize();
        let event = if own {
            self.sign_as_operator(builder).await?
        } else {
            builder
                .sign_with_keys(&self.keys)
                .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))?
        };
        Ok(event)
    }

    /// The relays our updates are to be on and that are connected now, by URL.
    pub async fn update_relays(&self) -> Vec<String> {
        let mut urls = std::collections::BTreeSet::new();
        for client in [Some(&self.client), self.slow_client.as_ref()].into_iter().flatten() {
            let relays = client.relays().await;
            let up = relays.iter().filter(|(_, r)| r.is_connected());
            urls.extend(up.map(|(url, _)| url.to_string()));
        }
        urls.into_iter().collect()
    }

    /// What the events at `seqs` of `ledger_id` carry on one relay, at most as many as it gives for
    /// one question; `ours`: those we published. Unchecked: anyone may publish there. `Err`: it did
    /// not finish its answer.
    pub async fn updates_held_by(
        &self,
        url: &str,
        ledger_id: &str,
        seqs: &[u64],
        ours: bool,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let of_relay = |e: nostr_sdk::client::Error| Error::Nostr(format!("{url}: {e}"));
        let mut filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_UPDATE))
            .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)])
            .custom_tag(TAG_SEQUENCE, seqs.iter().map(u64::to_string))
            .limit(500);
        if ours {
            filter = filter.authors([self.keys.public_key(), self.operator_author_pubkey()?]);
        }
        let relay = self.history_client.relay(url).await.map_err(of_relay)?;
        let events = fetch_page(&relay, filter, std::time::Duration::from_secs(15))
            .await
            .map_err(|e| Error::Nostr(format!("{url}: {e}")))?;
        let carried = events.iter().map(|e| BASE64.decode(&e.content).unwrap_or_default());
        Ok(carried.collect())
    }

    /// Publish `update` to one relay, dated now so that whoever asks for what is new gets it, and
    /// wait for its word that it took it.
    pub async fn publish_update_to(
        &self,
        url: &str,
        update: &SignedLedgerUpdate,
    ) -> Result<(), Error> {
        let event = self.ledger_update_event(update, None).await?;
        self.outbox.replaced(url, &update.ledger_id_hex(), update.sequence_number);
        self.slow_outbox.replaced(url, &update.ledger_id_hex(), update.sequence_number);
        let mut relay = self.client.relay(url).await;
        if let (Err(_), Some(slow)) = (&relay, &self.slow_client) {
            relay = slow.relay(url).await;
        }
        let relay = relay.map_err(|e| Error::Nostr(e.to_string()))?;
        let took = tokio::time::timeout(Self::SEND_TIMEOUT, relay.send_event(event)).await;
        let took = took.map_err(|_| Error::Nostr("not confirmed".into()))?;
        took.map(|_| ()).map_err(|e| Error::Nostr(e.to_string()))
    }

    /// How many updates `url` has been sent and has not confirmed.
    pub fn unconfirmed(&self, url: &str) -> usize {
        self.outbox.waiting(url)
    }

    /// Publish a `FraudBroadcast` as a kind:9101 event, tagged with the
    /// accused ledger's `d` tag so cosigners' `fetch_fraud_proof_type_for_ledger`
    /// (which filters `kind=9101 AND #d=<ledger_tag>`) finds it on the relay.
    /// In-process mirror of `recovery publish-fraud-broadcast`, so the daemon
    /// can emit a proof autonomously the moment it detects equivocation.
    pub async fn broadcast_fraud_proof(
        &self,
        broadcast: &deposits_protocol::fraud::FraudBroadcast,
    ) -> Result<String, Error> {
        let content = serde_json::to_string(broadcast)
            .map_err(|e| Error::Nostr(format!("serialize fraud broadcast: {}", e)))?;
        let ledger_tag_value = ledger_tag(&broadcast.proof.ledger_id).to_string();
        let event = EventBuilder::new(Kind::Custom(KIND_FRAUD_PROOF), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                [ledger_tag_value],
            ))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("sign fraud proof: {}", e)))?;
        let event_id = event.id.to_hex();

        self.send_lasting(event, (broadcast.proof.ledger_id.clone(), 0)).await?;

        tracing::warn!(
            "Broadcast fraud proof (kind:9101): {:?} against {}... on ledger {}...",
            broadcast.proof.proof_type,
            &broadcast.proof.accused[..16.min(broadcast.proof.accused.len())],
            &broadcast.proof.ledger_id[..16.min(broadcast.proof.ledger_id.len())]
        );
        Ok(event_id)
    }

    /// Subscribe to ledger updates for a specific ledger.
    ///
    /// The ledger_id is a 64-char hex hash that uniquely identifies the ledger.
    pub async fn subscribe_to_ledger(&self, ledger_id: &str) -> Result<(), Error> {
        // Check if already subscribed to this ledger
        let sub_key = format!("ledger:{}", ledger_id);
        {
            let subs = self.active_subscriptions.read().unwrap();
            if subs.contains(&sub_key) {
                tracing::debug!("Already subscribed to ledger {}", ledger_id);
                return Ok(());
            }
        }

        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_UPDATE))
            .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)]);

        self.client
            .subscribe(vec![filter], None)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to subscribe to ledger: {}", e)))?;

        // Mark as subscribed
        self.active_subscriptions.write().unwrap().insert(sub_key);

        tracing::debug!("Subscribed to ledger updates: {}", ledger_id);
        Ok(())
    }

    /// Subscribe to all ledger updates from a specific operator.
    ///
    /// Uses prefix matching on the `d` tag to find all ledgers from this operator.
    pub async fn subscribe_to_operator(&self, operator_pubkey: &PublicKey) -> Result<(), Error> {
        // Check if already subscribed to all updates (global subscription)
        let sub_key = "updates:all".to_string();
        {
            let subs = self.active_subscriptions.read().unwrap();
            if subs.contains(&sub_key) {
                tracing::debug!("Already subscribed to all ledger updates");
                return Ok(());
            }
        }

        // We can't do prefix matching in Nostr filters, so we subscribe to all
        // ledger update events and filter locally. For now, subscribe to all.
        let filter = Filter::new().kind(Kind::Custom(KIND_LEDGER_UPDATE));

        self.client
            .subscribe(vec![filter], None)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to subscribe to operator: {}", e)))?;

        // Mark as subscribed
        self.active_subscriptions.write().unwrap().insert(sub_key);

        tracing::debug!(
            "Subscribed to ledger updates from operator: {}",
            operator_pubkey
        );
        Ok(())
    }

    /// Send a ledger request (e.g., deposit_open)
    ///
    /// Returns the event ID for tracking the response.
    pub async fn send_ledger_request(
        &self,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<String, Error> {
        self.send_ledger_request_ext(ledger_id, action, params, None)
            .await
    }

    /// The signed event [`Self::send_ledger_request`] would send, not sent: to send again as it is
    /// (a resend of one request is one event, with one id), by [`Self::send_signed_ledger_request`].
    pub fn signed_ledger_request(
        &self,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<Event, Error> {
        let content = serde_json::to_string(&params)
            .map_err(|e| Error::Serialization(format!("Failed to serialize params: {}", e)))?;
        EventBuilder::new(Kind::Custom(KIND_LEDGER_REQUEST), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ))
            .tag(Tag::custom(TagKind::custom("action"), [action]))
            .tag(request_nonce_tag())
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))
    }

    /// Send `event`, a ledger request on `ledger_id` signed by [`Self::signed_ledger_request`],
    /// listening for its answer first; returns its event id.
    pub async fn send_signed_ledger_request(&self, ledger_id: &str, event: Event) -> Result<String, Error> {
        let event_id = event.id.to_hex();
        self.await_from(&event_id, ledger_id);
        self.subscribe_to_response(&event_id).await?;
        self.send_event_with_timeout(event)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send request: {}", e)))?;
        Ok(event_id)
    }

    /// Like `send_ledger_request` but with a DEP-04 subkey delegation
    /// attached to the outgoing event. When `subkey_credential` is
    /// `Some((account_xonly_hex, attestation_sig_hex))` we add `["v",
    /// account]` and `["va", sig]` tags so the daemon's
    /// `resolve_attested_sender` can collapse the signer back to the
    /// account for ACL purposes. The event is still SIGNED by the
    /// current wallet key (the subkey) — that's the whole point of
    /// delegation.
    pub async fn send_ledger_request_ext(
        &self,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
        subkey_credential: Option<(&str, &str)>,
    ) -> Result<String, Error> {
        let content = serde_json::to_string(&params)
            .map_err(|e| Error::Serialization(format!("Failed to serialize params: {}", e)))?;

        let mut builder = EventBuilder::new(Kind::Custom(KIND_LEDGER_REQUEST), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ))
            .tag(Tag::custom(TagKind::custom("action"), [action]))
            .tag(request_nonce_tag());

        if let Some((account_xonly, attestation_sig)) = subkey_credential {
            builder = builder
                .tag(Tag::custom(
                    TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::V)),
                    [account_xonly],
                ))
                .tag(Tag::custom(TagKind::custom("va"), [attestation_sig]));
        }

        let event = builder
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))?;

        let event_id = event.id.to_hex();

        // Ensure response subscription is active *before* publishing — operators
        // can respond within milliseconds, well before a post-publish subscribe
        // would complete setup. Without this the wallet would silently miss the
        // response and fall through to a timeout.
        self.await_from(&event_id, ledger_id);
        self.subscribe_to_response(&event_id).await?;

        self.send_event_with_timeout(event)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send request: {}", e)))?;

        tracing::debug!(
            "Sent ledger request: ledger={}, action={}, event={}",
            ledger_id,
            action,
            &event_id[..16]
        );
        metrics::record_request_sent(action);

        Ok(event_id)
    }

    /// Add a relay and connect to it
    pub async fn add_relay(&self, url: &str) -> Result<(), Error> {
        self.client
            .pool()
            .add_relay(url, relay_options())
            .await
            .map_err(|e| Error::Nostr(format!("Failed to add relay {}: {}", url, e)))?;
        self.client
            .connect_with_timeout(std::time::Duration::from_secs(5))
            .await;
        Ok(())
    }

    /// Send a request addressed to a courier (Kind 20101 with #p tag)
    pub async fn send_agent_request(
        &self,
        agent_pubkey: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<String, Error> {
        // Fallback shim for callers that don't have a ledger context — use a
        // zero placeholder. The daemon's request parser requires SOME #l tag,
        // but handlers addressed by action+#p (e.g. health_status) ignore it.
        self.send_agent_request_on_ledger(agent_pubkey, &"0".repeat(64), action, params)
            .await
    }

    /// Like `send_agent_request` but with an explicit ledger_id for the `#l`
    /// tag. Use this when you know which of the peer's ledgers to route
    /// against; `process_ledger_request` rejects requests missing `#l`.
    pub async fn send_agent_request_on_ledger(
        &self,
        agent_pubkey: &str,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<String, Error> {
        self.send_agent_request_noted(agent_pubkey, ledger_id, action, params, None, |_| ())
            .await
    }

    /// [`Self::send_agent_request_on_ledger`], handing the request's id to `note` before it is
    /// published: an answer can come back before the publish itself returns.
    pub async fn send_agent_request_noted(
        &self,
        agent_pubkey: &str,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
        subkey_credential: Option<(&str, &str)>,
        note: impl FnOnce(&str),
    ) -> Result<String, Error> {
        let content = serde_json::to_string(&params)
            .map_err(|e| Error::Serialization(format!("Failed to serialize params: {}", e)))?;

        // Nostr p-tags require x-only pubkeys (BIP-340, 32 bytes / 64 hex).
        // Advertisements sometimes carry 33-byte compressed secp256k1 form
        // (0x02/0x03 prefix + x); strip the prefix so strfry accepts the tag.
        let p_tag_value: String = if agent_pubkey.len() == 66 {
            agent_pubkey[2..].to_string()
        } else {
            agent_pubkey.to_string()
        };

        let mut builder = EventBuilder::new(Kind::Custom(KIND_LEDGER_REQUEST), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::P)),
                [p_tag_value.as_str()],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ))
            .tag(Tag::custom(TagKind::custom("action"), [action]))
            .tag(request_nonce_tag());
        if let Some((account_xonly, attestation_sig)) = subkey_credential {
            builder = builder
                .tag(Tag::custom(
                    TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::V)),
                    [account_xonly],
                ))
                .tag(Tag::custom(TagKind::custom("va"), [attestation_sig]));
        }
        let event = builder
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))?;

        let event_id = event.id.to_hex();

        // Subscribe to the response BEFORE publishing so a fast reply isn't
        // missed — same race as send_ledger_request handles.
        self.await_from(&event_id, &p_tag_value);
        self.subscribe_to_response(&event_id).await?;
        note(&event_id);

        self.send_event_with_timeout(event)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send request: {}", e)))?;

        Ok(event_id)
    }

    /// Send an admin-class request as a *custom* gift-wrapped Kind 20101.
    ///
    /// ## Not NIP-17 — deliberate differences
    ///
    /// This envelope borrows the *shape* of NIP-59 gift-wrap (rumor → seal →
    /// outer wrap) but is **not** interoperable with standard NIP-17 DM
    /// clients. The divergences are intentional — they let admin requests
    /// ride the existing Kind 20101 request pipeline (subscription filter,
    /// `process_ledger_request` unwrap, action dispatch, response routing):
    ///
    /// | Field            | NIP-17      | This scheme                      |
    /// |------------------|-------------|----------------------------------|
    /// | Outer wrap kind  | 1059        | 20101 (KIND_LEDGER_REQUEST)      |
    /// | Rumor kind       | 14          | 20101 (reuses request handlers)  |
    /// | Seal kind        | 13          | 13 ✓                             |
    /// | Encryption       | NIP-44      | NIP-04 (matches existing path)   |
    ///
    /// If we ever want interop with external Nostr DM clients, migrate to
    /// real NIP-17 via `EventBuilder::private_msg` (already used for the
    /// admin-onboarding DM in `bootstrap init`).
    ///
    /// ## Intentional response-id convention
    ///
    /// The returned id is the **outer wrap's** event id, not the rumor's.
    /// The daemon's `process_ledger_request` already sets `event_id` from
    /// `event.id` (i.e. the wrap), and `send_ledger_response` tags its
    /// reply with that same id. Returning the rumor id would force a
    /// second lookup table on the daemon side with no benefit.
    ///
    /// The seal's signer pubkey is surfaced to handlers as
    /// `gift_wrap_sender`; `check_admin_authorized` uses it to confirm the
    /// request came from the operator key or the admin pubkey registered
    /// at bootstrap.
    pub async fn send_admin_request(
        &self,
        recipient_hex: &str,
        ledger_id: &str,
        action: &str,
        params: serde_json::Value,
    ) -> Result<String, Error> {
        let content = serde_json::to_string(&params)
            .map_err(|e| Error::Serialization(format!("Failed to serialize params: {}", e)))?;
        let recipient_pk = nostr_sdk::PublicKey::from_hex(recipient_hex)
            .map_err(|e| Error::Nostr(format!("Invalid recipient pubkey: {}", e)))?;

        // ── Rumor: the "real" Kind 20101 event, unsigned (NIP-59-style).
        //    Real NIP-17 would use Kind 14 here; see the doc comment above
        //    for why we keep it on 20101.
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let rumor_json = serde_json::json!({
            "kind": KIND_LEDGER_REQUEST,
            "content": content,
            "tags": [
                ["l", ledger_id],
                ["action", action],
            ],
            "pubkey": self.keys.public_key().to_hex(),
            "created_at": created_at,
        })
        .to_string();
        // Rumor id — the handler returns this as the "event_id" so responses
        // can be matched to our request.
        let rumor_id = {
            use sha2::{Digest, Sha256};
            // Canonical NIP-01 serialization for event id hashing.
            let canonical = serde_json::json!([
                0,
                self.keys.public_key().to_hex(),
                created_at,
                KIND_LEDGER_REQUEST,
                [["l", ledger_id], ["action", action]],
                content,
            ])
            .to_string();
            hex::encode(Sha256::digest(canonical.as_bytes()))
        };

        // ── Seal: NIP-04-encrypted rumor, Kind 13, signed by us ──
        let seal_content = nip04::encrypt(self.keys.secret_key(), &recipient_pk, &rumor_json)
            .map_err(|e| Error::Nostr(format!("admin seal encrypt failed: {}", e)))?;
        let seal_event = EventBuilder::new(Kind::Custom(13), &seal_content)
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("admin seal sign failed: {}", e)))?;
        let seal_json = serde_json::json!({
            "id": seal_event.id.to_hex(),
            "pubkey": seal_event.pubkey.to_hex(),
            "created_at": seal_event.created_at.as_u64(),
            "kind": 13,
            "content": seal_event.content,
            "sig": seal_event.sig.to_string(),
        })
        .to_string();

        // ── Wrap: outer Kind 20101 with a throwaway key ──
        let throwaway = Keys::generate();
        let wrap_content = nip04::encrypt(throwaway.secret_key(), &recipient_pk, &seal_json)
            .map_err(|e| Error::Nostr(format!("admin wrap encrypt failed: {}", e)))?;
        let wrap = EventBuilder::new(Kind::Custom(KIND_LEDGER_REQUEST), &wrap_content)
            .tag(Tag::public_key(recipient_pk))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ))
            .tag(Tag::custom(TagKind::custom("action"), [action]))
            .sign_with_keys(&throwaway)
            .map_err(|e| Error::Nostr(format!("admin wrap sign failed: {}", e)))?;

        // The daemon's response references the OUTER wrap event id in its
        // #e tag (that's what process_ledger_request returns as event_id),
        // so the caller must wait on that id — not the rumor id.
        let wrap_id = wrap.id.to_hex();
        let _ = rumor_id;

        // Subscribe BEFORE publishing so a fast response isn't missed.
        self.await_from(&wrap_id, recipient_hex);
        self.subscribe_to_response(&wrap_id).await?;

        self.send_event_with_timeout(wrap)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send admin request: {}", e)))?;

        Ok(wrap_id)
    }

    /// Send a request to a lightning-verify service (Kind 25500) using the
    /// same custom NIP-04 gift-wrap envelope as `send_admin_request`.
    /// Mirrors the web wallet's `giftWrap()` path so both clients talk to
    /// the verifier identically.
    ///
    /// Returns the outer wrap event id. The verifier's reply is a Kind
    /// 25501 event with `#e` pointing at that id — use
    /// `wait_for_verify_response` to collect it.
    pub async fn send_verify_request(
        &self,
        verifier_pubkey_hex: &str,
        params: serde_json::Value,
    ) -> Result<String, Error> {
        let content = serde_json::to_string(&params).map_err(|e| {
            Error::Serialization(format!("Failed to serialize verify params: {}", e))
        })?;
        // Verifier pubkeys are normally published as x-only (32 bytes /
        // 64 hex). Accept compressed (33 bytes / 66 hex) too — strip the
        // prefix for the recipient key and #p tag.
        let xonly_hex: String = if verifier_pubkey_hex.len() == 66 {
            verifier_pubkey_hex[2..].to_string()
        } else {
            verifier_pubkey_hex.to_string()
        };
        let recipient_pk = nostr_sdk::PublicKey::from_hex(&xonly_hex)
            .map_err(|e| Error::Nostr(format!("Invalid verifier pubkey: {}", e)))?;

        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let rumor_json = serde_json::json!({
            "kind": KIND_LIGHTNING_VERIFY_REQUEST,
            "content": content,
            "tags": [["p", xonly_hex]],
            "pubkey": self.keys.public_key().to_hex(),
            "created_at": created_at,
        })
        .to_string();

        let seal_content = nip04::encrypt(self.keys.secret_key(), &recipient_pk, &rumor_json)
            .map_err(|e| Error::Nostr(format!("verify seal encrypt failed: {}", e)))?;
        let seal_event = EventBuilder::new(Kind::Custom(13), &seal_content)
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("verify seal sign failed: {}", e)))?;
        let seal_json = serde_json::json!({
            "id": seal_event.id.to_hex(),
            "pubkey": seal_event.pubkey.to_hex(),
            "created_at": seal_event.created_at.as_u64(),
            "kind": 13,
            "content": seal_event.content,
            "sig": seal_event.sig.to_string(),
        })
        .to_string();

        let throwaway = Keys::generate();
        let wrap_content = nip04::encrypt(throwaway.secret_key(), &recipient_pk, &seal_json)
            .map_err(|e| Error::Nostr(format!("verify wrap encrypt failed: {}", e)))?;
        let wrap = EventBuilder::new(Kind::Custom(KIND_LIGHTNING_VERIFY_REQUEST), &wrap_content)
            .tag(Tag::public_key(recipient_pk))
            .sign_with_keys(&throwaway)
            .map_err(|e| Error::Nostr(format!("verify wrap sign failed: {}", e)))?;

        let wrap_id = wrap.id.to_hex();

        // Subscribe BEFORE publishing — verifier can respond within ms.
        self.subscribe_verify_responses().await?;

        self.send_event_with_timeout(wrap)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send verify request: {}", e)))?;

        Ok(wrap_id)
    }

    /// Subscribe to Kind 25501 lightning-verify responses. Must be called
    /// before any `send_verify_request` or `wait_for_verify_response`.
    async fn subscribe_verify_responses(&self) -> Result<(), Error> {
        let sub_key = "verify_responses".to_string();
        {
            let subs = self.active_subscriptions.read().unwrap();
            if subs.contains(&sub_key) {
                return Ok(());
            }
        }
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LIGHTNING_VERIFY_RESPONSE))
            .since(Timestamp::now() - 5);
        self.client
            .subscribe(vec![filter], None)
            .await
            .map_err(|e| Error::Nostr(format!("subscribe verify: {}", e)))?;
        self.active_subscriptions.write().unwrap().insert(sub_key);
        Ok(())
    }

    /// Wait for a lightning-verify response (Kind 25501) whose `#e` tag
    /// points at the given request id. Unwraps the gift envelope
    /// (same NIP-04 shape as `send_verify_request`). Returns the
    /// verifier's JSON content.
    pub async fn wait_for_verify_response(
        &self,
        request_event_id: &str,
        timeout_ms: u64,
    ) -> Result<serde_json::Value, Error> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        let mut rx = self.client.notifications();
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(Error::Nostr("verify response timeout".into()));
            }
            let recv = tokio::time::timeout(remaining, rx.recv()).await;
            let notif = match recv {
                Ok(Ok(n)) => n,
                _ => return Err(Error::Nostr("verify response timeout".into())),
            };
            if let RelayPoolNotification::Event { event, .. } = notif {
                if event.kind.as_u16() != KIND_LIGHTNING_VERIFY_RESPONSE {
                    continue;
                }
                // Match #e tag against request id.
                let matches = event.tags.iter().any(|t| {
                    t.kind() == TagKind::SingleLetter(TAG_EVENT_REF)
                        && t.content() == Some(request_event_id)
                });
                if !matches {
                    continue;
                }
                // Unwrap — same NIP-04 gift envelope the wallet/verifier use.
                if let Ok(json) = self.unwrap_verify_payload(&event) {
                    return Ok(json);
                }
                // If unwrap fails, keep waiting (could be a response for
                // a different client that happened to match the e-tag by
                // coincidence — extremely unlikely, but cheap to skip).
            }
        }
    }

    fn unwrap_verify_payload(&self, event: &Event) -> Result<serde_json::Value, Error> {
        // Plaintext (unlikely but supported).
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&event.content) {
            if let Some(s) = v.get("content").and_then(|x| x.as_str()) {
                if let Ok(inner) = serde_json::from_str::<serde_json::Value>(s) {
                    return Ok(inner);
                }
            }
            return Ok(v);
        }
        // Gift-unwrap: outer → seal (kind 13) → rumor.
        let seal_json = self
            .nip04_decrypt_with_fallback(&event.pubkey, &event.content)
            .map_err(|e| Error::Nostr(format!("verify unwrap outer: {}", e)))?;
        let seal: serde_json::Value = serde_json::from_str(&seal_json)
            .map_err(|e| Error::Nostr(format!("verify seal parse: {}", e)))?;
        let seal_pubkey_hex = seal["pubkey"]
            .as_str()
            .ok_or_else(|| Error::Nostr("verify seal missing pubkey".into()))?;
        let seal_pubkey = nostr_sdk::PublicKey::from_hex(seal_pubkey_hex)
            .map_err(|e| Error::Nostr(format!("verify seal pubkey parse: {}", e)))?;
        let rumor_json = self
            .nip04_decrypt_with_fallback(&seal_pubkey, seal["content"].as_str().unwrap_or(""))
            .map_err(|e| Error::Nostr(format!("verify rumor decrypt: {}", e)))?;
        let rumor: serde_json::Value = serde_json::from_str(&rumor_json)
            .map_err(|e| Error::Nostr(format!("verify rumor parse: {}", e)))?;
        let content = rumor["content"].as_str().unwrap_or_default();
        serde_json::from_str(content)
            .map_err(|e| Error::Nostr(format!("verify payload parse: {}", e)))
    }

    /// Publish this wallet's Kind 10301 subkey list (DEP-04). The
    /// content is a JSON object with `inbox_keys` and `revoked_subkeys`
    /// arrays. Replaceable — relay keeps only the latest per author.
    pub async fn publish_subkey_list(
        &self,
        inbox_keys: &[String],
        revoked_subkeys: &[String],
    ) -> Result<String, Error> {
        let content = serde_json::json!({
            "inbox_keys": inbox_keys,
            "revoked_subkeys": revoked_subkeys,
        })
        .to_string();

        // Replaceable events are broken if two publishes land in the same
        // second — NIP-01 tie-breaks on event id, not on write order, so
        // the older state can win. Query the existing event's timestamp
        // and force ours strictly newer.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Read whole: a read that came back short dated ours `now`, tied with a list published
        // this second, and the relay kept whichever id is lower.
        let prior = {
            let filter = Filter::new()
                .kind(Kind::Custom(KIND_SUBKEY_LIST))
                .author(self.keys.public_key())
                .limit(20);
            // Replaceable (Kind 10301): a relay holds one per author, so no cap cuts it, and an
            // answer with its EOSE is all there is (a relay that keeps older ones gives the
            // newest first).
            let evs = fetch_eose(&self.client, vec![filter], std::time::Duration::from_secs(5))
                .await
                .map_err(|e| Error::Nostr(format!("the previous subkey list unread: {e}")))?;
            evs.iter().map(|x| x.created_at.as_u64()).max().unwrap_or(0)
        };
        let created_at = std::cmp::max(now, prior + 1);

        let event = EventBuilder::new(Kind::Custom(KIND_SUBKEY_LIST), &content)
            .custom_created_at(Timestamp::from(created_at))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign subkey list: {}", e)))?;
        let event_id = event.id.to_hex();
        self.send_event_with_timeout(event)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to publish subkey list: {}", e)))?;
        // Give the relay a moment to persist before the CLI exits.
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        Ok(event_id)
    }

    /// Fetch the latest Kind 10301 subkey list authored by
    /// `author_xonly_hex`. Returns `(inbox_keys, revoked_subkeys)` or
    /// `(vec![], vec![])` if no list has been published yet.
    pub async fn fetch_subkey_list(
        &self,
        author_xonly_hex: &str,
    ) -> Result<(Vec<String>, Vec<String>), Error> {
        let author = nostr_sdk::PublicKey::from_hex(author_xonly_hex)
            .map_err(|e| Error::Nostr(format!("Invalid author pubkey: {}", e)))?;
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_SUBKEY_LIST))
            .author(author)
            .limit(1);

        // Whole or not at all: a short read is "no list", every revocation dropped.
        // Replaceable: one per author, see `publish_subkey_list`.
        let events = fetch_eose(&self.client, vec![filter.limit(20)], std::time::Duration::from_secs(5))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch subkey list: {}", e)))?;

        let mut latest: Option<&Event> = None;
        for e in events.iter() {
            match latest {
                None => latest = Some(e),
                Some(prev) if e.created_at > prev.created_at => latest = Some(e),
                _ => {}
            }
        }
        let Some(evt) = latest else {
            return Ok((Vec::new(), Vec::new()));
        };

        let parsed: serde_json::Value = serde_json::from_str(&evt.content)
            .map_err(|e| Error::Serialization(format!("subkey list parse: {}", e)))?;
        let take_arr = |k: &str| -> Vec<String> {
            parsed
                .get(k)
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        Ok((take_arr("inbox_keys"), take_arr("revoked_subkeys")))
    }

    /// Send a ledger response (reply to a request).
    /// If `gift_wrap_to` is set, the response is gift-wrapped to that pubkey.
    pub async fn send_ledger_response(
        &self,
        request_id: &str,
        ledger_id: &str,
        action: &str,
        success: bool,
        result: Option<serde_json::Value>,
        error: Option<String>,
        gift_wrap_to: Option<&str>,
    ) -> Result<String, Error> {
        let response = LedgerResponse {
            success,
            result,
            error,
            request_id: String::new(),
            ledger_id: String::new(),
            event_id: String::new(),
            timestamp: 0,
            responder_pubkey: None,
            delegation: self.responder_delegation(ledger_id).await,
        };

        let plaintext_content = serde_json::to_string(&response)
            .map_err(|e| Error::Serialization(format!("Failed to serialize response: {}", e)))?;

        let status = if success { "ok" } else { "error" };

        let event = if let Some(recipient_hex) = gift_wrap_to {
            // Gift-wrap response: rumor → seal (encrypted) → wrap (throwaway key)
            let recipient_pk = nostr_sdk::PublicKey::from_hex(recipient_hex)
                .map_err(|e| Error::Nostr(format!("Invalid gift_wrap_to pubkey: {}", e)))?;

            let rumor_json = serde_json::json!({
                "kind": KIND_LEDGER_RESPONSE,
                "content": plaintext_content,
                "tags": [["e", request_id]],
                "pubkey": self.keys.public_key().to_hex(),
                "created_at": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs()).unwrap_or(0),
            })
            .to_string();

            let seal_content =
                nip04::encrypt(self.keys.secret_key(), &recipient_pk, &rumor_json)
                    .map_err(|e| Error::Nostr(format!("Gift wrap seal encrypt failed: {}", e)))?;
            let seal_event = EventBuilder::new(Kind::Custom(13), &seal_content)
                .sign_with_keys(&self.keys)
                .map_err(|e| Error::Nostr(format!("Gift wrap seal sign failed: {}", e)))?;
            let seal_json = serde_json::json!({
                "id": seal_event.id.to_hex(),
                "pubkey": seal_event.pubkey.to_hex(),
                "created_at": seal_event.created_at.as_u64(),
                "kind": 13,
                "content": seal_event.content,
                "sig": seal_event.sig.to_string(),
            })
            .to_string();

            let throwaway = Keys::generate();
            let wrap_content = nip04::encrypt(throwaway.secret_key(), &recipient_pk, &seal_json)
                .map_err(|e| Error::Nostr(format!("Gift wrap outer encrypt failed: {}", e)))?;
            EventBuilder::new(Kind::Custom(KIND_LEDGER_RESPONSE), &wrap_content)
                .tag(Tag::public_key(recipient_pk))
                .tag(Tag::custom(
                    TagKind::SingleLetter(TAG_EVENT_REF),
                    [request_id],
                ))
                .sign_with_keys(&throwaway)
                .map_err(|e| Error::Nostr(format!("Gift wrap sign failed: {}", e)))?
        } else {
            // Plaintext response (node-to-node)
            EventBuilder::new(Kind::Custom(KIND_LEDGER_RESPONSE), &plaintext_content)
                .tag(Tag::custom(
                    TagKind::SingleLetter(TAG_EVENT_REF),
                    [request_id],
                ))
                .tag(Tag::custom(
                    TagKind::SingleLetter(TAG_LEDGER_REQ),
                    [ledger_id],
                ))
                .tag(Tag::custom(TagKind::custom("status"), [status]))
                .sign_with_keys(&self.keys)
                .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))?
        };

        let event_id = event.id.to_hex();

        // Send response to ALL relays (not just primary) so the requesting
        // client receives it regardless of which relay they're connected to.
        {
            let relays = self.client.relays().await;
            let urls: Vec<RelayUrl> = relays.keys().cloned().collect();
            tokio::time::timeout(
                Self::SEND_TIMEOUT,
                self.client.send_msg_to(urls, ClientMessage::event(event)),
            )
            .await
            .map_err(|_| Error::Nostr("send response timed out".to_string()))?
            .map_err(|e| Error::Nostr(format!("Failed to send response: {}", e)))?;
        }

        tracing::debug!(
            "Sent ledger response: request={}, action={}, status={}, event={}",
            &request_id[..16],
            action,
            status,
            &event_id[..16]
        );
        metrics::record_response_sent(action, success);

        Ok(event_id)
    }

    /// Publish a ledger dispute (invalid ledger detected)
    ///
    /// This is broadcast when a quorum member detects a non-conforming ledger.
    /// Other quorum members listening will receive this and can initiate recovery.
    /// Operator-side flow only — gated behind the `signer` feature.
    #[cfg(feature = "signer")]
    pub async fn publish_dispute(
        &self,
        ledger_id: &str,
        reason: &str,
        details: &str,
        last_valid_hash: [u8; 32],
        last_valid_sequence: u64,
        violation_sequence: Option<u64>,
        signer: &dyn deposits_signer_api::Signer,
    ) -> Result<String, Error> {
        let mut dispute = LedgerDispute {
            disputer_pubkey: hex::encode(signer.pubkey().serialize()),
            ledger_id: ledger_id.to_string(),
            reason: reason.to_string(),
            details: details.to_string(),
            last_valid_hash: hex::encode(last_valid_hash),
            last_valid_sequence,
            violation_sequence,
            signature: String::new(),
            event_id: String::new(),
            timestamp: 0,
        };
        let digest = dispute.signing_digest().map_err(Error::Nostr)?;
        let signature_bytes = signer
            .bip340_sign(
                &deposits_signer_api::SignContext::no_ledger(
                    deposits_signer_api::SigPurpose::Bip340Untagged,
                ),
                &digest,
            )
            .map_err(|e| Error::Nostr(format!("publish_dispute sign: {}", e)))?;
        dispute.signature = hex::encode(signature_bytes);

        let content = serde_json::to_string(&dispute)
            .map_err(|e| Error::Serialization(format!("Failed to serialize dispute: {}", e)))?;

        let event = EventBuilder::new(Kind::Custom(KIND_LEDGER_DISPUTE), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                [ledger_id],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ))
            .tag(Tag::custom(TagKind::custom("reason"), [reason]))
            .tag(Tag::custom(
                TagKind::custom("disputer"),
                [&dispute.disputer_pubkey],
            ))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))?;

        let event_id = event.id.to_hex();

        if self.outbox.kept() {
            self.send_lasting(event, (ledger_id.into(), 0)).await
        } else {
            self.send_event_confirmed(event).await
        }
        .map_err(|e| Error::Nostr(format!("Failed to send dispute: {}", e)))?;

        tracing::warn!(
            "Published ledger dispute: ledger={}, reason={}, event={}",
            ledger_id,
            reason,
            &event_id[..16]
        );

        Ok(event_id)
    }

    /// Subscribe to disputes for a specific ledger (for quorum members)
    pub async fn subscribe_to_disputes(&self, ledger_id: &str) -> Result<(), Error> {
        // Check if already subscribed to disputes for this ledger
        let sub_key = format!("disputes:{}", ledger_id);
        {
            let subs = self.active_subscriptions.read().unwrap();
            if subs.contains(&sub_key) {
                tracing::debug!("Already subscribed to disputes for ledger {}", ledger_id);
                return Ok(());
            }
        }

        // Include a 30-second lookback to catch any events sent before subscription was established
        let since = nostr_sdk::Timestamp::now() - 30;
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_DISPUTE))
            .custom_tag(TAG_LEDGER_REQ, [ledger_id])
            .since(since);

        self.client
            .subscribe(vec![filter], None)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to subscribe to disputes: {}", e)))?;

        // Mark as subscribed
        self.active_subscriptions.write().unwrap().insert(sub_key);

        tracing::debug!("Subscribed to disputes for ledger: {}", ledger_id);
        Ok(())
    }

    /// Subscribe to all disputes (for monitoring)
    pub async fn subscribe_to_all_disputes(&self) -> Result<(), Error> {
        // Check if already subscribed to all disputes
        let sub_key = "disputes:all".to_string();
        {
            let subs = self.active_subscriptions.read().unwrap();
            if subs.contains(&sub_key) {
                tracing::debug!("Already subscribed to all disputes");
                return Ok(());
            }
        }

        // Include a 30-second lookback to catch any events sent before subscription was established
        let since = nostr_sdk::Timestamp::now() - 30;
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_DISPUTE))
            .since(since);

        self.client
            .subscribe(vec![filter], None)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to subscribe to all disputes: {}", e)))?;

        // Mark as subscribed
        self.active_subscriptions.write().unwrap().insert(sub_key);

        tracing::debug!(
            "Subscribed to all ledger disputes (kind {})",
            KIND_LEDGER_DISPUTE
        );
        Ok(())
    }

    /// Subscribe to requests and disputes for multiple ledgers in a single batched call.
    ///
    /// This is more efficient than calling subscribe_to_requests + subscribe_to_disputes
    /// for each ledger individually, as it creates fewer subscription calls to the relay.
    pub async fn subscribe_to_ledgers_batch(&self, ledger_ids: &[String]) -> Result<(), Error> {
        if ledger_ids.is_empty() {
            return Ok(());
        }

        // Check which ledgers need new subscriptions (requests, disputes, and updates are per-ledger)
        let mut new_request_ledgers: Vec<&String> = Vec::new();
        let mut new_dispute_ledgers: Vec<&String> = Vec::new();
        let mut new_update_ledgers: Vec<&String> = Vec::new();
        {
            let subs = self.active_subscriptions.read().unwrap();
            for lid in ledger_ids {
                let prefix = &lid[..16.min(lid.len())];
                let req_key = format!("requests:{}", prefix);
                let dis_key = format!("disputes:{}", lid);
                let upd_key = format!("updates:{}", prefix);
                if !subs.contains(&req_key) {
                    new_request_ledgers.push(lid);
                }
                if !subs.contains(&dis_key) {
                    new_dispute_ledgers.push(lid);
                }
                if !subs.contains(&upd_key) {
                    new_update_ledgers.push(lid);
                }
            }
        }

        if new_request_ledgers.is_empty()
            && new_dispute_ledgers.is_empty()
            && new_update_ledgers.is_empty()
        {
            tracing::debug!("All {} ledgers already subscribed", ledger_ids.len());
            return Ok(());
        }

        // Build filters for new subscriptions
        // Short lookback to minimize historical dump on reconnect (reduces EAGAIN disconnects)
        let since = nostr_sdk::Timestamp::now() - 5;
        let mut filters = Vec::new();

        // Per-ledger request filters with #l tag for relay-side filtering
        for lid in &new_request_ledgers {
            filters.push(
                Filter::new()
                    .kind(Kind::Custom(KIND_LEDGER_REQUEST))
                    .custom_tag(TAG_LEDGER_REQ, [lid.as_str()])
                    .since(since),
            );
        }

        // Per-ledger dispute filters (relay filters by tag)
        for lid in &new_dispute_ledgers {
            filters.push(
                Filter::new()
                    .kind(Kind::Custom(KIND_LEDGER_DISPUTE))
                    .custom_tag(TAG_LEDGER_REQ, [lid.as_str()])
                    .since(since),
            );
        }

        // Per-ledger update filters with #d tag (for validating joined ledgers)
        for lid in &new_update_ledgers {
            filters.push(
                Filter::new()
                    .kind(Kind::Custom(KIND_LEDGER_UPDATE))
                    .custom_tag(TAG_LEDGER_ID, [ledger_tag(lid)])
                    .since(since),
            );
        }

        // Only subscribe if we have filters to add
        if filters.is_empty() {
            return Ok(());
        }

        let filter_count = filters.len();

        // Subscribe with all filters in one call
        self.client
            .subscribe(filters, None)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to batch subscribe: {}", e)))?;

        // Mark all as subscribed
        {
            let mut subs = self.active_subscriptions.write().unwrap();
            for lid in &new_request_ledgers {
                subs.insert(format!("requests:{}", &lid[..16.min(lid.len())]));
            }
            for lid in &new_dispute_ledgers {
                subs.insert(format!("disputes:{}", lid));
            }
            for lid in &new_update_ledgers {
                subs.insert(format!("updates:{}", &lid[..16.min(lid.len())]));
            }
        }

        tracing::info!(
            "Batch subscribed: {} request + {} dispute + {} update filters ({} total)",
            new_request_ledgers.len(),
            new_dispute_ledgers.len(),
            new_update_ledgers.len(),
            filter_count
        );
        Ok(())
    }

    /// Publish a recovery agreement (quorum member agreeing to recover)
    pub async fn publish_recovery_agreement(
        &self,
        ledger_id: &str,
        dispute_event_id: &str,
        last_valid_sequence: u64,
        last_valid_hash: [u8; 32],
        keypair: &bitcoin::secp256k1::Keypair,
    ) -> Result<String, Error> {
        use bitcoin::hashes::{sha256, Hash};
        use bitcoin::secp256k1::{Message, Secp256k1};

        // Build the message to sign
        let mut preimage = Vec::new();
        preimage.extend_from_slice(ledger_id.as_bytes());
        preimage.extend_from_slice(dispute_event_id.as_bytes());
        preimage.extend_from_slice(&last_valid_sequence.to_le_bytes());
        preimage.extend_from_slice(&last_valid_hash);

        let sighash = sha256::Hash::hash(&preimage);
        let secp = Secp256k1::new();
        let msg = Message::from_digest(sighash.to_byte_array());
        let signature = secp.sign_schnorr(&msg, keypair);

        let member_pubkey = hex::encode(keypair.public_key().serialize());

        let agreement = RecoveryAgreement {
            member_pubkey: member_pubkey.clone(),
            ledger_id: ledger_id.to_string(),
            dispute_event_id: dispute_event_id.to_string(),
            last_valid_sequence,
            last_valid_hash: hex::encode(last_valid_hash),
            signature: hex::encode(signature.serialize()),
            event_id: String::new(),
            timestamp: 0,
        };

        let content = serde_json::to_string(&agreement)
            .map_err(|e| Error::Serialization(format!("Failed to serialize agreement: {}", e)))?;

        let event = EventBuilder::new(Kind::Custom(KIND_RECOVERY_AGREE), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                [ledger_id],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_EVENT_REF),
                [dispute_event_id],
            ))
            .tag(Tag::custom(TagKind::custom("member"), [&member_pubkey]))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))?;

        let event_id = event.id.to_hex();

        if self.outbox.kept() {
            self.send_lasting(event, (ledger_id.into(), 0)).await
        } else {
            self.send_event_confirmed(event).await
        }
        .map_err(|e| Error::Nostr(format!("Failed to send agreement: {}", e)))?;

        tracing::info!(
            "Published recovery agreement: ledger={}, dispute={}, event={}",
            &ledger_id[..16.min(ledger_id.len())],
            &dispute_event_id[..16],
            &event_id[..16]
        );

        Ok(event_id)
    }

    /// Fetch recovery agreements for a specific dispute
    pub async fn fetch_recovery_agreements(
        &self,
        dispute_event_id: &str,
    ) -> Result<Vec<RecoveryAgreement>, Error> {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_RECOVERY_AGREE))
            .custom_tag(TAG_EVENT_REF, [dispute_event_id]);

        let events = self
            .client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(10)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch agreements: {}", e)))?;

        let mut agreements = Vec::new();
        for event in events.iter() {
            if let Ok(mut agreement) = serde_json::from_str::<RecoveryAgreement>(&event.content) {
                agreement.event_id = event.id.to_hex();
                agreement.timestamp = event.created_at.as_u64();
                agreements.push(agreement);
            }
        }

        Ok(agreements)
    }

    /// Publish a custody-lottery preimage reveal.
    ///
    /// Called by each disputant during the reveal phase after the
    /// confiscation TX has confirmed on-chain. Other disputants fetch
    /// these events to compute the lottery winner.
    ///
    /// The signature binds `(ledger_id, preimage)` to the revealing
    /// disputant's identity, preventing a third party from re-publishing
    /// the same preimage under a different `member_pubkey`.
    pub async fn publish_custody_lottery_reveal(
        &self,
        ledger_id: &str,
        preimage: &[u8],
        keypair: &bitcoin::secp256k1::Keypair,
    ) -> Result<String, Error> {
        use bitcoin::secp256k1::{Message, Secp256k1};

        let msg = Message::from_digest(custody_lottery_reveal_digest(ledger_id, preimage));
        let signature = Secp256k1::new().sign_schnorr(&msg, keypair);
        let member_pubkey = hex::encode(keypair.public_key().serialize());
        self.publish_signed_custody_lottery_reveal(
            ledger_id,
            preimage,
            &member_pubkey,
            &signature.serialize(),
        )
        .await
    }

    /// Publish a custody-lottery reveal already signed (over
    /// [`custody_lottery_reveal_digest`]) by `member_pubkey_hex` (compressed,
    /// hex): the daemon's path, whose operator key lives in the signer.
    ///
    /// Tagged both ways the reveal is looked up: `d` = the 16-hex ledger tag
    /// (this crate's convention) and `l` = the full ledger id (cl-deposits',
    /// whose reveals carry only `l`), plus `member`.
    pub async fn publish_signed_custody_lottery_reveal(
        &self,
        ledger_id: &str,
        preimage: &[u8],
        member_pubkey_hex: &str,
        signature: &[u8; 64],
    ) -> Result<String, Error> {
        let reveal = CustodyLotteryReveal {
            member_pubkey: member_pubkey_hex.to_string(),
            ledger_id: ledger_id.to_string(),
            preimage_hex: hex::encode(preimage),
            signature: hex::encode(signature),
            event_id: String::new(),
            timestamp: 0,
            author: String::new(),
        };

        let content = serde_json::to_string(&reveal)
            .map_err(|e| Error::Serialization(format!("Failed to serialize reveal: {}", e)))?;

        let builder = custody_lottery_reveal_builder(ledger_id, member_pubkey_hex, &content);
        // Authored by the member's operator key (DEP-06 §Phase 3), as cl-deposits publishes it: a
        // reader asks for each disputant's reveal by that key, and one under our messaging key is
        // found by nobody's name, so a stranger's crowded second hid it.
        let ours = hex::decode(member_pubkey_hex)
            .ok()
            .filter(|b| b.len() == 33)
            .is_some_and(|b| self.operator_author_pubkey().is_ok_and(|o| o.to_bytes()[..] == b[1..]));
        let event = if ours {
            self.sign_as_operator(builder).await?
        } else {
            builder
                .sign_with_keys(&self.keys)
                .map_err(|e| Error::Nostr(format!("Failed to sign reveal event: {}", e)))?
        };

        let event_id = event.id.to_hex();

        self.send_lasting(event, (ledger_id.into(), 0))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send reveal: {}", e)))?;

        tracing::info!(
            "Published custody-lottery reveal: ledger={}, member={}, event={}, preimage_len={}",
            &ledger_id[..16.min(ledger_id.len())],
            &member_pubkey_hex[..16.min(member_pubkey_hex.len())],
            &event_id[..16],
            preimage.len()
        );

        Ok(event_id)
    }

    /// Fetch all custody-lottery reveals for a given ledger: those tagged
    /// `d` with the ledger tag and those tagged `l` with the full id
    /// (cl-deposits), de-duplicated by event.
    ///
    /// The caller is expected to filter by the disputant set (membership
    /// in the original dispute) and verify each reveal's signature
    /// against its `member_pubkey`, or match each preimage to a
    /// participant's commitment hash, before passing the preimages to
    /// `LotteryOutput::calculate_winner`.
    pub async fn fetch_custody_lottery_reveals(
        &self,
        ledger_id: &str,
    ) -> Result<Vec<CustodyLotteryReveal>, Error> {
        Ok(self.read_custody_lottery_reveals(ledger_id, &[]).await.reveals)
    }

    /// The reveals of `ledger_id` (DEP-06 §Phase 3: a reveal is authored by its member's operator
    /// key). Each of `authors` (the disputants) is read by name, and by the delegate key its own
    /// operator-signed advertisements name (Kind 39100 `delegate_pubkey`), under which
    /// deposits-rust published reveals before they were authored by the operator key: that read
    /// decides, a stranger's crowded second neither holds it nor hides from it. Everyone's under
    /// the tag is read too, best effort: it can only add a reveal, and is whole or not
    /// (`everyone_whole`).
    pub async fn read_custody_lottery_reveals(
        &self,
        ledger_id: &str,
        authors: &[nostr_sdk::PublicKey],
    ) -> RevealRead {
        let kind = Kind::Custom(KIND_CUSTODY_LOTTERY_REVEAL);
        let mut out = RevealRead::default();
        let mut delegates: Vec<(nostr_sdk::PublicKey, nostr_sdk::PublicKey)> = Vec::new();
        // Each disputant's advertisements by themselves, each with its own bound: read together, a
        // co-disputant's thousand newer ads pushed another's older one, naming its delegate, past
        // the bound (the reviewer, 5f9e6a6). One's own heap buries only one's own.
        let mut ads_failed: Vec<nostr_sdk::PublicKey> = Vec::new();
        for a in authors {
            let ads = Filter::new().kind(Kind::Custom(KIND_LEDGER_ADVERTISE)).author(*a);
            match read_whole(&self.client, &ads, ADS_PER_DISPUTANT, 16 << 20).await {
                Ok(read) => {
                    for e in read.events.into_iter().filter(|e| e.pubkey == *a) {
                        // Only its `delegate_pubkey` (33-byte hex), whatever else the ad holds.
                        let ad = serde_json::from_str::<serde_json::Value>(&e.content).ok();
                        let d = (ad.as_ref().and_then(|a| a.get("delegate_pubkey")))
                            .and_then(|d| d.as_str())
                            .and_then(|d| hex::decode(d).ok())
                            .filter(|b| b.len() == 33)
                            .and_then(|b| nostr_sdk::PublicKey::from_slice(&b[1..]).ok());
                        if let Some(d) = d.filter(|d| !delegates.contains(&(*a, *d))) {
                            delegates.push((*a, d));
                        }
                    }
                    // more than its bound: its own loss
                }
                Err(e) => {
                    ads_failed.push(*a);
                    tracing::warn!("advertisements of disputant {a} unread: {e}");
                }
            }
        }
        for a in authors {
            let mut names = vec![*a];
            names.extend(delegates.iter().filter(|(o, _)| o == a).map(|(_, d)| *d));
            let (reveals, cut) = self.read_custody_lottery_reveals_by(ledger_id, &names).await;
            // An unread advertisement may name a delegate this read missed.
            if cut || ads_failed.contains(a) {
                out.unheard.push(*a);
            }
            out.reveals.extend(reveals);
        }
        let filters = vec![
            Filter::new()
                .kind(kind)
                .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)])
                .limit(500),
            Filter::new().kind(kind).custom_tag(TAG_LEDGER_REQ, [ledger_id]).limit(500),
        ];
        let (wide, finished) =
            fetch_best_effort(&self.client, filters, std::time::Duration::from_secs(10), 3).await;
        out.everyone_whole = finished;
        let held: std::collections::HashSet<String> =
            out.reveals.iter().map(|r| r.event_id.clone()).collect();
        let more = Self::reveals_of(ledger_id, &wide);
        out.reveals.extend(more.into_iter().filter(|r| !held.contains(&r.event_id)));
        out
    }

    /// The reveals of `ledger_id` under each of `names`, by `d` and by `l`; second: whether one of
    /// those reads failed (cut, or no relay answered). One that reached its cap is not "failed".
    pub async fn read_custody_lottery_reveals_by(
        &self,
        ledger_id: &str,
        names: &[nostr_sdk::PublicKey],
    ) -> (Vec<CustodyLotteryReveal>, bool) {
        let kind = Kind::Custom(KIND_CUSTODY_LOTTERY_REVEAL);
        let (mut events, mut cut) = (Vec::new(), false);
        for a in names {
            for f in [
                Filter::new().kind(kind).author(*a).custom_tag(TAG_LEDGER_REQ, [ledger_id]),
                Filter::new().kind(kind).author(*a).custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)]),
            ] {
                match read_whole(&self.client, &f, ANSWERS_PER_MEMBER, ANSWER_BYTES_PER_MEMBER).await
                {
                    Ok(read) => events.extend(read.events),
                    Err(e) => {
                        cut = true;
                        tracing::warn!("reveals of {} by {a}: {e}", &ledger_id[..16.min(ledger_id.len())]);
                    }
                }
            }
        }
        (Self::reveals_of(ledger_id, &events), cut)
    }

    fn reveals_of(ledger_id: &str, events: &[Event]) -> Vec<CustodyLotteryReveal> {
        let mut seen = std::collections::HashSet::new();
        let mut reveals = Vec::new();
        for event in events.iter().filter(|e| seen.insert(e.id)) {
            if let Ok(mut reveal) = serde_json::from_str::<CustodyLotteryReveal>(&event.content) {
                if reveal.ledger_id != ledger_id {
                    continue;
                }
                reveal.event_id = event.id.to_hex();
                reveal.timestamp = event.created_at.as_u64();
                reveal.author = event.pubkey.to_hex();
                reveals.push(reveal);
            }
        }
        reveals
    }

    /// The signed rotations published for `ledger_id` (Kind 9107, DEP-03
    /// §"Rotation ordering"), as transaction hex, by anyone.
    pub async fn fetch_rotation_txs(&self, ledger_id: &str) -> Result<Vec<String>, Error> {
        let filters = vec![
            Filter::new()
                .kind(Kind::Custom(KIND_ROTATION_TX))
                .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)]),
            Filter::new()
                .kind(Kind::Custom(KIND_ROTATION_TX))
                .custom_tag(TAG_LEDGER_REQ, [ledger_id]),
        ];
        // Best effort (the gate's row): a rotation missed is a candidate not tried this pass.
        let filters = filters.into_iter().map(|f| f.limit(500)).collect();
        let (events, finished) =
            fetch_best_effort(&self.client, filters, std::time::Duration::from_secs(10), 3).await;
        if !finished {
            tracing::warn!("rotations of {}: read short", &ledger_id[..16.min(ledger_id.len())]);
        }
        let events: Result<Vec<Event>, Error> = Ok(events);
        let events = events
            .map_err(|e| Error::Nostr(format!("Failed to fetch rotations: {}", e)))?;
        Ok(events
            .iter()
            .filter_map(|e| serde_json::from_str::<serde_json::Value>(&e.content).ok())
            .filter(|v| v.get("ledger_id").and_then(|l| l.as_str()) == Some(ledger_id))
            .filter_map(|v| v.get("tx").and_then(|t| t.as_str()).map(str::to_string))
            .collect())
    }

    /// Publish a ledger advertisement
    ///
    /// Uses NIP-33 parameterized replaceable events, so only the latest
    /// advertisement per ledger_id is retained by relays.
    /// Set the daemon's delegate Nostr pubkey. Once set, every
    /// subsequently-published Kind 39100 advertisement carries this
    /// pubkey in `LedgerAdvertisement.delegate_pubkey`. Wallets that
    /// follow the delegation address messages here while still
    /// trusting the operator's pubkey as the protocol-level identity.
    ///
    /// Idempotent. The same delegate pubkey is expected for the
    /// daemon's lifetime (it's persisted under `<data-dir>/delegate_secret`).
    pub fn set_delegate_pubkey(&self, pk: PublicKey) {
        if let Ok(mut guard) = self.delegate_pubkey.lock() {
            *guard = Some(pk);
        }
    }

    /// Read the daemon's delegate Nostr pubkey, if one has been set.
    /// Callers that need it for relay filters (authors=[delegate]) get
    /// it from here rather than threading the pubkey through every
    /// constructor.
    pub fn delegate_pubkey(&self) -> Option<PublicKey> {
        self.delegate_pubkey.lock().ok().and_then(|g| *g)
    }

    /// Set the operator's protocol-level pubkey. Used for advertisement
    /// signing (which stays operator-authored) and for the fallback
    /// NIP-04 decrypt path (operator-encrypted DMs from wallets that
    /// don't read advertisement.delegate_pubkey).
    pub fn set_operator_pubkey(&self, pk: bitcoin::secp256k1::PublicKey) {
        let xonly = pk.x_only_public_key().0;
        if let Ok(nostr_pk) = nostr_sdk::PublicKey::from_slice(&xonly.serialize()) {
            if let Ok(mut guard) = self.operator_pubkey.lock() {
                *guard = Some(nostr_pk);
            }
        }
    }

    /// Set the daemon's `Signer` so the transport can request operator-key
    /// signs/ECDH for the call sites that need them — Kind 39100
    /// advertisements (`bip340_sign` on the event id) and the fallback
    /// NIP-04 decrypt path (`nip04_shared_key`). Gated behind the
    /// `signer` feature; wallet-only consumers don't pull this in.
    #[cfg(feature = "signer")]
    pub fn set_signer(&self, signer: std::sync::Arc<dyn deposits_signer_api::Signer>) {
        let (keys, by) = (self.keys.clone(), signer.clone());
        let redate: outbox::Redate = std::sync::Arc::new(move |e: &Event| {
            dated_anew(e, &keys, |b| sign_with(&*by, b).ok())
        });
        self.outbox.redate_with(redate.clone());
        self.slow_outbox.redate_with(redate);
        if let Ok(mut guard) = self.signer.lock() {
            *guard = Some(signer);
        }
    }

    /// NIP-04 decrypt with delegate-first / operator-fallback semantics.
    ///
    /// The daemon's `self.keys` holds the delegate secret; most wallets
    /// (delegation-aware) encrypt to delegate, and this path returns
    /// after one synchronous in-process decrypt — fast.
    ///
    /// Wallets that pre-date the delegation still encrypt to the
    /// operator pubkey. Their messages fail the in-process decrypt;
    /// we then ask the configured `Signer` for the NIP-04 raw-X shared
    /// key against the operator key (one wire round-trip if RemoteSigner
    /// is in use), do the AES-CBC decrypt locally, and return the result.
    ///
    /// Either branch returning `Ok` succeeded; only when both fail do
    /// we surface the error. The error message is intentionally
    /// the operator-side one (more useful for diagnosis since the
    /// delegate-side failure on a legacy wallet is expected).
    fn nip04_decrypt_with_fallback(
        &self,
        sender: &nostr_sdk::PublicKey,
        ciphertext: &str,
    ) -> Result<String, Error> {
        // 1. Try delegate (in-process, fast).
        if let Ok(plaintext) = nip04::decrypt(self.keys.secret_key(), sender, ciphertext) {
            return Ok(plaintext);
        }

        // 2. Fall back to operator key via the Signer. Only available
        //    when the `signer` feature is enabled; wallet-only builds
        //    don't have an operator key to fall back to in the first
        //    place, so the delegate path is the only one.
        #[cfg(feature = "signer")]
        {
            let signer = match self.signer.lock().ok().and_then(|g| g.clone()) {
                Some(s) => s,
                None => {
                    return Err(Error::Nostr(
                        "NIP-04 decrypt failed (delegate) and no Signer configured for operator-key fallback"
                            .to_string(),
                    ));
                }
            };

            // Convert the nostr_sdk PublicKey (xonly) into a
            // bitcoin::secp256k1::PublicKey for the signer call. NIP-04 sender
            // is xonly; we lift it to compressed (with even-Y) since
            // shared_secret_point operates on full points and the convention
            // (matching nostr/util::generate_shared_key) is even-Y normalization.
            let sender_bytes = sender.to_bytes();
            let mut compressed = [0u8; 33];
            compressed[0] = 0x02; // even Y
            compressed[1..].copy_from_slice(&sender_bytes);
            let sender_full = bitcoin::secp256k1::PublicKey::from_slice(&compressed)
                .map_err(|e| Error::Nostr(format!("NIP-04 fallback: lift sender pubkey: {}", e)))?;

            let shared_key = signer
                .nip04_shared_key(&sender_full)
                .map_err(|e| Error::Nostr(format!("NIP-04 fallback ECDH via signer: {}", e)))?;

            // AES-256-CBC decrypt with the shared key. Mirrors what
            // nostr/nips/nip04.rs::decrypt_to_bytes does after
            // `util::generate_shared_key`.
            nip04_decrypt_with_shared_key(&shared_key, ciphertext)
                .map_err(|e| Error::Nostr(format!("NIP-04 fallback AES-CBC: {}", e)))
        }

        #[cfg(not(feature = "signer"))]
        Err(Error::Nostr(
            "NIP-04 decrypt failed (delegate) and `signer` feature \
             is not enabled — wallet-only builds can't fall back to \
             operator-key decryption"
                .to_string(),
        ))
    }

    /// Queries the relay for existing advertisement timestamp to ensure
    /// the new event has a strictly greater timestamp.
    pub async fn publish_ledger_advertisement(
        &self,
        ad: &LedgerAdvertisement,
    ) -> Result<String, Error> {
        // Stamp the daemon's delegate pubkey into the ad if we know it.
        // Caller may have already set it; otherwise fill from our cached
        // value. Either way the on-wire ad carries delegate_pubkey for
        // wallets following the delegation pattern.
        let mut ad = ad.clone();
        if ad.delegate_pubkey.is_empty() {
            if let Ok(guard) = self.delegate_pubkey.lock() {
                if let Some(pk) = guard.as_ref() {
                    ad.delegate_pubkey = hex::encode(pk.serialize());
                }
            }
        }
        let ad = &ad;
        // Cache locally so we don't need relay round-trips to read our own ads
        self.ad_cache
            .write()
            .unwrap()
            .insert(ad.ledger_id.clone(), ad.clone());

        let content = serde_json::to_string(ad).map_err(|e| {
            Error::Serialization(format!("Failed to serialize advertisement: {}", e))
        })?;

        // Query relay for existing advertisement's timestamp
        let existing_timestamp = self
            .get_advertisement_timestamp(&ad.ledger_id)
            .await
            .unwrap_or(0);

        // Ensure new timestamp is strictly greater than existing
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let timestamp = std::cmp::max(now, existing_timestamp + 1);

        // Update the static counter too for same-process rapid updates
        LAST_AD_TIMESTAMP.fetch_max(timestamp, Ordering::SeqCst);

        let builder = EventBuilder::new(Kind::Custom(KIND_LEDGER_ADVERTISE), &content)
            .custom_created_at(Timestamp::from(timestamp))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                [ad.ledger_id.as_str()],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_SEQUENCE),
                [ad.network.as_str()],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::O)),
                [ad.operator_pubkey.as_str()],
            ));

        // Sign Kind 39100 advertisements with the operator key (via Signer)
        // when one is configured. Wallets pin the *operator* pubkey from
        // their bech32 ledger id and verify the ad's signature against it
        // — when self.keys is the delegate (post-cutover) we'd produce ads
        // they reject, so we go back through the signer for this one.
        // Falls back to self.keys-signing when no signer is wired (test
        // builds, legacy single-key deployments, or builds without the
        // `signer` feature). The Signer-using branch is gated behind the
        // feature so wallet-only consumers don't pull deposits-signer-api.
        #[cfg(feature = "signer")]
        let event = if let Some(signer) = self.signer.lock().ok().and_then(|g| g.clone()) {
            // Operator xonly → nostr_sdk::PublicKey (same 32-byte encoding).
            let xonly_secp = signer.xonly_pubkey();
            let xonly_bytes = xonly_secp.serialize();
            let operator_xonly = nostr_sdk::PublicKey::from_slice(&xonly_bytes)
                .map_err(|e| Error::Nostr(format!("operator xonly → nostr pubkey: {}", e)))?;

            let unsigned = builder.build(operator_xonly);
            let id = unsigned.id.ok_or_else(|| {
                Error::Nostr("UnsignedEvent::build did not populate id".to_string())
            })?;
            let id_bytes: [u8; 32] = id.to_bytes();

            let ctx = deposits_signer_api::SignContext::no_ledger(
                deposits_signer_api::SigPurpose::NostrEvent,
            );
            let sig_bytes = signer.bip340_sign(&ctx, &id_bytes).map_err(|e| {
                Error::Nostr(format!("signer bip340_sign for advertisement: {}", e))
            })?;
            let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(&sig_bytes)
                .map_err(|e| Error::Nostr(format!("parse advertisement schnorr sig: {}", e)))?;
            unsigned
                .add_signature(sig)
                .map_err(|e| Error::Nostr(format!("attach signature to advertisement: {}", e)))?
        } else {
            builder
                .sign_with_keys(&self.keys)
                .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))?
        };
        #[cfg(not(feature = "signer"))]
        let event = builder
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))?;

        let event_id = event.id.to_hex();

        // Send the event and give the relay time to process it before the
        // connection drops.  nostr-sdk's send_event is fire-and-forget at the
        // WebSocket level, so a short-lived CLI process may disconnect before
        // strfry flushes the write.  The brief sleep is a pragmatic workaround.
        self.send_event_with_timeout(event.clone())
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send advertisement: {}", e)))?;
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;

        // Enqueue mirror to durable relay (advertisements are NIP-33 replaceable, belong there)
        if let Some(ref tx) = self.mirror_tx {
            let _ = tx.send(event);
        }

        tracing::info!(
            "Published ledger advertisement: ledger={}, event={}",
            &ad.ledger_id[..16.min(ad.ledger_id.len())],
            &event_id[..16]
        );

        Ok(event_id)
    }

    /// The pubkey that authors Kind-39100 ads (and their retractions): the
    /// operator key via the signer when wired, else `self.keys`. Must match the
    /// ad's author so a NIP-09 deletion is honored.
    fn operator_author_pubkey(&self) -> Result<nostr_sdk::PublicKey, Error> {
        #[cfg(feature = "signer")]
        {
            if let Some(signer) = self.signer.lock().ok().and_then(|g| g.clone()) {
                let xonly_bytes = signer.xonly_pubkey().serialize();
                return nostr_sdk::PublicKey::from_slice(&xonly_bytes)
                    .map_err(|e| Error::Nostr(format!("operator xonly → nostr pubkey: {}", e)));
            }
        }
        Ok(self.keys.public_key())
    }

    /// Build + sign an event as the operator: with the signer when one is wired (the daemon sets
    /// one at init). Without one, with `self.keys` ONLY while no operator key is set, or the one set
    /// is `self.keys`'s (a wallet, a tool, a test transport: its own key is the operator's);
    /// an operator set to another key and no signer is an error, never an event under the wrong
    /// key (finding 110). Same path `publish_ledger_advertisement` uses, factored so ad retractions
    /// are authored by the identical key. Test: `sign_as_operator_tests`.
    async fn sign_as_operator(&self, builder: EventBuilder) -> Result<Event, Error> {
        #[cfg(feature = "signer")]
        {
            if let Some(signer) = self.signer.lock().ok().and_then(|g| g.clone()) {
                return sign_with(&*signer, builder);
            }
        }
        // No signer: only if our own key is the operator's (a wallet, a tool, a test transport).
        // A daemon whose operator is another key and signs under its messaging key publishes,
        // say, a reveal nobody finds by the operator's name (finding 110): an error, not that.
        if let Some(op) = *self.operator_pubkey.lock().unwrap() {
            if op != self.keys.public_key() {
                return Err(Error::Nostr(
                    "no operator signer: refusing to sign as the operator with another key".into(),
                ));
            }
        }
        builder
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign event: {}", e)))
    }

    /// Retract a previously-published Kind-39100 ledger advertisement.
    ///
    /// Publishes a NIP-09 deletion (kind 5), signed by the same operator key
    /// that authored the ad, carrying BOTH:
    ///   * `e` tags — the concrete event id(s) of the live ad on the relay,
    ///     looked up by the ledger_id `d` tag. This is the original NIP-09 form
    ///     and the one relays act on most reliably (strfry keys deletion on the
    ///     `e` tag; the addressable `a` coordinate alone is not always honored).
    ///   * an `a` tag — the addressable coordinate `39100:<pubkey>:<ledger_id>`,
    ///     for relays that prefer it and to cover any future republish.
    ///
    /// Best-effort by Nostr's nature: relays SHOULD drop the ad, but aren't
    /// required to. Also clears the local ad cache. The returned log includes
    /// the count of matched `e` ids — `0` means no live ad authored by our key
    /// was found on the relay (already gone, or signed by a different key).
    pub async fn delete_ledger_advertisement(&self, ledger_id: &str) -> Result<Retraction, Error> {
        let author = self.operator_author_pubkey()?;
        let coordinate = format!(
            "{}:{}:{}",
            KIND_LEDGER_ADVERTISE,
            author.to_hex(),
            ledger_id
        );

        // Drop the local cache first so a concurrent read can't re-cache it.
        if let Ok(mut cache) = self.ad_cache.write() {
            cache.remove(ledger_id);
        }

        // Look up the concrete ad event id(s) on the relay (by the ledger_id `d`
        // tag) so the deletion can reference them with `e` tags. Only ids
        // authored by our own key are deletable by us.
        let mut tags: Vec<Tag> = Vec::new();
        let mut matched = 0usize;
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_ADVERTISE))
            .custom_tag(TAG_LEDGER_ID, [ledger_id]);
        if let Ok(events) = self
            .client
            .fetch_events(vec![filter.clone()], Some(std::time::Duration::from_secs(5)))
            .await
        {
            for ev in events.iter().filter(|e| e.pubkey == author) {
                tags.push(Tag::custom(
                    TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::E)),
                    [ev.id.to_hex()],
                ));
                matched += 1;
            }
        }
        // Addressable coordinate + kind, regardless of whether we found a live
        // event on this relay.
        tags.push(Tag::custom(
            TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::A)),
            [coordinate.as_str()],
        ));
        tags.push(Tag::custom(
            TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::K)),
            [KIND_LEDGER_ADVERTISE.to_string().as_str()],
        ));

        let mut builder = EventBuilder::new(Kind::Custom(5), "retracted");
        for t in tags {
            builder = builder.tag(t);
        }

        let event = self.sign_as_operator(builder).await?;
        let event_id = event.id.to_hex();
        // Each relay's own word: one that refuses the deletion still serves the advert, and whoever
        // asked must not be told it is gone (a relay that takes no deletion of anything else, as
        // cl-deposits' devnet relay, 2026-12-23).
        // The durable relays too: adverts are copied there, and one that refuses keeps serving.
        let mut targets = Vec::new();
        for client in std::iter::once(&self.client).chain(self.slow_client.as_ref()) {
            for (url, relay) in client.relays().await {
                if !targets.iter().any(|(u, _): &(String, _)| *u == url.to_string()) {
                    targets.push((url.to_string(), relay));
                }
            }
        }
        let mut relays = Vec::new();
        for (url, relay) in &targets {
            let took = tokio::time::timeout(Self::SEND_TIMEOUT, relay.send_event(event.clone())).await;
            relays.push(RelayRetraction {
                relay: url.clone(),
                taken: match took {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => Err("no answer".to_string()),
                },
                served: None,
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        // And what each serves now: a relay may take a deletion and keep the event (NIP-09 asks, no
        // more). Each relay is asked itself and must finish its answer (EOSE): the pool's own
        // fetch says Ok with whatever came, and a relay that never finished would pass for one
        // that holds nothing (review 2026-12-23).
        for ((_, relay), word) in targets.iter().zip(relays.iter_mut()) {
            let read = relay
                .fetch_events(vec![filter.clone()], std::time::Duration::from_secs(5), nostr_sdk::FilterOptions::ExitOnEOSE)
                .await;
            word.served = read.ok().map(|evs| evs.iter().any(|e| e.pubkey == author));
        }
        tracing::info!(
            "Retracted ledger advertisement: ledger={}, deletion={}, e-tags={}",
            &ledger_id[..16.min(ledger_id.len())],
            &event_id[..16],
            matched
        );
        Ok(Retraction { deletion_event: event_id, relays })
    }

    /// Publish a price oracle event (BTC/USD rate).
    ///
    /// `block_height` is the operator's current chain tip; clients
    /// piggyback on the price feed to learn the tip without polling
    /// another source. `0` means "unknown" — wallets ignore the
    /// height in that case.
    /// DEP-06 §Spend challenge: publish a challenge (Kind 9111) or an answer (Kind 9112) of a
    /// spend of `ledger_id`'s vault, tagged with that ledger. Signed by the operator key, which
    /// is what a quorum member's answer is kept by ([`Self::fetch_challenge_answers`]).
    pub async fn publish_spend_challenge_event(
        &self,
        kind: u16,
        ledger_id: &str,
        txid_hex: &str,
        anchor_hex: &str,
        updates_b64: &[String],
    ) -> Result<String, Error> {
        let mut content = serde_json::json!({
            "challenged_ledger_id": ledger_id,
            "txid": txid_hex,
            "anchor": anchor_hex,
        });
        if kind == KIND_SPEND_CHALLENGE {
            content["update"] = serde_json::json!(updates_b64.first().cloned().unwrap_or_default());
        } else {
            content["updates"] = serde_json::json!(updates_b64);
        }
        let builder = EventBuilder::new(Kind::Custom(kind), content.to_string())
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                [ledger_tag(ledger_id)],
            ));
        let builder = if kind == KIND_CHALLENGE_ANSWER {
            builder.tag(Tag::custom(TagKind::SingleLetter(TAG_SPEND), [txid_hex]))
        } else {
            builder
        };
        let event = self.sign_as_operator(builder).await?;
        let event_id = event.id.to_hex();
        self.send_lasting(event, (ledger_id.into(), 0))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to publish challenge event: {}", e)))?;
        Ok(event_id)
    }

    /// DEP-03 §Arm manifests: a Challenge Answer (Kind 9112) carrying the arm set (`round`, `arms`
    /// [{armer, seq, digest}]) the spend `txid_hex` was built from, and no updates. Signed by the
    /// operator key, as every answer.
    pub async fn arm_manifest_event(
        &self,
        ledger_id: &str,
        txid_hex: &str,
        anchor_hex: &str,
        round: u32,
        arms: &[serde_json::Value],
    ) -> Result<Event, Error> {
        let content = serde_json::json!({
            "challenged_ledger_id": ledger_id,
            "txid": txid_hex,
            "anchor": anchor_hex,
            "updates": [],
            "round": round,
            "arms": arms,
        });
        let builder = EventBuilder::new(Kind::Custom(KIND_CHALLENGE_ANSWER), content.to_string())
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                [ledger_tag(ledger_id)],
            ))
            .tag(Tag::custom(TagKind::SingleLetter(TAG_SPEND), [txid_hex]));
        self.sign_as_operator(builder).await
    }

    /// Send an event of `ledger_id` we built before, as it is: to the relays `to` (all, if none is
    /// given) for which it does not wait already. To how many it went.
    pub async fn send_kept_event(
        &self,
        ledger_id: &str,
        event: Event,
        to: Option<&std::collections::HashSet<String>>,
    ) -> Result<usize, Error> {
        let wanted = |u: &str| to.is_none_or(|to| to.contains(u));
        self.send_lasting_to(event, (ledger_id.into(), 0), wanted).await
    }

    /// DEP-06 §Spend challenge: the challenges (Kind 9111) published since `since` for spends of
    /// `ledger_id`'s vault, as their JSON contents, and whether that is all of them. Anyone may
    /// challenge, so nobody is asked for by name: what a stranger heaps on top is read through. A
    /// signer that misses the challenge does not answer it, and is accused when it lapses.
    pub async fn fetch_spend_challenges(
        &self,
        ledger_id: &str,
        since: Option<u64>,
    ) -> Result<(Vec<serde_json::Value>, bool), Error> {
        let mut filter = Filter::new()
            .kind(Kind::Custom(KIND_SPEND_CHALLENGE))
            .custom_tag(TAG_LEDGER_REQ, [ledger_id]);
        if let Some(t) = since {
            filter = filter.since(Timestamp::from(t));
        }
        let read = read_whole(&self.client, &filter, 4096, 64 << 20).await?;
        let of_it = read
            .events
            .iter()
            .filter_map(|e| serde_json::from_str::<serde_json::Value>(&e.content).ok())
            .filter(|v| v.get("challenged_ledger_id").and_then(|l| l.as_str()) == Some(ledger_id))
            .collect();
        Ok((of_it, read.finished))
    }

    /// DEP-06 §Spend challenge: the answers (Kind 9112) published for spends of `ledger_id`'s
    /// vault, as their JSON contents, each with its author. Anyone may publish one, and a relay
    /// returns its newest few hundred, so a stranger's flood hid an honest signer's. Every one of
    /// `members` (the x-only keys of the ledger's quorums) is asked for by name and has
    /// [`ANSWERS_PER_MEMBER`] of its own; everyone else shares [`ANSWERS_OF_OTHERS`]. And of its
    /// answers to `spend` (a txid as answers write it) it has as many again: challenged over other
    /// spends, an honest signer answers, and its own answers hid the one that matters. The members'
    /// come last, those to `spend` at the very end.
    pub async fn fetch_challenge_answers(
        &self,
        ledger_id: &str,
        members: &[[u8; 32]],
        spend: Option<&str>,
    ) -> Result<Vec<(nostr_sdk::PublicKey, serde_json::Value)>, Error> {
        let members: Vec<nostr_sdk::PublicKey> = members
            .iter()
            .filter_map(|m| nostr_sdk::PublicKey::from_slice(m).ok())
            .collect();
        let of_ledger = Filter::new()
            .kind(Kind::Custom(KIND_CHALLENGE_ANSWER))
            .custom_tag(TAG_LEDGER_REQ, [ledger_id]);
        // An older node's answer has no tag for its spend.
        let mut asked = vec![of_ledger.clone()];
        asked.extend(spend.map(|t| of_ledger.custom_tag(TAG_SPEND, [t])));
        if members.is_empty() {
            // Nobody to ask for by name: an answer among them may be an honest signer's, so all of
            // them, or we cannot tell.
            let mut out = Vec::new();
            for f in &asked {
                let got =
                    read_whole(&self.client, f, ANSWERS_OF_OTHERS, ANSWER_BYTES_PER_MEMBER).await?;
                if !got.finished {
                    return Err(Error::Nostr(format!(
                        "more challenge answers for {} than we read, and we know none of its members",
                        ledger_id
                    )));
                }
                out.extend(bounded_answers(got.events, &members, ledger_id));
            }
            return Ok(out);
        }
        // Each member's by itself, and finished: asked together, and with everyone else's, 32
        // large answers of a stranger's ran out the time before an honest signer's one came, and a
        // judge that takes a cut read for "nobody answered" accuses it. What a member publishes
        // past its bounds is its own loss: a thief's flood must not hold off the verdict either.
        let mut of_members = Vec::new();
        for f in &asked {
            let mut events: Vec<Event> = Vec::new();
            for m in &members {
                let f = f.clone().author(*m);
                let got =
                    read_whole(&self.client, &f, ANSWERS_PER_MEMBER, ANSWER_BYTES_PER_MEMBER).await?;
                events.extend(got.events);
            }
            of_members.extend(bounded_answers(events, &members, ledger_id));
        }
        // Nor may a stranger's: theirs are read as far as they come.
        let others = self
            .client
            .fetch_events(
                asked.into_iter().map(|f| f.limit(ANSWERS_OF_OTHERS)).collect(),
                Some(std::time::Duration::from_secs(5)),
            )
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch challenge answers: {}", e)))?;
        let strangers = others.into_iter().filter(|e| !members.contains(&e.pubkey)).collect();
        let mut out = bounded_answers(strangers, &members, ledger_id);
        out.append(&mut of_members);
        Ok(out)
    }

    /// Publish one signed rung of a recorded rotation (Kind 9107, DEP-03 §"Rotation ordering",
    /// §Fee ladder).
    pub async fn publish_rotation_tx(
        &self,
        ledger_id: &str,
        sequence: u64,
        rung: usize,
        tx_hex: &str,
    ) -> Result<String, Error> {
        let content = serde_json::json!({
            "ledger_id": ledger_id,
            "sequence": sequence,
            "rung": rung,
            "tx": tx_hex,
        })
        .to_string();
        let event = EventBuilder::new(Kind::Custom(KIND_ROTATION_TX), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_REQ),
                [ledger_id],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                [ledger_tag(ledger_id)],
            ))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign rotation event: {}", e)))?;
        let event_id = event.id.to_hex();
        self.send_lasting(event, (ledger_id.into(), sequence))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to publish rotation: {}", e)))?;
        Ok(event_id)
    }

    pub async fn publish_price(&self, price_usd: f64, block_height: u32) -> Result<String, Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let content = serde_json::json!({
            "pair": "BTCUSD",
            "price": price_usd,
            "block_height": block_height,
            "timestamp": now,
        })
        .to_string();

        let event = EventBuilder::new(Kind::Custom(KIND_PRICE_ORACLE), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                ["btcusd"],
            ))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign price event: {}", e)))?;

        let event_id = event.id.to_hex();

        self.send_event_with_timeout(event.clone())
            .await
            .map_err(|e| Error::Nostr(format!("Failed to publish price: {}", e)))?;

        // Mirror to durable relay
        if let Some(ref tx) = self.mirror_tx {
            let _ = tx.send(event);
        }

        tracing::debug!("Published BTC/USD price: ${}", price_usd);
        Ok(event_id)
    }

    /// Get the timestamp of an existing advertisement for a ledger
    /// Of our own ad: a stranger's, dated far ahead, would date ours where relays refuse it.
    async fn get_advertisement_timestamp(&self, ledger_id: &str) -> Option<u64> {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_ADVERTISE))
            .custom_tag(TAG_LEDGER_ID, [ledger_id])
            .author(self.operator_author_pubkey().ok()?)
            .limit(1);

        let events = self
            .client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(5)))
            .await
            .ok()?;

        let own = self.operator_author_pubkey().ok()?;
        let ours = events.iter().filter(|e| e.pubkey == own);
        ours.map(|event| event.created_at.as_u64()).max()
    }

    /// Fetch all ledger advertisements for a network
    pub async fn fetch_ledger_advertisements(
        &self,
        network: &str,
    ) -> Result<Vec<LedgerAdvertisement>, Error> {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_ADVERTISE))
            .custom_tag(TAG_SEQUENCE, [network]);

        let events = self
            .client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(10)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch advertisements: {}", e)))?;

        let mut ads = Vec::new();
        for event in events.iter() {
            if let Ok(mut ad) = serde_json::from_str::<LedgerAdvertisement>(&event.content) {
                ad.event_id = event.id.to_hex();
                ad.timestamp = event.created_at.as_u64();
                ads.push(ad);
            }
        }

        // Sort by timestamp descending (newest first)
        ads.sort_by_key(|a| std::cmp::Reverse(a.timestamp));

        Ok(ads)
    }

    /// Ledger ids advertised (Kind 39100) with `o` = `operator_pubkey_hex`, the
    /// operator's 33-byte compressed pubkey: the `d` tag of every such ad,
    /// de-duplicated, whoever mirrored it. An ad outlives a confiscation, so
    /// a listed ledger may since have moved to a new custodian; a fraud
    /// proof's receivers check the current operator before acting.
    pub async fn fetch_ledger_ids_operated_by(
        &self,
        operator_pubkey_hex: &str,
    ) -> Result<Vec<String>, Error> {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_ADVERTISE))
            .custom_tag(
                SingleLetterTag::lowercase(Alphabet::O),
                [operator_pubkey_hex],
            );
        // A ledger left out is one a fraud proof is not acted on for.
        let (events, finished) = fetch_best_effort(
            &self.client,
            vec![filter.limit(500)],
            std::time::Duration::from_secs(10),
            3,
        )
        .await;
        if !finished {
            tracing::warn!("ledgers operated by {}: read short", &operator_pubkey_hex[..16.min(operator_pubkey_hex.len())]);
        }
        let events: Result<Vec<Event>, Error> = Ok(events);
        let events = events
            .map_err(|e| Error::Nostr(format!("Failed to fetch advertisements: {}", e)))?;
        let mut ids: Vec<String> = Vec::new();
        for event in events.iter() {
            let d = event.tags.iter().find_map(|t| {
                let s = t.as_slice();
                (s.first().map(|k| k.as_str()) == Some("d"))
                    .then(|| s.get(1).cloned())
                    .flatten()
            });
            if let Some(d) = d {
                if d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()) && !ids.contains(&d) {
                    ids.push(d);
                }
            }
        }
        Ok(ids)
    }

    /// Fetch agent service advertisements (Kind 39102)
    pub async fn fetch_agent_advertisements(
        &self,
        network: &str,
    ) -> Result<Vec<AgentAdvertisement>, Error> {
        let filter = Filter::new().kind(Kind::Custom(KIND_AGENT_ADVERTISE));

        let events = self
            .client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(10)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch agent advertisements: {}", e)))?;

        let mut ads = Vec::new();
        for event in events.iter() {
            if let Some(mut ad) = AgentAdvertisement::read(&event.content, &event.pubkey.to_hex()) {
                // Filter by network client-side
                // Nobody sets another agent's fees.
                if ad.network != network || ad.agent_pubkey != event.pubkey.to_hex() {
                    continue;
                }
                ad.event_id = event.id.to_hex();
                ad.timestamp = event.created_at.as_u64();
                ads.push(ad);
            }
        }

        ads.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        Ok(ads)
    }

    /// Publish a swap advertisement (Kind 39103). The d-tag is the source
    /// deposit_id so one author can advertise multiple open swaps.
    pub async fn publish_swap_advertisement(
        &self,
        ad: &SwapAdvertisement,
    ) -> Result<String, Error> {
        let content = serde_json::to_string(ad).map_err(|e| {
            Error::Serialization(format!("Failed to serialize swap advertisement: {}", e))
        })?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let event = EventBuilder::new(Kind::Custom(KIND_SWAP_ADVERTISE), &content)
            .custom_created_at(Timestamp::from(now))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_LEDGER_ID),
                [ad.source_deposit_id.as_str()],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::L)),
                [ad.source_ledger.as_str()],
            ))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign swap ad: {}", e)))?;

        let event_id = event.id.to_hex();
        self.send_event_with_timeout(event)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send swap ad: {}", e)))?;
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        Ok(event_id)
    }

    /// Fetch open swap advertisements (Kind 39103) visible on the relays.
    /// Expired ads are filtered out.
    pub async fn fetch_swap_advertisements(
        &self,
        network: &str,
    ) -> Result<Vec<SwapAdvertisement>, Error> {
        let filter = Filter::new().kind(Kind::Custom(KIND_SWAP_ADVERTISE));

        let events = self
            .client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(10)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch swap advertisements: {}", e)))?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut ads = Vec::new();
        for event in events.iter() {
            if let Ok(mut ad) = serde_json::from_str::<SwapAdvertisement>(&event.content) {
                // Signed by the maker it names, or it is someone else's word about them.
                if ad.network != network || ad.maker_pubkey != event.pubkey.to_hex() {
                    continue;
                }
                if ad.expires_at != 0 && ad.expires_at < now {
                    continue;
                }
                ad.event_id = event.id.to_hex();
                ad.timestamp = event.created_at.as_u64();
                ads.push(ad);
            }
        }

        ads.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        Ok(ads)
    }

    /// Publish a SwapRequest addressed to a maker (Kind 20103).
    pub async fn publish_swap_request(
        &self,
        maker_pubkey: &str,
        req: &SwapRequest,
    ) -> Result<String, Error> {
        let content = serde_json::to_string(req).map_err(|e| {
            Error::Serialization(format!("Failed to serialize swap request: {}", e))
        })?;

        let event = EventBuilder::new(Kind::Custom(KIND_SWAP_REQUEST), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_PUBKEY),
                [maker_pubkey],
            ))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign swap request: {}", e)))?;

        let event_id = event.id.to_hex();
        self.send_event_with_timeout(event)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send swap request: {}", e)))?;
        Ok(event_id)
    }

    /// Publish a SwapResponse to a taker (Kind 20104). `taker_pubkey` is the
    /// hex-serialized secp256k1 pubkey the response is addressed to.
    pub async fn publish_swap_response(
        &self,
        taker_pubkey: &str,
        resp: &SwapResponse,
    ) -> Result<String, Error> {
        let content = serde_json::to_string(resp).map_err(|e| {
            Error::Serialization(format!("Failed to serialize swap response: {}", e))
        })?;

        let event = EventBuilder::new(Kind::Custom(KIND_SWAP_RESPONSE), &content)
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_PUBKEY),
                [taker_pubkey],
            ))
            .tag(Tag::custom(
                TagKind::SingleLetter(TAG_EVENT_REF),
                [resp.request_event_id.as_str()],
            ))
            .sign_with_keys(&self.keys)
            .map_err(|e| Error::Nostr(format!("Failed to sign swap response: {}", e)))?;

        let event_id = event.id.to_hex();
        self.send_event_with_timeout(event)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to send swap response: {}", e)))?;
        Ok(event_id)
    }

    /// Subscribe to SwapResponses on active relays. Must be called before
    /// `publish_swap_request` so the broadcast subscription is live when the
    /// maker responds. Ephemeral events (20000-29999) are not stored by relays;
    /// they are only delivered to subscribers active at publish time.
    pub async fn subscribe_swap_responses(&self) -> Result<(), Error> {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_SWAP_RESPONSE))
            .since(Timestamp::now() - 5);
        self.client
            .subscribe(vec![filter], None)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to subscribe to swap responses: {}", e)))?;
        Ok(())
    }

    /// Wait for a SwapResponse to a specific request event id. The receiver
    /// MUST have been created before the request was published — broadcast
    /// receivers only see events sent after their creation.
    pub async fn wait_for_swap_response(
        &self,
        rx: &mut tokio::sync::broadcast::Receiver<RelayPoolNotification>,
        maker_pubkey: &str,
        request_event_id: &str,
        timeout_ms: u64,
    ) -> Result<SwapResponse, Error> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);

        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(Error::Nostr("swap response timeout".into()));
            }
            let recv = tokio::time::timeout(remaining, rx.recv()).await;
            let notif = match recv {
                Ok(Ok(n)) => n,
                Ok(Err(_)) | Err(_) => {
                    return Err(Error::Nostr("swap response timeout".into()));
                }
            };
            if let RelayPoolNotification::Event { event, .. } = notif {
                // The maker's own word: anyone can answer the request's public id.
                if event.kind.as_u16() != KIND_SWAP_RESPONSE
                    || event.pubkey.to_hex() != maker_pubkey
                {
                    continue;
                }
                if let Ok(mut resp) = serde_json::from_str::<SwapResponse>(&event.content) {
                    if resp.request_event_id == request_event_id {
                        resp.event_id = event.id.to_hex();
                        resp.timestamp = event.created_at.as_u64();
                        return Ok(resp);
                    }
                }
            }
        }
    }

    /// Subscribe to inbound SwapRequests addressed to our pubkey. Must be
    /// called before any `next_swap_request` calls — ephemeral events are
    /// only delivered while a subscription is active.
    pub async fn subscribe_swap_requests(&self, our_pubkey: &str) -> Result<(), Error> {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_SWAP_REQUEST))
            .custom_tag(TAG_PUBKEY, [our_pubkey])
            .since(Timestamp::now() - 5);
        self.client
            .subscribe(vec![filter], None)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to subscribe to swap requests: {}", e)))?;
        Ok(())
    }

    /// Wait for the next SwapRequest on the active subscription. Returns
    /// `None` if no request arrives within `timeout_ms`. The receiver MUST
    /// have been created before `subscribe_swap_requests` — see the note on
    /// `wait_for_swap_response`.
    pub async fn next_swap_request(
        &self,
        rx: &mut tokio::sync::broadcast::Receiver<RelayPoolNotification>,
        timeout_ms: u64,
    ) -> Result<Option<SwapRequest>, Error> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);

        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let recv = tokio::time::timeout(remaining, rx.recv()).await;
            let notif = match recv {
                Ok(Ok(n)) => n,
                Ok(Err(_)) | Err(_) => return Ok(None),
            };
            if let RelayPoolNotification::Event { event, .. } = notif {
                if event.kind.as_u16() != KIND_SWAP_REQUEST {
                    continue;
                }
                if let Ok(mut req) = serde_json::from_str::<SwapRequest>(&event.content) {
                    req.event_id = event.id.to_hex();
                    req.taker_pubkey = event.pubkey.to_hex();
                    req.timestamp = event.created_at.as_u64();
                    return Ok(Some(req));
                }
            }
        }
    }

    /// Re-mirror our own advertisements to the durable (slow) relay.
    ///
    /// Fetches Kind 39100 events authored by this node from the fast relay
    /// and sends them to the slow relay. This covers the case where the slow
    /// relay was restarted (losing its DB) after ads were originally published.
    /// The operator retracted `ledger_id`'s advert (or advertised it again): see
    /// [`Self::remirror_advertisements`].
    pub fn set_advert_retracted(&self, ledger_id: &str, retracted: bool) {
        let mut set = self.retracted_ads.write().unwrap();
        if retracted {
            set.insert(ledger_id.to_string());
            self.ad_cache.write().unwrap().remove(ledger_id);
        } else {
            set.remove(ledger_id);
        }
    }

    pub async fn remirror_advertisements(&self) -> usize {
        let slow = match self.slow_client {
            Some(ref sc) => sc,
            None => return 0,
        };

        // Filter by the author who actually signs the ad. Post-cutover that's
        // the operator pubkey (signer-mediated); legacy single-key deployments
        // still sign with self.keys (the daemon-held identity), so fall back
        // to that when no operator pubkey was registered.
        let author = self
            .operator_pubkey
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or_else(|| self.keys.public_key());

        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_ADVERTISE))
            .author(author);

        let events = match self
            .client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(5)))
            .await
        {
            Ok(evts) => evts,
            Err(e) => {
                tracing::debug!("remirror_advertisements: fetch failed: {}", e);
                return 0;
            }
        };

        let mut mirrored = 0usize;
        for event in events.into_iter() {
            // An advert the operator retracted is not carried on: a relay that refused the
            // deletion still gives it, and the mirror put it back on the durable relay.
            let ledger = event.tags.iter().find_map(|t| match t.as_slice() {
                [k, v, ..] if k == "d" => Some(v.clone()),
                _ => None,
            });
            if ledger.is_some_and(|l| self.retracted_ads.read().unwrap().contains(&l)) {
                continue;
            }
            match tokio::time::timeout(std::time::Duration::from_secs(5), slow.send_event(event))
                .await
            {
                Ok(Ok(_)) => mirrored += 1,
                Ok(Err(e)) => tracing::debug!("remirror ad failed: {}", e),
                Err(_) => tracing::debug!("remirror ad timed out"),
            }
        }

        if mirrored > 0 {
            tracing::info!("Re-mirrored {} advertisement(s) to durable relay", mirrored);
        }
        mirrored
    }

    /// Fetch a specific ledger's advertisement.
    /// Returns from local cache if available (our own ads), otherwise queries relay.
    pub async fn fetch_ledger_advertisement(
        &self,
        ledger_id: &str,
    ) -> Result<Option<LedgerAdvertisement>, Error> {
        // Check local cache first (populated by publish_ledger_advertisement)
        if let Some(ad) = self.ad_cache.read().unwrap().get(ledger_id) {
            return Ok(Some(ad.clone()));
        }

        // Fetch ALL advertisements for this ledger and pick the NEWEST.
        // A single ledger can carry several ads under different author keys:
        // every quorum member mirrors the operator's ad, and after a
        // confiscation recovery the OLD operator's ad (mirrored by members)
        // lingers alongside the NEW custodian's fresh ad. `.limit(1)` +
        // `next()` returned an arbitrary one — often the stale ad pointing at
        // the ousted (now non-responsive) operator — so `deposit_open` was DM'd
        // to a dead operator and timed out. The new custodian re-advertises
        // after winning, so its ad is the most recent; prefer newest
        // `created_at`.
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_ADVERTISE))
            .custom_tag(TAG_LEDGER_ID, [ledger_id]);

        let events = self
            .client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(10)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch advertisement: {}", e)))?;

        if let Some(event) = events.iter().max_by_key(|e| e.created_at.as_u64()) {
            if let Ok(mut ad) = serde_json::from_str::<LedgerAdvertisement>(&event.content) {
                ad.event_id = event.id.to_hex();
                ad.timestamp = event.created_at.as_u64();
                return Ok(Some(ad));
            }
        }

        Ok(None)
    }

    /// Fetch disputes for a ledger
    pub async fn fetch_disputes(&self, ledger_id: &str) -> Result<Vec<LedgerDispute>, Error> {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_DISPUTE))
            .custom_tag(TAG_LEDGER_REQ, [ledger_id]);

        let events = self
            .client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(10)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch disputes: {}", e)))?;

        let mut disputes = Vec::new();
        for event in events.iter() {
            if let Ok(mut dispute) = serde_json::from_str::<LedgerDispute>(&event.content) {
                dispute.event_id = event.id.to_hex();
                dispute.timestamp = event.created_at.as_u64();
                disputes.push(dispute);
            }
        }

        // Sort by timestamp (oldest first)
        disputes.sort_by_key(|d| d.timestamp);

        Ok(disputes)
    }

    /// Fetch ledger updates for a specific ledger
    ///
    /// Used by clients to verify quorum membership by checking for QuorumAddMember operations.
    /// Fetch every event matching `base_filter`, paging backwards through
    /// `created_at` so we retrieve the FULL result set rather than just the
    /// relay's default page (~500 events). Without this, any query that can
    /// exceed one page silently truncates to the most-recent page — which for
    /// ledger-update chains means the genesis / QuorumBegin (oldest events)
    /// never come back. Mirrors the wallet's `fetch_all_events_paginated`.
    async fn fetch_events_paginated(&self, base_filter: Filter) -> Result<Vec<Event>, Error> {
        self.fetch_history(base_filter).await.map(|(all, _)| all)
    }

    /// The connections history is read over that are up: each relay, and which connection to it.
    async fn history_connections(&self) -> std::collections::HashSet<(String, usize)> {
        let relays = self.history_client.relays().await;
        let up = relays.iter().filter(|(_, r)| r.is_connected());
        up.map(|(url, r)| (url.to_string(), r.stats().attempts()))
            .collect()
    }

    /// Every event `base_filter` matches, and whether a relay answered it to the end: the library
    /// returns what had come when its time was up, or the connection went, as if it were all.
    async fn fetch_history(&self, base_filter: Filter) -> Result<(Vec<Event>, bool), Error> {
        let mut all: Vec<Event> = Vec::new();
        let whole = self.history_pages(base_filter, |page| all.extend(page)).await?;
        Ok((all, whole))
    }

    /// [`Self::fetch_history`], each page given to `take` as it comes, newest first: hundreds of
    /// thousands of events are gigabytes.
    async fn history_pages(
        &self,
        base_filter: Filter,
        mut take: impl FnMut(Vec<Event>),
    ) -> Result<bool, Error> {
        const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
        let connected = self.history_connections().await;
        let mut in_time = true;
        // Requested limit per page. The relay caps each query at its own maximum
        // (often below this), which is exactly why termination must NOT depend on
        // page size — a short page is normal, not end-of-data. We stop on a stall
        // (no new events) instead. See `plan_paged_fetch`.
        const PAGE: usize = 500;
        // Runaway guard only (5M events); real chains end via the stall long
        // before this.
        const MAX_PAGES: u32 = 10_000;

        let mut seen: std::collections::HashSet<EventId> = std::collections::HashSet::new();
        let mut until: Option<Timestamp> = None;
        let mut stalls = 0u32;
        let mut pages = 0u32;

        loop {
            let mut filter = base_filter.clone().limit(PAGE);
            if let Some(ts) = until {
                filter = filter.until(ts);
            }

            let asked = std::time::Instant::now();
            // A page that did not end in EOSE is not whole, however fast it came.
            let (events, answered) =
                fetch_answered(&self.history_client, vec![filter], TIMEOUT).await;
            in_time &= answered && asked.elapsed() < TIMEOUT;

            if events.is_empty() {
                break;
            }

            let mut oldest: Option<u64> = None;
            let mut page = Vec::new();
            for event in events.into_iter() {
                let ts = event.created_at.as_u64();
                if oldest.is_none() || ts < oldest.unwrap() {
                    oldest = Some(ts);
                }
                if seen.insert(event.id) {
                    page.push(event);
                }
            }
            let fresh = page.len();
            take(page);

            pages += 1;
            match plan_paged_fetch(fresh, oldest, pages, MAX_PAGES, &mut stalls) {
                PagedFetchStep::Stop => break,
                // Page older (inclusive `until`; dedup handles boundary events
                // that share that exact timestamp).
                PagedFetchStep::Continue { until_secs } => {
                    until = Some(Timestamp::from(until_secs))
                }
            }
        }

        let still = self.history_connections().await;
        Ok(in_time && !connected.is_disjoint(&still))
    }

    /// Every event of `filter` that carries one of the operations `by_op` (tag `t`; any, if empty),
    /// newest first, each handed to `take` as its page comes: only ids are kept here. Whether all of it
    /// was read: `false` when one second holds more events than the relay will hand out at once, of
    /// one operation alone, so that what is missing cannot be asked for.
    async fn walk_events(
        &self,
        filter: Filter,
        by_op: &[u8],
        mut take: impl FnMut(&Event),
    ) -> Result<bool, Error> {
        const PAGE: usize = 1000;
        let wait = std::time::Duration::from_secs(20);
        let mut seen: std::collections::HashSet<EventId> = std::collections::HashSet::new();
        let of = |ops: &[u8]| match ops {
            [] => filter.clone(),
            ops => filter.clone().custom_tag(
                SingleLetterTag::lowercase(Alphabet::T),
                ops.iter().map(u8::to_string),
            ),
        };
        let mut until: Option<Timestamp> = None;
        let mut largest = 100;
        let mut whole = true;
        loop {
            let mut page = of(by_op).limit(PAGE);
            if let Some(ts) = until {
                page = page.until(ts);
            }
            // a page cut short would be taken for the end
            let fetch = |f: Filter| fetch_eose(&self.history_client, vec![f], wait);
            let events = fetch(page).await?;
            let Some(oldest) = events.iter().map(|e| e.created_at).min() else {
                return Ok(whole);
            };
            largest = largest.max(events.len());
            let mut fresh = 0;
            for e in &events {
                if seen.insert(e.id) {
                    fresh += 1;
                    take(e);
                }
            }
            if fresh > 0 {
                until = Some(oldest);
                continue;
            }
            // Nothing new at or before that second: the end, or a second that holds more than a
            // page. Asked for by operation it gives up the rest, or shows that it will not.
            for op in by_op.chunks(1).chain(by_op.is_empty().then_some(by_op)) {
                let events = fetch(of(op).since(oldest).until(oldest).limit(PAGE)).await?;
                whole &= events.len() < largest;
                for e in events.into_iter() {
                    if seen.insert(e.id) {
                        take(&e);
                    }
                }
            }
            let Some(below) = oldest.as_u64().checked_sub(1) else {
                return Ok(whole);
            };
            until = Some(Timestamp::from(below));
        }
    }

    /// The updates published under `ledger_id` that `which` describes, each that is this ledger's and
    /// that `want` keeps, checked ([`SignedLedgerUpdate::verify_authentic`]); and whether the relay
    /// gave all. `want` sees an update before its signatures are checked, so that a flood of other
    /// people's costs no more than its reading.
    pub async fn fetch_ledger_updates_where(
        &self,
        ledger_id: &str,
        which: &UpdatesWhere<'_>,
        mut want: impl FnMut(&SentUpdate) -> bool,
    ) -> Result<(Vec<SentUpdate>, bool), Error> {
        use ::base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use deposits_protocol::tlv::TlvDecode;
        let mut filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_UPDATE))
            .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)]);
        if !which.seqs.is_empty() {
            let n = SingleLetterTag::lowercase(Alphabet::N);
            filter = filter.custom_tag(n, which.seqs.iter().map(u64::to_string));
        }
        if let Some(deposit) = which.deposit {
            let i = SingleLetterTag::lowercase(Alphabet::I);
            filter = filter.custom_tag(i, [hex::encode(deposit)]);
        }
        if !which.senders.is_empty() {
            filter = filter.authors(which.senders.iter().copied());
        }
        if let Some(ts) = which.since {
            filter = filter.since(Timestamp::from(ts));
        }
        let mut out = Vec::new();
        let mut take = |event: &Event| {
            let Ok(bytes) = BASE64.decode(&event.content) else {
                return;
            };
            let Ok(update) = deposits_protocol::types::SignedLedgerUpdate::tlv_decode(&bytes) else {
                return;
            };
            let sent = SentUpdate {
                update,
                sender: event.pubkey,
                at: event.created_at.as_u64(),
            };
            if sent.update.ledger_id_hex() == ledger_id
                && want(&sent)
                && sent.update.verify_authentic().is_ok()
            {
                out.push(sent);
            }
        };
        let whole = match which.newest {
            Some(n) => {
                let wait = std::time::Duration::from_secs(20);
                if !which.ops.is_empty() {
                    let t = SingleLetterTag::lowercase(Alphabet::T);
                    filter = filter.custom_tag(t, which.ops.iter().map(u8::to_string));
                }
                // one cut short is no reading of the newest: an update a relay did not get to send
                // would be taken for one there is not
                let events = fetch_eose(&self.history_client, vec![filter.limit(n)], wait).await?;
                events.iter().for_each(&mut take);
                true
            }
            None => self.walk_events(filter, which.ops, &mut take).await?,
        };
        Ok((out, whole))
    }

    /// [`Self::fetch_ledger_updates`] from `since` (a `created_at`, inclusive) on, with the newest
    /// `created_at` seen: what a reader that keeps the updates it has read asks for next. None of
    /// a read that was cut short, since older ones may be missing from it; an error if nothing
    /// came of it at all.
    pub async fn fetch_ledger_updates_since(
        &self,
        ledger_id: &str,
        since: Option<u64>,
    ) -> Result<
        (
            Vec<deposits_protocol::types::SignedLedgerUpdate>,
            Option<u64>,
        ),
        Error,
    > {
        let mut filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_UPDATE))
            .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)]);
        if let Some(ts) = since {
            filter = filter.since(Timestamp::from(ts));
        }
        let (events, whole) = self.fetch_history(filter).await?;
        if events.is_empty() && !whole {
            return Err(Error::Nostr("no relay answered".into()));
        }
        let newest = events.iter().map(|e| e.created_at.as_u64()).max();
        let newest = newest.filter(|_| whole);
        let mut updates: Vec<_> = events
            .iter()
            .filter_map(|e| authentic_update_of(e, ledger_id))
            .collect();
        updates.sort_by_key(|u| u.sequence_number);
        Ok((updates, newest))
    }

    /// The ad we published for a ledger of ours: what an operator reads its own terms from, and
    /// what it signs again. Never [`Self::fetch_ledger_advertisement`], which is the newest by
    /// anyone: an operator signed a stranger's copy of its ad, with the stranger's delegate key,
    /// fees and reserves address in it (found 2026-12-16).
    pub async fn fetch_own_ledger_advertisement(
        &self,
        ledger_id: &str,
    ) -> Result<Option<LedgerAdvertisement>, Error> {
        if let Some(ad) = self.ad_cache.read().unwrap().get(ledger_id) {
            return Ok(Some(ad.clone()));
        }
        self.fetch_ledger_advertisement_by(ledger_id, self.operator_author_pubkey()?)
            .await
    }

    /// [`Self::fetch_ledger_updates_since`], with what the events carry given to `take` a page at a
    /// time, as it came: not checked, newest first.
    pub async fn ledger_history_pages(
        &self,
        ledger_id: &str,
        since: Option<u64>,
        mut take: impl FnMut(Vec<Vec<u8>>),
    ) -> Result<Option<u64>, Error> {
        use ::base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let mut filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_UPDATE))
            .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)]);
        if let Some(ts) = since {
            filter = filter.since(Timestamp::from(ts));
        }
        let mut newest = None;
        let whole = self
            .history_pages(filter, |page| {
                newest = newest.max(page.iter().map(|e| e.created_at.as_u64()).max());
                let carried = page.iter().filter_map(|e| BASE64.decode(&e.content).ok());
                take(carried.collect())
            })
            .await?;
        if newest.is_none() && !whole {
            return Err(Error::Nostr("no relay answered".into()));
        }
        Ok(newest.filter(|_| whole))
    }

    /// The newest advertisement of `ledger_id` that `author` itself signed. Anyone may publish
    /// an advertisement under a ledger's tag, naming any operator and any delegate; one signed
    /// by the operator's own key is the operator's word (DEP-04 §Wallet trust path).
    pub async fn fetch_ledger_advertisement_by(
        &self,
        ledger_id: &str,
        author: nostr_sdk::PublicKey,
    ) -> Result<Option<LedgerAdvertisement>, Error> {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_ADVERTISE))
            .custom_tag(TAG_LEDGER_ID, [ledger_id])
            .author(author);
        let events = self
            .client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(10)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch advertisement: {}", e)))?;
        let newest = events
            .iter()
            .filter(|e| e.pubkey == author && e.verify().is_ok())
            .max_by_key(|e| e.created_at.as_u64());
        Ok(newest.and_then(|event| {
            let mut ad = serde_json::from_str::<LedgerAdvertisement>(&event.content).ok()?;
            (ad.ledger_id == ledger_id).then(|| {
                ad.event_id = event.id.to_hex();
                ad.timestamp = event.created_at.as_u64();
                ad
            })
        }))
    }

    /// Every authentic update published under `ledger_id`'s tag: its hash, its operator signature
    /// and its cosignatures verify, and it names this ledger. That is all: anyone can sign an
    /// update of their own for any ledger, so these are candidates, and which of them are the
    /// ledger is `deposits_core::chain::verified_ledger`'s to say.
    pub async fn fetch_ledger_updates(
        &self,
        ledger_id: &str,
    ) -> Result<Vec<deposits_protocol::types::SignedLedgerUpdate>, Error> {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_UPDATE))
            .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)]);

        // Paginate: a busy ledger has far more than one relay page of updates,
        // and the genesis/QuorumBegin lives at the OLD end. A single capped
        // fetch would drop it and make the ledger un-openable for depositors.
        let events = self.fetch_events_paginated(filter).await?;

        let mut updates = Vec::new();
        for event in events.iter() {
            if let Some(update) = authentic_update_of(event, ledger_id) {
                updates.push(update);
            }
        }

        // Sort by sequence number
        updates.sort_by_key(|u| u.sequence_number);

        Ok(updates)
    }

    /// Fetch the subset of Kind 9100 updates that touch a specific
    /// `deposit_id` on a specific `ledger_id`, filtered relay-side via
    /// the `#d`, `#i`, and `author` tags. The author filter is
    /// load-bearing: a third party can publish a Kind 9100 with our
    /// ledger's `#d` and our `#i`, so without pinning the operator's
    /// signing pubkey we'd accept forgeries. Caller passes the
    /// operator's expected signing pubkey (almost always
    /// `LedgerAdvertisement::expected_responder()`).
    ///
    /// Returns the authentic ones sorted by sequence number. The author
    /// filter is the relay's to honour and a relay may not: as with
    /// `fetch_ledger_updates`, these are candidates until they are found on
    /// the ledger's verified chain.
    pub async fn fetch_deposit_updates(
        &self,
        ledger_id: &str,
        deposit_id_hex: &str,
        operator_pubkey: nostr_sdk::PublicKey,
    ) -> Result<Vec<deposits_protocol::types::SignedLedgerUpdate>, Error> {
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_UPDATE))
            .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)])
            .custom_tag(TAG_DEPOSIT_ID, [deposit_id_hex])
            .author(operator_pubkey);

        // Paginate: a long-lived deposit accrues more than one relay page of
        // updates; a single capped fetch would drop its earliest history.
        let events = self.fetch_events_paginated(filter).await?;

        let mut updates = Vec::new();
        for event in events.iter() {
            if let Some(update) = authentic_update_of(event, ledger_id) {
                updates.push(update);
            }
        }

        updates.sort_by_key(|u| u.sequence_number);
        Ok(updates)
    }

    /// Which of these deposit ids have a DepositOpen under their tag, on any ledger. Nothing is verified:
    /// an id is the hash of a key, and nobody can name one before it was used.
    pub async fn deposits_seen(
        &self,
        ids: &[String],
    ) -> Result<std::collections::HashSet<String>, Error> {
        const DEPOSIT_OPEN: &str = "20";
        let mut seen = std::collections::HashSet::new();
        for ids in ids.chunks(100) {
            let filter = Filter::new()
                .kind(Kind::Custom(KIND_LEDGER_UPDATE))
                .custom_tag(TAG_OP_TYPE, [DEPOSIT_OPEN])
                .custom_tag(TAG_DEPOSIT_ID, ids.to_vec());
            for event in self.fetch_events_paginated(filter).await? {
                for tag in event.tags.iter() {
                    if tag.single_letter_tag() == Some(TAG_DEPOSIT_ID) {
                        seen.extend(tag.content().map(str::to_string));
                    }
                }
            }
        }
        Ok(seen)
    }

    /// The ledgers whose updates on the relays open one of `ids` (a `DepositOpen`, alone or in a batch), as
    /// (deposit id, ledger id). What the relays say: whether the ledger's chain has it is for its reader.
    pub async fn deposits_opened(&self, ids: &[String]) -> Result<Vec<(String, String)>, Error> {
        use ::base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let mut found = std::collections::BTreeSet::new();
        for ids in ids.chunks(100) {
            let filter = Filter::new()
                .kind(Kind::Custom(KIND_LEDGER_UPDATE))
                .custom_tag(TAG_OP_TYPE, ["20", "90"])
                .custom_tag(TAG_DEPOSIT_ID, ids.to_vec());
            for event in self.fetch_events_paginated(filter).await? {
                let Ok(bytes) = BASE64.decode(&event.content) else { continue };
                let Ok(update) = deposits_protocol::types::SignedLedgerUpdate::tlv_decode(&bytes) else { continue };
                for tag in event.tags.iter() {
                    if tag.single_letter_tag() == Some(TAG_DEPOSIT_ID) {
                        for id in tag.content().filter(|id| ids.iter().any(|i| i == id)) {
                            found.insert((id.to_string(), hex::encode(update.ledger_id)));
                        }
                    }
                }
            }
        }
        Ok(found.into_iter().collect())
    }

    /// Fetch a single ledger update by sequence number from the relay.
    /// Filters by `#d` (ledger prefix) relay-side, then by seq client-side.
    pub async fn fetch_ledger_update_by_seq(
        &self,
        ledger_id: &str,
        seq: u64,
    ) -> Result<Option<deposits_protocol::types::SignedLedgerUpdate>, Error> {
        use ::base64::{engine::general_purpose::STANDARD as BASE64, Engine};

        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_UPDATE))
            .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)]);

        let events = self
            .history_client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(5)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch update seq {}: {}", seq, e)))?;

        for event in events.iter() {
            if let Ok(bytes) = BASE64.decode(&event.content) {
                if let Ok(update) =
                    deposits_protocol::types::SignedLedgerUpdate::decode_authentic(&bytes)
                {
                    if update.sequence_number == seq && update_is_of(&update, ledger_id) {
                        return Ok(Some(update));
                    }
                }
            }
        }

        Ok(None)
    }

    /// Every update the relays hold for `ledger_id` at exactly `seq` (any signer: the operator's
    /// and every member's fork branch), filtered relay-side by `#d` and `#n`. `Err` when the
    /// relays did not finish, or none is connected, so a caller deciding whether WE ever signed something at this
    /// sequence can tell "the relays hold none" from "we could not ask".
    pub async fn fetch_ledger_updates_at_seq(
        &self,
        ledger_id: &str,
        seq: u64,
    ) -> Result<Vec<deposits_protocol::types::SignedLedgerUpdate>, Error> {
        match updates_at_seq(&self.history_client, ledger_id, seq, 5_000, 256 << 20).await? {
            (updates, true) => Ok(updates),
            _ => Err(Error::Nostr(format!("more updates at seq {seq} than we read"))),
        }
    }

    /// The chain hashes of the updates of `ledger_id` at `seqs` that the relays hold under our
    /// operator key, as far as they give them.
    pub async fn updates_we_published(
        &self,
        ledger_id: &str,
        seqs: &[u64],
    ) -> std::collections::HashSet<[u8; 32]> {
        use ::base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let mut held = std::collections::HashSet::new();
        let Ok(us) = self.operator_author_pubkey() else {
            return held;
        };
        for some in seqs.chunks(100) {
            let filter = Filter::new()
                .kind(Kind::Custom(KIND_LEDGER_UPDATE))
                .author(us)
                .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)])
                .custom_tag(TAG_SEQUENCE, some.iter().map(|s| s.to_string()));
            let Ok(got) = read_whole(&self.history_client, &filter, 5_000, 64 << 20).await else {
                break;
            };
            held.extend(
                got.events
                    .iter()
                    .filter_map(|e| BASE64.decode(&e.content).ok())
                    .filter_map(|b| deposits_protocol::types::SignedLedgerUpdate::decode_authentic(&b).ok())
                    .filter(|u| update_is_of(u, ledger_id))
                    .map(|u| u.chain_hash()),
            );
        }
        held
    }

    /// The `DisputeEnter`s and `DisputeArmed`s of `ledger_id` the relays hold. `Err` when they did
    /// not finish giving those published under the keys of `members`, whose absence is held against
    /// them: an honest member's are under its own ([`Self::broadcast_ledger_update`]). Of each the
    /// newest [`ANSWERS_PER_MEMBER`] or [`ANSWER_BYTES_PER_MEMBER`]: what it heaps on top hides only
    /// its own. Everyone else's are read as far as they come, or any friend of the accused's could
    /// hold the verdict off.
    pub async fn fetch_dispute_acts(
        &self,
        ledger_id: &str,
        members: &[[u8; 32]],
    ) -> Result<Vec<deposits_protocol::types::SignedLedgerUpdate>, Error> {
        use ::base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_UPDATE))
            .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)])
            .custom_tag(TAG_OP_TYPE, DISPUTE_ACTS.map(|t| t.to_string()));
        let mut events = Vec::new();
        for m in members {
            let m = nostr_sdk::PublicKey::from_slice(m).map_err(|e| Error::Nostr(e.to_string()))?;
            let f = filter.clone().author(m);
            let got =
                read_whole(&self.history_client, &f, ANSWERS_PER_MEMBER, ANSWER_BYTES_PER_MEMBER);
            events.extend(got.await?.events);
        }
        let others = self
            .history_client
            .fetch_events(vec![filter.limit(500)], Some(std::time::Duration::from_secs(5)))
            .await
            .map_err(|e| Error::Nostr(e.to_string()))?;
        events.extend(others);
        Ok(events
            .iter()
            .filter_map(|e| BASE64.decode(&e.content).ok())
            .filter_map(|b| deposits_protocol::types::SignedLedgerUpdate::decode_authentic(&b).ok())
            .filter(|u| update_is_of(u, ledger_id))
            .collect())
    }

    /// Fetch a range of ledger updates [from_seq, to_seq] from the relay.
    /// Filters by `#d` (ledger_id) relay-side, then by seq range client-side.
    pub async fn fetch_ledger_updates_range(
        &self,
        ledger_id: &str,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<Vec<deposits_protocol::types::SignedLedgerUpdate>, Error> {
        use ::base64::{engine::general_purpose::STANDARD as BASE64, Engine};

        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_UPDATE))
            .custom_tag(TAG_LEDGER_ID, [ledger_tag(ledger_id)]);

        let events = self
            .history_client
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(10)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch updates range: {}", e)))?;

        let mut updates = Vec::new();
        for event in events.iter() {
            if let Ok(bytes) = BASE64.decode(&event.content) {
                if let Ok(update) =
                    deposits_protocol::types::SignedLedgerUpdate::decode_authentic(&bytes)
                {
                    if update.sequence_number >= from_seq
                        && update.sequence_number <= to_seq
                        && update_is_of(&update, ledger_id)
                    {
                        updates.push(update);
                    }
                }
            }
        }

        updates.sort_by_key(|u| u.sequence_number);
        Ok(updates)
    }

    /// Subscribe to ledger requests for a specific ledger (for operators)
    /// Uses relay-side #l tag filtering to only receive events for this ledger,
    /// dramatically reducing bandwidth (from ALL requests to just ~25% per ledger).
    pub async fn subscribe_to_requests(&self, ledger_id: &str) -> Result<(), Error> {
        // Per-ledger subscription to leverage relay-side filtering
        let sub_key = format!("requests:{}", &ledger_id[..16.min(ledger_id.len())]);
        {
            let subs = self.active_subscriptions.read().unwrap();
            if subs.contains(&sub_key) {
                tracing::debug!(
                    "Already subscribed to requests for ledger {}",
                    &ledger_id[..16.min(ledger_id.len())]
                );
                return Ok(());
            }
        }

        // Short lookback to minimize historical dump on reconnect (reduces EAGAIN disconnects)
        let since = nostr_sdk::Timestamp::now() - 5;
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_REQUEST))
            .custom_tag(TAG_LEDGER_REQ, [ledger_id])
            .since(since);

        self.client
            .subscribe(vec![filter], None)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to subscribe to requests: {}", e)))?;

        // Mark as subscribed
        self.active_subscriptions.write().unwrap().insert(sub_key);

        tracing::debug!(
            "Subscribed to ledger requests (kind {}) for ledger: {}",
            KIND_LEDGER_REQUEST,
            &ledger_id[..16.min(ledger_id.len())]
        );
        Ok(())
    }

    /// Fetch recent ledger requests (polling fallback).
    /// Uses per-ledger #l tag filtering when request_ledger_filter is set.
    pub async fn fetch_recent_requests(
        &self,
        since_secs: u64,
    ) -> Result<Vec<LedgerRequest>, Error> {
        use nostr_sdk::Timestamp;

        let since = Timestamp::now() - since_secs;
        let ledger_ids = self.request_ledger_filter.read().unwrap().clone();
        let filters = if !ledger_ids.is_empty() {
            ledger_req_filters(Kind::Custom(KIND_LEDGER_REQUEST), &ledger_ids, since)
        } else {
            vec![Filter::new()
                .kind(Kind::Custom(KIND_LEDGER_REQUEST))
                .since(since)]
        };

        let events = self
            .client
            .fetch_events(filters, Some(tokio::time::Duration::from_secs(5)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch events: {}", e)))?;

        let mut requests = Vec::new();
        for event in events.into_iter() {
            if let Ok(req) = self.process_ledger_request(&event) {
                requests.push(req);
            }
        }

        if !requests.is_empty() {
            tracing::debug!("Fetched {} recent requests", requests.len());
        }
        Ok(requests)
    }

    /// Subscribe to responses (for requesters).
    /// If response_ledger_filter is set, uses relay-side #l tag filtering
    /// to only receive responses for specific ledgers (reduces fan-out ~75%).
    /// Otherwise falls back to global subscription.
    pub async fn subscribe_to_response(&self, request_id: &str) -> Result<(), Error> {
        // Before the subscription, and (by every caller that sends) before the request: an answer
        // can come within milliseconds.
        if !request_id.is_empty() {
            self.answers.expect(request_id);
        }
        if !self.loop_owned.load(std::sync::atomic::Ordering::Acquire) {
            self.read_answers();
        }
        let sub_key = "responses:all".to_string();
        {
            let subs = self.active_subscriptions.read().unwrap();
            if subs.contains(&sub_key) {
                return Ok(());
            }
        }

        // Short lookback to minimize historical dump on reconnect (reduces EAGAIN disconnects)
        let since = nostr_sdk::Timestamp::now() - 5;

        // Check if we have a ledger filter configured
        let ledger_ids = self.response_ledger_filter.read().unwrap().clone();

        let filters = if !ledger_ids.is_empty() {
            // Relay-side `#l` filtering, many ledgers per filter (see `ledger_req_filters`).
            ledger_req_filters(Kind::Custom(KIND_LEDGER_RESPONSE), &ledger_ids, since)
        } else {
            // Global fallback (no filter configured)
            vec![Filter::new()
                .kind(Kind::Custom(KIND_LEDGER_RESPONSE))
                .since(since)]
        };

        let filter_count = filters.len();
        self.client
            .subscribe(filters, None)
            .await
            .map_err(|e| Error::Nostr(format!("Failed to subscribe to responses: {}", e)))?;

        // Mark as subscribed
        self.active_subscriptions.write().unwrap().insert(sub_key);

        if !ledger_ids.is_empty() {
            tracing::info!(
                "Subscribed to ledger responses (kind {}) for {} ledgers",
                KIND_LEDGER_RESPONSE,
                filter_count
            );
        } else {
            tracing::info!(
                "Subscribed to all ledger responses (kind {}) - no filter",
                KIND_LEDGER_RESPONSE
            );
        }
        Ok(())
    }

    /// Fetch response for a specific request (polling fallback)
    pub async fn fetch_response(&self, request_id: &str) -> Result<Option<LedgerResponse>, Error> {
        use nostr_sdk::Timestamp;

        // Look for responses from the last 120 seconds (wider window for clock drift)
        let since = Timestamp::now() - 120;

        // Fetch ALL responses and filter locally (custom_tag filters unreliable on some relays)
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_RESPONSE))
            .since(since);

        // Use shorter timeout (1s) to allow more polling attempts within outer timeout
        let events = match self
            .client
            .fetch_events(vec![filter], Some(tokio::time::Duration::from_secs(1)))
            .await
        {
            Ok(e) => e,
            Err(e) => {
                tracing::debug!("fetch_events error (will retry): {}", e);
                return Ok(None);
            }
        };

        tracing::debug!(
            "Fetched {} response events, looking for request {}",
            events.len(),
            &request_id[..16]
        );

        for event in events.into_iter() {
            if let Ok(response) = self.process_ledger_response(&event) {
                tracing::debug!(
                    "Found response for request {}, comparing with {}",
                    &response.request_id[..16.min(response.request_id.len())],
                    &request_id[..16]
                );
                if response.request_id == request_id {
                    tracing::info!("Matched response for request: {}", &request_id[..16]);
                    return Ok(Some(response));
                }
            }
        }

        Ok(None)
    }

    /// Have a task file the answers to our requests as they come. It holds nothing else and keeps up
    /// with the relay whether or not anyone waits: a receiver nobody reads keeps the channel's last
    /// 65,536 notifications in memory. Not started by a request on a transport its owner's loop reads:
    /// that loop files them (`handle_notification`).
    fn read_answers(&self) {
        let mut reader = self.answer_reader.lock().unwrap();
        // ended with the runtime it was started on
        if reader.as_ref().is_some_and(|r| !r.is_finished()) {
            return;
        }
        use tokio::sync::broadcast::error::RecvError;
        let (mut rx, answers) = (self.client.notifications(), self.answers.clone());
        *reader = Some(tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(RelayPoolNotification::Event { event, .. }) => answers.file(&event),
                    Ok(_) => {}
                    Err(RecvError::Lagged(n)) => {
                        tracing::warn!("Answer reader lagged by {} events", n);
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }));
    }

    /// Whether this transport has a reader of its own for answers (not one its owner's loop reads).
    pub fn reads_answers(&self) -> bool {
        self.answer_reader.lock().unwrap().is_some()
    }

    /// Stream responses for a request until timeout, allowing caller to accept/reject each one
    /// Returns responses one at a time via the callback. Return true to accept, false to keep waiting.
    /// An answer that came before this was called, or while another request's was waited for, counts,
    /// and any number of waits can run at once or be dropped midway.
    pub async fn wait_for_valid_response<F>(
        &self,
        request_id: &str,
        timeout_ms: u64,
        mut validator: F,
    ) -> Result<LedgerResponse, Error>
    where
        F: FnMut(&LedgerResponse) -> bool,
    {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        let _waiting = self.answers.waiting(request_id);
        // Subscribe to responses if not already
        self.subscribe_to_response(request_id).await?;
        self.read_answers();
        loop {
            // Listening before looking: an answer filed in between wakes us.
            let filed = self.answers.filed.notified();
            tokio::pin!(filed);
            filed.as_mut().enable();
            let late = tokio::time::Instant::now() >= deadline;
            while let Some(event) = self.answers.take(request_id) {
                // an Err is a stranger's, or not a response: noted there, and not ours to return
                if let Ok(response) = self.process_ledger_response(&event) {
                    if validator(&response) {
                        return Ok(response);
                    }
                }
            }
            if late {
                return Err(self.no_answer(request_id));
            }
            let _ = tokio::time::timeout_at(deadline, filed).await;
        }
    }

    /// Wait for a specific response using real-time subscription (low latency)
    /// This is much faster than polling - typically <5ms vs 100-200ms
    pub async fn wait_for_response(
        &self,
        request_id: &str,
        timeout_ms: u64,
    ) -> Result<LedgerResponse, Error> {
        self.wait_for_valid_response(request_id, timeout_ms, |_| true)
            .await
    }

    /// Fetch all responses since a timestamp
    pub async fn fetch_responses_since(
        &self,
        _since: nostr_sdk::Timestamp,
    ) -> Result<Vec<LedgerResponse>, Error> {
        // Ignore 'since' and use a fixed 5-minute lookback to avoid timestamp sync issues
        // The strfry relay may have clock drift or event ordering issues with recent events
        let since = nostr_sdk::Timestamp::now() - 300;
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_RESPONSE))
            .since(since);

        // Use 200ms timeout - relay should respond almost instantly with stored events
        let events = self
            .client
            .fetch_events(vec![filter], Some(tokio::time::Duration::from_millis(200)))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch events: {}", e)))?;

        tracing::debug!(
            "fetch_responses_since: fetched {} KIND_LEDGER_RESPONSE events (5 min lookback)",
            events.len()
        );

        let mut responses = Vec::new();
        for event in events.into_iter() {
            if let Ok(response) = self.process_ledger_response(&event) {
                tracing::debug!(
                    "  -> response for request: {}...",
                    &response.request_id[..16.min(response.request_id.len())]
                );
                responses.push(response);
            }
        }

        Ok(responses)
    }

    /// Start listening for inbound messages
    pub async fn start_listening(&self) -> Result<(), Error> {
        // Subscribe to DMs addressed to us. Post-cutover `self.keys` is the
        // delegate, but legacy wallets still address by operator pubkey, so
        // when we have a registered operator pubkey we add a second filter
        // covering its `#p` tag too. The dual-decrypt path in
        // `nip04_decrypt_with_fallback` then unwraps either kind.
        let mut filters = vec![Filter::new()
            .kind(Kind::EncryptedDirectMessage)
            .pubkey(self.keys.public_key())];

        if let Some(op_pk) = self.operator_pubkey.lock().ok().and_then(|g| *g) {
            if op_pk != self.keys.public_key() {
                filters.push(
                    Filter::new()
                        .kind(Kind::EncryptedDirectMessage)
                        .pubkey(op_pk),
                );
            }
        }

        self.client
            .subscribe(filters, None)
            .await
            .map_err(|e| Error::Nostr(format!("Subscribe failed: {}", e)))?;

        // Create persistent notification receiver for the daemon run loop.
        // Must be created AFTER subscriptions are set up, BEFORE any events arrive.
        *self.daemon_notification_rx.lock().unwrap() = Some(self.client.notifications());
        self.loop_owned
            .store(true, std::sync::atomic::Ordering::Release);

        Ok(())
    }

    /// Process incoming events (call this in a loop).
    /// Uses the persistent notification receiver created in start_listening()
    /// to avoid missing events between calls.
    ///
    /// `timeout_ms` controls how long to wait for the first notification.
    /// Use short timeouts (1ms) when under load, longer (100ms) when idle.
    pub async fn process_events_with_timeout(&self, timeout_ms: u64) -> Result<(), Error> {
        // Take the receiver out of the Mutex to avoid holding the lock across await.
        // Use a block to ensure the MutexGuard is dropped before any await point.
        let taken = self.daemon_notification_rx.lock().unwrap().take();
        let mut rx = match taken {
            Some(rx) => rx,
            None => {
                // Fallback: create ephemeral receiver (for non-daemon callers)
                let timeout = tokio::time::Duration::from_millis(timeout_ms);
                let mut rx = self.client.notifications();
                if let Ok(Ok(notification)) = tokio::time::timeout(timeout, rx.recv()).await {
                    self.handle_notification(notification);
                }
                return Ok(());
            }
        };

        let mut recreate = false;

        // Drain all available notifications from the broadcast channel.
        // try_recv() is non-blocking, so this loop exits as soon as the buffer
        // is empty. A generous budget prevents broadcast::Lagged under sustained
        // load (500+ events/sec across 6 relays).
        let drain_budget = std::time::Duration::from_millis(100);
        let drain_start = std::time::Instant::now();
        let mut drain_count = 0u32;
        let mut dedup_count = 0u32;

        // Wait for first event with caller-specified timeout
        let timeout = tokio::time::Duration::from_millis(timeout_ms);
        match tokio::time::timeout(timeout, rx.recv()).await {
            Ok(Ok(notification)) => {
                if self.handle_notification(notification) {
                    drain_count += 1;
                } else {
                    dedup_count += 1;
                }
                // Drain pending notifications with time budget
                loop {
                    if drain_start.elapsed() >= drain_budget {
                        break;
                    }
                    match rx.try_recv() {
                        Ok(notification) => {
                            if self.handle_notification(notification) {
                                drain_count += 1;
                            } else {
                                dedup_count += 1;
                            }
                        }
                        Err(tokio::sync::broadcast::error::TryRecvError::Lagged(n)) => {
                            crate::metrics::record_broadcast_lag("daemon_drain", n);
                            tracing::warn!("Daemon notification receiver lagged by {} events", n);
                        }
                        Err(_) => break,
                    }
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(n))) => {
                crate::metrics::record_broadcast_lag("daemon_recv", n);
                tracing::warn!(
                    "Daemon notification receiver lagged by {} events, re-syncing",
                    n
                );
                // After lag, drain what we can (with budget)
                loop {
                    if drain_start.elapsed() >= drain_budget {
                        break;
                    }
                    match rx.try_recv() {
                        Ok(notification) => {
                            if self.handle_notification(notification) {
                                drain_count += 1;
                            } else {
                                dedup_count += 1;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            Ok(Err(_)) => {
                // Channel closed — re-create receiver
                tracing::warn!("Daemon notification channel closed, re-creating receiver");
                recreate = true;
            }
            Err(_) => {
                // Timeout - no notification received, that's ok
            }
        }

        if drain_count > 0 || dedup_count > 0 {
            crate::metrics::record_notification_drain_count(drain_count);
        }
        if dedup_count > 0 {
            crate::metrics::record_notification_dedup_skipped(dedup_count);
        }

        // Put the receiver back (or create a new one if channel was closed)
        *self.daemon_notification_rx.lock().unwrap() = Some(if recreate {
            self.client.notifications()
        } else {
            rx
        });
        Ok(())
    }

    /// Process incoming events with the default 100ms timeout.
    pub async fn process_events(&self) -> Result<(), Error> {
        self.process_events_with_timeout(100).await
    }

    /// Poll for events with a short wait
    /// Fetches recent responses and drains pending notifications
    pub async fn poll_events(&self) -> Result<(), Error> {
        // Fetch recent responses directly (subscriptions may not deliver reliably)
        // Use a short 5-second lookback to avoid fetching too many events
        let since = nostr_sdk::Timestamp::now() - 5;
        let filter = Filter::new()
            .kind(Kind::Custom(KIND_LEDGER_RESPONSE))
            .since(since);

        // Use short timeout to avoid blocking
        if let Ok(events) = self
            .client
            .fetch_events(vec![filter], Some(std::time::Duration::from_millis(500)))
            .await
        {
            for event in events.iter() {
                if let Ok(response) = self.process_ledger_response(event) {
                    let _ = self.response_tx.send(response);
                }
            }
        }

        // Also drain any pending notifications
        while let Ok(notification) = self.client.notifications().try_recv() {
            self.handle_notification(notification);
        }

        Ok(())
    }

    /// Create a new broadcast notification receiver.
    /// Call this BEFORE sending a request to ensure events aren't missed.
    /// Each call to client.notifications() creates a new receiver that only
    /// sees events from that point forward — so create once and reuse.
    pub fn create_notification_receiver(
        &self,
    ) -> tokio::sync::broadcast::Receiver<RelayPoolNotification> {
        self.client.notifications()
    }

    /// Route a notification to the appropriate internal channel.
    /// Use in the cosign mini loop after receiving from a notification_receiver.
    pub fn dispatch_notification(&self, notification: RelayPoolNotification) {
        self.handle_notification(notification);
    }

    /// Dispatch a notification but intercept Kind 20101 requests matching `extract_action`.
    ///
    /// If the notification is a request with the given action, it is parsed and
    /// returned directly (never enters request_rx). All other notifications —
    /// including non-matching requests — are dispatched to channels normally.
    ///
    /// This lets cosign mini loops handle requests inline from the notification
    /// stream, eliminating the re-queue amplification problem where cosign
    /// requests get buried behind non-cosign requests in request_rx.
    pub fn dispatch_or_extract_request(
        &self,
        notification: RelayPoolNotification,
        extract_action: &str,
    ) -> Option<LedgerRequest> {
        if let RelayPoolNotification::Event { ref event, .. } = &notification {
            let kind_num = event.kind.as_u16();
            if kind_num == KIND_LEDGER_REQUEST {
                if let Ok(request) = self.process_ledger_request(event) {
                    if request.action == extract_action {
                        // Return directly — never enters request_rx
                        return Some(request);
                    }
                    // Non-matching request: route to the priority or normal lane
                    self.route_request(request);
                }
                return None;
            }
        }
        // Everything else (updates, responses, disputes, DMs): normal dispatch
        self.handle_notification(notification);
        None
    }

    /// Handle a single notification.
    /// Returns true if the event was new (processed), false if skipped as duplicate.
    fn handle_notification(&self, notification: RelayPoolNotification) -> bool {
        if let RelayPoolNotification::Event { event, .. } = notification {
            // Early dedup: check event ID before any parsing.
            // event.id is already computed by nostr-sdk, so this is just a HashSet lookup
            // on 32 bytes — much cheaper than tag extraction + JSON decode.
            let event_id_bytes = event.id.to_bytes();
            // Span the per-event processing tagged with event_id + kind so a
            // tracing-flame capture lets us see which events dominate
            // wall-clock time and how many times each is re-delivered. Kept
            // at debug level so production runs aren't swamped; enable with
            // RUST_LOG=deposits_node::nostr=debug.
            let event_id_short = event.id.to_hex();
            let kind_num_for_span = event.kind.as_u16();
            let _span = tracing::debug_span!(
                "handle_notification",
                event_id = &event_id_short[..16],
                kind = kind_num_for_span,
            )
            .entered();
            {
                let seen = self.seen_events.lock().unwrap();
                if seen.contains(&event_id_bytes)
                    || self
                        .seen_events_prev
                        .lock()
                        .unwrap()
                        .contains(&event_id_bytes)
                {
                    tracing::trace!(event_id = &event_id_short[..16], "dedup'd duplicate");
                    return false;
                }
            }
            self.seen_events.lock().unwrap().insert(event_id_bytes);

            // Use numeric kind value for comparison since Kind::Custom(n) and Kind::Regular(n)
            // are different enum variants but represent the same kind number
            let kind_num = event.kind.as_u16();

            // Per-ledger interest filter: extract ledger ID from tags and check
            // against the interested set. Empty set = accept all.
            let interested = self.interested_ledgers.read().unwrap();
            if !interested.is_empty() && kind_num != 4
            /* EncryptedDirectMessage */
            {
                // Admin / peer-addressed events (#p = our pubkey) bypass the
                // ledger filter — they're meant for us regardless of which
                // ledger they reference. Without this, gift-wrapped admin
                // requests (ledger_open, reserves_create) get dropped as
                // soon as the daemon has any ledger in its interested set.
                // Two valid recipients: the daemon's Nostr-layer pubkey
                // (delegate post-cutover) and, when configured, the operator
                // pubkey itself — the dual-decrypt path handles either, but
                // we still need to *let the event through the gate* first.
                let our_xonly_hex = {
                    let (xo, _) = self.our_pubkey.x_only_public_key();
                    hex::encode(xo.serialize())
                };
                let operator_xonly_hex = self
                    .operator_pubkey
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .map(|pk| pk.to_hex());
                let addressed_to_us = event.tags.iter().any(|tag| {
                    if tag.kind() != TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::P))
                    {
                        return false;
                    }
                    let content = tag.content();
                    content == Some(our_xonly_hex.as_str())
                        || (operator_xonly_hex.is_some()
                            && content == operator_xonly_hex.as_deref())
                });

                if !addressed_to_us {
                    let ledger_id = Self::extract_ledger_id_from_event(&event, kind_num);
                    if let Some(lid) = &ledger_id {
                        if !interested.contains(lid) {
                            if kind_num == KIND_LEDGER_REQUEST {
                                tracing::debug!("Dropping kind {} request for ledger {} (not in interested set: {:?})",
                                    kind_num, lid, interested.iter().collect::<Vec<_>>());
                            }
                            return false; // Not our ledger — drop
                        }
                    }
                    // If no ledger_id could be extracted, let it through (safety)
                }
            }
            drop(interested);

            if event.kind == Kind::EncryptedDirectMessage {
                if let Ok(msg) = self.process_dm(&event) {
                    let _ = self.inbound_tx.send(msg);
                }
            } else if kind_num == KIND_LEDGER_UPDATE {
                if let Ok(update) = self.process_ledger_update(&event) {
                    let _ = self.ledger_tx.send(update);
                }
            } else if kind_num == KIND_LEDGER_REQUEST {
                match self.process_ledger_request(&event) {
                    Ok(request) => {
                        self.route_request(request);
                    }
                    Err(e) => {
                        tracing::warn!(
                            "process_ledger_request failed for event {}: {}",
                            &event.id.to_hex()[..16],
                            e
                        );
                    }
                }
            } else if kind_num == KIND_LEDGER_RESPONSE {
                self.answers.file(&event);
                if let Ok(response) = self.process_ledger_response(&event) {
                    let _ = self.response_tx.send(response);
                }
            } else if kind_num == KIND_LEDGER_DISPUTE {
                if let Ok(dispute) = self.process_ledger_dispute(&event) {
                    let _ = self.dispute_tx.send(dispute);
                }
            } else if kind_num == KIND_FRAUD_PROOF {
                match self.process_fraud_proof(&event) {
                    Ok(fp) => {
                        let _ = self.fraud_proof_tx.send(fp);
                    }
                    // Said, not swallowed: a proof another implementation encodes differently
                    // was dropped here without a word (cl's proof 11, regtest 2026-10-14).
                    Err(e) => tracing::warn!(
                        "Fraud proof event {} from {} dropped: {}",
                        &event.id.to_hex()[..16],
                        &event.pubkey.to_hex()[..16],
                        e
                    ),
                }
            }
            return true;
        }
        false
    }

    /// Extract ledger ID prefix from an event's tags without full parsing.
    /// Updates use `#d` tag, requests/responses/disputes use `#l` tag.
    /// Returns a truncated prefix (for interest filtering, not routing).
    fn extract_ledger_id_from_event(event: &Event, kind_num: u16) -> Option<String> {
        let tag_letter = if kind_num == KIND_LEDGER_UPDATE {
            TAG_LEDGER_ID
        } else {
            TAG_LEDGER_REQ
        };
        event.tags.iter().find_map(|tag| {
            if tag.kind() == TagKind::SingleLetter(tag_letter) {
                tag.content().map(|s| ledger_tag(s).to_string())
            } else {
                None
            }
        })
    }

    /// Rotate the seen_events dedup set (two-generation cleanup).
    /// Call periodically from the run loop to cap memory.
    pub fn rotate_seen_events(&self) {
        let mut seen = self.seen_events.lock().unwrap();
        if seen.len() > 10_000 {
            *self.seen_events_prev.lock().unwrap() = std::mem::take(&mut *seen);
        }
    }

    /// Process an encrypted DM event
    fn process_dm(&self, event: &Event) -> Result<InboundMessage, Error> {
        // Decrypt the content using NIP-04 — try delegate first, fall back
        // to operator key (via Signer) so legacy wallets still work.
        let content = self
            .nip04_decrypt_with_fallback(&event.pubkey, &event.content)
            .map_err(|e| Error::Nostr(format!("Failed to decrypt DM: {}", e)))?;

        // Decode from hex
        let bytes = hex::decode(&content)
            .map_err(|e| Error::Serialization(format!("Invalid hex in message: {}", e)))?;

        // Parse as DepositsMessage
        let msg = DepositsMessage::decode(&bytes)
            .map_err(|e| Error::Serialization(format!("Failed to parse message: {:?}", e)))?;

        // Convert sender nostr pubkey to secp256k1
        // Note: This is lossy - we lose the y-coordinate parity
        // In production, messages should include the full sender pubkey
        let sender_bytes = event.pubkey.to_bytes();
        let mut full_pubkey = [0u8; 33];
        full_pubkey[0] = 0x02; // Assume even y
        full_pubkey[1..].copy_from_slice(&sender_bytes);
        let sender = PublicKey::from_slice(&full_pubkey)
            .map_err(|e| Error::Nostr(format!("Invalid sender pubkey: {}", e)))?;

        Ok(InboundMessage {
            message: msg,
            sender,
            timestamp: event.created_at.as_u64(),
        })
    }

    /// Process a ledger update event
    fn process_ledger_update(&self, event: &Event) -> Result<InboundLedgerUpdate, Error> {
        // Decode content from base64
        let tlv_bytes = BASE64
            .decode(&event.content)
            .map_err(|e| Error::Serialization(format!("Invalid base64 in ledger update: {}", e)))?;

        // Decode TLV to SignedLedgerUpdate — full ledger_id is in the TLV content
        let update = SignedLedgerUpdate::tlv_decode(&tlv_bytes).map_err(|e| {
            Error::Serialization(format!("Failed to decode ledger update: {:?}", e))
        })?;

        let ledger_id = update.ledger_id_hex();

        tracing::trace!(
            "Received ledger update: ledger={}, seq={}, hash={}",
            &ledger_id[..16],
            update.sequence_number,
            &hex::encode(update.content_hash)[..16]
        );

        Ok(InboundLedgerUpdate {
            update,
            ledger_id,
            timestamp: event.created_at.as_u64(),
            event_id: event.id.to_hex(),
        })
    }

    /// Process a ledger request event
    fn process_ledger_request(&self, event: &Event) -> Result<LedgerRequest, Error> {
        // Try gift-unwrap first: if content isn't valid JSON, try to decrypt
        let (tags, content_str, real_sender, is_wrapped) = match serde_json::from_str::<
            serde_json::Value,
        >(&event.content)
        {
            Ok(_) => {
                // Plaintext — use event directly
                (
                    event.tags.clone(),
                    event.content.clone(),
                    event.pubkey.to_hex(),
                    false,
                )
            }
            Err(_) => {
                // Not JSON — try gift-unwrap. This is a NIP-59-*shaped*
                // envelope but uses NIP-04 (not NIP-44) and Kind 20101
                // for the outer wrap; see `send_admin_request` for the
                // rationale and divergences from real NIP-17.
                let seal_json = self
                    .nip04_decrypt_with_fallback(&event.pubkey, &event.content)
                    .map_err(|e| {
                        Error::Nostr(format!("Gift unwrap outer decrypt failed: {}", e))
                    })?;
                let seal: serde_json::Value = serde_json::from_str(&seal_json)
                    .map_err(|e| Error::Nostr(format!("Gift unwrap seal parse failed: {}", e)))?;
                let seal_pubkey_hex = seal["pubkey"]
                    .as_str()
                    .ok_or_else(|| Error::Nostr("Gift unwrap: missing seal pubkey".to_string()))?;
                let seal_pubkey = nostr_sdk::PublicKey::from_hex(seal_pubkey_hex).map_err(|e| {
                    Error::Nostr(format!("Gift unwrap: invalid seal pubkey: {}", e))
                })?;
                let rumor_json = self
                    .nip04_decrypt_with_fallback(
                        &seal_pubkey,
                        seal["content"].as_str().unwrap_or(""),
                    )
                    .map_err(|e| Error::Nostr(format!("Gift unwrap seal decrypt failed: {}", e)))?;
                let rumor: serde_json::Value = serde_json::from_str(&rumor_json)
                    .map_err(|e| Error::Nostr(format!("Gift unwrap rumor parse failed: {}", e)))?;

                // Extract tags from rumor
                let mut rumor_tags = nostr_sdk::event::tag::Tags::new(vec![]);
                if let Some(tags_arr) = rumor.get("tags").and_then(|t| t.as_array()) {
                    for tag_arr in tags_arr {
                        if let Some(strs) = tag_arr.as_array() {
                            let parts: Vec<String> = strs
                                .iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect();
                            if parts.len() >= 2 {
                                rumor_tags = nostr_sdk::event::tag::Tags::new(
                                    rumor_tags
                                        .iter()
                                        .cloned()
                                        .chain(std::iter::once(Tag::custom(
                                            TagKind::custom(&parts[0]),
                                            parts[1..].iter().map(|s| s.as_str()),
                                        )))
                                        .collect(),
                                );
                            }
                        }
                    }
                }
                // The seal's key is the one the envelope proves: only its holder (or we) can
                // encrypt to us under it. The rumor is unsigned and its `pubkey` merely claims, so
                // NIP-59 requires the two to be the same key; taking the rumor's word made anybody
                // the operator or the registered admin.
                if rumor["pubkey"]
                    .as_str()
                    .is_some_and(|p| p != seal_pubkey_hex)
                {
                    return Err(Error::Nostr(
                        "Gift unwrap: the rumor names another sender than its seal".to_string(),
                    ));
                }
                // the key written one way: the denylist and the authorisation checks look the
                // sender up as text
                let real_sender = seal_pubkey.to_hex();
                let content = rumor["content"].as_str().unwrap_or("").to_string();
                tracing::debug!(
                    "Gift-unwrapped request from {}...",
                    &real_sender[..16.min(real_sender.len())]
                );
                (rumor_tags, content, real_sender, true)
            }
        };

        // Extract ledger_id from the l tag
        let ledger_id = tags
            .iter()
            .find_map(|tag| {
                if tag.kind() == TagKind::SingleLetter(TAG_LEDGER_REQ) {
                    tag.content().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .ok_or_else(|| Error::Nostr("Missing l tag in ledger request".to_string()))?;

        // Extract action from the action tag
        let action = tags
            .iter()
            .find_map(|tag| {
                if tag.kind() == TagKind::custom("action") {
                    tag.content().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .ok_or_else(|| Error::Nostr("Missing action tag in ledger request".to_string()))?;

        // Extract DEP-04 subkey delegation tags, if present:
        //   ["v",  "<account xonly hex>"]
        //   ["va", "<schnorr sig hex>"]
        // Signature verification + Kind 10301 policy check happen in the
        // handler — we just surface the raw values here.
        let subkey_account = tags.iter().find_map(|tag| {
            if tag.kind() == TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::V)) {
                tag.content().map(|s| s.to_string())
            } else {
                None
            }
        });
        let subkey_attestation = tags.iter().find_map(|tag| {
            if tag.kind() == TagKind::custom("va") {
                tag.content().map(|s| s.to_string())
            } else {
                None
            }
        });

        // Parse params from content
        let params: serde_json::Value =
            serde_json::from_str(&content_str).unwrap_or(serde_json::Value::Null);

        tracing::trace!(
            "Received ledger request: ledger={}, action={}, event={} wrapped={}",
            ledger_id,
            action,
            &event.id.to_hex()[..16],
            is_wrapped,
        );

        // `#p` addressee (agent-targeted requests). For gift-wrapped
        // requests the outer wrap already enforced addressing (only the
        // recipient can decrypt), so a missing rumor `#p` is fine.
        let addressee = tags.iter().find_map(|tag| {
            if tag.kind() == TagKind::SingleLetter(TAG_PUBKEY) {
                tag.content().map(|s| s.to_string())
            } else {
                None
            }
        });

        Ok(LedgerRequest {
            action,
            ledger_id,
            params,
            event_id: event.id.to_hex(),
            sender: real_sender.clone(),
            timestamp: event.created_at.as_u64(),
            gift_wrap_sender: if is_wrapped { Some(real_sender) } else { None },
            subkey_account,
            subkey_attestation,
            addressee,
        })
    }

    /// Process a ledger response event
    fn process_ledger_response(&self, event: &Event) -> Result<LedgerResponse, Error> {
        // Extract request_id from the e tag
        let request_id = event
            .tags
            .iter()
            .find_map(|tag| {
                if tag.kind() == TagKind::SingleLetter(TAG_EVENT_REF) {
                    tag.content().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .ok_or_else(|| Error::Nostr("Missing e tag in ledger response".to_string()))?;

        // Extract ledger_id from the l tag
        let ledger_id = event
            .tags
            .iter()
            .find_map(|tag| {
                if tag.kind() == TagKind::SingleLetter(TAG_LEDGER_REQ) {
                    tag.content().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();

        // Extract status from the status tag
        let status = event
            .tags
            .iter()
            .find_map(|tag| {
                if tag.kind() == TagKind::custom("status") {
                    tag.content().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "unknown".to_string());

        // Parse response from content. If the content isn't valid JSON, the
        // response may be gift-wrapped (matches `send_ledger_response` with
        // gift_wrap_to set, e.g. replies to admin-class requests): decrypt
        // the outer layer, pull the rumor out of the seal, then parse the
        // rumor's content as LedgerResponse.
        let mut responder = event.pubkey;
        let response_text: String = match serde_json::from_str::<LedgerResponse>(&event.content) {
            Ok(_) => event.content.clone(),
            Err(_) => {
                // Gift-unwrap
                let seal_json = self
                    .nip04_decrypt_with_fallback(&event.pubkey, &event.content)
                    .map_err(|e| {
                        Error::Nostr(format!("response gift unwrap outer failed: {}", e))
                    })?;
                let seal: serde_json::Value = serde_json::from_str(&seal_json).map_err(|e| {
                    Error::Nostr(format!("response gift unwrap seal parse failed: {}", e))
                })?;
                let seal_pubkey_hex = seal["pubkey"].as_str().ok_or_else(|| {
                    Error::Nostr("response gift unwrap: missing seal pubkey".to_string())
                })?;
                let seal_pubkey = nostr_sdk::PublicKey::from_hex(seal_pubkey_hex).map_err(|e| {
                    Error::Nostr(format!("response gift unwrap: invalid seal pubkey: {}", e))
                })?;
                let rumor_json = self
                    .nip04_decrypt_with_fallback(
                        &seal_pubkey,
                        seal["content"].as_str().unwrap_or(""),
                    )
                    .map_err(|e| {
                        Error::Nostr(format!("response gift unwrap seal decrypt failed: {}", e))
                    })?;
                let rumor: serde_json::Value = serde_json::from_str(&rumor_json).map_err(|e| {
                    Error::Nostr(format!("response gift unwrap rumor parse failed: {}", e))
                })?;
                // The wrap is signed by a throwaway key: who answered is the seal's key, which
                // the decryption above proves (only it and we derive that shared secret).
                responder = seal_pubkey;
                // The rumor carries the response payload as `content` (see
                // send_ledger_response's gift-wrap branch).
                rumor["content"].as_str().unwrap_or_default().to_string()
            }
        };

        let mut response: LedgerResponse =
            serde_json::from_str(&response_text).unwrap_or_else(|_| LedgerResponse {
                success: status == "ok",
                result: None,
                error: Some("Failed to parse response".to_string()),
                request_id: String::new(),
                ledger_id: String::new(),
                event_id: String::new(),
                timestamp: 0,
                responder_pubkey: None,
                delegation: None,
            });

        response.request_id = request_id.clone();
        response.ledger_id = ledger_id;
        response.event_id = event.id.to_hex();
        response.timestamp = event.created_at.as_u64();
        // Nostr-SDK has already verified the event signature on the
        // way in, so `event.pubkey` is the trustworthy responder ID.
        response.responder_pubkey = Some(responder);
        if let Some((keys, proven, about)) = self.awaited.lock().unwrap().get(&request_id) {
            // DEP-04 §Delegated responders: the answer may carry its operator's word for the key
            // that signed it. Only the operator's counts: the first key we were told to expect,
            // when the ledger's chain was verified.
            let vouched = *proven
                && keys.first().is_some_and(|operator| {
                    response
                        .delegation
                        .as_ref()
                        .is_some_and(|d| delegation_names(d, operator, about, &responder))
                });
            if !keys.contains(&responder) && !vouched {
                self.unvouched
                    .lock()
                    .unwrap()
                    .insert(request_id.clone(), responder.to_hex());
                tracing::warn!(
                    "dropped a response to {}... from {}: not who we asked",
                    &request_id[..16.min(request_id.len())],
                    &responder.to_hex()[..16]
                );
                return Err(Error::Nostr("response from a stranger".to_string()));
            }
        }

        tracing::trace!(
            "Received ledger response: request={}, status={}, event={}",
            &request_id[..16.min(request_id.len())],
            status,
            &event.id.to_hex()[..16]
        );
        // Note: action not available in response, using "unknown"
        metrics::record_response_received("unknown", response.success);

        Ok(response)
    }

    /// Process a ledger dispute event
    fn process_ledger_dispute(&self, event: &Event) -> Result<LedgerDispute, Error> {
        // Parse dispute from content
        let mut dispute: LedgerDispute = serde_json::from_str(&event.content)
            .map_err(|e| Error::Serialization(format!("Failed to parse dispute: {}", e)))?;

        dispute.event_id = event.id.to_hex();
        dispute.timestamp = event.created_at.as_u64();

        tracing::warn!(
            "Received ledger dispute: ledger={}, reason={}, from={}, event={}",
            dispute.ledger_id,
            dispute.reason,
            dispute.disputer_pubkey.get(..16).unwrap_or("?"),
            &event.id.to_hex()[..16]
        );

        Ok(dispute)
    }

    pub fn process_fraud_proof(&self, event: &Event) -> Result<FraudProofEvent, Error> {
        let broadcast: deposits_protocol::fraud::FraudBroadcast =
            serde_json::from_str(&event.content)
                .map_err(|e| Error::Serialization(format!("Failed to parse fraud proof: {}", e)))?;

        // Structural verification (chain links connect properly)
        if let Err(e) = broadcast.verify_chain_structure() {
            return Err(Error::Protocol(format!("Invalid fraud proof chain: {}", e)));
        }

        tracing::warn!(
            "Received fraud proof: type={:?}, accused={}, ledger={}, from={}",
            broadcast.proof.proof_type,
            &broadcast.proof.accused[..16.min(broadcast.proof.accused.len())],
            &broadcast.proof.ledger_id[..16.min(broadcast.proof.ledger_id.len())],
            &event.pubkey.to_hex()[..16]
        );

        Ok(FraudProofEvent {
            broadcast,
            event_id: event.id.to_hex(),
            sender: event.pubkey.to_hex(),
        })
    }

    /// Receive the next inbound message (non-blocking)
    pub fn try_recv(&self) -> Option<InboundMessage> {
        self.inbound_rx.lock().unwrap().try_recv().ok()
    }

    /// Receive the next ledger update (non-blocking)
    pub fn try_recv_ledger_update(&self) -> Option<InboundLedgerUpdate> {
        self.ledger_rx.lock().unwrap().try_recv().ok()
    }

    /// Receive the next ledger request (non-blocking)
    pub fn try_recv_request(&self) -> Option<LedgerRequest> {
        self.request_rx.lock().unwrap().try_recv().ok()
    }

    /// Receive the next *priority* (quorum cosign) request (non-blocking).
    /// The main loop drains this ahead of `try_recv_request` so cosign requests
    /// don't queue behind a wallet-request flood and age past their deadline.
    pub fn try_recv_priority_request(&self) -> Option<LedgerRequest> {
        self.priority_request_rx.lock().unwrap().try_recv().ok()
    }

    /// Whether an action belongs in the priority (quorum cosign) lane. Cosign
    /// requests carry a ~2s staleness deadline (`inbound.rs`); burying them
    /// behind wallet traffic drops us below the cosignature threshold.
    pub fn is_priority_request(action: &str) -> bool {
        matches!(action, "cosign_update" | "cosign_offer" | "cosign_invoice")
    }

    /// Route a parsed request to the priority or normal lane by action.
    fn route_request(&self, request: LedgerRequest) {
        if Self::is_priority_request(&request.action) {
            let _ = self.priority_request_tx.send(request);
        } else {
            let _ = self.request_tx.send(request);
        }
    }

    /// Queue a request for processing (used by polling fallback)
    pub fn queue_request(&self, request: LedgerRequest) {
        self.route_request(request);
    }

    /// Receive the next ledger response (non-blocking)
    pub fn try_recv_response(&self) -> Option<LedgerResponse> {
        self.response_rx.lock().unwrap().try_recv().ok()
    }

    /// Receive the next ledger dispute (non-blocking)
    pub fn try_recv_dispute(&self) -> Option<LedgerDispute> {
        self.dispute_rx.lock().unwrap().try_recv().ok()
    }

    pub fn try_recv_fraud_proof(&self) -> Option<FraudProofEvent> {
        self.fraud_proof_rx.lock().unwrap().try_recv().ok()
    }

    /// Disconnect from all relays
    pub async fn disconnect(&self) {
        self.client.disconnect().await.ok();
    }

    /// Get relay connection status: (connected_count, total_count, details)
    pub async fn relay_status(&self) -> (usize, usize, Vec<(String, String)>) {
        let relays = self.client.relays().await;
        let total = relays.len();
        let connected = relays
            .values()
            .filter(|r| r.status() == nostr_sdk::RelayStatus::Connected)
            .count();
        let details: Vec<_> = relays
            .iter()
            .map(|(url, r)| (url.to_string(), format!("{:?}", r.status())))
            .collect();
        (connected, total, details)
    }
}

/// Which of a ledger's updates to ask a relay for; what is empty asks for any.
#[derive(Debug, Clone, Default)]
pub struct UpdatesWhere<'a> {
    /// Operations, by discriminant (tag `t`).
    pub ops: &'a [u8],
    /// Sequences (tag `n`).
    pub seqs: &'a [u64],
    /// A deposit they name (tag `i`).
    pub deposit: Option<[u8; 16]>,
    /// The keys that published them, which need not be their operator's.
    pub senders: &'a [nostr_sdk::PublicKey],
    pub since: Option<u64>,
    /// This many of the newest, and no more.
    pub newest: Option<usize>,
}

/// An update as a relay returned it.
#[derive(Debug, Clone)]
pub struct SentUpdate {
    pub update: deposits_protocol::types::SignedLedgerUpdate,
    pub sender: nostr_sdk::PublicKey,
    pub at: u64,
}

/// Builder for NostrTransport with configuration options
/// The update a Kind 9100 `event` carries, if it is authentic and of `ledger_id`.
fn authentic_update_of(
    event: &Event,
    ledger_id: &str,
) -> Option<deposits_protocol::types::SignedLedgerUpdate> {
    use ::base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    let bytes = BASE64.decode(&event.content).ok()?;
    let update = deposits_protocol::types::SignedLedgerUpdate::decode_authentic(&bytes).ok()?;
    (update.ledger_id_hex() == ledger_id).then_some(update)
}

pub struct NostrTransportBuilder {
    secret_key: SecretKey,
    relays: Vec<String>,
    slow_relays: Vec<String>,
    skip_nostr_verify: bool,
}

impl NostrTransportBuilder {
    pub fn new(secret_key: SecretKey) -> Self {
        Self {
            secret_key,
            relays: Vec::new(),
            slow_relays: Vec::new(),
            skip_nostr_verify: false,
        }
    }

    pub fn relay(mut self, url: impl Into<String>) -> Self {
        self.relays.push(url.into());
        self
    }

    pub fn relays(mut self, urls: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.relays.extend(urls.into_iter().map(|s| s.into()));
        self
    }

    pub fn slow_relay(mut self, url: impl Into<String>) -> Self {
        self.slow_relays.push(url.into());
        self
    }

    pub fn skip_nostr_verify(mut self, skip: bool) -> Self {
        self.skip_nostr_verify = skip;
        self
    }

    pub async fn build(self) -> Result<NostrTransport, Error> {
        NostrTransport::new_with_slow(
            self.secret_key,
            self.relays,
            self.slow_relays,
            self.skip_nostr_verify,
        )
        .await
    }
}

/// The payment hashes `op` credits, for an update's `payment_hash` tags: its own when it is an
/// `InvoiceCredit`, and one per credit it carries when it is a `Batch`.
fn credited_payment_hashes(op: &deposits_protocol::messages::LedgerOperation) -> Vec<[u8; 32]> {
    op.leaves()
        .iter()
        .filter_map(|leaf| match leaf {
            deposits_protocol::messages::LedgerOperation::InvoiceCredit {
                payment_hash, ..
            } => Some(*payment_hash),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod batch_tag_tests {
    use super::credited_payment_hashes;
    use deposits_protocol::messages::LedgerOperation;

    #[test]
    fn a_batch_is_tagged_with_every_payment_it_credits() {
        let credit = |n: u8| LedgerOperation::InvoiceCredit {
            payment_hash: [n; 32],
            deposit_id: [n; 16],
            amount: 1,
            invoice_id: String::new(),
            sequence_number: 0,
            wallet_authorization: None,
            commitment: None,
        };
        assert_eq!(credited_payment_hashes(&credit(1)), vec![[1; 32]]);
        let batch =
            LedgerOperation::Batch(vec![credit(1), LedgerOperation::LedgerClose, credit(2)]);
        assert_eq!(credited_payment_hashes(&batch), vec![[1; 32], [2; 32]]);
        assert!(credited_payment_hashes(&LedgerOperation::LedgerClose).is_empty());
    }
}

#[cfg(test)]
mod sign_as_operator_tests {
    use super::*;

    /// No signer: our own key while no operator is set, or the one set is ours; an error when the
    /// operator is another key.
    #[tokio::test]
    async fn without_a_signer_only_our_own_key_signs_as_the_operator() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let ours = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
        let other = bitcoin::secp256k1::SecretKey::from_slice(&[8; 32]).unwrap();
        let t = NostrTransport::new(ours, Vec::new()).await.unwrap();
        let note = || EventBuilder::text_note("x");
        let e = t.sign_as_operator(note()).await.unwrap();
        assert_eq!(e.pubkey, t.keys.public_key(), "no operator set: our own key");
        t.set_operator_pubkey(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &ours));
        assert_eq!(t.sign_as_operator(note()).await.unwrap().pubkey, t.keys.public_key());
        t.set_operator_pubkey(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &other));
        assert!(t.sign_as_operator(note()).await.is_err(), "another operator, no signer");
    }
}

#[cfg(test)]
mod custody_lottery_reveal_tests {
    use super::*;

    #[test]
    fn custody_lottery_reveal_json_roundtrip() {
        // Locks down the on-the-wire JSON shape of CustodyLotteryReveal —
        // any rename or field reorder would break wire compat with peers
        // running an older release. Skipped fields (event_id, timestamp)
        // must reset to defaults on parse.
        let r = CustodyLotteryReveal {
            member_pubkey: "02".to_string() + &"00".repeat(32),
            ledger_id: "abc123".into(),
            preimage_hex: "deadbeef".to_string() + &"00".repeat(15),
            signature: "ff".repeat(64),
            event_id: "should-not-serialize".into(),
            timestamp: 999,
            author: "not-serialized".into(),
        };

        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("\"member_pubkey\""));
        assert!(json.contains("\"ledger_id\""));
        assert!(json.contains("\"preimage_hex\""));
        assert!(json.contains("\"signature\""));
        assert!(
            !json.contains("\"event_id\""),
            "event_id must be #[serde(skip)]"
        );
        assert!(
            !json.contains("\"timestamp\""),
            "timestamp must be #[serde(skip)]"
        );

        let parsed: CustodyLotteryReveal = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.member_pubkey, r.member_pubkey);
        assert_eq!(parsed.ledger_id, r.ledger_id);
        assert_eq!(parsed.preimage_hex, r.preimage_hex);
        assert_eq!(parsed.signature, r.signature);
        assert_eq!(parsed.event_id, "");
        assert_eq!(parsed.timestamp, 0);
    }

    #[test]
    fn custody_lottery_reveal_kind_is_durable() {
        // KIND_CUSTODY_LOTTERY_REVEAL must be in the 1000-9999 range so
        // relays retain the events. Other disputants need to fetch
        // these reveals well after publish; ephemeral kinds (20000+)
        // would be auto-deleted by the relay.
        assert!(
            (1000..=9999).contains(&KIND_CUSTODY_LOTTERY_REVEAL),
            "KIND_CUSTODY_LOTTERY_REVEAL ({}) must be in the durable range",
            KIND_CUSTODY_LOTTERY_REVEAL
        );
        // Sits in the dispute-related cluster (9100-9106).
        assert_eq!(KIND_CUSTODY_LOTTERY_REVEAL, 9106);
    }

    /// cl-deposits' Kind 9106 reveal for ledger C on the signet devnet
    /// (member cld3): its signature verifies over
    /// `custody_lottery_reveal_digest`, so the daemon's reveals, signed over
    /// the same digest, are ones cl accepts; and its content parses.
    #[test]
    fn custody_lottery_reveal_digest_matches_cl_deposits() {
        use bitcoin::secp256k1::{schnorr, Message, PublicKey, Secp256k1};
        let content = r#"{"member_pubkey":"0249323bfc17e1df7c0c7c17494031cf51ba6a71fee6c7e0a9425a7cb3bdf0b7a3","ledger_id":"eff805009bb9a7e3bd31dd24cf93ec3b08ac0dac24e81c27abb3b27a03a2db1a","preimage_hex":"7f387fb7348a65c032588108023f55037b","signature":"d498e9ff47bbe535d8e5bd97d57e736838d3d2f6c48c2d4d12c9b7a20f531601bb4e443ed232406b9573495c8ff4e5396dfaa25ef8fbe95c42ab19c077c6e8ea"}"#;
        let reveal: CustodyLotteryReveal = serde_json::from_str(content).unwrap();
        let preimage = hex::decode(&reveal.preimage_hex).unwrap();
        assert_eq!(preimage.len(), 17);
        let member: PublicKey = reveal.member_pubkey.parse().unwrap();
        let sig = schnorr::Signature::from_slice(&hex::decode(&reveal.signature).unwrap()).unwrap();
        let digest = custody_lottery_reveal_digest(&reveal.ledger_id, &preimage);
        Secp256k1::verification_only()
            .verify_schnorr(
                &sig,
                &Message::from_digest(digest),
                &member.x_only_public_key().0,
            )
            .expect("cl's reveal signature verifies over our digest");
    }
}

#[cfg(test)]
mod ledger_advertisement_tests {
    use super::*;

    #[test]
    fn minimum_fees_converts_annualized_to_per_period() {
        // The advertisement stores `annualized_fixed_msats` as msats/year,
        // but `validate_fee_minimum` compares against per-period — so this
        // accessor MUST do the division. Returning the raw annualized
        // number inflates the floor by the periods-per-year factor.
        // Regression-locks the wallet-deposit-open path for operators
        // who haven't written an `operator_policy.json` yet.
        let mut ad = LedgerAdvertisement::new(
            "0".repeat(64),
            "0".repeat(66),
            String::new(),
            "regtest".into(),
        );
        ad.annual_fee_bps = 50;
        ad.annualized_fixed_msats = 2_500_000; // 2500 sats/year
        ad.fee_period_blocks = 2016; // ≈ 2 weeks → 26 periods/year

        let (bps, fixed_per_period) = ad.minimum_fees();
        assert_eq!(bps, 50);
        // 52560 / 2016 = 26 periods/year; 2_500_000 / 26 = 96_153 msats/period
        assert_eq!(fixed_per_period, 96_153);
    }
}

#[cfg(test)]
mod relay_deaf_guard_tests {
    use super::*;

    /// The operator's standing inbound filters must cover requests (the kind
    /// that goes "deaf" and strands the swarm) plus responses, updates,
    /// disputes, and fraud proofs. `refresh_global_subscription` re-issues
    /// exactly these on reconnect, so a dropped filter here is what would let a
    /// daemon publish ads but answer nothing.
    #[test]
    fn global_filters_cover_the_inbound_kinds() {
        let filters = NostrTransport::global_filters();
        assert_eq!(filters.len(), 5, "expected 5 global filters");
        let mut kinds: Vec<u16> = filters
            .iter()
            .flat_map(|f| f.kinds.iter().flatten().map(|k| k.as_u16()))
            .collect();
        kinds.sort_unstable();
        assert_eq!(
            kinds,
            vec![
                KIND_LEDGER_UPDATE,   // 9100
                KIND_FRAUD_PROOF,     // 9101
                KIND_LEDGER_DISPUTE,  // 9103
                KIND_LEDGER_REQUEST,  // 20101 — the relay-deaf-critical one
                KIND_LEDGER_RESPONSE, // 20102
            ],
        );
        // Every filter must carry a `since` so a refresh only pulls a tiny
        // forward window, not a full history re-dump (which risks EAGAIN drops).
        assert!(
            filters.iter().all(|f| f.since.is_some()),
            "all filters need a `since`"
        );
    }
}

/// What `fetch_events_paginated` should do after fetching one page.
#[derive(Debug, PartialEq, Eq)]
enum PagedFetchStep {
    /// Fetch another page with `until` lowered to this timestamp (seconds).
    Continue { until_secs: u64 },
    /// Stop — the full result set has been walked (or the runaway cap tripped).
    Stop,
}

/// Pure loop-control for backward `until` pagination of a newest-first,
/// cap-limited relay. `fresh` is the count of NEW (deduped) events in the page
/// just fetched; `oldest_secs` the oldest `created_at` in it.
///
/// It terminates on a stall (a short run of pages with no new events), NOT on
/// page size — the relay caps each query below our requested limit, so a short
/// page is normal. Depending on page size here is exactly the bug that made a
/// single capped page look like the whole ledger, so depositors never saw the
/// genesis/QuorumBegin and couldn't open a deposit.
fn plan_paged_fetch(
    fresh: usize,
    oldest_secs: Option<u64>,
    pages: u32,
    max_pages: u32,
    stalls: &mut u32,
) -> PagedFetchStep {
    if fresh == 0 {
        *stalls += 1;
        if *stalls > 3 {
            return PagedFetchStep::Stop;
        }
    } else {
        *stalls = 0;
    }
    if pages >= max_pages {
        return PagedFetchStep::Stop;
    }
    // A page with nothing new sat entirely inside seconds we have already
    // walked: the relay returns the newest `limit` events at or before `until`,
    // so asking for the same `until` again returns the same page. When one
    // second holds a full page (a heal pass publishes 500 updates in the same
    // second) that page was all the walk ever saw below it, and the "stall"
    // ended the walk there: heal then saw 22k of a 141k-update chain, judged
    // the rest missing, and re-published it 500 at a time in one second —
    // building the next wall. Step past the second instead.
    match oldest_secs {
        Some(s) if fresh == 0 => PagedFetchStep::Continue {
            until_secs: s.saturating_sub(1),
        },
        Some(s) => PagedFetchStep::Continue { until_secs: s },
        None => PagedFetchStep::Stop,
    }
}

#[cfg(test)]
mod paged_fetch_tests {
    use super::{plan_paged_fetch, PagedFetchStep};

    /// The core regression: a full page that the relay capped below our
    /// requested limit must keep paging, not be read as end-of-data.
    #[test]
    fn capped_full_page_keeps_paging() {
        let mut stalls = 0;
        assert_eq!(
            plan_paged_fetch(500, Some(1_000), 1, 10_000, &mut stalls),
            PagedFetchStep::Continue { until_secs: 1_000 }
        );
    }

    #[test]
    fn stops_after_a_run_of_empty_pages() {
        let mut stalls = 0;
        for _ in 0..3 {
            assert_eq!(
                plan_paged_fetch(0, Some(7), 5, 10_000, &mut stalls),
                PagedFetchStep::Continue { until_secs: 6 }
            );
        }
        assert_eq!(
            plan_paged_fetch(0, Some(7), 5, 10_000, &mut stalls),
            PagedFetchStep::Stop
        );
    }

    #[test]
    fn fresh_events_reset_stall_counter() {
        let mut stalls = 0;
        plan_paged_fetch(0, Some(9), 1, 10_000, &mut stalls);
        plan_paged_fetch(0, Some(8), 2, 10_000, &mut stalls);
        assert_eq!(stalls, 2);
        plan_paged_fetch(300, Some(7), 3, 10_000, &mut stalls);
        assert_eq!(stalls, 0);
    }

    #[test]
    fn a_page_with_nothing_new_steps_past_its_second() {
        // 500 events in one second: the next inclusive-until page is the same
        // 500, nothing new — the walk must continue below that second.
        let mut stalls = 0;
        assert_eq!(
            plan_paged_fetch(500, Some(1_000), 1, 10_000, &mut stalls),
            PagedFetchStep::Continue { until_secs: 1_000 }
        );
        assert_eq!(
            plan_paged_fetch(0, Some(1_000), 2, 10_000, &mut stalls),
            PagedFetchStep::Continue { until_secs: 999 }
        );
        assert_eq!(
            plan_paged_fetch(200, Some(990), 3, 10_000, &mut stalls),
            PagedFetchStep::Continue { until_secs: 990 }
        );
        assert_eq!(stalls, 0, "progress below the wall resets the stall count");
    }

    #[test]
    fn runaway_cap_stops() {
        let mut stalls = 0;
        assert_eq!(
            plan_paged_fetch(500, Some(1), 10_000, 10_000, &mut stalls),
            PagedFetchStep::Stop
        );
    }

    #[test]
    fn missing_oldest_stops() {
        let mut stalls = 0;
        assert_eq!(
            plan_paged_fetch(1, None, 1, 10_000, &mut stalls),
            PagedFetchStep::Stop
        );
    }
}

#[cfg(test)]
mod ledger_req_filter_tests {
    use super::*;

    fn ids(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{:064x}", i)).collect()
    }

    /// ref6's 339 ledgers (regtest, 2026-12-11) were 339 filters, past every relay's REQ cap.
    /// Chunked, they are two filters, and together they still name every ledger exactly once.
    #[test]
    fn many_ledgers_fit_in_few_filters_and_lose_none() {
        let since = nostr_sdk::Timestamp::from(1_000u64);
        for n in [0usize, 1, 255, 256, 257, 339, 1000] {
            let want = ids(n);
            let filters = ledger_req_filters(Kind::Custom(KIND_LEDGER_REQUEST), &want, since);
            assert_eq!(
                filters.len(),
                n.div_ceil(MAX_LEDGER_IDS_PER_FILTER),
                "n={}",
                n
            );
            assert!(
                filters.len() <= 20,
                "n={} would be CLOSED by beacon's default cap",
                n
            );
            let mut got: Vec<String> = Vec::new();
            for f in &filters {
                let tags = f
                    .generic_tags
                    .get(&TAG_LEDGER_REQ)
                    .expect("#l on every filter");
                assert!(tags.len() <= MAX_LEDGER_IDS_PER_FILTER);
                got.extend(tags.iter().cloned());
                assert_eq!(f.since, Some(since));
                assert!(f
                    .kinds
                    .as_ref()
                    .unwrap()
                    .contains(&Kind::Custom(KIND_LEDGER_REQUEST)));
            }
            got.sort();
            assert_eq!(got, want, "n={}", n);
        }
    }
}

#[cfg(test)]
mod read_page_tests {
    use super::*;
    use nostr_sdk::{pool::RelayNotification, RelayMessage, RelayStatus};
    use tokio::sync::broadcast;

    fn event(n: u64) -> Event {
        EventBuilder::new(Kind::Custom(KIND_LEDGER_UPDATE), n.to_string())
            .sign_with_keys(&Keys::generate())
            .unwrap()
    }
    fn of(id: &SubscriptionId, e: Event) -> RelayNotification {
        RelayNotification::Message { message: RelayMessage::event(id.clone(), e) }
    }
    fn eose(id: &SubscriptionId) -> RelayNotification {
        RelayNotification::Message { message: RelayMessage::eose(id.clone()) }
    }
    const T: std::time::Duration = std::time::Duration::from_millis(300);

    /// A page is what came before its EOSE; another subscription's EOSE ends nothing.
    #[tokio::test]
    async fn a_page_ends_at_its_own_eose() {
        let (tx, mut rx) = broadcast::channel(64);
        let (id, other) = (SubscriptionId::generate(), SubscriptionId::generate());
        tx.send(of(&id, event(1))).unwrap();
        tx.send(eose(&other)).unwrap();
        tx.send(of(&other, event(9))).unwrap();
        tx.send(of(&id, event(2))).unwrap();
        tx.send(eose(&id)).unwrap();
        let got = read_page(&mut rx, &id, T).await.unwrap();
        assert_eq!(got.iter().map(|e| e.content.as_str()).collect::<Vec<_>>(), ["1", "2"]);
    }

    /// Each way a page can end without its EOSE is no answer. Lagging was the pool's: its fetch
    /// said Ok with what had come.
    #[tokio::test]
    async fn a_page_without_its_eose_is_no_answer() {
        let id = SubscriptionId::generate();
        let cases: Vec<(&str, Vec<RelayNotification>)> = vec![
            ("nothing came", vec![]),
            ("events, no EOSE", vec![of(&id, event(1)), of(&id, event(2))]),
            ("disconnected", vec![of(&id, event(1)), RelayNotification::RelayStatus { status: RelayStatus::Disconnected }]),
            ("terminated", vec![RelayNotification::RelayStatus { status: RelayStatus::Terminated }]),
            ("shut down", vec![of(&id, event(1)), RelayNotification::Shutdown]),
            ("closed by the relay", vec![RelayNotification::Message {
                message: RelayMessage::closed(id.clone(), "error: too many"),
            }]),
        ];
        for (what, sent) in cases {
            let (tx, mut rx) = broadcast::channel(64);
            for n in sent {
                tx.send(n).unwrap();
            }
            let got = read_page(&mut rx, &id, T).await;
            assert!(got.is_err(), "{what}: {:?}", got.map(|v| v.len()));
        }
        // lagged: more came than the channel holds, EOSE among them
        let (tx, mut rx) = broadcast::channel(4);
        for i in 0..10 {
            tx.send(of(&id, event(i))).unwrap();
        }
        tx.send(eose(&id)).unwrap();
        let got = read_page(&mut rx, &id, T).await;
        assert!(got.is_err(), "lagged: {:?}", got.map(|v| v.len()));
        // the channel closed
        let (tx, mut rx) = broadcast::channel(4);
        tx.send(of(&id, event(1))).unwrap();
        drop(tx);
        assert!(read_page(&mut rx, &id, T).await.is_err(), "closed");
    }
}

#[cfg(test)]
mod request_nonce_tests {
    use super::*;

    /// DEP-04: two requests alike in ledger, action and content, signed in one second by one
    /// key, are two events.
    #[test]
    fn two_requests_alike_in_one_second_are_two_events() {
        let keys = Keys::generate();
        let at = Timestamp::from(1_800_000_000u64);
        let build = || {
            EventBuilder::new(Kind::Custom(KIND_LEDGER_REQUEST), "{}")
                .tag(Tag::custom(TagKind::SingleLetter(TAG_LEDGER_REQ), ["ab"]))
                .tag(Tag::custom(TagKind::custom("action"), ["deposit_credit"]))
                .tag(request_nonce_tag())
                .custom_created_at(at)
                .sign_with_keys(&keys)
                .unwrap()
        };
        let (a, b) = (build(), build());
        assert_ne!(a.id, b.id);
        let r = a.tags.iter().find(|t| t.as_slice()[0] == "r").expect("the r tag");
        let v = &r.as_slice()[1];
        assert_eq!(v.len(), 16);
        assert!(v.bytes().all(|c| c.is_ascii_hexdigit()));
    }
}
