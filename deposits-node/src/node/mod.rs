// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Node implementation that ties together wallet, nostr, and lightning

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{PublicKey, Secp256k1};
use bitcoin::Network;
use deposits_core::ledger::Ledger;
use deposits_core::message_validation::HandlerContext;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::{
    compute_deposit_id, Deposit, DepositId, DepositOffer, DepositOfferStatus, DescriptorWitness,
    FeeStructure, OnChainWithdrawal, OnChainWithdrawalStatus, WithdrawalCompleteResult,
    WithdrawalLockResult,
};
use deposits_core::TlvDecode;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::mpsc;

use crate::handler::{DepositsHandler, OutboundMessage};

/// Fast hex encoding for PublicKey (avoids byte-by-byte fmt::LowerHex overhead).
#[inline]
fn pubkey_hex(pk: &PublicKey) -> String {
    hex::encode(pk.serialize())
}
use crate::metrics;
use crate::nostr::{InboundMessage, NostrTransport};
use crate::wallet::Wallet;
use crate::Error;

/// Maximum number of keys a node will stage for its ledger, members and standbys: the largest shape of
/// DEP-23 §2 is 7 + 4 (at 8 a 5 + 4 could not be staged: one-vault devnet, 2026-12-30).
/// Beyond this limit, add_quorum_member requests will be rejected.
pub const MAX_QUORUM_MEMBERS: usize = 11;

/// Default `quorum_expiry` window applied by `quorum begin` when the
/// operator doesn't pass `--quorum-expiry-blocks`. 4320 blocks ≈ 30
/// days at Bitcoin's 10-minute target. Long enough that routine
/// operation never hits the lifecycle cascade unintentionally; short
/// enough that an abandoned ledger lands in `auto_dispute_expired_quorums`
/// territory before customer funds get stuck.
///
/// Operators with stronger uptime can override per-rotation via the
/// CLI flag; tests that need a short-lived quorum (e.g.
/// `lifecycle_self_rescue`) also use the override.
pub const DEFAULT_QUORUM_EXPIRY_BLOCKS: u32 = 4320;

/// Configuration for the deposits-node node
#[derive(Clone)]
pub struct NodeConfig {
    /// Seed for wallet/identity (32 bytes)
    pub seed: [u8; 32],

    /// Bitcoin network
    pub network: Network,

    /// Electrum server URL
    pub electrum_url: String,

    /// Nostr relay URLs (fast relays for subscriptions + publishing)
    pub relays: Vec<String>,

    /// Slow (durable) relay URLs for gap-fill fetch_events only
    pub slow_relays: Vec<String>,

    /// Data directory
    pub data_dir: PathBuf,

    /// Operator name for advertisements (optional)
    pub operator_name: Option<String>,

    /// Use fast polling intervals (for regtest/testing)
    /// When enabled: periodic=5s, poll=5s, reload=2s
    /// When disabled: periodic=60s, poll=30s, reload=5s
    pub fast_poll: bool,

    /// Skip Schnorr signature verification of incoming Nostr events.
    /// Only use with trusted relays (e.g., local/private relays).
    pub skip_nostr_verify: bool,

    /// If `Some`, the daemon connects to a `deposits-signer` process at
    /// `socket_path` for operator-protocol signs (BIP-340 / ECDSA / ECDH /
    /// IssueNostrSecret). The signer's transport pubkey is pinned at
    /// connect; the daemon persists its own transport keypair under
    /// `data_dir/transport_secret`. Mutually exclusive with
    /// LocalSigner-from-seed (which is what the daemon does when this is
    /// `None`).
    ///
    /// The wallet (BDK) still derives from `seed` regardless — the
    /// watch-only descriptor split is its own follow-up.
    pub signer: Option<RemoteSignerConfig>,

    /// Where a daemon that holds its own key keeps its signed marks
    /// (`crate::signed_marks`); `None`: `anti_equivocation.json` in the data dir. Kept where the
    /// data dir's backups are not, it is what says a restored data dir is behind.
    pub signed_marks: Option<PathBuf>,

    /// How many days before `quorum_expiry` the daemon should auto-rotate
    /// the quorum. The auto-refresh task triggers when
    /// `current_block + rotate_before_expiry_days × 144 ≥ quorum_expiry`,
    /// matching the same staleness check `quorum refresh` uses for its
    /// `--threshold-blocks` flag (just expressed in days for ergonomics).
    ///
    /// Default: `3` days. Tuning: shorter = tighter on-chain protection
    /// (less time spent in the post-expiry CLTV cascade window per the
    /// new tier design); longer = more headroom for offline cosigners
    /// to come back. Three days lets cosigners miss two cycles of a
    /// 24-hour cron and still come back before the cascade opens.
    pub rotate_before_expiry_days: u32,

    /// If `Some`, daemon registers with a deposits-hub control plane
    /// over gift-wrapped nostr DMs (see `crate::hub`). The pubkey is
    /// the hub's 32-byte x-only nostr identity; relays are where the
    /// hub listens. Both must be set for registration to fire.
    pub hub: Option<HubConfig>,
}

/// Daemon ↔ hub control-plane wiring.
#[derive(Debug, Clone)]
pub struct HubConfig {
    /// 32-byte x-only nostr pubkey of the hub.
    pub pubkey_hex: String,
    /// Relays the hub listens on (gift-wraps fan out across all).
    pub relays: Vec<String>,
}

/// Configuration for the daemon ↔ signer link.
#[derive(Debug, Clone)]
pub struct RemoteSignerConfig {
    /// Path to the signer's Unix socket.
    pub socket_path: PathBuf,
    /// Pinned signer transport pubkey (33-byte compressed). If the
    /// signer's `HelloAck` doesn't sign with this key, the daemon
    /// refuses to proceed.
    pub signer_pubkey: bitcoin::secp256k1::PublicKey,
}

/// Result of rotating reserves to quorum-based Taproot spending
#[derive(Debug, Clone)]
pub struct RotateReservesResult {
    /// The transaction ID of the rotation transaction
    pub txid: String,

    /// The new Taproot reserves address
    pub new_address: String,

    /// Amount in satoshis
    pub amount_sats: u64,

    /// Number of quorum members in the new output
    pub quorum_member_count: usize,

    /// Block height when first quorum member expires (operator-only unlock)
    pub quorum_expiry: u32,

    /// The ledger hash committed to in the new Taproot tree
    pub ledger_hash: [u8; 32],
}

/// Result of a co-sign request from a quorum member
#[derive(Debug, Clone)]
pub struct CoSignResult {
    /// The co-signer's ECDSA signature over (cosign_data || member_ledger_hash)
    pub cosign_signature: [u8; 64],

    /// The public key of the quorum member who co-signed
    pub cosigner_pubkey: PublicKey,

    /// The current hash of the quorum member's own ledger at time of signing
    /// This binds the co-signature to the member's ledger state
    pub member_ledger_hash: [u8; 32],

    /// Distributed tracing timestamps (microseconds since epoch)
    pub t1_recv_us: Option<u64>,
    pub t2_send_us: Option<u64>,
}

/// Collector for majority cosignatures.
/// Accumulates responses from quorum members until threshold is reached.
/// With `cosign_data` it keeps only signatures that verify over it, so a round
/// kept past its deadline (DEP-05 §Cosign rounds) holds nothing a retry must undo.
struct CosignCollector {
    threshold: usize,
    cosign_data: Option<Vec<u8>>,
    results: std::sync::Mutex<Vec<CoSignResult>>,
    seen_pubkeys: std::sync::Mutex<std::collections::HashSet<[u8; 33]>>,
    notify: tokio::sync::Notify,
    /// Refusals of this draft's height as too old (`cosign_restage::is_stale_refusal`), and the
    /// last such reason: the round reports them so the draft is re-staged rather than resent.
    stale_refusals: std::sync::Mutex<(usize, String)>,
    /// Whether a refusal of this round has had us read our tip again (`note_cosign_refusal`).
    tip_read: std::sync::atomic::AtomicBool,
    /// Whose signatures count, when a quorum cosigns this update. An update carrying anyone
    /// else's is refused whole, so a signature from outside, valid or not, must never be taken:
    /// any key that answered a round would otherwise stop the ledger.
    eligible: std::sync::OnceLock<Vec<PublicKey>>,
}

impl CosignCollector {
    fn new(threshold: usize) -> Self {
        Self {
            threshold,
            cosign_data: None,
            results: std::sync::Mutex::new(Vec::new()),
            seen_pubkeys: std::sync::Mutex::new(std::collections::HashSet::new()),
            notify: tokio::sync::Notify::new(),
            stale_refusals: std::sync::Mutex::new((0, String::new())),
            tip_read: std::sync::atomic::AtomicBool::new(false),
            eligible: std::sync::OnceLock::new(),
        }
    }

    /// A collector for one `cosign_data`, verifying each signature over it.
    fn for_data(threshold: usize, cosign_data: Vec<u8>) -> Self {
        Self {
            cosign_data: Some(cosign_data),
            ..Self::new(threshold)
        }
    }

    fn verifies(&self, result: &CoSignResult) -> bool {
        use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1};
        let Some(data) = &self.cosign_data else {
            return true;
        };
        let digest = deposits_core::SignedLedgerUpdate::cosign_digest_for_data(
            data,
            &result.member_ledger_hash,
        );
        Signature::from_slice(&result.cosign_signature)
            .and_then(|sig| {
                Secp256k1::verification_only().verify_schnorr(
                    &sig,
                    &Message::from_digest(digest),
                    &result.cosigner_pubkey.x_only_public_key().0,
                )
            })
            .is_ok()
    }

    /// Add a cosign result. Returns true if threshold is now met.
    fn add(&self, result: CoSignResult) -> bool {
        if self
            .eligible
            .get()
            .is_some_and(|e| !e.contains(&result.cosigner_pubkey))
        {
            return false;
        }
        if !self.verifies(&result) {
            return false;
        }
        let pk_bytes = result.cosigner_pubkey.serialize();
        {
            let mut seen = self.seen_pubkeys.lock().unwrap();
            if !seen.insert(pk_bytes) {
                return false; // duplicate pubkey
            }
        }
        let count = {
            let mut results = self.results.lock().unwrap();
            results.push(result);
            results.len()
        };
        if count >= self.threshold {
            self.notify.notify_one();
            true
        } else {
            false
        }
    }

    fn count(&self) -> usize {
        self.results.lock().unwrap().len()
    }

    /// A cosigner refused this draft's height as too old. Wakes the waiting round when our own
    /// tip (`our_height`) has moved past the draft, so it is re-staged now instead of after the
    /// whole deadline; otherwise re-staging could not help and the round waits for the others.
    fn note_stale_refusal(&self, reason: &str, our_height: u32) {
        {
            let mut s = self.stale_refusals.lock().unwrap();
            s.0 += 1;
            s.1 = reason.to_string();
        }
        self.wake_if_passed(our_height);
    }

    /// Wakes the waiting round when our tip has moved past the draft.
    fn wake_if_passed(&self, our_height: u32) -> bool {
        let passed = self
            .draft_height()
            .is_some_and(|d| cosign_restage::draft_is_stale(our_height, d, true));
        if passed {
            self.notify.notify_one();
        }
        passed
    }

    /// The `block_height` of the draft this round is for.
    fn draft_height(&self) -> Option<u32> {
        self.cosign_data
            .as_deref()
            .and_then(cosign_restage::cosign_data_height)
    }

    /// (count, last reason) of stale-height refusals.
    fn stale_refusals(&self) -> (usize, String) {
        self.stale_refusals.lock().unwrap().clone()
    }

    /// The results so far; the round keeps them for a retry.
    fn results(&self) -> Vec<CoSignResult> {
        self.results.lock().unwrap().clone()
    }
}

/// A consent request on its way: what an answer must prove to be taken for `member`'s.
pub(crate) struct ConsentWait {
    pub member: PublicKey,
    /// The ledger it was asked at (the request's `l` tag).
    pub asked_at: String,
    /// The ledger it was asked into.
    pub ledger_id: String,
    /// Its consent, or its own words for no.
    pub tx: tokio::sync::oneshot::Sender<Result<ConsentResult, String>>,
}

impl ConsentWait {
    /// Whether `sig` is the member's consent to a seat under `operator` (DEP-05 §Consent).
    fn consented(&self, operator: &PublicKey, sig: &[u8; 64]) -> bool {
        use bitcoin::hashes::{sha256, Hash};
        use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1};
        let mut content = b"COLLATERAL_CONSENT".to_vec();
        content.extend_from_slice(&operator.serialize());
        content.extend_from_slice(self.ledger_id.as_bytes());
        let digest = Message::from_digest(sha256::Hash::hash(&content).to_byte_array());
        Signature::from_slice(sig).is_ok_and(|s| {
            Secp256k1::verification_only()
                .verify_schnorr(&s, &digest, &self.member.x_only_public_key().0)
                .is_ok()
        })
    }

    /// Whether `response` is the member's word: signed by its key, or by one the response
    /// carries its delegation for (DEP-04 §Delegated responders). A request's id is public, so
    /// anyone can answer it; an answer nobody vouches for neither ends the wait nor speaks for
    /// the member.
    fn said(&self, response: &crate::nostr::LedgerResponse) -> bool {
        let Ok(member) = nostr_sdk::PublicKey::from_hex(&self.member.x_only_public_key().0.to_string())
        else {
            return false;
        };
        response.responder_pubkey.is_some_and(|by| {
            by == member
                || response.delegation.as_ref().is_some_and(|d| {
                    deposits_nostr::delegation_names(d, &member, &self.asked_at, &by)
                })
        })
    }
}

/// The ledgers the consents still waited for are answered at. A response carries the tag of
/// the ledger its request was sent to, the member's, so each of these stays in the
/// transport's interest set for as long as its wait lasts.
pub(crate) fn consent_ledgers(pending: &HashMap<String, ConsentWait>) -> Vec<String> {
    pending
        .values()
        .filter(|w| !w.tx.is_closed())
        .map(|w| w.asked_at.clone())
        .collect()
}

#[cfg(test)]
mod consent_ledgers_tests {
    use super::*;

    fn wait(asked_at: &str) -> (ConsentWait, tokio::sync::oneshot::Receiver<Result<ConsentResult, String>>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[7u8; 32]).unwrap();
        let member = PublicKey::from_secret_key(&Secp256k1::new(), &secret);
        (ConsentWait { member, asked_at: asked_at.to_string(), ledger_id: "ours".to_string(), tx }, rx)
    }

    #[test]
    fn a_wait_names_the_ledger_it_is_answered_at_until_its_asker_gives_up() {
        let (a, _held) = wait("aa");
        let (b, gone) = wait("bb");
        let mut pending = HashMap::new();
        pending.insert("r1".to_string(), a);
        pending.insert("r2".to_string(), b);
        let mut both = consent_ledgers(&pending);
        both.sort();
        assert_eq!(both, vec!["aa".to_string(), "bb".to_string()]);
        drop(gone);
        assert_eq!(consent_ledgers(&pending), vec!["aa".to_string()]);
    }
}

/// Result of a consent request from a quorum member
#[derive(Debug, Clone)]
pub struct ConsentResult {
    /// The member's Schnorr signature over the consent content
    pub consent_signature: [u8; 64],
    /// Block height when the member's commitment expires
    pub membership_expires: u32,
    /// Canonical TLV-encoded `QuorumMemberResponse` returned by the
    /// member. Populated when the member supports the Q1 wire (current
    /// node releases). `None` from legacy members.
    pub member_response: Option<Vec<u8>>,
    /// BIP-340 signature by the member over
    /// `quorum_member_response_digest(member_response)`. Always `Some`
    /// when `member_response` is `Some`.
    pub member_signature: Option<[u8; 64]>,
    /// The ledger the member recorded its `QuorumJoin` on (DEP-05 §Consent), from its signed
    /// response: another of its own when the one asked can take none.
    pub member_ledger_id: Option<String>,
}

/// Result of a deposit offer co-sign request from a quorum member
#[derive(Debug, Clone)]
pub struct OfferCoSignResult {
    /// The ECDSA signature over the offer signing data
    pub signature: [u8; 64],

    /// The public key of the quorum member who co-signed
    pub cosigner_pubkey: PublicKey,

    /// The current hash of the quorum member's own ledger at time of signing
    /// This binds the co-signature to the member's ledger state
    pub member_ledger_hash: [u8; 32],
}

/// One entry in `{data_dir}/buffer_indices.json` tracking a buffer
/// deposit the operator opened via `admin buffer open`. The index is
/// the BIP32 derivation index used for the deposit key (same path the
/// wallet uses), so admins can reconstruct the key from the mnemonic
/// they received at bootstrap.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BufferIndexEntry {
    pub index: u32,
    pub ledger_id: String,
    pub deposit_pubkey: String,
}

/// A pending Lightning invoice waiting for payment
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingInvoice {
    /// The ledger this invoice belongs to
    pub ledger_id: String,
    /// The deposit_id to credit
    pub deposit_id: DepositId,
    /// The descriptor for this deposit
    pub descriptor: String,
    /// Amount in millisatoshis
    pub amount_msat: u64,
    /// The bolt11 invoice string
    pub invoice: String,
    /// When the invoice was created
    pub created_at: u64,
    /// Payment hash (hex) — for persistence/lookup
    #[serde(default)]
    pub payment_hash_hex: String,
    /// When it can no longer be paid (unix seconds); 0 on a record written before this was
    /// kept, which is taken as an hour after `created_at`.
    #[serde(default)]
    pub expires_at: u64,
    /// The deposit's own key asked for it (operator policy: see `promise_policy`).
    #[serde(default)]
    pub by_owner: bool,
}

/// State for a non-blocking confiscation request awaiting co-signatures.
struct PendingConfiscation {
    /// Nostr event ID of our confiscation_sign request
    request_id: String,
    /// DEP-03 §Confiscation ladder: every rung, unsigned, rung 0 first.
    rungs: Vec<bitcoin::Transaction>,
    /// Per rung, the sighash of each input (input 0 the vault, then the swept outputs).
    rung_sighashes: Vec<Vec<[u8; 32]>>,
    /// Signatures collected so far: signer -> per rung (a prefix of the ladder), per input.
    signatures: std::collections::HashMap<bitcoin::secp256k1::PublicKey, Vec<Vec<[u8; 64]>>>,
    /// Number of signatures required
    required_sigs: usize,
    /// The VoterSet for building the witness
    voter_set: deposits_core::VoterSet,
    /// Tier index in threshold config for the control block
    tier_index: usize,
    /// The leaf script for the Taproot spend
    leaf_script: bitcoin::ScriptBuf,
    /// The TaprootReservesOutput (for control block)
    taproot_output: deposits_core::TaprootReservesOutput,
    /// Lottery address (for logging)
    lottery_address: String,
    /// Ledger prefix (for logging)
    ledger_prefix: String,
    /// When we sent the request (for timeout)
    created_at: std::time::Instant,
    /// DEP-03 §Confiscation ladder: a floor for the height the broadcast schedule counts from,
    /// which is our first broadcast of the ladder.
    h_c: u32,
    /// The latest close a refusing voter named ("not yet: the arm window closes at C"): we propose
    /// again once we are there.
    again_at: Option<u32>,
}

/// A deposits-node node
pub struct Node {
    /// Our node ID (secp256k1 pubkey)
    pub node_id: PublicKey,

    /// Pre-computed hex string of node_id (avoids repeated byte-by-byte formatting)
    node_id_hex: String,

    /// Shared secp256k1 context (expensive to create — ~1MB allocation + randomization)
    secp: Secp256k1<bitcoin::secp256k1::All>,

    /// The wallet for on-chain operations
    pub wallet: Arc<Wallet>,

    /// Nostr transport for peer messaging
    pub nostr: NostrTransport,

    /// The protocol handler
    pub handler: Arc<DepositsHandler>,

    /// Outbound message receiver (for async sending via nostr).
    /// Wrapped in Mutex so run loop can drain with &self.
    outbound_rx: Mutex<mpsc::UnboundedReceiver<OutboundMessage>>,

    /// Pending deposit offers indexed by offer_id
    deposit_offers: Mutex<HashMap<[u8; 32], (DepositOffer, DepositOfferStatus)>>,
    /// The offers the deposit's own key asked for (operator policy: see `promise_policy`).
    /// Not persisted: after a restart they count as unbacked, which only refuses more.
    offers_by_owner: Mutex<std::collections::HashSet<[u8; 32]>>,

    /// Pending withdrawals indexed by withdrawal_id
    withdrawals: Mutex<HashMap<[u8; 32], (OnChainWithdrawal, OnChainWithdrawalStatus)>>,

    /// Pending co-sign requests: request_id -> (ledger_id, oneshot sender for co-sign result)
    /// The result includes the co-signer's signature and the member's ledger hash
    pending_cosign_requests: Arc<Mutex<HashMap<String, (String, Arc<CosignCollector>)>>>,

    /// DEP-05 §Cosign rounds: collectors by cosign_data, kept past their deadline
    /// so late cosignatures land and a retry of the same update reuses them.
    cosign_rounds: Arc<Mutex<cosign_rounds::CosignRounds>>,

    /// Pending consent requests: request_id -> who was asked for what, and who waits for it.
    /// Used by quorum_add to await the member's consent signature
    pending_consent_requests: Arc<Mutex<HashMap<String, ConsentWait>>>,

    /// Per-ledger staging lock. Only one update can be in-flight at a time per ledger.
    /// Prevents concurrent state mutations and ensures cosign requests are serialized.
    staging_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,

    /// Ledger ids whose `auto_quorum_refresh` is currently rotating. The
    /// rotation flow can take ~1–10 minutes (cosign collection + wait
    /// for confirmation + QuorumBegin cosign), which is much longer
    /// than the 10s periodic-task timeout. We detach the work as a
    /// background task and use this set to guard against re-launching
    /// while the prior rotation is still in flight.
    pub(crate) rotating_ledgers: Arc<Mutex<std::collections::HashSet<String>>>,

    /// When a consent request last had us read the relays for a ledger, by ledger.
    pub(crate) consent_fetches: Mutex<HashMap<String, std::time::Instant>>,
    /// When a ledger of ours last failed to take a `QuorumJoin` (`record_join_on_one_of_ours`).
    pub(crate) stalled_joins: Mutex<HashMap<String, std::time::Instant>>,
    /// The ledgers we are recording a `QuorumJoin` for, or stopped waiting to, by when we began.
    pub(crate) joins_under_way: Mutex<HashMap<String, std::time::Instant>>,

    /// Semaphore to limit concurrent request_cosign calls.
    /// Multiple concurrent mini loops compete for shared channels (response_rx,
    /// ledger_rx) and can deadlock when all operators are in batch-await simultaneously.
    /// Serializing cosign requests prevents this while still allowing concurrent
    /// processing of non-cosign requests (cosign_update, quorum_join, etc.).
    cosign_semaphore: Arc<tokio::sync::Semaphore>,

    /// Apply-edge wakeup for dispute confiscation. A per-ledger
    /// actor signals this Notify when it observes a fork-branch
    /// `DisputeArmed`; main_loop's periodic block awaits on it so
    /// it wakes immediately instead of after the next
    /// `periodic_interval` tick.
    pub(crate) dispute_wakeup: Arc<tokio::sync::Notify>,

    /// Pending Lightning invoices: payment_hash -> (ledger_id, deposit_pubkey, amount_msat)
    /// Used to credit deposits when payments are received
    pending_invoices: Arc<Mutex<HashMap<[u8; 32], PendingInvoice>>>,

    /// Processed request event IDs (to avoid duplicate processing from polling).
    /// Two-generation design: on periodic cleanup, current is swapped to prev.
    /// Lookups check both; inserts go to current. This caps memory at ~2 periods
    /// while never losing entries within the last period (preventing re-processing
    /// of transfer_lock/transfer_complete which consume one-time nonces).
    processed_requests: Mutex<std::collections::HashSet<String>>,
    processed_requests_prev: Mutex<std::collections::HashSet<String>>,
    /// Requests acted on by the operator's authority; loaded from disk at the first one.
    taken_requests: Mutex<Option<request_auth::TakenRequests>>,

    /// Event IDs of requests sent by THIS daemon process.
    /// Used to filter out our own requests (Nostr broadcasts to all subscribers).
    /// Two-generation design (same as processed_requests): current + prev.
    sent_events: Mutex<std::collections::HashSet<String>>,
    sent_events_prev: Mutex<std::collections::HashSet<String>>,

    /// Ledger IDs for which we've published (or observed on the relay
    /// that we previously published) a lottery_reveal request. Used as
    /// the publish-idempotency gate for `auto_reveal_preimage` and as
    /// the "ready to claim/yield" signal for `auto_lottery_claim_or_yield`.
    ///
    /// Replaces the on-disk `lottery_revealed_<prefix>.marker` files;
    /// the durable backing store is the kind:9100 reveal request on
    /// the relay, queried on first access per ledger after restart.
    pub(crate) revealed_ledgers: Mutex<std::collections::HashSet<String>>,
    /// A `stand_down_reestablished_expiry_disputes` run is in flight.
    pub(crate) expiry_stand_down_running: std::sync::atomic::AtomicBool,
    /// One pass at a time of what a vault key does on its own (DEP-23 §5, §8).
    pub(crate) vault_duties_running: std::sync::atomic::AtomicBool,
    /// What a vault key's duties were last seen to rest on (`vault_watch`).
    pub(crate) vault_watch: Mutex<vault_watch::Watched>,
    /// A read of the chain's tip for the watch is in flight.
    pub(crate) tip_watch_running: std::sync::atomic::AtomicBool,
    /// Ledgers whose vault was spent by a transaction no record authorises (`vault_taken`).
    pub(crate) vaults_taken: Mutex<vault_taken::VaultsTaken>,
    /// A pass over the vaults runs.
    pub(crate) vaults_taken_running: std::sync::atomic::AtomicBool,
    /// Until when the signers of each challenged spend may answer (`own_window`).
    pub(crate) answer_by: Mutex<own_window::AnswerBy>,

    /// Last-broadcast timestamp per `(ledger_id, from_seq)` rolled-back
    /// resync range. The relay's pub/sub fans a single broadcast out
    /// to every subscribed peer, so if multiple peers ask us to
    /// resync the same range within a few seconds (a common pattern
    /// when several quorum members come back online at once), only
    /// the first request needs to do work. Subsequent requests inside
    /// the cooldown return success without re-broadcasting.
    pub(crate) resync_last_broadcast: Mutex<HashMap<(String, u64), std::time::Instant>>,

    /// Active per-ledger request processing tasks.
    /// Only one task runs per ledger at a time to maintain hash-chain serialization.
    /// The main loop checks for completion and spawns new tasks without blocking.
    active_ledger_tasks: Mutex<HashMap<String, tokio::task::JoinHandle<(String, usize, usize)>>>,

    /// Persistent per-ledger worker channels. Each owned ledger gets a dedicated
    /// mpsc channel. The main loop routes requests to the channel. A persistent
    /// tokio task reads and processes requests one at a time — no spawn/reap gaps.
    ledger_workers:
        Mutex<HashMap<String, tokio::sync::mpsc::UnboundedSender<crate::nostr::LedgerRequest>>>,

    /// Persistent per-ledger workers for cosign requests (where we're a quorum member).
    /// Separate from ledger_workers so cosign request processing never blocks the main
    /// loop — the main loop must stay free to pump process_events + drain_responses so
    /// our OWN cosign responses get routed to oneshot channels.
    cosign_workers:
        Mutex<HashMap<String, tokio::sync::mpsc::UnboundedSender<crate::nostr::LedgerRequest>>>,

    /// Per-ledger actor handles, keyed by ledger_id. Each actor owns
    /// the apply path for its ledger via a shared
    /// `Arc<RwLock<Ledger>>` it co-owns with `handler.ledgers`.
    /// Inbound updates and operator-driven commits flow into the
    /// actor's inbox; the actor emits broadcast / cosig requests /
    /// dispute-pipeline wakeups via the shared outbox.
    pub(crate) ledger_actors: Mutex<HashMap<String, ledger_actor::LedgerActorHandle>>,

    /// Outbox sender shared with every actor in the pool. Held on
    /// `Node` so ledgers created post-startup (via `ledger open`,
    /// `import_ledger`, or inbound discovery) can lazy-spawn an
    /// actor without restarting the daemon. The matching receiver
    /// is parked in `actor_outbox_rx` until `run()` takes it.
    pub(crate) actor_outbox_tx:
        tokio::sync::mpsc::UnboundedSender<(String, ledger_actor::LedgerOutbound)>,

    /// Parked receiver for the actor outbox. `Node::new` doesn't
    /// spawn the drainer itself — the drainer needs `Arc<Node>` for
    /// `request_cosign` / `broadcast_ledger_update` callbacks that
    /// don't exist until `Self` is constructed. The rx is parked
    /// here and `main_loop.rs::run` takes it (with
    /// `Arc::clone(self)` in scope) and spawns the drainer there.
    /// Wrapped in `Option` so `take()` consumes it on first run; a
    /// second call to `run()` would find `None` and skip spawning.
    pub(crate) actor_outbox_rx:
        Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<(String, ledger_actor::LedgerOutbound)>>>,

    /// Whether deposit access control is enabled (DEPOSIT_ACCESS_CONTROL=true).
    /// When false, all deposit opens are allowed (denylist still checked).
    deposit_access_control: bool,

    /// Allowlist of npubs (hex) that can open deposits.
    /// Loaded from {data_dir}/deposit_allowlist.txt.
    deposit_allowlist: RwLock<std::collections::HashSet<String>>,

    /// Denylist of npubs (hex). Checked even when access control is off.
    /// Loaded from {data_dir}/deposit_denylist.txt.
    deposit_denylist: RwLock<std::collections::HashSet<String>>,

    /// Allowlist of lightning address domains. If an npub isn't in the
    /// explicit allowlist, we check for a lightning-verify attestation (kind 55502)
    /// and allow if the attested domain is in this list.
    /// Loaded from {data_dir}/deposit_domain_allowlist.txt.
    deposit_domain_allowlist: RwLock<std::collections::HashSet<String>>,

    /// Pubkey (hex) of the lightning-verify service whose attestations we trust.
    /// Loaded from ATTESTATION_VERIFIER_PUBKEY env var. Empty = attestation check disabled.
    attestation_verifier_pubkey: Option<String>,

    /// Maximum balance any single deposit can hold (msats). 0 = unlimited.
    /// Loaded from MAX_DEPOSIT_BALANCE_MSATS env var.
    max_deposit_balance_msats: u64,

    /// Operator display name from `--name` / `NODE_NAME`. Surfaced on
    /// the ledger advertisement so wallets / explorer label this
    /// operator with something more readable than the hex pubkey.
    operator_name: Option<String>,

    /// Data directory for persistence
    data_dir: PathBuf,

    /// Primary relay URL for Nostr
    relay_url: String,

    /// Use fast polling intervals (for regtest/testing)
    fast_poll: bool,

    /// Auto-rotate threshold (days). The periodic `auto_quorum_refresh`
    /// task triggers when `current_block + rotate_before_expiry_days × 144
    /// ≥ quorum_expiry`. Mirror of `NodeConfig::rotate_before_expiry_days`.
    pub rotate_before_expiry_days: u32,

    /// Cached joined ledger IDs (from QuorumJoin history scan).
    /// Self-validates by checking each of our ledgers' tips — only rescans when one moves.
    joined_ledger_cache: Mutex<Option<Vec<String>>>,
    /// The tip (sequence, chain hash) of each of our ledgers at the last cache fill. Used to
    /// detect when a rescan is needed without the full O(history_len) scan every cycle. Not
    /// the history length: a trim from the front can keep the length and change the contents.
    joined_ledger_cache_versions: Mutex<HashMap<String, Option<main_loop::ScanMark>>>,
    /// How many ledgers were tracked at the last cache fill (all of them, not only ours: the
    /// freshness check compared the tracked count against `joined_ledger_cache_versions`, which
    /// holds only the ledgers we operate, so with any joined ledger or fork tracked the cache
    /// never hit and every call rescanned).
    joined_ledger_cache_total: Mutex<Option<usize>>,

    /// Joined ledger IDs that have been imported from Nostr (or attempted).
    /// Prevents re-importing on every reload cycle.
    imported_joined_ledgers: Mutex<std::collections::HashSet<String>>,

    /// Pending confiscation requests awaiting co-signatures from quorum members.
    /// Key is the ledger prefix (from custody_armed marker).
    pending_confiscations: Mutex<HashMap<String, PendingConfiscation>>,
    /// DEP-03 §Arm manifests: the confiscations (by txid) whose arm set we have published.
    arm_manifests_sent: Mutex<std::collections::HashSet<bitcoin::Txid>>,
    /// DEP-03 §Confiscation ladder: assembled rungs of confiscations we proposed, by ledger
    /// prefix, with `h_c`, rebroadcast on schedule until one confirms.
    confiscation_ladders: Mutex<HashMap<String, (Vec<bitcoin::Transaction>, u32)>>,
    /// Ledgers whose dispute the relays have not finished giving us, and since when (unix).
    dispute_waits: Mutex<HashMap<String, u64>>,
    /// The proofs (by hash) [`Node::read_missed_proofs`] has handled: its reads overlap.
    missed_proofs_handled: Mutex<std::collections::HashSet<String>>,
    relays_gone: Mutex<relays_gone::RelaysGone>,
    outbox_weeded: Mutex<Option<std::time::Instant>>,

    /// A full wallet sync / block-height sync is running (spawned off the run
    /// loop: both make blocking chain-backend calls).
    wallet_sync_running: std::sync::atomic::AtomicBool,
    height_sync_running: std::sync::atomic::AtomicBool,

    /// Joined ledger IDs detected as stale during cosign requests.
    /// Drained and re-imported in the run loop to avoid blocking request handlers.
    stale_joined_ledgers: Mutex<std::collections::HashSet<String>>,

    /// Updates that arrived before the ones they follow (see `early_updates`).
    early_updates: Mutex<early_updates::EarlyUpdates>,

    /// Fraud proofs we could not judge yet because our replica of a ledger
    /// they rest on is behind; re-judged once it catches up (see
    /// `parked_proofs`).
    parked_fraud_proofs: Mutex<parked_proofs::ParkedProofs<crate::nostr::FraudProofEvent>>,
    /// Received fraud broadcasts that verified here recently, by content hash: a re-sent copy
    /// skips the verification (see `inbound::RecentVerified`).
    recent_verified_proofs: Mutex<inbound::RecentVerified>,

    /// Our dispute forks whose own updates did not all reach the relay;
    /// retried every periodic (see `fork_publish`).
    pending_fork_publications: Mutex<std::collections::HashSet<String>>,

    /// Of those, the ones a start queued: what the relay already holds of them under our key is not
    /// sent again.
    forks_to_look_for: Mutex<std::collections::HashSet<String>>,

    /// `(member_ledger_id, original_fraud_hash_hex)` pairs we have already
    /// broadcast a `DisputeDereliction` for, so the periodic scan never
    /// double-accuses the same member for the same ignored proof.
    pub(crate) reported_derelictions: Mutex<std::collections::HashSet<(String, String)>>,

    /// Whether our chain view is to be trusted, and what waits for a verdict.
    chain_health: chain_health::ChainHealth,
    /// Last block the vault-spend watch has scanned (`node::vault_watch`).
    pub(crate) vault_scanned: Mutex<Option<u32>>,
    /// Migration proofs whose accused may still answer ([`accusations`]).
    pub(crate) accusations: Mutex<accusations::Accusations>,
    /// Ledgers whose vault theft we already reported: once each.
    pub(crate) reported_vault_spends: Mutex<std::collections::HashSet<String>>,
    /// Thefts (`ledger:txid`) whose proofs we still owe; persisted with the scan height.
    pub(crate) vault_watch_loaded: std::sync::atomic::AtomicBool,
    /// DEP-20 §8.3: migrations ("ledger:seq") settled — proved against, or fully credited.
    pub(crate) migrations_done: Mutex<std::collections::HashSet<String>>,
    /// Txids of confiscations we built, which spend a vault legitimately
    /// before any `QuorumBegin` records them.
    pub(crate) known_confiscation_txids: Mutex<std::collections::HashSet<[u8; 32]>>,

    /// Relay walks (`reimport_joined_ledger`): the pages of unfinished ones, and how many run.
    pub(crate) relay_walks: relay_walk::Walks,

    /// Preimages from `lottery_reveal` requests received live, by ledger id.
    /// The request kind is ephemeral: the relay does not keep it to fetch
    /// back later (see `lottery_recovery::revealed_lottery_preimages`).
    seen_lottery_reveals: Mutex<HashMap<String, Vec<Vec<u8>>>>,

    /// Rate-limiter for background relay fetches of stale joined ledgers.
    /// Tracks when each ledger was last fetched from relay (30s cooldown per ledger).
    last_relay_fetch_times: Mutex<HashMap<String, std::time::Instant>>,

    /// When we last asked each joined ledger's operator to publish again what we lack
    /// ([`Node::resync_due`]).
    last_resync_requests: Mutex<HashMap<String, std::time::Instant>>,
    /// Equivocations (ledger, sequence) a dispute is being armed on ([`Node::report_conflict`]).
    conflicts_in_hand: Mutex<std::collections::HashSet<(String, u64)>>,
    /// Cosign-driven relay catch-up gate, by ledger: in flight, and when the last started
    /// (`request_handlers::cosign::catchup_admit`).
    cosign_catchup_gates: Mutex<HashMap<String, request_handlers::cosign::CatchupGate>>,
    /// FeeCollects members refused, by (ledger, deposit): the block from which to
    /// propose again. A refused FeeCollect held the cosign pipeline for its timeout on
    /// every cycle, and the transfers behind it timed out (signet soak, 2026-10-31).
    fee_collect_backoff: Mutex<HashMap<(String, [u8; 16]), u32>>,

    /// Cache mapping target_ledger_id → our member ledger key (in the ledgers HashMap).
    /// Populated on first cosign request per target, invalidated with joined_ledger_cache.
    /// Eliminates the O(N) full history TLV-decode scan in process_cosign_request.
    cosign_member_cache: Mutex<HashMap<String, String>>,

    /// Ledger IDs that have been modified but not yet persisted to disk.
    /// Flushed at the end of each request drain batch to reduce write syscalls.
    dirty_ledgers: Mutex<std::collections::HashSet<String>>,

    /// Cache for is_operator_of_ledger: ledger_id → (result, tip it was scanned up to).
    /// Once true (operator found), the result is permanent.
    /// For false results, we scan what lies past that tip when the tip moves (whole, when the
    /// tip was trimmed away or replaced: a history's length does not say it is unchanged).
    operator_of_cache: Mutex<HashMap<String, (bool, Option<main_loop::ScanMark>)>>,

    /// Admin identity authorized to send admin-class requests (gift-wrapped
    /// Kind 20101) alongside our own operator key. Set at bootstrap and
    /// persisted in {data_dir}/admin.npub (32-byte x-only hex).
    pub admin_pubkey: Option<nostr_sdk::PublicKey>,

    /// Per-ledger BDK wallets. Each ledger has its own UTXO set so a
    /// `quorum begin` activation tx draws inputs only from the
    /// ledger's own funded outputs — no shared pool, no race across
    /// ledgers. Lazy-created at `ledger open` time and reloaded from
    /// `<data_dir>/wallet/ledgers/<ledger_id>/` at startup.
    pub(crate) ledger_wallets:
        Arc<RwLock<HashMap<String, Arc<crate::ledger_wallet::LedgerWallet>>>>,

    /// Next BIP-32 account index to assign to a fresh ledger wallet.
    /// Initialized to (max existing on disk) + 1 at startup, then
    /// incremented per `ensure_ledger_wallet` call.
    pub(crate) next_ledger_account: Mutex<u32>,

    /// Esplora endpoint for chain sync, retained so per-ledger wallets
    /// can build their own clients. Comes from `NodeConfig::electrum_url`.
    pub(crate) electrum_url: String,

    /// DEP-08: the receive_witness nonces spent, kept until their expiry, on disk.
    pub(crate) receive_nonces: receive_nonces::ReceiveNonces,
}

impl Node {
    /// [`consent_ledgers`] of the consents this node waits for now.
    pub(crate) fn consent_ledgers_awaited(&self) -> Vec<String> {
        consent_ledgers(&self.pending_consent_requests.lock().unwrap())
    }

    /// Clock-skew buffer (seconds) when computing `since` for relay fetches.
    const RELAY_FETCH_CLOCK_SKEW_SECS: u64 = 30;
    /// Events requested per relay page during joined-ledger reimport.
    const RELAY_FETCH_PAGE_LIMIT: usize = 5000;
    /// First page of a catch-up fetch (`reimport_joined_ledger`), grown 4x per page up to
    /// `RELAY_FETCH_PAGE_LIMIT`.
    const RELAY_FETCH_FIRST_PAGE: usize = 250;
    /// Stop paginating if a page returns fewer than this many events.
    const RELAY_FETCH_MIN_PAGE: usize = 1000;
    /// Maximum pages before giving up (safety cap).
    const RELAY_FETCH_MAX_PAGES: u32 = 50;
    /// Per-ledger wait between resync requests to its operator.
    pub(crate) const RESYNC_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(300);
    /// Per-ledger cooldown between background relay fetches.
    const RELAY_FETCH_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(30);

    /// Seconds a cosign worker gives one cosign request before abandoning it. It was 3 s, sized
    /// to a requester that retried every 500 ms; a request may now wait for its prerequisite
    /// update (500 ms), fetch a missing one from the relay and wait for it to apply (defect 2,
    /// regtest 2026-12-11), all well inside the 30 s a requester waits (DEP-05
    /// `cosign_response_seconds`). Requests of one ledger are served in order, so this also
    /// bounds how long one slow request holds up the next.
    pub(crate) const COSIGN_WORKER_BUDGET_SECS: u64 = 10;

    /// Maximum updates re-broadcast per resync request.
    const RESYNC_BATCH_CAP: usize = 500;
}

#[cfg(test)]
mod amount_overflow_tests;
mod withdraw_once;
#[cfg(test)]
mod withdraw_once_tests;
pub mod auto_tasks;
pub(crate) mod carried;
pub(crate) mod chain_health;
pub(crate) mod consent_bounds;
pub mod coordination;
pub mod cosign_restage;
#[cfg(test)]
mod cosign_restage_tests;
#[cfg(test)]
pub(crate) mod second_dispute_tests;
#[cfg(test)]
mod acquisition_tests;
#[cfg(test)]
mod lapse_tests;
#[cfg(test)]
mod expiry_wait_tests;
#[cfg(test)]
mod huge_sequence_tests;
#[cfg(test)]
mod named_dispute_tests;
#[cfg(test)]
mod pending_ids_tests;
#[cfg(test)]
mod receive_witness_tests;
pub(crate) mod receive_nonces;
#[cfg(test)]
mod count_bounds_tests;
#[cfg(test)]
mod deposit_depth_tests;
#[cfg(test)]
mod offer_evidence_tests;
#[cfg(test)]
mod signed_offer_tests;
#[cfg(test)]
mod unjudged_tests;
#[cfg(test)]
mod vault_spend_tests;
#[cfg(test)]
mod verified_inbound_tests;
#[cfg(test)]
mod batch_rules_tests;
#[cfg(test)]
mod sign_once_tests;
#[cfg(test)]
mod wallet_proof_tests;
#[cfg(test)]
mod wallet_verify_tests;
#[cfg(test)]
mod daemon_request_tests;
#[cfg(test)]
mod rule_break_tests;
#[cfg(test)]
mod fork_point_read_tests;
#[cfg(test)]
mod cut_read_tests;
#[cfg(test)]
mod whole_read_tests;
#[cfg(test)]
mod lasting_events_tests;
#[cfg(test)]
mod reader_poison_tests;
#[cfg(test)]
mod repeat_proof_tests;
#[cfg(test)]
mod credit_window_tests;
#[cfg(test)]
mod fault_search_tests;
#[cfg(test)]
mod ledger_stop_tests;
#[cfg(test)]
mod sweep_3_tests;
#[cfg(test)]
mod reserve_rules_tests;
#[cfg(test)]
mod promise_policy_tests;
#[cfg(test)]
mod offer_term_tests;
#[cfg(test)]
mod ln_settle_tests;
#[cfg(test)]
mod bridge_tests;
#[cfg(test)]
mod courier_tests;
#[cfg(test)]
mod rung_finality_tests;
#[cfg(test)]
mod custody_view_tests;
#[cfg(test)]
mod ln_credit_tests;
#[cfg(test)]
pub(crate) mod test_net;
pub mod cosign_rounds;
pub(crate) mod early_updates;
#[cfg(test)]
mod vault_keys_tests;
pub mod heal;
pub mod inbound;
pub mod init;
pub mod ledger_actor;
pub mod ledger_queries;
pub mod ledger_repair;
pub mod main_loop;
pub(crate) mod built_on;
#[cfg(test)]
mod built_on_tests;
pub mod one_vault;
pub(crate) mod unsent;
#[cfg(test)]
mod unsent_rotation_tests;
pub(crate) mod vault_opening;
pub(crate) mod vault_recorder;
pub(crate) mod vault_rotation;
#[cfg(test)]
mod vault_recorder_tests;
mod vault_taken;
#[cfg(test)]
mod vault_taken_tests;
mod vault_watch;
#[cfg(test)]
mod vault_rotation_tests;
#[cfg(test)]
mod vault_opening_tests;
pub mod operations;
pub(crate) mod promise_policy;
pub(crate) mod ln_settle;
pub(crate) mod accusations;
pub mod parked_proofs;
pub(crate) mod relay_walk;
pub(crate) mod request_auth;
pub mod request_handlers;
pub mod rung_recovery;
pub mod rung_signatures;
pub mod write_ahead;
mod lasting_events;
pub mod advert_store;
mod own_window;
mod relays_gone;
#[cfg(test)]
mod advert_retract_tests;
pub mod self_key;
#[cfg(test)]
mod self_by_x_tests;
#[cfg(test)]
mod operator_restore_tests;
mod missed;
#[cfg(test)]
mod missed_tests;
