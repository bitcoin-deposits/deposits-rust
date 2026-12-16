//! Pluggable Lightning backend.
//!
//! Today's `deposits-node` calls `ldk-server-cli` directly from `ldk_backend.rs`,
//! which means the audience of operators who run LND or CLN (or any non-LDK
//! Lightning daemon) can't install us. This module is the structural fix:
//! a trait that captures every Lightning operation the daemon currently
//! performs, with implementations swappable at runtime via config.
//!
//! The trait
//! lands first, [`crate::ldk_backend::LdkBackend`] becomes the first impl, then
//! `LndBackend` / `ClnBackend` follow as separate commits without touching
//! the trait surface.
//!
//! ## Why neutral types
//!
//! The response types live here, not on each impl. LDK's JSON shape has
//! anchor-channel reserve fields that LND doesn't compute and CLN reports
//! differently; if the trait surfaced LDK's response structs directly, the
//! other backends would have to fabricate values to satisfy the type, and
//! every caller would silently inherit LDK-specific semantics. The neutral
//! types here are the intersection of what the backends actually agree on
//! plus what daemon callers actually consume.
//!
//! Backend-specific extras (e.g. LDK's anchor reserve, LND's channel-policy
//! routing fees) can land later as either separate trait methods or as a
//! `backend_specific: serde_json::Value` escape hatch — neither is needed
//! by anything in the daemon today.
//!
//! ## Sync vs async
//!
//! Every method is synchronous because every current caller is synchronous;
//! `ldk_backend.rs` blocks on a subprocess. When a future async-native backend
//! lands (e.g. an LND gRPC client), it either blocks on its own tokio
//! runtime (the [`crate::remote_signer::RemoteSigner`] pattern) or this
//! trait grows an async variant. Today async would be premature.

use crate::Error;

/// Lightning backend the daemon talks to for invoice / payment ops. See module
/// docs for design rationale and the path to LND / CLN impls.
pub trait LightningBackend: Send + Sync {
    /// Identity and chain-tip view of the underlying node.
    fn get_node_info(&self) -> Result<NodeInfo, Error>;

    /// Startup reachability probe. A configured backend MUST pass this or the
    /// daemon refuses to start (see `deposits-node run`) — no more silent
    /// "invoices will fail later". Default: a cheap `get_node_info` round-trip,
    /// which proves the CLI/RPC actually resolves AND the node answers.
    /// [`NoneBackend`] overrides it to `Ok(())` — "no Lightning" is a valid,
    /// explicitly-chosen state, not a failure.
    fn smoke_test(&self) -> Result<(), Error> {
        self.get_node_info().map(|_| ())
    }

    /// On-chain + lightning balances. Used by operator CLI status pages
    /// and the future web admin UI; not on the protocol hot path.
    fn get_balances(&self) -> Result<Balances, Error>;

    /// Create a fixed-amount BOLT11 invoice with a plain-text description.
    /// Returns the bech32-encoded invoice string.
    fn create_invoice(&self, amount_msat: u64, description: &str) -> Result<String, Error>;

    /// Like `create_invoice` but with an explicit BOLT-11 expiry (seconds).
    /// The payer's fund-lock window is `invoice_expiry + settlement_margin`, so
    /// a shorter expiry yields a shorter lock — `make_invoice` uses this with a
    /// short default. Default impl ignores it (backend default expiry) for
    /// backends not yet wired (lnd/cln).
    fn create_invoice_with_expiry(
        &self,
        amount_msat: u64,
        description: &str,
        _expiry_secs: u32,
    ) -> Result<String, Error> {
        self.create_invoice(amount_msat, description)
    }

    /// Create a fixed-amount BOLT11 invoice committing to a 32-byte
    /// description hash instead of a plaintext description. Required by
    /// NIP-57 zaps — the wallet sha256s the zap-request JSON and expects
    /// the invoice's `h` field to match exactly so the payment can be tied
    /// back to the zap request.
    fn create_invoice_with_desc_hash(
        &self,
        amount_msat: u64,
        desc_hash_hex: &str,
    ) -> Result<String, Error>;

    /// Create a variable-amount BOLT11 invoice (payer chooses amount).
    fn create_invoice_any_amount(&self, description: &str) -> Result<String, Error>;

    /// Pay a fixed-amount BOLT11 invoice. Returns the backend's payment_id
    /// (typically the payment_hash in hex).
    fn pay_invoice(&self, invoice: &str) -> Result<String, Error>;

    /// Pay a variable-amount BOLT11 invoice with the given amount.
    fn pay_invoice_with_amount(&self, invoice: &str, amount_msat: u64) -> Result<String, Error>;

    /// Pay a fixed-amount BOLT11 invoice, capping total routing fees at
    /// `max_fee_msat`. The operator pays outbound LN under this cap — the
    /// depositor's signed `InvoiceLock.fee` budget — so it never spends more
    /// routing than the depositor funded: a route exceeding the cap fails the
    /// payment, the lock resolves via InvoiceFail, and the depositor is
    /// refunded. Default impl ignores the cap and falls back to `pay_invoice`
    /// for backends that don't expose a routing-fee limit yet (lnd/cln).
    fn pay_invoice_with_fee_cap(&self, invoice: &str, _max_fee_msat: u64) -> Result<String, Error> {
        self.pay_invoice(invoice)
    }

    /// Whether [`Self::pay_invoice_bounded`] is implemented.
    fn bounds_timelock(&self) -> bool {
        false
    }

    /// Pay with the route's total timelock at most `max_cltv_blocks` from the node's tip, so
    /// that the HTLC is settled or failed back by then: what lets a caller that holds a lock
    /// with a timeout (a bridge's `TransferLock`, an operator's `InvoiceLock`) know the
    /// payment's outcome before its lock ends. Routing capped at `max_fee_msat` when given.
    /// A backend that cannot bound the timelock refuses rather than pay unbounded.
    fn pay_invoice_bounded(
        &self,
        _invoice: &str,
        _max_fee_msat: Option<u64>,
        _max_cltv_blocks: u32,
    ) -> Result<String, Error> {
        Err(refused(
            "this Lightning backend cannot bound a payment's timelock",
        ))
    }

    /// Estimate the LN routing fee (msats) to pay this BOLT-11, WITHOUT sending.
    /// Powers the `quote_invoice` pre-flight (DEP-10 §Pay) so the wallet funds a
    /// realistic `InvoiceLock.fee` instead of a blind guess. Backends estimate
    /// natively where they can (LND `routerrpc.estimateroutefee`, CLN
    /// `getroute`, LDK via the sidecar's route-estimate endpoint). The default
    /// returns `Unsupported` so the quote handler falls back to its bps
    /// heuristic — the routing cap still bounds the actual spend either way.
    fn estimate_routing_fee(&self, _invoice: &str) -> Result<u64, Error> {
        Err(Error::Protocol(
            "routing-fee estimation not implemented for this backend".to_string(),
        ))
    }

    /// Currently-open channels. Used for status display and quorum sanity
    /// checks; not on the protocol hot path.
    fn list_channels(&self) -> Result<Vec<ChannelInfo>, Error>;

    /// All recent payments (inbound + outbound where the backend exposes
    /// both). Used by the auto-settle loop to discover paid invoices and
    /// by status display. Hot path on a busy daemon.
    fn list_payments(&self) -> Result<Vec<PaymentInfo>, Error>;

    /// Look up a specific payment by id and return its BOLT11 preimage if
    /// the backend has one. Used on the self-pay path: when an operator
    /// settles an invoice internally (no Lightning hop), they still need
    /// the preimage to commit a real proof-of-payment in `InvoiceFulfill`.
    /// Returns `Ok(None)` for unknown ids or payments with no preimage
    /// (in-flight, failed, BOLT12, on-chain, etc.).
    fn get_payment_preimage(&self, payment_id_hex: &str) -> Result<Option<[u8; 32]>, Error>;

    /// What the backend's own records say of invoices this node issued, by payment hash, in
    /// the order asked. This is what an inbound credit is decided on (DEP-10 §Receive):
    /// [`Self::list_payments`] is the payments the node made on LND and CLN, and holds no
    /// invoice paid from outside.
    ///
    /// The default reads `list_payments`, for a backend that lists what it received there
    /// under the invoice's hash (LDK).
    fn invoice_states(&self, payment_hashes_hex: &[String]) -> Result<Vec<InvoiceState>, Error> {
        let payments = self.list_payments()?;
        Ok(payment_hashes_hex
            .iter()
            .map(|h| {
                let of = |s: PaymentStatus| {
                    payments
                        .iter()
                        .find(|p| p.id.eq_ignore_ascii_case(h) && p.status == s)
                };
                if let Some(p) = of(PaymentStatus::Succeeded) {
                    InvoiceState::Settled {
                        received_msat: p.amount_msat,
                    }
                } else if of(PaymentStatus::Pending).is_some() {
                    InvoiceState::Open
                } else if of(PaymentStatus::Failed).is_some() {
                    InvoiceState::Gone
                } else {
                    InvoiceState::Unknown
                }
            })
            .collect())
    }

    /// The preimage of an invoice this node issued, whether or not it has been paid over
    /// Lightning: what settles a payment between two of our own deposits on the ledger. `None`
    /// when the backend does not hold it (or gives it only once the invoice is settled).
    fn own_invoice_preimage(&self, payment_hash_hex: &str) -> Result<Option<[u8; 32]>, Error> {
        self.get_payment_preimage(payment_hash_hex)
    }

    // ── Hold invoices (Lightning bridge — DEP-10 §Receive) ─────────────────
    //
    // A hold invoice is a BOLT-11 for an EXTERNALLY-supplied payment hash:
    // the node doesn't know the preimage, so arriving HTLCs are parked
    // ("accepted") rather than settled, until the caller either settles with
    // the preimage or cancels and releases the HTLCs back to the payer.
    //
    // This is the LN-side half of the HTLC bridge: the wallet holds the
    // preimage, the bridge issues the hold invoice, the on-ledger reveal is
    // what unlocks the upstream settlement. Backend support varies — see
    // `supports_hold_invoices` — and a bridge daemon MUST consult the probe
    // before advertising `invoice_receive` (bridge-pay needs none of this
    // and works on every backend).

    /// Whether this backend can do hold invoices.
    ///
    /// - LND: `true` — native `invoicesrpc` support, in stock release builds.
    /// - LDK: `true` against an ldk-server built with the hold-invoice
    ///   commands; `false` against an older sidecar (probe at construction).
    /// - CLN: `true` iff the `holdinvoice` plugin is loaded
    ///   (github.com/daywalker90/holdinvoice); core CLN has no hold support.
    fn supports_hold_invoices(&self) -> bool {
        false
    }

    /// Create a BOLT-11 invoice for an externally-supplied payment hash.
    /// HTLCs paying it are held unsettled until [`Self::settle_hold_invoice`]
    /// or [`Self::cancel_hold_invoice`]. Returns the bech32 invoice string.
    ///
    /// `expiry_secs` is the BOLT-11 invoice expiry (how long the payer has
    /// to start paying) — NOT the HTLC hold window, which is governed by the
    /// HTLC's own CLTV and surfaced via [`Self::lookup_hold_invoice`].
    ///
    /// `cltv_expiry_delta` REQUESTS a hold window (the invoice's
    /// `min_final_cltv_expiry_delta`). Backend support varies — LND honors
    /// it, CLN's hold-plugin RPC and LDK's `receive_for_hash` ignore it —
    /// so the bridge MUST still treat the window as measured, not assumed:
    /// read the actual expiry from [`Self::lookup_hold_invoice`]'s
    /// `Accepted::htlc_expiry_height` after HTLCs park (DEP-10 §"Hold
    /// windows"). Keep requests ≤ ~288: payer wallets cap total route CLTV
    /// (CLN's `pay` maxdelay defaults to 2016 across the whole route) and
    /// refuse invoices demanding extreme final deltas.
    fn create_hold_invoice(
        &self,
        _amount_msat: u64,
        _payment_hash_hex: &str,
        _description: &str,
        _expiry_secs: u32,
        _cltv_expiry_delta: Option<u16>,
    ) -> Result<String, Error> {
        Err(Error::Protocol(
            "hold invoices not supported by this Lightning backend".to_string(),
        ))
    }

    /// Current state of a hold invoice previously created with
    /// [`Self::create_hold_invoice`], keyed by its payment hash.
    ///
    /// `Accepted` is the bridge's gate: HTLCs are parked, and
    /// `htlc_expiry_height` (when the backend surfaces it) is the earliest
    /// CLTV among the held HTLCs — the bridge derives its on-ledger
    /// `TransferLock.timeout_height` from this, minus the safety margin Δ.
    fn lookup_hold_invoice(&self, _payment_hash_hex: &str) -> Result<HoldInvoiceState, Error> {
        Err(Error::Protocol(
            "hold invoices not supported by this Lightning backend".to_string(),
        ))
    }

    /// Settle the held HTLCs with the preimage (learned from the on-ledger
    /// `TransferComplete` reveal). Idempotent on already-settled invoices
    /// where the backend allows it; otherwise returns the backend's error.
    fn settle_hold_invoice(&self, _preimage_hex: &str) -> Result<(), Error> {
        Err(Error::Protocol(
            "hold invoices not supported by this Lightning backend".to_string(),
        ))
    }

    /// Cancel the hold invoice and release any held HTLCs back to the payer
    /// (used when the on-ledger lock timed out without a reveal).
    fn cancel_hold_invoice(&self, _payment_hash_hex: &str) -> Result<(), Error> {
        Err(Error::Protocol(
            "hold invoices not supported by this Lightning backend".to_string(),
        ))
    }
}

/// Lifecycle of a hold invoice. The bridge's receive loop polls
/// [`LightningBackend::lookup_hold_invoice`] and acts on transitions:
/// `Open → Accepted` triggers the on-ledger `TransferLock`;
/// ledger reveal triggers settle; ledger timeout triggers cancel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldInvoiceState {
    /// Invoice issued; no HTLCs have arrived yet.
    Open,
    /// HTLC(s) arrived and are being held unsettled. Safe to lock on-ledger.
    Accepted {
        /// The height at which the node lets the HTLCs go: past it the preimage claims
        /// nothing. That is before their CLTV expiry, by what the node keeps for itself (LND
        /// `htlcs[].expiry_height` less `holdexpirydelta`; CLN the same less the plugin's
        /// `hold-expiry-deadline`; LDK `claim_deadline`). `None`: the backend does not say, and
        /// a bridge locks nothing against it.
        htlc_expiry_height: Option<u32>,
    },
    /// Preimage was provided; HTLCs settled; upstream funds claimed.
    Settled,
    /// Invoice canceled; held HTLCs released back to the payer.
    Canceled,
}

#[derive(Debug, Clone)]
pub struct NodeInfo {
    /// 33-byte compressed pubkey of the Lightning node, hex-encoded.
    pub node_id: String,
    /// Best block height the backend has seen. `None` if the backend's
    /// chain view isn't synchronized or doesn't expose this.
    pub current_best_block_height: Option<u32>,
    /// Best block hash the backend has seen, hex-encoded. Pairs with
    /// `current_best_block_height`.
    pub current_best_block_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Balances {
    /// Total on-chain bitcoin under the backend's control, sats. Includes
    /// confirmed UTXOs that are reserved (anchor commitments, in-flight tx
    /// outputs, etc.).
    pub onchain_total_sats: u64,
    /// On-chain bitcoin freely spendable right now — excludes anchor
    /// reserves, in-flight outputs, and anything otherwise pinned.
    pub onchain_spendable_sats: u64,
    /// Sum of all channel balances available for routing/sending, sats.
    pub lightning_total_sats: u64,
}

#[derive(Debug, Clone)]
pub struct ChannelInfo {
    /// Funding-txid-based channel id, hex-encoded.
    pub channel_id: String,
    /// Peer's node pubkey, hex-encoded.
    pub counterparty_node_id: String,
    /// Total channel value (funding amount), sats.
    pub capacity_sats: u64,
    /// Amount sendable from this side, msat.
    pub outbound_capacity_msat: u64,
    /// Amount receivable on this side, msat.
    pub inbound_capacity_msat: u64,
    /// True iff the channel is usable for routing right now (confirmed,
    /// peer reachable, not in dispute).
    pub is_usable: bool,
    /// True iff the channel is opened (funding confirmed) — broader than
    /// `is_usable`; a ready channel may not currently route if the peer
    /// is offline.
    pub is_ready: bool,
}

#[derive(Debug, Clone)]
pub struct PaymentInfo {
    /// Backend-assigned payment id. By convention the BOLT11 payment_hash
    /// in hex, but treated as an opaque string by the trait.
    pub id: String,
    /// Lifecycle stage.
    pub status: PaymentStatus,
    /// Amount of the payment, msat. `None` for amountless invoices that
    /// haven't been paid yet.
    pub amount_msat: Option<u64>,
    /// Preimage hex if the backend has surfaced one. May be `None` even
    /// for succeeded payments — depends on the backend's data model.
    pub preimage_hex: Option<String>,
}

/// What a backend's records say of an invoice it issued ([`LightningBackend::invoice_states`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvoiceState {
    /// Payable (or expired by the clock: the backend does not say), nothing arrived.
    Open,
    /// A payment has arrived and is held, not yet settled: in flight.
    Accepted,
    /// Paid. What arrived, where the backend says.
    Settled { received_msat: Option<u64> },
    /// Cancelled, or expired, with nothing in flight: it can no longer be paid.
    Gone,
    /// The backend has no record of it.
    Unknown,
}

/// Marks an error as the backend's own answer to a pay request: it processed the request and
/// declined or ended it. Any other error (a timeout, a dropped connection, a reply we could
/// not read) says nothing about whether a payment is out.
pub const REFUSED: &str = "[ln-refused] ";

/// An error that is the backend's own answer to a pay request.
pub fn refused(what: impl std::fmt::Display) -> Error {
    Error::Wallet(format!("{REFUSED}{what}"))
}

/// Whether `e` is the backend's own answer ([`refused`]).
pub fn is_refusal(e: &Error) -> bool {
    e.to_string().contains(REFUSED)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaymentStatus {
    Pending,
    Succeeded,
    Failed,
}

/// Build the [`LightningBackend`] selected at runtime via environment.
///
/// `LIGHTNING_BACKEND` selects the impl. Defaults to `ldk` so existing
/// deployments keep working without any env changes.
///
/// Per-backend config also comes from env:
/// - `ldk` — `LDK_CLI`, `LDK_HOST`, `LDK_PORT`, `LDK_API_KEY` (see
///   [`crate::ldk_backend::LdkBackendConfig::from_env`])
/// - `lnd` — `LND_REST_URL`, `LND_MACAROON_HEX` or `LND_MACAROON_FILE`,
///   `LND_TLS_CERT_FILE`, `LND_TLS_INSECURE` (see
///   [`crate::lnd_backend::LndBackend::from_env`])
/// - `cln` — `CLN_SOCKET_PATH` (see
///   [`crate::cln_backend::ClnBackend::from_env`])
///
/// Construction errors (missing macaroon, unreadable socket, etc.) panic
/// — these are startup-time misconfiguration the operator needs to see
/// immediately, not runtime errors callers should try to recover from.
/// Message returned by every [`NoneBackend`] Lightning operation.
const LN_DISABLED: &str = "Lightning is disabled (LIGHTNING_BACKEND=none). Set \
    LIGHTNING_BACKEND=ldk|lnd|cln to enable invoices and cross-ledger payments.";

/// The explicit "no Lightning" backend, selected by `LIGHTNING_BACKEND=none`.
///
/// This is the sanctioned way to run an operator without a Lightning node:
/// same-ledger transfers still work; invoice minting and cross-ledger (LN)
/// payments are simply unavailable and say so clearly. Every write op returns
/// a plain-English "disabled" error instead of a cryptic `ldk-server-cli: No
/// such file or directory`; read-only pollers get empty results so background
/// loops (auto-settle, status) don't spam. `smoke_test` passes — "off" is a
/// valid, deliberately-chosen state, so the startup gate lets it through.
pub struct NoneBackend;

impl LightningBackend for NoneBackend {
    fn get_node_info(&self) -> Result<NodeInfo, Error> {
        Err(Error::Protocol(LN_DISABLED.to_string()))
    }
    fn get_balances(&self) -> Result<Balances, Error> {
        Err(Error::Protocol(LN_DISABLED.to_string()))
    }
    fn create_invoice(&self, _amount_msat: u64, _description: &str) -> Result<String, Error> {
        Err(Error::Protocol(LN_DISABLED.to_string()))
    }
    fn create_invoice_with_desc_hash(
        &self,
        _amount_msat: u64,
        _desc_hash_hex: &str,
    ) -> Result<String, Error> {
        Err(Error::Protocol(LN_DISABLED.to_string()))
    }
    fn create_invoice_any_amount(&self, _description: &str) -> Result<String, Error> {
        Err(Error::Protocol(LN_DISABLED.to_string()))
    }
    fn pay_invoice(&self, _invoice: &str) -> Result<String, Error> {
        Err(Error::Protocol(LN_DISABLED.to_string()))
    }
    fn pay_invoice_with_amount(&self, _invoice: &str, _amount_msat: u64) -> Result<String, Error> {
        Err(Error::Protocol(LN_DISABLED.to_string()))
    }
    fn list_channels(&self) -> Result<Vec<ChannelInfo>, Error> {
        Ok(Vec::new())
    }
    fn list_payments(&self) -> Result<Vec<PaymentInfo>, Error> {
        Ok(Vec::new())
    }
    fn get_payment_preimage(&self, _payment_id_hex: &str) -> Result<Option<[u8; 32]>, Error> {
        Ok(None)
    }
    /// "Off" is a valid state — let the startup gate through.
    fn smoke_test(&self) -> Result<(), Error> {
        Ok(())
    }
}

/// Build the runtime Lightning backend from `LIGHTNING_BACKEND`.
///
/// There is deliberately NO silent default: an unset value is an error, not an
/// implicit `ldk`. The operator must choose a backend (`ldk`/`lnd`/`cln`) or
/// explicitly opt out with `none`. Combined with the `deposits-node run`
/// startup smoke test, this guarantees a running daemon either has a *reachable*
/// Lightning backend or has been told, on purpose, that it has none — never a
/// phantom backend that fails cryptically on the first invoice.
pub fn from_env() -> Box<dyn LightningBackend> {
    match std::env::var("LIGHTNING_BACKEND").ok().as_deref() {
        None | Some("") => panic!(
            "LIGHTNING_BACKEND is not set. Set it to \"ldk\", \"lnd\", or \"cln\" to enable \
             Lightning, or \"none\" to run without it (invoice + cross-ledger rails disabled)."
        ),
        Some("none") => Box::new(NoneBackend),
        Some("ldk") => Box::new(crate::ldk_backend::LdkBackend::from_env()),
        // Built off the async workers: a blocking HTTP client may not be built on one.
        Some("lnd") => Box::new(
            crate::chain_backend::off_budget(crate::lnd_backend::LndBackend::from_env)
                .unwrap_or_else(|e| panic!("LND backend init failed: {}", e)),
        ),
        Some("cln") => Box::new(
            crate::cln_backend::ClnBackend::from_env()
                .unwrap_or_else(|e| panic!("CLN backend init failed: {}", e)),
        ),
        Some(other) => panic!(
            "LIGHTNING_BACKEND={:?} not supported. Supported: \"ldk\", \"lnd\", \"cln\", \"none\".",
            other
        ),
    }
}

#[cfg(test)]
mod none_backend_tests {
    use super::*;

    /// `LIGHTNING_BACKEND=none` disables invoice/payment ops with a clear,
    /// actionable error, keeps read-only pollers quiet (empty, not Err), and
    /// passes the startup smoke test so the daemon boots with LN intentionally
    /// off. This is the sanctioned "no Lightning" state.
    #[test]
    fn none_backend_behaviour() {
        let b = NoneBackend;
        // Off is a valid state — startup gate lets it through.
        assert!(b.smoke_test().is_ok());
        // Write ops fail clearly, naming the knob to turn.
        for msg in [
            b.create_invoice(1000, "x").unwrap_err().to_string(),
            b.create_invoice_any_amount("x").unwrap_err().to_string(),
            b.pay_invoice("lnbc1...").unwrap_err().to_string(),
            b.get_node_info().unwrap_err().to_string(),
        ] {
            assert!(msg.contains("LIGHTNING_BACKEND"), "unhelpful msg: {msg}");
        }
        // Read-only pollers stay quiet so background loops don't spam.
        assert!(b.list_payments().unwrap().is_empty());
        assert!(b.list_channels().unwrap().is_empty());
        assert_eq!(b.get_payment_preimage("deadbeef").unwrap(), None);
    }
}
