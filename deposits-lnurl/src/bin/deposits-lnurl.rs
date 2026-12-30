//! LNURL-pay gateway for Bitcoin Deposits
//!
//! Serves LUD-06/LUD-16 endpoints that translate LNURL-pay callbacks into
//! deposits-node `make_invoice` requests via Nostr.
//!
//! Lightning address format: `<deposit_id>@<ledger_prefix>.<base_domain>`
//!
//! `deposit_id` is the 32-char hex hash of the deposit's miniscript descriptor.
//! The ledger ID comes from the subdomain (wildcard DNS). A single server
//! handles all ledgers via `*.<base_domain>`.
//!
//! Flow:
//!   1. Payer resolves `<deposit_id>@a08153ed.pay.example.com`
//!   2. GET https://a08153ed.pay.example.com/.well-known/lnurlp/<deposit_id>
//!   3. Response: metadata, min/max, callback URL
//!   4. Payer calls callback with ?amount=<msats>
//!   5. Server extracts ledger ID from Host header subdomain
//!   6. Server sends kind 20101 make_invoice to operator relay
//!   7. Operator responds with kind 20102 containing BOLT11 invoice
//!   8. Server returns invoice to payer
//!
//! Env vars:
//!   LNURL_NSEC          - Service key (hex or nsec) for signing Nostr requests
//!   LNURL_RELAYS        - Comma-separated relay URLs
//!   LNURL_DOMAIN        - Base domain (e.g. pay.example.com). Subdomains = ledger IDs.
//!   LNURL_EXPLORER_HOST - The explorer's own name (default: ledgers.<domain>). It must lead to this gateway,
//!                         and must be one where the web wallet was never used: a seed may still be stored
//!                         where it was. Before 2026-12-17 every name that led here had the wallet, so if
//!                         *.<domain> did, choose a name that did not.
//!   LNURL_LISTEN        - HTTP listen address (default: 0.0.0.0:3000)
//!   LNURL_MIN_SATS      - Minimum payment (default: 1)
//!   LNURL_MAX_SATS      - Maximum payment (default: 1000000)
//!
//! Behind a proxy: it must pass the Host header on (nginx: `proxy_set_header Host $host;`). X-Forwarded-Host
//! and Forwarded are not read, since anybody can send them: they put the explorer, for everyone behind a
//! shared cache, on names where a wallet's seed is stored.

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderName, HeaderValue, Method, StatusCode, Uri},
    response::{Html, IntoResponse, Json, Redirect},
    routing::get,
    Router,
};
use nostr_sdk::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;

// ============================================================================
// Types
// ============================================================================

struct AppState {
    keys: Keys,
    client: Client,
    domain: String,
    explorer_host: String,
    web_dir: String,
    min_msats: u64,
    max_msats: u64,
    /// Reads ledgers' chains off the same relays (`deposits_wallet::wallet_cli::view`).
    reader: deposits_nostr::NostrTransport,
    /// Pending make_invoice requests: request_event_id → who may answer it (the ledger's
    /// operator and its delegate) and the oneshot sender. The id is public, so anyone can
    /// publish a 20102 that quotes it; theirs would be the invoice the payer pays.
    pending: Mutex<HashMap<String, Pending>>,
    /// The ledgers we were asked about. Used to gift-wrap requests (operator_pubkey) and to
    /// clamp `maxSendable` on the LNURL metadata response (max_deposit_balance_msats).
    ledger_info: Mutex<HashMap<String, Arc<Mutex<Option<Known>>>>>,
    /// NIP-57 zap-request lifecycle: payment_hash (hex) → recorded
    /// pending zap. When the matching `InvoiceCredit` is observed on
    /// the operator's ledger, we publish a Kind 9735 receipt
    /// referencing the original zap request. Lost on gateway restart —
    /// the credit still happens, but the depositor doesn't get a zap
    /// receipt for that one.
    pending_zaps: Mutex<HashMap<String, PendingZap>>,
}

type Pending = (Vec<PublicKey>, tokio::sync::oneshot::Sender<serde_json::Value>);

/// A ledger as last read. Its chain is followed, not kept as first seen: a dispute can give the
/// ledger another operator, and the one it took it from would go on being sent the requests and
/// believed about the invoices for as long as the gateway ran.
struct Known {
    view: deposits_wallet::wallet_cli::view::LedgerView,
    info: Option<LedgerInfo>,
    at: std::time::Instant,
}

/// How old what we know of a ledger may be.
const LEDGER_INFO_AGE: std::time::Duration = std::time::Duration::from_secs(60);

/// What we learned about a ledger from its chain and its operator's Kind 39100 advertisement.
#[derive(Clone)]
struct LedgerInfo {
    /// Operator's nostr pubkey — recipient of gift-wrapped requests.
    operator_pubkey: PublicKey,
    /// The keys whose answer about this ledger counts: its operator, as its verified chain
    /// names it, and the delegate that operator's own advertisement names.
    responders: Vec<PublicKey>,
    /// Per-deposit balance cap (msats). 0 = unlimited.
    /// Reflected into LNURL `maxSendable`.
    max_deposit_balance_msats: u64,
}

/// Recorded NIP-57 zap request awaiting payment confirmation.
struct PendingZap {
    /// The ledger the invoice credits.
    ledger_id: String,
    /// Original zap-request event JSON (Kind 9734) as the wallet sent
    /// it. Embedded verbatim into the eventual receipt as the
    /// `description` tag value, per NIP-57.
    request_json: String,
    /// BOLT11 invoice we returned to the wallet. Goes into the receipt's
    /// `bolt11` tag.
    bolt11: String,
    /// `p` tag from the zap request — the recipient (deposit owner) the
    /// zap is addressed to.
    recipient_pubkey: String,
    /// `e` tag from the zap request, if any — the event being zapped.
    event_id: Option<String>,
    /// Relays from the zap request's `relays` tag, filtered to FQDN
    /// `wss://` / `ws://` URLs. The receipt is published here per
    /// NIP-57; non-FQDN entries (docker hostnames etc.) are dropped.
    request_relays: Vec<String>,
}

#[derive(Serialize)]
struct LnurlPayResponse {
    tag: &'static str,
    callback: String,
    #[serde(rename = "minSendable")]
    min_sendable: u64,
    #[serde(rename = "maxSendable")]
    max_sendable: u64,
    metadata: String,
    #[serde(rename = "commentAllowed")]
    comment_allowed: u16,
    /// NIP-57: signals to wallets that the callback accepts a `nostr=`
    /// param carrying a zap-request event.
    #[serde(rename = "allowsNostr")]
    allows_nostr: bool,
    /// NIP-57: hex pubkey wallets should expect to author the eventual
    /// Kind 9735 zap receipt. Must equal `state.keys.public_key()`.
    #[serde(rename = "nostrPubkey")]
    nostr_pubkey: String,
}

#[derive(Deserialize)]
struct CallbackParams {
    amount: u64, // msats
    comment: Option<String>,
    /// NIP-57 zap-request event, urlencoded JSON. When present the
    /// invoice's description_hash commits to sha256 of this raw value
    /// and we record a pending zap for receipt publishing later.
    nostr: Option<String>,
}

#[derive(Serialize)]
struct CallbackResponse {
    pr: String, // BOLT11 invoice
    routes: Vec<()>,
    /// Operator + cosigner attestation artifacts forwarded from the
    /// operator's `make_invoice` response. A depositor who pays the
    /// invoice and never sees the credit can use these to file a
    /// fraud proof and burn the operator's collateral.
    #[serde(skip_serializing_if = "Option::is_none")]
    attestations: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct LnurlError {
    status: &'static str,
    reason: String,
}

// ============================================================================
// Env helpers
// ============================================================================

fn env_or_file(name: &str) -> Option<String> {
    if let Ok(val) = std::env::var(name) {
        return Some(val);
    }
    if let Ok(path) = std::env::var(format!("{}_FILE", name)) {
        return std::fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string());
    }
    None
}

// ============================================================================
// LNURL-pay endpoints
// ============================================================================

// Bech32 charset for encoding ledger IDs into DNS-safe subdomains
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Encode bytes as bech32 data characters (no HRP, no checksum — just the data part).
/// 32 bytes → 52 chars, fits in a DNS label.
fn bytes_to_bech32_data(bytes: &[u8]) -> String {
    // Convert 8-bit groups to 5-bit groups
    let mut result = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            result.push(BECH32_CHARSET[((acc >> bits) & 0x1f) as usize]);
        }
    }
    if bits > 0 {
        result.push(BECH32_CHARSET[((acc << (5 - bits)) & 0x1f) as usize]);
    }
    String::from_utf8(result).unwrap()
}

/// Decode bech32 data characters back to bytes.
fn bech32_data_to_bytes(s: &str) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut result = Vec::new();
    for c in s.bytes() {
        let idx = BECH32_CHARSET.iter().position(|&ch| ch == c)?;
        acc = (acc << 5) | idx as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            result.push((acc >> bits) as u8);
        }
    }
    Some(result)
}

/// Encode a hex ledger ID to a bech32-data subdomain label.
fn ledger_to_subdomain(hex_id: &str) -> Option<String> {
    let bytes = hex::decode(hex_id).ok()?;
    Some(bytes_to_bech32_data(&bytes))
}

/// Decode a bech32-data subdomain label back to a hex ledger ID.
fn subdomain_to_ledger(subdomain: &str) -> Option<String> {
    let bytes = bech32_data_to_bytes(subdomain)?;
    if bytes.len() == 32 {
        Some(hex::encode(bytes))
    } else {
        None
    }
}

fn lnurl_err(msg: &str) -> (StatusCode, Json<LnurlError>) {
    (
        StatusCode::BAD_REQUEST,
        Json(LnurlError {
            status: "ERROR",
            reason: msg.to_string(),
        }),
    )
}

/// Extract the full hex ledger ID from the Host header subdomain.
///
/// Host `<sub>.<base_domain>` → 64-char lowercase hex. Two accepted forms:
///   1. `<sub>` is exactly 52 bech32-data chars → decodes to 32 bytes
///   2. `<sub>` is exactly 64 hex chars → returned verbatim (lowercased)
///
/// Anything else (including short bech32 / hex prefixes) is rejected.
/// Accepting prefixes here would let an attacker register a colliding
/// ledger whose ID shares the same prefix and intercept payments — a
/// 32-byte ledger ID fits in a single 63-char DNS label as bech32, so
/// there's no benefit to allowing shorter forms server-side.
///
/// Falls back to LNURL_DEFAULT_LEDGER (full 64-hex) if no subdomain.
fn extract_ledger_from_host(host: &str, base_domain: &str) -> Option<String> {
    // Strip port if present
    let host_no_port = host.split(':').next().unwrap_or(host);
    let base_no_port = base_domain.split(':').next().unwrap_or(base_domain);

    if host_no_port.ends_with(base_no_port) && host_no_port.len() > base_no_port.len() {
        let prefix = &host_no_port[..host_no_port.len() - base_no_port.len()];
        let prefix = prefix.trim_end_matches('.');
        if !prefix.is_empty() {
            // Full bech32 (52 chars → 32 bytes → 64 hex)
            if let Some(hex_id) = subdomain_to_ledger(prefix) {
                return Some(hex_id);
            }
            // Raw 64-char hex
            if prefix.len() == 64 && prefix.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(prefix.to_lowercase());
            }
            return None;
        }
    }

    // Fallback: check env var for single-ledger deployments
    std::env::var("LNURL_DEFAULT_LEDGER").ok()
}

/// What a host name serves. The web wallet kept its seed, unencrypted, where any page of its origin can
/// read it, and until 2026-12-17 every name had the wallet. So the explorer has a name of its own, and on
/// all others the wallet's page, which loads nothing and shows nothing from outside, is the only one.
#[derive(Debug, PartialEq)]
enum Site {
    /// `wallet.<domain>`: the wallet's page.
    Wallet,
    /// `LNURL_EXPLORER_HOST`: the explorer.
    Explorer,
    /// Any other: the wallet's page for whoever used it there, the LNURL paths, and the way to the
    /// explorer.
    Old,
    /// Development: the gateway's own name is localhost, and so is the one asked for.
    Both,
}

fn name(host: &str) -> String {
    host.split(':').next().unwrap_or(host).to_lowercase()
}

fn site(host: &str, state: &AppState) -> Site {
    let local = |h: &str| h == "localhost" || h == "127.0.0.1";
    let (host, domain) = (name(host), name(&state.domain));
    if host.starts_with("wallet.") {
        Site::Wallet
    } else if host == name(&state.explorer_host) {
        Site::Explorer
    } else if local(&host) && local(&domain) {
        Site::Both
    } else {
        Site::Old
    }
}

/// The name a request was sent to: its `Host`, which only the sender's own browser and proxy set.
struct AskedHost(String);

#[axum::async_trait]
impl<S: Sync> axum::extract::FromRequestParts<S> for AskedHost {
    type Rejection = StatusCode;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, StatusCode> {
        let mut named = parts.headers.get_all(header::HOST).iter();
        let host = named.next().map(|h| h.to_str().map_err(|_| StatusCode::BAD_REQUEST)).transpose()?;
        // HTTP/2 has it here; a request that says both says one name.
        let target = parts.uri.authority().map(|a| a.as_str());
        match (host, target, named.next()) {
            (Some(h), Some(t), None) if !h.eq_ignore_ascii_case(t) => Err(StatusCode::BAD_REQUEST),
            (Some(h), _, None) | (None, Some(h), None) => Ok(Self(h.to_string())),
            _ => Err(StatusCode::BAD_REQUEST),
        }
    }
}

/// A setting that names a host, as browsers write it: in lower case, without the dot that may end it,
/// with its port if it has one. Anything but a plain host name is an error.
fn plain_host(setting: &str, value: &str) -> Result<String, String> {
    let value = value.trim().to_lowercase();
    let (host, port) = match value.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (value.as_str(), None),
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let fits = host.len() <= 253
        && host.split('.').all(label)
        && port.is_none_or(|p| p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok());
    if !fits {
        return Err(format!("{setting} is {value:?}: give a host name, such as pay.example.com"));
    }
    Ok(port.map_or(host.to_string(), |p| format!("{host}:{p}")))
}

/// The explorer's host name: `LNURL_EXPLORER_HOST`, or `ledgers.<domain>`. Not one that had the wallet.
/// `domain` is a [`plain_host`].
fn explorer_host(set: Option<String>, domain: &str) -> Result<String, String> {
    let host = match set {
        Some(host) => plain_host("LNURL_EXPLORER_HOST", &host)?,
        None => format!("ledgers.{domain}"),
    };
    let it = name(&host);
    if it == name(domain) || ["wallet.", "explorer.", "www."].iter().any(|p| it.starts_with(p)) {
        return Err(format!(
            "LNURL_EXPLORER_HOST is {host}, where the web wallet was served: a seed may be stored there, \
             and any page of that name could read it. Give the explorer a name of its own"
        ));
    }
    Ok(host)
}

/// `/name.js` or `/vendor/name.js`, spelled plainly: a file the pages load, and no page.
fn is_script(path: &str) -> bool {
    let name = path.strip_prefix("/vendor/").or(path.strip_prefix("/"));
    name.and_then(|n| n.strip_suffix(".js")).is_some_and(|n| {
        n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    })
}

const NOSNIFF: (HeaderName, &str) = (header::X_CONTENT_TYPE_OPTIONS, "nosniff");

/// The wallet's page, and what goes with it: the program its owner saves from it, and the service worker
/// that keeps a form still open in an old tab from posting the seed.
fn wallet_file(path: &str) -> Option<axum::response::Response> {
    let (kind, body) = match path {
        "/wallet" | "/index.html" => ("text/html; charset=utf-8", assets().wallet_index),
        "/web-wallet-to-cli.py" => ("application/octet-stream", assets().wallet_to_cli),
        "/sw.js" => ("text/javascript", assets().wallet_worker),
        _ => return None,
    };
    // The page's own policy is in it; a policy there cannot say this one.
    let frame = (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'");
    Some(([(header::CONTENT_TYPE, kind), NOSNIFF, frame], body).into_response())
}

/// Where the explorer has the page that an old name was asked for.
fn explorer_page(host: &str, uri: &Uri, state: &AppState) -> Option<String> {
    const PAGES: [&str; 9] = [
        "explorer", "nodes", "ledgers", "ledger", "update", "deposit", "deposits", "live",
        "request-payment",
    ];
    let ledger = (!name(host).starts_with("explorer."))
        .then(|| extract_ledger_from_host(host, &state.domain))
        .flatten();
    let asked = uri.path().strip_prefix('/')?;
    let page = match asked.strip_suffix(".html").unwrap_or(asked) {
        "" if asked.is_empty() && ledger.is_some() => "ledger",
        "" if asked.is_empty() => "",
        page => PAGES.into_iter().find(|p| *p == page)?,
    };
    // What follows the # in a link, the browser keeps.
    let named = uri.query().unwrap_or("");
    let has_ledger = named.split('&').any(|q| q.starts_with("ledger="));
    let of_host = ledger.filter(|_| !has_ledger).map(|id| format!("ledger={id}"));
    let query: Vec<&str> =
        of_host.as_deref().into_iter().chain(Some(named).filter(|q| !q.is_empty())).collect();
    let mark = if query.is_empty() { "" } else { "?" };
    Some(format!("//{}/{page}{mark}{}", state.explorer_host, query.join("&")))
}

/// An LNURL answer on a name where a seed may be: JSON, or it is said in JSON, whatever is in it.
fn only_json(mut answer: axum::response::Response) -> axum::response::Response {
    let kind = answer.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
    if !kind.is_some_and(|k| k.starts_with("application/json")) {
        let status = answer.status();
        let reason = status.canonical_reason().unwrap_or("error").to_string();
        answer = (status, Json(LnurlError { status: "ERROR", reason })).into_response();
    }
    answer.headers_mut().insert(NOSNIFF.0, HeaderValue::from_static(NOSNIFF.1));
    answer
}

/// Before every route: which of them the host has. What depends on the host is kept by no cache, which
/// might give it to somebody who asked another: all but the explorer's scripts.
async fn by_site(
    State(state): State<Arc<AppState>>,
    AskedHost(host): AskedHost,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let file = matches!(site(&host, &state), Site::Explorer | Site::Both) && is_script(request.uri().path());
    let mut answer = of_site(state, host, request, next).await;
    if !(file && matches!(answer.status(), StatusCode::OK | StatusCode::NOT_MODIFIED)) {
        answer.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    answer
}

async fn of_site(
    state: Arc<AppState>,
    host: String,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let site = site(&host, &state);
    if matches!(site, Site::Explorer | Site::Both) {
        let to_wallet = matches!(request.uri().path(), "/wallet" | "/wallet/" | "/index.html");
        if site == Site::Explorer && to_wallet {
            return Redirect::temporary(&format!("//wallet.{}/", state.domain)).into_response();
        }
        return next.run(request).await;
    }
    // A password manager saved the seed from a form the page posted, which its service worker was to
    // catch. One that gets here is refused, its body unread.
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let path = request.uri().path();
    if let Some(file) = wallet_file(path) {
        return file;
    }
    let lnurl = ["/.well-known/lnurlp/", "/lnurl/callback/", "/api/request-payment"];
    match path {
        // Its link to the program is relative.
        "/wallet/" => Redirect::temporary("/wallet").into_response(),
        "/" if site == Site::Wallet => wallet_file("/wallet").expect("the page").into_response(),
        _ if site == Site::Wallet => StatusCode::NOT_FOUND.into_response(),
        _ if lnurl.iter().any(|p| path.starts_with(p)) => only_json(next.run(request).await),
        _ => match explorer_page(&host, request.uri(), &state) {
            Some(to) => Redirect::temporary(&to).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
    }
}

/// GET /ledger
///
/// Always serves the per-ledger detail page regardless of Host.
/// Useful for dev URLs that want to inspect a specific ledger
/// without spinning up the canonical subdomain — pass
/// `#ledger=<hex>&relay=<url>` in the URL.
async fn explorer_ledger() -> Html<&'static str> {
    Html(assets().explorer_ledger)
}

/// GET /explorer
///
/// Always serves the operators-and-ledgers overview regardless of
/// Host. Symmetric with `/ledger` for dev URLs.
async fn explorer_overview() -> Html<&'static str> {
    Html(assets().explorer_overview)
}

/// GET /update
///
/// Single-event detail view — full Nostr event, decoded
/// SignedLedgerUpdate fields, inner operation TLV, and hex dump.
/// Reads `#event=<64-hex-event-id>` from the URL.
async fn explorer_update() -> Html<&'static str> {
    Html(assets().explorer_update)
}

/// GET /deposit
///
/// Per-deposit detail view — reconstructs a single deposit's lifecycle
/// (descriptor, derived balance, activity timeline) from the Kind 9100
/// updates tagged with its `i` (affected-deposit) tag. Reads
/// `#deposit=<32-hex>` and either a `#ledger=<id>` override or the host
/// subdomain. With no `#deposit=`, shows a lookup form.
async fn explorer_deposit() -> Html<&'static str> {
    Html(assets().explorer_deposit)
}

/// GET /deposits
///
/// All deposits in a ledger: every deposit's balance / available / locked /
/// descriptor, computed by replaying the Kind 9100 chain through the canonical
/// LedgerState (wasm). Reads `#ledger=<id>` or the host subdomain.
async fn explorer_deposits() -> Html<&'static str> {
    Html(assets().explorer_deposits)
}

/// GET /live
///
/// Live view of every kind:9100 ledger update across all ledgers — a streaming
/// Nostr subscription rendered as it arrives. Pure client-side; no ledger
/// context needed.
async fn explorer_live() -> Html<&'static str> {
    Html(assets().explorer_live)
}

/// GET /wallet
///
/// The web wallet, in development (elsewhere: `keep_the_wallet_apart`). Symmetric with
/// `/explorer` and `/ledger` for dev URLs.
async fn wallet_index() -> Html<&'static str> {
    Html(assets().wallet_index)
}

/// Static UI assets the gateway serves alongside the LNURL endpoints.
///
/// These were `include_str!`-bundled into the binary, which made every
/// HTML/JS edit trigger a full Rust rebuild. Loading them at startup
/// from `DEPOSITS_WEB_DIR` (default `./deposits-web`, set to
/// `/usr/share/deposits-web` in the container) decouples the asset
/// layer from the cargo build cache: HTML edits only re-COPY the
/// runtime image.
///
/// Files are read once and `Box::leak`ed into `&'static str` so the
/// existing handler signatures (`Html<&'static str>`, etc.) stay
/// identical and the per-request hot path is a pointer dereference.
///
/// Only the HTML entry pages live here — they need Host-aware dispatch
/// (see `by_site`). Every other asset (sw.js, tlv-catalog.js, vendor/*,
/// the explorer's shared.js) is served straight off disk by the router's
/// `ServeDir` fallback, so there's no per-file wiring to forget.
struct StaticAssets {
    explorer_ledger: &'static str,
    explorer_overview: &'static str,
    explorer_update: &'static str,
    explorer_deposit: &'static str,
    explorer_deposits: &'static str,
    explorer_live: &'static str,
    wallet_index: &'static str,
    wallet_to_cli: &'static str,
    wallet_worker: &'static str,
    request_payment: &'static str,
}

impl StaticAssets {
    fn load(dir: &std::path::Path) -> Self {
        let load = |sub: &str| -> &'static str {
            let p = dir.join(sub);
            let s = std::fs::read_to_string(&p)
                .unwrap_or_else(|e| panic!("failed to read static asset {}: {}", p.display(), e));
            Box::leak(s.into_boxed_str())
        };
        Self {
            explorer_ledger: load("explorer/ledger.html"),
            explorer_overview: load("explorer/explorer.html"),
            explorer_update: load("explorer/update.html"),
            explorer_deposit: load("explorer/deposit.html"),
            explorer_deposits: load("explorer/deposits.html"),
            explorer_live: load("explorer/live.html"),
            wallet_index: load("wallet/index.html"),
            wallet_to_cli: load("wallet/web-wallet-to-cli.py"),
            wallet_worker: load("wallet/sw.js"),
            request_payment: load("explorer/request-payment.html"),
        }
    }
}

/// Static-file service for the bundled web UI: serve `<dir>/wallet`, and for
/// paths not found there fall through to `<dir>/explorer` (where the
/// explorer's `shared.js` lives). `.fallback` — NOT `.not_found_service`,
/// which wraps the inner response in `SetStatus(404)` and would 404 every
/// explorer asset even when the file is served.
fn web_assets_service(
    dir: &std::path::Path,
) -> tower_http::services::ServeDir<tower_http::services::ServeDir> {
    use tower_http::services::ServeDir;
    ServeDir::new(dir.join("wallet")).fallback(ServeDir::new(dir.join("explorer")))
}

/// What no route has: a file of the explorer's (`by_site` lets no other name get here).
async fn web_file(
    State(state): State<Arc<AppState>>,
    AskedHost(host): AskedHost,
    request: axum::extract::Request,
) -> axum::response::Response {
    use tower::ServiceExt;
    use tower_http::services::ServeDir;
    let dir = std::path::Path::new(&state.web_dir);
    let path = request.uri().path();
    // Some of its scripts are under wallet/; the page and the service worker there are not for here.
    let of_wallet = is_script(path) && path != "/sw.js";
    if site(&host, &state) == Site::Explorer && !of_wallet {
        return ServeDir::new(dir.join("explorer")).oneshot(request).await.into_response();
    }
    web_assets_service(dir).oneshot(request).await.into_response()
}

static ASSETS: std::sync::OnceLock<StaticAssets> = std::sync::OnceLock::new();

fn assets() -> &'static StaticAssets {
    ASSETS
        .get()
        .expect("ASSETS not initialized — call StaticAssets::load + ASSETS.set in main")
}

/// GET /.well-known/lnurlp/<deposit_id>
///
/// Returns LNURL-pay metadata. Ledger ID comes from the Host subdomain.
/// `deposit_id` is the 32-char hex deposit identifier (descriptor hash).
async fn lnurlp_metadata(
    State(state): State<Arc<AppState>>,
    AskedHost(host): AskedHost,
    Path(deposit_id): Path<String>,
) -> Result<Json<LnurlPayResponse>, (StatusCode, Json<LnurlError>)> {
    let ledger_hex = extract_ledger_from_host(&host, &state.domain)
        .ok_or_else(|| lnurl_err("Could not determine ledger from host. Subdomain must be the full 52-char bech32 (or 64-char hex) ledger ID."))?;

    // Discovery here also primes the cache for the eventual callback.
    // If the operator advertises a per-deposit balance cap, clamp
    // `maxSendable` against it — surfaces the cap before a depositor
    // builds an invoice that'd be rejected past it.
    let info = discover_ledger_info(&state, &ledger_hex).await;
    let max_sendable = match info.as_ref() {
        Some(i) if i.max_deposit_balance_msats > 0 => {
            state.max_msats.min(i.max_deposit_balance_msats)
        }
        _ => state.max_msats,
    };

    // Echo back the host the user came in on so the address wallets
    // display matches whatever DNS shape the operator's serving.
    let addr_domain = host.clone();
    let metadata = format!(
        "[[\"text/plain\",\"Pay to deposit {}\"],[\"text/identifier\",\"{}@{}\"]]",
        &deposit_id[..16.min(deposit_id.len())],
        deposit_id,
        addr_domain,
    );

    Ok(Json(LnurlPayResponse {
        tag: "payRequest",
        callback: format!("https://{}/lnurl/callback/{}", addr_domain, deposit_id),
        min_sendable: state.min_msats,
        max_sendable,
        metadata,
        comment_allowed: 0,
        allows_nostr: true,
        nostr_pubkey: state.keys.public_key().to_hex(),
    }))
}

/// Discover ledger metadata (operator pubkey + per-deposit balance cap)
/// from the operator's Kind 39100 advertisement. Cached per ledger.
///
/// The ad is signed by the operator's nostr key, so `event.pubkey` is the
/// authoritative operator identity. The per-deposit balance cap rides on
/// the ad's JSON content (`max_deposit_balance_msats`); 0 means unlimited.
async fn discover_ledger_info(state: &AppState, ledger_id: &str) -> Option<LedgerInfo> {
    let slot = {
        let mut known = state.ledger_info.lock().await;
        known.entry(ledger_id.to_string()).or_default().clone()
    };
    // Held while we read: callers about one ledger wait for one read of it.
    let mut slot = slot.lock().await;
    // Who operates the ledger is its chain's to say: anyone can publish an advertisement under
    // a ledger's tag, naming itself operator and delegate, and would then be sent the request
    // and believed about the invoice.
    use deposits_wallet::wallet_cli::view::{nostr_key, LedgerView};
    let (view, before) = match slot.take() {
        Some(k) if k.info.is_some() && k.at.elapsed() < LEDGER_INFO_AGE => {
            let info = k.info.clone();
            *slot = Some(k);
            return info;
        }
        Some(mut k) => {
            k.view.refresh(&state.reader).await;
            (k.view, k.info)
        }
        None => (
            LedgerView::read(&state.reader, ledger_id, None).await,
            None,
        ),
    };
    let info = match view.operator() {
        None => {
            log::warn!(
                "ledger {}…: {}",
                &ledger_id[..16.min(ledger_id.len())],
                view.standing()
            );
            None
        }
        Some(operator) => {
            // The delegate and the limits are the operator's to state, in an advertisement it
            // signed (DEP-04 §Operator → Delegate Delegation).
            let ad = state
                .reader
                .fetch_ledger_advertisement_by(ledger_id, nostr_key(&operator))
                .await
                .ok()
                .flatten()
                .filter(|ad| ad.operator_pubkey == hex::encode(operator.serialize()));
            Some(info_of(nostr_key(&operator), ad, before))
        }
    };
    *slot = Some(Known {
        view,
        info: info.clone(),
        at: std::time::Instant::now(),
    });
    info
}

/// What `operator`, the ledger's as its chain stands now, states in its advertisement `ad`. With
/// no advertisement to be had, what was known `before` stands if it was this operator's.
fn info_of(
    operator: PublicKey,
    ad: Option<deposits_nostr::LedgerAdvertisement>,
    before: Option<LedgerInfo>,
) -> LedgerInfo {
    if ad.is_none() {
        if let Some(b) = before.filter(|b| b.responders.first() == Some(&operator)) {
            return b;
        }
    }
    let messaging_pubkey = ad
        .as_ref()
        .and_then(|ad| ad.expected_responder())
        .unwrap_or(operator);
    let mut responders = vec![operator];
    if messaging_pubkey != operator {
        responders.push(messaging_pubkey);
    }
    LedgerInfo {
        operator_pubkey: messaging_pubkey,
        responders,
        max_deposit_balance_msats: ad.map_or(0, |ad| ad.max_deposit_balance_msats),
    }
}

/// Build a NIP-59-shaped gift-wrap (rumor → seal → wrap) for a Kind 20101
/// request, mirroring `send_admin_request` in deposits-node/src/nostr.rs.
///
/// Uses NIP-04 (not NIP-44) and Kind 20101 for the outer wrap so the daemon's
/// `process_ledger_request` accepts it via its existing unwrap path.
fn gift_wrap_request(
    sender: &Keys,
    recipient: &PublicKey,
    ledger_id: &str,
    action: &str,
    content: &str,
) -> Result<Event, String> {
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Rumor: unsigned 20101 event.
    let rumor_json = serde_json::json!({
        "kind": 20101,
        "content": content,
        "tags": [["l", ledger_id], ["action", action]],
        "pubkey": sender.public_key().to_hex(),
        "created_at": created_at,
    })
    .to_string();

    // Seal: NIP-04-encrypted rumor, kind 13, signed by us.
    let seal_content = nip04::encrypt(sender.secret_key(), recipient, &rumor_json)
        .map_err(|e| format!("seal encrypt failed: {}", e))?;
    let seal_event = EventBuilder::new(Kind::Custom(13), &seal_content)
        .sign_with_keys(sender)
        .map_err(|e| format!("seal sign failed: {}", e))?;
    let seal_json = serde_json::json!({
        "id": seal_event.id.to_hex(),
        "pubkey": seal_event.pubkey.to_hex(),
        "created_at": seal_event.created_at.as_u64(),
        "kind": 13,
        "content": seal_event.content,
        "sig": seal_event.sig.to_string(),
    })
    .to_string();

    // Wrap: outer kind 20101, NIP-04-encrypted to recipient, signed by a
    // throwaway key so relays can't link wraps to a long-lived identity.
    let throwaway = Keys::generate();
    let wrap_content = nip04::encrypt(throwaway.secret_key(), recipient, &seal_json)
        .map_err(|e| format!("wrap encrypt failed: {}", e))?;
    EventBuilder::new(Kind::Custom(20101), &wrap_content)
        .tag(Tag::public_key(*recipient))
        .tag(Tag::custom(
            TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::L)),
            [ledger_id],
        ))
        .tag(Tag::custom(TagKind::custom("action"), [action]))
        .sign_with_keys(&throwaway)
        .map_err(|e| format!("wrap sign failed: {}", e))
}

/// Try to gift-unwrap a kind-20102 response addressed to us.
/// Returns the inner response JSON on success, or None if the event isn't
/// a wrap or decryption fails.
/// The response a wrap carries, and who sealed it (which the decryption proves: only that key
/// and ours derive the shared secret).
fn gift_unwrap_response(recipient: &Keys, event: &Event) -> Option<(serde_json::Value, PublicKey)> {
    // Outer: encrypted by throwaway sender to us.
    let seal_json = nip04::decrypt(recipient.secret_key(), &event.pubkey, &event.content).ok()?;
    let seal: serde_json::Value = serde_json::from_str(&seal_json).ok()?;
    // Seal: encrypted by real operator key to us.
    let seal_pubkey_hex = seal.get("pubkey")?.as_str()?;
    let seal_pubkey = PublicKey::from_hex(seal_pubkey_hex).ok()?;
    let seal_content = seal.get("content")?.as_str()?;
    let rumor_json = nip04::decrypt(recipient.secret_key(), &seal_pubkey, seal_content).ok()?;
    let rumor: serde_json::Value = serde_json::from_str(&rumor_json).ok()?;
    let inner_content = rumor.get("content")?.as_str()?;
    Some((serde_json::from_str(inner_content).ok()?, seal_pubkey))
}

/// GET /lnurl/callback/<deposit_id>?amount=<msats>
///
/// Creates an invoice via the operator's deposits-node. Ledger from Host subdomain.
async fn lnurlp_callback(
    State(state): State<Arc<AppState>>,
    AskedHost(host): AskedHost,
    Path(deposit_id): Path<String>,
    Query(params): Query<CallbackParams>,
) -> Result<Json<CallbackResponse>, (StatusCode, Json<LnurlError>)> {
    let ledger_id = extract_ledger_from_host(&host, &state.domain)
        .ok_or_else(|| lnurl_err("Could not determine ledger from host. Subdomain must be the full 52-char bech32 (or 64-char hex) ledger ID."))?;
    make_lnurl_invoice(state, ledger_id, deposit_id, params).await
}

/// Core LNURL-pay invoice creation. Shared by the Host-routed `/lnurl/callback`
/// (ledger from subdomain) and the same-origin `/api/request-payment` (ledger as
/// an explicit param). Sends a `make_invoice` request to the operator's
/// deposits-node and returns the BOLT11.
async fn make_lnurl_invoice(
    state: Arc<AppState>,
    ledger_id: String,
    deposit_id: String,
    params: CallbackParams,
) -> Result<Json<CallbackResponse>, (StatusCode, Json<LnurlError>)> {
    if params.amount < state.min_msats || params.amount > state.max_msats {
        return Err(lnurl_err(&format!(
            "Amount must be between {} and {} msats",
            state.min_msats, state.max_msats
        )));
    }

    let amount_sats = params.amount / 1000;

    // NIP-57 zap: parse the `nostr=` param if present and compute its
    // sha256 — that's the description_hash the wallet will check the
    // invoice's `h` field against. We also stash the parsed event so a
    // successful invoice lets us record a pending zap for receipt
    // publishing later.
    let zap_request = match params.nostr.as_ref() {
        Some(raw) => {
            let parsed: serde_json::Value = serde_json::from_str(raw)
                .map_err(|e| lnurl_err(&format!("invalid `nostr=` JSON: {}", e)))?;
            if parsed.get("kind").and_then(|v| v.as_u64()) != Some(9734) {
                return Err(lnurl_err("`nostr=` event must be Kind 9734 (zap request)"));
            }
            Some((raw.clone(), parsed))
        }
        None => None,
    };
    let description_hash_hex: Option<String> = zap_request.as_ref().map(|(raw, _)| {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(raw.as_bytes()))
    });
    let description = params.comment.as_deref().unwrap_or("LNURL deposit");

    // Build make_invoice request — operator picks `h` field over `d`
    // when description_hash is set. The gateway only knows the
    // deposit_id from the URL; the daemon looks up the descriptor
    // from existing deposit state.
    let mut content = serde_json::json!({
        "deposit_id": deposit_id,
        "amount_sats": amount_sats,
        "description": description,
    });
    if let Some(ref dh) = description_hash_hex {
        content["description_hash"] = serde_json::Value::String(dh.clone());
    }

    // Gift-wrap to the operator. A ledger whose chain cannot be verified has no known
    // operator, and whoever answered for it would be handing the payer an invoice of its own.
    let Some(info) = discover_ledger_info(&state, &ledger_id).await else {
        return Err(lnurl_err(
            "This ledger's chain could not be verified from the relays; no invoice is served for it.",
        ));
    };
    let operator_pk = Some(info.operator_pubkey);
    let (event, wrapped) = match operator_pk {
        Some(recipient) => {
            let wrap = gift_wrap_request(
                &state.keys,
                &recipient,
                &ledger_id,
                "make_invoice",
                &content.to_string(),
            )
            .map_err(|e| lnurl_err(&format!("Gift-wrap failed: {}", e)))?;
            (wrap, true)
        }
        None => {
            let tags = vec![
                Tag::custom(
                    TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::L)),
                    [ledger_id.as_str()],
                ),
                Tag::custom(TagKind::custom("action"), ["make_invoice"]),
            ];
            let plain = EventBuilder::new(Kind::Custom(20101), content.to_string())
                .tags(tags)
                .sign_with_keys(&state.keys)
                .map_err(|e| lnurl_err(&format!("Failed to sign event: {}", e)))?;
            (plain, false)
        }
    };

    let event_id = event.id.to_hex();

    // Set up response listener
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .pending
        .lock()
        .await
        .insert(event_id.clone(), (info.responders.clone(), tx));

    // Refresh the kind-20102 response subscription RIGHT BEFORE sending.
    //
    // Responses are ephemeral (kind 20000–29999): relays neither store nor
    // replay them, so we only ever see one if a live subscription is active
    // on the relay at the instant the operator publishes. The startup
    // subscription can go stale (relay restart, connection bounce, sub
    // eviction) — and a missed ephemeral response is unrecoverable. The
    // wallet/hub avoid this by (re)subscribing immediately before each send
    // (`subscribe_to_response`); mirror that here with a fixed-id sub so it
    // overwrites rather than accumulates. `since` trims the historical dump.
    {
        let refresh = Filter::new()
            .kind(Kind::Custom(20102))
            .since(Timestamp::now() - 10);
        if let Err(e) = state
            .client
            .subscribe_with_id(SubscriptionId::new("lnurl-responses"), vec![refresh], None)
            .await
        {
            // Non-fatal: the startup subscription may still catch it.
            log::warn!("Response subscription refresh failed: {}", e);
        }
    }

    // Send to relays
    if let Err(e) = state.client.send_event(event).await {
        state.pending.lock().await.remove(&event_id);
        return Err(lnurl_err(&format!("Failed to send request: {}", e)));
    }

    log::info!(
        "Sent make_invoice: deposit={}-{}, amount={} sats, event={}... wrapped={}",
        &ledger_id[..16.min(ledger_id.len())],
        &deposit_id[..16.min(deposit_id.len())],
        amount_sats,
        &event_id[..16],
        wrapped,
    );

    // Wait for response with timeout
    let response = match tokio::time::timeout(std::time::Duration::from_secs(15), rx).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(_)) => {
            state.pending.lock().await.remove(&event_id);
            return Err(lnurl_err("Request cancelled"));
        }
        Err(_) => {
            state.pending.lock().await.remove(&event_id);
            return Err(lnurl_err("Timeout waiting for invoice from operator"));
        }
    };

    // Extract invoice from response
    let invoice = response
        .get("invoice")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            let error = response
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("No invoice in response");
            lnurl_err(error)
        })?;
    let payment_hash_hex = response
        .get("payment_hash")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    // Record the pending zap so the receipt publisher can find it when
    // the matching `InvoiceCredit` lands on the operator's ledger.
    if let (Some((raw, parsed)), Some(payment_hash)) = (zap_request, payment_hash_hex.as_ref()) {
        let recipient_pubkey = parsed
            .get("tags")
            .and_then(|v| v.as_array())
            .and_then(|tags| {
                tags.iter().find_map(|t| {
                    let arr = t.as_array()?;
                    if arr.first()?.as_str()? == "p" {
                        arr.get(1)?.as_str().map(String::from)
                    } else {
                        None
                    }
                })
            })
            .unwrap_or_default();
        let event_id = parsed
            .get("tags")
            .and_then(|v| v.as_array())
            .and_then(|tags| {
                tags.iter().find_map(|t| {
                    let arr = t.as_array()?;
                    if arr.first()?.as_str()? == "e" {
                        arr.get(1)?.as_str().map(String::from)
                    } else {
                        None
                    }
                })
            });
        let request_relays: Vec<String> = parsed
            .get("tags")
            .and_then(|v| v.as_array())
            .map(|tags| {
                tags.iter()
                    .filter_map(|t| {
                        let arr = t.as_array()?;
                        if arr.first()?.as_str()? == "relays" {
                            // The relays tag's first value is "relays"; the
                            // remaining entries are the URLs themselves.
                            Some(
                                arr.iter()
                                    .skip(1)
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .filter(|u| is_publishable_relay(u))
                                    .collect::<Vec<_>>(),
                            )
                        } else {
                            None
                        }
                    })
                    .flatten()
                    .collect()
            })
            .unwrap_or_default();
        state.pending_zaps.lock().await.insert(
            payment_hash.clone(),
            PendingZap {
                ledger_id: ledger_id.clone(),
                request_json: raw,
                bolt11: invoice.to_string(),
                recipient_pubkey,
                event_id,
                request_relays,
            },
        );
        log::info!(
            "Recorded pending zap for payment_hash={}…",
            &payment_hash[..16.min(payment_hash.len())]
        );
    }

    // Forward operator + cosigner artifacts to the LNURL caller. Lets
    // a depositor who paid an invoice they never got credit for file
    // a fraud proof against the operator's collateral.
    let attestations = {
        let mut out = serde_json::Map::new();
        for k in [
            "deposit_id",
            "payment_hash",
            "operator_pubkey",
            "operator_ledger_hash",
            "operator_signature",
            "cosigner_pubkey",
            "cosigner_ledger_hash",
            "cosign_signature",
        ] {
            if let Some(v) = response.get(k) {
                out.insert(k.to_string(), v.clone());
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(serde_json::Value::Object(out))
        }
    };

    Ok(Json(CallbackResponse {
        pr: invoice.to_string(),
        routes: vec![],
        attestations,
    }))
}

/// Accept a ledger id as 64-char hex or 52-char bech32-data; normalize to 64-hex.
fn normalize_ledger(s: &str) -> Option<String> {
    let v = s.trim().to_lowercase();
    if v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(v);
    }
    subdomain_to_ledger(&v)
}

#[derive(Deserialize)]
struct RequestPaymentParams {
    ledger: String,
    deposit: String,
    amount_sats: u64,
    message: Option<String>,
}

/// GET /api/request-payment?ledger=&deposit=&amount_sats=&message=
///
/// Same-origin invoice creation for the `/request-payment` page. Unlike the
/// LNURL callback, the ledger is an explicit param (not the Host subdomain), so
/// the page works from any host and targets any ledger without a cross-origin
/// fetch. Returns `{ pr: <bolt11> }`.
async fn request_payment_invoice(
    State(state): State<Arc<AppState>>,
    Query(q): Query<RequestPaymentParams>,
) -> Result<Json<CallbackResponse>, (StatusCode, Json<LnurlError>)> {
    let ledger_id = normalize_ledger(&q.ledger)
        .ok_or_else(|| lnurl_err("ledger must be 64-char hex or 52-char bech32-data"))?;
    let params = CallbackParams {
        amount: q.amount_sats.saturating_mul(1000),
        comment: q.message.filter(|m| !m.is_empty()),
        nostr: None,
    };
    make_lnurl_invoice(state, ledger_id, q.deposit, params).await
}

/// GET /request-payment — the page that drives `request_payment_invoice`.
async fn request_payment_page() -> Html<&'static str> {
    Html(assets().request_payment)
}

// ============================================================================
// Nostr response listener
// ============================================================================

/// True for relay URLs that are reachable from outside the operator's
/// docker network — i.e. have a real hostname with a dot in it. Drops
/// docker-internal names like `ws://external-relay:7777` which would
/// be useless in a zap-receipt-publication target.
fn is_publishable_relay(url: &str) -> bool {
    let scheme_ok = url.starts_with("ws://") || url.starts_with("wss://");
    if !scheme_ok {
        return false;
    }
    let after_scheme = url
        .strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))
        .unwrap_or("");
    // Take the host part (everything before `:` or `/`).
    let host = after_scheme.split([':', '/']).next().unwrap_or("");
    // Require a dot — single-label hostnames are docker-internal or
    // bare hostnames that won't resolve for outside callers.
    host.contains('.') && !host.is_empty()
}

/// Publish a NIP-57 Kind 9735 zap receipt for a pending zap whose
/// matching `InvoiceCredit` we just observed.
///
/// Per NIP-57 the receipt should land on the relays the zap request
/// asked for (`relays` tag). We also publish to the gateway's own
/// configured relays so other watchers see it. Best-effort — failures
/// at either layer are logged but don't block the credit.
async fn publish_zap_receipt(state: &AppState, zap: PendingZap) {
    let mut tags: Vec<Tag> = vec![
        Tag::custom(TagKind::custom("bolt11"), [zap.bolt11.as_str()]),
        Tag::custom(TagKind::custom("description"), [zap.request_json.as_str()]),
    ];
    if !zap.recipient_pubkey.is_empty() {
        tags.push(Tag::custom(
            TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::P)),
            [zap.recipient_pubkey.as_str()],
        ));
    }
    if let Some(ref ev) = zap.event_id {
        tags.push(Tag::custom(
            TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::E)),
            [ev.as_str()],
        ));
    }
    let event = match EventBuilder::new(Kind::Custom(9735), "")
        .tags(tags)
        .sign_with_keys(&state.keys)
    {
        Ok(e) => e,
        Err(e) => {
            log::warn!("Zap-receipt sign failed: {}", e);
            return;
        }
    };

    // Layer 1: gateway's own relays.
    if let Err(e) = state.client.send_event(event.clone()).await {
        log::warn!("Zap-receipt local send failed: {}", e);
    }

    // Layer 2: the relays the wallet asked us to publish to. Short-lived
    // Client so the long-lived gateway client doesn't accumulate
    // arbitrary relays from every passing zap request.
    if !zap.request_relays.is_empty() {
        let secondary = Client::builder().signer(state.keys.clone()).build();
        for url in &zap.request_relays {
            let _ = secondary.pool().add_relay(url, deposits_nostr::relay_options()).await;
        }
        secondary
            .connect_with_timeout(std::time::Duration::from_secs(3))
            .await;
        match secondary.send_event(event).await {
            Ok(_) => log::info!(
                "Published zap receipt for recipient={}… to {} request relays",
                &zap.recipient_pubkey[..16.min(zap.recipient_pubkey.len())],
                zap.request_relays.len()
            ),
            Err(e) => log::warn!("Zap-receipt request-relay send failed: {}", e),
        }
        // Drop secondary; nostr-sdk closes connections on drop.
    } else {
        log::info!(
            "Published zap receipt for recipient={}… (no request relays — gateway's only)",
            &zap.recipient_pubkey[..16.min(zap.recipient_pubkey.len())]
        );
    }
}

async fn listen_for_responses(state: Arc<AppState>) {
    log::info!("Listening for kind 20102 responses + 9100 InvoiceCredit ledger updates...");

    loop {
        let notifications = state.client.notifications();
        let mut rx = notifications;

        loop {
            match rx.recv().await {
                Ok(RelayPoolNotification::Event { event, .. }) => {
                    let kind = event.kind.as_u16();
                    if kind == 20102 {
                        handle_response_event(&state, &event).await;
                    } else if kind == 9100 {
                        handle_ledger_update_event(&state, &event).await;
                    }
                }
                Ok(_) => {} // other notification types
                Err(e) => {
                    log::warn!("Notification error: {}, reconnecting...", e);
                    break;
                }
            }
        }

        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

async fn handle_response_event(state: &AppState, event: &Event) {
    // Find the request ID from the 'e' tag
    let request_id = event.tags.iter().find_map(|tag| {
        if tag.kind() == TagKind::SingleLetter(SingleLetterTag::lowercase(Alphabet::E)) {
            tag.content().map(|s| s.to_string())
        } else {
            None
        }
    });

    let Some(req_id) = request_id else {
        log::debug!(
            "Received kind-20102 response with no #e tag (event={}…) — ignoring",
            &event.id.to_hex()[..16]
        );
        return;
    };
    let mut pending = state.pending.lock().await;
    let Some((responders, _)) = pending.get(&req_id) else {
        // A 20102 reached us but matched no outstanding request. Distinguishes
        // "operator never responded / response lost in transport" (no log here
        // at all) from "response arrived but correlation id mismatched".
        log::warn!(
            "kind-20102 response for unknown request #e={}… (event={}…) — no pending match",
            &req_id[..16.min(req_id.len())],
            &event.id.to_hex()[..16]
        );
        return;
    };
    // Operator mirrors our wrap state — plaintext request → plaintext
    // response, wrapped → wrapped.
    let parsed = serde_json::from_str::<serde_json::Value>(&event.content)
        .ok()
        .map(|r| (r, event.pubkey))
        .or_else(|| gift_unwrap_response(&state.keys, event));
    let parsed = match parsed {
        Some((_, by)) if !answers_for(responders, &by) => {
            // Not the ledger's operator: leave the request waiting for the one that is.
            log::warn!(
                "dropped a kind-20102 for #e={}… from {}: not this ledger's operator",
                &req_id[..16.min(req_id.len())],
                &by.to_hex()[..16]
            );
            return;
        }
        Some((response, _)) => Some(response),
        None => None,
    };
    let Some((_, tx)) = pending.remove(&req_id) else {
        return;
    };
    match parsed {
        Some(response) => {
            let success = response
                .get("success")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if success {
                if let Some(result) = response.get("result") {
                    let _ = tx.send(result.clone());
                } else {
                    let _ = tx.send(response);
                }
            } else {
                let _ = tx.send(response);
            }
        }
        None => {
            log::warn!("Failed to parse response (plaintext + unwrap both failed)");
        }
    }
}

/// Whether `by` may answer a request about a ledger whose operator and delegate are `responders`.
fn answers_for(responders: &[PublicKey], by: &PublicKey) -> bool {
    responders.contains(by)
}

/// Whether the ledger's verified chain holds an `InvoiceCredit` for `payment_hash` (hex): the
/// only thing a zap receipt may be published for.
fn credited(view: &deposits_wallet::wallet_cli::view::LedgerView, payment_hash: &str) -> bool {
    let hash = hex::decode(payment_hash).ok();
    let hash = hash.and_then(|h| <[u8; 32]>::try_from(h).ok());
    hash.is_some_and(|h| view.credited(&h))
}

#[cfg(test)]
mod verified_tests {
    use super::*;
    use deposits_core::tlv::TlvDecode;
    use deposits_core::SignedLedgerUpdate;
    use deposits_wallet::wallet_cli::view::LedgerView;

    /// A case of the shared vector, as the view of a relay that returned exactly its updates.
    fn view(name: &str) -> LedgerView {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../deposits-node/tests/vectors/verified_chain.json"
        ))
        .unwrap();
        let c = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap();
        let updates: Vec<SignedLedgerUpdate> = c["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
            .collect();
        LedgerView::of(c["ledger_id"].as_str().unwrap(), &updates)
    }

    /// A ledger that changed hands: neither its old operator nor that one's delegate is heard.
    #[test]
    fn an_ousted_operator_is_not_heard() {
        let key = || Keys::generate().public_key();
        let (old, delegate, new) = (key(), key(), key());
        let before = LedgerInfo {
            operator_pubkey: delegate,
            responders: vec![old, delegate],
            max_deposit_balance_msats: 7,
        };
        // The same operator, its advertisement not to be had just now: as before.
        let info = info_of(old, None, Some(before.clone()));
        assert!(answers_for(&info.responders, &delegate));
        assert_eq!(info.max_deposit_balance_msats, 7);
        let info = info_of(new, None, Some(before));
        assert_eq!(info.operator_pubkey, new);
        for gone in [old, delegate] {
            assert!(!answers_for(&info.responders, &gone));
        }
    }

    /// A zap receipt says an invoice was paid and credited. The vector's chain credits the
    /// invoice with payment hash 03..03; the same updates without their LedgerOpen prove
    /// nothing, and a hash no credit carries is no credit, whatever a Kind 9100 tag says.
    #[test]
    fn a_receipt_needs_a_credit_on_the_verified_chain() {
        let paid = hex::encode([3u8; 32]);
        assert!(credited(&view("the chain, as a relay returns it"), &paid));
        assert!(!credited(&view("without its LedgerOpen"), &paid));
        assert!(!credited(&view("with a gap"), &paid));
        assert!(!credited(&view("the chain, as a relay returns it"), &hex::encode([4u8; 32])));
    }

    /// The invoice served to a payer is the ledger's operator's (or its delegate's), not that
    /// of whoever quotes the request's id first.
    #[test]
    fn only_the_ledgers_operator_answers() {
        let v = view("the chain, as a relay returns it");
        let operator = deposits_wallet::wallet_cli::view::nostr_key(&v.operator().unwrap());
        let stranger = Keys::generate().public_key();
        assert!(answers_for(&[operator], &operator));
        assert!(!answers_for(&[operator], &stranger));
        assert!(view("without its LedgerOpen").operator().is_none());
    }
}

async fn handle_ledger_update_event(state: &AppState, event: &Event) {
    // Look for the operator-emitted `payment_hash` tag (set on
    // InvoiceCredit ops — see deposits-node/src/nostr.rs:1373). Match
    // it against pending_zaps; on hit, publish the Kind 9735 receipt.
    let payment_hash = event.tags.iter().find_map(|tag| {
        if tag.kind() == TagKind::custom("payment_hash") {
            tag.content().map(|s| s.to_string())
        } else {
            None
        }
    });
    let Some(ph) = payment_hash else { return };
    let Some(ledger_id) = state
        .pending_zaps
        .lock()
        .await
        .get(&ph)
        .map(|z| z.ledger_id.clone())
    else {
        return;
    };
    // The tag is anyone's to put on a Kind 9100 event. A receipt says the invoice was paid and
    // credited: that is an InvoiceCredit for this hash on the ledger's verified chain.
    // (It was read when the invoice was asked for: only what is new is read now. A long ledger
    // takes minutes, and anyone can have us look.)
    discover_ledger_info(state, &ledger_id).await;
    let slot = state.ledger_info.lock().await.get(&ledger_id).cloned();
    let Some(slot) = slot else { return };
    let mut slot = slot.lock().await;
    let Some(known) = slot.as_mut() else { return };
    known.view.refresh(&state.reader).await;
    if !credited(&known.view, &ph) {
        log::warn!(
            "a kind-9100 tagged payment_hash={}… is no credit on the chain of {}… ({}); no receipt",
            &ph[..16.min(ph.len())],
            &ledger_id[..16.min(ledger_id.len())],
            known.view.standing()
        );
        return;
    }
    drop(slot);
    let zap = state.pending_zaps.lock().await.remove(&ph);
    let Some(zap) = zap else { return };
    log::info!(
        "InvoiceCredit observed for tracked zap (payment_hash={}…), publishing receipt",
        &ph[..16.min(ph.len())]
    );
    publish_zap_receipt(state, zap).await;
}

// ============================================================================
// Main
// ============================================================================

fn routes(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/.well-known/lnurlp/:deposit_id", get(lnurlp_metadata))
        .route("/lnurl/callback/:deposit_id", get(lnurlp_callback))
        // Same-origin "request to pay": page + its invoice-creation API.
        .route("/request-payment", get(request_payment_page))
        .route("/api/request-payment", get(request_payment_invoice))
        // Explorer + wallet pages — Host-aware default plus explicit
        // paths for dev. HTML is loaded from DEPOSITS_WEB_DIR at startup
        // (see StaticAssets). See the handler docs for routing rules.
        .route("/", get(explorer_overview))
        .route("/ledger", get(explorer_ledger))
        .route("/explorer", get(explorer_overview))
        // Top-nav section URLs. `nodes` and `ledgers` both serve the
        // operators+ledgers overview for now (forward-compatible: when those
        // views split, only these handlers change, not the nav).
        .route("/nodes", get(explorer_overview))
        .route("/ledgers", get(explorer_overview))
        .route("/update", get(explorer_update))
        .route("/deposit", get(explorer_deposit))
        .route("/deposits", get(explorer_deposits))
        .route("/live", get(explorer_live))
        .route("/wallet", get(wallet_index))
        // Everything else (sw.js, tlv-catalog.js, vendor/*, the explorer's
        // shared.js) is a static file under deposits-web/. Serve the
        // directory rather than hand-wiring a route per asset — adding a
        // vendor file is now just dropping it in the tree.
        .fallback(web_file)
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            by_site,
        ))
        // Compress text responses (HTML + JS) per the client's
        // Accept-Encoding (br/gzip). The UI is mostly large text assets
        // (index.html ~280KB, jsqr.js ~320KB); uncompressed they saturate
        // the HTTP/2 connection-level flow-control window so sibling
        // requests stall waiting for first byte. Shrinks the payload ~4-5x.
        .layer(tower_http::compression::CompressionLayer::new())
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    deposits_nostr::install_default_crypto_provider();

    env_logger::init();

    // Static UI assets — load once at startup so the binary stays
    // unchanged across HTML/JS edits (see StaticAssets docs).
    let asset_dir =
        std::env::var("DEPOSITS_WEB_DIR").unwrap_or_else(|_| "./deposits-web".to_string());
    ASSETS
        .set(StaticAssets::load(std::path::Path::new(&asset_dir)))
        .map_err(|_| "ASSETS already initialized")?;
    log::info!("Loaded static UI assets from {}", asset_dir);

    // Parse config
    let nsec_str =
        env_or_file("LNURL_NSEC").expect("Set LNURL_NSEC (hex or nsec) or LNURL_NSEC_FILE");
    let nostr_secret = if nsec_str.starts_with("nsec1") {
        nostr_sdk::SecretKey::from_bech32(&nsec_str)?
    } else {
        let bytes = hex::decode(&nsec_str)?;
        nostr_sdk::SecretKey::from_slice(&bytes)?
    };
    let keys = Keys::new(nostr_secret);

    let relay_urls: Vec<String> = std::env::var("LNURL_RELAYS")
        .unwrap_or_else(|_| "wss://relay.damus.io".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let domain = std::env::var("LNURL_DOMAIN").unwrap_or_else(|_| "localhost:3000".to_string());
    let domain = plain_host("LNURL_DOMAIN", &domain)?;
    let explorer_host = explorer_host(std::env::var("LNURL_EXPLORER_HOST").ok(), &domain)?;
    let listen = std::env::var("LNURL_LISTEN").unwrap_or_else(|_| "0.0.0.0:3000".to_string());
    let min_sats: u64 = std::env::var("LNURL_MIN_SATS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let max_sats: u64 = std::env::var("LNURL_MAX_SATS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_000_000);

    log::info!("deposits-lnurl starting");
    log::info!("  pubkey: {}", keys.public_key().to_bech32()?);
    log::info!("  domain: {}", domain);
    log::info!(
        "  explorer: at {explorer_host} (LNURL_EXPLORER_HOST). That name has to lead here too, or there \
         is no explorer: every other name sends its pages there. If it led to this gateway before \
         2026-12-17 (as *.{domain} would), somebody may have used the web wallet there: choose another"
    );
    log::info!("  web wallet (paused): /wallet on every name but the explorer's, and at wallet.{domain}");
    log::info!("  relays: {:?}", relay_urls);
    log::info!("  limits: {}-{} sats", min_sats, max_sats);
    log::info!(
        "  address format: <deposit_id>@<bech32_ledger_id>.{}",
        domain
    );

    // Connect to relays
    #[allow(deprecated)]
    let opts = Options::default().connection_timeout(Some(std::time::Duration::from_secs(30)));
    let client = Client::builder().signer(keys.clone()).opts(opts).build();
    for url in &relay_urls {
        client.pool().add_relay(url, deposits_nostr::relay_options()).await?;
    }
    client
        .connect_with_timeout(std::time::Duration::from_secs(10))
        .await;

    // Subscribe to:
    //   - 20102: make_invoice responses from operators
    //   - 9100:  durable ledger updates — we watch for InvoiceCredit
    //            payment_hash tags so we can publish NIP-57 zap receipts
    //            when a recorded pending zap's invoice gets credited.
    let response_filter = Filter::new().kind(Kind::Custom(20102));
    let credit_filter = Filter::new().kind(Kind::Custom(9100));
    client
        .subscribe(vec![response_filter, credit_filter], None)
        .await?;

    let reader = deposits_nostr::NostrTransportBuilder::new(
        bitcoin::secp256k1::SecretKey::from_slice(&keys.secret_key().to_secret_bytes())?,
    )
    .relays(relay_urls.iter().cloned())
    .build()
    .await?;
    let state = Arc::new(AppState {
        keys,
        client,
        reader,
        domain,
        explorer_host,
        web_dir: asset_dir,
        min_msats: min_sats * 1000,
        max_msats: max_sats * 1000,
        pending: Mutex::new(HashMap::new()),
        ledger_info: Mutex::new(HashMap::new()),
        pending_zaps: Mutex::new(HashMap::new()),
    });

    // Spawn response listener
    let listener_state = Arc::clone(&state);
    tokio::spawn(async move {
        listen_for_responses(listener_state).await;
    });

    let app = routes(state);

    log::info!("Listening on {}", listen);
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

#[cfg(test)]
mod static_asset_tests {
    use super::web_assets_service;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt; // for `oneshot`

    /// The wallet and explorer share the URL root but live in different
    /// subdirs. `/shared.js` lives only under explorer/ and must fall through
    /// from the wallet ServeDir with its real 200 — the regression that
    /// `not_found_service` (SetStatus 404) introduced.
    #[tokio::test]
    async fn explorer_only_asset_falls_through_with_200() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("wallet/vendor")).unwrap();
        std::fs::create_dir_all(root.join("explorer")).unwrap();
        std::fs::write(root.join("wallet/vendor/dep17.js"), "export const a=1;").unwrap();
        std::fs::write(root.join("explorer/shared.js"), "export const b=2;").unwrap();

        let req = |uri: &str| Request::builder().uri(uri).body(Body::empty()).unwrap();

        // Wallet asset resolves directly.
        let r = web_assets_service(root)
            .oneshot(req("/vendor/dep17.js"))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "wallet vendor asset");

        // Explorer-only asset must fall through with 200, not 404.
        let r = web_assets_service(root)
            .oneshot(req("/shared.js"))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "explorer shared.js fallthrough");

        // Genuinely missing in both → 404.
        let r = web_assets_service(root)
            .oneshot(req("/nope.js"))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "missing asset");
    }
}

/// The wallet's seed is readable by every page of its origin: on 2026-12-17 one advertisement, shown by
/// the explorer on the wallet's host, took it.
#[cfg(test)]
mod one_site_a_host_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    const WALLET: [&str; 2] = ["/wallet", "/index.html"];
    const WITH_IT: [&str; 2] = ["/web-wallet-to-cli.py", "/sw.js"];
    const PAGES: [&str; 9] = [
        "/explorer", "/nodes", "/ledgers", "/ledger", "/update", "/deposit", "/deposits", "/live",
        "/request-payment",
    ];
    const SCRIPTS: [&str; 4] =
        ["/shared.js", "/tlv-catalog.js", "/vendor/noble-curves-secp256k1.js", "/vendor/qrcode-generator.js"];
    /// Other spellings of a page's name, and what else lies in the directories.
    const ODD: [&str; 11] = [
        "/%69ndex.html", "//index.html", "/./index.html", "/vendor/../index.html", "/index.html/",
        "/vendor/%2e%2e/index.html", "/%6cedger", "/explorer/ledger.html", "/tests/browser/harness.html",
        "/package.json", "/nothing",
    ];
    /// Names that had the wallet, and what a proxy that passes no Host on makes of every name.
    const OLD: [&str; 7] = [
        "example.com", "EXAMPLE.com:443", "explorer.example.com", "www.example.com", "203.0.113.7",
        "127.0.0.1:3000", "localhost:3000",
    ];

    async fn gateway(domain: &str) -> Router {
        let web = concat!(env!("CARGO_MANIFEST_DIR"), "/../deposits-web");
        ASSETS.get_or_init(|| StaticAssets::load(std::path::Path::new(web)));
        let keys = Keys::generate();
        let key = bitcoin::secp256k1::SecretKey::from_slice(&keys.secret_key().to_secret_bytes()).unwrap();
        // no relay is asked anything here
        let reader = deposits_nostr::NostrTransportBuilder::new(key).relay("ws://127.0.0.1:1").build().await.unwrap();
        routes(Arc::new(AppState {
            client: Client::new(keys.clone()),
            keys,
            reader,
            domain: domain.into(),
            explorer_host: explorer_host(None, domain).unwrap(),
            web_dir: web.into(),
            min_msats: 1,
            max_msats: 1,
            pending: Default::default(),
            ledger_info: Default::default(),
            pending_zaps: Default::default(),
        }))
    }

    async fn ask(app: &Router, method: &str, host: &str, path: &str) -> axum::response::Response {
        let ask = Request::builder().method(method).uri(path).header("host", host);
        app.clone().oneshot(ask.body(Body::from("password=seed")).unwrap()).await.unwrap()
    }

    /// What `host` answers to `path`: the wallet's page, another, somewhere else, or its status.
    async fn at(app: &Router, host: &str, path: &str) -> String {
        let r = ask(app, "GET", host, path).await;
        if let Some(to) = r.headers().get(header::LOCATION) {
            return to.to_str().unwrap().into();
        }
        let status = r.status();
        let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8_lossy(&body);
        match status {
            StatusCode::OK if body.contains("<title>Deposits Wallet") => "wallet".into(),
            StatusCode::OK if body.contains("<title>") => "other page".into(),
            StatusCode::OK => "file".into(),
            s => s.as_u16().to_string(),
        }
    }

    async fn has_the_wallets_page(app: &Router, host: &str) {
        for path in WALLET {
            assert_eq!(at(app, host, path).await, "wallet", "{host}{path}");
            let r = ask(app, "GET", host, path).await;
            let framed = r.headers().get(header::CONTENT_SECURITY_POLICY).unwrap();
            assert_eq!(framed, "frame-ancestors 'none'");
        }
        for path in WITH_IT {
            assert_eq!(at(app, host, path).await, "file", "{host}{path}");
            assert_eq!(ask(app, "GET", host, path).await.headers()[NOSNIFF.0], "nosniff");
        }
        assert_eq!(at(app, host, "/wallet/").await, "/wallet", "{host}");
        for path in WALLET.iter().chain(&WITH_IT).chain(&["/", "/ledger", "/api/request-payment", "/nothing"]) {
            for method in ["POST", "PUT", "DELETE", "OPTIONS"] {
                let status = ask(app, method, host, path).await.status();
                assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {host}{path}");
            }
        }
        for path in SCRIPTS.iter().chain(&ODD) {
            assert_eq!(at(app, host, path).await, "404", "{host}{path}");
        }
    }

    #[tokio::test]
    async fn the_wallets_host_has_its_page_and_nothing_else() {
        let app = gateway("example.com").await;
        for host in ["wallet.example.com", "WALLET.example.com:443", "wallet.localhost:3000"] {
            has_the_wallets_page(&app, host).await;
            assert_eq!(at(&app, host, "/").await, "wallet", "{host}");
            for path in PAGES.iter().chain(&["/api/request-payment", "/.well-known/lnurlp/x", "/lnurl/callback/x"]) {
                assert_eq!(at(&app, host, path).await, "404", "{host}{path}");
            }
        }
    }

    /// No page but the wallet's runs where a seed may be, and its owner finds it there.
    #[tokio::test]
    async fn an_old_name_has_the_wallets_page_and_sends_the_explorers_on() {
        let app = gateway("example.com").await;
        for host in OLD {
            has_the_wallets_page(&app, host).await;
            assert_eq!(at(&app, host, "/").await, "//ledgers.example.com/", "{host}");
            for path in PAGES {
                let there = format!("//ledgers.example.com{path}");
                assert_eq!(at(&app, host, path).await, there, "{host}");
                assert_eq!(at(&app, host, &format!("{path}?relay=ws://x&a=b")).await, format!("{there}?relay=ws://x&a=b"));
            }
            assert_eq!(at(&app, host, "/ledger.html").await, "//ledgers.example.com/ledger", "{host}");
        }
        // a ledger's own name: the page is told which
        let id = "ab".repeat(32);
        let host = format!("{id}.example.com");
        has_the_wallets_page(&app, &host).await;
        assert_eq!(at(&app, &host, "/").await, format!("//ledgers.example.com/ledger?ledger={id}"));
        assert_eq!(at(&app, &host, "/deposits?x=1").await, format!("//ledgers.example.com/deposits?ledger={id}&x=1"));
        assert_eq!(at(&app, &host, "/ledger?ledger=cd").await, "//ledgers.example.com/ledger?ledger=cd");
    }

    /// What an LNURL path answers there is no page, whatever it was asked.
    #[tokio::test]
    async fn an_lnurl_answer_on_an_old_name_is_json() {
        let app = gateway("example.com").await;
        let html = "%3Cscript%3Ealert(1)%3C/script%3E";
        let asked = [
            format!("/.well-known/lnurlp/{html}"),
            format!("/.well-known/lnurlp/{html}/{html}"),
            format!("/lnurl/callback/{html}"),
            format!("/lnurl/callback/{html}?amount={html}"),
            "/api/request-payment".into(),
            format!("/api/request-payment?ledger={html}&deposit={html}&amount_sats=1"),
            format!("/api/request-payment?ledger={html}&deposit={html}&amount_sats={html}"),
            format!("/api/request-payment/{html}"),
        ];
        for path in asked {
            let r = ask(&app, "GET", "example.com", &path).await;
            assert!(!r.status().is_redirection() , "{path}");
            assert_eq!(r.headers()[header::CONTENT_TYPE], "application/json", "{path}");
            assert_eq!(r.headers()[NOSNIFF.0], "nosniff", "{path}");
            let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
            assert!(serde_json::from_slice::<serde_json::Value>(&body).is_ok(), "{path}");
        }
    }

    #[tokio::test]
    async fn the_explorers_host_has_no_wallet() {
        let app = gateway("example.com").await;
        for host in ["ledgers.example.com", "Ledgers.example.com:443"] {
            for path in WALLET.iter().chain(&["/wallet/"]) {
                assert_eq!(at(&app, host, path).await, "//wallet.example.com/", "{host}{path}");
            }
            for path in PAGES.iter().chain(&["/"]) {
                assert_eq!(at(&app, host, path).await, "other page", "{host}{path}");
            }
            for path in SCRIPTS {
                assert_eq!(at(&app, host, path).await, "file", "{host}{path}");
            }
            for path in ODD.iter().chain(&WITH_IT) {
                assert_ne!(at(&app, host, path).await, "wallet", "{host}{path}");
            }
            assert_eq!(at(&app, host, "/sw.js").await, "404", "{host}");
        }
    }

    #[test]
    fn the_explorer_gets_no_name_that_had_the_wallet() {
        for bad in [
            "example.com", "Example.com:443", "wallet.example.com", "explorer.example.com", "example.com.",
            " example.com", "example.com ", "example.com.:443", "WALLET.example.com.", "www.example.com",
            "https://example.com", "//example.com", "example.com/", "example.com\t", "exam ple.com", "",
            "a@example.com", "example.com:", "example.com:x", ".example.com", "example.com..", "ex\u{e4}mple.com",
        ] {
            assert!(explorer_host(Some(bad.into()), "example.com").is_err(), "{bad}");
        }
        assert_eq!(explorer_host(Some("see.example.org".into()), "example.com").unwrap(), "see.example.org");
        assert_eq!(explorer_host(Some(" See.example.org.:8443".into()), "example.com").unwrap(), "see.example.org:8443");
        // the domain is put in the same form first, so that nothing differs from it by its spelling
        for domain in ["example.com.", " example.com", "EXAMPLE.com"] {
            assert_eq!(plain_host("LNURL_DOMAIN", domain).unwrap(), "example.com", "{domain:?}");
        }
        for bad in ["https://example.com", "example.com/pay", ""] {
            assert!(plain_host("LNURL_DOMAIN", bad).is_err(), "{bad}");
        }
    }

    /// A shared cache keeps one answer for a name: nobody but the one who asks may choose which.
    #[tokio::test]
    async fn only_the_host_header_names_the_site_and_no_cache_keeps_it() {
        let app = gateway("example.com").await;
        let there = "ledgers.example.com";
        for (by, value) in [
            ("x-forwarded-host", there.to_string()),
            ("forwarded", format!("host={there}")),
            ("x-host", there.into()),
            ("x-original-host", there.into()),
            ("x-forwarded-server", there.into()),
        ] {
            let ask = Request::builder().uri("/ledger").header("host", "example.com").header(by, &value);
            let r = app.clone().oneshot(ask.body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(r.headers()[header::LOCATION], "//ledgers.example.com/ledger", "{by}");
        }
        // named twice, or two ways
        for ask in [
            Request::builder().uri("/ledger").header("host", "example.com").header("host", there),
            Request::builder().uri(format!("http://{there}/ledger")).header("host", "example.com"),
            Request::builder().uri("/ledger"),
        ] {
            let r = app.clone().oneshot(ask.body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        }
        for host in ["example.com", "wallet.example.com", there] {
            for path in WALLET.iter().chain(&WITH_IT).chain(&PAGES).chain(&["/", "/nothing", "/.well-known/lnurlp/x"]) {
                let r = ask(&app, "GET", host, path).await;
                assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store", "{host}{path}");
            }
        }
        // the name with its last dot is another origin: not the explorer's
        assert_eq!(at(&app, "ledgers.example.com.", "/ledger").await, "//ledgers.example.com/ledger");
    }

    #[tokio::test]
    async fn in_development_localhost_has_both() {
        let app = gateway("localhost:3000").await;
        for host in ["localhost:3000", "127.0.0.1:3000"] {
            assert_eq!(at(&app, host, "/wallet").await, "wallet");
            assert_eq!(at(&app, host, "/ledger").await, "other page");
        }
        assert_eq!(at(&app, "192.168.1.4:3000", "/ledger").await, "//ledgers.localhost:3000/ledger");
        assert_eq!(at(&app, "wallet.localhost:3000", "/ledger").await, "404");
    }
}

#[cfg(test)]
mod ledger_norm_tests {
    use super::{ledger_to_subdomain, normalize_ledger};

    #[test]
    fn accepts_64_hex_passthrough() {
        let hex = "a".repeat(64);
        assert_eq!(normalize_ledger(&hex), Some(hex.clone()));
        // case-insensitive
        assert_eq!(normalize_ledger(&"A".repeat(64)), Some(hex));
    }

    #[test]
    fn accepts_bech32_subdomain_form() {
        // The /request-payment page may pass the bech32 subdomain label.
        let hex = "57f60e1dbef339e25e53efe356b2291e2c10ebdeaf95069a9876172fdad6d610";
        let sub = ledger_to_subdomain(hex).expect("encode");
        assert_eq!(normalize_ledger(&sub), Some(hex.to_string()));
    }

    #[test]
    fn rejects_junk() {
        assert_eq!(normalize_ledger(""), None);
        assert_eq!(normalize_ledger("not-a-ledger"), None);
        assert_eq!(normalize_ledger(&"a".repeat(63)), None); // wrong length, not bech32
    }
}
