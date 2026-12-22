//! What a request anyone may send costs (DEP-12 §What a member embeds, DEP-08 §A budget for opening).
//! Members' and operators' policy, never a ground for conviction. Vector: `request_budgets.json`.

/// Blocks over which the budgets are counted.
pub const WINDOW: u32 = 144;
/// DeliveryEmbeds of one source deposit's requests, per window.
pub const EMBEDS_PER_DEPOSIT: usize = 2;
/// DepositOpens a request may make on one ledger per window, unless the operator sets another.
pub const DEPOSIT_OPENS: usize = 144;
/// What a request's source deposit held at every look of the member's over the window, for it to be
/// embedded, unless the member sets another (`DEPOSITS_EMBED_FLOOR_SATS`): capital held for a window,
/// not a pool, so no one fills it for another.
pub const EMBED_FLOOR_SATS: u64 = 1000;
/// Blocks over which a member's own embeds are weighed against all its updates.
pub const EMBED_CEILING_WINDOW: u32 = 1008;
/// A member's embeds at most this share of its updates over [`EMBED_CEILING_WINDOW`]; a deposit's
/// first embed of a window is never refused for it.
pub const EMBED_CEILING_PERCENT: u64 = 10;
/// The most `service_response_blocks` a member consents to seat, or cosigns a QuorumBegin with
/// (DEP-05, member policy), and the most a member's embed check counts: two days, well inside the
/// expiry wallets sign (tip + [`crate::types::DEFAULT_OP_EXPIRY_MARGIN`]) and the default
/// `max_op_expiry_blocks` (1008). One member declaring more made every request lapse inside the
/// response window, and every escalation was refused (review of 2026-12-22).
pub const SERVICE_RESPONSE_CAP: u32 = 288;

/// The least `service_response_blocks` a member consents to seat (DEP-05, member policy): six hours.
/// The same value is the time an honest operator has to credit, serve and answer, and a member
/// declares it, its accuser among them; at 0 or 1 a relay's delay convicts an honest operator.
pub const SERVICE_RESPONSE_FLOOR: u32 = 36;

/// The first of `declared` (the `service_response_blocks` of members an operation would seat) above
/// [`SERVICE_RESPONSE_CAP`] or below [`SERVICE_RESPONSE_FLOOR`], if any (vector `embed_policy.json`,
/// `service_terms`).
pub fn service_terms_refusal(declared: &[Option<u32>]) -> Option<u32> {
    declared
        .iter()
        .flatten()
        .copied()
        .find(|v| !(SERVICE_RESPONSE_FLOOR..=SERVICE_RESPONSE_CAP).contains(v))
}

/// The requests an operator may be shown to ignore: a depositor's, which only it can serve.
pub const EMBEDDABLE_ACTIONS: [&str; 5] =
    ["transfer_lock", "transfer_complete", "exit_request", "exit_cancel", "pay_invoice"];

/// `None` while fewer than `limit` of `heights` fall in the `window` blocks up to `tip`; else the
/// first block at which one more fits.
pub fn budget_room(heights: &[u32], limit: usize, window: u32, tip: u32) -> Option<u32> {
    let floor = i64::from(tip) - i64::from(window);
    let mut within: Vec<u32> = heights.iter().copied().filter(|h| i64::from(*h) > floor).collect();
    if within.len() < limit {
        return None;
    }
    within.sort_unstable();
    Some(within[within.len() - limit].saturating_add(window))
}

/// A deposit looked at at `height`, holding `held_msats`: `since` is the height from which every look
/// found it at `floor_sats` or more (`None`: none); the new one (vector `embed_policy.json`).
pub fn aged_since(since: Option<u32>, held_msats: u64, floor_sats: u64, height: u32) -> Option<u32> {
    if held_msats < floor_sats.saturating_mul(1000) {
        None
    } else {
        Some(since.unwrap_or(height))
    }
}

/// Whether a deposit has held the floor at every look for `window` blocks up to `tip`.
pub fn aged(since: Option<u32>, tip: u32, window: u32) -> bool {
    since.is_some_and(|s| i64::from(s) <= i64::from(tip) - i64::from(window))
}

/// Whether one more embed is refused for the ceiling: unless `first` (its deposit's first of the
/// budget window), when the member's embeds would be more than `percent` of its updates in the
/// `window` blocks up to `tip`, it among them. `ours`: all its updates' blocks; `embeds`: its embeds'.
pub fn embed_ceiling(ours: &[u32], embeds: &[u32], first: bool, tip: u32, window: u32, percent: u64) -> bool {
    if first {
        return false;
    }
    let floor = i64::from(tip) - i64::from(window);
    let within = |hs: &[u32]| hs.iter().filter(|h| i64::from(**h) > floor).count() as u64;
    100 * (within(embeds) + 1) > percent * (within(ours) + 1)
}
