//! What a request anyone may send costs (DEP-12 §What a member embeds, DEP-08 §A budget for opening).
//! Members' and operators' policy, never a ground for conviction. Vector: `request_budgets.json`.

/// Blocks over which the budgets are counted.
pub const WINDOW: u32 = 144;
/// DeliveryEmbeds about one target ledger on a member's ledger, per window.
pub const EMBEDS_PER_TARGET: usize = 24;
/// DeliveryEmbeds of one source deposit's requests, per window.
pub const EMBEDS_PER_DEPOSIT: usize = 2;
/// DepositOpens a request may make on one ledger per window, unless the operator sets another.
pub const DEPOSIT_OPENS: usize = 144;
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
