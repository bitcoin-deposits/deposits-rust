//! What an operator may promise (DEP-10 §Obligation Limits).
//!
//! An offer or an invoice is a promise to credit: once it is paid the credit is owed, and a
//! credit past reserves is invalid, so the room is checked when the promise is made, against
//! every promise still open. `make_offer` and `make_invoice` are anyone's to ask, and a promise
//! holds room until it lapses: unbounded, one free request for all the room, open for years,
//! stops every deposit on the ledger (found 2026-12). So, as operator policy that only ever
//! refuses and is never judged:
//!
//! - an offer is open for at most [`MAX_OFFER_BLOCKS`];
//! - at most [`UNBACKED_SHARE_BPS`] of the free room is held for deposits that do not hold as
//!   much themselves. A promise is backed, up to its deposit's balance, when the deposit's own
//!   key asked for it.
//!
//! Vector: `promise_policy.json`, shared with cl-deposits.

use super::*;
use deposits_core::types::DepositOfferStatus;

/// The most blocks an offer stays open: about a week, as long as a lock may be held by default
/// (`max_transfer_timeout_blocks`). Long enough for an exit that pays the offer to wait for its
/// source's next rotation (DEP-20 §10).
pub(crate) const MAX_OFFER_BLOCKS: u64 = 1008;
/// Of the free room (reserves less obligations and an accepted migration), the share, in basis
/// points, that promises not backed by their deposit's own balance may hold.
pub(crate) const UNBACKED_SHARE_BPS: u64 = 5000;

/// Room, in msat, kept from every promise and direct credit, for the 1 msat credits that answer
/// payments the ledger has no room for ([`Node::offer_credit_room`]).
///
/// An offer paid again and again (2026-12-16): every output that pays an offer's address by its
/// deadline is owed its own credit (DEP-10 §Completion) and convicts us uncredited (DEP-06),
/// while a promise holds its maximum once. Whoever held one offer paid it until the credits
/// filled the reserves, then once more: that payment could not be credited, the members disputed
/// on it, and the confiscation paid the payer back. DEP-06 judges that an `OnchainCredit` names
/// the output, not its amount, so a payment the room cannot hold in full is credited what the
/// room holds, and one it cannot hold at all 1 msat of this slack. The rest of such a payment
/// stays with us on the chain, owed back to its payer by hand (logged); nothing refunds it.
///
/// The slack is that many payments nobody was promised. Past it one is owed and cannot be
/// credited, and from its due block we sign nothing: whoever makes that many has stopped the
/// ledger. Each is an output of 330 sats or more and its fees, kept by us. So 1,000,000 msat (the
/// default, 2026-12-16; it was 1000) makes it 1,000,000 payments and 330,000,000 sats, and costs
/// 1000 sats of room. Operator policy, never judged: `DEPOSITS_REPEAT_CREDIT_SLACK_MSAT`, or
/// `CLD_REPEAT_CREDIT_SLACK_MSAT` in cl-deposits, with the same default.
pub(crate) fn repeat_credit_slack_msat() -> u64 {
    slack_setting(
        std::env::var("DEPOSITS_REPEAT_CREDIT_SLACK_MSAT")
            .ok()
            .as_deref(),
    )
}
pub(crate) const DEFAULT_REPEAT_CREDIT_SLACK_MSAT: u64 = 1_000_000;

/// A whole number below 2^64, else the default.
pub(crate) fn slack_setting(text: Option<&str>) -> u64 {
    text.and_then(|t| t.trim().parse().ok())
        .unwrap_or(DEFAULT_REPEAT_CREDIT_SLACK_MSAT)
}

/// Whether to say that `left` msat of `slack` are left, `last` being what was left when we last
/// did: when half is gone, and again each time half of what was left then is.
pub(crate) fn slack_alarm(slack: u64, left: u64, last: Option<u64>) -> bool {
    slack > 0 && left <= slack / 2 && last.is_none_or(|last| left < last && left <= last / 2)
}

/// Ledger id -> the slack left when we last said it runs out.
pub(crate) static SAID: std::sync::Mutex<std::collections::BTreeMap<String, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// After a credit that leaves `left` msat of `ledger_id`'s reserves free: say so while there is
/// time to act. Returns whether it did.
pub(crate) fn note_slack(ledger_id: &str, left: u64) -> bool {
    let slack = repeat_credit_slack_msat();
    let mut said = SAID.lock().unwrap();
    if left > slack / 2 {
        said.remove(ledger_id);
        return false;
    }
    if !slack_alarm(slack, left, said.get(ledger_id).copied()) {
        return false;
    }
    said.insert(ledger_id.to_string(), left);
    tracing::error!(
        "WARNING: SLACK RUNNING OUT on ledger {}: {left} of {slack} msat left. Each payment to an \
         offer that the ledger has no room for takes 1 msat of it; after the last, such a payment \
         cannot be credited and stops the ledger. Unless you have just raised the setting or lost \
         reserves, someone is paying offers again and again to do that: make room (more reserves, \
         or deposits paid out) and make no new offers",
        &ledger_id[..16.min(ledger_id.len())]
    );
    true
}

/// What the ledger can take for one payment: `room`, and what it has `free` with the slack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CreditRoom {
    pub room: u64,
    pub free: u64,
}
/// An offer still counts this many blocks past its deadline: its payment confirms by the
/// deadline, and we may read it late.
pub(crate) const OFFER_GRACE_BLOCKS: u32 = 6;
/// An invoice still counts this long past its expiry.
pub(crate) const INVOICE_GRACE_SECS: u64 = 600;
/// The longest an invoice we issue stays payable.
pub(crate) const MAX_INVOICE_EXPIRY_SECS: u32 = 3600;
/// What an invoice whose expiry we did not set (a description-hash invoice keeps the
/// backend's default) is taken to last.
pub(crate) const UNKNOWN_INVOICE_EXPIRY_SECS: u64 = 86_400;

/// One promise: `amount` msats to `deposit`, asked by the deposit's own key or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Promise {
    pub deposit: DepositId,
    pub amount: u64,
    pub owner: bool,
}

/// Why a promise of `more` msats may not be made on a ledger with `reserves`, `owed` to its
/// deposits and `promised` in promises still open; `None` when it fits.
pub(crate) fn refuse_promise(
    what: &str,
    reserves: u64,
    owed: u64,
    promised: u64,
    more: u64,
) -> Option<String> {
    let total = owed.saturating_add(promised).saturating_add(more);
    (total > reserves).then(|| {
        format!(
            "{what} refused: would exceed reserves: {owed} owed + {promised} promised + {more} > {reserves} msat"
        )
    })
}

/// Of `promises`, what their deposits' own balances do not back: a deposit backs, up to its
/// balance, the promises its own key asked for.
fn unbacked(promises: &[&Promise], balance_of: &dyn Fn(&DepositId) -> u64) -> u64 {
    let mut asked: std::collections::BTreeMap<DepositId, u64> = Default::default();
    let mut total = 0u64;
    for p in promises {
        total = total.saturating_add(p.amount);
        if p.owner {
            let e = asked.entry(p.deposit).or_default();
            *e = e.saturating_add(p.amount);
        }
    }
    let backed: u64 = asked
        .iter()
        .map(|(d, a)| (*a).min(balance_of(d)))
        .fold(0, u64::saturating_add);
    total - backed.min(total)
}

/// Why this operator does not make `request` (`what`: "offer" or "invoice"; `blocks_valid`: an
/// offer's lifetime) on a ledger with `reserves`, `owed` to its deposits, `accepted` for a
/// migration and `open` promises; `None` when it does. In order: the offer's lifetime, the
/// reserves (never a promise we could not credit), then the share of the free room left to
/// unbacked promises.
#[allow(clippy::too_many_arguments)]
pub(crate) fn promise_policy_refusal(
    what: &str,
    reserves: u64,
    owed: u64,
    accepted: u64,
    open: &[Promise],
    balance_of: &dyn Fn(&DepositId) -> u64,
    request: &Promise,
    blocks_valid: Option<u64>,
) -> Option<String> {
    if let Some(n) = blocks_valid.filter(|n| *n > MAX_OFFER_BLOCKS) {
        return Some(format!(
            "{what} refused: open for {n} blocks, the most is {MAX_OFFER_BLOCKS}"
        ));
    }
    let promised = open
        .iter()
        .fold(accepted, |a, p| a.saturating_add(p.amount));
    if let Some(why) = refuse_promise(what, reserves, owed, promised, request.amount) {
        return Some(why);
    }
    let all: Vec<&Promise> = open.iter().collect();
    let before = unbacked(&all, balance_of);
    let mut with = all;
    with.push(request);
    let after = unbacked(&with, balance_of);
    let free = reserves.saturating_sub(owed).saturating_sub(accepted);
    let cap = (free as u128 * UNBACKED_SHARE_BPS as u128 / 10_000) as u64;
    (after > before && after > cap).then(|| {
        format!(
            "{what} refused: {after} msat would be held for deposits that do not hold as much, the most is {cap}"
        )
    })
}

/// Whether `x_only_hex` is the x coordinate of a compressed key written in `descriptor`.
pub(crate) fn descriptor_names_key(descriptor: &str, x_only_hex: &str) -> bool {
    let (d, x) = (descriptor.to_lowercase(), x_only_hex.to_lowercase());
    x.len() == 64 && (d.contains(&format!("02{x}")) || d.contains(&format!("03{x}")))
}

impl PendingInvoice {
    /// When the invoice can no longer be paid (unix seconds).
    pub(crate) fn expires(&self) -> u64 {
        if self.expires_at > 0 {
            self.expires_at
        } else {
            self.created_at.saturating_add(3600)
        }
    }

    /// Whether it still holds room, and is still watched for its payment, at `now`.
    pub(crate) fn open(&self, now: u64) -> bool {
        now <= self.expires().saturating_add(INVOICE_GRACE_SECS)
    }
}

impl Node {
    /// Whether `request` was sent by a key of `descriptor`, or by one attested for it.
    pub(crate) async fn requester_owns(
        &self,
        request: &crate::nostr::LedgerRequest,
        descriptor: &str,
    ) -> bool {
        if descriptor_names_key(descriptor, &request.sender) {
            return true;
        }
        match self.resolve_attested_sender(request).await {
            Ok(account) => descriptor_names_key(descriptor, &account),
            Err(_) => false,
        }
    }

    /// Whether `offer` may still be owed a payment we have not read. Only its deadline ends an
    /// offer (DEP-10 §Completion), whatever status we hold it under: it is open until the tip
    /// is [`OFFER_GRACE_BLOCKS`] past the deadline and the watch has read through the deadline.
    fn offer_open(offer: &DepositOffer, tip: u32, scanned: Option<u32>) -> bool {
        tip <= offer.deadline_block.saturating_add(OFFER_GRACE_BLOCKS)
            || scanned.is_some_and(|s| s < offer.deadline_block)
    }

    /// What `ledger_id` may still have to credit: unpaid invoices not yet expired; every offer
    /// still open, at its maximum, completed, expired or cancelled alike (a second payment is
    /// owed as the first); and payments the watch read for an offer since closed and has not
    /// credited.
    pub(crate) fn open_promises(&self, ledger_id: &str) -> Vec<Promise> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut out: Vec<Promise> = self
            .pending_invoices
            .lock()
            .unwrap()
            .values()
            .filter(|i| i.ledger_id == ledger_id && i.open(now))
            .map(|i| Promise {
                deposit: i.deposit_id,
                amount: i.amount_msat,
                owner: i.by_owner,
            })
            .collect();
        let tip = self.wallet.get_block_height().unwrap_or(0);
        let watch = self.load_offer_watch();
        let owners = self.offers_by_owner.lock().unwrap();
        let offers = self.deposit_offers.lock().unwrap();
        for (id, (o, status)) in offers.iter().filter(|(_, (o, _))| o.ledger_id == ledger_id) {
            let owner = owners.contains(id);
            if Self::offer_open(o, tip, watch.scanned) {
                out.push(Promise {
                    deposit: o.deposit_id,
                    amount: o.max_amount_sats.saturating_mul(1000),
                    owner,
                });
            } else if let DepositOfferStatus::FundingReceived { amount_sats, .. } = status {
                out.push(Promise {
                    deposit: o.deposit_id,
                    amount: (*amount_sats).min(o.max_amount_sats).saturating_mul(1000),
                    owner,
                });
            }
        }
        for owed in &watch.owed {
            let Some((id, (o, _))) = offers
                .iter()
                .find(|(id, (o, _))| hex::encode(id) == owed.offer_id && o.ledger_id == ledger_id)
            else {
                continue;
            };
            if !Self::offer_open(o, tip, watch.scanned) {
                out.push(Promise {
                    deposit: o.deposit_id,
                    amount: owed.sats.min(o.max_amount_sats).saturating_mul(1000),
                    owner: owners.contains(id),
                });
            }
        }
        out
    }

    /// The total of an outstanding `DormancyAccept` (DEP-20 §8.3).
    fn accepted_msats(&self, state: &deposits_core::LedgerState) -> u64 {
        let height = self.wallet.get_block_height().unwrap_or(0);
        state
            .dormancy_accept
            .as_ref()
            .filter(|a| a.outstanding(height))
            .map_or(0, |a| a.total)
    }

    /// Why we do not promise `amount` msats to `deposit` on `ledger_id`
    /// ([`promise_policy_refusal`]); `None` when we do. A ledger that has not begun a quorum
    /// and declared no reserves is held only to the offer lifetime: nothing is bonded and no
    /// one cosigns it.
    pub(crate) fn check_promise_room(
        &self,
        ledger_id: &str,
        what: &str,
        deposit: DepositId,
        amount: u64,
        owner: bool,
        blocks_valid: Option<u64>,
    ) -> Option<String> {
        // Gathered before the ledger is read: the offers' lock is never taken under a ledger's.
        let open = self.open_promises(ledger_id);
        let residue = match self.residue_held(ledger_id) {
            Ok(msats) => msats,
            Err(why) => return Some(format!("{what} refused: {why}")),
        };
        let ledger_arc = self.handler.ledgers.lock().unwrap().get(ledger_id)?.clone();
        let ledger = ledger_arc.read().unwrap();
        let state = &ledger.state;
        let request = Promise {
            deposit,
            amount,
            owner,
        };
        if state.reserves_amount == 0
            && state.quorum_state == deposits_core::types::QuorumState::PreQuorum
        {
            return blocks_valid.filter(|n| *n > MAX_OFFER_BLOCKS).map(|n| {
                format!("{what} refused: open for {n} blocks, the most is {MAX_OFFER_BLOCKS}")
            });
        }
        let owed = super::operations::ledger_obligation_msats(state);
        let accepted = self.accepted_msats(state).saturating_add(residue);
        // The slack stays free: the reserves a promise may count on are that much less. The
        // share left to unbacked promises is of the whole free room, as the shared vector has it.
        let slack = if blocks_valid.is_some_and(|n| n > MAX_OFFER_BLOCKS) {
            None
        } else {
            refuse_promise(
                what,
                state
                    .reserves_amount
                    .saturating_sub(repeat_credit_slack_msat()),
                owed,
                open.iter()
                    .fold(accepted, |a, p| a.saturating_add(p.amount)),
                amount,
            )
        };
        slack.or_else(|| {
            promise_policy_refusal(
                what,
                state.reserves_amount,
                owed,
                accepted,
                &open,
                &|d| state.deposits.get(d).map_or(0, |d| d.balance),
                &request,
                blocks_valid,
            )
        })
    }

    /// What the ledger can still take for output `funding` of `sats`, a payment to `offer`, once
    /// every other promise is kept and the slack is left alone. What the offer itself holds is this
    /// payment's to use: its maximum while it is open, then what the watch read. Its first payment
    /// was promised, so it is not cut short to keep the slack: that matters only where the slack
    /// was raised, or reserves were lost, after the promise. `None` on a ledger not held to its reserves; an error while it is not known
    /// what residue the ledger must keep room for, when the payment is tried again.
    pub(crate) fn offer_credit_room(
        &self,
        offer: &DepositOffer,
        funding: &bitcoin::OutPoint,
        sats: u64,
    ) -> Result<Option<CreditRoom>, String> {
        let open = self.open_promises(&offer.ledger_id);
        let tip = self.wallet.get_block_height().unwrap_or(0);
        let watch = self.load_offer_watch();
        let status = self
            .deposit_offers
            .lock()
            .unwrap()
            .get(&offer.offer_id)
            .map(|(_, s)| s.clone());
        let txid = funding.txid.to_string();
        let own = if Self::offer_open(offer, tip, watch.scanned) {
            offer.max_amount_sats.saturating_mul(1000)
        } else {
            // each way `open_promises` holds this payment
            let read = watch.owed.iter().any(|o| {
                o.offer_id == hex::encode(offer.offer_id)
                    && o.txid == txid
                    && o.vout == funding.vout
            });
            let named = matches!(&status, Some(DepositOfferStatus::FundingReceived { txid: t, .. }) if *t == txid);
            (u64::from(read) + u64::from(named))
                .saturating_mul(sats.min(offer.max_amount_sats).saturating_mul(1000))
        };
        let (key, _) = match self.get_ledger_by_ledger_id(&offer.ledger_id) {
            Some(l) => l,
            None => return Ok(None),
        };
        let residue = self.residue_held(&key)?;
        let Some(ledger_arc) = self.handler.ledgers.lock().unwrap().get(&key).cloned() else {
            return Ok(None);
        };
        let ledger = ledger_arc.read().unwrap();
        let state = &ledger.state;
        if state.reserves_amount == 0
            && state.quorum_state == deposits_core::types::QuorumState::PreQuorum
        {
            return Ok(None);
        }
        // The offer's own record can lag the ledger after a crash, so the ledger is asked too.
        let first = !matches!(status, Some(DepositOfferStatus::Completed { .. }))
            && !ledger.credited_address(&offer.funding_address);
        let promised = open
            .iter()
            .fold(
                self.accepted_msats(state).saturating_add(residue),
                |a, p| a.saturating_add(p.amount),
            )
            .saturating_sub(own);
        let free = state
            .reserves_amount
            .saturating_sub(super::operations::ledger_obligation_msats(state))
            .saturating_sub(promised);
        let room = free.saturating_sub(repeat_credit_slack_msat());
        let full = sats.min(offer.max_amount_sats).saturating_mul(1000);
        let room = if first && full <= own.min(free) {
            full
        } else {
            room
        };
        Ok(Some(CreditRoom { room, free }))
    }

    /// An operator's own credit (an admin command) must leave room for what it has promised.
    pub(crate) fn check_direct_credit_room(&self, ledger_id: &str, amount: u64) -> Option<String> {
        let open = self.open_promises(ledger_id);
        let residue = match self.residue_held(ledger_id) {
            Ok(msats) => msats,
            Err(why) => return Some(format!("credit refused: {why}")),
        };
        let ledger_arc = self.handler.ledgers.lock().unwrap().get(ledger_id)?.clone();
        let ledger = ledger_arc.read().unwrap();
        let state = &ledger.state;
        if state.reserves_amount == 0
            && state.quorum_state == deposits_core::types::QuorumState::PreQuorum
        {
            return None;
        }
        let promised = open.iter().fold(
            self.accepted_msats(state).saturating_add(residue),
            |a, p| a.saturating_add(p.amount),
        );
        refuse_promise(
            "credit",
            state
                .reserves_amount
                .saturating_sub(repeat_credit_slack_msat()),
            super::operations::ledger_obligation_msats(state),
            promised,
            amount,
        )
    }
}
