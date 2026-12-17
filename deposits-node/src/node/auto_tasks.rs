use super::ledger_queries::OfferCredit;
use super::*;

/// Process-global TTL cache for `list_payments`.
///
/// Both `auto_credit_received_payments` and `auto_complete_outbound_payments`
/// poll the LN backend every periodic tick (every 5s under fast-poll). Without
/// this, each re-dumps the node's ENTIRE payment history — thousands of entries
/// and growing — just to match a handful of pending hashes (the log line
/// "Lightning backend returned 2120 payments" every few seconds). One shared
/// snapshot per TTL is plenty: settlement detection tolerates a few seconds of
/// staleness, and the next tick credits/fulfills anything missed. Single LN
/// backend per process (`from_env`), so a global cache is correct.
static LN_PAYMENTS_CACHE: std::sync::OnceLock<
    std::sync::Mutex<
        Option<(
            std::time::Instant,
            std::sync::Arc<Vec<crate::lightning_backend::PaymentInfo>>,
        )>,
    >,
> = std::sync::OnceLock::new();

type PaymentsSnapshot = std::sync::Arc<Vec<crate::lightning_backend::PaymentInfo>>;
type PaymentsCell = std::sync::Mutex<Option<(std::time::Instant, PaymentsSnapshot)>>;

/// Cache core: return the snapshot in `cell` if younger than `ttl`, else
/// `fetch` a fresh one and store it. Split out from `cached_list_payments` so
/// the TTL behaviour is unit-testable without a live LN backend.
fn cached_list_payments_in<F>(
    cell: &PaymentsCell,
    ttl: std::time::Duration,
    fetch: F,
) -> Result<PaymentsSnapshot, crate::Error>
where
    F: FnOnce() -> Result<Vec<crate::lightning_backend::PaymentInfo>, crate::Error>,
{
    if let Some((at, snapshot)) = cell.lock().unwrap().as_ref() {
        if at.elapsed() < ttl {
            return Ok(snapshot.clone());
        }
    }
    let fresh = std::sync::Arc::new(fetch()?);
    *cell.lock().unwrap() = Some((std::time::Instant::now(), fresh.clone()));
    Ok(fresh)
}

/// Return a recent `list_payments` snapshot, refreshing from the backend only
/// when the cached one is older than `ttl`.
fn cached_list_payments(ttl: std::time::Duration) -> Result<PaymentsSnapshot, crate::Error> {
    let cell = LN_PAYMENTS_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    cached_list_payments_in(cell, ttl, || {
        crate::lightning_backend::from_env().list_payments()
    })
}

/// How stale a `list_payments` snapshot may be before a refresh. Decouples the
/// LN poll from the (fast) periodic cadence so we don't re-dump every 5s.
const LN_PAYMENTS_TTL: std::time::Duration =
    std::time::Duration::from_secs(if cfg!(test) { 0 } else { 20 });

impl Node {
    // Auto-Response Tasks
    // ========================================================================

    /// DEP-10 §Completion: credit what our offers' addresses were paid, without waiting to be
    /// told (the evidence against us needs no completion).
    ///
    /// Each new block is read once ([`ChainBackend::block_outputs`]) and its outputs are matched
    /// against every watched address, so the chain calls do not grow with the number of offers
    /// and a payment spent since is seen as any other. This first asked the backend for the
    /// unspent outputs at each offer's address, once per offer per block: with bitcoind that is
    /// `scantxoutset`, which flushes the chainstate under `cs_main` (regtest, 2026-12:
    /// `getblockcount` waited 13 s behind back-to-back scans), and it never saw a payment that
    /// was spent before it looked.
    ///
    /// The scan's place is kept on disk ([`OfferWatch`]). It resumes from there; a new offer, or
    /// offers with no scan on record, starts it at the earliest watched offer's own height; at
    /// most [`Self::OFFER_WATCH_BLOCKS_PER_PASS`] blocks a pass. A scanned block the chain no
    /// longer has is a reorganisation: the scan goes back to the fork. A payment whose credit
    /// failed is kept and tried again at each new block, without holding the scan back. A block is
    /// read once it is [`Self::deposit_depth`] deep (DEP-10 §Depth), so nothing is noted of a
    /// payment that a shallower reorganisation may still take back.
    pub async fn auto_complete_deposits(&self) {
        self.watch_offers(false).await
    }

    /// One pass of the watch. `again`: what could not be credited is tried again now, though the
    /// tip has not moved, and a pass already running is waited for.
    pub(crate) async fn watch_offers(&self, again: bool) {
        // The tip, and nothing else of the wallet: the payments are read from the chain backend.
        if let Err(e) = self.wallet.sync_block_height() {
            tracing::warn!("Chain tip not read in auto_complete_deposits: {}", e);
            return;
        }
        let Ok(tip) = self.wallet.get_block_height() else {
            return;
        };
        let backend = self.wallet.chain_backend();
        if !backend.reads_blocks() {
            return self.auto_complete_deposits_by_script(tip).await;
        }
        // One pass at a time for this node: the main loop and an inbound nudge both come here.
        let mut pass = OfferWatchPass::begin(&self.data_dir);
        for _ in 0..if again { 100 } else { 0 } {
            if pass.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            pass = OfferWatchPass::begin(&self.data_dir);
        }
        let Some(_pass) = pass else {
            return;
        };
        let mut st = self.load_offer_watch();
        // Only the ledger operator credits: quorum members load the ledger too, and two daemons
        // writing the same sequence number break the hash chain.
        let watched: Vec<_> = self
            .list_deposit_offers()
            .into_iter()
            .map(|(offer, _)| offer)
            .filter(|offer| {
                self.is_operator_of_ledger(&offer.ledger_id)
                    && (tip
                        <= offer
                            .deadline_block
                            .saturating_add(Self::OFFER_WATCH_PAST_DEADLINE)
                        // down past a deadline, we still owe what confirmed before it
                        || st.scanned.is_none_or(|s| s < offer.deadline_block))
            })
            .collect();
        if watched.is_empty() && st.owed.is_empty() {
            return;
        }
        let mut dirty = false;

        // The block we last scanned is still the chain's.
        if let Some((h, hash)) = st.hashes.first().cloned() {
            match backend.get_block_hash(h) {
                Ok(now) if now.to_string() == hash => {}
                Ok(_) => {
                    tracing::warn!(
                        "offer watch: block {} was reorganised out; scanning again from the fork",
                        h
                    );
                    if let Err(e) = st.rewind(&*backend) {
                        tracing::warn!("offer watch: fork not found: {}", e);
                        return;
                    }
                    dirty = true;
                }
                Err(e) => {
                    tracing::debug!("offer watch: block hash at {} not read: {}", h, e);
                    return;
                }
            }
        }

        // What an earlier pass read and could not credit.
        if !st.owed.is_empty() && (again || st.tried_at != Some(tip)) {
            st.tried_at = Some(tip);
            dirty = true;
            for p in std::mem::take(&mut st.owed) {
                let Some((offer, outpoint)) = p.resolve(self) else {
                    continue;
                };
                if let Err(e) = self
                    .credit_offer_output(&offer, outpoint, p.sats, p.height)
                    .await
                {
                    tracing::warn!("offer payment {} not credited yet: {}", outpoint, e);
                    st.owed.push(p);
                }
            }
        }

        if !watched.is_empty() {
            let mut by_script: std::collections::HashMap<bitcoin::ScriptBuf, Vec<_>> =
                std::collections::HashMap::new();
            for offer in &watched {
                match offer
                    .funding_address
                    .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                {
                    Ok(a) => by_script
                        .entry(a.assume_checked().script_pubkey())
                        .or_default()
                        .push(offer),
                    Err(e) => tracing::warn!(
                        "offer {}: funding address not read: {}",
                        hex::encode(&offer.offer_id[..8]),
                        e
                    ),
                }
            }
            let first_made = watched
                .iter()
                .map(|o| o.created_at_block)
                .min()
                .unwrap_or(tip);
            let from = st.scanned.map_or(first_made, |s| (s + 1).max(first_made));
            let deep = (tip + 1).saturating_sub(self.deposit_depth());
            let to = deep.min(from.saturating_add(Self::OFFER_WATCH_BLOCKS_PER_PASS - 1));
            for h in from..=to {
                let block = match backend.block_outputs(h) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::debug!("offer watch: block {} not read: {}", h, e);
                        break;
                    }
                };
                let below = st.hashes.iter().find(|(x, _)| *x + 1 == h);
                if below.is_some_and(|(_, hash)| *hash != block.prev.to_string()) {
                    tracing::warn!(
                        "offer watch: block {} does not follow the block we scanned below it; \
                         scanning again from the fork",
                        h
                    );
                    if let Err(e) = st.rewind(&*backend) {
                        tracing::warn!("offer watch: fork not found: {}", e);
                    }
                    dirty = true;
                    break;
                }
                for (outpoint, sats, script) in &block.outputs {
                    for offer in by_script.get(script).into_iter().flatten() {
                        if offer.created_at_block > h {
                            continue;
                        }
                        match self.credit_offer_output(offer, *outpoint, *sats, h).await {
                            Ok(OfferCredit::Credited(balance)) => tracing::info!(
                                "offer {}: credited its payment {}; balance {} msats",
                                hex::encode(&offer.offer_id[..8]),
                                outpoint,
                                balance
                            ),
                            Ok(OfferCredit::Already) => {}
                            Ok(OfferCredit::NotOwed(why)) => tracing::info!(
                                "offer {}: payment {} is not owed a credit: {}",
                                hex::encode(&offer.offer_id[..8]),
                                outpoint,
                                why
                            ),
                            Err(e) => {
                                tracing::warn!(
                                    "offer {}: payment {} not credited yet: {}",
                                    hex::encode(&offer.offer_id[..8]),
                                    outpoint,
                                    e
                                );
                                let p = OwedPayment::new(offer, *outpoint, *sats, h);
                                if !st.owed.contains(&p) {
                                    st.owed.push(p);
                                }
                                st.tried_at = Some(tip);
                            }
                        }
                    }
                }
                st.scanned = Some(h);
                st.hashes.insert(0, (h, block.hash.to_string()));
                st.hashes.truncate(OfferWatch::KEPT_HASHES);
                dirty = true;
            }
        }
        if dirty {
            if let Err(e) = self.save_offer_watch(&st) {
                tracing::warn!("offer watch: its place was not saved: {}", e);
            }
        }
    }

    /// The most blocks one pass of the offer watch reads: a restart, or a watch that fell
    /// behind, catches up over passes.
    pub(crate) const OFFER_WATCH_BLOCKS_PER_PASS: u32 = 24;

    fn offer_watch_file(&self) -> std::path::PathBuf {
        self.data_dir.join("wallet").join("offer_watch.json")
    }

    pub(crate) fn load_offer_watch(&self) -> OfferWatch {
        std::fs::read(self.offer_watch_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub(crate) fn save_offer_watch(&self, st: &OfferWatch) -> Result<(), Error> {
        let file = self.offer_watch_file();
        let io = |e: std::io::Error| Error::Wallet(format!("offer watch state: {}", e));
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        let tmp = file.with_extension("tmp");
        let json = serde_json::to_vec(st)
            .map_err(|e| Error::Wallet(format!("offer watch state: {}", e)))?;
        std::fs::write(&tmp, json).map_err(io)?;
        std::fs::rename(&tmp, &file).map_err(io)
    }

    /// The watch over a backend that reads no whole block (Electrum): the unspent outputs at each
    /// offer's address, asked of the index once per offer per block. It does not see a payment
    /// spent before it looked.
    async fn auto_complete_deposits_by_script(&self, tip: u32) {
        use deposits_core::types::DepositOfferStatus;
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};
        // An offer that is not pending is scanned once a block: nothing new confirms in between.
        static SCANNED: OnceLock<Mutex<HashMap<[u8; 32], u32>>> = OnceLock::new();
        let scanned = SCANNED.get_or_init(|| Mutex::new(HashMap::new()));
        let watched: Vec<_> = self
            .list_deposit_offers()
            .into_iter()
            .filter(|(offer, status)| {
                tip <= offer
                    .deadline_block
                    .saturating_add(Self::OFFER_WATCH_PAST_DEADLINE)
                    && (matches!(status, DepositOfferStatus::Pending)
                        || scanned.lock().unwrap().get(&offer.offer_id) != Some(&tip))
            })
            .collect();
        for (offer, _) in watched {
            let offer_id = offer.offer_id;
            if !self.is_operator_of_ledger(&offer.ledger_id) {
                continue;
            }
            let txids = match self.uncredited_offer_payments(&offer) {
                Ok(t) => t,
                Err(e) => {
                    tracing::debug!(
                        "Error checking deposit funding {}...: {}",
                        hex::encode(&offer_id[..8]),
                        e
                    );
                    continue;
                }
            };
            scanned.lock().unwrap().insert(offer_id, tip);
            for txid in txids {
                match self.complete_deposit_offer(&offer_id, txid, 0).await {
                    Ok(new_balance) => {
                        tracing::info!("Deposit completed! New balance: {} msats", new_balance);
                    }
                    Err(e) => {
                        tracing::error!(
                            "Failed to complete deposit {}...: {}",
                            hex::encode(&offer_id[..8]),
                            e
                        );
                    }
                }
            }
        }
    }

    /// Auto-complete locked withdrawals by broadcasting their transactions
    pub async fn auto_complete_withdrawals(&self) {
        self.follow_withdrawal_payments();
        // Those to pay, and those whose payment is signed and not recorded yet
        let locked_withdrawals: Vec<([u8; 32], OnChainWithdrawal)> = {
            let withdrawals = self.withdrawals.lock().unwrap();
            withdrawals
                .iter()
                .filter_map(|(id, (w, status))| {
                    if matches!(
                        status,
                        OnChainWithdrawalStatus::Locked { unpaid: true, .. }
                            | OnChainWithdrawalStatus::Signed { .. }
                    ) {
                        Some((*id, w.clone()))
                    } else {
                        None
                    }
                })
                .collect()
        };

        if locked_withdrawals.is_empty() {
            return;
        }

        for (withdrawal_id, withdrawal) in locked_withdrawals {
            // Find the ledger for this withdrawal
            let ledger_id = {
                let ledgers = match self.handler.ledgers.try_lock() {
                    Ok(l) => l,
                    Err(_) => {
                        tracing::warn!(
                            "auto_complete_withdrawals: ledgers lock contended, skipping"
                        );
                        return;
                    }
                };
                let mut found_id = None;
                for (lid, arc) in ledgers.iter() {
                    let ledger = arc.read().unwrap();
                    // Check if this ledger is operated by us
                    if ledger.operator_key() != self.node_id {
                        continue;
                    }
                    // Check if this ledger has the withdrawal's deposit
                    if ledger.state.deposits.contains_key(&withdrawal.deposit_id) {
                        found_id = Some(lid.clone());
                        break;
                    }
                }
                found_id
            };

            let Some(ledger_id) = ledger_id else {
                tracing::debug!(
                    "Could not find ledger for withdrawal {}...",
                    hex::encode(&withdrawal_id[..8])
                );
                continue;
            };

            tracing::info!(
                "Auto-completing locked withdrawal: id={}... to {} for {} sats",
                hex::encode(&withdrawal_id[..8]),
                deposits_core::short(&withdrawal.destination_address, 20),
                withdrawal.amount_sats
            );

            match self.complete_withdrawal(&ledger_id, &withdrawal_id).await {
                Ok(result) => {
                    tracing::info!(
                        "Withdrawal completed! txid={}, final balance={} msats",
                        deposits_core::short(&result.txid, 16),
                        result.final_balance_msats
                    );
                    // Sync wallet after each successful broadcast to update UTXO set
                    // This prevents subsequent withdrawals from trying to spend already-used UTXOs
                    if let Err(e) = self.sync_wallet() {
                        tracing::warn!("Wallet sync after withdrawal failed: {}", e);
                    }
                }
                Err(e) => {
                    tracing::error!(
                        "Failed to complete withdrawal {}...: {}",
                        hex::encode(&withdrawal_id[..8]),
                        e
                    );
                }
            }
        }
    }

    /// Blocks a refused FeeCollect waits before the operator proposes it again.
    pub(crate) const FEE_COLLECT_BACKOFF_BLOCKS: u32 = 6;

    /// Auto-collect fees from deposits when due
    ///
    /// This checks all operated ledgers for deposits that have fees due (based on
    /// block height and fee collection frequency) and applies FeeCollect operations.
    pub async fn auto_collect_fees(&self) {
        let current_block = match self.wallet.get_block_height() {
            Ok(h) => h,
            Err(e) => {
                tracing::debug!("Failed to get block height for fee collection: {}", e);
                return;
            }
        };

        let _block_hash = self.wallet.get_block_hash().unwrap_or([0u8; 32]);

        // Get operated ledgers (where we are the operator)
        // Use try_lock to avoid blocking the tokio thread if a detached JoinSet task holds the mutex
        let ledgers = match self.handler.ledgers.try_lock() {
            Ok(l) => l.clone(),
            Err(_) => {
                tracing::warn!("auto_collect_fees: ledgers lock contended, skipping this cycle");
                return;
            }
        };
        let operated: Vec<_> = ledgers
            .into_iter()
            .filter(|(_, arc)| arc.read().unwrap().operator_key() == self.node_id)
            .collect();

        for (ledger_id, ledger_arc) in operated {
            // Collect fees that are due
            let fee_ops: Vec<(DepositId, u64)> = {
                let ledger = ledger_arc.read().unwrap();
                ledger
                    .state
                    .deposits
                    .iter()
                    .filter_map(|(deposit_id, deposit)| {
                        if self
                            .fee_collect_backoff
                            .lock()
                            .unwrap()
                            .get(&(ledger_id.clone(), *deposit_id))
                            .is_some_and(|&until| current_block < until)
                        {
                            return None;
                        }
                        let fee = deposit.calculate_fees_due(current_block);
                        let available = deposit.balance.saturating_sub(deposit.locked_balance);
                        if fee > 0 && fee <= available {
                            Some((*deposit_id, fee))
                        } else {
                            None
                        }
                    })
                    .collect()
            };

            if fee_ops.is_empty() {
                continue;
            }

            // Commit each FeeCollect operation via the staged flow
            for (deposit_id, amount) in fee_ops {
                tracing::info!(
                    "Collecting fee: deposit={}... amount={} sats",
                    hex::encode(&deposit_id[..8]),
                    amount / 1000
                );

                let operation = LedgerOperation::FeeCollect {
                    deposit_id,
                    amount,
                    block_height: current_block,
                    commitment: None,
                };

                if let Err(e) = self.commit_operation(&ledger_id, operation).await {
                    tracing::warn!(
                        "Failed to collect fee from deposit {}...: {} (not proposing it again for {} blocks)",
                        hex::encode(&deposit_id[..8]),
                        e,
                        Self::FEE_COLLECT_BACKOFF_BLOCKS
                    );
                    self.fee_collect_backoff.lock().unwrap().insert(
                        (ledger_id.clone(), deposit_id),
                        current_block.saturating_add(Self::FEE_COLLECT_BACKOFF_BLOCKS),
                    );
                    continue;
                }
            }
        }
    }

    /// Automatically timeout expired transfers.
    ///
    /// Scans all operated ledgers for pending transfers that have passed their
    /// timeout_height and issues TransferFail operations to return funds
    /// to the source deposits.
    pub async fn auto_timeout_transfers(&self) {
        use deposits_core::messages::LedgerOperation;

        let current_block = match self.wallet.get_block_height() {
            Ok(h) => h,
            Err(e) => {
                tracing::debug!("Failed to get block height for transfer timeout: {}", e);
                return;
            }
        };

        let block_hash = self.wallet.get_block_hash().unwrap_or([0u8; 32]);

        // Get operated ledgers (where we are the operator)
        let ledgers = match self.handler.ledgers.try_lock() {
            Ok(l) => l.clone(),
            Err(_) => {
                tracing::warn!(
                    "auto_timeout_transfers: ledgers lock contended, skipping this cycle"
                );
                return;
            }
        };
        let operated: Vec<_> = ledgers
            .into_iter()
            .filter(|(_, arc)| arc.read().unwrap().operator_key() == self.node_id)
            .collect();

        for (ledger_id, ledger_arc) in operated {
            // Find expired transfers
            let expired_transfers: Vec<[u8; 32]> = {
                let ledger = ledger_arc.read().unwrap();
                ledger
                    .state
                    .pending_transfers
                    .iter()
                    .filter(|(_, pending)| current_block >= pending.timeout_height)
                    .map(|(id, _)| *id)
                    .collect()
            };

            if expired_transfers.is_empty() {
                continue;
            }

            // Process only ONE timeout per periodic cycle. Timeouts are low priority
            // and each is a full ledger operation (append + sign + persist + broadcast).
            // Processing them in a batch starves transfer_lock/transfer_complete handling.
            // The next periodic cycle (5s) will pick up more.
            if let Some(&transfer_id) = expired_transfers.first() {
                // Re-check that the transfer is still pending (a complete may
                // have arrived since we collected the list)
                {
                    let ledger = ledger_arc.read().unwrap();
                    if !ledger.state.pending_transfers.contains_key(&transfer_id) {
                        continue;
                    }
                }

                if expired_transfers.len() > 1 {
                    tracing::info!(
                        "Processing 1 of {} expired transfers (rest deferred to next cycle)",
                        expired_transfers.len()
                    );
                }

                tracing::info!(
                    "Timing out expired transfer: {}... (block {} >= timeout)",
                    hex::encode(&transfer_id[..8]),
                    current_block
                );

                let operation = LedgerOperation::TransferFail {
                    transfer_id,
                    block_hash,
                    reason: 1,
                    commitment: None,
                };

                if let Err(e) = self.commit_operation(&ledger_id, operation).await {
                    tracing::warn!(
                        "Failed to timeout transfer {}...: {}",
                        hex::encode(&transfer_id[..8]),
                        e
                    );
                    continue;
                }

                tracing::info!(
                    "Transfer {} timed out, funds returned to source",
                    hex::encode(&transfer_id[..8])
                );
            }
        }
    }

    /// Automatically credit deposits when Lightning invoices are paid.
    ///
    /// This polls the Lightning backend for payment status and creates
    /// InvoiceCredit operations for any pending invoices that have been
    /// successfully paid.
    pub async fn auto_credit_received_payments(&self) {
        use crate::lightning_backend::PaymentStatus;

        // Get pending invoices
        let pending: Vec<([u8; 32], PendingInvoice)> = {
            self.pending_invoices
                .lock()
                .unwrap()
                .iter()
                .map(|(h, p)| (*h, p.clone()))
                .collect()
        };

        if pending.is_empty() {
            return;
        }

        tracing::info!("auto_credit: checking {} pending invoice(s)", pending.len());

        // Ask the backend about each invoice, from its own invoice records. (This read the
        // payments list, which on LND and CLN holds only what the node itself paid: an invoice
        // paid from outside was never credited there, and paid and uncredited convicts.)
        use crate::lightning_backend::InvoiceState;
        let hashes: Vec<String> = pending.iter().map(|(h, _)| hex::encode(h)).collect();
        let states = match crate::chain_backend::off_budget(|| {
            crate::lightning_backend::from_env().invoice_states(&hashes)
        }) {
            Ok(states) if states.len() == pending.len() => states,
            Ok(_) => {
                tracing::warn!("auto_credit: the backend answered for another number of invoices");
                return;
            }
            Err(e) => {
                // It cannot be asked: nothing is credited and nothing is dropped.
                tracing::warn!("auto_credit: could not read the invoices: {}", e);
                return;
            }
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        for ((payment_hash, invoice), state) in pending.into_iter().zip(states) {
            let payment_hash_hex = hex::encode(payment_hash);
            // An invoice is kept until the backend says it is settled (and it is credited), or
            // that it can no longer be paid: cancelled, or expired with nothing in flight.
            let drop_it = match state {
                InvoiceState::Settled { received_msat } => {
                    if received_msat.is_some_and(|r| r < invoice.amount_msat) {
                        tracing::error!(
                            "Invoice {}... settled for {:?} msat, less than the {} it asked: not credited",
                            deposits_core::short(&payment_hash_hex, 16),
                            received_msat,
                            invoice.amount_msat
                        );
                        false
                    } else {
                        self.credit_paid_invoice(payment_hash, &invoice).await
                    }
                }
                // A payment is in flight, whatever the clock says.
                InvoiceState::Accepted => false,
                InvoiceState::Gone => true,
                // Still open, or unknown to the backend: once it has been expired for a while
                // (a payment that arrived in its last moment has settled by then) it cannot be
                // paid any more.
                InvoiceState::Open | InvoiceState::Unknown => !invoice.open(now),
            };
            if drop_it {
                self.pending_invoices.lock().unwrap().remove(&payment_hash);
            }
        }

        // Persist after any changes
        self.save_pending_invoices();
    }

    /// Credit an invoice the backend holds as settled, once. `true` when it is on the ledger
    /// (by this call or an earlier one) and the pending invoice is done with.
    async fn credit_paid_invoice(&self, payment_hash: [u8; 32], invoice: &PendingInvoice) -> bool {
        let payment_hash_hex = hex::encode(payment_hash);
        // Decided and committed as one step (`credit_lock`): a second pass, or another path
        // crediting the same payment, reads this one's credit.
        let lock = self.credit_lock(&invoice.ledger_id);
        let _one = lock.lock().await;
        let credited = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            match ledgers.get(&invoice.ledger_id) {
                Some(arc) => arc
                    .read()
                    .unwrap()
                    .state
                    .credited_payments
                    .contains(&payment_hash_hex),
                None => false,
            }
        };
        if credited {
            return true;
        }
        tracing::info!(
            "Invoice paid! Crediting deposit {}... with {} msat (hash: {}...)",
            hex::encode(&invoice.deposit_id[..8]),
            invoice.amount_msat,
            deposits_core::short(&payment_hash_hex, 16)
        );
        let invoice_id = format!(
            "bolt11:{}",
            deposits_core::short(&invoice.invoice, 32)
        );
        match self
            .credit_deposit(
                &invoice.ledger_id,
                invoice.deposit_id,
                invoice.amount_msat,
                payment_hash,
                invoice_id,
            )
            .await
        {
            Ok(new_balance) => {
                tracing::info!("Deposit credited! New balance: {} msat", new_balance);
                true
            }
            Err(e) => {
                // Kept: owed, and tried again on the next pass.
                tracing::error!(
                    "Failed to credit deposit for invoice {}...: {}",
                    deposits_core::short(&payment_hash_hex, 16),
                    e
                );
                false
            }
        }
    }

    /// Resolve open outbound invoice locks by checking the Lightning
    /// backend's payment status.
    ///
    /// Scans all owned ledgers for open_invoice_locks. For each, queries
    /// the backend for the payment status and commits InvoiceFulfill (if
    /// succeeded) or InvoiceFail (if failed). Pending payments are left alone.
    pub async fn auto_complete_outbound_payments(&self) {
        use crate::lightning_backend::PaymentStatus;

        // The fund-lock timeout MUST be judged against the live chain tip, not
        // the height stamped on the ledger's last op — on a ledger with no
        // fresh on-chain ops that stamped height is frozen, so a stuck lock
        // would never reach its timeout and the depositor's funds would stay
        // locked forever. This mirrors `auto_timeout_transfers`, which already
        // uses the wallet tip. Fall back to 0 (= never expire this cycle) if
        // the wallet can't report a height, so we don't release on bad data.
        let chain_tip = self.wallet.get_block_height().unwrap_or(0);

        // Collect open locks from all owned ledgers
        let mut open_locks: Vec<(String, [u8; 32], deposits_core::types::OpenInvoiceLock, u32)> =
            Vec::new();
        {
            let ledgers = match self.handler.ledgers.try_lock() {
                Ok(l) => l,
                Err(_) => {
                    tracing::warn!(
                        "auto_complete_outbound_payments: ledgers lock contended, skipping"
                    );
                    return;
                }
            };
            for (lid, arc) in ledgers.iter() {
                let ledger = arc.read().unwrap();
                for (payment_id, lock) in &ledger.state.open_invoice_locks {
                    // Judge the timeout against the live chain tip, not the
                    // ledger's last-stamped height (see note above).
                    open_locks.push((lid.clone(), *payment_id, lock.clone(), chain_tip));
                }
            }
        }

        if open_locks.is_empty() {
            return;
        }

        tracing::info!(
            "auto_complete_outbound: checking {} open invoice lock(s)",
            open_locks.len()
        );

        let cli = crate::lightning_backend::from_env();
        let payments = match cached_list_payments(LN_PAYMENTS_TTL) {
            Ok(payments) => payments,
            Err(e) => {
                // The Lightning node cannot be asked. That says nothing about a payment that
                // is out (its HTLC is with the node's peers, not with our connection to the
                // node), so nothing is released: a lock past its timeout was released here, and
                // a payment settling meanwhile was then paid for twice.
                tracing::warn!(
                    "auto_complete_outbound: list_payments failed ({}); {} lock(s) wait for the backend",
                    e,
                    open_locks.len()
                );
                return;
            }
        };

        self.prune_ln_seen(
            &open_locks
                .iter()
                .map(|(_, payment_id, _, _)| hex::encode(payment_id))
                .collect(),
        );

        for (ledger_id, payment_id, lock, current_block) in open_locks {
            let payment_hex = hex::encode(payment_id);
            let expired = matches!(
                (lock.timeout_height, current_block),
                (Some(t), cb) if cb > 0 && cb >= t
            );
            // A lock for an invoice of our own: nothing went over Lightning, and what the
            // backend lists for the hash is the invoice. Settled on the ledger, or released
            // once that can no longer happen.
            if self.ln_self(&payment_hex) {
                let ours = self
                    .pending_invoices
                    .lock()
                    .unwrap()
                    .contains_key(&payment_id);
                let settled = if ours {
                    match self.settle_self_pay(&ledger_id, payment_id).await {
                        Ok(s) => s.is_some(),
                        Err(e) => {
                            tracing::warn!(
                                "auto_complete_outbound: self-pay {}…: {}",
                                deposits_core::short(&payment_hex, 16),
                                e
                            );
                            false
                        }
                    }
                } else {
                    false
                };
                if !settled && (!ours || expired) {
                    self.release_unsent_lock(
                        &ledger_id,
                        lock.deposit_id,
                        payment_id,
                        "our own invoice, no longer payable here",
                    )
                    .await;
                }
                continue;
            }
            let matching = crate::node::ln_settle::decisive(&payments, &payment_hex);
            if let Some(p) = matching {
                self.note_ln_status(&payment_hex, &p.status);
            }

            match matching {
                Some(p) if p.status == PaymentStatus::Succeeded => {
                    // Succeeded — commit InvoiceFulfill.
                    //
                    // Pre-flight the preimage: LDK has occasionally
                    // returned a preimage that doesn't hash to the
                    // payment_hash we were tracking the lock by
                    // (e.g. the `id` we matched on actually identifies
                    // a payment attempt rather than the BOLT11). If we
                    // commit a mismatch, the conformance check rejects
                    // it with "preimage does not match payment hash"
                    // and the operator gets no diagnostic context. Log
                    // the inputs ourselves so the next time it
                    // happens we have something to chase.
                    // Resolve the preimage. Two paths converge here:
                    //
                    //   - Lightning-routed pay: LDK's outbound record
                    //     (`list-payments`) carries the preimage on
                    //     status=succeeded.
                    //   - Cross-node self-pay (two operators sharing
                    //     one LDK node, A paying B's invoice): LDK
                    //     shortcircuits internally — the outbound
                    //     entry lands as status=succeeded but with
                    //     `preimage: None` because no Lightning hop
                    //     happened. The preimage lives on the
                    //     receive-side BOLT11 record, surfaced by
                    //     `get-payment-details`. Fall back to that
                    //     when list-payments doesn't have one.
                    let mut preimage = [0u8; 32];
                    let mut preimage_source = "list-payments";
                    let mut preimage_hex_opt = p.preimage_hex.clone();
                    if preimage_hex_opt.is_none() {
                        match cli.get_payment_preimage(&payment_hex) {
                            Ok(Some(p_inbound)) => {
                                preimage = p_inbound;
                                preimage_hex_opt = Some(hex::encode(p_inbound));
                                preimage_source = "get-payment-details (inbound fallback)";
                            }
                            Ok(None) => {
                                tracing::error!(
                                    "auto_complete_outbound: payment {}: LDK marked \
                                     outbound succeeded but neither list-payments nor \
                                     get-payment-details returned a preimage — skipping. \
                                     LDK record: id={} amount_msat={:?}",
                                    deposits_core::short(&payment_hex, 16),
                                    p.id,
                                    p.amount_msat
                                );
                                continue;
                            }
                            Err(e) => {
                                tracing::error!(
                                    "auto_complete_outbound: payment {}: outbound has \
                                     no preimage and get-payment-details failed: {} — \
                                     skipping. LDK record: id={}",
                                    deposits_core::short(&payment_hex, 16),
                                    e,
                                    p.id
                                );
                                continue;
                            }
                        }
                    } else {
                        match hex::decode(preimage_hex_opt.as_ref().unwrap()) {
                            Ok(b) if b.len() == 32 => preimage.copy_from_slice(&b),
                            Ok(b) => {
                                tracing::error!(
                                    "auto_complete_outbound: payment {}: LDK preimage \
                                     wrong length ({} bytes, expected 32) — skipping; \
                                     LDK record: id={} preimage={:?}",
                                    deposits_core::short(&payment_hex, 16),
                                    b.len(),
                                    p.id,
                                    preimage_hex_opt
                                );
                                continue;
                            }
                            Err(e) => {
                                tracing::error!(
                                    "auto_complete_outbound: payment {}: LDK preimage \
                                     not valid hex ({}) — skipping; LDK record: id={} \
                                     preimage={:?}",
                                    deposits_core::short(&payment_hex, 16),
                                    e,
                                    p.id,
                                    preimage_hex_opt
                                );
                                continue;
                            }
                        }
                    }
                    {
                        use bitcoin::hashes::{sha256, Hash};
                        let verifies =
                            |pi: &[u8; 32]| *sha256::Hash::hash(pi).as_byte_array() == payment_id;
                        if !verifies(&preimage) {
                            // The list-payments preimage didn't hash to the
                            // payment_hash. This is the shared-node / cross-ledger
                            // self-pay case: LDK's OUTBOUND record carries a
                            // placeholder/wrong preimage, while the receive-side
                            // BOLT11 record (get-payment-details) holds the real
                            // one. Fall back to it before giving up — previously we
                            // only fell back when the preimage was ABSENT, so these
                            // succeeded-but-can't-fulfill locks wedged forever.
                            match cli.get_payment_preimage(&payment_hex) {
                                Ok(Some(p_inbound)) if verifies(&p_inbound) => {
                                    preimage = p_inbound;
                                    preimage_hex_opt = Some(hex::encode(p_inbound));
                                    preimage_source = "get-payment-details (mismatch fallback)";
                                }
                                other => {
                                    tracing::error!(
                                        "auto_complete_outbound: payment {}: no preimage that \
                                         hashes to payment_hash — list-payments gave {}, \
                                         get-payment-details fallback={:?}. Leaving lock open; \
                                         LDK id={}",
                                        deposits_core::short(&payment_hex, 16),
                                        preimage_hex_opt.as_deref().unwrap_or("(none)"),
                                        other.map(|o| o.map(hex::encode)),
                                        p.id
                                    );
                                    continue;
                                }
                            }
                        }
                    }

                    let sequence = {
                        let ledgers = self.handler.ledgers.lock().unwrap();
                        match ledgers.get(&ledger_id) {
                            Some(arc) => arc.read().unwrap().next_sequence(),
                            None => continue,
                        }
                    };

                    // Witness was cached on `OpenInvoiceLock` at
                    // InvoiceLock-apply time so we can re-attach it
                    // here without round-tripping back to the wallet.
                    // Conformance: the cached witness still satisfies
                    // the descriptor over the lock's dep-17 preimage,
                    // which is exactly what InvoiceFulfill's check wants.
                    if lock.witness.stack.is_empty() {
                        tracing::error!(
                            "auto_complete_outbound: payment {}: lock has no cached \
                             witness (pre-fix InvoiceLock) — refusing to commit a \
                             guaranteed-invalid Fulfill. lock_sequence={} \
                             deposit_id={}",
                            deposits_core::short(&payment_hex, 16),
                            lock.lock_sequence,
                            hex::encode(lock.deposit_id)
                        );
                        continue;
                    }

                    let op = deposits_core::messages::LedgerOperation::InvoiceFulfill {
                        deposit_id: lock.deposit_id,
                        amount: lock.amount,
                        payment_id,
                        sequence_number: sequence,
                        witness: lock.witness.clone(),
                        preimage,
                        commitment: None,
                    };

                    match self.commit_operation(&ledger_id, op).await {
                        Ok(_) => tracing::info!(
                            "auto_complete_outbound: fulfilled payment {}..., {} msat (preimage via {})",
                            deposits_core::short(&payment_hex, 16),
                            lock.amount,
                            preimage_source
                        ),
                        Err(e) => tracing::error!(
                            "auto_complete_outbound: payment {}: commit failed: {} \
                             (lock_sequence={} deposit_id={} preimage_hex={:?})",
                            deposits_core::short(&payment_hex, 16),
                            e,
                            lock.lock_sequence,
                            hex::encode(lock.deposit_id),
                            preimage_hex_opt
                        ),
                    }
                }
                Some(p)
                    if p.status == PaymentStatus::Failed
                        && self.ln_failure_is_final(
                            &payment_hex,
                            lock.timeout_height,
                            current_block,
                        ) =>
                {
                    // Failed — commit InvoiceFail
                    let sequence = {
                        let ledgers = self.handler.ledgers.lock().unwrap();
                        match ledgers.get(&ledger_id) {
                            Some(arc) => arc.read().unwrap().next_sequence(),
                            None => continue,
                        }
                    };

                    let op = deposits_core::messages::LedgerOperation::InvoiceFail {
                        deposit_id: lock.deposit_id,
                        payment_id,
                        sequence_number: sequence,
                        commitment: None,
                    };

                    match self.commit_operation(&ledger_id, op).await {
                        Ok(_) => tracing::info!(
                            "auto_complete_outbound: failed payment {}..., {} msat unlocked",
                            deposits_core::short(&payment_hex, 16),
                            lock.amount
                        ),
                        Err(e) => tracing::error!(
                            "auto_complete_outbound: failed to record fail {}...: {}",
                            deposits_core::short(&payment_hex, 16),
                            e
                        ),
                    }
                }
                Some(_) => {
                    // In flight. Whatever the height: the payee, or a hop, can hold the HTLC
                    // for as long as the route's timelocks allow, which the lock's timeout
                    // does not bound. The lock waits for the backend's verdict.
                    tracing::debug!(
                        "auto_complete_outbound: payment {}... still in flight",
                        deposits_core::short(&payment_hex, 16)
                    );
                }
                None => {
                    // The backend answers and has no record of this hash. Never sent, or
                    // forgotten? Released only when it cannot be either: we never saw a record
                    // of it (nor had its dispatch accepted), and the lock's timeout, which lies
                    // past the invoice's own expiry, is behind us, so no backend would begin
                    // paying it now. A lock without a timeout stays.
                    if !expired || self.ln_seen(&payment_hex) {
                        tracing::debug!(
                            "auto_complete_outbound: payment {}... unknown to the backend; the lock waits",
                            deposits_core::short(&payment_hex, 16)
                        );
                        continue;
                    }
                    self.release_unsent_lock(
                        &ledger_id,
                        lock.deposit_id,
                        payment_id,
                        "no record at the backend, and the invoice has expired",
                    )
                    .await;
                }
            }
        }
    }

    /// Auto-rotate the quorum when it's within
    /// `rotate_before_expiry_days × 144` blocks of `quorum_expiry`.
    ///
    /// Per-ledger state machine (matches the manual `quorum refresh`
    /// CLI semantics, just driven from the periodic loop):
    ///
    ///   1. Skip ledgers we don't operate or that have no active quorum.
    ///   2. Skip if `current_block + threshold < quorum_expiry` —
    ///      plenty of time, no work this cycle.
    ///   3. For each active member m not represented in
    ///      `next_quorum_members` with a fresh `membership_until`,
    ///      synthesize a `quorum_add` request and run it through the
    ///      handler. The handler waits for the member's `QuorumJoin`
    ///      reply with its own timeout — offline members fail fast and
    ///      we move on, picking them up next cycle.
    ///   4. Once every active member is fresh in `next_quorum_members`,
    ///      synthesize a `quorum_begin` request to rotate the on-chain
    ///      UTXO with the extended membership.
    ///
    /// Idempotent and incremental: each tick advances whatever it can.
    /// Safe to invoke at the same cadence as the other periodic tasks
    /// (5s fast / 60s normal); the per-member RPC has its own
    /// rate-limiting so this doesn't spam offline members.
    pub async fn auto_quorum_refresh(self: &Arc<Self>) {
        // Test/recovery hook: paired with `.pause_auto_dispute_actions`
        // — when a Tier-3 test wants to drive the cosigner-driven
        // dispute path, the accused operator must NOT silently
        // self-rescue first. Drop a `.pause_auto_quorum_refresh`
        // marker in the operator's data dir to disable refreshes
        // without having to bring the daemon down.
        if self.data_dir.join(".pause_auto_quorum_refresh").exists() {
            tracing::debug!(".pause_auto_quorum_refresh marker present — skipping refresh cycle");
            return;
        }
        let threshold_blocks: u32 = self.rotate_before_expiry_days.saturating_mul(144);
        if threshold_blocks == 0 {
            return;
        }
        let current_block = match self.wallet.get_block_height() {
            Ok(h) => h,
            Err(_) => return,
        };

        // Snapshot owned ledgers + their quorum state. Drop the lock
        // before issuing any daemon RPC so a slow handler doesn't
        // hold up other periodic tasks.
        let ledgers_to_check: Vec<LedgerRefreshSnapshot> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter_map(|(id, arc)| {
                    // Skip fork branches (compound key with extra suffix)
                    // and ledgers we don't operate.
                    if id.len() != 64 {
                        return None;
                    }
                    let l = arc.read().unwrap();
                    if l.operator_key() != self.node_id {
                        return None;
                    }
                    let expiry = l.state.quorum_expiry?;
                    if l.state.quorum_state != deposits_core::types::QuorumState::Active {
                        return None;
                    }
                    Some(LedgerRefreshSnapshot {
                        ledger_id: id.clone(),
                        quorum_expiry: expiry,
                        active_members: l.state.quorum_members.clone(),
                        pending_members: l.state.next_quorum_members.clone(),
                        ruleset_name: l.state.active_ruleset_name.clone(),
                    })
                })
                .collect()
        };

        for snap in ledgers_to_check {
            // Trigger condition: chain tip plus threshold reaches expiry.
            // Or at once, with exits the operator we took custody from left due (DEP-20: the
            // acquisition's own QuorumBegin has no vault to settle them from).
            let inherited = || {
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers.get(&snap.ledger_id).is_some_and(|arc| {
                    super::acquire_rotation::inherited_exits_due(
                        &arc.read().unwrap().state,
                        current_block,
                    )
                })
            };
            if current_block.saturating_add(threshold_blocks) < snap.quorum_expiry && !inherited() {
                continue;
            }
            // Nobody to rotate to: no seated and no staged member (signet ref6's red-team
            // ledgers asked every minute, each answered "No quorum members to rotate to").
            if snap.active_members.is_empty() && snap.pending_members.is_empty() {
                tracing::debug!(
                    "auto_quorum_refresh: ledger {}... has no quorum members; nothing to rotate to",
                    deposits_core::short(&snap.ledger_id, 16)
                );
                continue;
            }
            // A rotation that keeps failing for the same reason is retried on a backoff.
            if self.rotation_backing_off(&snap.ledger_id) {
                continue;
            }
            // Idempotency: don't double-launch per-ledger work. Same set
            // used by the rotation-in-flight guard further down.
            {
                let mut in_flight = self.rotating_ledgers.lock().unwrap();
                if in_flight.contains(&snap.ledger_id) {
                    tracing::debug!(
                        "auto_quorum_refresh: ledger {}... per-cycle work already in flight; skipping",
                        deposits_core::short(&snap.ledger_id, 16)
                    );
                    continue;
                }
                in_flight.insert(snap.ledger_id.clone());
            }
            // Detach the per-ledger work as a background task. The
            // refresh loop's per-member consent calls can each take 10s
            // (the consent timeout); with the periodic-task budget also
            // at 10s, doing this inline busts the budget the first time
            // a member doesn't respond. Spawning per-ledger lets the
            // budget bound only the snapshot phase, while the actual
            // refresh / candidate-queue / rotation runs as long as it
            // needs.
            let node = Arc::clone(self);
            tokio::spawn(async move {
                node.run_quorum_refresh_for(snap, current_block, threshold_blocks)
                    .await;
            });
        }
    }

    /// The per-ledger refresh + candidate-queue + rotation work, lifted
    /// out of the periodic loop and run as a detached task. See
    /// `auto_quorum_refresh` for the dispatch site.
    pub(crate) async fn run_quorum_refresh_for(
        self: Arc<Self>,
        snap: LedgerRefreshSnapshot,
        _periodic_current_block: u32,
        threshold_blocks: u32,
    ) {
        // Always remove from the in-flight set on exit, regardless of
        // success / failure / panic. Constructing a guard lets us do
        // that without sprinkling cleanup at every early return.
        let _guard = InFlightGuard {
            set: Arc::clone(&self.rotating_ledgers),
            id: snap.ledger_id.clone(),
        };
        // Re-read chain tip INSIDE the spawned task. The periodic-loop
        // snapshot is taken once per ~10s tick, but spawned tasks here
        // can run for minutes (consent timeouts × non-fresh members ×
        // candidate-queue attempts). By the time the work runs, the
        // chain has typically advanced past whatever the periodic
        // captured — and the `post_expiry` gate would otherwise read
        // stale, skipping the candidate-queue path. Read fresh.
        let current_block = match self.wallet.get_block_height() {
            Ok(h) => h,
            Err(_) => return,
        };
        // DEP-03 §Rotation ordering: the latest QuorumBegin recorded a rotation none of whose
        // rungs was ever broadcast. Its vault is the one to spend, by completing THAT rotation
        // (the rotation pass signs and broadcasts its rungs); a new one would be built over a
        // ladder that does not exist, and refreshing consents for it only commits a consent
        // update per member per cycle on a ledger that cannot rotate (signet D, past its expiry
        // since 17628: op=43 every ~20 h). After it executes, the ordinary path (post-expiry
        // self-rescue included) applies.
        if let crate::node::rung_recovery::RecordedRotation::Unexecuted(qb) =
            self.recorded_rotation(&snap.ledger_id)
        {
            tracing::info!(
                "auto_quorum_refresh: ledger {}... the rotation its QuorumBegin at seq {} recorded \
                 was never executed; completing it before any new rotation",
                deposits_core::short(&snap.ledger_id, 16),
                qb.sequence_number
            );
            self.complete_answered_rotation(&snap.ledger_id).await;
            return;
        }
        {
            // Past expiry: behaviour depends on the ledger's ruleset.
            //
            // Legacy: cosigners refuse every op past quorum_expiry
            // (`post_expiry_cosign_refused`), so a refresh attempt
            // 0/N-times-out every periodic cycle. Bail quietly.
            //
            // Every registered ruleset: DEP-05 §Lifecycle
            // cascade applies. The cosign coordinator picks the right
            // tier threshold (majority at Tier-0 post-expiry, degraded
            // at higher tiers), the wallet picks the right on-chain
            // spend tier, and the cosigner-side gate honours
            // establishment ops past expiry. Drive the self-rescue
            // autonomously without waiting for `quorum repair`. Opt
            // out with `DEPOSITS_DISABLE_AUTO_SELF_RESCUE=1`.
            let cascade_active = deposits_core::ruleset::lookup(&snap.ruleset_name).is_some();
            let post_expiry = current_block > snap.quorum_expiry;
            let auto_self_rescue_disabled = std::env::var("DEPOSITS_DISABLE_AUTO_SELF_RESCUE")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if post_expiry && (!cascade_active || auto_self_rescue_disabled) {
                tracing::debug!(
                    "auto_quorum_refresh: ledger {}... past quorum_expiry={} \
                     (current {}), skipping (cascade_active={}, disabled={}) — \
                     use `quorum repair` to invoke the cascade explicitly",
                    deposits_core::short(&snap.ledger_id, 16),
                    snap.quorum_expiry,
                    current_block,
                    cascade_active,
                    auto_self_rescue_disabled,
                );
                return;
            }
            tracing::info!(
                "auto_quorum_refresh: ledger {}... quorum_expiry={} \
                 within {}-block threshold of current {}, refreshing",
                deposits_core::short(&snap.ledger_id, 16),
                snap.quorum_expiry,
                threshold_blocks,
                current_block
            );

            // New membership_until: pick a value comfortably past the
            // next refresh window. Default extension = 4 × threshold so
            // the next auto-refresh will trigger at ~25% of the
            // membership lifetime remaining.
            let extension_blocks = threshold_blocks.saturating_mul(4).max(1000);
            let new_membership_until = current_block.saturating_add(extension_blocks);
            let staleness_floor = current_block.saturating_add(threshold_blocks);

            let mut all_fresh = true;
            for m in &snap.active_members {
                let pending_match = snap.pending_members.iter().find(|p| p.pubkey == m.pubkey);
                let fresh = pending_match
                    .and_then(|p| p.membership_until)
                    .map(|until| until >= staleness_floor)
                    .unwrap_or(false);
                if fresh {
                    continue;
                }
                all_fresh = false;

                let prefix = deposits_core::short(&m.pubkey.to_string(), 16).to_string();
                tracing::info!(
                    "auto_quorum_refresh: requesting refresh from member {}...",
                    prefix
                );

                let mut params = serde_json::json!({
                    "member_pubkey": m.pubkey.to_string(),
                    "member_ledger_id": m.ledger_id.clone(),
                    "membership_until": new_membership_until,
                });
                if let Some(v) = m.min_fee_bps {
                    params["min_fee_bps"] = (v as u64).into();
                }
                if let Some(v) = m.min_fee_fixed {
                    params["min_fee_fixed"] = serde_json::Value::from(v);
                }
                if let Some(v) = m.max_fee_period {
                    params["max_fee_period"] = serde_json::Value::from(v);
                }

                let req = crate::nostr::LedgerRequest {
                    action: "quorum_add".into(),
                    ledger_id: snap.ledger_id.clone(),
                    params,
                    event_id: String::new(),
                    sender: String::new(),
                    timestamp: 0,
                    gift_wrap_sender: None,
                    subkey_account: None,
                    subkey_attestation: None,
                    addressee: None,
                };
                let (success, _, error) = self.process_quorum_add_request(&req).await;
                if success {
                    tracing::info!("auto_quorum_refresh: member {}... refreshed", prefix);
                    continue;
                }
                tracing::warn!(
                    "auto_quorum_refresh: member {}... not yet refreshed: {}",
                    prefix,
                    error.unwrap_or_default()
                );

                // Post-expiry self-rescue with a candidate queue: when
                // an existing member won't refresh, pop the next pre-
                // curated candidate and try to enlist them. The same
                // process_quorum_add_request flow runs the consent
                // dance with the candidate. On success they're staged
                // and the dead member gets removed; on failure the
                // candidate is dropped (they had their shot) and the
                // next periodic cycle tries the next one. Up to
                // `MAX_CANDIDATE_ATTEMPTS_PER_CYCLE` tried per
                // unresponsive member to bound the per-cycle cost.
                if !(post_expiry && cascade_active) {
                    continue;
                }
                const MAX_CANDIDATE_ATTEMPTS_PER_CYCLE: usize = 3;
                let mut queue = crate::candidate_queue::CandidateQueue::load(&self.data_dir);
                let mut attempts = 0usize;
                while attempts < MAX_CANDIDATE_ATTEMPTS_PER_CYCLE {
                    let Some(candidate) = queue.pop_front(&self.data_dir) else {
                        tracing::info!(
                            "auto_quorum_refresh: candidate queue empty — no \
                             replacement for unresponsive member {}",
                            prefix
                        );
                        break;
                    };
                    attempts += 1;
                    // WARN — notable enough that operators with
                    // RUST_LOG=warn should see the swap attempt.
                    tracing::warn!(
                        "auto_quorum_refresh: trying candidate {}... as replacement \
                         for {} (attempt {}/{})",
                        deposits_core::short(&candidate.pubkey, 16),
                        prefix,
                        attempts,
                        MAX_CANDIDATE_ATTEMPTS_PER_CYCLE
                    );
                    let candidate_req = crate::nostr::LedgerRequest {
                        action: "quorum_add".into(),
                        ledger_id: snap.ledger_id.clone(),
                        params: serde_json::json!({
                            "member_pubkey": candidate.pubkey,
                            "member_ledger_id": candidate.member_ledger_id,
                            "membership_until": new_membership_until,
                        }),
                        event_id: String::new(),
                        sender: String::new(),
                        timestamp: 0,
                        gift_wrap_sender: None,
                        subkey_account: None,
                        subkey_attestation: None,
                        addressee: None,
                    };
                    let (cs, _, cerr) = self.process_quorum_add_request(&candidate_req).await;
                    if cs {
                        tracing::info!(
                            "auto_quorum_refresh: candidate consented; removing \
                             unresponsive member {} and staging replacement",
                            prefix
                        );
                        // Remove the dead member from the active set so the
                        // upcoming QuorumBegin's voter_set is just the
                        // refreshed staged list.
                        let removed = self.unstage(&snap.ledger_id, &m.pubkey).await;
                        if let Err(e) = removed {
                            tracing::warn!(
                                "auto_quorum_refresh: failed to remove {} \
                                 after staging candidate: {}",
                                prefix,
                                e
                            );
                        }
                        break;
                    } else {
                        tracing::warn!(
                            "auto_quorum_refresh: candidate {}... didn't consent: {} \
                             — dropping from queue, trying next",
                            deposits_core::short(&candidate.pubkey, 16),
                            cerr.unwrap_or_default()
                        );
                    }
                }
            }

            // After the per-member loop, re-read pending_members and
            // re-check freshness. Only rotate if every active member
            // is now fresh (the `all_fresh` flag was a best-guess
            // before the RPCs ran; refresh the snapshot to be certain).
            let still_all_fresh = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                let arc = match ledgers.get(&snap.ledger_id) {
                    Some(a) => a,
                    None => return,
                };
                let l = arc.read().unwrap();
                l.state.quorum_members.iter().all(|m| {
                    l.state
                        .next_quorum_members
                        .iter()
                        .find(|p| p.pubkey == m.pubkey)
                        .and_then(|p| p.membership_until)
                        .map(|until| until >= staleness_floor)
                        .unwrap_or(false)
                })
            };
            let _ = all_fresh;

            // DEP-11 §Rotating without a silent member (ruled 2026-11-10: "permissionless means
            // letting people gfy"): from `drop_margin` blocks before expiry the operator stops
            // waiting on members whose consent has not arrived. It seats the staged (consenting)
            // set, trimmed to the largest valid size, and never lets one silent member expire the
            // whole quorum (signet soak, 2026-11-07: every rotation of A waited on cld2 for five
            // hours, and A's quorum expired).
            let drop_margin = (threshold_blocks / 2).max(72);
            let dropping =
                !post_expiry && current_block.saturating_add(drop_margin) >= snap.quorum_expiry;
            if !still_all_fresh && dropping {
                match self.trim_staged_to_valid_size(&snap, current_block).await {
                    Ok(q) => tracing::warn!(
                        "auto_quorum_refresh: ledger {}... within {} blocks of expiry: \
                         rotating with the {} members that consented, dropping the silent ones",
                        deposits_core::short(&snap.ledger_id, 16),
                        drop_margin,
                        q
                    ),
                    Err(e) => {
                        tracing::warn!(
                            "auto_quorum_refresh: ledger {}... cannot rotate without the silent \
                             members: {}",
                            deposits_core::short(&snap.ledger_id, 16),
                            e
                        );
                        return;
                    }
                }
            } else if !still_all_fresh {
                if post_expiry && cascade_active {
                    // Post-expiry self-rescue: skip the all-fresh gate.
                    // Some members may be unreachable (the very reason
                    // we're rescuing). The cosign coordinator picks
                    // the tier threshold based on chain tip and
                    // collects whatever sigs are available; whoever
                    // doesn't respond is dropped from the new quorum.
                    tracing::info!(
                        "auto_quorum_refresh: ledger {}... post-expiry self-\
                         rescue — proceeding without all-fresh gate (some \
                         members may be unreachable)",
                        deposits_core::short(&snap.ledger_id, 16)
                    );
                } else {
                    tracing::info!(
                        "auto_quorum_refresh: ledger {}... not all members fresh; \
                         will retry next cycle",
                        deposits_core::short(&snap.ledger_id, 16)
                    );
                    return;
                }
            }

            // Already inside a per-ledger spawned task (guarded by the
            // in_flight set entered at dispatch time). Just call the
            // rotation handler directly — InFlightGuard releases the
            // slot when this function returns.
            tracing::info!(
                "auto_quorum_refresh: ledger {}... rotating",
                deposits_core::short(&snap.ledger_id, 16)
            );

            let begin_req = crate::nostr::LedgerRequest {
                action: "quorum_begin".into(),
                ledger_id: snap.ledger_id.clone(),
                params: serde_json::json!({}),
                event_id: String::new(),
                sender: String::new(),
                timestamp: 0,
                gift_wrap_sender: None,
                subkey_account: None,
                subkey_attestation: None,
                addressee: None,
            };
            let (success, _, error) = self.process_quorum_begin_request(&begin_req).await;
            if success {
                self.note_rotation_attempt(&snap.ledger_id, true);
                tracing::info!(
                    "auto_quorum_refresh: ledger {}... rotated",
                    deposits_core::short(&snap.ledger_id, 16)
                );
            } else {
                let n = self.note_rotation_attempt(&snap.ledger_id, false);
                tracing::warn!(
                    "auto_quorum_refresh: ledger {}... rotate failed ({} in a row, backing off {}s): {}",
                    deposits_core::short(&snap.ledger_id, 16),
                    n,
                    crate::node::rung_recovery::rotation_backoff_delay(n.saturating_sub(1))
                        .as_secs(),
                    error.unwrap_or_default()
                );
            }
        }
    }

    /// DEP-11 §Rotating without a silent member: trim the staged (consenting) set to the largest
    /// valid quorum size (3, 5 or 7), keeping the members seated now first, then candidates in
    /// the order they consented; the rest are unstaged with `QuorumRemoveMember`. Returns the size
    /// to be seated, or an error with fewer than three consents (no quorum; the ledger runs into
    /// the expiry cascade).
    pub(crate) async fn trim_staged_to_valid_size(
        &self,
        snap: &LedgerRefreshSnapshot,
        current_block: u32,
    ) -> Result<usize, String> {
        // Only a live consent counts: one staged in an earlier, failed pass keeps its old
        // `membership_until`, which would bound the new quorum's expiry and make the
        // QuorumBegin born expired. A consent counts when it runs 72 blocks past the tip.
        let (staged, fresh): (
            Vec<bitcoin::secp256k1::PublicKey>,
            Vec<bitcoin::secp256k1::PublicKey>,
        ) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let arc = ledgers
                .get(&snap.ledger_id)
                .ok_or_else(|| "ledger gone".to_string())?;
            let l = arc.read().unwrap();
            let staged = l
                .state
                .next_quorum_members
                .iter()
                .map(|m| m.pubkey)
                .collect();
            let fresh = l
                .state
                .next_quorum_members
                .iter()
                .filter(|m| {
                    m.membership_until
                        .map(|u| u > current_block.saturating_add(72))
                        .unwrap_or(true)
                })
                .map(|m| m.pubkey)
                .collect();
            (staged, fresh)
        };
        let keep = deposits_core::rotation_seat::seat_consenting(
            &snap
                .active_members
                .iter()
                .map(|m| m.pubkey)
                .collect::<Vec<_>>(),
            &fresh,
        )
        .ok_or_else(|| {
            format!(
                "only {} members hold a live consent (a quorum needs 3)",
                fresh.len()
            )
        })?;
        for pk in staged.iter().filter(|p| !keep.contains(p)) {
            self.unstage(&snap.ledger_id, pk)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(keep.len())
    }

    /// Operator-side liquidity-drip ticker.
    ///
    /// Loads `<data_dir>/operator_drips.json`, iterates each active
    /// plan, and advances each one's state machine by at most one
    /// step per cycle:
    ///
    ///   1. If the plan has no `buffer_index` yet → open a buffer
    ///      deposit via `internal_buffer_open` (auto-allocated from
    ///      the shared `buffer_indices.json` registry) and persist
    ///      the index back to the plan.
    ///   2. Else if the buffer has zero balance and this plan has
    ///      never ticked → fill it via `internal_buffer_fill` for
    ///      `target_deposit_sats * 1000` msats.
    ///   3. Else if the interval has elapsed → drain `decrement_sats`
    ///      via `internal_buffer_drain`. Frees that much operator
    ///      reserve capacity back to the pool.
    ///
    /// One step per plan per cycle keeps the periodic budget bounded.
    /// Disable via `.pause_auto_drip_self_liquidity` marker.
    pub async fn auto_drip_self_liquidity(self: &Arc<Self>) {
        if self
            .data_dir
            .join(".pause_auto_drip_self_liquidity")
            .exists()
        {
            tracing::debug!(".pause_auto_drip_self_liquidity marker present — skipping cycle");
            return;
        }
        let mut registry = match crate::operator_drips::DripRegistry::load(&self.data_dir) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("auto_drip_self_liquidity: load registry failed: {}", e);
                return;
            }
        };
        if registry.plans.is_empty() {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut dirty = false;
        for plan in registry.plans.iter_mut() {
            if plan.paused {
                continue;
            }

            // ── Step 1: open + fund the buffer atomically if we haven't yet ──
            // One Batch([DepositOpen, InvoiceCredit]) — see
            // internal_buffer_open_and_fund. The previous split (open one
            // cycle, fund the next, as two separate cosign rounds) raced quorum
            // replication and stranded the drip at DepositNotFound.
            if plan.buffer_index.is_none() {
                let target_msats = plan.target_deposit_sats.saturating_mul(1_000);
                match self
                    .internal_buffer_open_and_fund(Some(plan.ledger_id.clone()), target_msats)
                    .await
                {
                    Ok(out) => {
                        plan.buffer_index = Some(out.index);
                        dirty = true;
                        tracing::info!(
                            "auto_drip_self_liquidity: opened+funded buffer #{} ({} sats) \
                             for plan '{}' on ledger {}…",
                            out.index,
                            plan.target_deposit_sats,
                            plan.alias,
                            deposits_core::short(&plan.ledger_id, 16),
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            "auto_drip_self_liquidity: open+fund failed for plan '{}': {}",
                            plan.alias,
                            e,
                        );
                    }
                }
                continue;
            }

            let buffer_index = plan.buffer_index.unwrap();

            // ── Step 2: drip drain on interval ──
            if !plan.is_due(now) {
                continue;
            }
            let current_balance_msats = self
                .internal_buffer_balance_msats(buffer_index)
                .unwrap_or(0);
            let decrement_msats = plan.decrement_sats.saturating_mul(1_000);
            if current_balance_msats < decrement_msats {
                tracing::info!(
                    "auto_drip_self_liquidity: plan '{}' underfunded ({} < {} msats); \
                     stopping ticks",
                    plan.alias,
                    current_balance_msats,
                    decrement_msats,
                );
                continue;
            }
            match self
                .internal_buffer_drain(buffer_index, decrement_msats)
                .await
            {
                Ok(new_balance) => {
                    use bitcoin::secp256k1::rand::rngs::OsRng;
                    use bitcoin::secp256k1::rand::RngCore;
                    plan.last_tick_unix = now;
                    plan.ticks_completed += 1;
                    plan.next_tick_unix = plan.next_tick_at(now, OsRng.next_u64());
                    dirty = true;
                    tracing::info!(
                        "auto_drip_self_liquidity: drained {} sats from plan '{}' \
                         (tick {}, balance now {} msats, next in {}s)",
                        plan.decrement_sats,
                        plan.alias,
                        plan.ticks_completed,
                        new_balance,
                        plan.next_tick_unix.saturating_sub(now),
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "auto_drip_self_liquidity: drain failed for plan '{}': {}",
                        plan.alias,
                        e,
                    );
                }
            }
        }

        if dirty {
            if let Err(e) = registry.save(&self.data_dir) {
                tracing::warn!("auto_drip_self_liquidity: persist registry failed: {}", e);
            }
        }
    }
}

/// Snapshot of one ledger's quorum state, captured by the periodic
/// task before dispatching the per-ledger work into a spawned task.
pub(crate) struct LedgerRefreshSnapshot {
    pub ledger_id: String,
    pub quorum_expiry: u32,
    pub active_members: Vec<deposits_core::types::QuorumMember>,
    pub pending_members: Vec<deposits_core::types::QuorumMember>,
    pub ruleset_name: String,
}

/// RAII helper: removes the ledger_id from the in-flight set on drop,
/// regardless of how the per-ledger task exits.
pub(crate) struct InFlightGuard {
    pub(crate) set: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    pub(crate) id: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.set.lock().unwrap().remove(&self.id);
    }
}

#[cfg(test)]
mod ln_payments_cache_tests {
    use super::{cached_list_payments_in, PaymentsCell};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    // The whole point of the cache: auto_credit + auto_complete poll every few
    // seconds, but the backend is hit at most once per TTL — not re-dumping the
    // full payment history on every tick.
    #[test]
    fn refreshes_only_after_ttl_elapses() {
        let cell: PaymentsCell = std::sync::Mutex::new(None);
        let calls = AtomicUsize::new(0);
        let ttl = Duration::from_millis(60);

        // First call fetches; a second within the TTL is served from cache.
        cached_list_payments_in(&cell, ttl, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![])
        })
        .unwrap();
        cached_list_payments_in(&cell, ttl, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![])
        })
        .unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "second call within TTL must not hit the backend"
        );

        // After the TTL, the next call refreshes.
        std::thread::sleep(Duration::from_millis(75));
        cached_list_payments_in(&cell, ttl, || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![])
        })
        .unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "call after TTL must refresh from the backend"
        );
    }
}

/// The offer watch's place in the chain, kept in `wallet/offer_watch.json`.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct OfferWatch {
    /// The last height whose block the watch has read.
    pub scanned: Option<u32>,
    /// The blocks it read, newest first: height and hash.
    pub hashes: Vec<(u32, String)>,
    /// Payments read from a block and not credited yet.
    #[serde(default)]
    pub owed: Vec<OwedPayment>,
    /// The tip `owed` was last tried at.
    #[serde(default)]
    pub tried_at: Option<u32>,
}

impl OfferWatch {
    /// How many scanned blocks' hashes are kept, to find where a reorganisation left the scan.
    pub(crate) const KEPT_HASHES: usize = 288;

    /// Drop every scanned block the chain no longer has, and every payment read from one, so
    /// the next read starts from the fork. With no block left the scan starts over from the
    /// offers' own heights.
    fn rewind(&mut self, chain: &dyn crate::chain_backend::ChainBackend) -> Result<(), Error> {
        while let Some((h, hash)) = self.hashes.first() {
            if chain.get_block_hash(*h)?.to_string() == *hash {
                break;
            }
            self.hashes.remove(0);
        }
        self.scanned = self.hashes.first().map(|(h, _)| *h);
        let scanned = self.scanned;
        self.owed.retain(|p| scanned.is_some_and(|s| p.height <= s));
        Ok(())
    }
}

/// A payment to an offer's address that the watch read from the block at `height`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct OwedPayment {
    pub offer_id: String,
    pub txid: String,
    pub vout: u32,
    pub sats: u64,
    pub height: u32,
}

impl OwedPayment {
    fn new(
        offer: &deposits_core::types::DepositOffer,
        outpoint: bitcoin::OutPoint,
        sats: u64,
        height: u32,
    ) -> Self {
        OwedPayment {
            offer_id: hex::encode(offer.offer_id),
            txid: outpoint.txid.to_string(),
            vout: outpoint.vout,
            sats,
            height,
        }
    }

    /// The offer and the output this names, if we still hold the offer.
    fn resolve(
        &self,
        node: &Node,
    ) -> Option<(deposits_core::types::DepositOffer, bitcoin::OutPoint)> {
        let id: [u8; 32] = hex::decode(&self.offer_id).ok()?.try_into().ok()?;
        let (offer, _) = node.get_deposit_offer(&id)?;
        Some((
            offer,
            bitcoin::OutPoint::new(self.txid.parse().ok()?, self.vout),
        ))
    }
}

/// Held while one pass of a node's offer watch runs.
struct OfferWatchPass(std::path::PathBuf);

impl OfferWatchPass {
    fn running() -> &'static std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>> {
        static RUNNING: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
        > = std::sync::OnceLock::new();
        RUNNING.get_or_init(Default::default)
    }
    fn begin(data_dir: &std::path::Path) -> Option<Self> {
        Self::running()
            .lock()
            .unwrap()
            .insert(data_dir.to_path_buf())
            .then(|| OfferWatchPass(data_dir.to_path_buf()))
    }
}

impl Drop for OfferWatchPass {
    fn drop(&mut self) {
        Self::running().lock().unwrap().remove(&self.0);
    }
}
