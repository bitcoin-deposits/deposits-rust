//! When an outbound Lightning payment's lock may be resolved (DEP-10 §Operator-direct pay).
//!
//! An `InvoiceLock` is released (`InvoiceFail`, the depositor refunded) only on a definitive
//! failure of that payment hash from the Lightning backend, and fulfilled only on its preimage.
//! A timeout of our own request, a transport error, a status we could not read, or a block
//! height says nothing about an HTLC that is out: a payee can hold one for as long as the
//! route's timelocks allow, and a refund meanwhile pays the depositor twice, once back on the
//! ledger and once over Lightning, at the operator's cost. (Found 2026-12: the handler refunded
//! on any `pay_invoice` error, its own 30 s HTTP timeout included, and the sweep refunded any
//! lock past `timeout_height`, in flight or not, or with the backend down.)
//!
//! The one release without a failure on record: the backend answers, has no record of the hash,
//! we never saw one, and the lock's `timeout_height` (the invoice's expiry plus a margin) has
//! passed. No backend begins paying an expired invoice, so nothing was sent and nothing can be.

use super::*;
use crate::lightning_backend::{PaymentInfo, PaymentStatus};

/// What the backend's records say of `hash_hex`: the entry that decides it, or `None` when it
/// has none. A backend may list several attempts for one hash (CLN lists every part): one
/// that succeeded decides it; else one still pending; only if every one failed is it failed.
pub(crate) fn decisive<'a>(payments: &'a [PaymentInfo], hash_hex: &str) -> Option<&'a PaymentInfo> {
    let of = |s: PaymentStatus| {
        payments
            .iter()
            .filter(|p| p.id.eq_ignore_ascii_case(hash_hex) && p.status == s)
            .max_by_key(|p| p.preimage_hex.is_some())
    };
    of(PaymentStatus::Succeeded)
        .or_else(|| of(PaymentStatus::Pending))
        .or_else(|| of(PaymentStatus::Failed))
}

/// The payment hashes a pay request is being handled for, per node (by data directory), from
/// before its lock is committed until its handler returns.
static PAYING: std::sync::Mutex<std::collections::BTreeSet<(std::path::PathBuf, [u8; 32])>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Held while a pay request for one payment hash is being handled ([`Node::begin_paying`]).
pub(crate) struct Paying(std::path::PathBuf, [u8; 32]);

impl Drop for Paying {
    fn drop(&mut self) {
        PAYING.lock().unwrap().remove(&(self.0.clone(), self.1));
    }
}

/// What we know of a payment hash beyond the backend's present answer.
const SEEN: &str = "seen";
/// A retry of a payment the backend listed as failed, whose dispatch ended in an error that
/// was not the backend's answer: its FAILED may be the old attempt's.
const RETRY: &str = "retry";
/// A lock for an invoice of our own, settled on the ledger: nothing was sent over Lightning,
/// and whatever the backend lists for the hash is the invoice, not a payment of ours.
const SELF: &str = "self";

impl Node {
    /// One payment per hash. A Lightning backend pays a hash once, so two locks for one hash
    /// are two debits for one payment: the second depositor pays for nothing (and the ledger
    /// keeps one open lock per payment id, so the first lock would be lost). `None` when a
    /// lock for this hash is open on any of our ledgers or a request for it is in hand.
    pub(crate) fn begin_paying(&self, payment_id: [u8; 32]) -> Option<Paying> {
        let key = (self.data_dir.clone(), payment_id);
        if !PAYING.lock().unwrap().insert(key.clone()) {
            return None;
        }
        let guard = Paying(key.0, key.1);
        let open = self.invoice_lock_holder(payment_id).is_some();
        (!open).then_some(guard)
    }

    /// The deposit with an open lock for `payment_id`, on any ledger we hold.
    pub(crate) fn invoice_lock_holder(&self, payment_id: [u8; 32]) -> Option<DepositId> {
        let ledgers: Vec<_> = (self.handler.ledgers.lock().unwrap().values())
            .cloned()
            .collect();
        ledgers.iter().find_map(|l| {
            let l = l.read().unwrap();
            let lock = l.state.open_invoice_locks.get(&payment_id)?;
            Some(lock.deposit_id)
        })
    }

    fn ln_marks_file(&self) -> std::path::PathBuf {
        self.data_dir.join("wallet").join("ln_payments_seen.json")
    }

    fn load_ln_marks(&self) -> std::collections::BTreeMap<String, String> {
        std::fs::read(self.ln_marks_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn store_ln_marks(&self, marks: &std::collections::BTreeMap<String, String>) {
        let file = self.ln_marks_file();
        let _ = std::fs::create_dir_all(file.parent().unwrap());
        let tmp = file.with_extension("tmp");
        if std::fs::write(&tmp, serde_json::to_vec(marks).unwrap())
            .and_then(|_| std::fs::rename(&tmp, &file))
            .is_err()
        {
            tracing::error!("could not record what was seen of outbound payments");
        }
    }

    /// Whether the backend ever held a record of this payment hash (or accepted its dispatch).
    /// Kept on disk: a backend that later forgets a payment (pruned records) must not make it
    /// look as if it was never sent.
    pub(crate) fn ln_seen(&self, hash_hex: &str) -> bool {
        self.load_ln_marks().contains_key(hash_hex)
    }

    /// The backend holds this payment as in flight or settled, or accepted its dispatch.
    pub(crate) fn mark_ln_seen(&self, hash_hex: &str) {
        let mut marks = self.load_ln_marks();
        if marks.get(hash_hex).map(String::as_str) != Some(SEEN) {
            marks.insert(hash_hex.to_string(), SEEN.to_string());
            self.store_ln_marks(&marks);
        }
    }

    /// A retry of a payment the backend lists as failed went out and we do not know whether
    /// the backend took it: until it shows otherwise, its FAILED may be the old attempt's.
    pub(crate) fn mark_ln_retry(&self, hash_hex: &str) {
        let mut marks = self.load_ln_marks();
        marks.insert(hash_hex.to_string(), RETRY.to_string());
        self.store_ln_marks(&marks);
    }

    /// Whether a FAILED the backend lists for this hash decides the lock on it now. Not while
    /// it may be an earlier attempt's ([`Self::mark_ln_retry`]) and the lock's timeout, which
    /// lies past the invoice's expiry, is still ahead: the backend may yet take up the retry.
    pub(crate) fn ln_failure_is_final(
        &self,
        hash_hex: &str,
        timeout: Option<u32>,
        tip: u32,
    ) -> bool {
        self.load_ln_marks().get(hash_hex).map(String::as_str) != Some(RETRY)
            || matches!(timeout, Some(t) if tip > 0 && tip >= t)
    }

    /// Note what the backend lists for a hash: in flight or settled is a record of this attempt.
    pub(crate) fn note_ln_status(&self, hash_hex: &str, status: &PaymentStatus) {
        if *status != PaymentStatus::Failed || !self.ln_seen(hash_hex) {
            self.mark_ln_seen(hash_hex);
        }
    }

    /// The lock about to be committed for this hash is for an invoice of our own.
    pub(crate) fn mark_ln_self(&self, hash_hex: &str) {
        let mut marks = self.load_ln_marks();
        marks.insert(hash_hex.to_string(), SELF.to_string());
        self.store_ln_marks(&marks);
    }

    pub(crate) fn ln_self(&self, hash_hex: &str) -> bool {
        self.load_ln_marks().get(hash_hex).map(String::as_str) == Some(SELF)
    }

    /// Whether a payment to our own invoice `payment_id` can be settled on `ledger_id` now:
    /// the invoice is for a deposit of that ledger and the backend holds its preimage. Asked
    /// before anything is locked, so that a lock for our own invoice is one we can settle. And
    /// `amount` is what it asks: anyone can make an invoice with its payment hash for 1 msat, and
    /// got its preimage for that while its payee was credited 1 msat (found 2026-12-17).
    pub(crate) fn self_pay_refusal(
        &self,
        ledger_id: &str,
        payment_id: [u8; 32],
        amount: u64,
    ) -> Option<String> {
        use bitcoin::hashes::{sha256, Hash};
        let pending = self
            .pending_invoices
            .lock()
            .unwrap()
            .get(&payment_id)
            .cloned()?;
        if pending.ledger_id != ledger_id {
            return Some("this invoice is for a deposit on another ledger of this operator; pay it from a deposit there, or over Lightning from elsewhere".to_string());
        }
        if pending.amount_msat != amount {
            return Some(format!(
                "this payment hash is the operator's own invoice for {} msat, not {amount}",
                pending.amount_msat
            ));
        }
        match crate::lightning_backend::from_env().own_invoice_preimage(&hex::encode(payment_id)) {
            Ok(Some(p)) if sha256::Hash::hash(&p).to_byte_array() == payment_id => None,
            Ok(_) => Some("this invoice is the operator's own and its Lightning node does not give out the preimage of an unpaid invoice: it cannot be settled between two deposits here".to_string()),
            Err(e) => Some(format!("Lightning node unavailable: {e}")),
        }
    }

    /// Release a lock whose payment was never sent.
    pub(crate) async fn release_unsent_lock(
        &self,
        ledger_id: &str,
        deposit_id: DepositId,
        payment_id: [u8; 32],
        why: &str,
    ) {
        let sequence = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            match ledgers.get(ledger_id) {
                Some(arc) => arc.read().unwrap().next_sequence(),
                None => return,
            }
        };
        let op = LedgerOperation::InvoiceFail {
            deposit_id,
            payment_id,
            sequence_number: sequence,
            commitment: None,
        };
        match self.commit_operation(ledger_id, op).await {
            Ok(_) => tracing::warn!(
                "lock {}… released: never sent ({why})",
                &hex::encode(payment_id)[..16]
            ),
            Err(e) => tracing::error!(
                "failed to release unsent lock {}…: {}",
                &hex::encode(payment_id)[..16],
                e
            ),
        }
    }

    /// Drop the marks of payments whose locks are closed.
    pub(crate) fn prune_ln_seen(&self, open: &std::collections::BTreeSet<String>) {
        let marks = self.load_ln_marks();
        let kept: std::collections::BTreeMap<String, String> = marks
            .iter()
            .filter(|(h, _)| {
                open.contains(*h)
                    || PAYING
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|(dir, id)| *dir == self.data_dir && hex::encode(id) == **h)
            })
            .map(|(h, m)| (h.clone(), m.clone()))
            .collect();
        if kept.len() != marks.len() {
            self.store_ln_marks(&kept);
        }
    }

    /// A payment between two deposits of this ledger: the invoice is one we issued
    /// (`pending_invoices`) and its payer locked for it here. Nothing goes over Lightning. One
    /// update, a `Batch` of the payer's `InvoiceFulfill` and the payee's `InvoiceCredit`, so
    /// that the payer is never debited without the payee being credited; the pending invoice is
    /// dropped only once that update is committed. The fulfil carries the invoice's real
    /// preimage, which the backend that made the invoice holds: without it nothing is
    /// committed, the lock and the invoice stay, and the sweep tries again.
    ///
    /// `Ok(Some(preimage))` when settled, `Ok(None)` when it cannot be yet.
    pub(crate) async fn settle_self_pay(
        &self,
        ledger_id: &str,
        payment_id: [u8; 32],
    ) -> Result<Option<[u8; 32]>, Error> {
        use bitcoin::hashes::{sha256, Hash};
        let Some(pending) = self
            .pending_invoices
            .lock()
            .unwrap()
            .get(&payment_id)
            .cloned()
        else {
            return Ok(None);
        };
        let lock = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let Some(arc) = ledgers.get(ledger_id) else {
                return Ok(None);
            };
            let ledger = arc.read().unwrap();
            match ledger.state.open_invoice_locks.get(&payment_id) {
                // (a lock from before `self_pay_refusal` looked at the amount stays until its timeout)
                Some(l) if l.amount == pending.amount_msat => l.clone(),
                _ => return Ok(None),
            }
        };
        let payment_hex = hex::encode(payment_id);
        let preimage = match crate::lightning_backend::from_env().own_invoice_preimage(&payment_hex)
        {
            Ok(Some(p)) if sha256::Hash::hash(&p).to_byte_array() == payment_id => p,
            Ok(_) => {
                tracing::warn!(
                    "self-pay {}: the backend has no preimage for our own invoice yet; nothing committed",
                    &payment_hex[..16]
                );
                return Ok(None);
            }
            Err(e) => {
                tracing::warn!(
                    "self-pay {}: preimage lookup failed ({}); nothing committed",
                    &payment_hex[..16],
                    e
                );
                return Ok(None);
            }
        };
        let batch = LedgerOperation::Batch(vec![
            LedgerOperation::InvoiceFulfill {
                deposit_id: lock.deposit_id,
                amount: lock.amount,
                payment_id,
                sequence_number: 0,
                witness: lock.witness.clone(),
                preimage,
                commitment: None,
            },
            LedgerOperation::InvoiceCredit {
                payment_hash: payment_id,
                deposit_id: pending.deposit_id,
                amount: lock.amount,
                invoice_id: pending.invoice.clone(),
                sequence_number: 0,
                wallet_authorization: None,
                commitment: None,
            },
        ]);
        self.commit_operation(ledger_id, batch).await?;
        self.pending_invoices.lock().unwrap().remove(&payment_id);
        self.save_pending_invoices();
        tracing::info!(
            "self-pay settled: {} msat from {} to {}",
            lock.amount,
            hex::encode(&lock.deposit_id[..4]),
            hex::encode(&pending.deposit_id[..4])
        );
        Ok(Some(preimage))
    }
}
