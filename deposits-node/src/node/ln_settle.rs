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

impl Node {
    fn ln_seen_file(&self) -> std::path::PathBuf {
        self.data_dir.join("wallet").join("ln_seen.json")
    }

    fn load_ln_seen(&self) -> std::collections::BTreeSet<String> {
        std::fs::read(self.ln_seen_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Whether the backend ever held a record of this payment hash (or accepted its dispatch).
    /// Kept on disk: a backend that later forgets a payment (pruned records) must not make it
    /// look as if it was never sent.
    pub(crate) fn ln_seen(&self, hash_hex: &str) -> bool {
        self.load_ln_seen().contains(hash_hex)
    }

    pub(crate) fn mark_ln_seen(&self, hash_hex: &str) {
        let mut seen = self.load_ln_seen();
        if seen.insert(hash_hex.to_string()) {
            let file = self.ln_seen_file();
            let _ = std::fs::create_dir_all(file.parent().unwrap());
            let tmp = file.with_extension("tmp");
            if std::fs::write(&tmp, serde_json::to_vec(&seen).unwrap())
                .and_then(|_| std::fs::rename(&tmp, &file))
                .is_err()
            {
                tracing::error!("could not record that payment {hash_hex} was seen at the backend");
            }
        }
    }

    /// Drop the marks of payments whose locks are closed.
    pub(crate) fn prune_ln_seen(&self, open: &std::collections::BTreeSet<String>) {
        let seen = self.load_ln_seen();
        let kept: std::collections::BTreeSet<String> =
            seen.iter().filter(|h| open.contains(*h)).cloned().collect();
        if kept.len() != seen.len() {
            let _ = std::fs::write(self.ln_seen_file(), serde_json::to_vec(&kept).unwrap());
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
                Some(l) => l.clone(),
                None => return Ok(None),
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
