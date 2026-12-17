//! Paying an on-chain withdrawal once (DEP-10 §Withdrawal).
//!
//! The payment leaves our control when it is broadcast, and what comes after it can fail: the quorum
//! does not cosign the `OnchainFulfill`, the periodic task is cut off, the node stops. So the signed
//! transaction is on disk before it is broadcast, and from then on that transaction is the only one ever
//! broadcast for the withdrawal. Until 2026-12-17 only the fulfilment was recorded, and each pass that
//! found it missing paid again.
//!
//! `withdrawals.json` is the truth and [`Node::withdrawals`] a copy: the daemon and the `withdraw`
//! commands run side by side on one data directory.

use super::*;
use deposits_core::types::{OnChainWithdrawal, OnChainWithdrawalStatus, WithdrawalCompleteResult};
use std::collections::HashMap;

type Withdrawals = HashMap<[u8; 32], (OnChainWithdrawal, OnChainWithdrawalStatus)>;

/// Confirmations after which a payment is no longer watched.
const SETTLED_CONFIRMATIONS: u32 = 6;

/// An exclusive lock on a file, held until it is dropped, against other processes and against other
/// holders in this one.
struct FileLock(#[allow(dead_code)] std::fs::File);

impl FileLock {
    fn take(path: &std::path::Path, wait: bool) -> Result<Self, Error> {
        use std::os::unix::io::AsRawFd;
        let no = |e: std::io::Error| Error::Wallet(format!("{}: {e}", path.display()));
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(no)?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)
            .map_err(no)?;
        let how = libc::LOCK_EX | if wait { 0 } else { libc::LOCK_NB };
        loop {
            // SAFETY: `file` is open for as long as the call lasts.
            if unsafe { libc::flock(file.as_raw_fd(), how) } == 0 {
                return Ok(Self(file));
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(no(e));
            }
        }
    }
}

impl Node {
    fn wallet_file(&self, name: &str) -> PathBuf {
        self.data_dir.join("wallet").join(name)
    }

    /// Change the withdrawals on disk, and our copy with them. Returns once the change is durable;
    /// nothing has changed when `change` refuses.
    pub(crate) fn update_withdrawals<T>(
        &self,
        change: impl FnOnce(&mut Withdrawals) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let _lock = FileLock::take(&self.wallet_file("withdrawals.lock"), true)?;
        let mut all = Self::load_withdrawals(&self.data_dir)?;
        let out = change(&mut all)?;
        let list: Vec<_> = all.values().collect();
        let text = serde_json::to_string_pretty(&list)
            .map_err(|e| Error::Wallet(format!("Failed to serialize withdrawals: {e}")))?;
        crate::write_durably(&self.wallet_file("withdrawals.json"), text.as_bytes())
            .map_err(|e| Error::Wallet(format!("Failed to write withdrawals: {e}")))?;
        *self.withdrawals.lock().unwrap() = all;
        Ok(out)
    }

    fn set_withdrawal_status(
        &self,
        id: &[u8; 32],
        from: impl FnOnce(&OnChainWithdrawalStatus) -> bool,
        to: OnChainWithdrawalStatus,
    ) -> Result<(), Error> {
        self.update_withdrawals(|all| match all.get_mut(id) {
            Some((_, status)) if from(status) => {
                *status = to;
                Ok(())
            }
            Some((_, status)) => Err(Error::Protocol(format!(
                "withdrawal {}... is now {status:?}",
                hex::encode(&id[..8])
            ))),
            None => Err(Error::OfferNotFound),
        })
    }

    /// The operator's word that a withdrawal an older build left `Locked` was never paid.
    pub fn withdrawal_never_paid(&self, id: &[u8; 32]) -> Result<(), Error> {
        self.update_withdrawals(|all| match all.get_mut(id) {
            Some((_, OnChainWithdrawalStatus::Locked { unpaid, .. })) => {
                *unpaid = true;
                Ok(())
            }
            Some((_, status)) => Err(Error::Protocol(format!("it is {status:?}"))),
            None => Err(Error::OfferNotFound),
        })
    }

    /// Whether `ledger_id` still locks the funds of `w`: `false` once its fulfilment is recorded.
    fn withdrawal_pending(&self, ledger_id: &str, w: &OnChainWithdrawal) -> Result<bool, Error> {
        let ledger = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
        let ledger =
            ledger.ok_or_else(|| Error::Protocol(format!("Ledger not found: {ledger_id}")))?;
        let ledger = ledger.read().unwrap();
        match ledger.state.pending_withdrawals.get(&w.withdrawal_id) {
            None => Ok(false),
            Some(p)
                if p.deposit_id == w.deposit_id
                    && Some(p.amount) == w.amount_sats.checked_mul(1000)
                    && p.destination_address == w.destination_address =>
            {
                Ok(true)
            }
            Some(_) => Err(Error::Protocol(
                "the ledger locks another withdrawal under this id".to_string(),
            )),
        }
    }

    /// Hand `tx` to the network; one it already holds is no failure.
    fn broadcast_payment(&self, tx: &bitcoin::Transaction) -> Result<(), Error> {
        let Err(e) = self.wallet.broadcast(tx) else {
            return Ok(());
        };
        match self.wallet.chain_backend().get_tx(&tx.compute_txid()) {
            Ok(Some(_)) => Ok(()),
            _ => Err(e),
        }
    }

    /// Pay a locked withdrawal and record its fulfilment, or go on from where an earlier attempt stopped.
    pub async fn complete_withdrawal(
        &self,
        ledger_id: &str,
        withdrawal_id: &[u8; 32],
    ) -> Result<WithdrawalCompleteResult, Error> {
        use OnChainWithdrawalStatus as S;
        let _paying =
            FileLock::take(&self.wallet_file("withdrawals.paying"), false).map_err(|e| {
                Error::Protocol(format!("withdrawals are being paid by another pass: {e}"))
            })?;
        let height = self.wallet.get_block_height()?;
        let (withdrawal, status) = Self::load_withdrawals(&self.data_dir)?
            .remove(withdrawal_id)
            .ok_or(Error::OfferNotFound)?;
        let tx = match status {
            S::Locked { unpaid: false, .. } => {
                return Err(Error::Protocol(
                    "an older build locked this withdrawal and may have paid it already: look for a \
                     payment to its address, then run `withdraw complete --never-paid` if there is none"
                        .to_string(),
                ));
            }
            S::Locked { .. } => {
                if !self.withdrawal_pending(ledger_id, &withdrawal)? {
                    return Err(Error::Protocol(
                        "the ledger does not lock this withdrawal's funds".to_string(),
                    ));
                }
                let tx = self
                    .wallet
                    .sign_withdrawal(&*self.handler.signer, &withdrawal)?;
                let signed = S::Signed {
                    txid: tx.compute_txid().to_string(),
                    tx: bitcoin::consensus::encode::serialize_hex(&tx),
                    signed_at_block: height,
                };
                // on disk before anyone else sees it
                self.set_withdrawal_status(
                    withdrawal_id,
                    |s| matches!(s, S::Locked { unpaid: true, .. }),
                    signed,
                )?;
                tx
            }
            S::Signed { tx, .. } => payment_tx(&tx)?,
            other => {
                return Err(Error::Protocol(format!(
                    "Withdrawal not in Locked state: {other:?}"
                )));
            }
        };
        // its coins are taken, whether or not the network has it yet
        self.wallet.note_unconfirmed(&tx);
        self.broadcast_payment(&tx)?;

        let txid = tx.compute_txid().to_string();
        if self.withdrawal_pending(ledger_id, &withdrawal)? {
            let txid_bytes: [u8; 32] = hex::decode(&txid)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| Error::Protocol(format!("not a txid: {txid}")))?;
            let operation = deposits_core::messages::LedgerOperation::OnchainFulfill {
                deposit_id: withdrawal.deposit_id,
                withdrawal_id: *withdrawal_id,
                amount: withdrawal.amount_sats * 1000, // checked by `withdrawal_pending`
                txid: txid_bytes,
                destination_address: withdrawal.destination_address.clone(),
                commitment: None,
            };
            self.commit_operation(ledger_id, operation).await?;
        }
        self.set_withdrawal_status(
            withdrawal_id,
            |s| matches!(s, S::Signed { .. }),
            S::Broadcast {
                txid: txid.clone(),
                broadcast_at_block: height,
                tx: Some(bitcoin::consensus::encode::serialize_hex(&tx)),
            },
        )?;

        let final_balance_msats = self
            .get_deposit(ledger_id, withdrawal.deposit_id)
            .map_or(0, |d| d.balance);
        tracing::info!(
            "Completed withdrawal {}: txid={}, final balance={} msats",
            hex::encode(&withdrawal_id[..8]),
            txid,
            final_balance_msats
        );
        Ok(WithdrawalCompleteResult {
            withdrawal_id: *withdrawal_id,
            txid,
            amount_sats: withdrawal.amount_sats,
            fee_sats: withdrawal.fee_sats,
            final_balance_msats,
        })
    }

    /// Keep each recorded payment before the network until it has its confirmations: one that dropped
    /// out of the pool is broadcast again, the same one.
    pub(crate) fn follow_withdrawal_payments(&self) {
        use OnChainWithdrawalStatus as S;
        let Ok(tip) = self.wallet.get_block_height() else {
            return;
        };
        let paid: Vec<([u8; 32], String)> = {
            let all = self.withdrawals.lock().unwrap();
            all.iter()
                .filter_map(|(id, (_, status))| match status {
                    S::Broadcast { tx: Some(tx), .. } => Some((*id, tx.clone())),
                    _ => None,
                })
                .collect()
        };
        for (id, tx) in paid {
            let Ok(tx) = payment_tx(&tx) else { continue };
            let txid = tx.compute_txid();
            let chain = self.wallet.chain_backend();
            let done = match chain.get_tx_block_height(&txid) {
                Err(_) => continue,
                Ok(Some(at)) if tip + 1 >= at + SETTLED_CONFIRMATIONS => S::Completed {
                    txid: txid.to_string(),
                    confirmed_at_block: at,
                    confirmations: tip + 1 - at,
                },
                Ok(Some(_)) => continue,
                Ok(None) => {
                    if matches!(chain.get_tx(&txid), Ok(None)) {
                        match self.broadcast_payment(&tx) {
                            Ok(()) => tracing::info!("broadcast withdrawal payment {txid} again"),
                            Err(e) => tracing::warn!("withdrawal payment {txid} again: {e}"),
                        }
                    }
                    continue;
                }
            };
            if let Err(e) =
                self.set_withdrawal_status(&id, |s| matches!(s, S::Broadcast { .. }), done)
            {
                tracing::warn!("withdrawal payment {txid}: {e}");
            }
        }
    }
}

fn payment_tx(hex: &str) -> Result<bitcoin::Transaction, Error> {
    bitcoin::consensus::encode::deserialize_hex(hex).map_err(|e| {
        Error::Wallet(format!(
            "the withdrawal payment on file does not decode: {e}"
        ))
    })
}
