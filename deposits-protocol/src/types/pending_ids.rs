//! DEP-09 §Transfer ID, "One lock for an id". A pending lock is kept by the id its depositor chose,
//! and ids are public: a second lock of the same id took the first one's place, whoever signed it,
//! and what the first had locked stayed locked for good (found 2026-12-17). cl-deposits'
//! `pending-id-refusal` is the same; vector `pending_ids.json`.

use super::{DepositId, LedgerState};
use crate::messages::LedgerOperation as O;
use crate::tlv::TlvEncode;
use bitcoin::hashes::{sha256, Hash};
use std::collections::HashMap;

/// The pending entry `op` opens (with its deposit) or ends.
fn pending_id_of(op: &O) -> Option<(&'static str, [u8; 32], Option<DepositId>)> {
    Some(match op {
        O::TransferLock {
            transfer_id,
            source_deposit_id,
            ..
        } => ("transfer_id", *transfer_id, Some(*source_deposit_id)),
        O::TransferComplete { transfer_id, .. } | O::TransferFail { transfer_id, .. } => {
            ("transfer_id", *transfer_id, None)
        }
        O::InvoiceLock {
            payment_id,
            deposit_id,
            ..
        } => ("payment_id", *payment_id, Some(*deposit_id)),
        O::InvoiceFulfill { payment_id, .. } | O::InvoiceFail { payment_id, .. } => {
            ("payment_id", *payment_id, None)
        }
        O::OnchainLock {
            withdrawal_id,
            deposit_id,
            ..
        } => ("withdrawal_id", *withdrawal_id, Some(*deposit_id)),
        O::OnchainFulfill { withdrawal_id, .. } | O::OnchainFail { withdrawal_id, .. } => {
            ("withdrawal_id", *withdrawal_id, None)
        }
        O::ExitRequest { deposit_id, .. } => {
            let id = sha256::Hash::hash(&op.tlv_encode()).to_byte_array();
            ("exit_request_id", id, Some(*deposit_id))
        }
        O::ExitCancel {
            exit_request_id, ..
        } => ("exit_request_id", *exit_request_id, None),
        _ => return None,
    })
}

impl LedgerState {
    /// The deposit whose pending lock has `id`.
    fn pending_holder(&self, kind: &str, id: &[u8; 32]) -> Option<DepositId> {
        match kind {
            "transfer_id" => self.pending_transfers.get(id).map(|p| p.source_deposit_id),
            "payment_id" => self.open_invoice_locks.get(id).map(|p| p.deposit_id),
            "withdrawal_id" => self.pending_withdrawals.get(id).map(|p| p.deposit_id),
            _ => self.pending_exits.get(id).map(|p| p.deposit_id),
        }
    }

    /// Why a member does not cosign (and an operator does not build) `op`: it, or an operation of the
    /// `Batch` it is, locks under an id that another lock holds by then. Policy, never conformance.
    /// It names the deposit that does: a wallet that finds its own knows its earlier request went
    /// through. Nor may an `InvoiceLock` name a payment that `paid` (the deposit it was paid from)
    /// knows: a hash is paid once, and a second lock would be debited for the first one's payment.
    pub fn pending_id_refusal(
        &self,
        op: &O,
        paid: impl Fn(&[u8; 32]) -> Option<DepositId>,
    ) -> Option<String> {
        // what the operations before this one left: a deposit, or `None` for ended
        let mut seen: HashMap<(&'static str, [u8; 32]), Option<DepositId>> = HashMap::new();
        let mut paid_here: HashMap<[u8; 32], DepositId> = HashMap::new();
        for leaf in op.leaves() {
            if let O::InvoiceFulfill {
                payment_id,
                deposit_id,
                ..
            } = leaf
            {
                paid_here.insert(*payment_id, *deposit_id);
            }
            let Some((kind, id, opens)) = pending_id_of(leaf) else {
                continue;
            };
            if opens.is_some() {
                let holder = match seen.get(&(kind, id)) {
                    Some(left) => *left,
                    None => self.pending_holder(kind, &id),
                };
                if let Some(by) = holder {
                    return Some(format!(
                        "PendingIdTaken: {kind} {} is pending already, locked from deposit {}",
                        hex::encode(id),
                        hex::encode(by)
                    ));
                }
                if let O::InvoiceLock { payment_id, .. } = leaf {
                    let by = paid_here.get(payment_id).copied();
                    if let Some(by) = by.or_else(|| paid(payment_id)) {
                        return Some(format!(
                            "PaymentIdPaid: payment_id {} was paid already, from deposit {}",
                            hex::encode(payment_id),
                            hex::encode(by)
                        ));
                    }
                }
            }
            seen.insert((kind, id), opens);
        }
        None
    }
}

/// The hash of a completion script that is `sha256(H)` and nothing else.
pub fn script_hash(script: &str) -> Option<[u8; 32]> {
    let hex = script.strip_prefix("sha256(")?.strip_suffix(')')?;
    hex::decode(hex).ok()?.try_into().ok()
}

impl LedgerState {
    /// DEP-09 §"One lock for a hash": why a member does not cosign (and an operator does not build)
    /// `op`: its deposit has a lock to the same hash pending, or has paid for the preimage already
    /// (`bought`, with a transfer; `paid`, the deposit that paid that invoice). One preimage opens
    /// both locks. Policy, never conformance, and of one deposit only: were another's lock to
    /// count, a stranger could keep somebody from paying by locking to the hash first.
    pub fn repeated_hash_refusal(
        &self,
        op: &O,
        paid: impl Fn(&[u8; 32]) -> Option<DepositId>,
        bought: impl Fn(&DepositId, &[u8; 32]) -> bool,
    ) -> Option<String> {
        op.leaves().iter().find_map(|leaf| {
            let (by, hash) = match leaf {
                O::TransferLock {
                    source_deposit_id,
                    completion_script,
                    ..
                } => (source_deposit_id, script_hash(completion_script)?),
                O::InvoiceLock {
                    deposit_id,
                    payment_id,
                    ..
                } => (deposit_id, *payment_id),
                _ => return None,
            };
            let who = format!("HashLockedAgain: deposit {}", hex::encode(by));
            let mut transfers = self.pending_transfers.iter().filter(|(_, t)| {
                t.source_deposit_id == *by && script_hash(&t.completion_script) == Some(hash)
            });
            // (an invoice lock's is the one its hash names)
            let invoice = (self.open_invoice_locks.get(&hash))
                .filter(|l| l.deposit_id == *by)
                .map(|_| ("payment_id", hash));
            let pending = (transfers.next().map(|(id, _)| ("transfer_id", *id))).or(invoice);
            if let Some((kind, id)) = pending {
                return Some(format!(
                    "{who} has a lock to sha256 {} pending already, {kind} {}",
                    hex::encode(hash),
                    hex::encode(id)
                ));
            }
            (paid(&hash) == Some(*by) || bought(by, &hash)).then(|| {
                let hash = hex::encode(hash);
                format!("{who} has paid for the preimage of sha256 {hash} already")
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlv::TlvDecode;
    use crate::types::{OpenInvoiceLock, PendingExit, PendingTransfer, PendingWithdrawal};

    fn vector() -> serde_json::Value {
        serde_json::from_str(include_str!("../../tests/vectors/pending_ids.json")).unwrap()
    }

    fn bytes(j: &serde_json::Value) -> Vec<u8> {
        hex::decode(j.as_str().unwrap()).unwrap()
    }

    /// A ledger with the case's locks pending.
    fn state_of(c: &serde_json::Value) -> LedgerState {
        let key = bitcoin::secp256k1::Keypair::from_seckey_slice(&bitcoin::secp256k1::Secp256k1::new(), &[1; 32]);
        let mut s = LedgerState::new(key.unwrap().public_key(), "vault".into(), 0);
        for p in c["pending"].as_array().unwrap() {
            let id: [u8; 32] = bytes(&p["id"]).try_into().unwrap();
            let deposit_id: DepositId = bytes(&p["deposit"]).try_into().unwrap();
            match p["kind"].as_str().unwrap() {
                "transfer_id" => {
                    let t = PendingTransfer {
                        transfer_id: id,
                        nonce: id,
                        source_deposit_id: deposit_id,
                        destination_deposit_id: deposit_id,
                        amount: 1,
                        fee: 0,
                        completion_script: String::new(),
                        timeout_height: 1,
                    };
                    s.pending_transfers.insert(id, t);
                }
                "payment_id" => {
                    let l = OpenInvoiceLock {
                        deposit_id,
                        amount: 1,
                        lock_sequence: 1,
                        witness: Default::default(),
                        timeout_height: None,
                        fee: 0,
                    };
                    s.open_invoice_locks.insert(id, l);
                }
                "withdrawal_id" => {
                    let w = PendingWithdrawal {
                        deposit_id,
                        amount: 1,
                        fee_sats: 1,
                        destination_address: String::new(),
                    };
                    s.pending_withdrawals.insert(id, w);
                }
                _ => {
                    let e = PendingExit {
                        deposit_id,
                        amount: 1,
                        exit_address: Vec::new(),
                        expires_at: None,
                        block_height: 1,
                        seq: 1,
                    };
                    s.pending_exits.insert(id, e);
                }
            }
        }
        s
    }

    /// `hash_locks.json`: locks to one hash from one deposit.
    #[test]
    fn one_lock_for_a_hash_the_shared_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/hash_locks.json")).unwrap();
        let cases = v["cases"].as_array().unwrap();
        for c in cases {
            let mut s = state_of(c);
            for p in c["pending"].as_array().unwrap() {
                let id: [u8; 32] = bytes(&p["id"]).try_into().unwrap();
                if let Some(t) = s.pending_transfers.get_mut(&id) {
                    t.completion_script = p["script"].as_str().unwrap().into();
                }
            }
            let at = |list: &str, id: &[u8; 32]| -> Vec<DepositId> {
                let all = c[list].as_array().unwrap().iter();
                all.filter(|p| bytes(&p["id"]) == id)
                    .map(|p| bytes(&p["deposit"]).try_into().unwrap())
                    .collect()
            };
            let op = O::tlv_decode(&bytes(&c["operation"])).unwrap();
            let why = s.repeated_hash_refusal(
                &op,
                |h| at("paid", h).first().copied(),
                |d, h| at("bought", h).contains(d),
            );
            assert_eq!(why.as_deref(), c["refusal"].as_str(), "{}", c["name"]);
        }
        assert_eq!(cases.len(), 16);
    }

    #[test]
    fn the_shared_vector() {
        let mut n = 0;
        for c in vector()["cases"].as_array().unwrap() {
            let s = state_of(c);
            let op = O::tlv_decode(&bytes(&c["operation"])).unwrap();
            let paid = |id: &[u8; 32]| {
                let mut all = c["paid"].as_array().unwrap().iter();
                let p = all.find(|p| bytes(&p["id"]) == id)?;
                Some(bytes(&p["deposit"]).try_into().unwrap())
            };
            let said = s.pending_id_refusal(&op, paid);
            assert_eq!(said.as_deref(), c["refusal"].as_str(), "{}", c["name"]);
            n += 1;
        }
        assert_eq!(n, 21);
    }
}
