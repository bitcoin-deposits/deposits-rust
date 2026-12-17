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

/// DEP-09 §Transfer ID, `confirmed-vault-v10`: the id a `TransferLock` or `OnchainLock` on
/// `ledger_id` must carry, `None` for any other operation: the tagged hash of its ledger-bound
/// preimage (DEP-17, version `0x02`) without the argument that carries the id. Vector:
/// `lock_ids.json`; cl-deposits' `lock-id`.
pub fn lock_id(ledger_id: &[u8; 32], op: &O) -> Option<[u8; 32]> {
    fn bytes(b: &[u8]) -> Vec<u8> {
        [&(b.len() as u32).to_be_bytes()[..], b].concat()
    }
    fn int(n: u64) -> Vec<u8> {
        [&[0][..], &u128::from(n).to_be_bytes()].concat()
    }
    let blob = |b: &[u8]| [&[3][..], &bytes(b)].concat();
    let symbol = |s: &str| [&[6][..], &bytes(s.as_bytes())].concat();
    // the arguments in the order of their names
    let (deposit, args, nonce, expiry) = match op {
        O::TransferLock {
            transfer_nonce,
            source_deposit_id,
            destination_deposit_id,
            amount,
            fee,
            completion_script,
            timeout_height,
            nonce,
            expiry,
            ..
        } => {
            let args = vec![
                ("amount", int(*amount)),
                ("completion_script", blob(completion_script.as_bytes())),
                ("destination_deposit_id", blob(destination_deposit_id)),
                ("fee", int(*fee)),
                ("kind", symbol("transfer")),
                ("timeout_height", int(u64::from(*timeout_height))),
                ("transfer_nonce", blob(transfer_nonce)),
            ];
            (source_deposit_id, args, nonce, expiry)
        }
        O::OnchainLock {
            deposit_id,
            amount,
            fee_sats,
            destination_address,
            nonce,
            expiry,
            ..
        } => {
            let args = vec![
                ("amount", int(*amount)),
                ("destination", blob(destination_address.as_bytes())),
                ("fee", int(*fee_sats)),
                ("kind", symbol("onchain")),
            ];
            (deposit_id, args, nonce, expiry)
        }
        _ => return None,
    };
    let mut p = vec![2];
    p.extend_from_slice(ledger_id);
    p.extend_from_slice(deposit);
    p.extend_from_slice(&[0; 16]);
    p.extend(bytes(b"spend"));
    p.extend((args.len() as u32).to_be_bytes());
    for (name, value) in args {
        p.extend(bytes(name.as_bytes()));
        p.extend(value);
    }
    p.extend(nonce.to_be_bytes());
    p.extend(expiry.to_be_bytes());
    let tag = sha256::Hash::hash(b"dep17/lock-id").to_byte_array();
    Some(sha256::Hash::hash(&[&tag[..], &tag, &p].concat()).to_byte_array())
}

/// Why the id of the lock `op` is not the hash of its terms.
pub fn lock_id_refusal(ledger_id: &[u8; 32], op: &O) -> Option<String> {
    let want = lock_id(ledger_id, op)?;
    let (kind, id, _) = pending_id_of(op)?;
    (id != want).then(|| {
        format!(
            "LockIdMismatch: {kind} {} is not the hash of the lock's terms, {}",
            hex::encode(id),
            hex::encode(want)
        )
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

    /// `confirmed-vault-v10`: the same is a fault for every judge; before it, for none.
    #[test]
    fn a_taken_id_does_not_conform_from_v10_on() {
        let authorizer = crate::types::AllowAll;
        for (ruleset, judged) in [("yield-evidence-v9", false), ("confirmed-vault-v10", true)] {
            for c in vector()["cases"].as_array().unwrap() {
                let mut pre = state_of(c);
                pre.active_ruleset_name = ruleset.into();
                let op = O::tlv_decode(&bytes(&c["operation"])).unwrap();
                if matches!(op, O::Batch(_)) {
                    continue; // its operations are judged one by one, each like these
                }
                let found = (pre.check_conformance(&op, Some(&pre), &authorizer, 1000).iter())
                    .map(|v| v.to_string())
                    .any(|v| v.contains("PendingIdTaken") || v.contains("LockIdMismatch"));
                // (the vector's ids are no hashes)
                let taken = (c["refusal"].as_str()).is_some_and(|r| r.starts_with("PendingIdTaken"))
                    || lock_id(&[0; 32], &op).is_some();
                assert_eq!(found, judged && taken, "{} under {ruleset}", c["name"]);
            }
        }
    }

    #[test]
    fn a_locks_id_is_the_hash_of_its_terms() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/lock_ids.json")).unwrap();
        let cases = v["cases"].as_array().unwrap();
        for c in cases {
            let op = O::tlv_decode(&bytes(&c["operation"])).unwrap();
            let ledger: [u8; 32] = bytes(&c["ledger_id"]).try_into().unwrap();
            let id = lock_id(&ledger, &op).map(hex::encode);
            assert_eq!(id.as_deref(), c["lock_id"].as_str(), "{}", c["name"]);
            let why = lock_id_refusal(&ledger, &op);
            assert_eq!(why.as_deref(), c["refusal"].as_str(), "{}", c["name"]);
        }
        assert_eq!(cases.len(), 12);
    }
}
