//! Whether an invoice has been paid, by the ledger's verified chain alone.
//!
//! A page that shows an invoice verifies the chain first, and follows it from that tip. A credit it
//! finds there was signed by the operator and cosigned as its quorum requires. Anybody can publish one
//! that was not, the payer first of all: he has the payment hash.

use deposits_core::chain::{follow, ledger_of_authentic};
use deposits_core::ledger::Ledger;
use deposits_core::messages::LedgerOperation;
use deposits_core::standing::{disputers, signed_twice};
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// A ledger's chain, followed.
pub struct Follow {
    ledger_id: String,
    /// The authentic updates read of it, by hash: a copy costs no second check of its signatures.
    read: HashMap<[u8; 32], SignedLedgerUpdate>,
    ledger: Option<Ledger>,
}

/// What an invoice asks for.
pub struct Invoice<'a> {
    pub deposit_id: &'a str,
    pub payment_hash: &'a str,
    pub amount_msats: u64,
    /// The tip when it was made. What is on the chain up to there did not pay it.
    pub after: u64,
}

impl Follow {
    pub fn new(ledger_id: &str) -> Self {
        Follow { ledger_id: ledger_id.to_string(), read: HashMap::new(), ledger: None }
    }

    /// [`Follow::add`] of base64-encoded TLV blobs, as a relay serves them.
    pub fn add_base64(&mut self, blobs: &[String]) {
        self.add(crate::decode(blobs).0)
    }

    /// Takes the authentic ones of `updates`. Checking signatures is the slow part: a page gives a few
    /// at a time.
    pub fn add(&mut self, updates: Vec<SignedLedgerUpdate>) {
        for u in updates {
            // Over the whole of it: the same update comes again with more cosignatures.
            let key: [u8; 32] = Sha256::digest(u.tlv_encode()).into();
            if hex::encode(u.ledger_id) == self.ledger_id
                && !self.read.contains_key(&key)
                && u.verify_authentic().is_ok()
            {
                self.read.insert(key, u);
            }
        }
    }

    /// The verified chain's tip, over everything added. `Err`: no chain, or one to take no word from.
    pub fn tip(&mut self) -> Result<u64, String> {
        let read: Vec<SignedLedgerUpdate> = self.read.values().cloned().collect();
        let ledger = match self.ledger.take() {
            Some(mut ledger) => {
                follow(&mut ledger, &read);
                ledger
            }
            None => ledger_of_authentic(&read, &self.ledger_id)?,
        };
        let ledger = self.ledger.insert(ledger);
        if let Some(seq) = signed_twice(ledger, &read) {
            return Err(format!("its operator signed two updates at seq {seq}"));
        }
        match disputers(ledger, &read).len() {
            0 => Ok(ledger.state.sequence),
            n => Err(format!("{n} of its members dispute it")),
        }
    }

    /// The sequence of the credit that paid `invoice`; `None`: none has, on the chain as verified.
    pub fn paid(&mut self, invoice: &Invoice) -> Result<Option<u64>, String> {
        self.tip()?;
        let ledger = self.ledger.as_ref().ok_or("nothing read")?;
        let pays = |op: &LedgerOperation| match op {
            LedgerOperation::InvoiceCredit { payment_hash, deposit_id, amount, .. } => {
                hex::encode(payment_hash) == invoice.payment_hash
                    && hex::encode(deposit_id) == invoice.deposit_id
                    && *amount >= invoice.amount_msats
            }
            _ => false,
        };
        let mut since = ledger.history.iter().filter(|u| u.sequence_number > invoice.after);
        let paid = since.find(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::Batch(ops)) => ops.iter().any(pays),
            Ok(op) => pays(&op),
            Err(_) => false,
        });
        Ok(paid.map(|u| u.sequence_number))
    }
}
