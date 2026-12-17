//! What may be said of a ledger from what a relay returned under its tag. Anybody can publish there,
//! so every "safe", "valid" or "solvent" a tool prints rests on this and on nothing read beside it.

use crate::chain::ledger_of_authentic;
use crate::ledger::Ledger;
use crate::messages::LedgerOperation;
use crate::tlv::TlvDecode;
use crate::SignedLedgerUpdate;
use bitcoin::secp256k1::PublicKey;
use std::collections::HashMap;

pub struct Standing {
    /// Its verified chain, from the `LedgerOpen` its id derives from.
    pub ledger: Ledger,
    /// Why that chain may not be the whole of it: its operator signed something that is not on it.
    /// `None`: nothing read says so. A relay that holds an update back cannot be told from here.
    pub open_end: Option<String>,
    /// The seated members that have entered a dispute since the ledger last changed hands.
    pub disputers: Vec<PublicKey>,
    /// Who took the ledger over, when it has changed hands.
    pub custodian: Option<PublicKey>,
}

/// `Err`: nothing in `updates` is proven to be the ledger's.
pub fn standing(updates: &[SignedLedgerUpdate], ledger_id: &str) -> Result<Standing, String> {
    let of_it: Vec<SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| hex::encode(u.ledger_id) == ledger_id && u.verify_authentic().is_ok())
        .cloned()
        .collect();
    let ledger = ledger_of_authentic(&of_it, ledger_id)?;
    let operator = x(&ledger.state.operator_key);
    // The last of the chain that is the operator's own: a member's fork longer than its operator's
    // branch is followed until somebody acquires, and what the operator signed is then not on it.
    let last = ledger
        .history
        .iter()
        .rfind(|u| x(&u.operator_id) == operator)
        .map_or(0, |u| u.sequence_number);
    let beyond = of_it
        .iter()
        .filter(|u| x(&u.operator_id) == operator && u.sequence_number > last)
        .map(|u| u.sequence_number)
        .min()
        .map(|seq| {
            format!("its operator signed an update at seq {seq}, which is not on the chain read")
        });
    let twice = signed_twice(&ledger, &of_it)
        .map(|seq| format!("its operator signed two updates at seq {seq}"));
    let custodian = taken_over(&ledger).map(|_| ledger.state.operator_key);
    Ok(Standing {
        open_end: twice.or(beyond),
        disputers: disputers(&ledger, &of_it),
        ledger,
        custodian,
    })
}

fn x(k: &PublicKey) -> bitcoin::secp256k1::XOnlyPublicKey {
    k.x_only_public_key().0
}

fn op(u: &SignedLedgerUpdate) -> Option<LedgerOperation> {
    LedgerOperation::tlv_decode(&u.message).ok()
}

/// Where on `ledger`'s chain its operator signed another update too, by `authentic`, the ones read.
pub fn signed_twice(ledger: &Ledger, authentic: &[SignedLedgerUpdate]) -> Option<u64> {
    let operator = x(&ledger.state.operator_key);
    // Once over each: anybody can make either long.
    let mut wrote: HashMap<(u64, [u8; 32]), Vec<&SignedLedgerUpdate>> = HashMap::new();
    for u in authentic.iter().filter(|u| x(&u.operator_id) == operator) {
        wrote.entry((u.sequence_number, u.previous_hash)).or_default().push(u);
    }
    ledger
        .history
        .iter()
        .filter(|u| x(&u.operator_id) == operator)
        .find(|u| {
            let beside = wrote.get(&(u.sequence_number, u.previous_hash));
            beside.into_iter().flatten().any(|o| o.message != u.message)
        })
        .map(|u| u.sequence_number)
}

/// The sequence at which `ledger` last changed hands.
fn taken_over(ledger: &Ledger) -> Option<u64> {
    ledger
        .history
        .iter()
        .rfind(|u| matches!(op(u), Some(LedgerOperation::DisputeAcquire { .. })))
        .map(|u| u.sequence_number)
}

/// The seated members of `ledger` that dispute it, by `authentic`, the updates read of it.
pub fn disputers(ledger: &Ledger, authentic: &[SignedLedgerUpdate]) -> Vec<PublicKey> {
    let taken_over = taken_over(ledger);
    let mut disputers: Vec<PublicKey> = Vec::new();
    for u in authentic {
        let Some(LedgerOperation::DisputeEnter { last_valid_sequence, .. }) = op(u) else {
            continue;
        };
        let member = ledger
            .state
            .quorum_members
            .iter()
            .find(|m| x(&m.pubkey) == x(&u.operator_id));
        if let Some(m) = member {
            if taken_over.is_none_or(|at| last_valid_sequence >= at)
                && !disputers.contains(&m.pubkey)
            {
                disputers.push(m.pubkey);
            }
        }
    }
    disputers
}
