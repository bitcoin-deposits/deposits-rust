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
    let x = |k: &PublicKey| k.x_only_public_key().0;
    let operator = x(&ledger.state.operator_key);
    // The last of the chain that is the operator's own: a member's fork longer than its operator's
    // branch is followed until somebody acquires, and what the operator signed is then not on it.
    let last = ledger
        .history
        .iter()
        .rfind(|u| x(&u.operator_id) == operator)
        .map_or(0, |u| u.sequence_number);
    let by_operator = || of_it.iter().filter(|u| x(&u.operator_id) == operator);
    let beyond = by_operator()
        .filter(|u| u.sequence_number > last)
        .map(|u| u.sequence_number)
        .min()
        .map(|seq| {
            format!("its operator signed an update at seq {seq}, which is not on the chain read")
        });
    // Once over each: anybody can make either long.
    let mut wrote: HashMap<(u64, [u8; 32]), Vec<&SignedLedgerUpdate>> = HashMap::new();
    for u in by_operator() {
        wrote.entry((u.sequence_number, u.previous_hash)).or_default().push(u);
    }
    let twice = ledger
        .history
        .iter()
        .filter(|u| x(&u.operator_id) == operator)
        .find(|u| {
            let beside = wrote.get(&(u.sequence_number, u.previous_hash));
            beside.into_iter().flatten().any(|o| o.message != u.message)
        })
        .map(|u| format!("its operator signed two updates at seq {}", u.sequence_number));

    let op = |u: &SignedLedgerUpdate| LedgerOperation::tlv_decode(&u.message).ok();
    let taken_over = ledger
        .history
        .iter()
        .rfind(|u| matches!(op(u), Some(LedgerOperation::DisputeAcquire { .. })))
        .map(|u| u.sequence_number);
    let mut disputers: Vec<PublicKey> = Vec::new();
    for u in &of_it {
        let Some(LedgerOperation::DisputeEnter { last_valid_sequence, .. }) = op(u) else {
            continue;
        };
        // A member's fork followed past its operator's branch has no active quorum (DEP-06 §Phase 4):
        // who was seated is the quorum the dispute ended, `quorum_at_fork`, until an acquire.
        let seated = match ledger.state.dispute_state {
            deposits_protocol::types::DisputeState::Normal => &ledger.state.quorum_members,
            _ if ledger.state.quorum_members.is_empty() => &ledger.state.quorum_at_fork,
            _ => &ledger.state.quorum_members,
        };
        let member = seated.iter().find(|m| x(&m.pubkey) == x(&u.operator_id));
        if let Some(m) = member {
            if taken_over.is_none_or(|at| last_valid_sequence >= at)
                && !disputers.contains(&m.pubkey)
            {
                disputers.push(m.pubkey);
            }
        }
    }
    let custodian = taken_over.map(|_| ledger.state.operator_key);
    Ok(Standing {
        open_end: twice.or(beyond),
        ledger,
        disputers,
        custodian,
    })
}
