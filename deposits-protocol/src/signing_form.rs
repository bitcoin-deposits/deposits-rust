// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! DEP-17 §"the ledger-bound preimage" (`confirmed-vault-v10`): which form of the operation preimage
//! a depositor's signature on a ledger is over, and how a wallet learns it.
//!
//! A ledger under the rule takes only the `0x02` preimage, which names it; every other takes only
//! `0x01`. Who holds the ledger asks [`crate::types::LedgerState::bound_ledger`]. Who does not (a
//! wallet, a bot) keeps the ruleset each ledger was last seen to have: from its Kind 39100
//! advertisement, or from an operator's refusal of an operation signed in the other form.

use std::collections::HashMap;
use std::sync::Mutex;

/// The ledger an operation preimage names: `Some` for version `0x02`, `None` for `0x01`.
pub type BoundLedger = Option<[u8; 32]>;

/// The form a signature on the ledger `ledger_id` takes under `ruleset`.
pub fn bound_under(ruleset: &str, ledger_id: &[u8; 32]) -> BoundLedger {
    crate::types::ruleset_ledger_bound_signatures(ruleset).then_some(*ledger_id)
}

/// Judge a depositor's signature on `ledger_id` under `ruleset`: `check` says whether it is valid in
/// a form. `None` when it is in the form the ledger takes. Otherwise `detail`, and when it is valid
/// in the other form, what the wallet needs to sign again ([`resign_notice`]): the operation is
/// refused either way.
pub fn refusal(
    ruleset: &str,
    ledger_id: &[u8; 32],
    detail: &str,
    check: impl Fn(BoundLedger) -> bool,
) -> Option<String> {
    let bound = bound_under(ruleset, ledger_id);
    if check(bound) {
        return None;
    }
    let other = match bound {
        Some(_) => None,
        None => Some(*ledger_id),
    };
    Some(if check(other) {
        format!("{detail}: {}", resign_notice(ruleset))
    } else {
        detail.to_string()
    })
}

const RESIGN: &str = "[resign ruleset=";

/// What a refusal of an operation signed in the other form says, beside its own words: the ledger's
/// ruleset, so the wallet can sign again (DEP-17 "across the switch").
pub fn resign_notice(ruleset: &str) -> String {
    format!("signed in the form of another ruleset, sign again {RESIGN}{ruleset}]")
}

/// The ruleset a refusal names ([`resign_notice`]), anywhere in `error`.
pub fn resign_ruleset(error: &str) -> Option<&str> {
    let rest = &error[error.find(RESIGN)? + RESIGN.len()..];
    Some(&rest[..rest.find(']')?])
}

/// The ruleset each ledger was last heard to have, and when (unix seconds).
type Heard = HashMap<[u8; 32], (String, u64)>;

fn heard() -> &'static Mutex<Heard> {
    static M: std::sync::OnceLock<Mutex<Heard>> = std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// The 32 bytes of a ledger id in hex.
pub fn ledger_id_bytes(ledger_id_hex: &str) -> Option<[u8; 32]> {
    hex::decode(ledger_id_hex).ok()?.try_into().ok()
}

/// The ledger `ledger_id_hex` is on `ruleset`, as said at `at`: by its advertisement (the event's
/// `created_at`). Anything heard later than that stands. An advertisement that names no ruleset is
/// an earlier release's, none of whose ledgers is under the rule.
pub fn note_ruleset(ledger_id_hex: &str, ruleset: &str, at: u64) {
    if let Some(l) = ledger_id_bytes(ledger_id_hex) {
        let mut heard = heard().lock().unwrap();
        if heard.get(&l).is_none_or(|(_, t)| *t <= at) {
            heard.insert(l, (ruleset.to_string(), at));
        }
    }
}

/// Whether anything was heard of the ledger's ruleset. A wallet asks before it signs: a `0x01`
/// signature names no ledger.
pub fn is_known(ledger_id_hex: &str) -> bool {
    ledger_id_bytes(ledger_id_hex).is_some_and(|l| heard().lock().unwrap().contains_key(&l))
}

/// The form to sign in for `ledger_id_hex`.
pub fn form_for(ledger_id_hex: &str) -> BoundLedger {
    let l = ledger_id_bytes(ledger_id_hex)?;
    bound_under(&heard().lock().unwrap().get(&l)?.0, &l)
}

/// Read an operator's refusal, just received: true when it says the operation was signed in the
/// wrong form and [`form_for`] now gives another, so that signing again can succeed.
pub fn note_refusal(ledger_id_hex: &str, error: &str) -> bool {
    let Some(ruleset) = resign_ruleset(error) else {
        return false;
    };
    let before = form_for(ledger_id_hex);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    note_ruleset(ledger_id_hex, ruleset, now);
    form_for(ledger_id_hex) != before
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_changes_the_form_once() {
        let (hexid, id) = ("a7".repeat(32), [0xa7; 32]);
        assert!(!is_known(&hexid));
        assert_eq!(form_for(&hexid), None);
        let e = format!("commit: {} (x)", resign_notice("confirmed-vault-v10"));
        assert!(note_refusal(&hexid, &e));
        assert_eq!(form_for(&hexid), Some(id));
        assert!(!note_refusal(&hexid, &e), "already signing that way");
        assert!(!note_refusal(&hexid, "insufficient balance"));
        assert!(note_refusal(&hexid, &resign_notice("yield-evidence-v9")));
        assert_eq!(form_for(&hexid), None);
        assert_eq!(resign_ruleset("[resign ruleset=x"), None);
        note_ruleset(&hexid, "confirmed-vault-v10", 1);
        assert_eq!(form_for(&hexid), None, "an older advertisement");
    }
}
