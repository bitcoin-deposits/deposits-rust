//! What block it is, for what the wallet signs.
//!
//! An operation is signed with the height it expires at. Too high an expiry is not merely refused: the
//! ledger takes the operation once its window (1,008 blocks) comes to reach it, or at once where the
//! quorum recorded no window. Whoever kept the request of a payment that "failed" could then have it
//! carried out months later. So the height is never a stranger's (it was the newest price event's,
//! which anyone can publish), and with none at all nothing is signed.
//!
//! - The verified chain's newest update is a floor: its quorum signed it, near the tip.
//! - An explorer, where the user configured one, says how far past that the tip is.
//! - Without one the ledger's operator does. It can only delay what it is asked to do, and no
//!   expiry goes past the end of the quorum's term, which its members signed.

/// The tip as best we know it, and the expiry of an operation signed at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    pub tip: u32,
    pub op_expiry: u32,
}

impl Clock {
    /// `seen`: the newest verified update's height. `told`: an explorer's or the operator's word.
    /// 0 is "unknown" for either.
    pub fn new(
        seen: u32,
        told: u32,
        quorum_expiry: Option<u32>,
        window: Option<u32>,
    ) -> Result<Self, String> {
        let tip = seen.max(told);
        if tip == 0 {
            return Err("nothing signed: the block height is not known. Name an explorer with --esplora <url>.".into());
        }
        let op_expiry = deposits_core::types::op_expiry_for(tip, window);
        if let Some(why) = quorum_ended(quorum_expiry, tip) {
            // The newest update is itself older than the term: more likely the rest is missing.
            let old = match quorum_expiry.is_some_and(|end| seen < end) {
                true => format!(" (Or the relay lacks part of its chain: what it gave stops at block {seen}.)"),
                false => String::new(),
            };
            return Err(format!("nothing signed: {why}{old}"));
        }
        let op_expiry = op_expiry.min(quorum_expiry.unwrap_or(u32::MAX));
        Ok(Clock { tip, op_expiry })
    }
}

/// Why nothing can be paid into or out of a ledger whose quorum's term is over at `tip`: from then on
/// its members sign nothing but a new quorum, so no payment is credited either.
pub fn quorum_ended(quorum_expiry: Option<u32>, tip: u32) -> Option<String> {
    let end = quorum_expiry.filter(|end| tip >= *end)?;
    Some(format!(
        "the ledger's quorum ended at block {end} and it is block {tip}. It takes no payment until its \
         operator seats a quorum again."
    ))
}

/// How many blocks a reveal is given to land before the lock may be returned.
pub const TO_LAND: u32 = super::locks::LEG2_MIN_BLOCKS_LEFT;
/// How far behind its tip a member still signs an update (DEP-02 §Block height and hash).
const MEMBERS_TOLERATE: u32 = 6;
/// How old a secret may be where no explorer says what block it is.
const FRESH: std::time::Duration = std::time::Duration::from_secs(3600);

/// Whether to give up our secret for a lock that stays open until `timeout`, else why not. A secret
/// given for a lock that has lapsed, or is about to, buys nothing: its operator may return the lock.
///
/// `shown`: the height of the newest update of the chain that shows the lock. On a quiet ledger that is
/// the lock's own, however long ago it was. `told`: the operator's word, 0 for none; it gains by our
/// being late, so it only ever raises the height. What an explorer says is enough. Without one our own
/// clock has to do: nobody could lock for a secret before we made it, `age` ago, and `None` is "not by
/// us, or not known".
pub fn may_reveal(
    timeout: u32,
    shown: u32,
    told: u32,
    explorer: Option<u32>,
    age: Option<std::time::Duration>,
) -> Result<(), String> {
    let name_one = "Name an explorer with --esplora <url> and try again";
    let known = shown.max(told).max(explorer.unwrap_or(0));
    let need = match (explorer, age) {
        (Some(_), _) => TO_LAND,
        // a block every ten minutes since, beside what the members let pass
        (None, Some(age)) if age <= FRESH => TO_LAND + MEMBERS_TOLERATE + (age.as_secs() / 600) as u32,
        _ => {
            return Err(format!(
                "the secret is NOT revealed: the lock is open until block {timeout}, and nothing but its \
                 operator's word says what block it is. {name_one}."
            ))
        }
    };
    if timeout >= known.saturating_add(need) {
        return Ok(());
    }
    let or = if explorer.is_none() { format!(" {name_one}.") } else { String::new() };
    Err(format!(
        "the secret is NOT revealed: the lock is open until block {timeout} only, it is block {known} or \
         later, and {need} blocks are wanted.{or}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_chain_is_a_floor_and_the_quorums_term_a_ceiling() {
        let at = |seen, told| Clock::new(seen, told, Some(5000), Some(1008));
        let clock = |tip, op_expiry| Ok(Clock { tip, op_expiry });
        assert_eq!(at(1000, 1010), clock(1010, 1154));
        // an operator that says less than its ledger shows, or nothing
        assert_eq!(at(1000, 3), clock(1000, 1144));
        assert_eq!(at(1000, 0), clock(1000, 1144));
        // one that says more gets no operation good past its quorum's term
        assert_eq!(at(1000, 4999), clock(4999, 5000));
        assert!(at(1000, 5000).unwrap_err().contains("quorum ended"));
        assert!(at(1000, u32::MAX).is_err());
        // a short window
        assert_eq!(Clock::new(1000, 0, None, Some(20)), clock(1000, 1020));
    }

    #[test]
    fn a_secret_is_given_for_a_lock_with_time_left_alone() {
        let min = |m: u64| Some(std::time::Duration::from_secs(m * 60));
        let ok = |timeout, shown, told, explorer, age| may_reveal(timeout, shown, told, explorer, age).is_ok();
        // an explorer settles it
        assert!(ok(1006, 1000, 0, Some(1000), None) && !ok(1005, 1000, 0, Some(1000), None));
        // on a quiet ledger: the newest update is the lock's, and days old
        assert!(!ok(1144, 1000, 0, Some(1140), None));
        // no explorer: for a secret just made, what the members let pass is added
        assert!(ok(1012, 1000, 0, None, min(1)) && !ok(1011, 1000, 0, None, min(1)));
        assert!(ok(1015, 1000, 0, None, min(35)) && !ok(1014, 1000, 0, None, min(35)));
        // not for an old one, or one we did not make, however long the lock seems to last
        assert!(!ok(9999, 1000, 1000, None, min(61)) && !ok(9999, 1000, 1000, None, None));
        // the operator's word makes it later, never earlier
        assert!(!ok(1012, 1000, 1001, None, min(1)) && ok(1012, 1000, 3, None, min(1)));
        let why = may_reveal(9999, 1000, 0, None, None).unwrap_err();
        assert!(why.contains("NOT revealed") && why.contains("--esplora"), "{why}");
    }

    #[test]
    fn a_quorum_is_over_at_its_expiry() {
        assert_eq!(quorum_ended(Some(1000), 999), None);
        assert!(quorum_ended(Some(1000), 1000).unwrap().contains("seats a quorum again"));
        assert!(quorum_ended(Some(1000), 1001).is_some() && quorum_ended(None, 1001).is_none());
    }

    #[test]
    fn with_no_height_nothing_is_signed() {
        let none = Clock::new(0, 0, Some(5000), None);
        assert!(none.unwrap_err().contains("nothing signed"));
    }
}
