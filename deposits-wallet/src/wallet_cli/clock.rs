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
        match quorum_expiry {
            // Its members sign nothing but a new quorum from then on.
            Some(end) if tip >= end => Err(format!(
                "nothing signed: the ledger's quorum ended at block {end} and it is block {tip}. It takes \
                 no payment until its operator seats a quorum again."
            )),
            Some(end) => Ok(Clock {
                tip,
                op_expiry: op_expiry.min(end),
            }),
            None => Ok(Clock { tip, op_expiry }),
        }
    }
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
    fn with_no_height_nothing_is_signed() {
        let none = Clock::new(0, 0, Some(5000), None);
        assert!(none.unwrap_err().contains("nothing signed"));
    }
}
