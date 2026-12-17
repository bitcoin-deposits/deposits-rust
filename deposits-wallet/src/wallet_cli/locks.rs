//! What a counterparty's lock must say before we act on it.
//!
//! A swap leg, a courier's forwarding leg and a bridge's lock are each a promise made off the
//! ledger (an amount, to a deposit, behind a hash or a point, open until a height) that the
//! counterparty then writes as a `TransferLock`. We reveal a preimage, or lock our own funds, on
//! the strength of it, so every term is compared with the lock on the verified chain
//! ([`super::view`]): a lock that merely mentions our hash is not the one agreed.

use deposits_core::types::PendingTransfer;

/// The terms agreed for a lock.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AgreedLock {
    /// The deposit it pays.
    pub to: [u8; 16],
    /// Its completion script, whole: `sha256(<hash>)` or `pointlock(<point>)`.
    pub script: String,
    /// The amount it carries.
    pub amount: u64,
    /// Whether more than `amount` is also acceptable (a courier may forward more than it must).
    pub or_more: bool,
    /// It must stay open at least until this height: one about to lapse is refunded to its
    /// sender while our reveal is in flight.
    pub min_timeout: u32,
    /// And, where our own lock funds it, no longer than that one: `None` for no bound.
    pub max_timeout: Option<u32>,
}

impl AgreedLock {
    pub fn accepts(&self, t: &PendingTransfer) -> bool {
        t.destination_deposit_id == self.to
            && t.completion_script == self.script
            && (t.amount == self.amount || (self.or_more && t.amount > self.amount))
            && t.timeout_height >= self.min_timeout
            && self.max_timeout.is_none_or(|max| t.timeout_height <= max)
    }

    /// A swap leg or a bridge's lock: exactly `amount` to `to` behind `sha256(hash_hex)`, open
    /// at least until `min_timeout`.
    pub fn hashlock(to: [u8; 16], hash_hex: &str, amount: u64, min_timeout: u32) -> Self {
        AgreedLock {
            to,
            script: format!("sha256({hash_hex})"),
            amount,
            or_more: false,
            min_timeout,
            max_timeout: None,
        }
    }

    /// A courier's forwarding leg for our own lock made at `locked_at` with timeout
    /// `our_timeout`: at least `forward` to `to` behind `script`, open [`LEG2_MIN_BLOCKS_LEFT`]
    /// blocks past `locked_at` and no longer than ours.
    pub fn forwarded(
        to: [u8; 16],
        script: String,
        forward: u64,
        locked_at: u32,
        our_timeout: u32,
    ) -> Self {
        AgreedLock {
            to,
            script,
            amount: forward,
            or_more: true,
            min_timeout: locked_at + LEG2_MIN_BLOCKS_LEFT,
            max_timeout: Some(our_timeout),
        }
    }
}

/// A courier's forwarding lock must stay open at least this many blocks past the height we
/// locked at, or it is not revealed against.
pub const LEG2_MIN_BLOCKS_LEFT: u32 = 6;

#[cfg(test)]
mod tests {
    use super::*;

    const US: [u8; 16] = [7; 16];
    const HASH: &str = "aa";

    fn lock(to: [u8; 16], script: &str, amount: u64, timeout_height: u32) -> PendingTransfer {
        PendingTransfer {
            transfer_id: [1; 32],
            nonce: [2; 32],
            source_deposit_id: [3; 16],
            destination_deposit_id: to,
            amount,
            fee: 0,
            completion_script: script.into(),
            timeout_height,
        }
    }

    /// A swap leg and a bridge's lock (`watch_for_lock`, `bridge_receive`): each term, alone,
    /// refuses the lock.
    #[test]
    fn a_hashlock_must_be_the_one_agreed() {
        let agreed = AgreedLock::hashlock(US, HASH, 50_000, 300);
        assert!(agreed.accepts(&lock(US, "sha256(aa)", 50_000, 300)));
        assert!(agreed.accepts(&lock(US, "sha256(aa)", 50_000, 400)));
        // to someone else
        assert!(!agreed.accepts(&lock([8; 16], "sha256(aa)", 50_000, 300)));
        // 1 msat, and more than agreed (a swap's price is exact)
        assert!(!agreed.accepts(&lock(US, "sha256(aa)", 1, 300)));
        assert!(!agreed.accepts(&lock(US, "sha256(aa)", 50_001, 300)));
        // a script that only mentions the hash; another hash
        assert!(!agreed.accepts(&lock(US, "or(sha256(aa),pk(02ff))", 50_000, 300)));
        assert!(!agreed.accepts(&lock(US, "sha256(ab)", 50_000, 300)));
        // about to lapse
        assert!(!agreed.accepts(&lock(US, "sha256(aa)", 50_000, 299)));
    }

    /// A courier's forwarding leg (`route_transfer`): each term, alone, refuses the lock.
    #[test]
    fn a_forwarding_lock_must_be_the_one_agreed() {
        // we locked at 100 with timeout 388; the courier owes 49_000 after its fees
        let agreed = AgreedLock::forwarded(US, "pointlock(02aa)".into(), 49_000, 100, 388);
        assert!(agreed.accepts(&lock(US, "pointlock(02aa)", 49_000, 250)));
        assert!(agreed.accepts(&lock(US, "pointlock(02aa)", 49_500, 388)));
        assert!(agreed.accepts(&lock(US, "pointlock(02aa)", 49_000, 106)));
        assert!(!agreed.accepts(&lock([8; 16], "pointlock(02aa)", 49_000, 250)));
        assert!(!agreed.accepts(&lock(US, "pointlock(02aa)", 1, 250)));
        assert!(!agreed.accepts(&lock(US, "pointlock(02aa)", 48_999, 250)));
        // the blinded point of leg 1, or a hashlock that mentions the point
        assert!(!agreed.accepts(&lock(US, "pointlock(02ab)", 49_000, 250)));
        assert!(!agreed.accepts(&lock(US, "sha256(02aa)", 49_000, 250)));
        // lapsing within 6 blocks of our lock; outliving the lock that funds it
        assert!(!agreed.accepts(&lock(US, "pointlock(02aa)", 49_000, 105)));
        assert!(!agreed.accepts(&lock(US, "pointlock(02aa)", 49_000, 389)));
    }
}
