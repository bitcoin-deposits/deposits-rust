//! What a counterparty's lock must say before we act on it.
//!
//! A swap leg, a courier's forwarding leg and a bridge's lock are each a promise made off the
//! ledger (an amount, to a deposit, behind a hash or a point, open until a height) that the
//! counterparty then writes as a `TransferLock`. We reveal a preimage, or lock our own funds, on
//! the strength of it, so every term is compared with the lock on the verified chain
//! ([`super::view`]): a lock that merely mentions our hash is not the one agreed.

use deposits_core::types::PendingTransfer;

/// The terms agreed for a lock.
#[derive(Clone, Debug)]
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

/// The longest window, in blocks (about two days), the wallet locks for without being told to
/// (`--max-lock-blocks`).
pub const MAX_LOCK_BLOCKS: u32 = 288;

/// What a lock of ours commits us to. It is shown, and may be refused, before anything is signed.
pub struct LockTerms {
    /// What the lock carries, and what of it the courier, bridge or maker keeps.
    pub amount_msats: u64,
    pub service_fee_msats: u64,
    /// What the ledger's operator charges for the transfer.
    pub operator_fee_msats: u64,
    /// The height now, and the height the lock ends at.
    pub tip: u32,
    pub timeout: u32,
}

impl LockTerms {
    fn blocks(&self) -> u32 {
        self.timeout.saturating_sub(self.tip)
    }

    /// Whether the terms, set by the other side, are within what the user would expect. The
    /// service fee may be 3 % and 100 sats unless `max_fee_msats` says otherwise.
    pub fn check(&self, max_blocks: u32, max_fee_msats: Option<u64>) -> Result<(), String> {
        let rest = self.amount_msats.saturating_sub(self.service_fee_msats);
        let max_fee = max_fee_msats.unwrap_or((rest / 100 * 3).saturating_add(100_000));
        if self.service_fee_msats > max_fee {
            return Err(format!(
                "nothing was locked: the fee asked is {} msats and the most we pay is {max_fee} \
                 (--max-fee-sats to allow more)",
                self.service_fee_msats
            ));
        }
        if self.blocks() > max_blocks {
            return Err(format!(
                "nothing was locked: the funds could be held for {} blocks and the most we \
                 allow is {max_blocks} (--max-lock-blocks to allow more)",
                self.blocks()
            ));
        }
        Ok(())
    }

    /// What is locked and until when. A payment that fails does not end the lock: only its
    /// completion or the block height does (DEP-09 §TransferFail).
    pub fn shown(&self) -> String {
        let hours = self.blocks() as f64 / 6.0;
        let about = if hours < 48.0 {
            format!("{hours:.0} hours")
        } else {
            format!("{:.1} days", hours / 24.0)
        };
        format!(
            "  This locks {} msats ({} of it the service fee), and {} msats for the operator.\n  \
             If the payment does not go through, the funds come back at block {}, not sooner: in \
             {} blocks, about {about}.",
            self.amount_msats,
            self.service_fee_msats,
            self.operator_fee_msats,
            self.timeout,
            self.blocks()
        )
    }

    /// Show the terms, refuse what [`check`](Self::check) refuses, and ask when there is someone
    /// to ask.
    pub fn agree(&self, opts: &LockOptions) -> Result<(), String> {
        use std::io::{IsTerminal, Write};
        println!("{}", self.shown());
        self.check(opts.max_blocks, opts.max_fee_msats)?;
        if opts.yes || !std::io::stdin().is_terminal() {
            return Ok(());
        }
        print!("  Lock the funds? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        match line.trim() {
            "y" | "Y" | "yes" => Ok(()),
            _ => Err("nothing was locked".into()),
        }
    }
}

/// `--yes`, `--max-lock-blocks <n>` and `--max-fee-sats <n>`.
pub struct LockOptions {
    pub yes: bool,
    pub max_blocks: u32,
    pub max_fee_msats: Option<u64>,
}

impl LockOptions {
    /// Take the options out of `args`, and leave the rest.
    pub fn take(args: &[String]) -> Result<(Self, Vec<String>), String> {
        let mut opts = LockOptions {
            yes: false,
            max_blocks: MAX_LOCK_BLOCKS,
            max_fee_msats: None,
        };
        let mut rest = Vec::new();
        let mut args = args.iter();
        while let Some(a) = args.next() {
            let mut number = || {
                let n = args.next().and_then(|n| n.parse::<u64>().ok());
                n.ok_or(format!("{a} needs a number"))
            };
            match a.as_str() {
                "--yes" => opts.yes = true,
                "--max-lock-blocks" => opts.max_blocks = number()?.try_into().unwrap_or(u32::MAX),
                "--max-fee-sats" => opts.max_fee_msats = Some(number()?.saturating_mul(1000)),
                _ => rest.push(a.clone()),
            }
        }
        Ok((opts, rest))
    }
}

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

    /// The other side names the fee and the window; neither is taken as it comes, and the user
    /// is told what is locked, until when, and that a failure does not end it.
    #[test]
    fn a_lock_is_shown_and_bounded_before_it_is_made() {
        let mut t = LockTerms {
            amount_msats: 4_020_200,
            service_fee_msats: 20_200,
            operator_fee_msats: 8_042,
            tip: 1000,
            timeout: 1192,
        };
        let shown = t.shown();
        for part in [
            "4020200",
            "20200",
            "8042",
            "block 1192",
            "192 blocks",
            "32 hours",
        ] {
            assert!(shown.contains(part), "{part} in {shown}");
        }
        assert!(shown.contains("not sooner"), "{shown}");
        assert!(t.check(MAX_LOCK_BLOCKS, None).is_ok());
        assert!(t.check(191, None).is_err());
        assert!(t.check(MAX_LOCK_BLOCKS, Some(20_199)).is_err());
        (t.amount_msats, t.service_fee_msats) = (4_220_001, 220_001);
        assert!(t.check(MAX_LOCK_BLOCKS, None).is_err());
        assert!(t.check(MAX_LOCK_BLOCKS, Some(220_001)).is_ok());
        t.timeout = u32::MAX;
        assert!(t.check(MAX_LOCK_BLOCKS, Some(220_001)).is_err());

        let args = [
            "a",
            "--yes",
            "b",
            "--max-lock-blocks",
            "500",
            "--relay",
            "r",
        ];
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let (o, rest) = LockOptions::take(&args).unwrap();
        assert_eq!((o.yes, o.max_blocks, o.max_fee_msats), (true, 500, None));
        assert_eq!(rest, ["a", "b", "--relay", "r"]);
        assert!(LockOptions::take(&["--max-lock-blocks".into()]).is_err());
    }
}
