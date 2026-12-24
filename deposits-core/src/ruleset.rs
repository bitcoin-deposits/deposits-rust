//! Protocol rulesets.
//!
//! A ledger commits to a `Ruleset` at every `QuorumBegin`. The ruleset
//! determines:
//!   - the on-chain reserves UTXO's Tapscript tree (which tier
//!     thresholds + timelocks the script encodes),
//!   - which validation rules govern operations,
//!   - which fraud-proof variants the cosigner edge accepts,
//!   - and so on.
//!
//! Once written into a `QuorumBegin`, the ruleset is immutable for the
//! lifetime of that quorum: the on-chain UTXO is committed to it, and
//! all cosigners + validators agree on what counts as "conforming"
//! against that ruleset. A new ruleset takes effect at the *next*
//! `QuorumBegin` — operators opt their ledger into a new ruleset by
//! rotating into one.
//!
//! Rulesets are looked up by name via [`lookup`]. The registry is
//! **append-only**: once a name is in the registry, its semantics are
//! fixed forever. Protocol changes that would break that invariant
//! must register a new name instead.
//!
//! The registry holds the `cltv-offset-v2` cascade family; the pre-anchor
//! absolute-height cascades (`legacy`, `cltv-offset-literal`) were removed,
//! and the cascade's tier-1 minority changed from `n/3` to `ceil(n/2) - 1`
//! in place (2026-10-02; no deployed vaults depended on it). See `tapscript_reserves` for the only
//! consumer wired in P0; future phases retrofit validators, fraud
//! verifiers, etc. behind the same lookup.

use crate::tapscript_reserves::{ThresholdConfig, ThresholdTier};

/// A complete description of "what counts as valid" for a quorum's
/// lifetime.
///
/// Currently covers only the tier configuration the on-chain Tapscript
/// commits to. Subsequent phases extend with validators, timeouts,
/// supported fraud types, cosigner-policy defaults, etc. — every site
/// that today uses a compile-time constant will route through here so
/// that protocol forks land cleanly as new ruleset entries.
pub struct Ruleset {
    /// Stable opaque name. The QuorumBegin operation carries this
    /// string verbatim. Receivers look up the matching `Ruleset`
    /// through [`lookup`].
    pub name: &'static str,

    /// Returns a `ThresholdConfig` whose `timelock_blocks` are the
    /// **absolute** `OP_CLTV` targets the script should encode.
    /// Different rulesets bake timelock policy here:
    ///   - `cltv-offset-v2` returns `quorum_expiry + offset` so the
    ///     post-expiry cascade re-pins on each rotation.
    pub tier_config_factory: fn(n_voters: usize, quorum_expiry: u32) -> ThresholdConfig,
}

/// Look up a ruleset by name. `None` for unknown names; callers MUST
/// reject the QuorumBegin in that case (the operator is asking for a
/// ruleset this software doesn't know how to enforce).
pub fn lookup(name: &str) -> Option<&'static Ruleset> {
    match name {
        "one-vault-v10" => Some(&ONE_VAULT_V10),
        _ => None,
    }
}

/// The ruleset new ledgers and rotations commit to: DEP-23's, and the only one this node
/// enforces. The lottery/tier rulesets before it are not accepted.
pub const CURRENT: &str = "one-vault-v10";

/// What `CURRENT` named before 2026-12-16: the default for records written while it did that
/// carry no ruleset name (a ledger wallet's vault entries, a sweep file). Not a policy, and not
/// a ruleset this node enforces.
pub const CURRENT_BEFORE_V9: &str = "strict-lottery-v8";

/// Resolve a name to a ruleset, falling back to [`CURRENT`] for a missing or
/// unknown name. Acceptance paths reject unknown names before calling this
/// (a `QuorumBegin` without `protocol_version` is refused at apply), so the
/// fallback only covers display and pre-`QuorumBegin` state.
pub fn resolve_or_current(name: Option<&str>) -> &'static Ruleset {
    name.and_then(lookup).unwrap_or(&ONE_VAULT_V10)
}

/// All ruleset names this binary knows how to enforce. Quorum members publish this in
/// their signed `QuorumMemberResponse` (DEP-18 §version negotiation): every key a
/// one-vault `QuorumBegin` seats must have declared its ruleset.
pub fn all_supported_names() -> Vec<&'static str> {
    vec![ONE_VAULT_V10.name]
}

/// Decide whether a candidate member's declared `supported_rulesets`
/// covers `target`. An empty list supports nothing.
///
/// Used by `quorum begin` to refuse rotating into a ruleset some
/// pending member can't validate under, since that would silently
/// break their ability to cosign for the rest of the quorum's life.
pub fn member_supports(declared: &[String], target: &str) -> bool {
    declared.iter().any(|s| s == target)
}

#[cfg(test)]
mod gating_tests {
    use super::*;

    #[test]
    fn empty_list_supports_nothing() {
        assert!(!member_supports(&[], CURRENT));
    }

    #[test]
    fn list_with_multiple_entries() {
        let both = vec!["strict-lottery-v8".to_string(), CURRENT.to_string()];
        assert!(member_supports(&both, CURRENT));
        assert!(member_supports(&both, "strict-lottery-v8"));
        assert!(!member_supports(&both, "unknown"));
    }
}

// ============================================================================
// Registry entries
// ============================================================================

/// DEP-23 `one-vault-v10` (reserves family `one-vault-v1`): one multisig of the quorum's
/// keys with no timelock, built by `deposits_protocol::onevault::Vault`. The tier factory
/// is not its vault's: it remains only for the pre-DEP-23 wallet code not yet removed.
pub static ONE_VAULT_V10: Ruleset = Ruleset {
    name: "one-vault-v10",
    tier_config_factory: cltv_offset_v2_tier_config,
};

// ============================================================================
// Factories
// ============================================================================

fn cltv_offset_v2_tier_config(n: usize, quorum_expiry: u32) -> ThresholdConfig {
    anchored_tier_config(n, quorum_expiry, recovery_minority(n))
}

/// Tier-1 minority: `ceil(n/2) - 1` (= n - majority, the members a strict
/// majority leaves out), at least 1.
pub fn recovery_minority(n: usize) -> usize {
    (n.div_ceil(2).saturating_sub(1)).max(1)
}

fn anchored_tier_config(n: usize, quorum_expiry: u32, minority: usize) -> ThresholdConfig {
    // Helper: encode "anytime" as 0 (no CLTV), or quorum_expiry + offset
    // as the absolute target.
    let absolute = |offset: u32| -> u32 {
        if offset == 0 {
            0
        } else {
            quorum_expiry.saturating_add(offset)
        }
    };

    let tiers = if n <= 2 {
        vec![
            ThresholdTier::new(2, false, absolute(0), "Both quorum members required"),
            ThresholdTier::new(
                1,
                false,
                absolute(720),
                "Single quorum member after expiry+5d",
            ),
            ThresholdTier::new(1, true, absolute(8064), "Operator only after expiry+8w"),
        ]
    } else {
        let majority = (n / 2) + 1;
        vec![
            ThresholdTier::new(
                majority,
                false,
                absolute(0),
                &format!("{}-of-{} quorum (anytime)", majority, n),
            ),
            ThresholdTier::new(
                minority,
                false,
                absolute(720),
                &format!("{}-of-{} quorum after expiry+5d", minority, n),
            ),
            ThresholdTier::new(
                1,
                false,
                absolute(4032),
                "Single quorum member after expiry+4w",
            ),
            ThresholdTier::new(1, true, absolute(8064), "Operator only after expiry+8w"),
        ]
    };
    ThresholdConfig { tiers }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_vault_is_known() {
        assert_eq!(CURRENT, "one-vault-v10");
        assert!(lookup(CURRENT).is_some());
        for old in ["legacy", "cltv-offset-v2", "grounded-arms-v7", "strict-lottery-v8", ""] {
            assert!(lookup(old).is_none(), "{old}");
        }
        assert_eq!(all_supported_names(), vec![CURRENT]);
    }

    #[test]
    fn resolve_falls_back_to_current() {
        assert_eq!(resolve_or_current(None).name, CURRENT);
        assert_eq!(resolve_or_current(Some("strict-lottery-v8")).name, CURRENT);
    }

    #[test]
    fn tier1_minority_is_n_minus_majority() {
        for (n, want) in [(3, 1), (4, 1), (5, 2), (6, 2), (7, 3), (8, 3), (9, 4)] {
            assert_eq!(recovery_minority(n), want, "n={n}");
            let cfg = cltv_offset_v2_tier_config(n, 800_000);
            assert_eq!(cfg.tiers[1].threshold, want);
            assert_eq!(cfg.tiers[1].timelock_blocks, 800_720);
        }
    }

    #[test]
    fn cltv_offset_v2_anchors_to_quorum_expiry() {
        // n=3, quorum_expiry=800_000 → tier 1 CLTV target = 800_720
        let cfg = cltv_offset_v2_tier_config(3, 800_000);
        assert_eq!(cfg.tiers.len(), 4);
        assert_eq!(cfg.tiers[0].timelock_blocks, 0);
        assert_eq!(cfg.tiers[1].timelock_blocks, 800_720);
        assert_eq!(cfg.tiers[2].timelock_blocks, 804_032);
        assert_eq!(cfg.tiers[3].timelock_blocks, 808_064);
    }

    #[test]
    fn cltv_offset_v2_n_le_2_collapses_to_3_tiers() {
        let cfg = cltv_offset_v2_tier_config(2, 800_000);
        assert_eq!(cfg.tiers.len(), 3);
        assert_eq!(cfg.tiers[0].timelock_blocks, 0);
        assert_eq!(cfg.tiers[1].timelock_blocks, 800_720);
        assert_eq!(cfg.tiers[2].timelock_blocks, 808_064);
    }
}
