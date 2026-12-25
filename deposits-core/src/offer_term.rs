//! DEP-10 §Offers: no funding offer is given, cosigned or taken once the offering quorum's term is over, or
//! while its ledger has no operator that may take a payment (DEP-23 §7, §8.4). An offer cosigned by a member
//! of an ended quorum commits nobody, and a payment to it is credited by nobody until a quorum sits. As
//! cl-deposits' `offer-term-refusal`; vector `offer_term.json`, whose cases of a dispute and of a custodian
//! are the two-vault rules' and are not read here.

/// Why no offer is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferTermRefusal {
    /// The ledger is vacant, or its seated winner has not recorded its first rotation.
    Vacant,
    /// The height is at or past the quorum's `quorum_expiry`.
    TermOver,
}

impl OfferTermRefusal {
    pub fn name(self) -> &'static str {
        match self {
            Self::Vacant => "vacant",
            Self::TermOver => "term_over",
        }
    }

    /// What is said: "no offer: ...".
    pub fn sentence(self, expiry: Option<u32>, height: u32) -> String {
        match self {
            Self::Vacant => "no offer: the ledger has no operator that may take a payment".into(),
            Self::TermOver => format!(
                "no offer: its quorum's term ended at block {}, and it is block {height}",
                expiry.unwrap_or(0)
            ),
        }
    }
}

/// Why no offer is given on a ledger `pre_quorum` (no QuorumBegin yet) or not, its QuorumBegin's `expiry`
/// (None or 0 when none is recorded), at `height`; `vacant` when it has no operator, or its seated winner
/// has not recorded its first rotation. Before any quorum an offer is given that nobody cosigns, as before.
pub fn offer_term_refusal(
    pre_quorum: bool,
    expiry: Option<u32>,
    height: u32,
    vacant: bool,
) -> Option<OfferTermRefusal> {
    if pre_quorum {
        None
    } else if vacant {
        Some(OfferTermRefusal::Vacant)
    } else if expiry.is_some_and(|e| e > 0 && height >= e) {
        Some(OfferTermRefusal::TermOver)
    } else {
        None
    }
}

/// [`offer_term_refusal`] of a ledger's state.
pub fn offer_term_refusal_of(
    state: &crate::types::LedgerState,
    height: u32,
) -> Option<OfferTermRefusal> {
    offer_term_refusal(
        state.quorum_state == crate::QuorumState::PreQuorum,
        state.quorum_expiry,
        height,
        state.vacant.is_some() || state.seated.is_some(),
    )
}
