//! DEP-10 §Offers: no funding offer is given, cosigned or taken once the offering quorum's term is over or
//! its ledger is in dispute. An offer cosigned by a member of an ended quorum commits nobody, and a payment
//! to it is credited by nobody until a quorum sits. As cl-deposits' `offer-term-refusal`; vector
//! `offer_term.json`.

/// Why no offer is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferTermRefusal {
    /// A DisputeEnter on the ledger that no custody change has settled.
    InDispute,
    /// A custodian that has seated no quorum since it took custody.
    NoQuorum,
    /// The height is at or past the quorum's `quorum_expiry`.
    TermOver,
}

impl OfferTermRefusal {
    pub fn name(self) -> &'static str {
        match self {
            Self::InDispute => "in_dispute",
            Self::NoQuorum => "no_quorum",
            Self::TermOver => "term_over",
        }
    }

    /// What is said: "no offer: ...".
    pub fn sentence(self, expiry: Option<u32>, height: u32) -> String {
        match self {
            Self::InDispute => "no offer: the ledger is in dispute".into(),
            Self::NoQuorum => {
                "no offer: its custodian has seated no quorum since it took custody".into()
            }
            Self::TermOver => format!(
                "no offer: its quorum's term ended at block {}, and it is block {height}",
                expiry.unwrap_or(0)
            ),
        }
    }
}

/// Why no offer is given on a ledger `pre_quorum` (no QuorumBegin yet) or not, with `members` seated, its
/// QuorumBegin's `expiry` (None or 0 when none is recorded), at `height`, `in_dispute` or not. Before any
/// quorum an offer is given that nobody cosigns, as before.
pub fn offer_term_refusal(
    pre_quorum: bool,
    members: usize,
    expiry: Option<u32>,
    height: u32,
    in_dispute: bool,
) -> Option<OfferTermRefusal> {
    if in_dispute {
        Some(OfferTermRefusal::InDispute)
    } else if pre_quorum {
        None
    } else if members == 0 {
        Some(OfferTermRefusal::NoQuorum)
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
    in_dispute: bool,
) -> Option<OfferTermRefusal> {
    offer_term_refusal(
        state.quorum_state == crate::QuorumState::PreQuorum,
        state.quorum_members.len(),
        state.quorum_expiry,
        height,
        in_dispute,
    )
}
