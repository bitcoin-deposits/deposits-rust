//! DEP-05 §"Deposed operator": when a member refuses to co-sign the operator's chain.
//! Pinned by `tests/vectors/cosign_refusal.json`, shared with cl-deposits.

use super::expiry_watch::is_expiry_reason;

/// One dispute fork of the ledger, as a member sees it.
#[derive(Clone, Debug)]
pub(crate) struct DisputeView {
    /// The forking member's key (hex).
    pub forker: String,
    pub last_valid_sequence: u64,
    pub reason: String,
    /// The fork carries a `DisputeAcquire`: custody moved (under `strict-lottery-v8`, only
    /// with `acquire_confirmed`).
    pub acquired: bool,
    /// The acquire's `claim_txid` is confirmed on chain (DEP-06 §Phase 4, strict-lottery-v8).
    pub acquire_confirmed: bool,
}

/// `Some(reason)` when a member `own` (hex) of `members` must refuse: custody moved, or
/// a non-expiry dispute at or after the latest `QuorumBegin` by `own` or by a majority.
/// Under `ruleset` `strict-lottery-v8` (the ledger's latest `QuorumBegin`'s; ruled 2026-11-10) a
/// rotation does not end a fraud dispute (a non-expiry dispute counts whatever its
/// `last_valid_sequence`), and an acquire moves custody only once its claim is confirmed.
pub(crate) fn cosign_refusal(
    own: &str,
    members: &[String],
    latest_quorum_begin_seq: u64,
    disputes: &[DisputeView],
    ruleset: &str,
) -> Option<String> {
    let fraud_survives = deposits_core::types::ruleset_fraud_survives_rotation(ruleset);
    let on_confirm = deposits_core::types::ruleset_acquire_on_confirm(ruleset);
    if disputes
        .iter()
        .any(|d| d.acquired && (!on_confirm || d.acquire_confirmed))
    {
        return Some("custody moved by DisputeAcquire".to_string());
    }
    let mut freezing: Vec<&str> = disputes
        .iter()
        .filter(|d| {
            (fraud_survives || d.last_valid_sequence >= latest_quorum_begin_seq)
                && !is_expiry_reason(&d.reason)
                && members.iter().any(|m| m == &d.forker)
        })
        .map(|d| d.forker.as_str())
        .collect();
    freezing.sort_unstable();
    freezing.dedup();
    if freezing.contains(&own) {
        return Some("we disputed this ledger; not extending the operator's chain".to_string());
    }
    if freezing.len() > members.len() / 2 {
        return Some(format!(
            "{} of {} quorum members disputed this ledger",
            freezing.len(),
            members.len()
        ));
    }
    None
}

/// Whether the dispute `fork` (forking after `fork_seq`) is of a chain that ended at a custody
/// change `base` has been through: it forked at or below that change's own fork point, or off an
/// update `base` does not hold at that sequence (the deposed operator's later ones).
pub(crate) fn settled_by_custody_change(
    state: &deposits_core::LedgerState,
    base: &[deposits_core::SignedLedgerUpdate],
    fork: &[deposits_core::SignedLedgerUpdate],
    fork_seq: u64,
) -> bool {
    let Some(custody) = state.custody_fork_sequence else {
        return false;
    };
    if fork_seq <= custody {
        return true;
    }
    let enter = fork.iter().find(|u| u.sequence_number == fork_seq + 1);
    let parent = base.iter().find(|u| u.sequence_number == fork_seq);
    matches!((enter, parent), (Some(e), Some(p)) if e.previous_hash != p.chain_hash())
}

/// Our own `DisputeEnter`s whose ground, a lapsed challenge, was found answered, by chain hash
/// ([`super::Node::judge_own_grounds`]).
static ANSWERED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<[u8; 32]>>> =
    std::sync::LazyLock::new(Default::default);

/// The newest `DisputeEnter` of a fork.
fn entry(
    history: &[deposits_core::SignedLedgerUpdate],
) -> Option<&deposits_core::SignedLedgerUpdate> {
    use deposits_core::vault_spend::{op_is, DISPUTE_ENTER};
    (history.iter().rev()).find(|u| op_is(&u.message, DISPUTE_ENTER))
}

/// The proof `u`, a `DisputeEnter`, carries, when it is of a challenge that lapsed.
fn lapsed_ground(
    u: &deposits_core::SignedLedgerUpdate,
) -> Option<deposits_core::fraud::FraudBroadcast> {
    use deposits_core::{fraud::FraudEvidence, messages::LedgerOperation, TlvDecode};
    let Ok(LedgerOperation::DisputeEnter { fraud_proof, .. }) =
        LedgerOperation::tlv_decode(&u.message)
    else {
        return None;
    };
    serde_json::from_str::<deposits_core::fraud::FraudBroadcast>(&fraud_proof?)
        .ok()
        .filter(|b| {
            matches!(
                b.proof.evidence,
                FraudEvidence::UnauthorizedVaultSpend {
                    challenge_update: Some(_),
                    ..
                }
            )
        })
}

impl super::Node {
    /// Judge again the lapsed challenges our own disputes rest on: an answer, however late, rebuts
    /// one. The co-sign path reads what this finds and waits for nothing.
    pub(crate) async fn judge_own_grounds(&self) {
        let ours: Vec<_> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            (ledgers.iter())
                .filter(|(key, _)| key.len() > 64)
                .filter_map(|(key, arc)| {
                    let l = arc.read().unwrap();
                    let u = entry(&l.history).filter(|_| l.state.parent_pubkey == self.node_id)?;
                    Some((key[..8].to_string(), u.chain_hash(), lapsed_ground(u)?))
                })
                .collect()
        };
        for (ledger, entered, ground) in ours {
            match self.verify_fraud_grounds(&ground).await {
                Ok(()) => {
                    ANSWERED.lock().unwrap().remove(&entered);
                }
                Err(e) if self.grounds_unjudged(&ground.proof, &e) => {}
                Err(e) => {
                    if ANSWERED.lock().unwrap().insert(entered) {
                        tracing::warn!(
                            "our dispute of {ledger} rests on a challenge that is answered after all \
                             ({e}): we cosign for it again"
                        );
                    }
                }
            }
        }
    }
}

/// The refusal for the base ledger `ledger_id` given every fork of it in `ledgers`
/// (keys `<ledger_id>_<seq>_<pk16>`), as member `own_hex`. A member also refuses on a ledger whose
/// log it keeps but cannot vouch for (`LedgerProtocolState::under_cosigned`).
pub(crate) fn refusal_for(
    ledgers: &std::collections::HashMap<
        String,
        std::sync::Arc<std::sync::RwLock<deposits_core::Ledger>>,
    >,
    ledger_id: &str,
    base: &deposits_core::Ledger,
    own_hex: &str,
) -> Option<String> {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvDecode;
    if let Some(at) = base.protocol.under_cosigned {
        return Some(deposits_core::acceptance::not_vouched(ledger_id, at));
    }
    let prefix = format!("{ledger_id}_");
    let disputes: Vec<DisputeView> = ledgers
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .filter_map(|(_, arc)| {
            let fork = arc.read().ok()?;
            // Once custody of this chain has moved, a dispute that forked the deposed operator's
            // is settled: its winner's acquire IS this chain's custody, not a move away from it.
            if settled_by_custody_change(
                &base.state,
                &base.history,
                &fork.history,
                fork.state.dispute_fork_sequence,
            ) {
                return None;
            }
            // DEP-05 §"The ground of a dispute": read from the record, not only its label, so
            // a legacy generic reason on an expiry dispute stops freezing co-signing.
            let label = super::expiry_watch::dispute_enter_reason(&fork.history)?;
            // Our own, entered on a challenge that has an answer after all, stops us from nothing: no
            // yield can say so yet (DEP-06, open), and the operator is honest.
            let answered = hex::encode(fork.state.parent_pubkey.serialize()) == own_hex
                && entry(&fork.history)
                    .is_some_and(|u| ANSWERED.lock().unwrap().contains(&u.chain_hash()));
            let expiry = super::expiry_watch::dispute_enter_is_expiry(
                &fork.history,
                base.state.quorum_expiry,
            )?;
            let reason = if answered || expiry {
                "quorum_expired".to_string()
            } else {
                label
            };
            let claims: Vec<[u8; 32]> = fork
                .history
                .iter()
                // discriminant 55 (the first TLV record) before a full decode: per cosign, over
                // the fork's whole history
                .filter(|u| {
                    deposits_core::vault_spend::op_is(
                        &u.message,
                        deposits_core::vault_spend::DISPUTE_ACQUIRE,
                    )
                })
                .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                    Ok(LedgerOperation::DisputeAcquire { claim_txid, .. }) => Some(claim_txid),
                    _ => None,
                })
                .collect();
            // DEP-06: an acquire binds iff its claim is confirmed AND spends this dispute's
            // lottery outpoint (`acquire_binding`), judged against the vault it confiscated.
            let acquires = if claims.is_empty() {
                Vec::new()
            } else {
                super::acquire_binding::acquires_in(
                    &fork.history,
                    usize::MAX,
                    super::acquire_binding::vault_at(
                        &base.history,
                        fork.state.dispute_fork_sequence,
                    ),
                )
            };
            Some(DisputeView {
                forker: hex::encode(fork.state.parent_pubkey.serialize()),
                last_valid_sequence: fork.state.dispute_fork_sequence,
                reason,
                acquired: !claims.is_empty(),
                acquire_confirmed: acquires
                    .iter()
                    .any(|a| a.vault.as_ref().is_some_and(|v| a.binds_on(v))),
            })
        })
        .collect();
    let members: Vec<String> = base
        .state
        .quorum_members
        .iter()
        .map(|m| hex::encode(m.pubkey.serialize()))
        .collect();
    cosign_refusal(
        own_hex,
        &members,
        base.state.quorum_begin_sequence.unwrap_or(0),
        &disputes,
        &base.state.active_ruleset_name,
    )
}

/// Every `DisputeAcquire` near the tail of a fork (or of a replica carrying the winner's
/// chain) in `ledgers` whose binding is not yet judged, with the vault it is judged against.
/// A fork whose own history holds no `QuorumBegin` before its acquire falls back to its base
/// replica's at the fork point.
pub(crate) fn pending_acquires(
    ledgers: &std::collections::HashMap<
        String,
        std::sync::Arc<std::sync::RwLock<deposits_core::Ledger>>,
    >,
) -> Vec<(
    super::acquire_binding::Vault,
    super::acquire_binding::NamedClaim,
)> {
    let mut out = Vec::new();
    for (k, arc) in ledgers.iter() {
        let Ok(l) = arc.read() else { continue };
        let tail = l.history.len().saturating_sub(64);
        if !l.history[tail..].iter().any(|u| {
            use deposits_core::vault_spend::{op_is, DISPUTE_ACQUIRE};
            op_is(&u.message, DISPUTE_ACQUIRE)
                && matches!(
                    <deposits_core::messages::LedgerOperation as deposits_core::TlvDecode>::tlv_decode(
                        &u.message
                    ),
                    Ok(deposits_core::messages::LedgerOperation::DisputeAcquire { .. })
                )
        }) {
            continue;
        }
        let base_vault = || {
            (k.len() > 64)
                .then(|| ledgers.get(&k[..64]))
                .flatten()
                .and_then(|b| {
                    b.read().ok().and_then(|b| {
                        super::acquire_binding::vault_at(&b.history, l.state.dispute_fork_sequence)
                    })
                })
        };
        for a in super::acquire_binding::acquires_in(&l.history, 64, None) {
            if let Some(v) = a.vault.or_else(base_vault) {
                let v: super::acquire_binding::Vault = v;
                if super::acquire_binding::pending(&v, &a.claim) {
                    out.push((v, a.claim));
                }
            }
        }
    }
    out.sort_unstable_by_key(|(v, c)| format!("{v:?} {c:?}"));
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cosign_refusal_matches_shared_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/cosign_refusal.json")).unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 10);
        for c in cases {
            let n = c["members"].as_u64().unwrap() as usize;
            let members: Vec<String> = (0..n).map(|i| format!("m{i}")).collect();
            let disputes: Vec<DisputeView> = c["disputes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| DisputeView {
                    forker: d["by"].as_str().unwrap().to_string(),
                    last_valid_sequence: d["last_valid_sequence"].as_u64().unwrap(),
                    reason: d["reason"].as_str().unwrap().to_string(),
                    acquired: d["acquired"].as_bool().unwrap(),
                    acquire_confirmed: d["acquire_confirmed"].as_bool().unwrap_or(false),
                })
                .collect();
            let got = cosign_refusal(
                "m0",
                &members,
                c["latest_quorum_begin_seq"].as_u64().unwrap(),
                &disputes,
                c["ruleset"].as_str().unwrap_or(""),
            );
            assert_eq!(
                got.is_some(),
                c["refuse"].as_bool().unwrap(),
                "{}",
                c["name"]
            );
        }
    }

    /// A member of the new quorum cosigns the custodian's chain: the dispute that gave it custody,
    /// and every other one of the deposed chain, is settled (regtest: the winner's own acquired
    /// fork read as "custody moved" against the very chain it had become).
    #[test]
    fn a_settled_dispute_does_not_freeze_the_new_custodian() {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        use deposits_core::SignedLedgerUpdate;
        let key = PublicKey::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[1u8; 32]).unwrap(),
        );
        let upd = |seq: u64, prev: [u8; 32], tag: u8| SignedLedgerUpdate {
            message: vec![tag],
            message_type: 1,
            operator_id: key,
            ledger_id: [0; 32],
            sequence_number: seq,
            previous_hash: prev,
            content_hash: [tag; 32],
            block_height: 0,
            block_hash: [0; 32],
            operator_signature: [0; 64],
            cosignatures: vec![],
        };
        let mut state = deposits_core::LedgerState::new(key, "r".into(), 0);
        let five = upd(5, [0; 32], 5);
        let six = upd(6, five.chain_hash(), 6); // the winner's DisputeEnter, off 5
        let seven = upd(7, six.chain_hash(), 7);
        let eight = upd(8, seven.chain_hash(), 8);
        let base = [five.clone(), six, seven.clone(), eight];
        let on_new = [upd(8, seven.chain_hash(), 80)];
        assert!(!settled_by_custody_change(&state, &base, &on_new, 7));
        state.custody_fork_sequence = Some(5);
        assert!(settled_by_custody_change(&state, &base, &base[1..], 5));
        assert!(settled_by_custody_change(&state, &base, &[], 3));
        // forked off the deposed operator's own seq 7
        assert!(settled_by_custody_change(
            &state,
            &base,
            &[upd(8, [9; 32], 81)],
            7
        ));
        // a new dispute of the new custodian stands
        assert!(!settled_by_custody_change(&state, &base, &on_new, 7));
    }
}
