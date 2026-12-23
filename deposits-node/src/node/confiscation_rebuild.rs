//! DEP-06 "Authorised confiscation": a spend of a disputed ledger's vault is a confiscation
//! iff it is byte-identical to the confiscation the rules build from public state (the ledger's
//! history, the public `DisputeArmed` events, the eligibility cut as of the spend's block, the
//! obligations, the fee rule), its lottery over the set the cut yields for some subset of the
//! arms. Never "one we know of": a member that missed the dispute (a restart, a node that
//! joined later) rebuilds it from the relay and reaches the same verdict as one that signed it.

use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, Transaction};
use deposits_core::custody::{of_spent_vault, Custody};
use deposits_core::fork_support::{
    dispute_in_force, dispute_readings, lowest_of_every_entry, named_below_own_promise,
    supported_fork, Reading,
};
use deposits_core::manifest_scope::{manifest_scope, NamedArm};
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode};

use super::armers::UNREAD;
use super::armers::{
    collect_armers_until, confiscation_obligations, dispute_last_valid_sequence, required_sats,
    split_at,
};
use crate::chain_backend::ChainBackend;

/// How far above our tip a `DisputeEnter` may be dated for us to wait for it: as far as a cosigner lets
/// any update be dated (DEP-02). Beyond it an entry is not waited for, or one could hold us up for good.
const AHEAD: u32 = 6;

/// The relay's updates of `ledger_id` reduced to what the dispute is: the ledger's chain (every
/// custodian's part of it, [`Custody`]) by its hash links from the `LedgerOpen` that derives the id, until it forks (an
/// equivocation: every dispute forks before its fault), then each disputant's own updates past
/// its `DisputeEnter`'s fork point. Relabelled updates of other ledgers and the second branch
/// of an equivocation fall away.
pub fn dispute_view(
    ledger_id: &[u8; 32],
    updates: &[SignedLedgerUpdate],
) -> Option<Vec<SignedLedgerUpdate>> {
    let open = updates
        .iter()
        .find(|u| deposits_core::fraud::update_opens_ledger(u, ledger_id))?;
    let custody = Custody::of(updates)?;
    // The chain's updates by sequence (a scan of every update per link was quadratic).
    let mut at: std::collections::HashMap<u64, Vec<&SignedLedgerUpdate>> = Default::default();
    for u in updates.iter().filter(|u| custody.on_chain(u)) {
        at.entry(u.sequence_number).or_default().push(u);
    }
    let mut base =
        base_to_fork_point(&custody, open, updates, &at).unwrap_or_else(|| vec![open.clone()]);
    // On from there while the chain does not fork (with no entry to go by, from the LedgerOpen).
    loop {
        let tip = base.last().unwrap();
        let link = tip.chain_hash();
        let mut next: Vec<&SignedLedgerUpdate> = at
            .get(&(tip.sequence_number + 1))
            .into_iter()
            .flatten()
            .copied()
            .filter(|u| u.previous_hash == link)
            .collect();
        next.sort_by_key(|u| u.chain_hash());
        next.dedup_by_key(|u| u.chain_hash());
        if next.len() != 1 {
            break;
        }
        base.push(next[0].clone());
    }
    let mut out = base;
    let mut disputants: Vec<bitcoin::secp256k1::PublicKey> = updates
        .iter()
        .filter(|u| custody.disputant(u))
        .filter(|u| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeEnter { .. })
            )
        })
        .map(|u| u.operator_id)
        .collect();
    disputants.sort_by_key(|k| k.serialize());
    disputants.dedup();
    for d in disputants {
        let mut mine: Vec<SignedLedgerUpdate> = updates
            .iter()
            .filter(|u| u.operator_id == d && custody.disputant(u))
            .cloned()
            .collect();
        mine.sort_by_key(|u| u.sequence_number);
        mine.dedup_by_key(|u| u.chain_hash());
        out.extend(mine);
    }
    Some(out)
}

/// The operator's chain up to the dispute's last fork point, found from the dispute and not from
/// the `LedgerOpen`: the update the `DisputeEnter` with the highest `last_valid_sequence` chains
/// to (its `previous_hash`), and back from it by hash links to `open`. What the operator signs
/// beside that chain, at any sequence and at any time, is not on it: walking forward from the
/// `LedgerOpen` stopped at the first sequence with two updates, so the accused could void an
/// honest confiscation after the fact by signing a second update below the fork point
/// (review 2026-12-16; vector confiscation_sibling.txt). `None`, and the forward walk decides as
/// before, when no entry names an update of the chain, when the entries with the highest fork
/// point name different ones, or when a link back is missing.
fn base_to_fork_point(
    custody: &Custody,
    open: &SignedLedgerUpdate,
    updates: &[SignedLedgerUpdate],
    at: &std::collections::HashMap<u64, Vec<&SignedLedgerUpdate>>,
) -> Option<Vec<SignedLedgerUpdate>> {
    let entries: Vec<(u64, [u8; 32])> = updates
        .iter()
        .filter(|u| custody.disputant(u))
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::DisputeEnter {
                last_valid_sequence,
                ..
            }) => Some((last_valid_sequence, u.previous_hash)),
            _ => None,
        })
        .collect();
    let on_chain_at = |seq: u64, hash: &[u8; 32]| {
        at.get(&seq)
            .into_iter()
            .flatten()
            .copied()
            .find(|u| u.chain_hash() == *hash)
    };
    // Only an entry that chains to an update of the chain at its own fork point picks a base.
    let naming: Vec<&(u64, [u8; 32])> = entries
        .iter()
        .filter(|(lvs, prev)| on_chain_at(*lvs, prev).is_some())
        .collect();
    let top = naming.iter().map(|e| e.0).max()?;
    let mut named: Vec<[u8; 32]> = naming.iter().filter(|e| e.0 == top).map(|e| e.1).collect();
    named.sort();
    named.dedup();
    if named.len() != 1 {
        return None;
    }
    let mut back = vec![on_chain_at(top, &named[0])?.clone()];
    while back.last().unwrap().sequence_number > 0 {
        let tip = back.last().unwrap();
        let prev = on_chain_at(tip.sequence_number - 1, &tip.previous_hash)?.clone();
        back.push(prev);
    }
    if back.last().unwrap().chain_hash() != open.chain_hash() {
        return None;
    }
    back.reverse();
    Some(back)
}

/// DEP-06: a confiscation is respectful iff every `DisputeEnter` of the dispute is for a lapsed
/// quorum; any punitive ground makes it punitive. The one a custodian won the ledger by is no
/// ground against it.
pub fn dispute_is_respectful(view: &[SignedLedgerUpdate]) -> bool {
    let custody = Custody::of(view);
    let reasons: Vec<String> = view
        .iter()
        .filter(|u| {
            custody
                .as_ref()
                .is_none_or(|c| c.dispute_enter(u).is_some())
        })
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::DisputeEnter { reason, .. }) => Some(reason),
            _ => None,
        })
        .collect();
    !reasons.is_empty()
        && reasons
            .iter()
            .all(|r| r.replace('-', "_") == "quorum_expired")
}

/// Whether `spend` (a spend of the disputed vault, confirmed in block `spend_height`) is the
/// confiscation the rules build from `updates` (the relay's, every operator's).
pub fn is_authorised_confiscation(
    chain: &dyn ChainBackend,
    ledger_id: &[u8; 32],
    updates: &[SignedLedgerUpdate],
    network: bitcoin::Network,
    spend: &Transaction,
    spend_height: Option<u32>,
) -> bool {
    let grounds = crate::node::armers::GroundsVerdicts::pure(updates);
    rebuild_matching(
        chain,
        ledger_id,
        updates,
        network,
        spend,
        spend_height,
        &grounds,
    )
    .is_ok()
}

/// The verdict with its reason (for logs and tests): `Ok(())` when `spend` is a rebuild of some
/// reading of the current dispute ([`dispute_readings`]): from the highest sequence an entry names
/// on a chain its quorum stands behind, or, as before 2026-12-16, the lowest any names. A
/// confiscation built before DEP-03 §"The dispute", over every DisputeEnter a disputant ever made,
/// is also excused. The older readings only ever excuse more, never convict more, so they hold
/// under every ruleset (DEP-18).
pub fn rebuild_matching(
    chain: &dyn ChainBackend,
    ledger_id: &[u8; 32],
    updates: &[SignedLedgerUpdate],
    network: bitcoin::Network,
    spend: &Transaction,
    spend_height: Option<u32>,
    grounds: &crate::node::armers::GroundsVerdicts,
) -> Result<(), String> {
    let updates = &*before_custody_left(updates, spend, spend_height);
    let judge = |updates: &[SignedLedgerUpdate]| {
        rebuild_matching_in(
            chain,
            ledger_id,
            updates,
            network,
            spend,
            spend_height,
            grounds,
            None,
        )
    };
    let e = match first_reading(updates, spend_height, |r| judge(&r.updates)) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    // No confiscation of an acquired ledger was ever built under that reading.
    if custody_changed(updates) {
        return Err(e);
    }
    let every = lowest_of_every_entry(updates).ok_or("no DisputeEnter")?;
    judge(&every).map_err(|e2| format!("{}; and under every DisputeEnter: {}", e, e2))
}

/// What the first reading of the dispute that `judge` accepts gives, or why none does.
fn first_reading<T>(
    updates: &[SignedLedgerUpdate],
    spend_height: Option<u32>,
    judge: impl Fn(&Reading) -> Result<T, String>,
) -> Result<T, String> {
    let mut why = Vec::new();
    for r in dispute_readings(updates, None, spend_height, None)? {
        match judge(&r) {
            Ok(t) => return Ok(t),
            Err(e) => why.push(format!("from {}: {e}", r.fork.0)),
        }
    }
    if why.is_empty() {
        return Err("no DisputeEnter".into());
    }
    Err(why.join("; "))
}

/// The updates a spend is judged from: those of the custody its vault belongs to. A judge that
/// meets an earlier operator's confiscation after the ledger has changed hands rebuilds it against
/// that operator.
pub(crate) fn before_custody_left<'a>(
    updates: &'a [SignedLedgerUpdate],
    spend: &Transaction,
    height: Option<u32>,
) -> std::borrow::Cow<'a, [SignedLedgerUpdate]> {
    of_spent_vault(updates, spend, height)
}

fn custody_changed(updates: &[SignedLedgerUpdate]) -> bool {
    Custody::of(updates).is_some_and(|c| c.changed())
}

fn rebuild_matching_in(
    chain: &dyn ChainBackend,
    ledger_id: &[u8; 32],
    updates: &[SignedLedgerUpdate],
    network: bitcoin::Network,
    spend: &Transaction,
    spend_height: Option<u32>,
    grounds: &crate::node::armers::GroundsVerdicts,
    manifest: Option<&[NamedArm]>,
) -> Result<(), String> {
    rebuild_set_in(
        chain,
        ledger_id,
        updates,
        network,
        spend,
        spend_height,
        grounds,
        manifest,
    )
    .map(|_| ())
}

/// The arm set whose rebuild is `spend`: its manifest.
pub fn rebuild_arm_set(
    chain: &dyn ChainBackend,
    ledger_id: &[u8; 32],
    updates: &[SignedLedgerUpdate],
    network: bitcoin::Network,
    spend: &Transaction,
    spend_height: Option<u32>,
    grounds: &crate::node::armers::GroundsVerdicts,
) -> Result<Vec<NamedArm>, String> {
    let updates = &*before_custody_left(updates, spend, spend_height);
    first_reading(updates, spend_height, |r| {
        rebuild_set_in(
            chain,
            ledger_id,
            &r.updates,
            network,
            spend,
            spend_height,
            grounds,
            None,
        )
    })
}

/// What the ledger owes its depositors (sats) at the dispute's fork point (DEP-06 §Authorised
/// confiscation), from the dispute's `updates` ([`dispute_scope`]): the amount of a respectful
/// confiscation's lottery output, for who builds it, who signs it and who judges it. Never our own
/// fork's state, nor a sequence the proposer names: with entries naming different sequences those
/// are other states, and the spend is no confiscation (vector confiscation_respectful_spread.txt).
///
/// [`dispute_scope`]: deposits_core::rotation_order::dispute_scope
pub(crate) fn obligations_at_fork_point(
    ledger_id: &[u8; 32],
    updates: &[SignedLedgerUpdate],
) -> Result<u64, String> {
    let view = dispute_view(ledger_id, updates).ok_or("no LedgerOpen for this ledger")?;
    let custody = Custody::of(&view).ok_or("no LedgerOpen for this ledger")?;
    let fork_point = dispute_last_valid_sequence(&view).ok_or("no DisputeEnter")?;
    replayed_obligations(&view, &custody, fork_point)
}

fn replayed_obligations(
    view: &[SignedLedgerUpdate],
    custody: &Custody,
    fork_point: u64,
) -> Result<u64, String> {
    let mut state =
        deposits_core::types::LedgerState::new(custody.first_operator(), String::new(), 0);
    for u in view
        .iter()
        .filter(|u| u.sequence_number <= fork_point && custody.on_chain(u))
    {
        let op = LedgerOperation::tlv_decode(&u.message)
            .map_err(|e| format!("decode at seq {}: {e}", u.sequence_number))?;
        state = state
            .apply_for(u, &op)
            .map_err(|e| format!("replay seq {}: {e:?}", u.sequence_number))?;
    }
    Ok(state.total_deposit_balance() / 1000)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn rebuild_set_in(
    chain: &dyn ChainBackend,
    ledger_id: &[u8; 32],
    updates: &[SignedLedgerUpdate],
    network: bitcoin::Network,
    spend: &Transaction,
    spend_height: Option<u32>,
    grounds: &crate::node::armers::GroundsVerdicts,
    manifest: Option<&[NamedArm]>,
) -> Result<Vec<NamedArm>, String> {
    use deposits_core::tapscript_reserves::{
        build_confiscation_ladder, confiscation_feerate, ConfiscationTxParams, LotteryScriptBuilder,
    };
    let view = dispute_view(ledger_id, updates).ok_or("no LedgerOpen for this ledger")?;
    let custody = Custody::of(&view).ok_or("no LedgerOpen for this ledger")?;
    // The operator the vault's quorum began under, whom the dispute accuses (DEP-06 §Phase 4).
    let operator = custody.operator();
    let fork_point = dispute_last_valid_sequence(&view).ok_or("no DisputeEnter")?;

    // The governing QuorumBegin: the operator's newest at or before the fork point.
    let (qb_members, qb_expiry, qb_ruleset, vault, qb_feerate, qb_collateral) = custody
        .quorum_begin_at(&view, fork_point)
        .into_iter()
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(
                op @ LedgerOperation::QuorumBegin {
                    new_outpoint_vout,
                    amount,
                    collateral_amount,
                    ..
                },
            ) => {
                let rungs = deposits_core::vault_spend::quorum_begin_rungs(&op);
                let LedgerOperation::QuorumBegin {
                    quorum_members,
                    quorum_expiry,
                    protocol_version,
                    reference_feerate,
                    ..
                } = op
                else {
                    unreachable!()
                };
                Some((
                    quorum_members.iter().map(|m| m.pubkey).collect::<Vec<_>>(),
                    quorum_expiry,
                    protocol_version,
                    (
                        rungs,
                        new_outpoint_vout,
                        (amount + collateral_amount) / 1000,
                    ),
                    reference_feerate,
                    collateral_amount,
                ))
            }
            _ => None,
        })
        .next()
        .ok_or("no QuorumBegin at or before the fork point")?;

    // DEP-03 §Fee ladder: the vault is output 0 of whichever rung confirmed; rung 0 holds the
    // recorded amounts, a higher one what the chain says.
    let vault = {
        let (rungs, vout, recorded) = vault;
        let input0 = spend
            .input
            .first()
            .map(|i| i.previous_output)
            .ok_or("no input")?;
        let rung = rungs
            .iter()
            .position(|t| input0.txid.to_byte_array() == *t && input0.vout == vout)
            .ok_or("input 0 is not the vault")?;
        let sats = if rung == 0 {
            recorded
        } else {
            chain
                .get_tx(&input0.txid)
                .map_err(|e| format!("{UNREAD}the confirmed rung was not read: {e}"))?
                .and_then(|t| t.output.get(vout as usize).map(|o| o.value.to_sat()))
                .ok_or("the confirmed rung is not on our chain")?
        };
        (input0, sats)
    };
    // DEP-03 §On-Chain State Anchor: the chain hash at the dispute's fork point.
    let anchor =
        deposits_core::rotation_order::dispute_anchor(&view).ok_or("no DisputeEnter to anchor")?;

    // The tier: the spend's nLockTime must be a confiscation tier's CLTV (never the operator's
    // tie-breaker tier).
    let voters_n = qb_members.iter().filter(|pk| **pk != operator).count() + 1;
    let ruleset = deposits_core::ruleset::resolve_or_current(qb_ruleset.as_deref());
    let tiers = (ruleset.tier_config_factory)(voters_n, qb_expiry).tiers;
    let lock_time = spend.lock_time.to_consensus_u32();
    let Some(tier) = (tiers.iter())
        .find(|t| !t.requires_tie_breaker && t.timelock_blocks == lock_time)
    else {
        return Err(format!(
            "nLockTime {lock_time} is no confiscation tier's CLTV"
        ));
    };
    // Decision 17 (the middle form): a manifest whose accused are read from its own entries only
    // excuses where two signers or more were needed. Where one is enough, a guilty member could leave
    // out the entry that convicts it and take the vault alone.
    if grounds.manifest_only && tier.threshold < 2 {
        return Err(format!(
            "read by its manifest's own entries only, it excuses only at a tier of two signers or \
             more, and nLockTime {lock_time} is a tier of {}",
            tier.threshold
        ));
    }

    // Obligations at the fork point, in sats.
    let obligations_sats = replayed_obligations(&view, &custody, fork_point)?;
    // On the reduced view this is the current dispute's voters; on the unreduced one (the
    // fallback in `rebuild_matching`) the reading before DEP-03 §"The dispute", which only
    // ever excuses more.
    let (recovery_voters, recovery_threshold) =
        super::armers::lottery_voters_every_enter_with(&view, grounds)
            .ok_or("no recovery voters")?;
    // DEP-03 §Grounded arms: under grounded-arms-v7 the shape counts grounded DisputeEnters only.
    let respectful = match grounds.respectful() {
        Some(r) => r?,
        None => {
            dispute_is_respectful(&view)
                && grounds
                    .others
                    .iter()
                    .all(|(r, ..)| r.replace('-', "_") == "quorum_expired")
        }
    };
    let required = required_sats(&view, None)?;

    // The arms that count as of the spend's block; the cut of each subset of them (the full
    // set first: the cut every member computes once the relay has delivered every arm).
    // DEP-03 §Grounded arms: an arm without grounds is disregarded (a judge that cannot judge
    // one yet reaches no verdict, the error).
    // DEP-03 §Arm manifests (strict-lottery-v8): with a manifest, exactly the arms it names, valid
    // as of the spend's block, and only that set; never each armer's latest arm.
    let (armers, _) = match manifest {
        Some(m) => {
            let named = super::armers::collect_manifest_armers(
                &view,
                m,
                1,
                -1,
                spend_height.unwrap_or(u32::MAX),
            )?;
            let (kept, dropped) = grounds.filter(named)?;
            if kept.len() != m.len() {
                return Err(format!(
                    "{} named arm(s) are ungrounded",
                    m.len() - kept.len()
                ));
            }
            (kept, dropped)
        }
        None => grounds.filter(collect_armers_until(&view, spend_height))?,
    };
    // DEP-03 §The accused never win, under strict-lottery-v8 (the ruleset at the fork point, as
    // grounded arms): a lottery with a key the dispute's own grounds convict, or the operator
    // at the fork point, is not authorised. Under an earlier ruleset it is still the cut of a
    // subset of the arms, and authorised. A colluding majority that confiscated itself into a
    // lottery of its own colluders, which none of them claimed, left a ledger's lottery output
    // stranded (signet soak 30ea46ac, 2026-11-05).
    let accused: Vec<bitcoin::secp256k1::XOnlyPublicKey> = {
        let mut a = super::armers::dispute_accused_keys(&view, grounds);
        if let Some(op) = super::armers::fork_point_update(&view, fork_point) {
            a.push(op.operator_id.x_only_public_key().0);
        }
        a
    };
    if armers.is_empty() || armers.len() > 8 {
        return Err(format!("{} armers", armers.len()));
    }
    let n = armers.len();
    let mut tried = std::collections::HashSet::new();
    let mut closest: Option<String> = None;
    let lowest = if manifest.is_some() {
        (1u32 << n) - 1
    } else {
        1
    };
    for mask in (lowest..(1 << n)).rev() {
        let subset: Vec<_> = (0..n)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| armers[i].clone())
            .collect();
        let set = split_at(chain, subset, required, spend_height)?;
        if set.participants.is_empty() {
            continue;
        }
        let key: Vec<[u8; 32]> = set
            .participants
            .iter()
            .map(|a| a.xonly().serialize())
            .collect();
        if !tried.insert(key) {
            continue;
        }
        let participants: Vec<_> = set.participants.iter().map(|a| a.xonly()).collect();
        if !deposits_core::types::lottery_admissible(&grounds.ruleset, &participants, &accused) {
            if closest.is_none() {
                closest = Some("a lottery over a key the dispute's own grounds convict".into());
            }
            continue;
        }
        let lottery = LotteryScriptBuilder::new(
            set.lottery_participants(),
            recovery_voters.clone(),
            recovery_threshold,
            network,
        )
        .build()
        .map_err(|e| format!("lottery: {e:?}"))?;
        let obligations = confiscation_obligations(chain, &view, &set)?;
        // DEP-06: byte-identical to any rung of the ladder (DEP-03 §Confiscation ladder).
        let ladder = build_confiscation_ladder(
            &ConfiscationTxParams {
                vault,
                swept: obligations.swept.clone(),
                lottery_spk: lottery.script_pubkey(),
                voters: voters_n,
                lock_time,
                respectful,
                obligations_sats,
                residue_sats: obligations.residue_sats,
                splice_outs: obligations.splice_outs.clone(),
                operator,
                anchor,
                feerate_sat_vb: confiscation_feerate(qb_feerate),
            },
            qb_collateral,
        );
        let spend_txid = spend.compute_txid();
        if ladder.iter().any(|r| r.compute_txid() == spend_txid) {
            return Ok(set
                .participants
                .iter()
                .map(|a| (a.key, a.arm_seq, Some(a.digest)))
                .collect());
        }
        let rebuilt = ladder[0].clone();
        if closest.is_none() {
            closest = Some(format!(
                "{}; lottery {}",
                describe_difference(&rebuilt, spend),
                crate::node::dispute::lottery_inputs_line(
                    &set.lottery_participants(),
                    &recovery_voters,
                    recovery_threshold
                )
            ));
        }
    }
    Err(format!(
        "no rebuild from public state is this transaction (the full cut's: {})",
        closest.unwrap_or_default()
    ))
}

/// One reading of the dispute a published manifest names, and the grounds it is judged by.
#[derive(Clone, Debug)]
pub struct NamedDispute {
    pub manifest: Vec<NamedArm>,
    pub updates: Vec<SignedLedgerUpdate>,
    pub grounds: crate::node::armers::GroundsVerdicts,
    pub reading: Reading,
}

impl NamedDispute {
    /// `grounds_of` judges each disputant's grounds over the updates it is given.
    pub fn of(
        updates: &[SignedLedgerUpdate],
        manifest: &[NamedArm],
        closes: Option<u32>,
        mut grounds_of: impl FnMut(&[SignedLedgerUpdate]) -> crate::node::armers::GroundsVerdicts,
    ) -> Result<Vec<Self>, String> {
        let armers: Vec<bitcoin::secp256k1::PublicKey> = manifest.iter().map(|a| a.0).collect();
        Ok(dispute_readings(updates, Some(manifest), closes, None)?
            .into_iter()
            .flat_map(|r| {
                let all = grounds_of(&r.counted);
                let own = grounds_of(&r.entered);
                let counted = own.clone().with_counted(&r.counted, &all);
                let only = own.manifest_only(&r.counted, &all, &armers);
                Self::both(manifest, r, counted, only)
            })
            .collect())
    }

    /// A reading's manifest judged with every entry of the dispute beside it, and then, where that
    /// differs, with the accused from its own entries only (decision 17, the middle form).
    fn both(
        manifest: &[NamedArm],
        r: deposits_core::fork_support::Reading,
        counted: crate::node::armers::GroundsVerdicts,
        only: crate::node::armers::GroundsVerdicts,
    ) -> Vec<Self> {
        let differs = (only.others.iter().map(|o| &o.2)).ne(counted.others.iter().map(|o| &o.2));
        let of = |grounds| Self {
            manifest: manifest.to_vec(),
            grounds,
            updates: r.updates.clone(),
            reading: r.clone(),
        };
        let mut out = vec![of(counted)];
        if differs {
            out.push(of(only));
        }
        out
    }
}

/// DEP-03 §Arm manifests: `spend` is the confiscation some published arm manifest rebuilds
/// (`Ok(index)` of the first that does). The judge is existential, and each manifest is judged in
/// the dispute its own arms chain to ([`dispute_readings`]): an arm it does not name, or an entry
/// none of its arms chains to, plays no part, whenever it was signed. Under every ruleset: this
/// reading only ever excuses more (DEP-18).
pub fn rebuild_matching_manifest(
    chain: &dyn ChainBackend,
    ledger_id: &[u8; 32],
    network: bitcoin::Network,
    spend: &Transaction,
    spend_height: Option<u32>,
    disputes: &[NamedDispute],
) -> Result<usize, String> {
    let mut why = Vec::new();
    for (i, d) in disputes.iter().enumerate() {
        match rebuild_matching_in(
            chain,
            ledger_id,
            &d.updates,
            network,
            spend,
            spend_height,
            &d.grounds,
            Some(&d.manifest),
        ) {
            Ok(()) => return Ok(i),
            Err(e) => why.push(e),
        }
    }
    Err(format!(
        "no published arm manifest rebuilds it ({})",
        why.join("; ")
    ))
}

/// Whether `first`, the oldest update in memory, is its ledger's first, or `updates` hold the chain
/// from there to it.
fn reaches_the_start(updates: &[SignedLedgerUpdate], first: Option<&SignedLedgerUpdate>) -> bool {
    let Some(mut at) = first else { return true };
    if at.sequence_number == 0 {
        return true;
    }
    let by_hash: std::collections::HashMap<[u8; 32], &SignedLedgerUpdate> =
        updates.iter().map(|u| (u.chain_hash(), u)).collect();
    while at.sequence_number > 0 {
        match by_hash.get(&at.previous_hash) {
            Some(p) if p.sequence_number + 1 == at.sequence_number => at = p,
            _ => return false,
        }
    }
    true
}

/// The x-only keys of everyone a ledger's own chain has seated or been operated by, among
/// `updates`: whose challenge answers are kept apart from everyone else's. A stranger's
/// `QuorumBegin` under the ledger's id seats nobody.
pub(crate) fn ledger_parties(updates: &[SignedLedgerUpdate]) -> Vec<[u8; 32]> {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::TlvDecode;
    let Some(custody) = Custody::of(updates) else {
        return Vec::new();
    };
    let mut out: Vec<[u8; 32]> = Vec::new();
    for u in updates.iter().filter(|u| custody.on_chain(u)) {
        let mut keys = vec![u.operator_id];
        if let Ok(LedgerOperation::QuorumBegin { quorum_members, .. }) =
            LedgerOperation::tlv_decode(&u.message)
        {
            keys.extend(quorum_members.iter().map(|m| m.pubkey));
        }
        for k in keys {
            let x = k.x_only_public_key().0.serialize();
            if !out.contains(&x) {
                out.push(x);
            }
        }
    }
    out
}

/// What `outrun_waits.json` holds: for each dispute (ledger and governing `QuorumBegin`), the fork
/// points that left our entry behind and the height we first saw each at.
type OutrunWaits = std::collections::BTreeMap<String, Vec<(String, u32)>>;

/// How many times one member waits in one dispute to enter again. Each finished update that its
/// operator can hold back needs a cosigner that holds the one before it, so while colluders are
/// short of the threshold the honest members together are at most one behind: a member is outrun
/// once by the furthest of them and once by the update held back. Further ones are no reason to
/// wait, or an operator releasing them one by one would stall the dispute for as long as it liked.
pub(crate) const OUTRUN_WAITS: usize = 2;

/// The height until which a member whose entry `fork` leaves behind does not sign, having seen the
/// forks in `seen` (it is noted there); `None` once it has waited [`OUTRUN_WAITS`] times.
pub(crate) fn outrun_until(
    seen: &mut Vec<(String, u32)>,
    fork: &str,
    height: u32,
    window: u32,
) -> Option<u32> {
    if let Some((_, since)) = seen.iter().find(|(f, _)| f == fork) {
        return Some(since + window);
    }
    if seen.len() >= OUTRUN_WAITS {
        return None;
    }
    seen.push((fork.to_string(), height));
    Some(height + window)
}

fn manifest_queue() -> &'static std::sync::Mutex<Vec<(String, Transaction)>> {
    static Q: std::sync::OnceLock<std::sync::Mutex<Vec<(String, Transaction)>>> =
        std::sync::OnceLock::new();
    Q.get_or_init(Default::default)
}

/// What differs between a rebuild and a spend, for the log.
fn describe_difference(rebuilt: &Transaction, spend: &Transaction) -> String {
    let mut d = Vec::new();
    if rebuilt.lock_time != spend.lock_time {
        d.push(format!(
            "lock_time {} vs {}",
            rebuilt.lock_time, spend.lock_time
        ));
    }
    let ins = |t: &Transaction| -> Vec<String> {
        t.input
            .iter()
            .map(|i| format!("{}/{}", i.previous_output, i.sequence.0))
            .collect()
    };
    if ins(rebuilt) != ins(spend) {
        d.push(format!("inputs {:?} vs {:?}", ins(rebuilt), ins(spend)));
    }
    let outs = |t: &Transaction| -> Vec<String> {
        t.output
            .iter()
            .map(|o| {
                format!(
                    "{}:{}",
                    o.value.to_sat(),
                    &hex::encode(o.script_pubkey.as_bytes())[..12.min(o.script_pubkey.len() * 2)]
                )
            })
            .collect()
    };
    if outs(rebuilt) != outs(spend) {
        d.push(format!("outputs {:?} vs {:?}", outs(rebuilt), outs(spend)));
    }
    if rebuilt.version != spend.version {
        d.push(format!("version {} vs {}", rebuilt.version, spend.version));
    }
    if d.is_empty() {
        "identical but for witnesses".into()
    } else {
        d.join("; ")
    }
}

impl crate::node::Node {
    /// DEP-03 §Arm manifests: the distinct arm sets published for `ledger_id`'s round `round` (the
    /// `arms` of its Challenge Answers, Kind 9112), from the relay.
    pub(crate) async fn arm_manifests(
        &self,
        ledger_id: &str,
        round: u32,
        updates: &[SignedLedgerUpdate],
        spend: Option<bitcoin::Txid>,
    ) -> Option<Vec<Vec<NamedArm>>> {
        let spend = spend.map(|t| hex::encode(t.to_byte_array()));
        let events = match self
            .nostr
            .fetch_challenge_answers(ledger_id, &ledger_parties(updates), spend.as_deref())
            .await
        {
            Ok(events) => events,
            Err(e) => {
                tracing::warn!("arm manifests of {}: {}", &ledger_id[..8.min(ledger_id.len())], e);
                return None;
            }
        };
        let mut out: Vec<Vec<NamedArm>> = Vec::new();
        for (_, v) in events {
            if v.get("round").and_then(|r| r.as_u64()).unwrap_or(1) != round as u64 {
                continue;
            }
            let Some(mut m) = v.get("arms").and_then(super::armers::parse_manifest) else {
                continue;
            };
            if m.is_empty() {
                continue;
            }
            m.sort_by_key(|(k, ..)| k.serialize());
            if !out.contains(&m) {
                out.push(m);
            }
        }
        Some(out)
    }

    /// DEP-03 §Arm manifests: publish the arm set `armers` (the participants `spend`'s lottery
    /// was built from) as a Challenge Answer with `round` and `arms`, once per txid.
    pub(crate) async fn publish_arm_manifest(
        &self,
        ledger_id: &str,
        spend: &Transaction,
        round: u32,
        armers: &[NamedArm],
    ) {
        let sent = &self.arm_manifests_sent;
        let txid = spend.compute_txid();
        if armers.is_empty() || !sent.lock().unwrap().insert(txid) {
            return;
        }
        let arms = super::armers::manifest_json(armers);
        let anchor = deposits_core::tapscript_reserves::anchor_of(spend)
            .map(hex::encode)
            .unwrap_or_default();
        let id = hex::encode(txid.to_byte_array());
        let event = match self.kept_manifest(ledger_id, &id) {
            Some(e) => Ok(e),
            None => self
                .nostr
                .arm_manifest_event(ledger_id, &id, &anchor, round, &arms)
                .await
                .inspect(|e| self.keep_manifest(ledger_id, &id, e)),
        };
        let sent_now = match event {
            Ok(e) => self.nostr.send_kept_event(ledger_id, e, None).await,
            Err(e) => Err(e),
        };
        match sent_now {
            Ok(_) => tracing::info!(
                "published the arm manifest of {}'s {} (round {}): {} arms",
                &ledger_id[..8.min(ledger_id.len())],
                &txid.to_string()[..16],
                round,
                arms.len()
            ),
            Err(e) => {
                // Tried again at the next chance: without it an honest confiscation may not be
                // the rebuild.
                sent.lock().unwrap().remove(&txid);
                tracing::warn!("arm manifest of {}: {:?}", &ledger_id[..8], e)
            }
        }
    }

    /// The readings of the dispute each of `manifests` names among `updates` ([`NamedDispute`]),
    /// judged with this node's grounds. One that names an arm we do not hold is left out.
    pub(crate) async fn named_disputes(
        &self,
        updates: &[SignedLedgerUpdate],
        manifests: &[Vec<NamedArm>],
        closes: Option<u32>,
    ) -> Vec<NamedDispute> {
        let mut out = Vec::new();
        for m in manifests {
            let readings = match dispute_readings(updates, Some(m), closes, self.tip()) {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!("an arm manifest names no dispute we hold: {e}");
                    continue;
                }
            };
            let armers: Vec<bitcoin::secp256k1::PublicKey> = m.iter().map(|a| a.0).collect();
            for r in readings {
                let all = Box::pin(self.grounds_verdicts(&r.counted)).await;
                let own = Box::pin(self.grounds_verdicts(&r.entered)).await;
                let counted = own.clone().with_counted(&r.counted, &all);
                let only = own.manifest_only(&r.counted, &all, &armers);
                out.extend(NamedDispute::both(m, r, counted, only));
            }
        }
        out
    }

    /// Why nobody builds or signs a confiscation yet, or `None`. The block a spend confirms in lies
    /// above our tip, and a judge counts every entry dated up to it: while an entry dated within the
    /// next [`AHEAD`] blocks would move the fork point, the shape or who is accused, the spend we would
    /// build now is not the one a judge rebuilds. Only a member's first entry of the dispute is waited
    /// for: its latest is the one that counts, so it could enter high, then low, then high again, each
    /// time a few blocks ahead, and hold everybody up until one signature is enough.
    pub(super) async fn entry_ahead(&self, updates: &[SignedLedgerUpdate]) -> Option<String> {
        let tip = self.tip()?;
        let custody = Custody::of(updates)?;
        // who entered, and the quorum whose dispute it is
        let entry = |u: &SignedLedgerUpdate| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::DisputeEnter {
                last_valid_sequence,
                ..
            }) => {
                let q = custody.quorum_begin_at(updates, last_valid_sequence);
                Some((
                    u.operator_id.x_only_public_key().0,
                    q.map(|q| q.sequence_number),
                ))
            }
            _ => None,
        };
        let entered: std::collections::HashSet<_> = (updates.iter())
            .filter(|u| u.block_height <= tip)
            .filter_map(entry)
            .collect();
        let first = |u: &SignedLedgerUpdate| entry(u).is_some_and(|e| !entered.contains(&e));
        let to = tip.saturating_add(AHEAD);
        if !(updates.iter()).any(|u| u.block_height > tip && u.block_height <= to && first(u)) {
            return None;
        }
        let updates: Vec<SignedLedgerUpdate> = (updates.iter())
            .filter(|u| u.block_height <= tip || entry(u).is_none() || first(u))
            .cloned()
            .collect();
        let updates = &updates[..];
        let mut read = Vec::new();
        for closes in [tip, tip.saturating_add(AHEAD)] {
            let first = dispute_readings(updates, None, Some(closes), None)
                .ok()
                .and_then(|r| r.into_iter().next());
            read.push(match first {
                None => None,
                Some(r) => {
                    let grounds = Box::pin(self.grounds_verdicts(&r.counted)).await;
                    let accused = super::armers::dispute_accused_keys(&r.counted, &grounds);
                    Some((r.fork, grounds.respectful().map(|s| s.ok()), accused))
                }
            });
        }
        (read[0] != read[1]).then(|| {
            format!("not yet: an entry dated within {AHEAD} blocks above {tip} changes the dispute")
        })
    }

    /// The dispute we would confiscate now, from `updates` (every signer's): the arms our cut
    /// takes, the dispute they chain to, and its grounds. The cut is taken again there, since
    /// what a pledge must cover is read at its fork point, until it keeps every arm it names. With
    /// no participant, an empty manifest; with a fork point below a deposit that one who named it
    /// cosigned, `Err`.
    /// `Err` while the chain does not answer for a pledge: the proposal went out naming nobody, and every
    /// voter refused it.
    #[allow(clippy::type_complexity)]
    pub(crate) async fn dispute_to_confiscate(
        &self,
        updates: &[SignedLedgerUpdate],
    ) -> Result<
        (
            Vec<SignedLedgerUpdate>,
            crate::node::armers::GroundsVerdicts,
            Vec<NamedArm>,
        ),
        String,
    > {
        let chain = self.wallet.chain_backend();
        // Read as a judge would if the spend confirmed now: nothing dated above our tip counts.
        let tip = self.tip();
        if tip.is_none() {
            return Err(format!(
                "{}the chain's height was not read",
                super::armers::UNREAD
            ));
        }
        if let Some(why) = self.entry_ahead(updates).await {
            return Err(why);
        }
        let mut now = dispute_in_force(updates, tip, tip);
        let mut grounds = Box::pin(self.grounds_verdicts(&now)).await;
        let mut manifest: Vec<NamedArm> = Vec::new();
        loop {
            let cut =
                super::armers::eligible_armers_grounded_at(&*chain, &now, None, tip, &grounds);
            let arms = match &cut {
                Ok(set) => super::armers::manifest_of(&set.participants),
                Err(e) if e.contains(super::armers::UNREAD) => return Err(e.clone()),
                Err(e) => {
                    tracing::info!("no arm manifest to propose: {e}");
                    return Ok((now, grounds, Vec::new()));
                }
            };
            if arms.is_empty() || arms == manifest {
                return Ok((now, grounds, arms));
            }
            manifest = arms;
            let Some(d) = self
                .named_disputes(updates, std::slice::from_ref(&manifest), tip)
                .await
                .into_iter()
                .next()
            else {
                return Ok((now, grounds, Vec::new()));
            };
            if let Some(why) = named_below_own_promise(updates, &d.reading, tip) {
                return Err(why);
            }
            (now, grounds) = (d.updates, d.grounds);
        }
    }

    /// `fetched` (a dispute's updates from the relays) with what our own replica holds of the
    /// ledger's chain besides: an entry may name an update whose operator never published it.
    pub(crate) fn with_held(
        &self,
        ledger_id: &str,
        mut fetched: Vec<SignedLedgerUpdate>,
    ) -> Vec<SignedLedgerUpdate> {
        let missing = self.held_beyond(ledger_id, &fetched);
        fetched.extend(missing);
        fetched
    }

    /// What our replica holds of `ledger_id`'s chain that `fetched` does not, oldest first.
    pub(crate) fn held_beyond(
        &self,
        ledger_id: &str,
        fetched: &[SignedLedgerUpdate],
    ) -> Vec<SignedLedgerUpdate> {
        let Some(l) = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned() else {
            return Vec::new();
        };
        let have: std::collections::HashSet<[u8; 32]> =
            fetched.iter().map(|u| u.chain_hash()).collect();
        let l = l.read().unwrap();
        l.history
            .iter()
            .filter(|u| !have.contains(&u.chain_hash()))
            .cloned()
            .collect()
    }

    /// Why we do not sign yet, or `None`: `reading` leaves our own entry behind, and
    /// `dispute_arm_blocks` have not passed since we first saw that, the time to enter again. By what
    /// we saw, not by any entry's date, which its signer chooses: an operator that held a finished
    /// update back until the arm window closed, with one member to enter there, would otherwise win
    /// alone by our own signatures. [`outrun_until`] bounds it. Mirrors cl's `outrun-hold`.
    pub(super) fn outrun_hold(&self, updates: &[SignedLedgerUpdate]) -> Option<String> {
        // over every entry, armed or not: a manifest names only those that armed
        let reading = &dispute_readings(updates, None, self.tip(), self.tip())
            .ok()?
            .into_iter()
            .next()?;
        let begun = reading.governing?;
        let custody = Custody::of(updates)?;
        let ours = |us: &[SignedLedgerUpdate]| {
            us.iter()
                .any(|u| u.operator_id == self.node_id && custody.dispute_enter(u).is_some())
        };
        if !ours(updates) || ours(&reading.updates) {
            return None;
        }
        let ledger_id = hex::encode(updates.first()?.ledger_id);
        let window = super::rearm::arm_window_of({
            let ledgers = self.handler.ledgers.lock().unwrap();
            let l = ledgers.get(&ledger_id)?.read().unwrap();
            l.state
                .quorum_members
                .iter()
                .map(|m| m.dispute_arm_blocks)
                .collect::<Vec<_>>()
        });
        let h = self.wallet.get_block_height().ok()?;
        static FILE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _one = FILE.lock().unwrap();
        let path = self.data_dir.join("outrun_waits.json");
        let mut kept: OutrunWaits = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let seen = kept
            .entry(format!("{ledger_id}:{}", hex::encode(begun)))
            .or_default();
        let n = seen.len();
        let until = outrun_until(seen, &hex::encode(reading.fork.1), h, window);
        if seen.len() != n {
            let wrote = serde_json::to_vec(&kept)
                .map_err(|e| e.to_string())
                .and_then(|b| std::fs::write(&path, b).map_err(|e| e.to_string()));
            if let Err(e) = wrote {
                tracing::warn!("{}: {e}", path.display());
            }
        }
        let until = until?;
        (h < until).then(|| {
            format!(
                "the dispute forks from {} now, past our entry; not signing before {until}, so that \
                 we can enter again",
                reading.fork.0
            )
        })
    }

    /// What a voter signs a confiscation from: the dispute the proposer's `manifest` names, never
    /// our own view of the entries. `Err` unless every arm it names is one we hold and take, and
    /// every participant of our own cut is in it: leaving out an armer we count is refused
    /// (§Eligibility snapshot). `Err` too when it forks from below the highest entry we hold whose
    /// chain the quorum stands behind, or below a deposit that one who named it cosigned.
    pub(crate) async fn dispute_proposed(
        &self,
        updates: &[SignedLedgerUpdate],
        manifest: &[NamedArm],
    ) -> Result<
        (
            Vec<SignedLedgerUpdate>,
            crate::node::armers::GroundsVerdicts,
        ),
        String,
    > {
        let tip = self.tip();
        if tip.is_none() {
            return Err(format!(
                "{}the chain's height was not read",
                super::armers::UNREAD
            ));
        }
        if let Some(why) = self.entry_ahead(updates).await {
            return Err(why);
        }
        manifest_scope(updates, manifest, tip)
            .map_err(|e| format!("the proposal's arm manifest names no dispute we hold: {e}"))?;
        let d = self
            .named_disputes(updates, &[manifest.to_vec()], tip)
            .await
            .into_iter()
            .next()
            .ok_or("the proposal's arm manifest names an arm we do not hold, or no dispute")?;
        if let Some((seq, hash)) = supported_fork(updates, tip) {
            if d.reading.fork != (seq, hash) {
                return Err(format!(
                    "the proposal forks from {}; an entry we hold names {seq}, on a chain its \
                     quorum stands behind",
                    d.reading.fork.0
                ));
            }
        }
        if let Some(why) = self.outrun_hold(updates) {
            return Err(why);
        }
        if let Some(why) = named_below_own_promise(updates, &d.reading, tip) {
            return Err(why);
        }
        let chain = self.wallet.chain_backend();
        let taken =
            super::armers::eligible_armers_grounded_at(&*chain, &d.updates, None, tip, &d.grounds)?;
        if taken.participants.len() != manifest.len() {
            return Err(format!(
                "the proposal names {} arms; {} are participants",
                manifest.len(),
                taken.participants.len()
            ));
        }
        let ours = dispute_in_force(updates, tip, tip);
        let grounds = Box::pin(self.grounds_verdicts(&ours)).await;
        let ours = super::armers::eligible_armers_grounded_at(&*chain, &ours, None, tip, &grounds)?;
        if let Some(a) = ours
            .participants
            .iter()
            .find(|a| !manifest.iter().any(|m| m.0 == a.key))
        {
            return Err(format!("the proposal leaves out the armer {}", a.key));
        }
        Ok((d.updates, d.grounds))
    }

    /// Whether `tx`, a spend of `ledger_id`'s vault confirmed at `height`, is the confiscation
    /// the rules build from public state (the relay's updates of the ledger). A match is
    /// final and cached; a miss is not (the relay may not have delivered every arm yet).
    pub(crate) async fn authorised_confiscation_spend(
        &self,
        ledger_id: &str,
        tx: &Transaction,
        height: Option<u32>,
    ) -> bool {
        self.confiscation_verdict(ledger_id, tx, height, Asker::Watch)
            .await
            == Some(true)
    }

    /// [`Self::authorised_confiscation_spend`]; `None` when that turns on a ground this node cannot
    /// judge yet (DEP-03 §Grounded arms: a judge of a confiscation then reaches no verdict).
    ///
    /// Trying what unjudged grounds can come to takes longer than it takes to publish another entry,
    /// so it is tried on what was published when `asker` first asked: judged afresh each time, one
    /// message a minute would have kept a theft without a verdict for good. What has come since can
    /// still excuse the spend.
    pub(crate) async fn confiscation_verdict(
        &self,
        ledger_id: &str,
        tx: &Transaction,
        height: Option<u32>,
        asker: Asker,
    ) -> Option<bool> {
        use std::sync::{Mutex, OnceLock};
        static MATCHED: OnceLock<Mutex<std::collections::HashSet<bitcoin::Txid>>> = OnceLock::new();
        let matched = MATCHED.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
        let txid = tx.compute_txid();
        if matched.lock().unwrap().contains(&txid) {
            return Some(true);
        }
        let Some(lid) = hex::decode(ledger_id)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
        else {
            return Some(false);
        };
        let updates = self.judge_updates(ledger_id).await;
        // nothing to judge it by is not a judgement
        if updates.is_empty() {
            return None;
        }
        let published = self.arm_manifests(ledger_id, 1, &updates, Some(txid)).await;
        let unread = published.is_none();
        let manifests = published.unwrap_or_default();
        let first = {
            let open = open_questions().lock().unwrap();
            open.get(&(asker, txid))
                .filter(|q| q.0.elapsed() < GIVEN_UP)
                .map(|q| q.1.clone())
        };
        let now = std::sync::Arc::new((updates, manifests));
        let mut judged = self
            .judge_with(lid, &now, tx, height, first.is_none(), asker)
            .await;
        if let (Some(first), Judged::Unknown(_)) = (&first, judged) {
            judged = self.judge_with(lid, first, tx, height, true, asker).await;
        }
        let mut open = open_questions().lock().unwrap();
        match judged {
            Judged::Unknown(Waits::Outcomes) => {
                // the stranger's longest not asked makes way; a spend of a vault we are seated on
                // never does, so nobody else's questions make ours be asked anew on what came since
                let strangers = || open.iter().filter(|(_, q)| !q.2);
                if strangers().count() >= 64 && !open.contains_key(&(asker, txid)) {
                    let oldest = strangers().min_by_key(|(_, q)| q.0).map(|(k, _)| *k);
                    open.remove(&oldest.expect("64 are open"));
                }
                let asked_on = first.unwrap_or(now);
                let seated = self.seated_on_spent_vault(ledger_id, tx);
                open.insert((asker, txid), (std::time::Instant::now(), asked_on, seated));
            }
            _ => {
                open.remove(&(asker, txid));
            }
        }
        match judged {
            Judged::Yes => {
                matched.lock().unwrap().insert(txid);
                Some(true)
            }
            // the manifest it rebuilds from may be among those we could not read
            Judged::No if unread => None,
            Judged::No => Some(false),
            Judged::Unknown(_) => None,
        }
    }

    /// [`crate::handler::DepositsHandler::whole_replica`], read off the async threads.
    pub(crate) async fn whole_replica(&self, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
        let (handler, id) = (std::sync::Arc::clone(&self.handler), ledger_id.to_string());
        tokio::task::spawn_blocking(move || handler.whole_replica(&id))
            .await
            .unwrap_or_default()
    }

    /// Every update a judge reads of `ledger_id`: the relay's, our replica's, and those published
    /// as Challenge Answers.
    pub(crate) async fn judge_updates(&self, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
        let mut updates = self.fetch_all_ledger_updates_paginated(ledger_id).await;
        // Our own replica of the base chain too: an answer carries only the dispute's updates, so
        // a judge whose relay lacks the ledger rebuilt from them alone, with no LedgerOpen, and
        // could never accept it (regtest confiscation-answer, 2026-11-04).
        let mut replica = {
            let l = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
            l.map(|l| l.read().unwrap().history.clone())
                .unwrap_or_default()
        };
        // Memory keeps the newest updates only. What is older is the relay's, if that links back to
        // the LedgerOpen, else read from the log.
        if !reaches_the_start(&updates, replica.first()) {
            replica = self.whole_replica(ledger_id).await;
        }
        // Dedup by chain hash through a set (was a pairwise scan: quadratic in the history).
        let mut seen: std::collections::HashSet<[u8; 32]> =
            updates.iter().map(|h| h.chain_hash()).collect();
        for u in replica {
            if seen.insert(u.chain_hash()) {
                updates.push(u);
            }
        }
        // DEP-06 §Spend challenge: the dispute updates published as Challenge Answers (Kind
        // 9112) count too, for a judge whose relay view lacks them.
        for u in self.handler.spend_answers_for(ledger_id) {
            if seen.insert(u.chain_hash()) {
                updates.push(u);
            }
        }
        self.settled_updates(ledger_id, updates).await
    }

    /// Queue a spend whose manifest we owe (a request handler answers first; the periodic loop
    /// publishes, [`Self::publish_queued_manifests`]).
    pub(crate) fn queue_confiscation_manifest(ledger_id: &str, spend: Transaction) {
        manifest_queue()
            .lock()
            .unwrap()
            .push((ledger_id.to_string(), spend));
    }

    pub(crate) async fn publish_queued_manifests(&self) {
        let q: Vec<(String, Transaction)> = std::mem::take(&mut *manifest_queue().lock().unwrap());
        for (id, tx) in q {
            self.publish_confiscation_manifest(&id, &tx, None).await;
        }
    }

    /// DEP-03 §Arm manifests: publish the arm set our own rebuild of `spend` (a confiscation of
    /// `ledger_id`'s vault, unconfirmed or confirmed at `height`) uses, under every ruleset. When
    /// an entry signed since has moved what we rebuild, the published manifest that still rebuilds
    /// it is published again, its arms named by digest.
    pub(crate) async fn publish_confiscation_manifest(
        &self,
        ledger_id: &str,
        spend: &Transaction,
        height: Option<u32>,
    ) {
        let Some(lid) = hex::decode(ledger_id)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
        else {
            return;
        };
        let updates = self.judge_updates(ledger_id).await;
        let updates = before_custody_left(&updates, spend, height).into_owned();
        let grounds = Box::pin(self.grounds_verdicts(&updates)).await;
        let published = self.arm_manifests(ledger_id, 1, &updates, Some(spend.compute_txid())).await;
        let published = published.unwrap_or_default();
        let named = self.named_disputes(&updates, &published, height).await;
        let chain = self.wallet.chain_backend();
        let network = self.wallet.network();
        let tx = spend.clone();
        let set = tokio::task::spawn_blocking(move || {
            rebuild_arm_set(&*chain, &lid, &updates, network, &tx, height, &grounds).or_else(|e| {
                named
                    .iter()
                    .find_map(|d| {
                        rebuild_set_in(
                            &*chain,
                            &lid,
                            &d.updates,
                            network,
                            &tx,
                            height,
                            &d.grounds,
                            Some(&d.manifest),
                        )
                        .ok()
                    })
                    .ok_or(e)
            })
        })
        .await;
        match set {
            Ok(Ok(arms)) => self.publish_arm_manifest(ledger_id, spend, 1, &arms).await,
            Ok(Err(e)) => tracing::info!(
                "arm manifest of {}'s {}: no rebuild ({})",
                &ledger_id[..8.min(ledger_id.len())],
                &spend.compute_txid().to_string()[..16],
                e
            ),
            Err(_) => {}
        }
    }

    /// Whether `tx` spends a vault of `ledger_id` that we are seated on: the `QuorumBegin` of our
    /// own replica whose vault `tx` takes names us among its members. Not the latest one's
    /// members: a vault stolen before a rotation confirms is the old quorum's, whoever the new one
    /// seats. What a relay serves of a ledger counts for nothing here, so nobody seats us on a
    /// vault of theirs to jump the line.
    pub(crate) fn seated_on_spent_vault(&self, ledger_id: &str, tx: &Transaction) -> bool {
        let Some(ledger) = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned() else {
            return false;
        };
        let l = ledger.read().unwrap();
        let custody = deposits_core::custody::Custody::of(&l.history);
        let spent = |v: OutPoint| tx.input.iter().any(|i| i.previous_output == v);
        (l.history.iter())
            .filter(|u| custody.as_ref().is_none_or(|c| c.on_chain(u)))
            .filter_map(|u| LedgerOperation::tlv_decode(&u.message).ok())
            .any(|op| match op {
                LedgerOperation::QuorumBegin {
                    new_outpoint_txid,
                    new_outpoint_vout,
                    rotation_rungs,
                    quorum_members,
                    ..
                } => {
                    let vaults = std::iter::once(new_outpoint_txid).chain(rotation_rungs.iter().copied());
                    let ours = quorum_members.iter().any(|m| m.pubkey == self.node_id);
                    ours && vaults
                        .map(|t| OutPoint::new(bitcoin::Txid::from_byte_array(t), new_outpoint_vout))
                        .any(spent)
                }
                _ => false,
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn judge_with(
        &self,
        lid: [u8; 32],
        published: &Published,
        tx: &Transaction,
        height: Option<u32>,
        try_outcomes: bool,
        asker: Asker,
    ) -> Judged {
        let (updates, manifests) = published;
        let (chain, network) = (self.wallet.chain_backend(), self.wallet.network());
        let (ledger_id, txid, tx) = (hex::encode(lid), tx.compute_txid(), tx.clone());
        // DEP-03 §When the set is final: a DisputeEnter signed above the spend's block takes no
        // part (its grounds are not judged, so they convict nobody).
        // And the spend's own dispute, whatever custody change has followed it (DEP-06 §Phase 4).
        let updates = before_custody_left(updates, &tx, height);
        let updates = deposits_core::rotation_order::without_enters_above(&updates, height);
        // DEP-03 §Grounded arms: each disputant's grounds, judged here before the rebuild.
        // Boxed: judging a carried vault-spend proof can ask this again for the spend it cites.
        let grounds = Box::pin(self.grounds_verdicts(&updates)).await;
        let manifests = self.named_disputes(&updates, manifests, height).await;
        let id_log = ledger_id.to_string();
        let place = Place {
            ledger: lid,
            own: asker != Asker::Proof,
            seated: self.seated_on_spent_vault(&ledger_id, &tx),
        };
        let evidence = {
            // the chain until the spend is six deep, which is as far as a rebuild reads it
            let tip = self.wallet.get_block_height().unwrap_or(0);
            let tip = height.map_or(tip, |h| tip.min(h + 6));
            (txid, evidence_digest(&updates, &grounds, &manifests, tip))
        };
        let verdict = tokio::task::spawn_blocking(move || {
            // DEP-03 §Arm manifests: a published arm set first, then (a judge without one) the
            // subsets of the latest arms, whose match is a valid set too.
            // Where the chain did not answer, nothing is known of the pledge or output asked for.
            let mut unread = false;
            if !manifests.is_empty() {
                match rebuild_matching_manifest(&*chain, &lid, network, &tx, height, &manifests) {
                    Ok(i) => {
                        tracing::info!(
                            "{}'s spend {} rebuilds from its arm manifest ({} arms)",
                            &id_log[..8.min(id_log.len())],
                            &tx.compute_txid().to_string()[..16],
                            manifests[i].manifest.len()
                        );
                        return (Judged::Yes, String::new());
                    }
                    Err(e) => {
                        unread |= e.contains(UNREAD);
                        tracing::debug!("{}: {}", &id_log[..8.min(id_log.len())], e)
                    }
                }
            }
            let why =
                match rebuild_matching(&*chain, &lid, &updates, network, &tx, height, &grounds) {
                    Ok(()) => return (Judged::Yes, String::new()),
                    Err(e) => e,
                };
            if unread || why.contains(UNREAD) {
                return (Judged::Unknown(Waits::Evidence), why);
            }
            // A ground we cannot judge decides it only if the spend is the confiscation one way or
            // the other: no entry keeps a spend no rule builds from being proven.
            // Without a manifest no dispute of more than eight arms is rebuilt (DEP-03 §Arm manifests),
            // so past eight strangers' there is nothing to try.
            let strangers = (collect_armers_until(&updates, height).iter())
                .filter(|a| grounds.unjudged_stranger(&a.key))
                .count();
            let readings = match strangers {
                0..=8 => grounds.readings(&updates, None),
                _ => Vec::new(),
            };
            let named: Vec<NamedDispute> = (manifests.iter())
                .flat_map(|d| {
                    let named: Vec<_> = d.manifest.iter().map(|a| a.0).collect();
                    let of = |grounds| NamedDispute {
                        grounds,
                        ..d.clone()
                    };
                    let readings = d.grounds.readings(&d.updates, Some(&named));
                    readings.into_iter().map(of).collect::<Vec<_>>()
                })
                .collect();
            if readings.is_empty() && named.is_empty() {
                return (Judged::No, why);
            }
            let verdict = outcome_queue().ask(evidence, place, try_outcomes, move || {
                for r in readings
                    .iter()
                    .map(|g| rebuild_matching(&*chain, &lid, &updates, network, &tx, height, g))
                    .chain(named.iter().map(|d| {
                        let d = std::slice::from_ref(d);
                        rebuild_matching_manifest(&*chain, &lid, network, &tx, height, d)
                            .map(|_| ())
                    }))
                {
                    match r {
                        Ok(()) => return Judged::Unknown(Waits::Evidence),
                        Err(e) if e.contains(UNREAD) => return Judged::Unknown(Waits::Outcomes),
                        Err(_) => {}
                    }
                }
                Judged::No
            });
            (verdict, why)
        })
        .await;
        let (verdict, why) = verdict.unwrap_or((
            Judged::Unknown(Waits::Evidence),
            "the judging task failed".into(),
        ));
        if verdict != Judged::Yes {
            tracing::info!(
                "spend {} of {}'s vault: {} ({})",
                &txid.to_string()[..16],
                &ledger_id[..16],
                match verdict {
                    Judged::No => "not its confiscation rebuilt from public state",
                    _ => "no verdict yet",
                },
                why
            );
        }
        verdict
    }
}

/// Who asks for a verdict on a spend. Each is answered on what was published when it first asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Asker {
    /// The vault watch, before its challenge has lapsed.
    Watch,
    /// The vault watch, at the lapse.
    Lapse,
    /// A proof received.
    Proof,
}

/// A ledger's updates and arm manifests, as published when they were read.
type Published = (Vec<SignedLedgerUpdate>, Vec<Vec<NamedArm>>);

/// How long a question may go unasked before whoever asks it next asks anew.
const GIVEN_UP: std::time::Duration = std::time::Duration::from_secs(600);

/// The questions without a verdict while the outcomes of their grounds are tried: when they were last
/// asked, what was published when they first were, and whether we are seated on the vault spent.
type Questions = std::collections::HashMap<
    (Asker, bitcoin::Txid),
    (std::time::Instant, std::sync::Arc<Published>, bool),
>;
fn open_questions() -> &'static std::sync::Mutex<Questions> {
    static OPEN: std::sync::OnceLock<std::sync::Mutex<Questions>> = std::sync::OnceLock::new();
    OPEN.get_or_init(Default::default)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Judged {
    Yes,
    No,
    Unknown(Waits),
}

/// What a spend without a verdict waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Waits {
    /// Its outcomes are being tried, or wait to be.
    Outcomes,
    /// A ground to be judged, or the chain to answer.
    Evidence,
}

/// A spend and what it is judged by.
pub(super) type Evidence = (bitcoin::Txid, [u8; 32]);

/// Who a spend's outcomes are tried for: the ledger whose vault it spent; whether the question is
/// our own (the vault watch's, on what our replica and the relay hold) or a stranger's (a proof
/// received, built on what its sender chose); and whether we are seated on the vault it spent (a
/// member of the `QuorumBegin` whose vault it is, by our own replica).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Place {
    pub ledger: [u8; 32],
    pub own: bool,
    pub seated: bool,
}

impl Place {
    /// Only our own question of a vault we are seated on goes first.
    fn first(&self) -> bool {
        self.own && self.seated
    }
}

/// At most this many spends wait for strangers' vaults, all ledgers together.
pub(crate) const STRANGERS_WAITING: usize = 64;
/// At most this many of them of one ledger.
pub(crate) const ONE_LEDGERS_WAITING: usize = 4;

type Outcomes = Box<dyn FnOnce() -> Judged + Send + 'static>;

struct Job {
    evidence: Evidence,
    place: Place,
    outcomes: Outcomes,
    /// It took an older question's place: it is tried before another takes its own.
    replaced: bool,
}

/// The spends whose outcomes wait to be tried, the one being tried, and what those tried came to.
/// One place for one spend: what a spend is judged by changes with every entry and every block, and a
/// newer question of it takes the older one's place in the line. A spend of a vault we are seated on
/// goes before every stranger's and is never refused a place; strangers' wait in order, at most
/// [`ONE_LEDGERS_WAITING`] of one ledger and [`STRANGERS_WAITING`] in all.
#[derive(Default)]
pub(super) struct OutcomeQueue {
    state: std::sync::Mutex<QueueState>,
}

#[derive(Default)]
struct QueueState {
    tried: std::collections::HashMap<Evidence, Judged>,
    waiting: std::collections::VecDeque<Job>,
    running: Option<Evidence>,
    working: bool,
}

const TRYING: Judged = Judged::Unknown(Waits::Outcomes);

impl OutcomeQueue {
    /// The verdict `outcomes` came to for `evidence`, once for all who ask. They are tried on a thread
    /// of their own, one spend at a time, if `start` says to: up to 256 rebuilds belong neither in the
    /// vault watch nor before an answer, and until they are done no verdict is a true one. Where they
    /// wait on the chain, or fail, the next who asks starts them again.
    pub(super) fn ask(
        &'static self,
        evidence: Evidence,
        place: Place,
        start: bool,
        outcomes: impl FnOnce() -> Judged + Send + 'static,
    ) -> Judged {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = s.tried.get(&evidence) {
            return *v;
        }
        if s.running == Some(evidence) || s.waiting.iter().any(|j| j.evidence == evidence) {
            return TRYING;
        }
        if !start {
            return TRYING;
        }
        let outcomes: Outcomes = Box::new(outcomes);
        // The spend's older question of the same asker gives way to this one where it waits, once:
        // one that has given way is tried before it gives way again. Ours never gives way to a
        // stranger's, nor does a stranger's inherit our place.
        let same = |j: &Job| j.evidence.0 == evidence.0 && j.place.own == place.own;
        if let Some(i) = s.waiting.iter().position(same) {
            if s.waiting[i].replaced {
                return TRYING;
            }
            let old = s.waiting.remove(i).expect("found");
            s.enqueue(Job {
                evidence,
                place: Place {
                    seated: place.seated || old.place.seated,
                    ..place
                },
                outcomes,
                replaced: true,
            });
        } else if place.first() {
            s.enqueue(Job {
                evidence,
                place,
                outcomes,
                replaced: false,
            });
        } else {
            let strangers = s.waiting.iter().filter(|j| !j.place.first());
            let (all, of_ledger) = strangers.fold((0, 0), |(a, l), j| {
                (a + 1, l + usize::from(j.place.ledger == place.ledger))
            });
            if all >= STRANGERS_WAITING || of_ledger >= ONE_LEDGERS_WAITING {
                return TRYING;
            }
            s.enqueue(Job {
                evidence,
                place,
                outcomes,
                replaced: false,
            });
        }
        if !s.working {
            s.working = true;
            std::thread::spawn(move || self.work());
        }
        TRYING
    }

    fn work(&'static self) {
        loop {
            let job = {
                let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                match s.waiting.pop_front() {
                    Some(j) => {
                        s.running = Some(j.evidence);
                        j
                    }
                    None => {
                        s.working = false;
                        return;
                    }
                }
            };
            let tried = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job.outcomes));
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.running = None;
            if let Ok(v) = tried {
                if v != TRYING {
                    if s.tried.len() > 4096 {
                        s.tried.clear();
                    }
                    s.tried.insert(job.evidence, v);
                }
            }
        }
    }

    /// Nothing waits or is being tried.
    #[cfg(test)]
    pub(crate) fn idle(&self) -> bool {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        !s.working && s.waiting.is_empty() && s.running.is_none()
    }

    /// What waits, in the order it will be tried: each question's evidence and place.
    #[cfg(test)]
    pub(crate) fn waiting_questions(&self) -> Vec<(Evidence, Place)> {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.waiting.iter().map(|j| (j.evidence, j.place)).collect()
    }

    /// The spends waiting, in the order they will be tried.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> Vec<bitcoin::Txid> {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.waiting.iter().map(|j| j.evidence.0).collect()
    }
}

impl QueueState {
    /// Into the line: a spend of a vault we are seated on after the others of ours, before every
    /// stranger's.
    fn enqueue(&mut self, job: Job) {
        let at = if job.place.first() {
            self.waiting.iter().take_while(|j| j.place.first()).count()
        } else {
            self.waiting.len()
        };
        self.waiting.insert(at, job);
    }
}

/// The node's one line of spends whose outcomes are tried.
fn outcome_queue() -> &'static OutcomeQueue {
    static Q: std::sync::OnceLock<OutcomeQueue> = std::sync::OnceLock::new();
    Q.get_or_init(Default::default)
}

/// Wait until nothing is being tried.
#[cfg(test)]
pub(crate) async fn outcomes_judged() {
    // the recorded spends of a whole network wait for each other's
    for _ in 0..36_000 {
        if outcome_queue().idle() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("still trying");
}

fn evidence_digest(
    updates: &[SignedLedgerUpdate],
    grounds: &crate::node::armers::GroundsVerdicts,
    manifests: &[NamedDispute],
    tip: u32,
) -> [u8; 32] {
    let of_grounds = |g: &crate::node::armers::GroundsVerdicts| {
        let mut judged: Vec<String> = (g.by_key.iter())
            .map(|(k, (v, _))| format!("{k} {v:?}"))
            .collect();
        judged.sort();
        format!("{} {judged:?} {:?}", g.ruleset, g.others)
    };
    let mut hashes: Vec<[u8; 32]> = updates.iter().map(|u| u.chain_hash()).collect();
    hashes.sort();
    let mut all = hashes.concat();
    all.extend(format!("{tip} {}", of_grounds(grounds)).bytes());
    for d in manifests {
        all.extend(format!("{:?} {}", d.manifest, of_grounds(&d.grounds)).bytes());
    }
    bitcoin::hashes::sha256::Hash::hash(&all).to_byte_array()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_backend::{ConfirmedSpend, UnspentOutput};
    use crate::error::Error;
    use bitcoin::{absolute, transaction, Amount, BlockHash, Script, ScriptBuf, TxOut, Txid};
    use std::collections::HashMap;

    /// Pledges as the vector states them: created at a height, the declared value, unspent.
    struct Pledges(HashMap<Txid, (u32, u32, u64)>);

    impl ChainBackend for Pledges {
        fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(1_000_000)
        }
        fn get_block_hash(&self, _: u32) -> Result<BlockHash, Error> {
            Err(Error::Wallet("no blocks".into()))
        }
        fn get_block_height_if_in_best_chain(&self, _: &BlockHash) -> Result<Option<u32>, Error> {
            Ok(None)
        }
        fn get_tx(&self, t: &Txid) -> Result<Option<Transaction>, Error> {
            Ok(self.0.get(t).map(|(_, vout, sats)| Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![],
                output: (0..=*vout)
                    .map(|i| TxOut {
                        value: Amount::from_sat(if i == *vout { *sats } else { 0 }),
                        script_pubkey: ScriptBuf::new(),
                    })
                    .collect(),
            }))
        }
        fn get_tx_block_height(&self, t: &Txid) -> Result<Option<u32>, Error> {
            Ok(self.0.get(t).map(|x| x.0))
        }
        fn is_output_unspent(&self, _: &Txid, _: u32) -> Result<Option<bool>, Error> {
            Ok(Some(true))
        }
        fn find_unspent_output_at(&self, _: &Script) -> Result<Option<UnspentOutput>, Error> {
            Ok(None)
        }
        fn find_spending_tx(
            &self,
            _: &OutPoint,
            _: &Script,
            _: u32,
        ) -> Result<Option<Transaction>, Error> {
            Ok(None)
        }
        fn confirmed_spend(
            &self,
            _: &OutPoint,
            _: &Script,
            _: u32,
        ) -> Result<ConfirmedSpend, Error> {
            Ok(ConfirmedSpend::Unspent)
        }
        fn spent_within(
            &self,
            _: &OutPoint,
            _: &Script,
            _: u32,
            _: u32,
        ) -> Result<Option<u32>, Error> {
            Ok(None)
        }
        fn broadcast_tx(&self, _: &Transaction) -> Result<Txid, Error> {
            Err(Error::Wallet("no broadcast".into()))
        }
    }

    /// What a member signs after the confiscation confirmed, dated before it: a lower entry, an arm
    /// on it, another arm at the sequence the manifest names, or four below it. By the manifest of
    /// the arms it was built from, every verdict holds.
    #[test]
    fn confiscation_entries_vector() {
        let text = include_str!("../../tests/vectors/confiscation_entries.txt");
        assert_eq!(text.lines().filter(|l| l.starts_with("entry ")).count(), 5);
        authorised_confiscation_cases(text, 6);
    }

    /// The same by a member that had not entered before (two of the quorum's five had not).
    #[test]
    fn confiscation_newcomer_vector() {
        let text = include_str!("../../tests/vectors/confiscation_newcomer.txt");
        assert_eq!(text.lines().filter(|l| l.starts_with("entry ")).count(), 3);
        assert_eq!(text.lines().filter(|l| l.starts_with("open ")).count(), 1);
        authorised_confiscation_cases(text, 2);
    }

    /// Decision 17, the middle form: a proof against an armer that turns up later, of the dispute's
    /// own shape, cuts that armer from no draw where two sign (shared with cl-deposits).
    #[test]
    fn confiscation_late_accused_vector() {
        let text = include_str!("../../tests/vectors/confiscation_late_accused.txt");
        assert_eq!(text.lines().filter(|l| l.starts_with("late ")).count(), 1);
        authorised_confiscation_cases(text, 1);
    }

    /// The middle form's accused set is decided by WHOSE entries count: the manifest's armers'. A
    /// party is its x-only key (DEP-02), so an armer named in the other parity form is the same armer
    /// and the view must not change. Today both programs compare full keys (the parity family);
    /// fixed when `judge-undecodable` lands (`acceptance::same_party`, cl `nd::same-party-p`).
    #[test]
    #[ignore = "waiting: judge-undecodable's same_party (armers compared by full key)"]
    fn a_manifest_naming_an_armer_in_the_other_parity_judges_the_same() {
        let text = include_str!("../../tests/vectors/confiscation_late_accused.txt");
        let flip = |k: &str| match &k[..2] {
            "02" => format!("03{}", &k[2..]),
            "03" => format!("02{}", &k[2..]),
            _ => k.to_string(),
        };
        let other: String = (text.lines())
            .map(|l| match l.strip_prefix("arms ") {
                Some(rest) => {
                    let (case, arms) = rest.split_once(' ').unwrap();
                    let arms: Vec<String> = (arms.split(','))
                        .map(|a| {
                            let (k, tail) = a.split_once(':').unwrap();
                            format!("{}:{tail}", flip(k))
                        })
                        .collect();
                    format!("arms {case} {}", arms.join(","))
                }
                None => l.to_string(),
            })
            .map(|l| l + "\n")
            .collect();
        assert_ne!(other, text, "the manifest names its armers in the other form");
        authorised_confiscation_cases(&other, 1);
    }

    /// A stranger's entry on a proof about a ledger nobody holds (DEP-03 "Only a member's entry
    /// counts"): no judge has a verdict on it, ever, and every verdict on the confiscation holds.
    #[test]
    fn confiscation_unjudgeable_vector() {
        let text = include_str!("../../tests/vectors/confiscation_unjudgeable.txt");
        assert_eq!(text.lines().filter(|l| l.starts_with("entry ")).count(), 3);
        authorised_confiscation_cases(text, 2);
    }

    /// A respectful confiscation of a dispute whose entries name different sequences pays the
    /// lottery what the ledger owes at the fork point: 2,000 sats at 6, not the 8,000 at 8 that
    /// a member who entered there holds. What the builder uses is the same amount.
    #[test]
    fn confiscation_respectful_spread_vector() {
        let text = include_str!("../../tests/vectors/confiscation_respectful_spread.txt");
        authorised_confiscation_cases(text, 2);
        let mut lid = [0u8; 32];
        let mut updates = Vec::new();
        for line in text.lines() {
            if let Some(h) = line.strip_prefix("update ") {
                updates.push(SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap());
            } else if let Some(h) = line.strip_prefix("ledger ") {
                lid = hex::decode(h).unwrap().try_into().unwrap();
            }
        }
        // what a confiscation built now pays, and what one built by the lowest entry paid
        let owed: Vec<_> = dispute_readings(&updates, None, None, None)
            .unwrap()
            .iter()
            .map(|r| (r.supported, obligations_at_fork_point(&lid, &r.updates)))
            .collect();
        assert_eq!(owed, [(true, Ok(8000)), (false, Ok(2000))]);
    }

    /// What the accused signs beside its chain, whenever and wherever, changes no verdict.
    #[test]
    fn confiscation_sibling_vector() {
        let text = include_str!("../../tests/vectors/confiscation_sibling.txt");
        assert_eq!(
            text.lines().filter(|l| l.starts_with("sibling ")).count(),
            9
        );
        authorised_confiscation_cases(text, 6);
    }

    /// A `QuorumBegin` the accused signs beside its chain governs nothing, whoever enters on it.
    /// Every case is run, so one run says which fail.
    #[test]
    fn confiscation_strange_quorum_vector() {
        let text = include_str!("../../tests/vectors/confiscation_strange_quorum.txt");
        let (siblings, rest): (Vec<&str>, Vec<&str>) =
            text.lines().partition(|l| l.starts_with("sibling "));
        assert_eq!(siblings.len(), 19);
        let fails = |s: &&&str| {
            let text = format!("{}\n{s}\n", rest.join("\n"));
            std::panic::catch_unwind(|| authorised_confiscation_cases(&text, 6)).is_err()
        };
        let failed: Vec<&str> = siblings
            .iter()
            .filter(fails)
            .map(|s| s.split(' ').nth(1).unwrap())
            .collect();
        assert!(failed.is_empty(), "{failed:?}");
    }

    /// Which of two branches a member stands on, by an entry that chains to the update it names, and
    /// that one the operator's and cosigned. Every other entry says nothing.
    #[test]
    fn entry_chains_vector() {
        let text = include_str!("../../tests/vectors/entry_chains.txt");
        let dec = |h: &str| SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap();
        let ups: Vec<_> = text
            .lines()
            .filter_map(|l| l.strip_prefix("update "))
            .map(dec)
            .collect();
        let (mut n, mut wrong) = (0, Vec::new());
        for l in text.lines().filter_map(|l| l.strip_prefix("case ")) {
            let w: Vec<&str> = l.split(' ').collect();
            n += 1;
            let mut us = ups.clone();
            us.extend(w[2].split(',').map(dec));
            for _ in 0..2 {
                us.reverse();
                let c = Custody::of(&us).unwrap();
                let got = c.quorum_begin_at(&us, 7).map(|u| u.sequence_number);
                if got != Some(w[1].parse().unwrap()) {
                    wrong.push((w[0], w[1], got));
                }
            }
        }
        assert_eq!(n, 17);
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// The confiscation of regtest ledger b19e890e as it confirmed, by a member of its second
    /// `QuorumBegin`, with every update the relay held. Its node was behind: its entry names 12 and
    /// chains to 9, and cl-deposits lost that entry. (This reading never did; it is excused here with
    /// or without [`entry_chains_vector`]'s rule, since two other members entered on 12.)
    #[test]
    fn confiscation_appended_entry_vector() {
        let text = include_str!("../../tests/vectors/confiscation_appended_entry.txt");
        PROVEN.set(true);
        authorised_confiscation_cases(text, 1);
    }

    /// The second confiscation of regtest ledger c5d4449f: a member of its lottery entered again 15
    /// blocks after it confirmed. cl-deposits counted that entry and lost the member's arm.
    #[test]
    fn confiscation_entered_after_vector() {
        let text = include_str!("../../tests/vectors/confiscation_entered_after.txt");
        PROVEN.set(true);
        authorised_confiscation_cases(text, 1);
    }

    /// The governing `QuorumBegin` itself, with no spend to read: of every update, and by our replica.
    /// Only a second whole chain, entered on by as many, needs the spend or a replica.
    #[test]
    fn a_quorum_begin_beside_the_chain_governs_nothing() {
        use deposits_core::custody::of_held_vault;
        let text = include_str!("../../tests/vectors/confiscation_strange_quorum.txt");
        let dec = |h: &str| SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap();
        let ups: Vec<_> = text
            .lines()
            .filter_map(|l| l.strip_prefix("update "))
            .map(dec)
            .collect();
        let is_qb = |u: &&SignedLedgerUpdate| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::QuorumBegin { .. })
            )
        };
        let real = ups.iter().find(is_qb).unwrap();
        let chain: Vec<_> = ups
            .iter()
            .filter(|u| u.operator_id == real.operator_id)
            .cloned()
            .collect();
        let governs = |us: &[SignedLedgerUpdate], at: u64| {
            let c = Custody::of(us).unwrap();
            c.quorum_begin_at(us, at).map(|u| u.chain_hash())
        };
        let want = Some(real.chain_hash());
        for l in text.lines().filter_map(|l| l.strip_prefix("sibling ")) {
            let (name, late) = l.split_once(' ').unwrap();
            let late: Vec<_> = late.split(',').map(dec).collect();
            let with = [[&ups[..], &late].concat(), [&late[..], &ups].concat()];
            for us in &with {
                if name != "second_chain" {
                    assert_eq!(governs(us, 6), want, "{name}: at the fork point");
                    assert_eq!(governs(us, 9), want, "{name}: past it");
                }
                let held = of_held_vault(us, &chain, Some(1010));
                assert_eq!(governs(&held, 9), want, "{name}: by our replica");
            }
        }
        assert_eq!(governs(&chain, 6), want, "one branch");
    }

    /// DEP-06 "Authorised confiscation", against the vector cl-deposits generates
    /// (inspect/vectors/authorised_confiscation.txt): from the relay's updates alone, as a node
    /// that never saw the dispute, the real confiscation (and a lottery over a set the cut
    /// yields for a subset of the arms) is excused; a spend that merely pays a lottery (a
    /// stranger in it, a short output, an extra output) or the proposer's key is not.
    #[test]
    fn authorised_confiscation_vector() {
        authorised_confiscation_cases(
            include_str!("../../tests/vectors/authorised_confiscation.txt"),
            6,
        );
    }

    /// DEP-06 "Authorised confiscation": the base ends at the dispute's last fork point, against
    /// the vector cl-deposits generated from the signet soak's ledger 6056fb38
    /// (tests/vectors/confiscation_past_fault.txt). The operator's chain carries on past the fork
    /// point with the fault itself; the honest rung 1 that confirmed is excused, an amount off by
    /// one is not.
    #[test]
    fn confiscation_past_fault_vector() {
        authorised_confiscation_cases(
            include_str!("../../tests/vectors/confiscation_past_fault.txt"),
            2,
        );
    }

    /// DEP-06 "Authorised confiscation" of a ledger with a cosigned update that breaks a rule,
    /// against the vectors cl-deposits generates (inspect/rule-break-test.lisp): the fault is a
    /// TransferLock whose balance commitment is off, with a transfer pending before it, and in
    /// the second with two updates the operator built on it. A cl-deposits replica refuses the
    /// fault and this one applies it; both rebuild the confiscation from the state before it,
    /// byte for byte. The confiscation that confirmed is excused, one a sat short is not.
    #[test]
    fn confiscation_rule_break_vectors() {
        authorised_confiscation_cases(
            include_str!("../../tests/vectors/confiscation_rule_break_pending.txt"),
            2,
        );
        authorised_confiscation_cases(
            include_str!("../../tests/vectors/confiscation_rule_break_later.txt"),
            2,
        );
    }

    /// DEP-03 §Fee ladder: a confiscation of a vault whose rotation confirmed at a higher rung,
    /// judged after the vault was spent, against the vector cl-deposits generated on regtest
    /// (tests/vectors/confiscation_vault_rung.txt; signet soak 2026-11-08, ledger G). The rung is
    /// read from the spend's input and its value from that output; the real spend is excused, one
    /// a sat short is not.
    #[test]
    fn confiscation_vault_rung_vector() {
        authorised_confiscation_cases(
            include_str!("../../tests/vectors/confiscation_vault_rung.txt"),
            2,
        );
    }

    /// Two members dispute the expiry of the quorum at their fork point, and the operator's chain
    /// goes on to a rotating QuorumBegin: the vault governing the fork point is theirs to
    /// confiscate, the one the later QuorumBegin makes is not (vector cl-deposits generates,
    /// tests/vectors/confiscation_later_vault.txt).
    #[test]
    fn confiscation_later_vault_vector() {
        authorised_confiscation_cases(
            include_str!("../../tests/vectors/confiscation_later_vault.txt"),
            2,
        );
    }

    /// DEP-03 §Arm manifests (ruled 2026-11-15, option A), against the vector cl-deposits
    /// generates (inspect/vectors/confiscation_manifest.txt): authorised_confiscation.txt's
    /// dispute plus a participant's round-1 re-arm signed at the spend's block, pledging an
    /// unknown coin, published after the spend. Each armer's latest arm no longer rebuilds the
    /// confiscation; the arm set its signers used does; a set missing a participant, or naming
    /// the backdated arm, does not.
    #[test]
    fn confiscation_manifest_vector() {
        use bitcoin::hashes::Hash;
        let text = include_str!("../../tests/vectors/confiscation_manifest.txt");
        let mut kv: HashMap<&str, &str> = HashMap::new();
        let mut updates = Vec::new();
        let mut pledges = HashMap::new();
        let mut cases = Vec::new();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let w: Vec<&str> = line.split(' ').collect();
            match w[0] {
                "update" => updates
                    .push(SignedLedgerUpdate::tlv_decode(&hex::decode(w[1]).unwrap()).unwrap()),
                "pledge" => {
                    let txid =
                        Txid::from_byte_array(hex::decode(w[1]).unwrap().try_into().unwrap());
                    pledges.insert(
                        txid,
                        (
                            w[4].parse().unwrap(),
                            w[2].parse().unwrap(),
                            w[3].parse().unwrap(),
                        ),
                    );
                }
                "case" => cases.push((w[1], w[2] == "1", w[3], w[4])),
                k => {
                    kv.insert(k, w[1]);
                }
            }
        }
        let chain = Pledges(pledges);
        let lid: [u8; 32] = hex::decode(kv["ledger"]).unwrap().try_into().unwrap();
        let h: u32 = kv["spend_height"].parse().unwrap();
        assert_eq!(cases.len(), 4);
        let origin = Custody::of(&updates).unwrap().operator();
        let mut history: Vec<SignedLedgerUpdate> = updates
            .iter()
            .filter(|u| u.operator_id == origin)
            .cloned()
            .collect();
        history.sort_by_key(|u| u.sequence_number);
        let grounds = crate::node::armers::GroundsVerdicts::with_verifier(&updates, |b| {
            use crate::node::armers::Verdict;
            match &b.proof.evidence {
                deposits_core::fraud::FraudEvidence::NonConformingUpdate { .. } => {
                    match deposits_core::fraud::verify_non_conforming_update(
                        &b.proof,
                        &history,
                        &deposits_core::dep16::Dep16Authorizer::new(),
                    ) {
                        Ok(()) => (Verdict::Grounded, "its proof verifies".into()),
                        Err(e) => (Verdict::Ungrounded, e),
                    }
                }
                _ => (Verdict::Unknown, "not verified here".into()),
            }
        });
        for (name, excused, manifest, hex_tx) in cases {
            let tx: Transaction =
                bitcoin::consensus::deserialize(&hex::decode(hex_tx).unwrap()).unwrap();
            let v = if manifest == "-" {
                rebuild_matching(
                    &chain,
                    &lid,
                    &updates,
                    bitcoin::Network::Signet,
                    &tx,
                    Some(h),
                    &grounds,
                )
            } else {
                let m = vector_manifest(manifest);
                NamedDispute::of(&updates, &m, Some(h), |u| vector_grounds(u, &updates)).and_then(
                    |d| {
                        rebuild_matching_manifest(
                            &chain,
                            &lid,
                            bitcoin::Network::Signet,
                            &tx,
                            Some(h),
                            &d,
                        )
                        .map(|_| ())
                    },
                )
            };
            assert_eq!(v.is_ok(), excused, "{name}: {v:?}");
        }
    }

    /// A vector's manifest: `armer:seq[:digest]`, comma-separated.
    fn vector_manifest(m: &str) -> Vec<NamedArm> {
        m.split(',')
            .map(|e| {
                let w: Vec<&str> = e.split(':').collect();
                (
                    bitcoin::secp256k1::PublicKey::from_slice(&hex::decode(w[0]).unwrap()).unwrap(),
                    w[1].parse().unwrap(),
                    w.get(2)
                        .map(|d| hex::decode(d).unwrap().try_into().unwrap()),
                )
            })
            .collect()
    }

    thread_local! {
        /// The proofs of a recorded dispute rest on ledgers its vector does not hold; a judge that
        /// had them found every one good (recorded_spends.rs judges the same spend with them).
        static PROVEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Grounds as a node holding the ledger judges them: a carried NonConformingUpdate against the
    /// original operator's chain in `all`.
    fn vector_grounds(
        updates: &[SignedLedgerUpdate],
        all: &[SignedLedgerUpdate],
    ) -> crate::node::armers::GroundsVerdicts {
        use crate::node::armers::Verdict;
        let origin = Custody::of(all).unwrap().operator();
        let mut history: Vec<SignedLedgerUpdate> = all
            .iter()
            .filter(|u| u.operator_id == origin)
            .cloned()
            .collect();
        history.sort_by_key(|u| u.sequence_number);
        crate::node::armers::GroundsVerdicts::with_verifier(updates, |b| match &b.proof.evidence {
            deposits_core::fraud::FraudEvidence::NonConformingUpdate { .. } => {
                match deposits_core::fraud::verify_non_conforming_update(
                    &b.proof,
                    &history,
                    &deposits_core::dep16::Dep16Authorizer::new(),
                ) {
                    Ok(()) => (Verdict::Grounded, "its proof verifies".into()),
                    Err(e) => (Verdict::Ungrounded, e),
                }
            }
            _ if PROVEN.get() => (Verdict::Grounded, "verified when it was recorded".into()),
            _ => (Verdict::Unknown, "not verified here".into()),
        })
    }

    /// The confiscation tiers of the quorum the dispute in `updates` accuses: (CLTV, signers needed).
    fn confiscation_tiers(updates: &[SignedLedgerUpdate]) -> Vec<(u32, usize)> {
        let custody = Custody::of(updates).unwrap();
        let operator = custody.operator();
        let (members, expiry, ruleset) = (updates.iter())
            .filter(|u| custody.on_chain(u))
            .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                Ok(LedgerOperation::QuorumBegin {
                    quorum_members,
                    quorum_expiry,
                    protocol_version,
                    ..
                }) => Some((u.sequence_number, quorum_members, quorum_expiry, protocol_version)),
                _ => None,
            })
            .max_by_key(|q| q.0)
            .map(|(_, m, e, r)| (m, e, r))
            .unwrap();
        let voters = members.iter().filter(|m| m.pubkey != operator).count() + 1;
        let rules = deposits_core::ruleset::resolve_or_current(ruleset.as_deref());
        ((rules.tier_config_factory)(voters, expiry).tiers.iter())
            .filter(|t| !t.requires_tie_breaker)
            .map(|t| (t.timelock_blocks, t.threshold))
            .collect()
    }

    fn authorised_confiscation_cases(text: &str, expected_cases: usize) {
        use bitcoin::hashes::Hash;
        let mut kv: HashMap<&str, &str> = HashMap::new();
        let mut updates = Vec::new();
        let mut pledges = HashMap::new();
        let mut cases = Vec::new();
        // updates the accused signed beside its chain: every case again with each one added
        let mut siblings: Vec<(&str, Vec<SignedLedgerUpdate>)> = Vec::new();
        // the manifest each case was built from
        let mut manifests: HashMap<&str, Vec<NamedArm>> = HashMap::new();
        // what a member signs after the spend: the fork point of the manifest's dispute, the one
        // every entry gives, and the updates
        #[allow(clippy::type_complexity)]
        let mut entries: Vec<(&str, u64, Option<(u64, bool)>, Vec<SignedLedgerUpdate>)> =
            Vec::new();
        // an entry turned up later: `open`, of another shape (no case is excused); `late`, of the
        // dispute's shape, convicting an armer (excused by its manifest where two sign; decision 17,
        // the middle form)
        let mut holes: Vec<(&str, bool, Vec<SignedLedgerUpdate>)> = Vec::new();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let w: Vec<&str> = line.split(' ').collect();
            match w[0] {
                "update" => updates
                    .push(SignedLedgerUpdate::tlv_decode(&hex::decode(w[1]).unwrap()).unwrap()),
                "pledge" => {
                    let txid =
                        Txid::from_byte_array(hex::decode(w[1]).unwrap().try_into().unwrap());
                    pledges.insert(
                        txid,
                        (
                            w[4].parse().unwrap(),
                            w[2].parse().unwrap(),
                            w[3].parse().unwrap(),
                        ),
                    );
                }
                "case" => cases.push((w[1], w[2] == "1", w[3])),
                "arms" => {
                    manifests.insert(w[1], vector_manifest(w[2]));
                }
                "open" | "late" => holes.push((
                    w[1],
                    w[0] == "late",
                    w[2].split(',')
                        .map(|u| SignedLedgerUpdate::tlv_decode(&hex::decode(u).unwrap()).unwrap())
                        .collect(),
                )),
                "entry" => entries.push((
                    w[1],
                    w[2].parse::<u64>().unwrap(),
                    // `<w>` is written only where some entry's case is not excused
                    (w[3].parse::<u64>().ok()).map(|m| (m, w.len() == 5 || w[4] == "1")),
                    w[w.len() - 1]
                        .split(',')
                        .map(|u| SignedLedgerUpdate::tlv_decode(&hex::decode(u).unwrap()).unwrap())
                        .collect(),
                )),
                "sibling" => siblings.push((
                    w[1],
                    w[2].split(',')
                        .map(|u| SignedLedgerUpdate::tlv_decode(&hex::decode(u).unwrap()).unwrap())
                        .collect(),
                )),
                k => {
                    kv.insert(k, w[1]);
                }
            }
        }
        let chain = Pledges(pledges);
        let lid: [u8; 32] = hex::decode(kv["ledger"]).unwrap().try_into().unwrap();
        let h: u32 = kv["spend_height"].parse().unwrap();
        assert_eq!(cases.len(), expected_cases);
        let origin = Custody::of(&updates).unwrap().operator();
        // as a judge reads them (judge_with): no entry signed above the spend's block takes part
        let counted = deposits_core::rotation_order::without_enters_above(&updates, Some(h));
        let grounds = vector_grounds(&counted, &updates);
        for (name, excused, hex_tx) in cases {
            let tx: Transaction =
                bitcoin::consensus::deserialize(&hex::decode(hex_tx).unwrap()).unwrap();
            let v = rebuild_matching(
                &chain,
                &lid,
                &counted,
                bitcoin::Network::Signet,
                &tx,
                Some(h),
                &grounds,
            );
            assert_eq!(v.is_ok(), excused, "{name}: {v:?}");
            let judged =
                |updates: &[SignedLedgerUpdate], fork: Option<u64>, which: &str, excused: bool| {
                    let m = manifests.get(name).unwrap_or(&manifests["exact"]);
                    let d = NamedDispute::of(updates, m, Some(h), |u| vector_grounds(u, updates))
                        .unwrap_or_else(|e| panic!("{name}, with {which}: {e}"));
                    if let Some(f) = fork {
                        let view = dispute_view(&lid, &d[0].updates).unwrap();
                        assert_eq!(
                            dispute_last_valid_sequence(&view),
                            Some(f),
                            "the fork point of the manifest's dispute, with {which}"
                        );
                    }
                    let v = rebuild_matching_manifest(
                        &chain,
                        &lid,
                        bitcoin::Network::Signet,
                        &tx,
                        Some(h),
                        &d,
                    );
                    assert_eq!(
                        v.is_ok(),
                        excused,
                        "{name}, by its manifest, with {which}: {v:?}"
                    );
                };
            if !manifests.is_empty() {
                judged(&updates, None, "nothing", excused);
            }
            // Decision 17 (option 3b): an honest confiscation is still right for its own manifest's
            // arms when an entry nobody built it from turns up later, at a tier of two signers or
            // more; at the one-signature tier the entry stands, or a guilty member could leave out
            // the one that convicts it and take the vault alone.
            let tiers = confiscation_tiers(&updates);
            let needed = |tx: &Transaction| {
                let t = tx.lock_time.to_consensus_u32();
                tiers.iter().find(|(cltv, _)| *cltv == t).map_or(0, |(_, n)| *n)
            };
            for (which, accuses, late) in &holes {
                let with: Vec<SignedLedgerUpdate> = updates.iter().chain(late).cloned().collect();
                judged(&with, None, which, excused && *accuses && needed(&tx) >= 2);
                // the same spend at each other tier: a judge that holds the late entry and one that
                // does not agree wherever two signers are needed
                if excused && !manifests.is_empty() {
                    assert!(tiers.iter().any(|t| t.1 == 1) && tiers.iter().any(|t| t.1 >= 2));
                    for (cltv, n) in &tiers {
                        let mut at = tx.clone();
                        at.lock_time = bitcoin::absolute::LockTime::from_consensus(*cltv);
                        let m = manifests.get(name).unwrap_or(&manifests["exact"]);
                        let by = |ups: &[SignedLedgerUpdate]| {
                            let d = NamedDispute::of(ups, m, Some(h), |u| vector_grounds(u, ups))
                                .unwrap();
                            let net = bitcoin::Network::Signet;
                            rebuild_matching_manifest(&chain, &lid, net, &at, Some(h), &d).is_ok()
                        };
                        assert!(by(&updates), "{name} at the tier of {n}, holding nothing more");
                        // The reviewer's case (2026-12-22), refused under the middle form: at no tier
                        // is the respectful spend excused over a grounded punitive entry (`exact` pays
                        // 8,000 sats to the lottery and 30,314 of the vault's 38,314 back to the
                        // operator's P2WPKH). A proof against an armer that turned up later (`late`)
                        // cuts it from no draw where two sign.
                        assert_eq!(by(&with), *accuses && *n >= 2, "{name} at the tier of {n}, with {which}");
                        if !*accuses {
                            assert_eq!(at.output[1].value.to_sat(), 30_314, "the operator's share");
                        }
                    }
                    // had the late entry's signer been one of the manifest's armers, it plainly held
                    // its entry: left out, it still gives the shape and the accused, at any tier
                    let m = manifests.get(name).unwrap_or(&manifests["exact"]);
                    let mut armers: Vec<bitcoin::secp256k1::PublicKey> =
                        m.iter().map(|a| a.0).collect();
                    armers.extend(late.iter().map(|u| u.operator_id));
                    let theirs: Vec<NamedDispute> =
                        (dispute_readings(&with, Some(m), Some(h), None).unwrap().into_iter())
                            .map(|r| {
                                let all = vector_grounds(&r.counted, &with);
                                let own = vector_grounds(&r.entered, &with);
                                NamedDispute {
                                    manifest: m.clone(),
                                    grounds: own.manifest_only(&r.counted, &all, &armers),
                                    updates: r.updates.clone(),
                                    reading: r,
                                }
                            })
                            .collect();
                    let net = bitcoin::Network::Signet;
                    assert!(
                        rebuild_matching_manifest(&chain, &lid, net, &tx, Some(h), &theirs).is_err(),
                        "{name}, with {which} signed by one of its own armers"
                    );
                }
            }
            for (which, fork_named, fork_every, late) in &entries {
                assert!(late.iter().all(|u| u.verify_authentic().is_ok()));
                for first in [true, false] {
                    let with: Vec<SignedLedgerUpdate> = if first {
                        late.iter().chain(&updates).cloned().collect()
                    } else {
                        updates.iter().chain(late).cloned().collect()
                    };
                    judged(&with, Some(*fork_named), which, excused);
                    let Some((every, bare)) = fork_every else {
                        continue;
                    };
                    let scoped = dispute_in_force(&with, Some(h), None);
                    let view = dispute_view(&lid, &scoped).unwrap();
                    assert_eq!(
                        dispute_last_valid_sequence(&view),
                        Some(*every),
                        "the fork point every entry gives, with {which}"
                    );
                    let p = rebuild_matching(
                        &chain,
                        &lid,
                        &with,
                        bitcoin::Network::Signet,
                        &tx,
                        Some(h),
                        &grounds,
                    );
                    assert_eq!(
                        p.is_ok(),
                        excused && *bare,
                        "{name}, without a manifest, with {which}: {p:?}"
                    );
                }
            }
            for (which, sibling) in &siblings {
                assert!(sibling[0].operator_id == origin || which.starts_with("parity"));
                assert!(sibling.iter().all(|u| u.verify_authentic().is_ok()));
                for first in [true, false] {
                    let mut with = updates.clone();
                    let at = if first { 0 } else { with.len() };
                    with.splice(at..at, sibling.iter().cloned());
                    let p = rebuild_matching(
                        &chain,
                        &lid,
                        &with,
                        bitcoin::Network::Signet,
                        &tx,
                        Some(h),
                        &grounds,
                    );
                    assert_eq!(
                        p.is_ok(),
                        excused,
                        "{name}, with the sibling {which}: {p:?}"
                    );
                }
            }
            // A stranger's own update at sequence 0 under the ledger's id, wherever the relay
            // puts it, changes no verdict. It used to say whose ledger this is: an honest
            // confiscation no longer rebuilt, and its signers stood to be convicted of an
            // unauthorised spend (review 2026-12-16; cl-deposits inspect/reader-poison-test.lisp).
            // Nor does a stranger's own DisputeEnter, below, at or above the dispute's fork point.
            let fork = dispute_last_valid_sequence(&updates).unwrap();
            for lvs in [fork.saturating_sub(1), fork, fork + 1, 1] {
                let Some(enter) = strangers_enter(&updates, lvs) else {
                    continue;
                };
                let mut poisoned = updates.clone();
                poisoned.push(enter);
                let p = rebuild_matching(
                    &chain,
                    &lid,
                    &poisoned,
                    bitcoin::Network::Signet,
                    &tx,
                    Some(h),
                    &grounds,
                );
                assert_eq!(
                    p.is_ok(),
                    excused,
                    "{name}, a stranger's DisputeEnter naming {lvs} (fork point {fork}): {p:?}"
                );
            }
            let stranger = strangers_seq0(&updates[0]);
            for first in [true, false] {
                let mut poisoned = updates.clone();
                poisoned.insert(if first { 0 } else { poisoned.len() }, stranger.clone());
                let p = rebuild_matching(
                    &chain,
                    &lid,
                    &poisoned,
                    bitcoin::Network::Signet,
                    &tx,
                    Some(h),
                    &grounds,
                );
                assert_eq!(
                    p.is_ok(),
                    excused,
                    "{name}, a stranger's sequence 0 {}: {p:?}",
                    if first { "first" } else { "last" }
                );
            }
        }
    }

    /// A stranger's own `QuorumBegin` at a high sequence, naming its own outpoint and feerate,
    /// names neither the ledger's vault nor the feerate of its re-arm transactions.
    #[test]
    fn a_strangers_quorum_begin_names_no_vault_and_no_feerate() {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        use deposits_core::TlvEncode;
        let updates: Vec<SignedLedgerUpdate> =
            include_str!("../../tests/vectors/authorised_confiscation.txt")
                .lines()
                .filter_map(|l| l.strip_prefix("update "))
                .map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h).unwrap()).unwrap())
                .collect();
        let vault = crate::node::vault_watch::current_vault(&updates).unwrap();
        let feerate = crate::node::rearm::rearm_feerate(&updates);
        let (mut z, mut op) = updates
            .iter()
            .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                Ok(op @ LedgerOperation::QuorumBegin { .. }) => Some((u.clone(), op)),
                _ => None,
            })
            .unwrap();
        if let LedgerOperation::QuorumBegin {
            new_outpoint_txid,
            reference_feerate,
            ..
        } = &mut op
        {
            *new_outpoint_txid = [0x77; 32];
            *reference_feerate = Some(999);
        }
        let s = Secp256k1::new();
        let kp = Keypair::from_secret_key(&s, &SecretKey::from_slice(&[0x57; 32]).unwrap());
        z.message = op.tlv_encode();
        z.sequence_number = 1_000_000;
        z.operator_id = kp.public_key();
        z.cosignatures.clear();
        z.content_hash = z.compute_hash();
        z.operator_signature = *s
            .sign_schnorr_no_aux_rand(&Message::from_digest(z.operator_digest()), &kp)
            .as_ref();
        assert!(z.verify_authentic().is_ok());
        let mut with = updates.clone();
        with.push(z);
        // and a ledger not held is read as its chain, not as the set under its tag
        let chain = crate::node::request_handlers::dormancy::proved_chain(
            &with,
            &hex::encode(with[0].ledger_id),
        );
        assert!(!chain.is_empty() && chain.iter().all(|u| u.operator_id != kp.public_key()));
        assert!(chain
            .windows(2)
            .all(|w| w[0].sequence_number <= w[1].sequence_number));
        let headless: Vec<SignedLedgerUpdate> = with
            .iter()
            .filter(|u| u.sequence_number != 0)
            .cloned()
            .collect();
        assert!(crate::node::request_handlers::dormancy::proved_chain(
            &headless,
            &hex::encode(headless[0].ledger_id)
        )
        .is_empty());
        assert_eq!(crate::node::vault_watch::current_vault(&with), Some(vault));
        assert_eq!(crate::node::rearm::rearm_feerate(&with), feerate);
        assert_ne!(feerate, 999);
    }

    /// A stranger's own `DisputeEnter` naming `lvs`, chained to the chain's update there.
    fn strangers_enter(updates: &[SignedLedgerUpdate], lvs: u64) -> Option<SignedLedgerUpdate> {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        use deposits_core::TlvEncode;
        let s = Secp256k1::new();
        let kp = Keypair::from_secret_key(&s, &SecretKey::from_slice(&[0x56; 32]).unwrap());
        let custody = Custody::of(updates)?;
        let at = updates
            .iter()
            .find(|u| u.sequence_number == lvs && custody.on_chain(u))?;
        let (mut z, mut op) =
            updates
                .iter()
                .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                    Ok(op @ LedgerOperation::DisputeEnter { .. }) => Some((u.clone(), op)),
                    _ => None,
                })?;
        if let LedgerOperation::DisputeEnter {
            last_valid_sequence,
            ..
        } = &mut op
        {
            *last_valid_sequence = lvs;
        }
        z.message = op.tlv_encode();
        z.sequence_number = lvs + 1;
        z.previous_hash = at.chain_hash();
        z.operator_id = kp.public_key();
        z.cosignatures.clear();
        z.content_hash = z.compute_hash();
        z.operator_signature = *s
            .sign_schnorr_no_aux_rand(&Message::from_digest(z.operator_digest()), &kp)
            .as_ref();
        assert!(z.verify_authentic().is_ok());
        Some(z)
    }

    fn strangers_seq0(like: &SignedLedgerUpdate) -> SignedLedgerUpdate {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        let s = Secp256k1::new();
        let kp = Keypair::from_secret_key(&s, &SecretKey::from_slice(&[0x55; 32]).unwrap());
        let mut z = like.clone();
        z.sequence_number = 0;
        z.previous_hash = [0; 32];
        z.operator_id = kp.public_key();
        z.cosignatures.clear();
        z.content_hash = z.compute_hash();
        z.operator_signature = *s
            .sign_schnorr_no_aux_rand(&Message::from_digest(z.operator_digest()), &kp)
            .as_ref();
        assert!(z.verify_authentic().is_ok());
        z
    }
}
