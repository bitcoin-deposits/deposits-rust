//! DEP-23 between nodes: what a key of a vault checks before it signs a record or a move.
//!
//! Every check here is made on the replica as it stood before the record (`history`, `state`)
//! and on this node's own chain, through [`Chain`]: the moves are rebuilt, never taken from the
//! request. Mirrors cl-deposits' `expected-ladder`, `check-rotation-rungs`,
//! `check-reserves-outpoint`, `removal-ladder` and `check-removal-move`.

use bitcoin::secp256k1::PublicKey;
use deposits_core::messages::LedgerOperation;
use deposits_core::onevault::RemovalCase;
use deposits_core::types::{LedgerState, SignedLedgerUpdate};
use deposits_core::TlvDecode;

use crate::vault_chain::{
    Chain, ChainVault, Destination, MoveTx, Outpoint, RemovalSpec, RotationSpec, Seats,
    SpentOutput, Splice,
};

/// The vault a ledger names: the one its latest record made.
pub struct NamedVault {
    pub vault: ChainVault,
    pub outpoint: Outpoint,
    /// What it holds, in the chain's base unit.
    pub amount: u64,
    /// The sequence of the record that made it.
    pub record_seq: u64,
}

/// A move as its signers rebuild it.
pub struct Ladder {
    pub rungs: Vec<MoveTx>,
    /// What every rung's signatures commit to of what it spends.
    pub spent: Vec<SpentOutput>,
    pub current: NamedVault,
    pub splice: Option<Splice>,
    pub next: ChainVault,
    /// A removal's amounts (DEP-23 §6); `None` for a rotation.
    pub plan: Option<deposits_core::onevault::RemovalPlan>,
}

/// The fields of a record that make a vault, whichever record it is.
struct VaultRecord {
    members: Vec<PublicKey>,
    standbys: Vec<PublicKey>,
    ledger_hash: [u8; 32],
    new_outpoint_txid: [u8; 32],
    new_outpoint_vout: u32,
    amount: u64,
    collateral_amount: u64,
    rungs: Vec<[u8; 32]>,
}

fn vault_record(op: &LedgerOperation) -> Option<VaultRecord> {
    match op {
        LedgerOperation::QuorumBegin {
            quorum_members,
            quorum_standbys,
            ledger_hash,
            new_outpoint_txid,
            new_outpoint_vout,
            amount,
            collateral_amount,
            rotation_rungs,
            ..
        }
        | LedgerOperation::QuorumRemoval {
            quorum_members,
            quorum_standbys,
            ledger_hash,
            new_outpoint_txid,
            new_outpoint_vout,
            amount,
            collateral_amount,
            rotation_rungs,
            ..
        } => Some(VaultRecord {
            members: quorum_members.iter().map(|m| m.pubkey).collect(),
            standbys: quorum_standbys.iter().map(|m| m.pubkey).collect(),
            ledger_hash: *ledger_hash,
            new_outpoint_txid: *new_outpoint_txid,
            new_outpoint_vout: *new_outpoint_vout,
            amount: *amount,
            collateral_amount: *collateral_amount,
            rungs: if rotation_rungs.is_empty() {
                vec![*new_outpoint_txid]
            } else {
                rotation_rungs.clone()
            },
        }),
        _ => None,
    }
}

/// The rungs a record names (DEP-03 §Fee ladder), rung 0 first.
pub fn record_rungs(op: &LedgerOperation) -> Vec<[u8; 32]> {
    vault_record(op).map(|r| r.rungs).unwrap_or_default()
}

/// The outputs that may hold the vault `op` made: that of each rung it names.
pub(crate) fn vault_outputs(op: &LedgerOperation) -> Vec<Outpoint> {
    vault_record(op)
        .map(|r| {
            let vout = r.new_outpoint_vout;
            r.rungs.iter().map(|txid| Outpoint { txid: *txid, vout }).collect()
        })
        .unwrap_or_default()
}

/// The newest update of `history` that made a vault: a `QuorumBegin` or a `QuorumRemoval`.
pub fn latest_vault_record(
    history: &[SignedLedgerUpdate],
) -> Option<(&SignedLedgerUpdate, LedgerOperation)> {
    history
        .iter()
        .filter_map(|u| {
            let op = LedgerOperation::tlv_decode(&u.message).ok()?;
            vault_record(&op).map(|_| (u, op))
        })
        .max_by_key(|(u, _)| u.sequence_number)
}

fn hex8(b: &[u8]) -> String {
    hex::encode(&b[..b.len().min(8)])
}

thread_local! {
    /// The spend being judged ([`super::Node::answer_rebuilds`]): what each of its inputs
    /// spends, and the sats and the script the proof's evidence says that held (0 and empty
    /// where it says nothing).
    static JUDGED_SPEND: std::cell::RefCell<Vec<(Outpoint, u64, Vec<u8>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// How the error starts of a move that is not built because the spend being judged is not
/// the record's move, whatever our chain shows: a verdict ("not rebuilt"), where any other
/// failure to build is none.
const NOT_THE_MOVE: &str = "not the record's move: ";

/// Run `f` with `inputs` as the spend being judged: the vault a record's move spent is then
/// the rung that spend names, whatever our chain still shows of it.
pub(crate) fn judging_spend<R>(inputs: Vec<(Outpoint, u64, Vec<u8>)>, f: impl FnOnce() -> R) -> R {
    let prev = JUDGED_SPEND.with(|c| c.replace(inputs));
    let r = f();
    JUDGED_SPEND.with(|c| c.replace(prev));
    r
}

/// The vault `history` names, whether or not the move that made it has confirmed: its keys
/// from its record, its outpoint the rung of that record that made it (DEP-03 §Fee ladder).
/// That is the rung whose output our chain holds unspent; else the rung a spend being judged
/// spends; else a rung our chain holds confirmed, spent since; and rung 0 at the recorded
/// amounts when it shows none.
pub fn named_vault(chain: &dyn Chain, history: &[SignedLedgerUpdate]) -> Result<NamedVault, String> {
    let (u, op) = latest_vault_record(history).ok_or("no vault: the ledger has no QuorumBegin")?;
    let r = vault_record(&op).expect("a vault record");
    let vault = chain.make_vault(&Seats {
        members: &r.members,
        standbys: &r.standbys,
        ledger_hash: r.ledger_hash,
    })?;
    let recorded = (r.amount + r.collateral_amount) / 1000;
    let at = |txid: &[u8; 32]| Outpoint {
        txid: *txid,
        vout: r.new_outpoint_vout,
    };
    let mut found = None;
    if r.rungs.len() > 1 {
        for (i, txid) in r.rungs.iter().enumerate() {
            if let Some(info) = chain.unspent_output(&at(txid))? {
                // rung 0 holds the recorded amounts; a higher rung, what the chain says
                found = Some((at(txid), if i == 0 { recorded } else { info.amount }));
                break;
            }
        }
        // what a higher rung's output held, once it is spent
        let held = |o: &Outpoint, said: u64| -> Result<u64, String> {
            if said > 0 {
                return Ok(said);
            }
            chain.output(o)?.map(|out| out.amount).ok_or_else(|| {
                format!(
                    "our chain does not show what rung {} of the record at seq {} paid its vault",
                    hex8(&o.txid),
                    u.sequence_number
                )
            })
        };
        if found.is_none() {
            let judged = JUDGED_SPEND.with(|c| c.borrow().clone());
            for (i, txid) in r.rungs.iter().enumerate() {
                if let Some((o, said, _)) = judged.iter().find(|(o, _, _)| *o == at(txid)) {
                    found = Some((*o, if i == 0 { recorded } else { held(o, *said)? }));
                    break;
                }
            }
        }
        if found.is_none() {
            for (i, txid) in r.rungs.iter().enumerate() {
                if chain.confirmations(txid)?.is_some_and(|n| n >= 1) {
                    let o = at(txid);
                    found = Some((o, if i == 0 { recorded } else { held(&o, 0)? }));
                    break;
                }
            }
        }
    }
    let (outpoint, amount) = found.unwrap_or((at(&r.rungs[0]), recorded));
    Ok(NamedVault {
        vault,
        outpoint,
        amount,
        record_seq: u.sequence_number,
    })
}

/// A splice-in a record names, looked up on our chain: unspent, confirmed to `depth`, and
/// holding what the record says (DEP-20 §4). `depth` is the policy depth of DEP-03
/// §QuorumBegin wherever the record is still to be signed; a final record's splice-in was
/// asked for that depth before it was cosigned, and is asked only to be confirmed.
///
/// A judge of a spend (DEP-06 §Spend challenge) does not ask for it unspent: a move that has
/// confirmed has spent its own splice-in, and a judge that looked for it among the unspent
/// outputs rebuilt no move with a splice-in once it was in a block (signet rehearsal,
/// 2026-12-30: no verdict here, and every cl-deposits key challenged the rotation). It reads
/// what the outpoint held from the spend being judged, whose signatures commit to it, else
/// from the transaction that made it.
fn splice_in(
    chain: &dyn Chain,
    outpoint: &Option<([u8; 32], u32)>,
    amount_msats: &Option<u64>,
    depth: u32,
) -> Result<Option<Splice>, String> {
    let Some((txid, vout)) = outpoint else {
        return if amount_msats.is_some() {
            Err("splice_in_amount_msats without a splice_in_outpoint".into())
        } else {
            Ok(None)
        };
    };
    let o = Outpoint {
        txid: *txid,
        vout: *vout,
    };
    let judged = JUDGED_SPEND.with(|c| c.borrow().clone());
    if !judged.is_empty() {
        let Some((_, said, script)) = judged.iter().find(|(j, _, _)| *j == o) else {
            return Err(format!(
                "{NOT_THE_MOVE}the spend does not spend the splice-in {}:{vout} its record names",
                hex8(txid)
            ));
        };
        let made = if *said > 0 && !script.is_empty() { None } else { chain.output(&o)? };
        let amount = match (*said, &made) {
            (said, _) if said > 0 => said,
            (_, Some(out)) => out.amount,
            _ => {
                return Err(format!(
                    "our chain shows nothing of the splice-in {}:{vout}, spent or not",
                    hex8(txid)
                ))
            }
        };
        if *amount_msats != Some(amount * 1000) {
            return Err(format!("{NOT_THE_MOVE}splice_in_amount_msats is not the outpoint's value"));
        }
        let destination = if script.is_empty() {
            made.map(|out| out.destination).unwrap_or_default()
        } else {
            script.clone()
        };
        return Ok(Some(Splice {
            outpoint: o,
            amount,
            destination,
        }));
    }
    let info = chain
        .unspent_output(&o)?
        .ok_or_else(|| format!("splice-in outpoint {}:{vout} is spent or unknown", hex8(txid)))?;
    let depth = depth.max(1);
    if info.confirmations < depth {
        return Err(format!(
            "not yet: the splice-in outpoint has {} of {depth} confirmations",
            info.confirmations
        ));
    }
    if *amount_msats != Some(info.amount * 1000) {
        return Err("splice_in_amount_msats is not the outpoint's value".into());
    }
    Ok(Some(Splice {
        outpoint: o,
        amount: info.amount,
        destination: info.destination,
    }))
}

fn ids(chain: &dyn Chain, rungs: &[MoveTx]) -> Result<Vec<[u8; 32]>, String> {
    rungs.iter().map(|t| chain.tx_id(t)).collect()
}

fn same_rungs(chain: &dyn Chain, ours: &[MoveTx], theirs: &[MoveTx]) -> Result<bool, String> {
    if ours.len() != theirs.len() {
        return Ok(false);
    }
    for (a, b) in ours.iter().zip(theirs) {
        if chain.tx_unsigned_bytes(a)? != chain.tx_unsigned_bytes(b)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// DEP-03: the rungs of the rotation the `QuorumBegin` `op` (signed at `height`, extending the
/// update whose chain hash is `anchor`) records, built from the replica as it stood before it.
/// The new vault is the one `op`'s own keys and `ledger_hash` give, which must be its
/// `reserves_id`.
pub fn rotation_ladder(
    chain: &dyn Chain,
    history: &[SignedLedgerUpdate],
    state: &LedgerState,
    op: &LedgerOperation,
    height: u32,
    anchor: [u8; 32],
    splice_depth: u32,
) -> Result<Ladder, String> {
    let LedgerOperation::QuorumBegin {
        reserves_id,
        collateral_amount,
        exit_cutoff_height,
        splice_in_outpoint,
        splice_in_amount,
        migration_manifest,
        ..
    } = op
    else {
        return Err("not a QuorumBegin".into());
    };
    let current = named_vault(chain, history)?;
    let splice = splice_in(chain, splice_in_outpoint, splice_in_amount, splice_depth)?;
    let r = vault_record(op).expect("a QuorumBegin");
    let next = chain.make_vault(&Seats {
        members: &r.members,
        standbys: &r.standbys,
        ledger_hash: r.ledger_hash,
    })?;
    if !chain.vault_named(&next, reserves_id) {
        return Err("reserves_id is not the vault of the quorum the QuorumBegin declares".into());
    }
    let extras: Vec<(Destination, u64)> =
        deposits_core::rotation_order::settlement_outputs(state, height, *exit_cutoff_height)
            .0
            .into_iter()
            .map(|(spk, sats)| (spk.to_bytes(), sats))
            .collect();
    let rungs = chain.rotation_rungs(&RotationSpec {
        vault: current.outpoint,
        vault_amount: current.amount,
        voters: current.vault.keys.len(),
        feerate: state.rotation_feerate(),
        new_vault: &next,
        extras: &extras,
        splice: splice.as_ref(),
        anchor,
        collateral_msats: *collateral_amount,
        max_rungs: if migration_manifest.is_empty() {
            chain.max_rungs()
        } else {
            1
        },
    })?;
    let spent = chain.spent_outputs(
        &current.vault,
        &current.outpoint.txid,
        current.amount,
        splice.as_ref(),
    )?;
    Ok(Ladder {
        rungs,
        spent,
        current,
        splice,
        next,
        plan: None,
    })
}

/// DEP-20 §3-4, DEP-23 §11.2: the collateral a rotation into a new vault of `new` sats may
/// declare, as `(least, most, floor)` in msats, for the `QuorumBegin` `op` signed at `height`
/// whose rungs are `ladder`. The floor is what the members it seats ask for (DEP-05).
pub fn rotation_collateral_bounds(
    state: &LedgerState,
    op: &LedgerOperation,
    ladder: &Ladder,
    height: u32,
    new: u64,
) -> (i128, i128, i128) {
    let LedgerOperation::QuorumBegin {
        exit_cutoff_height,
        quorum_members,
        ..
    } = op
    else {
        return (0, 0, 0);
    };
    // DEP-20 §3-4, DEP-23 §11.2: collateral bears the vault's part of the fee and what a higher
    // rung of the last rotation took; reserves fall only by the exits paid out of them.
    let (extras, exits_cost, dorm_cost) =
        deposits_core::rotation_order::settlement_outputs(state, height, *exit_cutoff_height);
    let extras_sum: u64 = extras.iter().map(|(_, a)| a).sum();
    let added = ladder.splice.as_ref().map_or(0, |s| s.amount);
    let vault_sats = ladder.current.amount;
    let fee = (vault_sats + added)
        .saturating_sub(extras_sum)
        .saturating_sub(new)
        .saturating_sub(exits_cost)
        .saturating_sub(dorm_cost);
    let cutoff = exit_cutoff_height
        .unwrap_or(height.saturating_sub(deposits_core::types::EXIT_CUTOFF_MARGIN_BLOCKS));
    let premium = deposits_core::rotation_order::migration_premium_sats(state, cutoff, height);
    let c0 = if state.reserves_amount + state.collateral_amount > 0 {
        1000 * (vault_sats as i128 - fee as i128) - state.reserves_amount as i128
    } else {
        0
    } - 1000 * (dorm_cost + premium) as i128;
    // Where the fee leaves collateral under the floor the seated members ask for (DEP-05),
    // reserves nobody is owed may make it up.
    let seated: Vec<_> = state
        .next_quorum_members
        .iter()
        .filter(|m| quorum_members.iter().any(|q| q.pubkey == m.pubkey))
        .collect();
    let total = 1000 * new as i128;
    let need = (deposits_core::types::collateral_floor_bps(seated.into_iter()) as i128 * total
        + 9999)
        / 10000;
    let paid: i128 = deposits_core::rotation_order::due_exit_entries(state, height, cutoff)
        .iter()
        .map(|e| e.amount as i128)
        .sum::<i128>()
        + deposits_core::rotation_order::dormancy_entries(state, cutoff, 0)
            .iter()
            .map(|e| e.amount as i128)
            .sum::<i128>()
        + deposits_core::rotation_order::migration_entries(state, cutoff, height, 0, 0)
            .0
            .iter()
            .map(|e| e.amount as i128)
            .sum::<i128>();
    let spare = total - (state.total_deposit_balance() as i128 - paid);
    let most = (c0 + 1000 * added as i128).max(need.min(spare));
    (c0, most, need)
}

/// DEP-03 Rotation ordering, step 2: `proposed` (unsigned rungs, rung order) is, byte for
/// byte, the ladder we build for the `QuorumBegin` `op` extending our tip; their ids are
/// `op`'s `rotation_rungs` (rung 0's its new outpoint); every output relays; and rung 0's
/// amounts are `op`'s. The vault's input is signed only once `op` is final, so it has no
/// witness to check; a splice-in's is checked by [`check_quorum_begin`]. A splice-in is
/// `splice_depth` deep.
#[allow(clippy::too_many_arguments)]
pub fn check_rotation_rungs(
    chain: &dyn Chain,
    history: &[SignedLedgerUpdate],
    state: &LedgerState,
    op: &LedgerOperation,
    proposed: &[MoveTx],
    height: u32,
    anchor: [u8; 32],
    splice_depth: u32,
) -> Result<Ladder, String> {
    let LedgerOperation::QuorumBegin {
        spending_txid,
        new_outpoint_txid,
        new_outpoint_vout,
        amount,
        collateral_amount,
        exit_cutoff_height,
        quorum_members,
        ..
    } = op
    else {
        return Err("not a QuorumBegin".into());
    };
    let first = proposed
        .first()
        .ok_or("a rotating QuorumBegin must carry rotation_rungs_tx")?;
    if chain.tx_id(first)? != *new_outpoint_txid || spending_txid != new_outpoint_txid {
        return Err("rung 0 is not the QuorumBegin's new outpoint".into());
    }
    let ladder = rotation_ladder(chain, history, state, op, height, anchor, splice_depth)?;
    if ladder.rungs.is_empty() || !same_rungs(chain, &ladder.rungs, proposed)? {
        return Err(format!(
            "rotation_rungs_tx differ from the DEP-03 ladder we build ({} rungs against {})",
            ladder.rungs.len(),
            proposed.len()
        ));
    }
    if *new_outpoint_vout != chain.vault_vout(&ladder.rungs[0], &ladder.next)? {
        return Err("rung 0 is not the QuorumBegin's new outpoint".into());
    }
    if ids(chain, &ladder.rungs)? != record_rungs(op) {
        return Err("rotation_rungs is not the ladder's txids".into());
    }
    for tx in proposed {
        if let Some(why) = chain.unrelayable(tx) {
            return Err(why);
        }
    }
    let new = chain.vault_value(&ladder.rungs[0], &ladder.next)?;
    if new != (amount + collateral_amount) / 1000 {
        return Err("QuorumBegin amounts do not sum to the rotation's new vault".into());
    }
    let (c0, most, _) = rotation_collateral_bounds(state, op, &ladder, height, new);
    let c = *collateral_amount as i128;
    if c < c0 || c > most {
        return Err(format!(
            "QuorumBegin collateral {c} is outside DEP-20 §3-4's [{c0}, {most}]"
        ));
    }
    Ok(ladder)
}

/// DEP-03 Rotation ordering, step 3, what a key checks of a FINAL `QuorumBegin`'s move before
/// it signs: `proposed` is, byte for byte, the ladder we build from the replica as it stood
/// before the record; its ids are the record's rungs; every rung relays; and the vault it
/// spends is there to spend. The record's amounts were judged when it was cosigned.
pub fn check_signed_rotation(
    chain: &dyn Chain,
    history: &[SignedLedgerUpdate],
    state: &LedgerState,
    op: &LedgerOperation,
    proposed: &[MoveTx],
    height: u32,
    anchor: [u8; 32],
) -> Result<Ladder, String> {
    let ladder = rotation_ladder(chain, history, state, op, height, anchor, 1)?;
    if ladder.rungs.is_empty()
        || !same_rungs(chain, &ladder.rungs, proposed)?
        || ids(chain, &ladder.rungs)? != record_rungs(op)
    {
        return Err("not the ladder the QuorumBegin names".into());
    }
    if chain.unspent_output(&ladder.current.outpoint)?.is_none() {
        return Err("the vault outpoint is spent or unknown".into());
    }
    for tx in &ladder.rungs {
        if let Some(why) = chain.unrelayable(tx) {
            return Err(why);
        }
    }
    Ok(ladder)
}

/// DEP-05 §QuorumBegin, a `QuorumBegin` with no vault to rotate (a ledger's first): its
/// `reserves_id` is the vault of the quorum it declares, and its outpoint, on our chain, is
/// that vault's, confirmed, unspent and worth reserves + collateral.
pub fn check_first_vault(
    chain: &dyn Chain,
    op: &LedgerOperation,
    min_confirmations: u32,
) -> Result<(), String> {
    let LedgerOperation::QuorumBegin { reserves_id, .. } = op else {
        return Err("not a QuorumBegin".into());
    };
    let r = vault_record(op).expect("a QuorumBegin");
    let vault = chain.make_vault(&Seats {
        members: &r.members,
        standbys: &r.standbys,
        ledger_hash: r.ledger_hash,
    })?;
    if !chain.vault_named(&vault, reserves_id) {
        return Err(format!(
            "reserves_id {reserves_id} is not the vault of the quorum the QuorumBegin declares"
        ));
    }
    let o = Outpoint {
        txid: r.new_outpoint_txid,
        vout: r.new_outpoint_vout,
    };
    let info = chain
        .unspent_output(&o)?
        .ok_or("reserves outpoint not found or spent")?;
    if info.destination != vault.destination {
        return Err(format!(
            "reserves outpoint does not pay reserves_id {reserves_id}"
        ));
    }
    let want = (r.amount + r.collateral_amount) / 1000;
    if info.amount != want {
        return Err(format!(
            "reserves outpoint value {} != {want}",
            info.amount
        ));
    }
    let min_confirmations = chain.funding_depth(min_confirmations);
    if info.confirmations < min_confirmations {
        return Err(format!(
            "reserves outpoint has {} confirmations, need {min_confirmations}",
            info.confirmations
        ));
    }
    Ok(())
}

/// A `QuorumBegin` checked against the chain before a key signs it (DEP-23 §3, "the vault is
/// the declared quorum's"): one that rotates a vault against the unsigned rungs the request
/// carries, a first one against its funded outpoint. A vault already spent on chain cannot be
/// rotated: its rungs are signed only after the record is final, so a confirmed spend of it is
/// another's.
#[allow(clippy::too_many_arguments)]
pub fn check_quorum_begin(
    chain: &dyn Chain,
    history: &[SignedLedgerUpdate],
    state: &LedgerState,
    op: &LedgerOperation,
    proposed: &[MoveTx],
    height: u32,
    anchor: [u8; 32],
    min_confirmations: u32,
    splice: &SpliceAsked,
) -> Result<(), String> {
    if let LedgerOperation::QuorumBegin {
        reference_feerate: Some(f),
        ..
    } = op
    {
        if let Some(m) = chain.median_feerate(height) {
            let (lo, hi) = deposits_core::rotation_order::feerate_bounds(m);
            if (*f as u64) < lo || (*f as u64) > hi {
                return Err(format!(
                    "reference feerate {f} outside [{lo}, {hi}] (median {m})"
                ));
            }
        }
    }
    if latest_vault_record(history).is_none() {
        return check_first_vault(chain, op, min_confirmations);
    }
    let named = named_vault(chain, history)?;
    if chain.spent_confirmed(&named.outpoint, &named.vault.destination)? {
        return Err("the vault was spent on chain: no rotation of it can be spent".into());
    }
    let ladder = check_rotation_rungs(
        chain,
        history,
        state,
        op,
        proposed,
        height,
        anchor,
        splice.depth,
    )?;
    // DEP-20 §4: a recorded rotation must be broadcastable. A splice-in whose script is the
    // spent vault's own (a migration output, §8.3) is signed by the vault's keys with the
    // rungs; any other is the operator's own, and its witness for every rung came with the
    // request.
    if let Some(s) = &ladder.splice {
        if s.destination != ladder.current.vault.destination {
            check_splice_witnesses_of(
                chain,
                &ladder.rungs,
                &ladder.spent,
                splice.operator,
                splice.witnesses,
                ("rotation", "operator"),
            )?;
        }
    }
    Ok(())
}

/// What a cosigner of a rotating `QuorumBegin` asks of its splice-in (DEP-20 §4).
pub struct SpliceAsked<'a> {
    /// The policy depth of DEP-03 §QuorumBegin on our network.
    pub depth: u32,
    /// The ledger's operator, whose own key the splice-in pays.
    pub operator: &'a PublicKey,
    /// The request's `splice_witnesses`.
    pub witnesses: Option<&'a serde_json::Value>,
}

/// The `uncredited` amounts of a removal, in recorded order.
fn uncredited_msats(op: &LedgerOperation) -> Vec<u64> {
    match op {
        LedgerOperation::QuorumRemoval { uncredited, .. } => {
            uncredited.iter().map(|(_, a)| *a).collect()
        }
        _ => vec![],
    }
}

/// Where an absent operator's stake returns: the `collateral_return` its last `QuorumBegin`
/// named, or its own key.
fn return_destination(
    chain: &dyn Chain,
    history: &[SignedLedgerUpdate],
    state: &LedgerState,
) -> Result<Destination, String> {
    let named = history
        .iter()
        .rev()
        .filter_map(|u| LedgerOperation::tlv_decode(&u.message).ok())
        .find_map(|op| match op {
            LedgerOperation::QuorumBegin {
                collateral_return, ..
            } => Some(collateral_return),
            _ => None,
        })
        .flatten();
    match named {
        Some(d) => Ok(d),
        None => chain.pay_to_key(
            &state
                .seated_operator()
                .ok_or("no operator to return a stake to")?,
        ),
    }
}

/// DEP-23 §6: the rungs of the move the `QuorumRemoval` `op` records, unsigned, built from the
/// replica as it stood before `op` and anchored at `anchor` (the chain hash `op` extends).
pub fn removal_ladder(
    chain: &dyn Chain,
    history: &[SignedLedgerUpdate],
    state: &LedgerState,
    op: &LedgerOperation,
    anchor: [u8; 32],
    splice_depth: u32,
) -> Result<Ladder, String> {
    let LedgerOperation::QuorumRemoval {
        removed_keys,
        vacate_reason,
        splice_in_outpoint,
        splice_in_amount,
        ..
    } = op
    else {
        return Err("not a QuorumRemoval".into());
    };
    let current = named_vault(chain, history)?;
    let case = state.removal_case(*vacate_reason);
    let left: Vec<PublicKey> = state
        .vault_keys()
        .into_iter()
        .filter(|k| !removed_keys.contains(k))
        .collect();
    // §6: V is what the vault holds on chain, the books less the extra fee of the rung that
    // made it (DEP-03 §Fee ladder). A vault whose value is the books less none of the record's
    // rung fees is not one we build on.
    let books = (state.reserves_amount + state.collateral_amount) / 1000;
    let fees = state.rung_fees();
    let short = match books.checked_sub(current.amount) {
        Some(short) if fees.contains(&short) => short,
        _ => {
            return Err(format!(
                "the vault holds {} sats and the ledger says {books}: no rung of the record that made it leaves that",
                current.amount
            ))
        }
    };
    let splice = splice_in(chain, splice_in_outpoint, splice_in_amount, splice_depth)?;
    let return_to = match case {
        RemovalCase::Absent => Some(return_destination(chain, history, state)?),
        _ => None,
    };
    let uncredited = uncredited_msats(op);
    let plan_at = |short: u64| {
        chain.removal_plan(
            state,
            case,
            &uncredited,
            left.len(),
            splice.as_ref().map_or(0, |s| s.amount * 1000),
            return_to.as_ref(),
            splice.as_ref().map(|s| &s.outpoint),
            short,
        )
    };
    let plan = plan_at(short)?;
    // A replica with no chain takes the lowest rung whose reserves and collateral are the
    // recorded ones (DEP-23 §6): where it would credit otherwise than the rung our chain
    // shows, the record is not one to make or sign.
    for lower in fees.iter().copied().take_while(|f| *f != short) {
        if let Ok(p) = plan_at(lower) {
            if (p.reserves_msats, p.collateral_msats) == (plan.reserves_msats, plan.collateral_msats) {
                if p.credits != plan.credits {
                    return Err(
                        "removal: its amounts do not tell which rung made the vault; it needs a splice-in"
                            .into(),
                    );
                }
                break;
            }
        }
    }
    let r = vault_record(op).expect("a QuorumRemoval");
    let next = chain.make_vault(&Seats {
        members: &r.members,
        standbys: &r.standbys,
        ledger_hash: r.ledger_hash,
    })?;
    let stakes: Vec<Destination> = match case {
        // §6: the shares in the order of the keys on chain
        RemovalCase::Fraud => {
            let mut keys = left.clone();
            keys.sort_by_key(|k| chain.chain_key(k));
            keys.iter()
                .map(|k| chain.pay_to_key(k))
                .collect::<Result<_, _>>()?
        }
        RemovalCase::Absent => return_to.into_iter().collect(),
        _ => vec![],
    };
    let rungs = chain.removal_rungs(&RemovalSpec {
        plan: &plan,
        vault: current.outpoint,
        next: &next,
        stakes: &stakes,
        anchor,
        splice: splice.as_ref(),
    })?;
    let spent = chain.spent_outputs(
        &current.vault,
        &current.outpoint.txid,
        current.amount,
        splice.as_ref(),
    )?;
    Ok(Ladder {
        rungs,
        spent,
        current,
        splice,
        next,
        plan: Some(plan),
    })
}

/// What a key checks of the move before it signs the `QuorumRemoval` `op` onto the update
/// whose chain hash is `tip`: the move `op` names is, id for id, the one §6 builds; its vault
/// is the vault of the keys left; and the vault it spends, and a splice-in `splice_depth`
/// deep, are there to spend.
pub fn check_removal_move(
    chain: &dyn Chain,
    history: &[SignedLedgerUpdate],
    state: &LedgerState,
    op: &LedgerOperation,
    tip: [u8; 32],
    splice_depth: u32,
) -> Result<Ladder, String> {
    let LedgerOperation::QuorumRemoval {
        reserves_id,
        ledger_hash,
        spending_txid,
        new_outpoint_txid,
        new_outpoint_vout,
        ..
    } = op
    else {
        return Err("not a QuorumRemoval".into());
    };
    if *ledger_hash != tip {
        return Err("a removal's ledger_hash is the chain hash it extends".into());
    }
    let ladder = removal_ladder(chain, history, state, op, tip, splice_depth)?;
    if ladder.rungs.is_empty() {
        return Err("the removal leaves nothing to build".into());
    }
    if ids(chain, &ladder.rungs)? != record_rungs(op) {
        return Err("rotation_rungs is not the move DEP-23 §6 builds".into());
    }
    if *new_outpoint_txid != chain.tx_id(&ladder.rungs[0])?
        || *new_outpoint_vout != chain.vault_vout(&ladder.rungs[0], &ladder.next)?
        || spending_txid != new_outpoint_txid
    {
        return Err("rung 0 is not the removal's new outpoint".into());
    }
    if !chain.vault_named(&ladder.next, reserves_id) {
        return Err("reserves_id is not the vault of the keys left".into());
    }
    for tx in &ladder.rungs {
        if let Some(why) = chain.unrelayable(tx) {
            return Err(why);
        }
    }
    if chain.unspent_output(&ladder.current.outpoint)?.is_none() {
        return Err("the vault is spent or unknown".into());
    }
    Ok(ladder)
}

/// A move's witnesses for input 1, by rung: each a list of stack items.
pub type SpliceWitnesses = Vec<Vec<Vec<u8>>>;

/// `splice_witnesses` as a request carries it: for each rung, input 1's witness as an array of
/// hex stack items.
pub fn splice_witnesses_param(witnesses: &SpliceWitnesses) -> serde_json::Value {
    serde_json::json!(witnesses
        .iter()
        .map(|w| w.iter().map(hex::encode).collect::<Vec<_>>())
        .collect::<Vec<_>>())
}

/// DEP-23 §6: what a key checks of a splice-in before it signs the record that names it. The
/// outpoint pays `recorder`'s own key, and `param`, the request's `splice_witnesses`, holds for
/// every one of `rungs` (the move we rebuilt) a witness that spends it as input 1. `spent` is
/// what our own chain shows the rungs spend. Returns the witnesses.
pub fn check_splice_witnesses(
    chain: &dyn Chain,
    rungs: &[MoveTx],
    spent: &[SpentOutput],
    recorder: &PublicKey,
    param: Option<&serde_json::Value>,
) -> Result<SpliceWitnesses, String> {
    check_splice_witnesses_of(chain, rungs, spent, recorder, param, ("removal", "recorder"))
}

/// [`check_splice_witnesses`] for the record `named.0` (a removal, or a rotation: DEP-20 §4),
/// written by `named.1`, whose key is `recorder`.
pub fn check_splice_witnesses_of(
    chain: &dyn Chain,
    rungs: &[MoveTx],
    spent: &[SpentOutput],
    recorder: &PublicKey,
    param: Option<&serde_json::Value>,
    named: (&str, &str),
) -> Result<SpliceWitnesses, String> {
    let (what, who) = named;
    let splice = spent.get(1).ok_or("the move has no splice-in")?;
    if !chain.own_output(recorder, &splice.destination) {
        return Err(format!("the splice-in is not an output of the {who}'s own key"));
    }
    let given = param
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or_else(|| format!("a {what} with a splice-in is asked for with its {who}'s signatures on it (splice_witnesses), and none came"))?;
    if given.len() != rungs.len() {
        return Err(format!(
            "splice_witnesses holds {} witnesses for the move's {} rungs",
            given.len(),
            rungs.len()
        ));
    }
    let mut out = Vec::with_capacity(given.len());
    for (i, (tx, w)) in rungs.iter().zip(given).enumerate() {
        let bad = || format!("the {who}'s signature on the splice-in does not verify for rung {i}");
        let items: Vec<Vec<u8>> = w
            .as_array()
            .filter(|a| !a.is_empty())
            .and_then(|a| {
                a.iter()
                    .map(|v| v.as_str().and_then(|h| hex::decode(h).ok()))
                    .collect()
            })
            .ok_or_else(bad)?;
        let signed = chain.with_input_witness(tx, 1, &items).map_err(|_| bad())?;
        chain
            .verify_own_input(&signed, 1, spent)
            .map_err(|_| bad())?;
        out.push(items);
    }
    Ok(out)
}

/// DEP-23 §5 "the recorder": our place among the keys that may record a removal of `removed`
/// on the tip whose chain hash is `tip`. 0 records now; each later place waits two blocks
/// more. Every node orders the keys alike from the tip they share: by SHA256(tip ‖ key).
pub fn removal_turn(
    state: &LedgerState,
    tip: &[u8; 32],
    removed: &[PublicKey],
    us: &PublicKey,
) -> Option<usize> {
    use bitcoin::hashes::{sha256, Hash};
    let mut keys: Vec<PublicKey> = state
        .vault_keys()
        .into_iter()
        .filter(|k| !removed.contains(k))
        .collect();
    keys.sort_by_key(|k| {
        let mut b = tip.to_vec();
        b.extend_from_slice(&k.serialize());
        sha256::Hash::hash(&b).to_byte_array()
    });
    // our key by x: a header's parity byte says nothing of who we are (DEP-02)
    keys.iter()
        .position(|k| deposits_core::acceptance::same_party(k, us))
}

/// Blocks each vault key waits on the key before it before it records a removal itself.
pub const REMOVAL_TURN_BLOCKS: u32 = 2;

/// Our replica of a ledger as it stood before sequence `seq`: its updates below `seq` and the
/// state they fold to. A removal extends the ledger's last conforming update (DEP-06 "What a
/// removal extends"), which may lie below our tip. `Err` names a replica that has not reached
/// `seq - 1` as "not yet".
pub fn replica_before(
    handler: &crate::handler::DepositsHandler,
    ledger_id: &str,
    seq: u64,
) -> Result<(Vec<SignedLedgerUpdate>, LedgerState), String> {
    let (pre, live, applied) = {
        let ledgers = handler.ledgers.lock().unwrap();
        let arc = ledgers.get(ledger_id).ok_or("ledger not locally held")?;
        let l = arc.read().unwrap();
        let applied = l.history.last().is_some_and(|u| u.sequence_number >= seq);
        let pre: Vec<SignedLedgerUpdate> = l
            .history
            .iter()
            .filter(|u| u.sequence_number < seq)
            .cloned()
            .collect();
        (pre, l.state.clone(), applied)
    };
    let history = handler.complete_history(ledger_id, pre);
    let tip = history.last().map_or(0, |u| u.sequence_number);
    if history.is_empty() || tip + 1 < seq {
        return Err(format!(
            "not yet: our replica is at seq {tip}, behind seq {seq}; catching up, retry"
        ));
    }
    let state = if !applied {
        live
    } else if let Some(st) = handler.persisted_state_before(ledger_id, seq) {
        st
    } else {
        let mut st = LedgerState::new(
            history[0].operator_id,
            live.reserves_key.clone(),
            live.genesis_block,
        );
        for u in &history {
            st.apply_update_in_place(u)
                .map_err(|e| format!("replay below seq {seq}: {e}"))?;
        }
        st
    };
    Ok((history, state))
}

/// DEP-23 §5, §8.4 on a replica: take a `QuorumRemoval` or an `OperatorSeat` the vault's keys
/// signed. It is recorded by a key of the vault, carries the signatures §4 asks, and extends
/// the replica as it stood before its sequence: what we held from that sequence on (the
/// removed operator's faulty updates) leaves the replica. Returns the replica it makes, its
/// history whole and its state, for the ledger's actor to install; `None` when we hold it.
pub fn judge_vault_record(
    handler: &crate::handler::DepositsHandler,
    ledger_id: &str,
    update: &SignedLedgerUpdate,
) -> Result<Option<(Vec<SignedLedgerUpdate>, LedgerState)>, String> {
    let op = LedgerOperation::tlv_decode(&update.message).map_err(|e| e.to_string())?;
    if !matches!(
        op,
        LedgerOperation::QuorumRemoval { .. } | LedgerOperation::OperatorSeat { .. }
    ) {
        return Err("not a record a vault key records".into());
    }
    let arc = {
        let ledgers = handler.ledgers.lock().unwrap();
        ledgers.get(ledger_id).ok_or("ledger not locally held")?.clone()
    };
    if arc.read().unwrap().history.iter().any(|u| {
        u.sequence_number == update.sequence_number
            && u.message == update.message
            && u.operator_signature == update.operator_signature
    }) {
        return Ok(None);
    }
    let (history, state) = match replica_before(handler, ledger_id, update.sequence_number) {
        Ok((history, state)) if state.chain_tip_hash == update.previous_hash => (history, state),
        // DEP-06 §Acting on a proof: a removal that extends a branch of the operator's our
        // copy did not take (after an equivocation, the one that was built on), which we hold
        // cosigned and conforming link by link, is judged on the ledger as it stood there
        held => match super::built_on::branch_to(handler, ledger_id, update) {
            Ok(on_branch) => on_branch,
            Err(why) => {
                return Err(match held {
                    Ok((_, state)) => format!(
                        "it follows {}, our replica holds {} below it ({why})",
                        hex8(&update.previous_hash),
                        hex8(&state.chain_tip_hash)
                    ),
                    Err(e) => e,
                })
            }
        },
    };
    if !state.is_one_vault() || !of_party(&state.vault_keys(), &update.operator_id) {
        return Err("its recorder holds no key of the vault".into());
    }
    if !update.verify_hash() || update.verify_operator_signature().is_err() {
        return Err("its recorder's signature does not verify".into());
    }
    let need = state.cosign_requirement(&op, update.block_height);
    if !need.allowed {
        return Err("no such record is asked of the vault's keys now".into());
    }
    update
        .verify_cosign_signatures(&need.signers, need.required)
        .map_err(|e| format!("it is not final: {e}"))?;
    let mut next = state;
    next.apply_update_in_place(update)
        .map_err(|e| format!("it does not conform: {e}"))?;
    // §4, §5: a removal goes against the vault that is on chain. Final as it is, one that
    // passes over the record of another vault stands only where that record's move was not sent.
    let dropped: Vec<SignedLedgerUpdate> = {
        let kept: std::collections::HashSet<[u8; 32]> =
            history.iter().map(|u| u.chain_hash()).collect();
        let l = arc.read().unwrap();
        let first = history.first().map_or(0, |u| u.sequence_number);
        (l.history.iter())
            .filter(|u| u.sequence_number >= first && !kept.contains(&u.chain_hash()))
            .cloned()
            .collect()
    };
    if let Err(e) = super::unsent::may_pass_over(handler, ledger_id, update, &dropped) {
        super::unsent::note_refused(handler.node_dir(), ledger_id, update, &dropped);
        return Err(e);
    }
    Ok(Some((
        history.into_iter().chain([update.clone()]).collect(),
        next,
    )))
}

/// Whether `chain`, a whole chain of `ledger_id` read from the relays, may take our copy's place
/// where a `QuorumRemoval` leads it off ours: as [`judge_vault_record`] asks of the removal.
pub(crate) fn chain_may_replace(
    handler: &crate::handler::DepositsHandler,
    ledger_id: &str,
    chain: &[SignedLedgerUpdate],
) -> Result<(), String> {
    let kept: std::collections::HashSet<[u8; 32]> = chain.iter().map(|u| u.chain_hash()).collect();
    let (ours, dropped) = {
        let ledgers = handler.ledgers.lock().unwrap();
        let arc = ledgers.get(ledger_id).ok_or("ledger not locally held")?;
        let l = arc.read().unwrap();
        if !l.state.is_one_vault() {
            return Ok(());
        }
        let ours: std::collections::HashSet<[u8; 32]> =
            l.history.iter().map(|u| u.chain_hash()).collect();
        let dropped: Vec<SignedLedgerUpdate> =
            l.history.iter().filter(|u| !kept.contains(&u.chain_hash())).cloned().collect();
        (ours, dropped)
    };
    let Some(from) = dropped.first().map(|u| u.sequence_number) else {
        return Ok(());
    };
    let removal = (chain.iter())
        .filter(|u| u.sequence_number >= from && !ours.contains(&u.chain_hash()))
        .find(|u| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::QuorumRemoval { .. })
            )
        });
    match removal {
        Some(u) => super::unsent::may_pass_over(handler, ledger_id, u, &dropped),
        None => Ok(()),
    }
}

/// Where a succession stands (DEP-23 §8.1 to §8.3), on our own chain and replica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessionRound {
    /// The round under way, from 1.
    pub round: u32,
    /// Its deciding block's height, `D_r`.
    pub deciding: u32,
    /// That block's hash and the key it draws: `None` while the block is not `final_depth`
    /// deep, or when no key can be drawn.
    pub drawn: Option<([u8; 32], PublicKey)>,
    /// The content hash of the `QuorumRemoval` that vacated the ledger.
    pub removal_hash: [u8; 32],
}

/// What the ended rounds of a succession were read from: the replica's chain tip, the height
/// the removal's move confirmed at, the staging we cosigned complete, and the chain's windows.
type RoundsStamp = ([u8; 32], u32, Option<(PublicKey, u32)>, u32, u32, u32);

/// The rounds of one ledger's succession that have ended, oldest first: each its deciding
/// block, the height it ended at and the key it drew. A round that has ended reads the same
/// ever after from the same replica and the same confirmed move, and working one out folds the
/// ledger again; a ledger nobody takes gains a round every succession window, and each pass of
/// the vault duties worked out all of them, for every such ledger. Under another stamp the
/// rounds are worked out afresh.
#[derive(Default)]
pub struct EndedRounds {
    stamp: Option<RoundsStamp>,
    rounds: Vec<(u32, u32, Option<PublicKey>)>,
}

fn ended_rounds() -> &'static std::sync::Mutex<std::collections::HashMap<String, EndedRounds>> {
    static S: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, EndedRounds>>> =
        std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

fn cosigned_stagings() -> &'static std::sync::Mutex<std::collections::HashMap<String, (PublicKey, u32)>>
{
    static S: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, (PublicKey, u32)>>> =
        std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

/// §8.4: we are about to cosign `op`, an update of the operator of `state` at `height`. When
/// that operator was drawn and has not rotated, keep whether its staging stands complete,
/// below `D + s`, after `op`: our replica may not hold the update yet, or ever, and we still
/// sign no `OperatorSeat` that reads the round as ended at `D + s`.
pub(crate) fn note_cosigned_staging(
    data_dir: &std::path::Path,
    ledger_id: &str,
    state: &LedgerState,
    op: &LedgerOperation,
    height: u32,
) {
    let Some(seated) = &state.seated else {
        return;
    };
    if height >= seated.height + deposits_core::onevault::SUCCESSION_BLOCKS
        || !matches!(
            op,
            LedgerOperation::QuorumAddMember { .. } | LedgerOperation::QuorumRemoveMember { .. }
        )
    {
        return;
    }
    let key = grounds_key(data_dir, ledger_id);
    let mut all = cosigned_stagings().lock().unwrap();
    if state.staging_completes(op) {
        all.insert(key, (seated.key, seated.height));
    } else {
        all.remove(&key);
    }
}

/// The newest update of `history` signed below `height`: its sequence.
fn seq_below_height(history: &[SignedLedgerUpdate], height: u32) -> Option<u64> {
    (history.iter().rev())
        .find(|u| u.block_height < height)
        .map(|u| u.sequence_number)
}

/// DEP-23 §8.1 to §8.3 on our own chain and replica, at chain height `height`: the round a
/// vacancy of `state`'s ledger is in, its deciding block and the key that block draws.
/// `history` folds to `state`; `at` gives the ledger as it stood after a sequence of it.
/// `Ok(None)`: the ledger is in no succession, or the vacating removal's move has not
/// confirmed. Mirrors cl-deposits' `succession-round` and `round-progress`.
pub fn succession_round(
    chain: &dyn Chain,
    history: &[SignedLedgerUpdate],
    state: &LedgerState,
    at: &dyn Fn(u64) -> Result<LedgerState, String>,
    cosigned: Option<(PublicKey, u32)>,
    height: u32,
    mut kept: Option<&mut EndedRounds>,
) -> Result<Option<SuccessionRound>, String> {
    use deposits_core::acceptance::same_party;
    let decode = |u: &SignedLedgerUpdate| LedgerOperation::tlv_decode(&u.message).ok();
    let vacated = |u: &&SignedLedgerUpdate| {
        matches!(
            decode(u),
            Some(LedgerOperation::QuorumRemoval {
                vacate_reason: Some(_),
                ..
            })
        )
    };
    let removal = match (&state.vacant, &state.seated) {
        (Some(v), _) => history.iter().find(|u| u.sequence_number == v.seq),
        // a seated winner that has not rotated: the vacancy is the one it was drawn in
        (None, Some(_)) => history.iter().rev().find(vacated),
        (None, None) => return Ok(None),
    };
    let removal = removal.ok_or("we do not hold the removal that vacated the ledger")?;
    let removal_op = decode(removal).ok_or("the vacating removal does not decode")?;
    let mut moved = None;
    for id in record_rungs(&removal_op) {
        if let Some(h) = chain.tx_height(&id)? {
            moved = Some(h);
            break;
        }
    }
    let Some(moved) = moved else {
        return Ok(None);
    };
    let (d, s, w) = (
        chain.final_depth(),
        chain.succession_blocks(),
        chain.key_notice_blocks(),
    );
    let tip = history.last().map_or(0, |u| u.sequence_number);
    let ledger_at = |seq: u64| -> Result<LedgerState, String> {
        if seq >= tip {
            Ok(state.clone())
        } else {
            at(seq)
        }
    };
    let mut drawn: Vec<PublicKey> = Vec::new();
    let mut deciding = moved + d;
    let mut first = 1u32;
    // the rounds kept as ended, while they were read from what we read now; a round has ended
    // for `height` when `height` has reached its end, and the ones before it too
    let stamp: RoundsStamp = (state.chain_tip_hash, moved, cosigned, d, s, w);
    if let Some(k) = kept.as_deref_mut() {
        if k.stamp != Some(stamp) {
            *k = EndedRounds {
                stamp: Some(stamp),
                rounds: Vec::new(),
            };
        }
        for (_, end, winner) in k.rounds.iter().take_while(|r| r.1 <= height) {
            drawn.extend(*winner);
            deciding = *end;
            first += 1;
        }
    }
    for round in first.. {
        let here = |drawn| SuccessionRound {
            round,
            deciding,
            drawn,
            removal_hash: removal.content_hash,
        };
        if height < deciding + d {
            return Ok(Some(here(None)));
        }
        // §8.2: the vault as it stands below D_r
        let l = ledger_at(
            seq_below_height(history, deciding)
                .unwrap_or(0)
                .max(removal.sequence_number),
        )?;
        let (candidates, _) = l.succession_candidates(&drawn);
        let hash = chain
            .block_hash(deciding)?
            .ok_or(format!("no block at height {deciding} in our chain view"))?;
        let winner = deposits_core::onevault::draw_winner(&state.ledger_id, &hash, &candidates);
        // §8.1: what the ledger holds of the winner's round, by the heights its updates
        // were signed at
        let (mut staged, mut rotated) = (false, false);
        if let Some(winner) = &winner {
            let seat = history.iter().rev().find(|u| {
                same_party(&u.operator_id, winner)
                    && u.block_height < deciding + s
                    && matches!(
                        decode(u),
                        Some(LedgerOperation::OperatorSeat { deciding_block_height, .. })
                            if deciding_block_height == deciding
                    )
            });
            if let Some(seat) = seat {
                staged = match seq_below_height(history, deciding + s) {
                    Some(n) if n >= seat.sequence_number => deposits_core::types::staged_full(
                        &ledger_at(n)?.next_quorum_members,
                        winner,
                    ),
                    _ => false,
                } || cosigned
                    .is_some_and(|(k, h)| same_party(&k, winner) && h == deciding);
                rotated = history.iter().any(|u| {
                    u.sequence_number > seat.sequence_number
                        && same_party(&u.operator_id, winner)
                        && matches!(decode(u), Some(LedgerOperation::QuorumBegin { .. }))
                });
            }
        }
        match deposits_core::onevault::round_end(deciding, winner.is_some(), staged, rotated) {
            Some(end) if height >= end => {
                if let Some(k) = kept.as_deref_mut() {
                    if k.rounds.len() + 1 == round as usize {
                        k.rounds.push((deciding, end, winner));
                    }
                }
                drawn.extend(winner);
                deciding = end;
            }
            _ => return Ok(Some(here(winner.map(|k| (hash, k))))),
        }
    }
    unreachable!("a round returns or moves on")
}

impl super::Node {
    /// The chain this node's ledgers keep their vaults on. The one place the node names it:
    /// everything DEP-23 asks of a chain goes through the [`Chain`] it returns.
    pub(crate) fn chain(&self) -> std::sync::Arc<dyn Chain> {
        std::sync::Arc::new(crate::vault_chain::BitcoinChain::new(
            self.wallet.network(),
            self.wallet.chain_backend(),
        ))
    }

    /// What signs a move with our key: the node's signer, by a BIP-340 signature of the ledger
    /// key.
    pub(crate) fn sign_on_chain(&self, digest: &[u8; 32]) -> Result<Vec<u8>, String> {
        use deposits_signer_api::{SigPurpose, SignContext};
        self.handler
            .signer
            .bip340_sign(&SignContext::no_ledger(SigPurpose::OnchainSighash), digest)
            .map(|s| s.to_vec())
            .map_err(|e| format!("sign: {e}"))
    }
}

impl super::Node {
    /// [`replica_before`], queueing a replica that is behind for the background gap-fill.
    pub(crate) fn replica_before(
        &self,
        ledger_id: &str,
        seq: u64,
    ) -> Result<(Vec<SignedLedgerUpdate>, LedgerState), String> {
        let r = replica_before(&self.handler, ledger_id, seq);
        if r.as_ref().is_err_and(|e| e.starts_with("not yet")) {
            self.stale_joined_ledgers
                .lock()
                .unwrap()
                .insert(ledger_id.to_string());
        }
        r
    }

    /// [`succession_round`] of `ledger_id`, whose replica `history` folds to `state`, at chain
    /// height `height`.
    pub(crate) fn succession_on(
        &self,
        ledger_id: &str,
        history: &[SignedLedgerUpdate],
        state: &LedgerState,
        height: u32,
    ) -> Result<Option<SuccessionRound>, String> {
        let at = |seq: u64| replica_before(&self.handler, ledger_id, seq + 1).map(|(_, st)| st);
        let cosigned = (cosigned_stagings().lock().unwrap())
            .get(&grounds_key(&self.data_dir, ledger_id))
            .copied();
        // taken out while the rounds are worked out, so nothing is held across the fold and
        // the chain's answers; two callers at once each work them out, and one's are kept
        let key = grounds_key(&self.data_dir, ledger_id);
        let mut kept = (ended_rounds().lock().unwrap().remove(&key)).unwrap_or_default();
        let chain = self.chain();
        let r = succession_round(&*chain, history, state, &at, cosigned, height, Some(&mut kept));
        // every reading in a test is made twice, from the kept rounds and afresh
        #[cfg(test)]
        {
            let fresh = succession_round(&*chain, history, state, &at, cosigned, height, None);
            assert_eq!(
                format!("{r:?}"),
                format!("{fresh:?}"),
                "rounds kept as ended read differently from rounds worked out afresh"
            );
        }
        ended_rounds().lock().unwrap().insert(key, kept);
        r
    }

    /// DEP-23 §5 and §8.4: what a key of the vault verifies, on its own replica and chain,
    /// before it cosigns a `QuorumRemoval` or an `OperatorSeat` that `recorder`, a key of the
    /// vault, asks it to sign. Mirrors the removal and seat branches of cl-deposits'
    /// `handle-cosign`.
    pub(crate) async fn check_vault_record(
        &self,
        ledger_id: &str,
        fields: &deposits_core::types::CosignData<'_>,
        op: &LedgerOperation,
        recorder: Option<PublicKey>,
        heard: bool,
        splice_witnesses: Option<&serde_json::Value>,
    ) -> Result<(), String> {
        let recorder = recorder.ok_or("no recorder: a vault key records this, and is named")?;
        // §5, DEP-06 §Acting on a proof: a removal extends the last conforming update by what
        // we hold after judging the proofs it carries.
        if !heard && matches!(op, LedgerOperation::QuorumRemoval { .. }) {
            self.hear_removal(ledger_id, fields, op).await?;
        }
        let (history, state) = self.replica_before(ledger_id, fields.sequence_number)?;
        if state.chain_tip_hash != fields.previous_hash {
            return Err(format!(
                "the record does not extend our replica at seq {}: it follows {}, we hold {}",
                fields.sequence_number.saturating_sub(1),
                hex8(&fields.previous_hash),
                hex8(&state.chain_tip_hash),
            ));
        }
        if !state.is_one_vault() {
            return Err("the ledger keeps no vault of its quorum's".into());
        }
        if !of_party(&state.vault_keys(), &recorder) {
            return Err("the recorder holds no key of the vault".into());
        }
        let need = state.cosign_requirement(op, fields.block_height);
        if !need.allowed || !of_party(&need.signers, &self.node_id) {
            return Err("DEP-23 §4 does not ask this key to sign the record".into());
        }
        // The ledger's own rules, as every replica will fold them, recorded by `recorder`.
        let ctx = deposits_core::types::ApplyCtx {
            height: fields.block_height,
            seq: fields.sequence_number,
            hash: [0u8; 32],
            operator: Some(recorder),
        };
        let violations = deposits_core::types::with_apply_ctx(ctx, || {
            state.check_speculative_at(
                op,
                &deposits_core::dep16::Dep16Authorizer::new(),
                fields.block_height,
                fields.block_height,
            )
        });
        if !violations.is_empty() {
            return Err(format!("the record does not conform: {violations:?}"));
        }
        let chain = self.chain();
        match op {
            LedgerOperation::QuorumRemoval {
                removed_keys,
                removal_proofs,
                vacate_reason,
                ..
            } => {
                if of_party(removed_keys, &recorder) {
                    return Err("the recorder is among the keys the removal removes".into());
                }
                // §5 check 1, the evidence: every proof it carries verified here, by the
                // verifier a broadcast proof meets, and the update it extends is the last
                // conforming one by what we hold ([`Self::hear_removal`], above or by our
                // caller).
                let _ = removal_proofs;
                // §5 check 3, a signer's part: we say an operator is absent only of a replica
                // we hold whole. The heights are the fold's to check.
                // And a removal passes over the record of a vault only when, on our chain too, no
                // rung of its move was sent ([`super::unsent`]).
                let passes = self.passed_over_by(ledger_id, fields.sequence_number)?;
                if *vacate_reason == Some(2) {
                    self.check_absent(ledger_id, &state, passes.as_ref(), fields.block_height)
                        .await?;
                }
                if *vacate_reason == Some(3) && passes.is_some() {
                    self.check_expired_there(ledger_id, fields.block_height)?;
                }
                let ladder = check_removal_move(
                    &*chain,
                    &history,
                    &state,
                    op,
                    fields.previous_hash,
                    self.deposit_depth(),
                )?;
                // §6: we are bound by the record once we sign it (§4), so input 1 is signed
                // first, by its recorder, for every rung
                if ladder.splice.is_some() {
                    check_splice_witnesses(
                        &*chain,
                        &ladder.rungs,
                        &ladder.spent,
                        &recorder,
                        splice_witnesses,
                    )?;
                }
                // §4: signed, it binds us: nothing more on the branch it passes over
                if let Some(u) = &passes {
                    super::unsent::note_signed(&self.data_dir, ledger_id, u);
                }
            }
            LedgerOperation::OperatorSeat {
                removal_hash,
                deciding_block_hash,
                deciding_block_height,
            } => {
                // §8.4, on our own chain and replica: the round the succession is in, every
                // earlier round having ended as §8.1 says, and the key its block draws.
                let height = chain.height()?;
                let round = self
                    .succession_on(ledger_id, &history, &state, height)?
                    .ok_or("the ledger is in no succession, or the removal's move is not confirmed on our chain")?;
                if round.removal_hash != *removal_hash {
                    return Err("removal_hash is not the removal that vacated the ledger".into());
                }
                if *deciding_block_height != round.deciding {
                    return Err(format!(
                        "deciding_block_height {deciding_block_height} is not round {}'s {}",
                        round.round, round.deciding
                    ));
                }
                let (hash, winner) = round.drawn.ok_or(format!(
                    "round {}'s deciding block is not final yet, or draws no key",
                    round.round
                ))?;
                if hash != *deciding_block_hash {
                    return Err(format!(
                        "deciding_block_hash is not our block at height {}",
                        round.deciding
                    ));
                }
                // the winner is drawn by its 33 bytes as the vault's record wrote them; who
                // recorded is asked by x (§8.3)
                if !deposits_core::acceptance::same_party(&winner, &recorder) {
                    return Err(format!(
                        "round {} draws {}, not {}",
                        round.round,
                        hex8(&winner.serialize()),
                        hex8(&recorder.serialize())
                    ));
                }
            }
            _ => return Err("not a record a vault key records".into()),
        }
        Ok(())
    }
}

impl super::Node {
    /// What a removal at `seq` passes over: the unsent vault records of our copy from `seq` on,
    /// by our own chain. `None` when it passes over no vault record; an error when it passes
    /// over one that counts.
    pub(crate) fn passed_over_by(
        &self,
        ledger_id: &str,
        seq: u64,
    ) -> Result<Option<super::unsent::Unsent>, String> {
        let newest = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .and_then(|a| latest_vault_record(&a.read().unwrap().history).map(|(u, _)| u.sequence_number));
        if newest.is_none_or(|n| n < seq) {
            return Ok(None);
        }
        match super::unsent::unsent_in(&self.handler, ledger_id, None)? {
            Some(u) if u.seq >= seq => Ok(Some(u)),
            _ => Err(format!(
                "it is below the record that made the ledger's vault (seq {}), whose move our \
                 chain does not show unsent",
                newest.unwrap_or(0)
            )),
        }
    }

    /// §5 check 3, §10: we say the operator of `ledger_id` is absent at `height` only of a copy
    /// the relays show whole, asked by the operator's name. `state` is the ledger at the update
    /// the removal extends, which is our copy's tip, or the update before `passes`, the records
    /// of moves never sent: then the operator was silent for the period since the newest update
    /// we know of it, the ones it recorded there included.
    pub(crate) async fn check_absent(
        &self,
        ledger_id: &str,
        state: &LedgerState,
        passes: Option<&super::unsent::Unsent>,
        height: u32,
    ) -> Result<(), String> {
        let operator = state
            .seated_operator()
            .ok_or("the ledger has no operator to attest absent")?;
        let (next, tip) = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .map(|a| {
                let l = a.read().unwrap();
                (l.next_sequence(), l.state.chain_tip_hash)
            })
            .ok_or("ledger not locally held")?;
        if passes.is_none() && next != state.sequence + 1 {
            return Err(format!(
                "our copy runs past seq {}: we do not attest its operator absent",
                state.sequence
            ));
        }
        if self.stale_joined_ledgers.lock().unwrap().contains(ledger_id) {
            return Err("our replica is not current: we do not attest its operator absent".into());
        }
        if passes.is_some() {
            let last = super::unsent::last_signed_height(&self.handler, ledger_id, &operator);
            if height < last + deposits_core::onevault::INACTIVITY_BLOCKS {
                return Err(format!(
                    "the operator recorded at height {last}, on a record the removal passes over: \
                     it is not absent for the period at {height}"
                ));
            }
        }
        let read = tokio::time::timeout(
            ABSENCE_READ,
            crate::nostr::updates_at_seq_by(
                self.nostr.fetch_client(),
                ledger_id,
                next,
                Some(operator.x_only_public_key().0),
                2_000,
                32 << 20,
            ),
        )
        .await
        .map_err(|_| "it took too long".to_string())
        .and_then(|r| r.map_err(|e| e.to_string()));
        absence_read(read, &operator, tip)
    }

    /// §5 check 4, of a removal that passes over records of moves never sent: the quorum the
    /// operator declared there has lapsed too at `height`, or it still operates within a term.
    pub(crate) fn check_expired_there(&self, ledger_id: &str, height: u32) -> Result<(), String> {
        let expiry = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .and_then(|a| a.read().unwrap().state.quorum_expiry);
        match expiry {
            Some(e) if e > height => Err(format!(
                "the quorum its operator declared since runs to height {e}: it has not lapsed"
            )),
            _ => Ok(()),
        }
    }

    /// DEP-23 §5 check 1 and DEP-06 §Acting on a proof, for a `QuorumRemoval` we are asked to
    /// sign: judge the proofs it carries as we would any proof we receive, the lowest
    /// sequence first, and keep what they show; then hold the removal to the update it may
    /// extend by what we hold ("a key signs it only when it extends the last conforming update
    /// by what the key holds after judging those proofs"). Where that update is on a branch
    /// our copy did not take, or runs past it, our copy takes it. Mirrors cl-deposits'
    /// `hear-removal-proofs` and `settle-equivocation`.
    /// DEP-23 §5 check 1: a `QuorumRemoval` that carries a proof that a spend challenge lapsed
    /// is signed at or past the end of the window the proof states, its challenge's signed
    /// height plus the spent ledger's window, which our whole copy of that ledger tells.
    /// Without that copy we cannot tell, and neither record nor sign it. Mirrors the lapse
    /// check of cl-deposits' `check-removal-proofs`.
    pub(crate) async fn removal_not_early(
        &self,
        op: &LedgerOperation,
        height: u32,
    ) -> Result<(), String> {
        use deposits_core::fraud::{FraudEvidence, FraudProof};
        let named = |p: &FraudProof| match &p.evidence {
            FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id,
                governing_quorumbegin_seq,
                challenge_update: Some(_),
                ..
            } => Some((spent_ledger_id.clone(), *governing_quorumbegin_seq)),
            _ => None,
        };
        let mut windows: std::collections::HashMap<(String, u64), u32> =
            std::collections::HashMap::new();
        for (id, seq) in deposits_core::fraud::carried_proofs(op).iter().filter_map(named) {
            let held = self.handler.ledgers.lock().unwrap().contains_key(&id);
            if !held {
                continue;
            }
            let mut whole = self.whole_replica(&id).await;
            whole.sort_by_key(|u| u.sequence_number);
            if whole.first().is_some_and(|u| u.sequence_number == 0) {
                let w = deposits_core::fraud::governing_service_response_blocks(&whole, seq);
                windows.insert((id, seq), w);
            }
        }
        let window = |p: &FraudProof| named(p).and_then(|k| windows.get(&k).copied());
        match deposits_core::fraud::removal_lapse_fault(op, height, Some(&window)) {
            Ok(None) => Ok(()),
            Ok(Some(why)) => Err(why),
            Err(()) => Err(
                "the removal carries a lapsed spend proof, and we hold no whole copy of the \
                 spent ledger to tell its window by"
                    .into(),
            ),
        }
    }

    pub(crate) async fn hear_removal(
        &self,
        ledger_id: &str,
        fields: &deposits_core::types::CosignData<'_>,
        op: &LedgerOperation,
    ) -> Result<(), String> {
        use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof};
        let LedgerOperation::QuorumRemoval { removal_proofs, vacate_reason, .. } = op else {
            return Ok(());
        };
        let anchor = fields.sequence_number.saturating_sub(1);
        let operator = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .and_then(|a| a.read().unwrap().state.seated_operator());
        let mut took: Option<u64> = None;
        if let Some(text) = removal_proofs {
            let mut proofs: Vec<FraudProof> = serde_json::from_str(text)
                .map_err(|e| format!("removal_proofs does not decode: {e}"))?;
            proofs.sort_by_key(super::built_on::proof_order);
            for proof in proofs {
                let kind = format!("{:?}", proof.proof_type);
                let broadcast = FraudBroadcast {
                    proof,
                    embedding: None,
                    causal_chain: Vec::new(),
                };
                let proof = &broadcast.proof;
                let twice = matches!(proof.evidence, FraudEvidence::Equivocation { .. })
                    && proof.ledger_id == ledger_id
                    && operator
                        .is_some_and(|o| deposits_core::fraud::accused_is(&proof.accused, &o));
                // Judged on the chain the removal extends: what it answers stands at or
                // below the update the record follows.
                let mut verdict = self.verify_fraud_grounds(&broadcast, anchor).await;
                if twice && verdict.is_err() {
                    // one of its updates may follow a branch the relays hold and we do not
                    self.view_with_relays(ledger_id, None, None).await?;
                    verdict = self.verify_fraud_grounds(&broadcast, anchor).await;
                }
                verdict.map_err(|e| format!("a removal's {kind} proof does not verify: {e}"))?;
                if twice {
                    super::built_on::note_signed_twice(&self.data_dir, ledger_id, proof);
                }
                // a faulty update our copy took ends the ledger before it; one no copy took
                // undoes nothing
                if let FraudEvidence::NonConformingUpdate {
                    fault_sequence,
                    fault_update_hex,
                    ..
                } = &proof.evidence
                {
                    if proof.ledger_id == ledger_id
                        && super::built_on::took_fault(&self.handler, ledger_id, fault_update_hex)
                    {
                        took = Some(took.map_or(*fault_sequence, |t| t.min(*fault_sequence)));
                    }
                }
            }
        }
        // after its proofs are judged: judging one fetches the ledgers it names
        self.removal_not_early(op, fields.block_height).await?;
        // a removal of the operator goes against the vault on chain: it may pass over records
        // whose moves were never sent, by our own chain
        let over = match vacate_reason {
            Some(_) => self.passed_over_by(ledger_id, fields.sequence_number)?,
            None => None,
        };
        self.settle_removal_anchor(ledger_id, anchor, fields.previous_hash, took, over.as_ref())
            .await
    }
}

impl super::Node {
    /// DEP-23 §4: the record `answer` (a `QuorumBegin` or a `QuorumRemoval`) excuses the vault
    /// spend `tx` only when the move the rules build from the ledger as it stood before the
    /// record is `tx`, byte for byte (witness aside). A record that names `tx`'s txid and does
    /// not rebuild it excuses nothing. `Err` when we do not hold the ledger up to the record's
    /// parent, or cannot build its move from what our chain shows: no verdict, the caller judges
    /// later. Mirrors cl-deposits' `answer-rebuilds-p`.
    pub(crate) fn answer_rebuilds(
        &self,
        ledger_id: &str,
        answer: &SignedLedgerUpdate,
        tx: &bitcoin::Transaction,
    ) -> Result<bool, String> {
        self.answer_rebuilds_spending(ledger_id, answer, tx, &[])
    }

    /// [`Self::answer_rebuilds`], where `prevouts` is what the proof's evidence says each input
    /// of `tx` spends (`sats:script_pubkey_hex`, in input order; its signatures commit to it).
    /// The vault the record's move spent is the rung `tx` spends (DEP-03 §Fee ladder), holding
    /// what the evidence says where our chain no longer shows the output.
    pub(crate) fn answer_rebuilds_spending(
        &self,
        ledger_id: &str,
        answer: &SignedLedgerUpdate,
        tx: &bitcoin::Transaction,
        prevouts: &[String],
    ) -> Result<bool, String> {
        use bitcoin::hashes::Hash as _;
        let inputs: Vec<(Outpoint, u64, Vec<u8>)> = tx
            .input
            .iter()
            .enumerate()
            .map(|(i, input)| {
                let (said, script) = (prevouts.len() == tx.input.len())
                    .then(|| {
                        let (sats, script) = prevouts[i].split_once(':')?;
                        Some((sats.parse::<u64>().ok()?, hex::decode(script).ok()?))
                    })
                    .flatten()
                    .unwrap_or_default();
                let o = Outpoint {
                    txid: input.previous_output.txid.to_byte_array(),
                    vout: input.previous_output.vout,
                };
                (o, said, script)
            })
            .collect();
        judging_spend(inputs, || self.answer_rebuilds_judged(ledger_id, answer, tx))
    }

    fn answer_rebuilds_judged(
        &self,
        ledger_id: &str,
        answer: &SignedLedgerUpdate,
        tx: &bitcoin::Transaction,
    ) -> Result<bool, String> {
        let short = &ledger_id[..8.min(ledger_id.len())];
        let seq = answer.sequence_number;
        let (history, state) = replica_before(&self.handler, ledger_id, seq).map_err(|e| {
            format!(
                "we do not hold {short} up to seq {}: its move cannot be rebuilt ({e})",
                seq.saturating_sub(1)
            )
        })?;
        let anchor = answer.previous_hash;
        if state.chain_tip_hash != anchor {
            return Ok(false);
        }
        let Ok(op) = LedgerOperation::tlv_decode(&answer.message) else {
            return Ok(false);
        };
        let chain = self.chain();
        let ladder = match &op {
            LedgerOperation::QuorumRemoval { .. } => {
                removal_ladder(&*chain, &history, &state, &op, anchor, 1)
            }
            LedgerOperation::QuorumBegin { .. } => {
                rotation_ladder(&*chain, &history, &state, &op, answer.block_height, anchor, 1)
            }
            _ => return Ok(false),
        };
        let ladder = match ladder {
            Ok(ladder) => ladder,
            // the spend is not the move this record builds: a verdict, with no chain asked
            Err(e) if e.starts_with(NOT_THE_MOVE) => return Ok(false),
            Err(e) => {
                return Err(format!("the move of {short}'s record at seq {seq} was not rebuilt: {e}"))
            }
        };
        let spend = chain.tx_unsigned_bytes(&MoveTx(bitcoin::consensus::serialize(tx)))?;
        for rung in &ladder.rungs {
            if chain.tx_unsigned_bytes(rung)? == spend {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// How long a signer waits for the relays' answer before it attests an operator absent.
const ABSENCE_READ: std::time::Duration = std::time::Duration::from_secs(15);

/// DEP-23 §10: whether `read`, what the relays hold by the operator's name at the sequence after
/// our tip (the updates, and whether those are all), lets a key attest the operator absent. Only
/// a read that finished is an answer; and an update of the operator's that follows our tip says
/// it is not absent, whatever our replica has yet to take. As the lapse watch of the quorum's
/// expiry read before it disputed (merge9 `expiry_watch.rs`, `relay_tip_seq` and
/// `operator_follows`: a member whose relay had yet to connect acted on a replica that was
/// behind, found 2026-12-17).
pub(crate) fn absence_read(
    read: Result<(Vec<SignedLedgerUpdate>, bool), String>,
    operator: &PublicKey,
    tip: [u8; 32],
) -> Result<(), String> {
    let (updates, all) = read.map_err(|e| {
        format!("the relays did not show the operator's ledger whole ({e}): we attest nothing")
    })?;
    if !all {
        return Err(
            "the relays hold more past our tip than we read: we attest nothing of its operator"
                .into(),
        );
    }
    if updates.iter().any(|u| {
        deposits_core::acceptance::same_party(&u.operator_id, operator) && u.previous_hash == tip
    }) {
        return Err("the relays hold an update of the operator's past our tip: it is not absent".into());
    }
    Ok(())
}

/// Whether `keys` has `key`'s party: by x (DEP-23 §4; DEP-02 "Keys are compared by x").
pub(crate) fn of_party(keys: &[PublicKey], key: &PublicKey) -> bool {
    keys.iter()
        .any(|k| deposits_core::acceptance::same_party(k, key))
}

/// Grounds this node holds for a removal on a ledger (DEP-23 §5): a fault it found or a proof
/// it verified. Where the old design forked the ledger and armed a dispute, a key of the vault
/// waits its turn and records, or signs, a `QuorumRemoval`.
#[derive(Clone, Debug)]
pub struct RemovalGrounds {
    /// Our chain height when the first grounds were noted: turns are counted from it.
    pub since: u32,
    /// The ledger's last conforming sequence, as far as the grounds say.
    pub last_valid_seq: u64,
    /// Our copy's tip when the first grounds were noted. From then on a key applies nothing
    /// more that the accused operator signs (DEP-06 §Acting on a proof); this replica does
    /// follow the chain, so what it held then is kept here.
    pub held_tip: u64,
    /// The verified proofs, each fault once whatever form its proof came in (`same_fault`).
    pub proofs: Vec<[u8; 32]>,
    /// A cause that is no proof (an expired quorum, an absent operator).
    pub reason: Option<String>,
    /// The quorum lapsed (§5 reason 3), by a proof of it or by our own chain.
    pub expired: bool,
    /// The operator recorded nothing for the inactivity period (§5 reason 2).
    pub inactive: bool,
}

fn pending_removals() -> &'static std::sync::Mutex<std::collections::HashMap<String, RemovalGrounds>>
{
    static PENDING: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, RemovalGrounds>>,
    > = std::sync::OnceLock::new();
    PENDING.get_or_init(Default::default)
}

/// A node's own entry for `ledger_id`: the node whose files are in `data_dir`.
fn grounds_key(data_dir: &std::path::Path, ledger_id: &str) -> String {
    format!("{}|{ledger_id}", data_dir.display())
}

/// Grounds as they are kept in `<data-dir>/removal_grounds.json`, with the proofs they stand on:
/// a key that restarts between a fault and its turn still records, and still cites the proof.
#[derive(serde::Serialize, serde::Deserialize)]
struct KeptGrounds {
    ledger_id: String,
    since: u32,
    last_valid_seq: u64,
    held_tip: u64,
    proofs: Vec<String>,
    reason: Option<String>,
    expired: bool,
    inactive: bool,
    /// The verified broadcasts whose proofs are `proofs` (JSON, as they are published).
    broadcasts: Vec<String>,
}

fn grounds_file(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("removal_grounds.json")
}

type Pending = std::collections::HashMap<String, RemovalGrounds>;

/// The grounds of every node of this process, those `data_dir` kept on disk read in first.
fn grounds_of(data_dir: &std::path::Path) -> std::sync::MutexGuard<'static, Pending> {
    static READ: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>> =
        std::sync::OnceLock::new();
    let mut pending = pending_removals().lock().unwrap();
    if !(READ.get_or_init(Default::default).lock().unwrap()).insert(data_dir.to_path_buf()) {
        return pending;
    }
    let Ok(bytes) = std::fs::read(grounds_file(data_dir)) else {
        return pending;
    };
    let kept: Vec<KeptGrounds> = match serde_json::from_slice(&bytes) {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!("{}: not read: {e}", grounds_file(data_dir).display());
            return pending;
        }
    };
    for k in kept {
        for b in &k.broadcasts {
            if let Ok(b) = serde_json::from_str::<deposits_core::fraud::FraudBroadcast>(b) {
                super::inbound::remember_broadcast(&b);
            }
        }
        let proofs = (k.proofs.iter())
            .filter_map(|h| hex::decode(h).ok()?.try_into().ok())
            .collect();
        pending.entry(grounds_key(data_dir, &k.ledger_id)).or_insert(RemovalGrounds {
            since: k.since,
            last_valid_seq: k.last_valid_seq,
            held_tip: k.held_tip,
            proofs,
            reason: k.reason,
            expired: k.expired,
            inactive: k.inactive,
        });
    }
    pending
}

/// Write the grounds `data_dir`'s node holds: none, no file.
fn keep_grounds(data_dir: &std::path::Path, pending: &Pending) {
    let prefix = format!("{}|", data_dir.display());
    let mut kept: Vec<KeptGrounds> = (pending.iter())
        .filter_map(|(k, g)| {
            let ledger_id = k.strip_prefix(&prefix)?.to_string();
            let broadcasts = (g.proofs.iter())
                .flat_map(|p| super::inbound::known_broadcasts_of(&[*p]).into_iter().take(1))
                .filter_map(|b| serde_json::to_string(&b).ok())
                .collect();
            Some(KeptGrounds {
                ledger_id,
                since: g.since,
                last_valid_seq: g.last_valid_seq,
                held_tip: g.held_tip,
                proofs: g.proofs.iter().map(hex::encode).collect(),
                reason: g.reason.clone(),
                expired: g.expired,
                inactive: g.inactive,
                broadcasts,
            })
        })
        .collect();
    kept.sort_by(|a, b| a.ledger_id.cmp(&b.ledger_id));
    let file = grounds_file(data_dir);
    let done = if kept.is_empty() {
        match std::fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    } else {
        let tmp = file.with_extension("json.tmp");
        serde_json::to_vec(&kept)
            .map_err(std::io::Error::other)
            .and_then(|j| std::fs::write(&tmp, j))
            .and_then(|()| std::fs::rename(&tmp, &file))
    };
    if let Err(e) = done {
        tracing::warn!("{}: not written: {e}", file.display());
    }
}

/// A proof this node has still to enter on its own ledger (DEP-23 §5), kept in
/// `<data-dir>/owed_entries.json`: the grounds it came with are gone as soon as somebody's removal
/// stands, and the entry is owed all the same.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct OwedEntry {
    /// The ledger we declared where the accused is served; it, or another of ours, takes the entry.
    pub declared: String,
    pub last_valid_seq: u64,
    pub broadcast: deposits_core::fraud::FraudBroadcast,
}

fn owed_file(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("owed_entries.json")
}

/// One writer of any node's list at a time.
fn owed_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn read_owed(data_dir: &std::path::Path) -> Vec<OwedEntry> {
    let Ok(bytes) = std::fs::read(owed_file(data_dir)) else {
        return Vec::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        tracing::warn!("{}: not read: {e}", owed_file(data_dir).display());
        Vec::new()
    })
}

/// The entries the node at `data_dir` still owes.
pub(crate) fn owed_entries(data_dir: &std::path::Path) -> Vec<OwedEntry> {
    let _one = owed_lock();
    read_owed(data_dir)
}

/// Change the list of the node at `data_dir`: none left, no file.
fn change_owed(data_dir: &std::path::Path, change: impl FnOnce(&mut Vec<OwedEntry>)) {
    let _one = owed_lock();
    let mut owed = read_owed(data_dir);
    change(&mut owed);
    let file = owed_file(data_dir);
    let done = if owed.is_empty() {
        match std::fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    } else {
        let tmp = file.with_extension("json.tmp");
        serde_json::to_vec(&owed)
            .map_err(std::io::Error::other)
            .and_then(|j| std::fs::write(&tmp, j))
            .and_then(|()| std::fs::rename(&tmp, &file))
    };
    if let Err(e) = done {
        tracing::warn!("{}: not written: {e}", file.display());
    }
}

/// The grounds the node at `data_dir` holds for a removal on `ledger_id`.
pub fn removal_grounds(data_dir: &std::path::Path, ledger_id: &str) -> Option<RemovalGrounds> {
    let key = grounds_key(data_dir, ledger_id);
    grounds_of(data_dir).get(&key).cloned()
}

/// The ledgers the node at `data_dir` holds grounds on.
pub fn grounds_held(data_dir: &std::path::Path) -> Vec<String> {
    let prefix = format!("{}|", data_dir.display());
    (grounds_of(data_dir).keys())
        .filter_map(|k| k.strip_prefix(&prefix).map(str::to_string))
        .collect()
}

/// Drop the grounds held on `ledger_id`: a removal was recorded.
pub fn clear_removal_grounds(data_dir: &std::path::Path, ledger_id: &str) {
    let key = grounds_key(data_dir, ledger_id);
    {
        let mut pending = grounds_of(data_dir);
        if pending.remove(&key).is_some() {
            keep_grounds(data_dir, &pending);
        }
    }
    // DEP-06: evidence that arrives after a removal is recorded moves nothing below it
    super::built_on::forget(data_dir, ledger_id);
}

impl super::Node {
    /// Note grounds for a removal on `ledger_id`. Every path that entered a dispute ends here.
    pub(crate) fn note_removal_grounds(
        &self,
        ledger_id: &str,
        last_valid_seq: u64,
        proof: Option<[u8; 32]>,
        reason: Option<&str>,
    ) {
        // the height the recorder counts its turn against (`drive_removal`): the chain's own, not
        // the wallet's last sync, which a burst of blocks leaves behind, and a wait counted from
        // a height that lags is over before its time
        let height = (self.chain().height())
            .unwrap_or_else(|_| self.wallet.get_block_height().unwrap_or(0));
        let held_tip = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .map_or(last_valid_seq, |a| {
                a.read().unwrap().next_sequence().saturating_sub(1)
            });
        let key = grounds_key(&self.data_dir, ledger_id);
        let mut pending = grounds_of(&self.data_dir);
        let fresh = !pending.contains_key(&key);
        if let Some(p) = proof {
            self.owe_entry(ledger_id, p, last_valid_seq);
        }
        let g = pending
            .entry(key)
            .or_insert_with(|| RemovalGrounds {
                since: height,
                last_valid_seq,
                held_tip,
                proofs: Vec::new(),
                reason: None,
                expired: false,
                inactive: false,
            });
        g.last_valid_seq = g.last_valid_seq.min(last_valid_seq);
        if let Some(p) = proof {
            if !g.proofs.contains(&p) {
                g.proofs.push(p);
            }
        }
        if g.reason.is_none() {
            g.reason = reason.map(str::to_string);
        }
        match reason {
            Some("quorum_expired") => g.expired = true,
            Some("operator_inactive") => g.inactive = true,
            _ => {}
        }
        keep_grounds(&self.data_dir, &pending);
        // grounds, or more of them: the removal is ours to record when our turn comes, and it
        // may have come
        self.handler.want_vault_duties();
        if fresh {
            tracing::warn!(
                "Grounds for a removal on {} (last conforming seq {}{}): no dispute fork under \
                 DEP-23; a key of its vault records a QuorumRemoval",
                &ledger_id[..16.min(ledger_id.len())],
                last_valid_seq,
                reason.map(|r| format!(", {r}")).unwrap_or_default(),
            );
        }
    }
}

impl super::Node {
    /// DEP-23 §5: a key of `ledger_id`'s vault that holds a proof against its operator or a key of
    /// it owes a `DisputeEnter` on its own ledger. One for each fault, in whichever forms its
    /// proof comes (DEP-06), and never for a proof against ourselves.
    fn owe_entry(&self, ledger_id: &str, fault: [u8; 32], last_valid_seq: u64) {
        let Some(broadcast) = super::inbound::known_broadcasts_of(&[fault]).into_iter().next() else {
            return;
        };
        let accused = (hex::decode(&broadcast.proof.accused).ok())
            .and_then(|b| PublicKey::from_slice(&b).ok());
        if accused.is_none_or(|k| self.is_me(&k)) {
            return;
        }
        let declared = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let Some(l) = ledgers.get(ledger_id) else { return };
            let l = l.read().unwrap();
            if !l.state.is_one_vault() {
                return;
            }
            let ours = (l.state.vault_key_members().into_iter()).find(|m| self.is_me(&m.pubkey));
            match ours {
                Some(m) => m.ledger_id.clone(),
                None => return,
            }
        };
        change_owed(&self.data_dir, |owed| {
            if !owed.iter().any(|o| o.broadcast.proof.same_fault() == fault) {
                owed.push(OwedEntry { declared, last_valid_seq, broadcast });
            }
        });
    }

    /// The ledger of ours an entry goes on: the one declared, if we still operate it, else any
    /// other of ours that can take an update.
    fn entry_ledger(&self, declared: &str) -> Option<String> {
        let height = self.wallet.get_block_height().unwrap_or(0);
        let ledgers = self.handler.ledgers.lock().unwrap();
        let takes = |id: &str| {
            id.len() == 64
                && ledgers.get(id).is_some_and(|l| {
                    let l = l.read().unwrap();
                    l.state.is_one_vault()
                        && l.state.vacant.is_none()
                        && self.is_me(&l.state.operator_key)
                        && super::carried::takes_join(&l.state, &l.state.operator_key, height)
                })
        };
        if takes(declared) {
            return Some(declared.to_string());
        }
        let mut others: Vec<&String> = ledgers.keys().filter(|id| takes(id)).collect();
        others.sort();
        others.first().map(|id| id.to_string())
    }

    /// Record the `DisputeEnter`s we owe. One that cannot be recorded now (no quorum answers, no
    /// ledger of ours takes it) stays owed for the next pass.
    pub(crate) async fn drive_owed_entries(&self) {
        for o in owed_entries(&self.data_dir) {
            let fault = o.broadcast.proof.same_fault();
            let Some(own) = self.entry_ledger(&o.declared) else {
                continue;
            };
            let entered = (self.handler.ledgers.lock().unwrap().get(&own)).is_some_and(|l| {
                (l.read().unwrap().history.iter()).any(|u| {
                    self.is_me(&u.operator_id)
                        && deposits_core::fraud_one_vault::disclosed_proof(u)
                            .is_some_and(|p| p.same_fault() == fault)
                })
            });
            if !entered {
                let Ok(body) = serde_json::to_string(&o.broadcast) else {
                    continue;
                };
                let hash = o.broadcast.proof.proof_hash();
                let op = LedgerOperation::DisputeEnter {
                    last_valid_sequence: o.last_valid_seq,
                    reason: o.broadcast.proof.proof_type.dispute_reason().to_string(),
                    anchor_block_hash: None,
                    anchor_block_height: None,
                    fraud_proof_hash: Some(hash),
                    fraud_proof: Some(body),
                };
                if let Err(e) = self.commit_operation(&own, op).await {
                    tracing::warn!(
                        "DisputeEnter for proof {} not recorded yet: {e}",
                        hex::encode(&hash[..4])
                    );
                    continue;
                }
                tracing::warn!(
                    "DisputeEnter recorded on our ledger {}…: it carries the {} proof {}",
                    &own[..16],
                    o.broadcast.proof.proof_type.dispute_reason(),
                    hex::encode(&hash[..4])
                );
            }
            change_owed(&self.data_dir, |owed| {
                owed.retain(|x| x.broadcast.proof.same_fault() != fault)
            });
        }
    }
}

/// The sequence a removal on grounds at `requested` extends: never past a fault the replica
/// followed the chain through.
pub(crate) fn conforming_base(requested: u64, first_non_conforming: Option<u64>) -> u64 {
    match first_non_conforming {
        Some(fault) if fault <= requested => fault.saturating_sub(1),
        _ => requested,
    }
}

impl super::Node {
    /// Hold grounds for a removal on `ledger_id` whose last conforming update is at
    /// `last_valid_seq` (DEP-23 §5). The operator never holds grounds against its own ledger.
    pub(crate) async fn hold_removal_grounds(
        &self,
        ledger_id: &str,
        last_valid_seq: u64,
    ) -> Result<(), crate::error::Error> {
        self.hold_grounds(ledger_id, last_valid_seq, None, None)
    }

    /// [`Self::hold_removal_grounds`] on a verified proof.
    pub(crate) async fn hold_removal_grounds_on_proof(
        &self,
        ledger_id: &str,
        last_valid_seq: u64,
        proof_hash: [u8; 32],
        reason: &str,
    ) -> Result<(), crate::error::Error> {
        self.hold_grounds(ledger_id, last_valid_seq, Some(proof_hash), Some(reason))
    }

    /// [`Self::hold_removal_grounds`] on a quorum that lapsed at `anchor` (block hash, height).
    pub(crate) async fn hold_removal_grounds_with_anchor(
        &self,
        ledger_id: &str,
        last_valid_seq: u64,
        anchor: Option<([u8; 32], u32)>,
    ) -> Result<(), crate::error::Error> {
        let reason = anchor.map(|_| "quorum_expired");
        self.hold_grounds(ledger_id, last_valid_seq, None, reason)
    }

    fn hold_grounds(
        &self,
        ledger_id: &str,
        last_valid_seq: u64,
        proof: Option<[u8; 32]>,
        reason: Option<&str>,
    ) -> Result<(), crate::error::Error> {
        if self.operates_ledger(ledger_id) {
            return Err(crate::error::Error::Protocol(format!(
                "no grounds held against ledger {}: we operate it",
                &ledger_id[..16.min(ledger_id.len())]
            )));
        }
        let base = conforming_base(last_valid_seq, self.handler.first_non_conforming(ledger_id));
        self.note_removal_grounds(ledger_id, base, proof, reason);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};

    fn key(i: u8) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[i; 32]).unwrap())
    }

    /// DEP-23 §5 "the recorder": the vault's keys, the removed ones left out, in the order of
    /// SHA256(tip ‖ key). Another tip, another order; a removed key has no turn.
    #[test]
    fn removal_turns_are_a_permutation_of_the_keys_that_stay() {
        let keys: Vec<PublicKey> = (1..=5).map(key).collect();
        let mut state = LedgerState::new(key(9), String::new(), 0);
        let member = |k: &PublicKey| -> deposits_core::types::QuorumMember {
            serde_json::from_value(serde_json::json!({
                "pubkey": k.serialize().to_vec(),
                "ledger_id": "",
            }))
            .unwrap()
        };
        state.quorum_members = keys[..3].iter().map(member).collect();
        state.quorum_standbys = keys[3..].iter().map(member).collect();
        let removed = [keys[1]];
        let turns = |tip: [u8; 32]| -> Vec<Option<usize>> {
            keys.iter()
                .map(|k| removal_turn(&state, &tip, &removed, k))
                .collect()
        };
        let a = turns([1; 32]);
        assert_eq!(a[1], None);
        let mut places: Vec<usize> = a.iter().flatten().copied().collect();
        places.sort_unstable();
        assert_eq!(places, vec![0, 1, 2, 3]);
        assert!((2..40u8).any(|t| turns([t; 32]) != a));
        assert_eq!(removal_turn(&state, &[1; 32], &removed, &key(9)), None);
    }

    #[test]
    fn a_removal_extends_the_update_before_the_first_fault() {
        assert_eq!(conforming_base(6, Some(4)), 3);
        assert_eq!(conforming_base(6, Some(9)), 6);
        assert_eq!(conforming_base(6, None), 6);
        assert_eq!(conforming_base(0, Some(0)), 0);
    }
}
