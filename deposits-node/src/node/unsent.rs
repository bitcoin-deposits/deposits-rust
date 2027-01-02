//! A vault record that never took effect (DEP-23 §4, §5).
//!
//! A `QuorumBegin` or a `QuorumRemoval` can be final while no rung of its move is ever sent:
//! its operator withholds them, or spends the splice-in they need. The vault such a record
//! names does not exist, and the one before it stands unspent. A removal goes against the
//! vault that is on chain, so it extends the ledger from before the records that never took
//! effect: a copy that takes it passes over them, and keeps what it drops here. Whichever move
//! confirms is the ledger's (§4 "Two records for one vault"): when a rung of a record passed
//! over does after all, [`super::Node::settle_by_chain`] takes its branch back. Where our
//! chain does not say, nothing is known to be unsent and every record counts. Mirrors
//! cl-deposits' `unsent-from`, `passing-over-refusal` and `settle-by-chain`.

use bitcoin::secp256k1::PublicKey;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::SignedLedgerUpdate;
use deposits_core::{TlvDecode, TlvEncode};

use super::one_vault::{record_rungs, vault_outputs};
use crate::handler::DepositsHandler;
use crate::vault_chain::Chain;

/// Vault records walked back over, at most, to one whose vault our chain holds.
const WALK: usize = 8;

/// The newest vault records of a ledger that never took effect, as one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Unsent {
    /// The sequence of the oldest of them. A removal that passes over them extends the update
    /// before it.
    pub seq: u64,
    /// Its chain hash.
    pub record: [u8; 32],
    /// The keys of the vault our chain holds unspent, as the record before them wrote them.
    pub keys: Vec<PublicKey>,
}

fn decode(u: &SignedLedgerUpdate) -> Option<LedgerOperation> {
    LedgerOperation::tlv_decode(&u.message).ok()
}

fn makes_a_vault(u: &SignedLedgerUpdate) -> bool {
    matches!(
        decode(u),
        Some(LedgerOperation::QuorumBegin { .. } | LedgerOperation::QuorumRemoval { .. })
    )
}

/// The vault `op` made is unspent on our chain or in our mempool, by whichever rung.
fn vault_there(chain: &dyn Chain, op: &LedgerOperation) -> Result<bool, String> {
    for o in vault_outputs(op) {
        if chain.unspent_output(&o)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A rung of the move that `op` names is on our chain, or in our mempool.
fn sent(chain: &dyn Chain, op: &LedgerOperation) -> Result<bool, String> {
    if vault_there(chain, op)? {
        return Ok(true);
    }
    for txid in record_rungs(op) {
        if chain.confirmations(&txid)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A rung of the move that `op` names has confirmed: how deep it lies.
fn confirmed(chain: &dyn Chain, op: &LedgerOperation) -> Result<Option<u32>, String> {
    for txid in record_rungs(op) {
        if let Some(n) = chain.confirmations(&txid)?.filter(|n| *n >= 1) {
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// The newest vault records of `history` (oldest update first) that never took effect: no rung
/// of them is on our chain or in our mempool, and the vault of the record before them is
/// unspent. `None` when the newest counts: its move was sent, or no vault before it is unspent
/// (a ledger's first `QuorumBegin` always counts), or an operator took its seat since.
/// `removal`, a `QuorumRemoval` at or below them whose own move is on chain, spent the vault
/// they would have: they never will take effect.
pub(crate) fn unsent_from(
    chain: &dyn Chain,
    history: &[SignedLedgerUpdate],
    removal: Option<&SignedLedgerUpdate>,
) -> Result<Option<Unsent>, String> {
    let spent_by = match removal.and_then(|u| Some((u.sequence_number, decode(u)?))) {
        Some((seq, op)) if sent(chain, &op)? => Some(seq),
        _ => None,
    };
    let mut above: Option<&SignedLedgerUpdate> = None;
    let mut walked = 0;
    for u in history.iter().rev() {
        let Some(op) = decode(u) else { continue };
        if matches!(op, LedgerOperation::OperatorSeat { .. }) {
            return Ok(None);
        }
        let keys = match &op {
            LedgerOperation::QuorumBegin { quorum_members, quorum_standbys, .. }
            | LedgerOperation::QuorumRemoval { quorum_members, quorum_standbys, .. } => {
                quorum_members.iter().chain(quorum_standbys).map(|m| m.pubkey).collect()
            }
            _ => continue,
        };
        let below = spent_by.is_some_and(|s| u.sequence_number < s);
        if below || vault_there(chain, &op)? {
            return Ok(above.map(|a| Unsent {
                seq: a.sequence_number,
                record: a.chain_hash(),
                keys,
            }));
        }
        walked += 1;
        // sent, and its vault spent since: what stands on it is not ours to pass over
        if walked > WALK || sent(chain, &op)? {
            return Ok(None);
        }
        above = Some(u);
    }
    Ok(None)
}

/// [`unsent_from`] of our copy of `ledger_id`, whole.
pub(crate) fn unsent_in(
    handler: &DepositsHandler,
    ledger_id: &str,
    removal: Option<&SignedLedgerUpdate>,
) -> Result<Option<Unsent>, String> {
    let live = {
        let ledgers = handler.ledgers.lock().unwrap();
        let arc = ledgers.get(ledger_id).ok_or("ledger not locally held")?;
        let l = arc.read().unwrap();
        if !l.state.is_one_vault() {
            return Ok(None);
        }
        l.history.clone()
    };
    let chain = handler.vault_chain();
    // the newest record's move is nearly always on chain: no more is read then
    if let Some((_, op)) = super::one_vault::latest_vault_record(&live) {
        if sent(&*chain, &op)? {
            return Ok(None);
        }
    }
    unsent_from(&*chain, &handler.complete_history(ledger_id, live), removal)
}

/// Whether our copy may take `update`, a vault key's final record, in the place of `dropped`,
/// what it holds from where the record's branch leaves it. A `QuorumRemoval` passes over
/// vault records only when none of them took effect, by our own chain.
pub(crate) fn may_pass_over(
    handler: &DepositsHandler,
    ledger_id: &str,
    update: &SignedLedgerUpdate,
    dropped: &[SignedLedgerUpdate],
) -> Result<(), String> {
    let Some(oldest) = dropped.iter().find(|u| makes_a_vault(u)) else {
        return Ok(());
    };
    let at = oldest.sequence_number;
    if !matches!(decode(update), Some(LedgerOperation::QuorumRemoval { .. })) {
        return Err(format!("our copy holds the record of a vault at seq {at}, past it"));
    }
    match unsent_in(handler, ledger_id, Some(update)) {
        Ok(Some(u)) if u.seq <= at => Ok(()),
        Ok(_) => Err(format!(
            "it is below the record at seq {at} that made the vault, whose move our chain does \
             not show unsent"
        )),
        Err(e) => Err(format!("not yet: our chain does not say whether the vault at seq {at} exists ({e})")),
    }
}

/// What a key keeps of a ledger two records of which are for one vault.
#[derive(Clone, Default, Debug)]
pub(crate) struct Passed {
    /// The oldest record passed over: its sequence and chain hash.
    pub seq: u64,
    pub record: [u8; 32],
    /// We signed a removal that passes over it. §4: we are bound by it, and sign nothing on
    /// that record's branch until a move of the vault is on chain.
    pub signed: bool,
    /// Our copy took such a removal.
    pub taken: bool,
    /// The updates our copy does not hold: what it dropped, or the removal it did not take.
    pub updates: Vec<SignedLedgerUpdate>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Kept {
    ledger_id: String,
    seq: u64,
    record: String,
    signed: bool,
    taken: bool,
    updates: Vec<String>,
}

/// One thread changes the list at a time.
fn lock() -> std::sync::MutexGuard<'static, ()> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn file(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("passed_over.json")
}

fn read(data_dir: &std::path::Path) -> std::collections::BTreeMap<String, Passed> {
    let Ok(bytes) = std::fs::read(file(data_dir)) else {
        return Default::default();
    };
    let kept: Vec<Kept> = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        tracing::warn!("{}: not read: {e}", file(data_dir).display());
        Vec::new()
    });
    kept.into_iter()
        .filter_map(|k| {
            let record = hex::decode(&k.record).ok()?.try_into().ok()?;
            let updates = (k.updates.iter())
                .filter_map(|h| SignedLedgerUpdate::tlv_decode(&hex::decode(h).ok()?).ok())
                .collect();
            let p = Passed { seq: k.seq, record, signed: k.signed, taken: k.taken, updates };
            Some((k.ledger_id, p))
        })
        .collect()
}

fn write(data_dir: &std::path::Path, all: &std::collections::BTreeMap<String, Passed>) {
    let file = file(data_dir);
    let kept: Vec<Kept> = (all.iter())
        .map(|(id, p)| Kept {
            ledger_id: id.clone(),
            seq: p.seq,
            record: hex::encode(p.record),
            signed: p.signed,
            taken: p.taken,
            updates: p.updates.iter().map(|u| hex::encode(u.tlv_encode())).collect(),
        })
        .collect();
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

/// What the node at `data_dir` keeps of a record passed over on `ledger_id`.
pub(crate) fn passed(data_dir: &std::path::Path, ledger_id: &str) -> Option<Passed> {
    let _one = lock();
    read(data_dir).remove(ledger_id)
}

fn passed_ledgers(data_dir: &std::path::Path) -> Vec<String> {
    let _one = lock();
    read(data_dir).into_keys().collect()
}

fn change(data_dir: &std::path::Path, ledger_id: &str, seq: u64, record: [u8; 32], f: impl FnOnce(&mut Passed)) {
    let _one = lock();
    let mut all = read(data_dir);
    let p = all.entry(ledger_id.to_string()).or_default();
    if p.record != record {
        *p = Passed { seq, record, ..Default::default() };
    }
    f(p);
    write(data_dir, &all);
}

pub(crate) fn forget(data_dir: &std::path::Path, ledger_id: &str) {
    let _one = lock();
    let mut all = read(data_dir);
    if all.remove(ledger_id).is_some() {
        write(data_dir, &all);
    }
}

fn keep_updates(p: &mut Passed, updates: &[SignedLedgerUpdate]) {
    for u in updates {
        if !p.updates.iter().any(|h| h.chain_hash() == u.chain_hash()) {
            p.updates.push(u.clone());
        }
    }
}

/// Our copy took a removal in the place of `dropped`: when a vault record is among them, they
/// are kept until a move of the vault is buried.
pub(crate) fn note_taken(data_dir: &std::path::Path, ledger_id: &str, dropped: &[SignedLedgerUpdate]) {
    let Some(oldest) = dropped.iter().find(|u| makes_a_vault(u)) else {
        return;
    };
    let (seq, record) = (oldest.sequence_number, oldest.chain_hash());
    change(data_dir, ledger_id, seq, record, |p| {
        p.taken = true;
        keep_updates(p, dropped);
    });
    tracing::warn!(
        "Ledger {}…: the move of its record at seq {seq} never took effect: it and {} update(s) \
         with it are passed over, unless a rung of it confirms",
        &ledger_id[..16.min(ledger_id.len())],
        dropped.len() - 1
    );
}

/// A final removal our copy does not take, for the record at `dropped` that made a vault: kept,
/// for its move may be the one that confirms.
pub(crate) fn note_refused(
    data_dir: &std::path::Path,
    ledger_id: &str,
    update: &SignedLedgerUpdate,
    dropped: &[SignedLedgerUpdate],
) {
    let Some(oldest) = dropped.iter().find(|u| makes_a_vault(u)) else {
        return;
    };
    change(data_dir, ledger_id, oldest.sequence_number, oldest.chain_hash(), |p| {
        // T keys of the vault sign one record (§4): a few are more than enough
        if p.updates.len() < 4 {
            keep_updates(p, std::slice::from_ref(update));
        }
    });
}

/// We are about to sign a removal that passes over `unsent` (§4).
pub(crate) fn note_signed(data_dir: &std::path::Path, ledger_id: &str, unsent: &Unsent) {
    change(data_dir, ledger_id, unsent.seq, unsent.record, |p| p.signed = true);
}

/// Why we sign nothing of the operator's on the branch of a record a removal passes over, if
/// one does that we signed or took.
pub(crate) fn bound(data_dir: &std::path::Path, ledger_id: &str) -> Option<String> {
    let p = passed(data_dir, ledger_id).filter(|p| p.signed || p.taken)?;
    Some(format!(
        "a QuorumRemoval we {} passes over the record at seq {}, whose move is not on our chain \
         (DEP-23 §4)",
        if p.signed { "signed" } else { "hold" },
        p.seq
    ))
}

/// The height below which the operator of `ledger_id` is known to have signed: of our copy and
/// of what we hold beside it.
pub(crate) fn last_signed_height(
    handler: &DepositsHandler,
    ledger_id: &str,
    operator: &PublicKey,
) -> u32 {
    let of = |u: &SignedLedgerUpdate| {
        deposits_core::acceptance::same_party(&u.operator_id, operator).then_some(u.block_height)
    };
    let held = (handler.ledgers.lock().unwrap().get(ledger_id))
        .and_then(|a| a.read().unwrap().history.iter().rev().find_map(of));
    let mut beside = super::built_on::beside(handler.node_dir(), ledger_id);
    beside.extend(passed(handler.node_dir(), ledger_id).map(|p| p.updates).unwrap_or_default());
    held.into_iter().chain(beside.iter().filter_map(of)).max().unwrap_or(0)
}

impl super::Node {
    /// §4 "Two records for one vault … The one whose move confirms is the ledger's". For each
    /// ledger where a record was passed over, or a removal not taken, or whose removal's move
    /// is not on our chain while the vault it spends is gone: find the record whose move did
    /// confirm, by what we kept and what the relays hold, and have our copy take its branch.
    pub(crate) async fn settle_by_chain(self: &std::sync::Arc<Self>) {
        let mut ids = passed_ledgers(&self.data_dir);
        {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ids.extend(
                ledgers
                    .iter()
                    .filter(|(id, arc)| {
                        let l = arc.read().unwrap();
                        id.len() == 64 && l.state.is_one_vault() && l.state.vacant.is_some()
                    })
                    .map(|(id, _)| id.clone()),
            );
        }
        ids.sort();
        ids.dedup();
        for id in ids {
            if let Err(e) = self.settle_ledger_by_chain(&id).await {
                tracing::debug!("{}…: which move of its vault confirmed is not read: {e}", &id[..16.min(id.len())]);
            }
        }
    }

    async fn settle_ledger_by_chain(
        self: &std::sync::Arc<Self>,
        ledger_id: &str,
    ) -> Result<(), String> {
        let chain = self.chain();
        let kept = passed(&self.data_dir, ledger_id);
        let live = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .map(|a| a.read().unwrap().history.clone())
            .ok_or("ledger not locally held")?;
        let (newest, op) = super::one_vault::latest_vault_record(&live)
            .map(|(u, op)| (u.chain_hash(), op))
            .ok_or("no vault")?;
        if sent(&*chain, &op)? {
            // our copy's move. What is beside it is void for good once that is buried; a key
            // bound to a removal of a move that did come is free of it
            let deep = confirmed(&*chain, &op)?;
            let ours_back = kept.as_ref().is_some_and(|k| !k.taken && deep.is_some());
            if kept.is_some() && (ours_back || deep.is_some_and(|n| n >= chain.final_depth())) {
                forget(&self.data_dir, ledger_id);
            }
            return Ok(());
        }
        // no rung of our copy's move is known. While the vault below it is unspent neither is
        // any other's
        let history = self.handler.complete_history(ledger_id, live);
        if unsent_from(&*chain, &history, None)?.is_some() {
            return Ok(());
        }
        let own: std::collections::HashMap<[u8; 32], u64> =
            history.iter().map(|u| (u.chain_hash(), u.sequence_number)).collect();
        // the newest record whose move our chain shows; the one below ours where it shows none
        let mut floor = None;
        for u in history.iter().rev() {
            let Some(op) = decode(u) else { continue };
            if matches!(op, LedgerOperation::OperatorSeat { .. }) {
                break;
            }
            if makes_a_vault(u) && u.chain_hash() != newest {
                if sent(&*chain, &op)? {
                    floor = Some(u.sequence_number);
                    break;
                }
                floor = floor.or(Some(u.sequence_number));
            }
        }
        let Some(floor) = floor else {
            return Ok(());
        };
        let pool = |node: &Self| -> Vec<SignedLedgerUpdate> {
            let mut pool = kept.as_ref().map(|k| k.updates.clone()).unwrap_or_default();
            pool.extend(super::built_on::beside(&node.data_dir, ledger_id));
            pool
        };
        let confirmed_in = |pool: &[SignedLedgerUpdate]| -> Result<Option<SignedLedgerUpdate>, String> {
            for u in pool {
                if u.sequence_number <= floor
                    || own.contains_key(&u.chain_hash())
                    || hex::encode(u.ledger_id) != ledger_id
                    || !makes_a_vault(u)
                {
                    continue;
                }
                let Some(op) = decode(u) else { continue };
                if confirmed(&*chain, &op)?.is_some() && u.verify_authentic().is_ok() {
                    return Ok(Some(u.clone()));
                }
            }
            Ok(None)
        };
        let mut all = pool(self);
        let mut won = confirmed_in(&all)?;
        if won.is_none() && self.may_read_again(ledger_id, chain.height()?) {
            for seq in floor + 1..=history.last().map_or(0, |u| u.sequence_number) + 1 {
                if seq > floor + super::built_on::STANDING_REACH as u64 {
                    break;
                }
                let read = tokio::time::timeout(
                    std::time::Duration::from_secs(15),
                    crate::nostr::updates_at_seq_by(
                        self.nostr.fetch_client(),
                        ledger_id,
                        seq,
                        None,
                        2_000,
                        32 << 20,
                    ),
                )
                .await
                .map_err(|_| "the relays took too long".to_string())?
                .map_err(|e| e.to_string())?;
                all.extend(read.0);
            }
            won = confirmed_in(&all)?;
        }
        let Some(won) = won else {
            return Ok(());
        };
        if matches!(decode(&won), Some(LedgerOperation::QuorumRemoval { .. })) {
            // the ledger's actor judges it, on the chain as it is now
            self.ensure_actor_for(ledger_id);
            let inbox = (self.ledger_actors.lock().unwrap().get(ledger_id)).map(|h| h.inbox.clone());
            if let Some(inbox) = inbox {
                let _ = inbox
                    .send(super::ledger_actor::LedgerEvent::Inbound(Box::new(won)))
                    .await;
            }
            return Ok(());
        }
        let (handler, id) = (std::sync::Arc::clone(&self.handler), ledger_id.to_string());
        let held: Vec<[u8; 32]> = (kept.iter().filter(|k| k.taken))
            .flat_map(|k| k.updates.iter().map(|u| u.chain_hash()))
            .collect();
        let left = tokio::task::spawn_blocking(move || {
            take_confirmed_branch(&handler, &id, &won, &all, &held)
        })
        .await
        .map_err(|e| e.to_string())??;
        forget(&self.data_dir, ledger_id);
        self.judge_again(ledger_id, &left).await;
        self.handler.want_vault_duties();
        Ok(())
    }

    /// The relays are asked for the record whose move confirmed once a block, a ledger.
    fn may_read_again(&self, ledger_id: &str, height: u32) -> bool {
        static ASKED: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashMap<String, u32>>,
        > = std::sync::OnceLock::new();
        let key = format!("{}|{ledger_id}", self.data_dir.display());
        ASKED.get_or_init(Default::default).lock().unwrap().insert(key, height) != Some(height)
    }

    /// Our copy left `left` for the branch of a record whose move confirmed. A removal among
    /// them is void; the proofs it carried are judged again on the branch.
    async fn judge_again(&self, ledger_id: &str, left: &[SignedLedgerUpdate]) {
        use deposits_core::fraud::FraudBroadcast;
        super::one_vault::clear_removal_grounds(&self.data_dir, ledger_id);
        let tip = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .map_or(0, |a| a.read().unwrap().next_sequence().saturating_sub(1));
        let mut proofs: Vec<_> = (left.iter().filter_map(decode))
            .flat_map(|op| deposits_core::fraud::carried_proofs(&op))
            .collect();
        proofs.sort_by_key(super::built_on::proof_order);
        for proof in proofs {
            let b = FraudBroadcast { proof, embedding: None, causal_chain: Vec::new() };
            if let Err(e) = self.verify_fraud_grounds(&b, tip).await {
                tracing::info!("a void removal's proof does not stand on the branch that does: {e}");
                continue;
            }
            super::inbound::remember_broadcast(&b);
            if matches!(b.proof.evidence, deposits_core::fraud::FraudEvidence::Equivocation { .. })
                && b.proof.ledger_id == ledger_id
            {
                super::built_on::note_signed_twice(&self.data_dir, ledger_id, &b.proof);
            }
            let at = super::inbound::fraud_proof_last_valid_seq(&b.proof.evidence, ledger_id, tip);
            let reason = b.proof.proof_type.dispute_reason();
            let fault = b.proof.same_fault();
            if let Err(e) =
                self.hold_removal_grounds_on_proof(ledger_id, at.min(tip), fault, reason).await
            {
                tracing::debug!("{e}");
            }
        }
    }
}

/// Our copy of `ledger_id` takes the branch that leads to `won`, a vault record whose move
/// confirmed, and what of `pool` follows it: each update cosigned and conforming on the one
/// before, or one our copy `held` before. Returns what left our copy.
fn take_confirmed_branch(
    handler: &DepositsHandler,
    ledger_id: &str,
    won: &SignedLedgerUpdate,
    pool: &[SignedLedgerUpdate],
    held: &[[u8; 32]],
) -> Result<Vec<SignedLedgerUpdate>, String> {
    let arc = (handler.ledgers.lock().unwrap().get(ledger_id).cloned())
        .ok_or("ledger not locally held")?;
    let (own, tip_before): (std::collections::HashMap<[u8; 32], u64>, _) = {
        let l = arc.read().unwrap();
        let own = l.history.iter().map(|u| (u.chain_hash(), u.sequence_number)).collect();
        (own, l.state.chain_tip_hash)
    };
    let mut path = vec![won.clone()];
    let root = loop {
        let hash = path.last().expect("not empty").previous_hash;
        if let Some(at) = own.get(&hash) {
            break *at;
        }
        let below = (pool.iter().find(|u| u.chain_hash() == hash))
            .ok_or("we hold no branch that leads to the record whose move confirmed")?;
        path.push(below.clone());
        if path.len() > pool.len() + 1 {
            return Err("the branch to the record whose move confirmed is a loop".into());
        }
    };
    path.reverse();
    let (mut branch, mut state) = super::one_vault::replica_before(handler, ledger_id, root + 1)?;
    let mut take = |u: &SignedLedgerUpdate| -> Result<(), String> {
        let before = branch.last().ok_or("empty replica")?;
        let next = match super::built_on::stands_on(&state, before, u) {
            Some(next) => next,
            None if held.contains(&u.chain_hash()) => {
                let mut next = state.clone();
                next.apply_update_in_place(u).map_err(|e| e.to_string())?;
                next
            }
            None => return Err(format!("the update at seq {} does not stand", u.sequence_number)),
        };
        state = next;
        branch.push(u.clone());
        Ok(())
    };
    for u in &path {
        take(u)?;
    }
    // what was recorded on it, what we held first
    let mut at = won.chain_hash();
    loop {
        let follows = (pool.iter().filter(|u| u.previous_hash == at))
            .find(|u| take(u).is_ok())
            .map(|u| u.chain_hash());
        match follows {
            Some(h) => at = h,
            None => break,
        }
    }
    let tip = branch.last().map_or(0, |u| u.sequence_number);
    let operates = state.vacant.is_none() && handler.is_me(&state.parent_pubkey);
    let left = handler.replica_takes(ledger_id, root + 1, tip_before, branch, state)?;
    arc.write().unwrap().role = if operates {
        deposits_core::ledger::LedgerRole::Operator
    } else {
        deposits_core::ledger::LedgerRole::Partner
    };
    tracing::warn!(
        "Ledger {}…: the move of its record at seq {} confirmed: our copy takes that branch, to \
         seq {tip}, and {} update(s) beside it are void",
        &ledger_id[..16.min(ledger_id.len())],
        won.sequence_number,
        left.len()
    );
    Ok(left)
}
