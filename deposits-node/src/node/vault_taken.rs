//! A ledger whose vault was taken gets no ordinary update, from its operator or its members.
//!
//! `T` keys of a vault can spend it with a transaction no record of its ledger authorises. That is
//! theft, and proven by its own means (DEP-06 §Spend challenge). Until it is, an honest operator
//! that went on recording, and honest members that went on cosigning, kept a ledger going whose
//! balances nothing backs. So each of them watches the vaults of the ledgers it operates or holds a
//! vault key of, and once its own chain shows one spent, [`SPEND_DEPTH`] blocks below the tip, by a
//! transaction nothing answers ([`super::Node::spend_answered`], the judge of a proof over it), it
//! signs no ordinary update there.
//!
//! What stays: the vault's own records (`QuorumBegin`, `QuorumRemoval`, `OperatorSeat`), which are
//! held to rules of their own, and a `QuorumChallenge` and a `DisputeEnter`, which a key records on
//! its own ledger, and that may be the one that was robbed.
//!
//! The verdict is kept on disk, and looked at again in every pass: it ends when the spend leaves
//! the chain, or when a record turns up that answers it. A spend our own key signed has an answer
//! (we signed it from one), and is never taken for a theft. Where the chain, a relay or our
//! replica does not say enough for a verdict, the last one stands.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use bitcoin::hashes::Hash as _;
use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::SignedLedgerUpdate;
use deposits_core::vault_spend::{op_is, vault_record_rungs, OPERATOR_SEAT, QUORUM_BEGIN, QUORUM_REMOVAL};
use deposits_core::TlvDecode;

use crate::chain_backend::{ChainBackend, ConfirmedSpend};

/// How a refusal for this reason starts.
pub(crate) const VAULT_TAKEN: &str = "the vault was spent by a transaction no record authorises";

/// Blocks on top of the spend's own before it is judged: the grace of DEP-06 §Spend challenge.
const SPEND_DEPTH: u32 = 3;

/// Blocks read in one go when a vault's spender is looked for.
const SCAN_CHUNK: u32 = 100;

/// Most updates, and bytes of them, read of one party at the sequence an answer would have.
const ANSWERS_READ: (usize, usize) = (2_000, 32 << 20);

/// A spend of a vault that nothing answers, as our chain holds it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Taken {
    /// The record that made the vault.
    pub seq: u64,
    pub txid: String,
    pub height: u32,
    block: String,
    tx: String,
    /// What each input spends, `sats:script_pubkey_hex`, as a proof carries it.
    prevouts: Vec<String>,
}

/// A record of a ledger that made a vault, and where that vault is.
#[derive(Clone, Debug)]
struct VaultRecord {
    seq: u64,
    rungs: Vec<Txid>,
    vout: u32,
    script: ScriptBuf,
}

/// What we know of one ledger's vaults. Not kept: it is read again from the replica and the chain.
#[derive(Clone, Default)]
struct Seen {
    records: Vec<VaultRecord>,
    /// The update up to which `records` were read, and its hash: our replica can be rolled back.
    through: Option<(u64, [u8; 32])>,
    /// The record whose vault we watch.
    at: Option<u64>,
    /// That vault was unspent up to this block.
    unspent_to: Option<u32>,
}

#[derive(Default)]
pub(crate) struct VaultsTaken {
    taken: BTreeMap<String, Taken>,
    seen: HashMap<String, Seen>,
    /// The tip of the last pass, when it came to a verdict on every ledger.
    settled_at: Option<u32>,
}

fn file(data_dir: &Path) -> PathBuf {
    data_dir.join("vault_taken.json")
}

impl VaultsTaken {
    pub(crate) fn load(data_dir: &Path) -> Self {
        let taken: BTreeMap<String, Taken> = match std::fs::read(file(data_dir)) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                tracing::error!("vault_taken.json cannot be read, the vaults are judged afresh: {e}");
                Default::default()
            }),
            Err(_) => Default::default(),
        };
        // the vault that was spent, not the newest our replica names
        let seen = (taken.iter())
            .map(|(id, t)| (id.clone(), Seen { at: Some(t.seq), ..Default::default() }))
            .collect();
        Self {
            taken,
            seen,
            settled_at: None,
        }
    }

    fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        let path = file(data_dir);
        let part = path.with_extension("json.part");
        std::fs::write(&part, serde_json::to_vec_pretty(&self.taken)?)?;
        std::fs::rename(part, path)
    }
}

fn vault_record(u: &SignedLedgerUpdate) -> Option<VaultRecord> {
    if !op_is(&u.message, QUORUM_BEGIN) && !op_is(&u.message, QUORUM_REMOVAL) {
        return None;
    }
    let op = LedgerOperation::tlv_decode(&u.message).ok()?;
    let (LedgerOperation::QuorumBegin {
        quorum_members,
        quorum_standbys,
        ledger_hash,
        new_outpoint_vout,
        ..
    }
    | LedgerOperation::QuorumRemoval {
        quorum_members,
        quorum_standbys,
        ledger_hash,
        new_outpoint_vout,
        ..
    }) = &op
    else {
        return None;
    };
    let keys: Vec<_> = (quorum_members.iter().chain(quorum_standbys)).map(|m| m.pubkey).collect();
    let vault = deposits_core::onevault::Vault::build(&keys, *ledger_hash).ok()?;
    Some(VaultRecord {
        seq: u.sequence_number,
        rungs: vault_record_rungs(&op).into_iter().map(Txid::from_byte_array).collect(),
        vout: *new_outpoint_vout,
        script: vault.script_pubkey(),
    })
}

/// A confirmed spend of the vault watched.
struct Spend {
    at: u64,
    tx: Transaction,
    prevouts: Vec<String>,
    height: u32,
    block: String,
}

enum Look {
    /// No vault of ours is on the chain, or it is unspent, or its spend is not deep enough yet.
    Sound(Option<u64>, Option<u32>),
    Spent(Spend),
}

/// The height of the block that holds `txid`; `None` where the backend knows it in none. A rung that
/// another replaced is a transaction nobody knows, which a bitcoind with a full transaction index
/// answers with an error of its own.
fn block_of(chain: &dyn ChainBackend, txid: &Txid) -> Result<Option<u32>, String> {
    match chain.get_tx_block_height(txid).map_err(|e| e.to_string()) {
        Err(e) if e.contains("No such mempool or blockchain transaction") => Ok(None),
        answer => answer,
    }
}

/// Look at the vault of `records` that `seen` says we watch (else the newest on the chain).
/// `known` is the spend we hold a verdict on: while its block stands it is not looked for again.
fn look(
    chain: &dyn ChainBackend,
    records: &[VaultRecord],
    seen: &Seen,
    known: Option<&Taken>,
    tip: u32,
) -> Result<Look, String> {
    let say = |e: crate::error::Error| e.to_string();
    if let Some(t) = known.filter(|t| seen.at == Some(t.seq) && t.height <= tip) {
        if chain.get_block_hash(t.height).map_err(say)?.to_string() == t.block {
            let tx = hex::decode(&t.tx).map_err(|e| e.to_string())?;
            return Ok(Look::Spent(Spend {
                at: t.seq,
                tx: bitcoin::consensus::deserialize(&tx).map_err(|e| e.to_string())?,
                prevouts: t.prevouts.clone(),
                height: t.height,
                block: t.block.clone(),
            }));
        }
    }
    // The record watched, if our replica still has it and its move is on the chain; else the newest.
    let confirmed = |r: &VaultRecord| -> Result<Option<(Txid, u32)>, String> {
        for rung in &r.rungs {
            if let Some(h) = block_of(chain, rung)? {
                return Ok(Some((*rung, h)));
            }
        }
        Ok(None)
    };
    let mut vault = None;
    let watched = records.iter().find(|r| seen.at == Some(r.seq));
    for r in watched.into_iter().chain(records.iter().rev()) {
        if let Some((rung, h)) = confirmed(r)? {
            vault = Some((r, OutPoint::new(rung, r.vout), h));
            break;
        }
    }
    let Some((record, outpoint, made_at)) = vault else {
        return Ok(Look::Sound(seen.at, None));
    };
    match chain.spent_in_a_block(&outpoint, &record.script).map_err(say)? {
        ConfirmedSpend::Unspent => return Ok(Look::Sound(Some(record.seq), Some(tip))),
        ConfirmedSpend::Unknown => return Err(format!("our chain does not say where {outpoint} is")),
        _ => {}
    }
    let from = (seen.unspent_to)
        .filter(|_| seen.at == Some(record.seq))
        // a reorganisation may have brought the spend below where we had looked
        .map_or(made_at, |to| to.saturating_sub(SCAN_CHUNK).max(made_at));
    let Some(spend) = (match find_spend(chain, record, outpoint, from, tip)? {
        None if from > made_at => find_spend(chain, record, outpoint, made_at, tip)?,
        found => found,
    }) else {
        return Err(format!("{outpoint} is spent, and its spend was not found"));
    };
    if tip < spend.height.saturating_add(SPEND_DEPTH) {
        return Ok(Look::Sound(Some(record.seq), None));
    }
    Ok(Look::Spent(spend))
}

fn find_spend(
    chain: &dyn ChainBackend,
    record: &VaultRecord,
    outpoint: OutPoint,
    from: u32,
    tip: u32,
) -> Result<Option<Spend>, String> {
    let say = |e: crate::error::Error| e.to_string();
    let wire = |o: &bitcoin::TxOut| {
        format!("{}:{}", o.value.to_sat(), hex::encode(o.script_pubkey.as_bytes()))
    };
    if chain.scans_blocks() {
        let watched = HashSet::from([outpoint]);
        let mut from = from;
        while from <= tip {
            let to = from.saturating_add(SCAN_CHUNK - 1).min(tip);
            let found = chain.scan_outpoint_spends(from, to, &watched).map_err(say)?;
            if let Some(s) = found.into_iter().next() {
                return Ok(Some(Spend {
                    at: record.seq,
                    prevouts: s.prevouts.iter().map(wire).collect(),
                    tx: s.tx,
                    height: s.height,
                    block: s.block_hash.to_string(),
                }));
            }
            from = to + 1;
        }
        return Ok(None);
    }
    let Some(tx) = chain.find_spending_tx(&outpoint, &record.script, from).map_err(say)? else {
        return Ok(None);
    };
    if !tx.input.iter().any(|i| i.previous_output == outpoint) {
        return Err(format!("our chain names {} as the spender of {outpoint}", tx.compute_txid()));
    }
    let Some(height) = chain.get_tx_block_height(&tx.compute_txid()).map_err(say)? else {
        return Ok(None);
    };
    let mut prevouts = Vec::new();
    for i in &tx.input {
        let o = i.previous_output;
        let spent = chain.get_tx(&o.txid).map_err(say)?;
        let spent = spent.as_ref().and_then(|t| t.output.get(o.vout as usize));
        prevouts.push(wire(spent.ok_or_else(|| format!("our chain does not give {o}"))?));
    }
    Ok(Some(Spend {
        at: record.seq,
        block: chain.get_block_hash(height).map_err(say)?.to_string(),
        tx,
        prevouts,
        height,
    }))
}

impl super::Node {
    /// Why no update of `op` is signed on `ledger_id` by us, as its operator or its member, if none
    /// is: its vault was taken. `None` for `op` is an ordinary update, or what leads to one.
    pub(crate) fn vault_taken_refusal(&self, ledger_id: &str, op: Option<&LedgerOperation>) -> Option<String> {
        use LedgerOperation as Op;
        if matches!(
            op,
            Some(
                Op::QuorumBegin { .. }
                    | Op::QuorumRemoval { .. }
                    | Op::OperatorSeat { .. }
                    | Op::QuorumChallenge { .. }
                    | Op::DisputeEnter { .. }
            )
        ) {
            return None;
        }
        // a fork is kept under its ledger's id and more
        let base = ledger_id.get(..64).unwrap_or(ledger_id);
        let state = self.vaults_taken.lock().unwrap();
        state.taken.get(base).map(|t| {
            format!(
                "{VAULT_TAKEN} ({}, block {}): no ordinary update is signed on this ledger",
                t.txid, t.height
            )
        })
    }

    /// [`Self::vault_taken_refusal`] of a client's request that leads to an update of ours on
    /// `ledger_id`, when we operate it: said at once, before a quote, a lock or a payment.
    pub(crate) fn vault_taken_request_refusal(&self, ledger_id: &str, action: &str) -> Option<String> {
        const LEAD_TO_UPDATES: &[&str] = &[
            "deposit_open",
            "make_offer",
            "withdraw",
            "transfer_lock",
            "transfer_complete",
            "exit_request",
            "exit_cancel",
            "delivery_embed",
            "make_invoice",
            "pay_invoice",
        ];
        if !LEAD_TO_UPDATES.contains(&action) {
            return None;
        }
        let why = self.vault_taken_refusal(ledger_id, None)?;
        let ledger = self.handler.ledgers.lock().unwrap().get(ledger_id)?.clone();
        let operator = ledger.read().unwrap().state.operator_key;
        self.is_me(&operator).then_some(why)
    }

    /// One pass over the vaults of the ledgers we operate or hold a vault key of, unless one runs.
    pub(crate) fn start_vaults_taken_watch(self: &Arc<Self>) {
        if self.vaults_taken_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let node = Arc::clone(self);
        tokio::spawn(async move {
            node.watch_vaults_taken().await;
            node.vaults_taken_running.store(false, Ordering::Release);
        });
    }

    /// The pass. Once for each new tip; in every pass while something is taken, or was not settled.
    pub(crate) async fn watch_vaults_taken(self: &Arc<Self>) {
        // a chain that is behind, or stuck, shows neither a theft nor the end of one
        if self.chain_fault().is_some() {
            return;
        }
        let node = Arc::clone(self);
        let tip = tokio::task::spawn_blocking(move || node.wallet.chain_backend().get_tip_height()).await;
        let Ok(Ok(tip)) = tip else { return };
        {
            let state = self.vaults_taken.lock().unwrap();
            if state.settled_at == Some(tip) && state.taken.is_empty() {
                return;
            }
        }
        let watched: Vec<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            (ledgers.iter())
                .filter(|(id, _)| id.len() == 64)
                .filter(|(_, l)| {
                    let l = l.read().unwrap();
                    l.state.is_one_vault()
                        && (self.is_me(&l.state.operator_key) || self.vault_key_in(&l.state).is_some())
                })
                .map(|(id, _)| id.clone())
                .collect()
        };
        let held: Vec<String> = self.vaults_taken.lock().unwrap().taken.keys().cloned().collect();
        let ids: std::collections::BTreeSet<String> = watched.into_iter().chain(held).collect();
        let mut settled = true;
        for id in ids {
            match self.judge_vault(&id, tip).await {
                Ok((taken, done)) => {
                    settled &= done;
                    self.set_vault_taken(&id, taken);
                }
                Err(why) => {
                    settled = false;
                    tracing::info!("no verdict on the vault of {}...: {why}", &id[..16.min(id.len())]);
                }
            }
        }
        self.vaults_taken.lock().unwrap().settled_at = settled.then_some(tip);
    }

    fn set_vault_taken(&self, ledger_id: &str, taken: Option<Taken>) {
        let mut state = self.vaults_taken.lock().unwrap();
        if state.taken.get(ledger_id) == taken.as_ref() {
            return;
        }
        let short = &ledger_id[..16.min(ledger_id.len())];
        match taken {
            Some(t) => {
                tracing::error!(
                    "VAULT TAKEN: {VAULT_TAKEN}: {} spent the vault of {short}... (seq {}) in block {}; we sign no ordinary update there",
                    t.txid, t.seq, t.height
                );
                state.taken.insert(ledger_id.to_string(), t);
            }
            None => {
                tracing::warn!("the vault of {short}... is not taken after all: ordinary updates go on");
                state.taken.remove(ledger_id);
            }
        }
        if let Err(e) = state.save(&self.data_dir) {
            tracing::error!("vault_taken.json was not written, a restart judges afresh: {e}");
        }
    }

    /// The records of `ledger_id` that made vaults, oldest first, as our replica has them now.
    async fn read_vault_records(&self, ledger_id: &str) -> Seen {
        let mut seen = {
            let state = self.vaults_taken.lock().unwrap();
            state.seen.get(ledger_id).cloned().unwrap_or_default()
        };
        let held = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
        let recent = held.map(|l| l.read().unwrap().history.clone()).unwrap_or_default();
        let extends = seen.through.is_some_and(|(seq, hash)| {
            (recent.iter()).any(|u| u.sequence_number == seq && u.chain_hash() == hash)
        });
        let history = if extends {
            recent
        } else {
            seen.records.clear();
            seen.through = None;
            self.whole_replica(ledger_id).await
        };
        let after = seen.through.map(|(seq, _)| seq);
        let new = history.iter().filter(|u| after.is_none_or(|a| u.sequence_number > a));
        seen.records.extend(new.filter_map(vault_record));
        if let Some(u) = history.last() {
            seen.through = Some((u.sequence_number, u.chain_hash()));
        }
        seen
    }

    /// Whether the vault of `ledger_id` was taken, by the chain at `tip`; and whether that is settled
    /// until the chain moves. `Err`: no verdict now, and the last one stands.
    async fn judge_vault(self: &Arc<Self>, ledger_id: &str, tip: u32) -> Result<(Option<Taken>, bool), String> {
        let mut seen = self.read_vault_records(ledger_id).await;
        loop {
            let known = self.vaults_taken.lock().unwrap().taken.get(ledger_id).cloned();
            let (node, now) = (Arc::clone(self), seen.clone());
            let looked = tokio::task::spawn_blocking(move || {
                look(&*node.wallet.chain_backend(), &now.records, &now, known.as_ref(), tip)
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);
            let spend = match looked {
                Ok(Look::Spent(spend)) => spend,
                Ok(Look::Sound(at, unspent_to)) => {
                    (seen.at, seen.unspent_to) = (at, unspent_to);
                    self.keep_seen(ledger_id, seen);
                    return Ok((None, true));
                }
                Err(e) => {
                    self.keep_seen(ledger_id, seen);
                    return Err(e);
                }
            };
            if seen.at != Some(spend.at) {
                (seen.at, seen.unspent_to) = (Some(spend.at), None);
            }
            self.keep_seen(ledger_id, seen.clone());
            let txid = spend.tx.compute_txid();
            if !self.spend_has_answer(ledger_id, &spend).await? {
                let taken = Taken {
                    seq: spend.at,
                    txid: txid.to_string(),
                    height: spend.height,
                    block: spend.block,
                    tx: bitcoin::consensus::encode::serialize_hex(&spend.tx),
                    prevouts: spend.prevouts,
                };
                return Ok((Some(taken), true));
            }
            // A move of the ledger's: the vault it made is the one to watch, once we hold its record.
            let Some(next) = (seen.records.iter()).find(|r| r.seq > spend.at && r.rungs.contains(&txid)) else {
                return Ok((None, false));
            };
            (seen.at, seen.unspent_to) = (Some(next.seq), None);
        }
    }

    fn keep_seen(&self, ledger_id: &str, seen: Seen) {
        self.vaults_taken.lock().unwrap().seen.insert(ledger_id.to_string(), seen);
    }

    /// Whether `spend` of `ledger_id`'s vault is a move of a record of the ledger, among those we
    /// hold and those the relays do. `Err` where that cannot be told.
    async fn spend_has_answer(&self, ledger_id: &str, spend: &Spend) -> Result<bool, String> {
        let history = self.whole_replica(ledger_id).await;
        let vault = deposits_core::vault_spend::spent_vault(&history, spend.at)?;
        if super::inbound::own_signature_on(&self.node_id, &spend.tx, &spend.prevouts, &vault) {
            return Ok(true);
        }
        let Some(anchor) = deposits_core::tapscript_reserves::anchor_of(&spend.tx) else {
            return Ok(false);
        };
        let judged = |pool: &[SignedLedgerUpdate]| {
            self.spend_answered(ledger_id, &history, pool, Some(&spend.tx), &anchor, &spend.prevouts, &vault)
        };
        if judged(&history)? {
            return Ok(true);
        }
        let pool = self.answers_on_relays(ledger_id, &history, &anchor, &spend.tx).await?;
        judged(&pool)
    }

    /// What the relays hold that may answer the spend `tx`, anchored at `anchor`. `Err` when one of
    /// them did not finish: that says nothing of what there is.
    async fn answers_on_relays(
        &self,
        ledger_id: &str,
        history: &[SignedLedgerUpdate],
        anchor: &[u8; 32],
        tx: &Transaction,
    ) -> Result<Vec<SignedLedgerUpdate>, String> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let kinds = [QUORUM_BEGIN, QUORUM_REMOVAL, OPERATOR_SEAT];
        let read = self.fetch_ledger_updates_window(ledger_id, &kinds, None).await;
        if !read.whole {
            return Err("the relays did not finish the ledger's vault records".into());
        }
        let mut pool = read.updates;
        let parties = self.parties_known(ledger_id, &pool);
        let txid = hex::encode(tx.compute_txid().to_byte_array());
        let answers = self.nostr.fetch_challenge_answers(ledger_id, &parties, Some(&txid)).await;
        for (_, answer) in answers.map_err(|e| format!("the answers to challenges: {e}"))? {
            let updates = answer["updates"].as_array().cloned().unwrap_or_default();
            pool.extend((updates.iter()).filter_map(|u| {
                let bytes = BASE64.decode(u.as_str()?).ok()?;
                SignedLedgerUpdate::decode_authentic(&bytes).ok()
            }));
        }
        // By name too, where we know the sequence: others' events cannot crowd those out.
        if let Some(at) = history.iter().find(|u| u.chain_hash() == *anchor) {
            let (most, bytes) = ANSWERS_READ;
            for party in &parties {
                let party = bitcoin::secp256k1::XOnlyPublicKey::from_slice(party).map_err(|e| e.to_string())?;
                let (client, seq) = (self.nostr.fetch_client(), at.sequence_number + 1);
                let (updates, _) =
                    crate::nostr::updates_at_seq_by(client, ledger_id, seq, Some(party), most, bytes)
                        .await
                        .map_err(|e| format!("the updates at seq {seq}: {e}"))?;
                pool.extend(updates);
            }
        }
        Ok(pool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::test_net::TestNet;
    use bitcoin::{transaction::Version, Amount, TxIn, TxOut};

    /// The vault a higher rung made is found, and its spend, where the lower one is a transaction
    /// bitcoind answers that it has never heard of.
    #[tokio::test]
    async fn a_rung_nobody_knows_hides_neither_the_next_nor_an_older_vault() {
        let net = TestNet::new(100).await;
        let script = ScriptBuf::from_bytes([vec![0x51, 0x20], vec![7; 32]].concat());
        let spend = |o: OutPoint| Transaction {
            version: Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: o, ..Default::default() }],
            output: vec![TxOut { value: Amount::from_sat(500), script_pubkey: script.clone() }],
        };
        let first = net.chain.fund(script.clone(), 1_000);
        let record = |seq, rungs| VaultRecord { seq, rungs, vout: 0, script: script.clone() };
        let unknown = |n| Txid::from_byte_array([n; 32]);
        let rung_1 = spend(first);
        let records = [
            record(1, vec![first.txid]),
            record(2, vec![unknown(1), rung_1.compute_txid()]),
            record(3, vec![unknown(2), unknown(3)]),
        ];
        net.chain.as_bitcoind.store(true, Ordering::Relaxed);
        let at = |tip| look(&*net.chain, &records, &Seen::default(), None, tip).unwrap();
        // neither record 3 nor 2 has a move on the chain yet
        assert!(matches!(at(100), Look::Sound(Some(1), Some(100))));
        net.chain.confirm(rung_1.clone());
        assert!(matches!(at(100), Look::Sound(Some(2), Some(100))));
        let theft = spend(OutPoint::new(rung_1.compute_txid(), 0));
        net.chain.confirm(theft.clone());
        net.chain.skip(SPEND_DEPTH);
        match at(100 + SPEND_DEPTH) {
            Look::Spent(s) => assert_eq!((s.at, s.tx, s.height), (2, theft, 100)),
            Look::Sound(at, to) => panic!("sound: {at:?} {to:?}"),
        }
    }
}
