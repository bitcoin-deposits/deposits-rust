//! What a confiscation left unpaid (DEP-06 §Residue). The lottery's winner owes it from its
//! `DisputeAcquire`, sizes its new reserves for it, and credits it once its quorum can cosign:
//! before that `QuorumBegin` nobody can, and members refuse the `QuorumBegin` of a chain that
//! moved value without them (until December 2026 the credits went on right after the acquire, and
//! 300 sats of residue froze a ledger for good). Every step reads what is owed from the chain and
//! the records again and leaves out what is credited, so one cut short anywhere is taken again.

use super::acquisition_rules::early_op_refused;
use super::*;
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, Transaction, Txid};
use deposits_core::fraud::{FraudEvidence, FraudProof};
use deposits_core::messages::{LedgerOperation, ManifestEntry};
use deposits_core::types::{migration_evidence, unpaid_entries, LedgerState};
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

/// Blocks after which a ledger whose residue is credited is looked at again, for a payment proven
/// since.
const LOOK_AGAIN_BLOCKS: u32 = 144;

/// A migration's source updates: its notice, and the `QuorumBegin` that consumed it.
type Source = (Vec<u8>, Vec<u8>);

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum ItemKind {
    Migration(Source),
    Payment {
        out: OutPoint,
        entry: ManifestEntry,
        funding_address: String,
    },
}

/// One thing the confiscation left unpaid and the ledger has not credited.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Item {
    pub msats: u64,
    /// On record, or a migration the confiscation swept: what the winner MUST credit. Any other
    /// payment proven to us it credits while its reserves have room.
    pub duty: bool,
    pub kind: ItemKind,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Residue {
    pub items: Vec<Item>,
    /// What our chain view cannot say yet: a record is only a member's claim, and a payment
    /// counts as our chain holds it.
    pub undecided: Vec<String>,
}

impl Residue {
    pub(crate) fn total(&self, duty: bool) -> u64 {
        let of = self.items.iter().filter(|i| i.duty == duty);
        of.fold(0, |a, i| a.saturating_add(i.msats))
    }
}

/// What the last pass over an acquired ledger's residue found.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pass {
    /// The confiscation it was about.
    confiscation: [u8; 32],
    /// Nothing is left to credit, as of this height.
    done_at: Option<u32>,
}

/// The last `DisputeAcquire` of `history` that names a confiscation, and that confiscation.
pub(crate) fn confiscating_acquire(
    history: &[SignedLedgerUpdate],
) -> Option<(SignedLedgerUpdate, Option<Txid>)> {
    history
        .iter()
        .rev()
        .find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::DisputeAcquire {
                confiscation_txid, ..
            }) => Some((u.clone(), confiscation_txid.map(Txid::from_byte_array))),
            _ => None,
        })
}

/// The first migration form of the `ObligationRecord`s in `updates` that counts, as it did for the
/// confiscation (`migration_on_chain`): one that does not must not stand in the way of one that
/// does. `Err` while our chain cannot say.
fn recorded_source<'a>(
    updates: impl Iterator<Item = &'a SignedLedgerUpdate>,
    ledger_id: &[u8; 32],
    accept: &deposits_core::types::AcceptState,
    chain: &dyn crate::chain_backend::ChainBackend,
) -> Result<Option<Source>, String> {
    use deposits_core::fraud::Unproven;
    let recorded = updates
        .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::ObligationRecord {
                source_notice_update: Some(n),
                source_qb_update: Some(q),
                ..
            }) => Some((n, q)),
            _ => None,
        })
        .filter_map(|(n, q)| {
            let ev = migration_evidence(ledger_id, &n, &q).ok()?;
            ev.to_us.then_some(((n, q), ev))
        });
    for (source, ev) in recorded {
        match super::request_handlers::dormancy::migration_on_chain(chain, accept, &ev) {
            Ok(()) => return Ok(Some(source)),
            Err(Unproven::Invalid(_)) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(None)
}

impl Node {
    /// The updates of every other fork of `ledger_id` we hold.
    pub(crate) fn held_forks(&self, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
        let forks: Vec<_> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(k, _)| k.as_str() != ledger_id && k.starts_with(ledger_id))
                .map(|(_, a)| Arc::clone(a))
                .collect()
        };
        forks
            .iter()
            .flat_map(|a| a.read().unwrap().history.clone())
            .collect()
    }

    /// The arms the lottery that `acquire`'s claim settled drew among, from the claim on our chain
    /// (DEP-06 §Residue); why, while our chain has not shown it.
    pub(crate) fn claimed_members(
        &self,
        acquire: &SignedLedgerUpdate,
    ) -> Result<Vec<(bitcoin::XOnlyPublicKey, [u8; 20])>, String> {
        let Ok(LedgerOperation::DisputeAcquire { claim_txid, .. }) =
            LedgerOperation::tlv_decode(&acquire.message)
        else {
            return Err("no DisputeAcquire".into());
        };
        let txid = Txid::from_byte_array(claim_txid);
        let chain = self.wallet.chain_backend();
        let unread = |why: String| {
            format!("the claim {txid}, which says whose records bind its winner, is not on our chain{why}")
        };
        match (chain.get_tx_block_height(&txid), chain.get_tx(&txid)) {
            (Ok(Some(_)), Ok(Some(tx))) => Ok(tx
                .input
                .first()
                .map(|i| deposits_core::tapscript_reserves::claim_members(&i.witness))
                .unwrap_or_default()),
            (Err(e), _) | (_, Err(e)) => Err(unread(format!(": {e}"))),
            _ => Err(unread(String::new())),
        }
    }

    /// The payments on record for `acquire` ([`deposits_core::fraud::recorded_payments`]), then what
    /// else the members recorded on `forks`, which binds nobody. The claim is read only when a
    /// member recorded something the custodian's own chain has not.
    pub(crate) fn payment_records(
        &self,
        history: &[SignedLedgerUpdate],
        acquire: &SignedLedgerUpdate,
        forks: &[SignedLedgerUpdate],
    ) -> Result<(Vec<Vec<u8>>, Vec<Vec<u8>>), String> {
        use deposits_core::fraud::{noted_payments, recorded_payments};
        let at = acquire.sequence_number;
        let mut records = recorded_payments(history, at, &[], &[]);
        let mut noted = noted_payments(history, at, forks);
        noted.retain(|j| !records.contains(j));
        if !noted.is_empty() {
            records = recorded_payments(history, at, forks, &self.claimed_members(acquire)?);
            noted.retain(|j| !records.contains(j));
        }
        Ok((records, noted))
    }

    fn confiscation_of(&self, txid: Txid) -> Result<Transaction, String> {
        self.wallet
            .chain_backend()
            .get_tx(&txid)
            .ok()
            .flatten()
            .ok_or_else(|| format!("not yet: the confiscation {txid} is unknown to our chain view"))
    }

    /// Why the migration a source's `QuorumBegin` records never reached this ledger's vault: the
    /// confiscation did not sweep its output, and our chain has no such output confirmed. An error
    /// is our chain not read: that is not yet, never that it did not.
    fn migration_unpaid(&self, qb: &[u8], conf: &Transaction) -> Result<Option<String>, String> {
        let Ok(LedgerOperation::QuorumBegin {
            new_outpoint_txid,
            migration_vout: Some(vout),
            migration_manifest,
            ..
        }) = SignedLedgerUpdate::tlv_decode(qb)
            .and_then(|u| LedgerOperation::tlv_decode(&u.message))
        else {
            return Ok(None); // it migrated nothing: the credit only resolves the accept
        };
        let out = OutPoint::new(Txid::from_byte_array(new_outpoint_txid), vout);
        if conf.input.iter().any(|i| i.previous_output == out) {
            return Ok(None);
        }
        let sats = migration_manifest
            .iter()
            .fold(0u64, |a, m| a.saturating_add(m.amount))
            / 1000;
        match (
            self.wallet.tx_block_height(out.txid),
            self.wallet.get_transaction(out.txid),
        ) {
            (Ok(Some(_)), Ok(Some(tx)))
                if tx
                    .output
                    .get(vout as usize)
                    .is_some_and(|o| o.value.to_sat() >= sats) =>
            {
                Ok(None)
            }
            (Err(e), _) | (_, Err(e)) => Err(format!("the migration output {out} not read: {e}")),
            _ => Ok(Some(format!("{out} is not confirmed"))),
        }
    }

    /// What `conf`, the confiscation `acquire` names, left unpaid and `history` has not credited
    /// by `through`: the migration `state`'s unresolved accept waits for, made by `source`, then
    /// every payment of `records` (on record) and of `proven` (proven to us, on no record).
    /// The rule's one place, whoever asks; only what they know differs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn residue_of(
        &self,
        state: &LedgerState,
        history: &[SignedLedgerUpdate],
        acquire: &SignedLedgerUpdate,
        conf: &Transaction,
        source: Option<Source>,
        records: &[Vec<u8>],
        proven: &[Vec<u8>],
        through: u64,
    ) -> Residue {
        let mut out = Residue::default();
        let accept = state.accept_taken_over().filter(|a| !a.resolved);
        if let (Some(a), Some((n, q))) = (accept, source) {
            if let Ok(ev) = migration_evidence(&state.ledger_id, &n, &q) {
                let unpaid = self.migration_unpaid(&q, conf);
                if let Err(why) = &unpaid {
                    out.undecided.push(why.clone());
                }
                if unpaid == Ok(None) {
                    let swept = conf.input.iter().any(|i| {
                        i.previous_output.txid.to_byte_array() == ev.txid
                            && i.previous_output.vout == ev.vout
                    });
                    let msats = if ev.to_us && ev.qb_update.block_height < a.expires {
                        let unpaid = unpaid_entries(&ev.migrated, conf);
                        unpaid
                            .iter()
                            .fold(0, |s: u64, e| s.saturating_add(e.amount))
                    } else {
                        0
                    };
                    out.items.push(Item {
                        msats,
                        duty: swept && !ev.migrated.is_empty(),
                        kind: ItemKind::Migration((n, q)),
                    });
                }
            }
        }
        if records.is_empty() && proven.is_empty() {
            return out;
        }
        let before: Vec<SignedLedgerUpdate> = history
            .iter()
            .filter(|u| u.sequence_number < acquire.sequence_number)
            .cloned()
            .collect();
        let credited: Vec<([u8; 32], u32)> = history
            .iter()
            .filter(|u| u.sequence_number <= through)
            .filter_map(|u| LedgerOperation::tlv_decode(&u.message).ok())
            .flat_map(|op| match op {
                LedgerOperation::Batch(inner) => inner,
                op => vec![op],
            })
            .filter_map(|op| match op {
                LedgerOperation::OnchainCredit { txid, vout, .. } => Some((txid, vout)),
                _ => None,
            })
            .collect();
        let mut seen: Vec<OutPoint> = Vec::new();
        let all = records.iter().map(|j| (j, true));
        for (json, duty) in all.chain(proven.iter().map(|j| (j, false))) {
            let Ok(proof) = serde_json::from_slice::<FraudProof>(json) else {
                continue;
            };
            let FraudEvidence::UncreditedOnchain {
                deposit_id,
                descriptor,
                txid,
                vout,
                funding_address,
                ..
            } = &proof.evidence
            else {
                continue;
            };
            let bytes = |h: &str| hex::decode(h).ok();
            let (Some(t), Some(d)) = (
                bytes(txid).and_then(|b| <[u8; 32]>::try_from(b).ok()),
                bytes(deposit_id).and_then(|b| <[u8; 16]>::try_from(b).ok()),
            ) else {
                continue;
            };
            let at = OutPoint::new(Txid::from_byte_array(t), *vout);
            if proof.ledger_id != hex::encode(state.ledger_id)
                || seen.contains(&at)
                || credited
                    .iter()
                    .any(|(c, v)| v == vout && deposits_core::fraud::credits_txid(c, &t))
            {
                continue;
            }
            match deposits_core::fraud::verify_uncredited_onchain(&proof, &before, &*self.wallet) {
                Ok(sats) => {
                    seen.push(at);
                    let entry = ManifestEntry {
                        deposit_id: d,
                        amount: sats.saturating_mul(1000),
                        fees: Default::default(),
                        descriptor: descriptor.clone(),
                    };
                    if !unpaid_entries(std::slice::from_ref(&entry), conf).is_empty() {
                        out.items.push(Item {
                            msats: entry.amount,
                            duty,
                            kind: ItemKind::Payment {
                                out: at,
                                entry,
                                funding_address: funding_address.clone(),
                            },
                        });
                    }
                }
                Err(e) if deposits_core::fraud::is_no_verdict(&e) => {
                    let why = format!("the payment {at}: {e}");
                    if !out.undecided.contains(&why) {
                        out.undecided.push(why);
                    }
                }
                Err(_) => {}
            }
        }
        out
    }

    /// What the ledger we took custody of owes of its confiscation's residue, with all we know and
    /// the relays hold, and that confiscation: `None` when its acquire names none (an earlier
    /// release's).
    pub(crate) async fn residue_owed(
        &self,
        ledger_id: &str,
    ) -> Result<Option<(Residue, Transaction)>, Error> {
        let (state, history) = self.acquired_chain(ledger_id)?;
        let Some((acquire, Some(txid))) = confiscating_acquire(&history) else {
            return Ok(None);
        };
        let conf = self.confiscation_of(txid).map_err(Error::Protocol)?;
        let forks = self.held_forks(ledger_id);
        let mut missing: Option<String> = None;
        let source = match state.accept_taken_over().filter(|a| !a.resolved) {
            None => None,
            Some(a) => {
                let known = recorded_source(
                    history.iter().chain(&forks),
                    &state.ledger_id,
                    a,
                    &*self.wallet.chain_backend(),
                );
                let found = match (&known, a.source) {
                    (Ok(Some(s)), _) => Some(s.clone()),
                    (Ok(None), Some(s)) => self.migration_source(&s, &a.manifest_hash).await,
                    _ => None,
                };
                missing = match known {
                    Err(why) => Some(why),
                    _ if found.is_none() && conf.input.len() > 1 => Some(
                        "the migration it swept: its source's updates are not on our relays".into(),
                    ),
                    _ => None,
                };
                found
            }
        };
        let (records, noted, unread) = match self.payment_records(&history, &acquire, &forks) {
            Ok((r, n)) => (r, n, None),
            Err(why) => (Vec::new(), Vec::new(), Some(why)),
        };
        let before: Vec<_> = history
            .iter()
            .filter(|u| u.sequence_number < acquire.sequence_number)
            .cloned()
            .collect();
        let mut proven = noted;
        proven.extend(
            self.fetch_uncredited_payment_proofs(ledger_id, &before)
                .await,
        );
        let mut r = self.residue_of(
            &state,
            &history,
            &acquire,
            &conf,
            source,
            &records,
            &proven,
            u64::MAX,
        );
        r.undecided.extend(missing);
        r.undecided.extend(unread);
        // decision 51: a gap beneath a counted arm is no verdict; the winner goes on, keeps asking,
        // and credits what turns up (how much room it keeps for it has no number yet)
        if !forks.is_empty() {
            if let Ok(counted) = self.claimed_members(&acquire) {
                for k in deposits_core::fraud::unfollowed_counted_arms(&history, acquire.sequence_number, &forks, &counted) {
                    r.undecided.push(format!(
                        "the arm of {} the claim counted leads to no entry we hold: what is beneath it is held back (decision 51)",
                        &hex::encode(k.serialize())[..16]
                    ));
                }
            }
        }
        Ok(Some((r, conf)))
    }

    pub(super) fn acquired_chain(
        &self,
        ledger_id: &str,
    ) -> Result<(LedgerState, Vec<SignedLedgerUpdate>), Error> {
        let arc = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
        let arc = arc.ok_or_else(|| Error::Protocol("ledger gone".into()))?;
        let (state, history) = {
            let l = arc.read().unwrap();
            (l.state.clone(), l.history.clone())
        };
        Ok((state, self.handler.complete_history(ledger_id, history)))
    }

    /// `source`'s notice for the accept of `manifest_hash`, and the `QuorumBegin` that consumed it.
    async fn migration_source(
        &self,
        source: &[u8; 32],
        manifest_hash: &[u8; 32],
    ) -> Option<Source> {
        let src = self.receiver_history(&hex::encode(source)).await;
        let nu = src.iter().rev().find(|u| {
            matches!(LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DormancyNotice { manifest_hash: Some(h), .. }) if h == *manifest_hash)
        })?;
        let id = bitcoin::hashes::sha256::Hash::hash(&nu.message).to_byte_array();
        let qu = src.iter().find(|u| {
            matches!(LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::QuorumBegin { consumed_notice: Some(c), .. }) if c == id)
        })?;
        Some((nu.tlv_encode(), qu.tlv_encode()))
    }

    /// What the new vault of a ledger we acquired is sized for, in msats: `(owed, hold)`. `owed`
    /// is what its reserves must cover, the ledger's obligations and the residue. `hold` is room
    /// beside it they keep when the vault has it: for payments proven to us and on no record, and
    /// for a `DormancyAccept` still outstanding, which the fold counts against every credit.
    pub(crate) async fn acquisition_owed(&self, ledger_id: &str) -> Result<(u64, u64), Error> {
        let (state, history) = self.acquired_chain(ledger_id)?;
        let obligations = state.total_deposit_balance();
        let Some((r, _)) = self.residue_owed(ledger_id).await? else {
            return Ok((obligations, 0));
        };
        let height = self.wallet.get_block_height()?;
        if let (Some(why), Some((acquire, _))) =
            (r.undecided.first(), confiscating_acquire(&history))
        {
            // Waited for while there is time; a record nobody can read stops no rotation.
            let srb = deposits_core::fraud::governing_service_response_blocks(
                &history,
                acquire.sequence_number,
            );
            if height < acquire.block_height.saturating_add(srb.div_ceil(2)) {
                return Err(Error::Protocol(format!(
                    "not yet: what its confiscation left unpaid: {why}"
                )));
            }
        }
        let migrates = r
            .items
            .iter()
            .any(|i| matches!(i.kind, ItemKind::Migration(_)));
        let accepted = state
            .dormancy_accept
            .as_ref()
            .filter(|a| !migrates && a.outstanding(height))
            .map_or(0, |a| a.total);
        Ok((
            obligations.saturating_add(r.total(true)),
            r.total(false).saturating_add(accepted),
        ))
    }

    /// What a member holds an acquirer's new reserves to: the ledger's obligations and the residue
    /// on record on its own chain, which is the same for everyone who holds it.
    pub(crate) fn recorded_owed(
        &self,
        state: &LedgerState,
        history: &[SignedLedgerUpdate],
    ) -> Result<u64, String> {
        let obligations = state.total_deposit_balance();
        let Some((acquire, Some(txid))) = confiscating_acquire(history) else {
            return Ok(obligations);
        };
        let conf = self.confiscation_of(txid)?;
        let r = self.recorded_residue(state, history, &acquire, &conf, &[], u64::MAX);
        match r.undecided.first() {
            Some(why) => Err(format!("not yet: what the confiscation left unpaid: {why}")),
            None => Ok(obligations.saturating_add(r.total(true))),
        }
    }

    fn recorded_residue(
        &self,
        state: &LedgerState,
        history: &[SignedLedgerUpdate],
        acquire: &SignedLedgerUpdate,
        conf: &Transaction,
        forks: &[SignedLedgerUpdate],
        through: u64,
    ) -> Residue {
        let (records, noted, unclaimed) = match self.payment_records(history, acquire, forks) {
            Ok((r, n)) => (r, n, None),
            Err(why) => (Vec::new(), Vec::new(), Some(why)),
        };
        let source = state
            .accept_taken_over()
            .filter(|a| !a.resolved)
            .map_or(Ok(None), |a| {
                recorded_source(
                    history.iter(),
                    &state.ledger_id,
                    a,
                    &*self.wallet.chain_backend(),
                )
            });
        let (source, unread) = match source {
            Ok(s) => (s, None),
            Err(why) => (None, Some(why)),
        };
        let mut r = self.residue_of(
            state, history, acquire, conf, source, &records, &noted, through,
        );
        r.undecided.extend(unread);
        r.undecided.extend(unclaimed);
        r
    }

    /// No value moved on the chain since its `DisputeAcquire` at `acquired`, the custodian's
    /// signature alone having moved it, but the residue's ([`early_op_refused`]).
    pub(crate) fn check_chain_since(
        &self,
        state: &LedgerState,
        history: &[SignedLedgerUpdate],
        acquired: u64,
    ) -> Result<(), String> {
        let mut ops = Vec::new();
        for u in history.iter().filter(|u| u.sequence_number > acquired) {
            let next = acquired + 1 + ops.len() as u64;
            if u.sequence_number != next {
                break;
            }
            ops.push(LedgerOperation::tlv_decode(&u.message).map_err(|e| format!("{e:?}"))?);
        }
        let next = acquired + 1 + ops.len() as u64;
        if next <= state.sequence {
            return Err(format!("not yet: our replica lacks seq {next}"));
        }
        if early_op_refused(&ops, &[], |_, _| false).is_none() {
            return Ok(());
        }
        let found = match confiscating_acquire(history) {
            Some((acquire, Some(txid))) => {
                let conf = self.confiscation_of(txid)?;
                let forks = self.held_forks(&hex::encode(state.ledger_id));
                let r = self.recorded_residue(state, history, &acquire, &conf, &forks, acquired);
                Some((r, conf))
            }
            _ => None,
        };
        let (r, conf) = match &found {
            Some((r, conf)) => (r.clone(), Some(conf)),
            None => (Residue::default(), None),
        };
        let owed: Vec<(OutPoint, [u8; 16], u64)> = r
            .items
            .iter()
            .filter_map(|i| match &i.kind {
                ItemKind::Payment { out, entry, .. } => Some((*out, entry.deposit_id, i.msats)),
                _ => None,
            })
            .collect();
        let unread = std::cell::RefCell::new(r.undecided);
        // No member was asked for it: it stands as the migration the accept, as the ledger had it
        // at the acquire, and our chain bear out. One that only ended the accept was anyone's word.
        let accept = history
            .iter()
            .rev()
            .filter(|u| u.sequence_number < acquired)
            .find_map(|u| {
                deposits_core::types::AcceptState::of(
                    &LedgerOperation::tlv_decode(&u.message).ok()?,
                )
            });
        let reached = |notice: &[u8], qb: &[u8]| {
            use deposits_core::fraud::Unproven;
            let (Some(_), Some(a), Ok(ev)) = (
                conf,
                &accept,
                migration_evidence(&state.ledger_id, notice, qb),
            ) else {
                return false;
            };
            match super::request_handlers::dormancy::migration_on_chain(
                &*self.wallet.chain_backend(),
                a,
                &ev,
            ) {
                Ok(()) => ev.to_us,
                Err(Unproven::Invalid(_)) => false,
                Err(e) => {
                    unread.borrow_mut().push(e.to_string());
                    false
                }
            }
        };
        let refused = early_op_refused(&ops, &owed, reached);
        let undecided = unread.into_inner();
        match refused {
            None => Ok(()),
            Some(at) => Err(format!(
                "{}seq {} was recorded before the custodian's QuorumBegin, with no quorum to \
                 cosign it{}",
                if undecided.is_empty() {
                    ""
                } else {
                    "not yet: "
                },
                acquired + 1 + at as u64,
                undecided
                    .first()
                    .map_or(String::new(), |w| format!(" ({w})")),
            )),
        }
    }

    /// Credit what [`Self::residue_owed`] finds on `ledger_id`, whose quorum is ours and cosigns
    /// each update: a `MigrationCredit` carrying the confiscation first (it resolves the accept,
    /// which holds room), then each payment, its deposit opened if need be. Returns how many were
    /// credited and what is left, nothing when no more is owed.
    pub(crate) async fn credit_residue(
        &self,
        ledger_id: &str,
    ) -> Result<(usize, Vec<String>), Error> {
        // What is credited already is read and the rest committed as one step (`credit_lock`): an
        // offer's credit of the same payment may be under way.
        let lock = self.credit_lock(ledger_id);
        let _one = lock.lock().await;
        let Some((r, conf)) = self.residue_owed(ledger_id).await? else {
            return Ok((0, Vec::new()));
        };
        let (mut n, mut left) = (0, r.undecided);
        for i in r.items {
            let msats = i.msats;
            match self.credit_item(ledger_id, i, &conf).await {
                Ok(()) => {
                    n += 1;
                    tracing::info!("residue of {}: credited {msats} msat", &ledger_id[..8]);
                }
                Err(e) => left.push(format!("{msats} msat: {e}")),
            }
        }
        Ok((n, left))
    }

    async fn credit_item(&self, id: &str, i: Item, conf: &Transaction) -> Result<(), Error> {
        let op = match i.kind {
            ItemKind::Migration((notice, qb)) => LedgerOperation::MigrationCredit {
                source_notice_update: notice,
                source_qb_update: qb,
                confiscation_tx: Some(bitcoin::consensus::serialize(conf)),
            },
            ItemKind::Payment {
                out,
                entry,
                funding_address,
            } => {
                if !self
                    .ledger_state(id)?
                    .deposits
                    .contains_key(&entry.deposit_id)
                {
                    let open = LedgerOperation::DepositOpen {
                        deposit_id: entry.deposit_id,
                        descriptor: entry.descriptor.clone(),
                        fees: None,
                        transfer_fees: None,
                        payment_hash: None,
                        invoice: None,
                        cosigner_guarantee_signature: None,
                        receive_requires_sig: false,
                        fee_change_after_blocks: None,
                        fee_change_notice_blocks: None,
                        fee_change_limit_bps: None,
                        commitment: None,
                    };
                    self.commit_operation(id, open).await?;
                }
                LedgerOperation::OnchainCredit {
                    txid: out.txid.to_byte_array(),
                    vout: out.vout,
                    deposit_id: entry.deposit_id,
                    amount: entry.amount,
                    funding_address,
                    commitment: None,
                }
            }
        };
        self.commit_operation(id, op).await.map(|_| ())
    }

    /// Whether `l`, a ledger we operate with a quorum, may still owe residue: its custody is ours by
    /// an acquire that names a confiscation, and no pass has found it all credited lately.
    pub(crate) fn residue_pending(&self, id: &str, l: &deposits_core::Ledger, height: u32) -> bool {
        let Some(txid) = l.state.confiscation_txid else {
            return false;
        };
        l.role == deposits_core::ledger::LedgerRole::Operator
            && l.state.operator_key == self.node_id
            && l.state.vault_current
            && self.residue_passes.lock().unwrap().get(id).is_none_or(|p| {
                p.confiscation != txid
                    || p.done_at
                        .is_none_or(|h| height >= h.saturating_add(LOOK_AGAIN_BLOCKS))
            })
    }

    /// Whether a payment confirmed at `height` is older than our custody of `id`, whose residue is
    /// still to credit.
    pub(crate) fn older_than_custody(&self, id: &str, height: u32) -> bool {
        let tip = self.wallet.get_block_height().unwrap_or(0);
        let arc = self.handler.ledgers.lock().unwrap().get(id).cloned();
        if !arc.is_some_and(|a| self.residue_pending(id, &a.read().unwrap(), tip)) {
            return false;
        }
        self.acquired_chain(id)
            .ok()
            .and_then(|(_, h)| confiscating_acquire(&h))
            .is_some_and(|(acquire, _)| height <= acquire.block_height)
    }

    /// One pass over the residue of `ledger_id`, ours and with a quorum again; taken again until
    /// none is left.
    pub(crate) async fn drive_residue(&self, ledger_id: &str) -> Result<(), Error> {
        let Some(confiscation) = self.ledger_state(ledger_id)?.confiscation_txid else {
            return Ok(());
        };
        let (_, left) = self.credit_residue(ledger_id).await?;
        if !left.is_empty() {
            tracing::warn!(
                "residue of {}...: waits: {}",
                &ledger_id[..16],
                left.join("; ")
            );
        }
        let done_at = left
            .is_empty()
            .then(|| self.wallet.get_block_height().unwrap_or(0));
        let pass = Pass {
            confiscation,
            done_at,
        };
        let mut passes = self.residue_passes.lock().unwrap();
        passes.insert(ledger_id.to_string(), pass);
        Ok(())
    }

    /// The room `ledger_id` keeps for residue it has yet to credit and must. An outstanding
    /// accept's total, held apart, covers a migration's. An error while our chain cannot say how
    /// much that is: for a record nobody can read, until the residue is due.
    pub(crate) fn residue_held(&self, ledger_id: &str) -> Result<u64, String> {
        let height = self.wallet.get_block_height().unwrap_or(0);
        let arc = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
        let settled = {
            let passes = self.residue_passes.lock().unwrap();
            passes.get(ledger_id).is_some_and(|p| p.done_at.is_some())
        };
        if settled
            || !arc.is_some_and(|a| self.residue_pending(ledger_id, &a.read().unwrap(), height))
        {
            return Ok(0);
        }
        let (s, h) = self.acquired_chain(ledger_id).map_err(|e| e.to_string())?;
        let Some((acquire, Some(txid))) = confiscating_acquire(&h) else {
            return Ok(0);
        };
        let conf = self.confiscation_of(txid)?;
        let forks = self.held_forks(ledger_id);
        let r = self.recorded_residue(&s, &h, &acquire, &conf, &forks, u64::MAX);
        let due =
            deposits_core::fraud::acquirer_quorum_begin(&h, acquire.sequence_number).map(|q| {
                let srb = deposits_core::fraud::governing_service_response_blocks(
                    &h,
                    acquire.sequence_number,
                );
                deposits_core::fraud::residue_due(acquire.block_height, srb, q.block_height)
            });
        if let (Some(why), true) = (r.undecided.first(), due.is_none_or(|d| height < d)) {
            return Err(format!("not yet: what its confiscation left unpaid: {why}"));
        }
        let accepted = s
            .dormancy_accept
            .as_ref()
            .is_some_and(|a| a.outstanding(height));
        Ok(r.items
            .iter()
            .filter(|i| i.duty && !(accepted && matches!(i.kind, ItemKind::Migration(_))))
            .fold(0, |s: u64, i| s.saturating_add(i.msats)))
    }
}
