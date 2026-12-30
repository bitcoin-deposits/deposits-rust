//! DEP-23 as the operator of a one-vault ledger rotates it: the `QuorumBegin` that seats the
//! staged quorum and names the rungs of its move (§4, DEP-03 Rotation ordering), and the first
//! rotation of a key the succession seated, with the collateral it splices in (§8.5).
//!
//! What a key checks of another operator's rotation lives in `one_vault.rs`; a rotation this
//! node writes is built by the same functions and held to the same checks before anyone is
//! asked. The move's signatures are gathered by `vault_recorder.rs`' `sign_vault_move`.
//! Mirrors cl-deposits' `rotate-vault`, `begin-quorum`, `set-seat-splice`,
//! `first-rotation-due-p` and `drive-first-rotations`.

use deposits_core::acceptance::same_party;
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
use deposits_core::types::{LedgerState, SignedLedgerUpdate};

use super::one_vault;
use crate::vault_chain::{MoveTx, Outpoint, Seats};

/// The collateral a seated key brings at its first rotation (§8.5): an outpoint of its own,
/// and how much of its value is collateral (the rest adds to reserves; `None`: all of it).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct SeatSplice {
    /// The txid in internal byte order, hex.
    pub txid: String,
    pub vout: u32,
    pub collateral_msats: Option<u64>,
}

impl SeatSplice {
    pub(super) fn outpoint(&self) -> Result<([u8; 32], u32), String> {
        let txid = hex::decode(&self.txid)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or("a splice names 32 bytes of txid")?;
        Ok((txid, self.vout))
    }
}

/// `"<txid hex, internal byte order>:<vout>"`, as `rotation_sign` and `quorum_begin` carry a
/// splice-in outpoint.
pub(crate) fn parse_outpoint(s: &str) -> Option<([u8; 32], u32)> {
    let (t, v) = s.split_once(':')?;
    Some((<[u8; 32]>::try_from(hex::decode(t).ok()?).ok()?, v.parse().ok()?))
}

/// The splice-ins named for our first rotations, by ledger.
const SEAT_SPLICES: &str = "seat_splices.json";
/// The splice-ins named for removals we may record (§6), by ledger.
pub(super) const REMOVAL_SPLICES: &str = "removal_splices.json";

pub(super) fn read_splices(
    data_dir: &std::path::Path,
    file: &str,
) -> std::collections::BTreeMap<String, SeatSplice> {
    std::fs::read(data_dir.join(file))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub(super) fn write_splices(
    data_dir: &std::path::Path,
    file: &str,
    all: &std::collections::BTreeMap<String, SeatSplice>,
) -> Result<(), String> {
    let path = data_dir.join(file);
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(all).map_err(|e| e.to_string())?)
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| format!("{file}: {e}"))
}

/// The unsigned rungs of the rotation we are recording on a ledger, which its cosigners
/// rebuild byte for byte (`rotation_rungs_tx`).
fn planned_rungs() -> &'static std::sync::Mutex<std::collections::HashMap<String, Vec<Vec<u8>>>> {
    static S: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, Vec<Vec<u8>>>>> =
        std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

fn rungs_key(data_dir: &std::path::Path, ledger_id: &str) -> String {
    format!("{}|{ledger_id}", data_dir.display())
}

/// The unsigned rungs (hex) of the one-vault rotation being recorded on `ledger_id`.
pub(crate) fn rungs_being_recorded(data_dir: &std::path::Path, ledger_id: &str) -> Option<Vec<String>> {
    (planned_rungs().lock().unwrap().get(&rungs_key(data_dir, ledger_id)))
        .map(|r| r.iter().map(hex::encode).collect())
}

pub(crate) fn forget_rungs(data_dir: &std::path::Path, ledger_id: &str) {
    planned_rungs().lock().unwrap().remove(&rungs_key(data_dir, ledger_id));
    planned_splice_witnesses().lock().unwrap().remove(&rungs_key(data_dir, ledger_id));
}

/// DEP-20 §4: our witnesses for input 1 of the rungs in [`planned_rungs`], a splice-in at our
/// own key, which the request to cosign the `QuorumBegin` carries (`splice_witnesses`).
fn planned_splice_witnesses(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, one_vault::SpliceWitnesses>> {
    static S: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, one_vault::SpliceWitnesses>>,
    > = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

/// `splice_witnesses` of the one-vault rotation being recorded on `ledger_id`, when it has a
/// splice-in at our own key.
pub(crate) fn splice_witnesses_being_recorded(
    data_dir: &std::path::Path,
    ledger_id: &str,
) -> Option<serde_json::Value> {
    (planned_splice_witnesses().lock().unwrap().get(&rungs_key(data_dir, ledger_id)))
        .filter(|w| !w.is_empty())
        .map(one_vault::splice_witnesses_param)
}

/// The seats `staged` asks for: members, then standbys, each in the order it was staged.
fn staged_seats(state: &LedgerState) -> (Vec<QuorumMemberRef>, Vec<QuorumMemberRef>) {
    let named = |standby: bool| -> Vec<QuorumMemberRef> {
        state
            .next_quorum_members
            .iter()
            .filter(|m| (m.role == Some(1)) == standby)
            .map(|m| QuorumMemberRef::new(m.pubkey, m.ledger_id.clone()))
            .collect()
    };
    (named(false), named(true))
}

/// What a rotation of a one-vault ledger is asked to do beyond seating what is staged.
#[derive(Clone, Debug, Default)]
pub(crate) struct RotationAsk {
    /// DEP-20 §4: an outpoint of ours to add as input 1.
    pub splice: Option<([u8; 32], u32)>,
    /// How much of the splice-in is collateral (the rest adds to reserves). `None`: all.
    pub splice_collateral_msats: Option<u64>,
    /// The quorum's window, shortened to its keys' commitments.
    pub expiry_blocks: Option<u32>,
}

impl super::Node {
    /// DEP-03, DEP-23 §4: the `QuorumBegin` that rotates `ledger_id`'s vault into the vault of
    /// the keys staged, built on the tip whose chain hash is `anchor` and dated `height`, with
    /// the unsigned rungs it names. Collateral bears the fee; a splice-in adds to collateral,
    /// up to what `ask` says, and to reserves.
    pub(crate) fn one_vault_begin(
        &self,
        ledger_id: &str,
        anchor: [u8; 32],
        height: u32,
        ask: &RotationAsk,
    ) -> Result<(LedgerOperation, Vec<MoveTx>, Option<one_vault::SpliceWitnesses>), String> {
        let (history, state) = self.replica_now(ledger_id)?;
        if state.chain_tip_hash != anchor {
            return Err("our ledger moved while its rotation was built".into());
        }
        if !state.is_one_vault() || one_vault::latest_vault_record(&history).is_none() {
            return Err("not a one-vault ledger with a vault to rotate".into());
        }
        if !state.seated_operator().is_some_and(|o| self.is_me(&o)) {
            return Err("not our ledger".into());
        }
        if state.next_quorum_members.is_empty() {
            return Err("no staged members".into());
        }
        let chain = self.chain();
        let (members, standbys) = staged_seats(&state);
        let keys = |refs: &[QuorumMemberRef]| refs.iter().map(|m| m.pubkey).collect::<Vec<_>>();
        let expiry = deposits_core::types::planned_quorum_expiry(
            state.next_quorum_members.iter(),
            height,
            ask.expiry_blocks.unwrap_or(super::DEFAULT_QUORUM_EXPIRY_BLOCKS),
        );
        if deposits_core::types::quorum_born_expired(expiry, height) {
            return Err(format!(
                "quorum would be born expired: a key's commitment ends at {expiry}, height {height}"
            ));
        }
        let next = chain.make_vault(&Seats {
            members: &keys(&members),
            standbys: &keys(&standbys),
            ledger_hash: anchor,
        })?;
        let splice = match ask.splice {
            None => None,
            Some((txid, vout)) => {
                let info = chain
                    .unspent_output(&Outpoint { txid, vout })?
                    .ok_or("the splice-in outpoint is spent or unknown")?;
                Some(((txid, vout), info.amount))
            }
        };
        // DEP-20 §3: the exits requested by the cutoff are paid by this rotation
        let cutoff = height;
        let exit_outputs = deposits_core::rotation_order::due_exit_entries(&state, height, cutoff);
        let dormancy_outputs =
            deposits_core::rotation_order::dormancy_entries(&state, cutoff, exit_outputs.len());
        let migration = deposits_core::rotation_order::migration_entries(
            &state,
            cutoff,
            height,
            exit_outputs.len(),
            dormancy_outputs.len(),
        );
        let build = |collateral: u64, reserves: u64, rungs: Vec<[u8; 32]>, vout: u32| {
            LedgerOperation::QuorumBegin {
                reserves_id: next.reserves_id.clone(),
                spending_txid: rungs.first().copied().unwrap_or_default(),
                new_outpoint_txid: rungs.first().copied().unwrap_or_default(),
                new_outpoint_vout: vout,
                amount: reserves,
                quorum_expiry: expiry,
                ledger_hash: anchor,
                quorum_members: members.clone(),
                collateral_amount: collateral,
                protocol_version: Some(state.active_ruleset_name.clone()),
                exit_cutoff_height: Some(cutoff),
                exit_outputs: exit_outputs.clone(),
                splice_in_outpoint: splice.map(|(o, _)| o),
                splice_in_amount: splice.map(|(_, sats)| sats * 1000),
                // DEP-03: the chain's median feerate governs the next rotation
                reference_feerate: chain.median_feerate(height).map(|m| m.max(2) as u32),
                dormancy_outputs: dormancy_outputs.clone(),
                migration_manifest: migration.0.clone(),
                migration_receiver: migration.1,
                migration_vout: migration.2,
                // DEP-20 §8.3: a rotation past a notice's height consumes it, and says so
                consumed_notice: state.consumed_notice_id(cutoff),
                rotation_rungs: rungs,
                max_op_expiry_blocks: Some(deposits_core::types::operator_max_op_expiry_blocks()),
                collateral_return: None,
                quorum_standbys: standbys.clone(),
            }
        };
        // Rung 0 does not depend on the collateral declared (only how many rungs follow it
        // does): build it first for the new vault's value, then the ladder under the collateral
        // that value gives.
        let draft = build(0, 0, Vec::new(), 0);
        let depth = self.deposit_depth();
        let first =
            one_vault::rotation_ladder(&*chain, &history, &state, &draft, height, anchor, depth)?;
        let rung0 = first
            .rungs
            .first()
            .ok_or("the rotation leaves the new vault below dust")?;
        let new = chain.vault_value(rung0, &first.next)?;
        let (c0, most, need) =
            one_vault::rotation_collateral_bounds(&state, &draft, &first, height, new);
        let added = 1000 * splice.map_or(0, |(_, sats)| sats) as i128;
        let brought = ask
            .splice_collateral_msats
            .map_or(added, |c| added.min(c as i128));
        let collateral = (c0 + brought).max(need.min(most));
        if collateral < need || collateral < 0 {
            return Err(format!(
                "collateral pays the rotation's fee, and {collateral} msat of it is below the \
                 members' floor of {need}: splice funds in"
            ));
        }
        let total = 1000 * new as i128;
        let reserves = total - collateral;
        // what the rotation pays out leaves the ledger's obligations with it
        let paid: i128 = (exit_outputs.iter().map(|e| e.amount as i128).sum::<i128>())
            + dormancy_outputs.iter().map(|e| e.amount as i128).sum::<i128>()
            + migration.0.iter().map(|e| e.amount as i128).sum::<i128>();
        if reserves < state.total_deposit_balance() as i128 - paid {
            return Err(format!(
                "the rotation would leave reserves of {reserves} msat under what the ledger owes"
            ));
        }
        let sized = build(collateral as u64, reserves as u64, Vec::new(), 0);
        let ladder =
            one_vault::rotation_ladder(&*chain, &history, &state, &sized, height, anchor, depth)?;
        let ids: Vec<[u8; 32]> = ladder
            .rungs
            .iter()
            .map(|t| chain.tx_id(t))
            .collect::<Result<_, _>>()?;
        let vout = chain.vault_vout(&ladder.rungs[0], &ladder.next)?;
        let op = build(collateral as u64, reserves as u64, ids, vout);
        // what a cosigner checks of it, before anyone is asked
        one_vault::check_rotation_rungs(
            &*chain,
            &history,
            &state,
            &op,
            &ladder.rungs,
            height,
            anchor,
            depth,
        )?;
        // DEP-20 §4: a splice-in at our own key is signed now, on every rung, before any key
        // signs the record; the witnesses are what its cosigners verify and what we assemble
        // with. One at the vault's own script is signed by the vault's keys with the rungs.
        let witnesses = match &ladder.splice {
            Some(s) if s.destination != ladder.current.vault.destination => {
                let w = self.own_splice_witnesses(&ladder)?;
                one_vault::check_splice_witnesses_of(
                    &*chain,
                    &ladder.rungs,
                    &ladder.spent,
                    &state.operator_key,
                    Some(&one_vault::splice_witnesses_param(&w)),
                    ("rotation", "operator"),
                )
                .map_err(|e| {
                    format!("the outpoint named for the splice-in is not one our key spends alone ({e}): we record no rotation that names it")
                })?;
                Some(w)
            }
            _ => None,
        };
        Ok((op, ladder.rungs, witnesses))
    }

    /// DEP-03 Rotation ordering on a one-vault ledger we operate: record the `QuorumBegin`
    /// that seats the staged quorum (its rungs built on the tip it extends, cosigned by the
    /// keys §4 asks), then gather the spent vault's signatures on its rungs and broadcast.
    /// Returns the record and rung 0's id, `None` while the rungs still await signatures (the
    /// watch goes on from there).
    pub(crate) async fn rotate_one_vault(
        &self,
        ledger_id: &str,
        ask: RotationAsk,
    ) -> Result<(SignedLedgerUpdate, Option<[u8; 32]>), String> {
        let height = self.wallet.get_block_height().map_err(|e| e.to_string())?;
        let committed = self
            .commit_operation_with(ledger_id, |anchor| {
                let (op, rungs, witnesses) = self
                    .one_vault_begin(ledger_id, anchor, height, &ask)
                    .map_err(crate::Error::Protocol)?;
                let chain = self.chain();
                let unsigned: Vec<Vec<u8>> = rungs
                    .iter()
                    .map(|t| chain.tx_unsigned_bytes(t))
                    .collect::<Result<_, _>>()
                    .map_err(crate::Error::Protocol)?;
                planned_rungs()
                    .lock()
                    .unwrap()
                    .insert(rungs_key(&self.data_dir, ledger_id), unsigned);
                let mut planned = planned_splice_witnesses().lock().unwrap();
                planned.remove(&rungs_key(&self.data_dir, ledger_id));
                if let (Some(w), Some(first)) = (witnesses, rungs.first()) {
                    let rung0 = chain.tx_id(first).map_err(crate::Error::Protocol)?;
                    planned.insert(
                        rungs_key(&self.data_dir, ledger_id),
                        self.keep_splice_witnesses(&rung0, w),
                    );
                }
                Ok(op)
            })
            .await;
        if let Err(e) = committed {
            forget_rungs(&self.data_dir, ledger_id);
            return Err(e.to_string());
        }
        let update = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let l = ledgers.get(ledger_id).ok_or("ledger not found")?.read().unwrap();
            let (u, _) = one_vault::latest_vault_record(&l.history).ok_or("no record")?;
            u.clone()
        };
        let short = &ledger_id[..16.min(ledger_id.len())];
        tracing::warn!(
            "rotation of {short}… recorded at seq {}: its QuorumBegin carries {} cosignatures",
            update.sequence_number,
            update.cosignatures.len()
        );
        let rung0 = match self.sign_vault_move(ledger_id, &update).await {
            Ok(id) => Some(id),
            Err(e) => {
                tracing::warn!(
                    "rotation of {short}… recorded at seq {}; its rungs await signatures: {e}",
                    update.sequence_number
                );
                None
            }
        };
        Ok((update, rung0))
    }

    /// §8.5: name the outpoint (ours, confirmed: DEP-20 §4) that brings `ledger_id`'s
    /// collateral at our first rotation of it. The watch rotates with it once the staged
    /// quorum's notice has run. Returns whether that rotation is due now.
    /// An outpoint named for a splice-in, as our chain shows it now: refused if it is not an
    /// unspent output there, or pays another script than our own key's. One mistyped was found
    /// only when its move was due, with one window less to name another (one-vault devnet,
    /// 2026-12-30). Its depth is not asked (it may be named before it is deep), nor its size:
    /// what a move needs is known when the move is built.
    pub(crate) fn check_named_splice(&self, outpoint: ([u8; 32], u32)) -> Result<(), String> {
        let chain = self.chain();
        let o = Outpoint {
            txid: outpoint.0,
            vout: outpoint.1,
        };
        let Some(out) = chain.unspent_output(&o)? else {
            return Err(format!(
                "the outpoint {}:{} is not an unspent output our chain shows: nothing is named",
                hex::encode(outpoint.0),
                outpoint.1
            ));
        };
        if !chain.own_output(&self.node_id, &out.destination) {
            return Err(format!(
                "the outpoint {}:{} does not pay our own key: nothing is named",
                hex::encode(outpoint.0),
                outpoint.1
            ));
        }
        Ok(())
    }

    pub(crate) fn set_seat_splice(
        &self,
        ledger_id: &str,
        outpoint: ([u8; 32], u32),
        collateral_msats: Option<u64>,
    ) -> Result<bool, String> {
        let state = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .map(|a| a.read().unwrap().state.clone())
            .ok_or("ledger not found")?;
        if !state.seated.as_ref().is_some_and(|s| self.is_me(&s.key)) {
            return Err("we hold no seat on this ledger that awaits its first rotation".into());
        }
        self.check_named_splice(outpoint)?;
        let mut all = read_splices(&self.data_dir, SEAT_SPLICES);
        all.insert(
            ledger_id.to_string(),
            SeatSplice {
                txid: hex::encode(outpoint.0),
                vout: outpoint.1,
                collateral_msats,
            },
        );
        write_splices(&self.data_dir, SEAT_SPLICES, &all)?;
        let height = self.chain().height()?;
        Ok(self.first_rotation_due(&state, height))
    }

    /// The splice-in named for our first rotation of `ledger_id`.
    pub(crate) fn seat_splice(&self, ledger_id: &str) -> Option<SeatSplice> {
        read_splices(&self.data_dir, SEAT_SPLICES).remove(ledger_id)
    }

    fn clear_seat_splice(&self, ledger_id: &str) {
        let mut all = read_splices(&self.data_dir, SEAT_SPLICES);
        if all.remove(ledger_id).is_some() {
            let _ = write_splices(&self.data_dir, SEAT_SPLICES, &all);
        }
    }

    /// §8.5: we hold the seat of `state`'s ledger, have staged a full quorum without our key,
    /// and every key of it new to the vault has had its notice (§4) by the cutoff a rotation
    /// recorded at `height` would name.
    pub(crate) fn first_rotation_due(&self, state: &LedgerState, height: u32) -> bool {
        let Some(seated) = state.seated.as_ref().filter(|s| self.is_me(&s.key)) else {
            return false;
        };
        let vault = state.vault_keys();
        deposits_core::types::staged_full(&state.next_quorum_members, &seated.key)
            && state.seat_lapse(height).is_none()
            && state.next_quorum_members.iter().all(|m| {
                vault.iter().any(|k| same_party(k, &m.pubkey))
                    || m.added_height.is_some_and(|a| {
                        a + deposits_core::onevault::KEY_NOTICE_BLOCKS <= height
                    })
            })
    }

    /// The watch's step (§8.5): rotate every ledger whose seat we hold once
    /// [`Self::first_rotation_due`], with the splice-in named for it. Without one named,
    /// nothing: the collateral is ours to choose.
    pub(crate) async fn drive_first_rotations(&self) {
        let named = read_splices(&self.data_dir, SEAT_SPLICES);
        if named.is_empty() {
            return;
        }
        let Ok(height) = self.chain().height() else {
            return;
        };
        for (id, splice) in named {
            let short = &id[..16.min(id.len())];
            let state = (self.handler.ledgers.lock().unwrap().get(&id))
                .map(|a| a.read().unwrap().state.clone());
            let Some(state) = state else {
                continue;
            };
            if !state.seated.as_ref().is_some_and(|s| self.is_me(&s.key)) {
                // rotated, or the seat went to the next round: the outpoint is ours again
                self.clear_seat_splice(&id);
                continue;
            }
            if !self.first_rotation_due(&state, height) {
                continue;
            }
            let ask = match splice.outpoint() {
                Ok(o) => RotationAsk {
                    splice: Some(o),
                    splice_collateral_msats: splice.collateral_msats,
                    expiry_blocks: None,
                },
                Err(e) => {
                    tracing::warn!("first rotation of {short}…: {e}");
                    continue;
                }
            };
            match self.rotate_one_vault(&id, ask).await {
                Ok((u, _)) => {
                    tracing::warn!(
                        "first rotation of {short}… recorded at seq {}: the succession is over",
                        u.sequence_number
                    );
                    self.clear_seat_splice(&id);
                }
                Err(e) => tracing::warn!("first rotation of {short}… not recorded: {e}"),
            }
        }
    }

    /// Whether `ledger_id` is a one-vault ledger with a vault: its rotations are DEP-23's.
    pub(crate) fn rotates_one_vault(&self, ledger_id: &str) -> bool {
        (self.handler.ledgers.lock().unwrap().get(ledger_id)).is_some_and(|a| {
            let l = a.read().unwrap();
            l.state.is_one_vault() && l.state.vault_current
        })
    }
}
