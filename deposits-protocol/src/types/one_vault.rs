//! The fold's DEP-23 rules: which operations a one-vault ledger takes, the removal and the seat,
//! a drawn operator's staging and when it is passed over, and who signs what.

use super::core::{collateral_floor_bps, QuorumMember};
use super::ledger_state::{apply_ctx, ruleset_one_vault, LedgerState};
use crate::messages::{LedgerOperation, QuorumMemberRef};
use crate::fraud::same_x;
use crate::onevault::{self, RemovalCase};
use crate::{DepositsError, DepositsResult};
use bitcoin::secp256k1::PublicKey;
use serde::{Deserialize, Serialize};

thread_local! {
    static RECORDED_AMOUNTS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f` with every `QuorumRemoval` folded on its recorded amounts: a state that holds no balances
/// (a custody reading's) cannot work out what the ledger owes, and takes the reserves and collateral a
/// removal names for the word of the T keys that signed it.
pub fn with_recorded_amounts<R>(f: impl FnOnce() -> R) -> R {
    let prev = RECORDED_AMOUNTS.with(|c| c.replace(true));
    let r = f();
    RECORDED_AMOUNTS.with(|c| c.set(prev));
    r
}

/// Whether `keys` has `key`'s party: by x (DEP-23 §4; DEP-02 "Keys are compared by x"). A header
/// key's parity byte is under no hash, so who recorded or signed is never asked of 33 bytes.
fn holds(keys: &[PublicKey], key: &PublicKey) -> bool {
    keys.iter().any(|k| same_x(k, key))
}

/// An `OperatorSeat` whose first rotation is not yet recorded (DEP-23 §8.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seated {
    #[serde(with = "super::serde_helpers::serde_pubkey")]
    pub key: PublicKey,
    /// The deciding block's height, `D_r`.
    pub height: u32,
    /// Whether the updates signed below `D_r + s` left a full quorum staged.
    #[serde(default)]
    pub staged: bool,
}

/// The `QuorumRemoval` that removed a ledger's operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vacancy {
    pub seq: u64,
    pub height: u32,
}

/// The outpoint a record names, by each rung that may have made it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultOutpoint {
    pub vout: u32,
    pub txids: Vec<[u8; 32]>,
}

/// What an update needs before it is final (DEP-23 §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultCosignRequirement {
    pub required: usize,
    /// The keys whose signatures count.
    pub signers: Vec<PublicKey>,
    /// False past `quorum_expiry` for an update that is not an establishment.
    pub allowed: bool,
}

fn fail<T>(kind: &str, details: impl Into<String>) -> DepositsResult<T> {
    Err(DepositsError::ProtocolViolation {
        violation_type: kind.to_string(),
        details: details.into(),
    })
}

fn is_establishment(op: &LedgerOperation) -> bool {
    matches!(
        op,
        LedgerOperation::QuorumAddMember { .. }
            | LedgerOperation::QuorumRemoveMember { .. }
            | LedgerOperation::QuorumBegin { .. }
    )
}

/// DEP-23 §4: the records, which the vault's keys sign.
pub fn is_record(op: &LedgerOperation) -> bool {
    matches!(
        op,
        LedgerOperation::QuorumBegin { .. }
            | LedgerOperation::QuorumRemoval { .. }
            | LedgerOperation::OperatorSeat { .. }
    )
}

/// DEP-23 §8.4: `staged` is a quorum of one of §2's shapes without `winner`'s key.
pub fn staged_full(staged: &[QuorumMember], winner: &PublicKey) -> bool {
    let standbys = staged.iter().filter(|m| m.role == Some(1)).count();
    onevault::is_shape(staged.len() - standbys, standbys)
        && !staged.iter().any(|m| same_x(&m.pubkey, winner))
}

fn pubkeys(ms: &[QuorumMember]) -> Vec<PublicKey> {
    ms.iter().map(|m| m.pubkey).collect()
}

fn ref_keys(ms: &[QuorumMemberRef]) -> Vec<PublicKey> {
    ms.iter().map(|m| m.pubkey).collect()
}

impl LedgerState {
    /// Is the active ruleset one of DEP-23's?
    pub fn is_one_vault(&self) -> bool {
        ruleset_one_vault(&self.active_ruleset_name)
    }

    /// The ledger's operator, or `None` while it is vacant (DEP-23 §7).
    pub fn seated_operator(&self) -> Option<PublicKey> {
        self.vacant.is_none().then_some(self.operator_key)
    }

    /// The keys of the vault, members then standbys.
    pub fn vault_key_members(&self) -> Vec<&QuorumMember> {
        self.quorum_members
            .iter()
            .chain(&self.quorum_standbys)
            .collect()
    }

    pub fn vault_keys(&self) -> Vec<PublicKey> {
        self.vault_key_members().iter().map(|m| m.pubkey).collect()
    }

    /// The keys a `QuorumBegin` seats that the current vault does not have.
    pub fn new_vault_keys(&self, op: &LedgerOperation) -> Vec<PublicKey> {
        let LedgerOperation::QuorumBegin {
            quorum_members,
            quorum_standbys,
            ..
        } = op
        else {
            return vec![];
        };
        let have = self.vault_keys();
        quorum_members
            .iter()
            .chain(quorum_standbys)
            .map(|m| m.pubkey)
            .filter(|k| !have.iter().any(|h| same_x(h, k)))
            .collect()
    }

    /// DEP-23 §8.1, §8.5: why an update the seated winner signs at `height` comes after it was
    /// passed over, or `None`. At `D + s` or later it needs its staging of a full quorum from
    /// updates signed below `D + s`; at `D + 2s + w` or later nothing of its is taken.
    pub fn seat_lapse(&self, height: u32) -> Option<String> {
        let seated = self.seated.as_ref()?;
        let (d, s, w) = (
            seated.height,
            onevault::SUCCESSION_BLOCKS,
            onevault::KEY_NOTICE_BLOCKS,
        );
        if height >= d + 2 * s + w {
            Some(format!(
                "the drawn operator was passed over at {}: no rotation of its was recorded below it",
                d + 2 * s + w
            ))
        } else if height >= d + s && !seated.staged {
            Some(format!(
                "the drawn operator was passed over at {}: it had staged no full quorum below it",
                d + s
            ))
        } else {
            None
        }
    }

    /// The seated winner's staging as the updates signed below `D + s` leave it.
    pub(super) fn note_staging(&mut self) {
        let height = apply_ctx().height;
        let full = match &self.seated {
            Some(s) if height < s.height + onevault::SUCCESSION_BLOCKS => {
                staged_full(&self.next_quorum_members, &s.key)
            }
            _ => return,
        };
        if let Some(s) = self.seated.as_mut() {
            s.staged = full;
        }
    }

    /// DEP-23: which operations a ledger takes. The removal and the seat exist only under a
    /// one-vault ruleset. A vacant ledger takes only those two; one whose drawn operator has
    /// not yet rotated takes them and the establishment operations.
    pub(super) fn one_vault_gate(&self, op: &LedgerOperation) -> DepositsResult<()> {
        let record = matches!(
            op,
            LedgerOperation::QuorumRemoval { .. } | LedgerOperation::OperatorSeat { .. }
        );
        if !self.is_one_vault() {
            if record {
                return fail("one_vault_only", "exists only under a one-vault ruleset");
            }
            return Ok(());
        }
        if self.vacant.is_some() && !record {
            return fail(
                "ledger_vacant",
                "a vacant ledger takes only QuorumRemoval and OperatorSeat",
            );
        }
        if self.seated.is_some() {
            if !record && !is_establishment(op) {
                return fail(
                    "awaiting_first_rotation",
                    "the drawn operator has not rotated: establishment operations only",
                );
            }
            // §8.1, §8.5: what a passed-over winner signs is no update of this ledger
            if is_establishment(op) {
                if let Some(why) = self.seat_lapse(apply_ctx().height) {
                    return fail("passed_over", why);
                }
            }
        }
        Ok(())
    }

    /// DEP-23 §2, §4: what a `QuorumBegin` naming a one-vault ruleset must satisfy, judged
    /// against the staged keys before they are promoted.
    pub(super) fn check_one_vault_begin(&self, op: &LedgerOperation) -> DepositsResult<()> {
        let LedgerOperation::QuorumBegin {
            quorum_members,
            quorum_standbys,
            exit_cutoff_height,
            ..
        } = op
        else {
            return Ok(());
        };
        let staged = &self.next_quorum_members;
        let find = |k: &PublicKey| staged.iter().find(|m| m.pubkey == *k);
        let staged_as =
            |k: &PublicKey, role: u8| find(k).is_some_and(|m| m.role.unwrap_or(0) == role);
        if !onevault::is_shape(quorum_members.len(), quorum_standbys.len()) {
            return fail(
                "quorum_size_invalid",
                format!(
                    "{} members and {} standbys is not a shape of DEP-23",
                    quorum_members.len(),
                    quorum_standbys.len()
                ),
            );
        }
        if !(quorum_members.iter().all(|m| staged_as(&m.pubkey, 0))
            && quorum_standbys.iter().all(|m| staged_as(&m.pubkey, 1)))
        {
            return fail(
                "quorum_not_staged",
                "a QuorumBegin seats only keys staged in the role it gives them",
            );
        }
        let all: Vec<&QuorumMemberRef> = quorum_members.iter().chain(quorum_standbys).collect();
        let mut xonly: Vec<[u8; 32]> = all
            .iter()
            .map(|m| m.pubkey.x_only_public_key().0.serialize())
            .collect();
        xonly.sort();
        if xonly.windows(2).any(|w| w[0] == w[1]) {
            return fail(
                "quorum_key_repeated",
                "two keys of a vault share an x-only key",
            );
        }
        if let Some(recorder) = apply_ctx().operator {
            if all.iter().any(|m| m.pubkey == recorder) {
                return fail(
                    "operator_holds_vault_key",
                    "the operator's key is not among its vault's",
                );
            }
        }
        // §2: quorum_member_ledger_ids runs parallel to the members and then the standbys, each
        // key's the ledger it was staged with
        if all.iter().any(|m| !m.member_ledger_id.is_empty())
            && !all
                .iter()
                .all(|m| find(&m.pubkey).is_some_and(|s| s.ledger_id == m.member_ledger_id))
        {
            return fail(
                "member_ledger_ids",
                "quorum_member_ledger_ids is not the staged ledger of each member, then each standby",
            );
        }
        // §4: notice for each key the current vault does not have
        if self.vault_current {
            let height = apply_ctx().height;
            let cutoff = exit_cutoff_height
                .unwrap_or(height.saturating_sub(super::ledger_state::EXIT_CUTOFF_MARGIN_BLOCKS));
            for k in self.new_vault_keys(op) {
                let added = find(&k).and_then(|m| m.added_height);
                if !added.is_some_and(|a| a + onevault::KEY_NOTICE_BLOCKS <= cutoff) {
                    return fail(
                        "key_notice",
                        format!(
                            "a new key was staged at {:?}, less than {} blocks before the exit cutoff {}",
                            added,
                            onevault::KEY_NOTICE_BLOCKS,
                            cutoff
                        ),
                    );
                }
            }
        }
        Ok(())
    }

    /// A one-vault `QuorumBegin` took effect: its members in the order the record lists them,
    /// then its standbys, from the keys as they were staged. The succession is over.
    pub(super) fn seat_one_vault(&mut self, op: &LedgerOperation, staged: &[QuorumMember]) {
        let LedgerOperation::QuorumBegin {
            quorum_members,
            quorum_standbys,
            ..
        } = op
        else {
            return;
        };
        let records = |keys: &[QuorumMemberRef]| -> Vec<QuorumMember> {
            keys.iter()
                .filter_map(|k| staged.iter().find(|m| m.pubkey == k.pubkey).cloned())
                .collect()
        };
        self.quorum_members = records(quorum_members);
        self.quorum_standbys = records(quorum_standbys);
        self.seated = None;
        self.drawn.clear();
        self.vacant = None;
    }

    /// Which of §6's four cases a `QuorumRemoval` with this `vacate_reason` is on this ledger.
    /// A seated winner has brought no collateral yet (§8.5): its removal for fraud splits no
    /// stake, and the amounts are those of a ledger already vacant.
    pub fn removal_case(&self, vacate_reason: Option<u8>) -> RemovalCase {
        match vacate_reason {
            Some(1) if self.seated.is_some() => RemovalCase::Vacant,
            Some(1) => RemovalCase::Fraud,
            Some(_) => RemovalCase::Absent,
            None if self.vacant.is_none() && self.seated.is_none() => RemovalCase::Stays,
            None => RemovalCase::Vacant,
        }
    }

    /// The §6 plan of a removal of this ledger's vault as its books stand: the vault rung 0
    /// of its record made.
    pub fn removal_plan(
        &self,
        case: RemovalCase,
        uncredited: &[u64],
        recipients: usize,
        splice_msats: u64,
        return_spk_len: Option<usize>,
    ) -> Result<onevault::RemovalPlan, onevault::RemovalShort> {
        self.removal_plan_short(case, uncredited, recipients, splice_msats, return_spk_len, 0)
    }

    /// DEP-03 §Fee ladder: what each rung of the record that made the vault pays above its
    /// rung 0, in sats and rung order; rung 0's 0 alone where the fold kept none.
    pub fn rung_fees(&self) -> Vec<u64> {
        if self.vault_rung_fees.is_empty() {
            vec![0]
        } else {
            self.vault_rung_fees.clone()
        }
    }

    /// DEP-03 §Fee ladder: the rung fees of the rotation the `QuorumBegin` `op` records at
    /// `height`, from this ledger as it stood before `op`. Rung 0's alone for a record that
    /// names one rung or rotates no vault. The splice term is the vault's own script's for a
    /// credited migration output (DEP-20 §8.3), a key's otherwise.
    pub fn rotation_rung_fees(&self, op: &LedgerOperation, height: u32) -> Vec<u64> {
        let LedgerOperation::QuorumBegin {
            rotation_rungs,
            exit_cutoff_height,
            splice_in_outpoint,
            ..
        } = op
        else {
            return vec![0];
        };
        if rotation_rungs.len() < 2 || !self.vault_current || !self.is_one_vault() {
            return vec![0];
        }
        let cutoff = exit_cutoff_height
            .unwrap_or(height.saturating_sub(crate::types::EXIT_CUTOFF_MARGIN_BLOCKS));
        let voters = self.vault_keys().len();
        let mut lens: Vec<usize> = (self.due_exits(height, cutoff).iter())
            .map(|(_, e)| e.exit_address.len())
            .collect();
        lens.extend(self.dormancy_spin_outs(cutoff).iter().map(|(_, _, spk)| spk.len()));
        let accepted = self.dormancy_accept.as_ref().and_then(|a| a.outpoint);
        let splice = match splice_in_outpoint {
            None => 0,
            Some(o) if accepted == Some(*o) => 41 + 30 * voters as u64,
            Some(_) => 68,
        };
        onevault::rotation_rung_fees(
            voters,
            self.rotation_feerate(),
            &lens,
            splice,
            rotation_rungs.len(),
        )
    }

    /// The §6 plan of a removal of this ledger's vault where it holds `short_sats` less than
    /// the books say: one of [`Self::rung_fees`].
    pub fn removal_plan_short(
        &self,
        case: RemovalCase,
        uncredited: &[u64],
        recipients: usize,
        splice_msats: u64,
        return_spk_len: Option<usize>,
        short_sats: u64,
    ) -> Result<onevault::RemovalPlan, onevault::RemovalShort> {
        onevault::ledger_removal_plan(
            case,
            self.reserves_amount,
            self.collateral_amount,
            self.total_deposit_balance(),
            self.vault_keys().len(),
            self.reference_feerate,
            uncredited,
            recipients,
            splice_msats,
            return_spk_len,
            short_sats,
        )
    }

    /// DEP-23 §5. The fold checks what the ledger alone can: who records it, which keys leave
    /// and which are left, the reason and its heights, and the amounts. Whether each proof's
    /// evidence holds is judged against a history, and that the move is the one §6 builds
    /// against a chain: both are the signer's checks.
    pub(super) fn apply_quorum_removal(&mut self, op: &LedgerOperation) -> DepositsResult<()> {
        let LedgerOperation::QuorumRemoval {
            reserves_id,
            new_outpoint_txid,
            new_outpoint_vout,
            amount,
            quorum_members,
            quorum_standbys,
            collateral_amount,
            splice_in_outpoint,
            splice_in_amount,
            rotation_rungs,
            removed_keys,
            removal_proofs,
            vacate_reason,
            vacate_height,
            uncredited,
            ..
        } = op
        else {
            return Ok(());
        };
        let ctx = apply_ctx();
        let members = pubkeys(&self.quorum_members);
        let standbys = pubkeys(&self.quorum_standbys);
        let keys: Vec<PublicKey> = members.iter().chain(&standbys).copied().collect();
        if !self.vault_current {
            return fail("no_vault", "a QuorumRemoval moves a vault");
        }
        if !ctx
            .operator
            .is_some_and(|r| holds(&keys, &r) && !holds(removed_keys, &r))
        {
            return fail(
                "removal_recorder",
                "a QuorumRemoval is recorded by a vault key it does not remove",
            );
        }
        let distinct = removed_keys
            .iter()
            .enumerate()
            .all(|(i, k)| !holds(&removed_keys[..i], k));
        if !(distinct && removed_keys.iter().all(|k| keys.contains(k))) {
            return fail(
                "removed_keys",
                "removed_keys names each of the vault's keys at most once, and no other",
            );
        }
        // §5, §8.5: a winner seated and not yet rotated; passed over once its round has ended (§8.1)
        let seated = self.seated.is_some();
        let passed = self.seat_lapse(ctx.height).is_some();
        let winner_leaves = (self.seated.as_ref()).is_some_and(|s| removed_keys.contains(&s.key));
        match vacate_reason {
            None if removed_keys.is_empty() => {
                return fail(
                    "removal_empty",
                    "a QuorumRemoval removes a key or the operator",
                )
            }
            // §5: a seated winner convicted before it is passed over is the operator, and
            // leaves as one
            None if winner_leaves && !passed => {
                return fail(
                    "seated_winner",
                    "a seated winner's key leaves by a removal for fraud (vacate_reason 1)",
                )
            }
            None => {}
            Some(r) if !(1..=4).contains(r) => return fail("vacate_reason", r.to_string()),
            Some(_) if self.vacant.is_some() => {
                return fail("ledger_vacant", "there is no operator to remove")
            }
            // §7: passed over, it is the operator no longer; its key leaves as any key does
            Some(1) if passed => {
                return fail(
                    "ledger_vacant",
                    "the seated winner was passed over: there is no operator to remove",
                )
            }
            Some(1) if seated && !winner_leaves => {
                return fail(
                    "seated_winner",
                    "a removal of a seated winner for fraud removes its key",
                )
            }
            Some(_) => {}
        }
        match vacate_reason {
            Some(2) => {
                if !(*vacate_height == Some(self.last_height)
                    && ctx.height >= self.last_height + onevault::INACTIVITY_BLOCKS)
                {
                    return fail(
                        "not_inactive",
                        format!(
                            "last update at {}, removal at {}",
                            self.last_height, ctx.height
                        ),
                    );
                }
            }
            Some(3) => {
                if !self
                    .quorum_expiry
                    .is_some_and(|e| *vacate_height == Some(e) && ctx.height >= e)
                {
                    return fail(
                        "not_expired",
                        format!(
                            "quorum_expiry {:?}, removal at {}",
                            self.quorum_expiry, ctx.height
                        ),
                    );
                }
            }
            Some(4) => {
                return fail(
                    "unsupported",
                    "a wind-down is not implemented, so nothing resigns",
                )
            }
            _ => {}
        }
        if !uncredited.is_empty() && *vacate_reason != Some(1) {
            return fail("uncredited", "only a removal for fraud credits payments");
        }
        if !uncredited.is_empty() && seated {
            return fail(
                "uncredited",
                "a seated winner has brought no stake to credit a payment from",
            );
        }
        if !removed_keys.is_empty() || *vacate_reason == Some(1) {
            let Some(text) = removal_proofs else {
                return fail(
                    "removal_proofs",
                    "a removed key, and an operator removed for fraud, need a proof",
                );
            };
            // a seated winner's key is among the removed: the proof that convicts the key is
            // the one against it
            self.removal_proofs_convict(
                text,
                removed_keys,
                *vacate_reason == Some(1) && !seated,
                uncredited,
            )?;
        }
        let (members_left, standbys_left) = onevault::keys_left(&members, &standbys, removed_keys);
        if ref_keys(quorum_members) != members_left || ref_keys(quorum_standbys) != standbys_left {
            return fail(
                "keys_left",
                "quorum_members and quorum_standbys are the keys left, standbys filling emptied seats",
            );
        }
        let seated: Vec<QuorumMember> = self.vault_key_members().into_iter().cloned().collect();
        let record = |k: &PublicKey| seated.iter().find(|m| m.pubkey == *k).cloned();
        let named: Vec<&QuorumMemberRef> = quorum_members.iter().chain(quorum_standbys).collect();
        if named.iter().any(|m| !m.member_ledger_id.is_empty())
            && !named
                .iter()
                .all(|m| record(&m.pubkey).is_some_and(|s| s.ledger_id == m.member_ledger_id))
        {
            return fail(
                "member_ledger_ids",
                "quorum_member_ledger_ids is not the ledger of each key left, members then standbys",
            );
        }
        // §5, DEP-20 §4: a splice-in is an outpoint and its value, together
        if (splice_in_outpoint.is_some() || splice_in_amount.is_some())
            && !(splice_in_outpoint.is_some()
                && splice_in_amount.is_some_and(|x| x > 0 && x % 1000 == 0))
        {
            return fail(
                "removal_splice",
                "splice_in_outpoint is txid || vout, and splice_in_amount_msats its value",
            );
        }
        let amounts: Vec<u64> = uncredited.iter().map(|(_, a)| *a).collect();
        // §6: V is what the vault holds, its books less the extra fee of the rung that made it
        // (DEP-03 §Fee ladder). The fold reads no chain: the rung is the lowest whose amounts
        // are the ones recorded. Refused as rung 0 refuses it when none is.
        let case = self.removal_case(*vacate_reason);
        let mut refusal: Option<String> = None;
        let mut found = None;
        for short in self.rung_fees() {
            match self.removal_plan_short(
                case,
                &amounts,
                keys.len() - removed_keys.len(),
                splice_in_amount.unwrap_or(0),
                None,
                short,
            ) {
                Ok(mut plan) => {
                    if RECORDED_AMOUNTS.with(|c| c.get()) {
                        plan.reserves_msats = *amount;
                        plan.collateral_msats = *collateral_amount;
                    }
                    if (*amount, *collateral_amount) == (plan.reserves_msats, plan.collateral_msats) {
                        found = Some(plan);
                        break;
                    }
                    refusal.get_or_insert_with(|| {
                        format!(
                            "reserves {} and collateral {} recorded, {} and {} due",
                            amount, collateral_amount, plan.reserves_msats, plan.collateral_msats
                        )
                    });
                }
                Err(e) => {
                    refusal.get_or_insert_with(|| e.to_string());
                }
            }
        }
        let Some(plan) = found else {
            return fail("removal_amounts", refusal.unwrap_or_default());
        };
        if uncredited
            .iter()
            .any(|(id, _)| !self.deposits.contains_key(id))
        {
            return fail(
                "uncredited",
                "an uncredited payment names no deposit of this ledger",
            );
        }
        for ((id, _), credit) in uncredited.iter().zip(&plan.credits) {
            self.credit_deposit(id, *credit);
        }
        self.quorum_members = members_left
            .iter()
            .filter_map(record)
            .map(|mut m| {
                m.role = Some(0);
                m
            })
            .collect();
        self.quorum_standbys = standbys_left.iter().filter_map(record).collect();
        self.reserves_key = reserves_id.clone();
        self.vault_outpoint = Some(VaultOutpoint {
            vout: *new_outpoint_vout,
            txids: if rotation_rungs.is_empty() {
                vec![*new_outpoint_txid]
            } else {
                rotation_rungs.clone()
            },
        });
        self.reserves_amount = plan.reserves_msats;
        self.collateral_amount = plan.collateral_msats;
        self.vault_rung_fees = onevault::plan_rung_fees(&plan);
        if vacate_reason.is_some() {
            self.vacant = Some(Vacancy {
                seq: ctx.seq,
                height: ctx.height,
            });
            self.seated = None;
            self.drawn.clear();
            self.next_quorum_members.clear();
        }
        Ok(())
    }

    /// DEP-23 §5 check 1 as far as the proofs alone say it: `text` is a JSON array of proofs,
    /// one accusing each removed key, one accusing the operator on this ledger when it is
    /// removed for fraud, and one of an uncredited payment when any is credited.
    fn removal_proofs_convict(
        &self,
        text: &str,
        removed: &[PublicKey],
        operator_accused: bool,
        uncredited: &[(crate::types::DepositId, u64)],
    ) -> DepositsResult<()> {
        let unread = || {
            serde_json::from_str::<Vec<serde_json::Value>>(text).is_ok_and(|a| {
                a.into_iter()
                    .any(|p| serde_json::from_value::<crate::fraud::FraudProof>(p).is_err())
            })
        };
        match self.removal_proofs_read(text, removed, operator_accused, uncredited) {
            // the proofs do not say it, and one of them is not read as a proof here: what this
            // program cannot read it does not judge
            Err(DepositsError::ProtocolViolation { violation_type, .. })
                if violation_type == "removal_proofs" && unread() =>
            {
                fail(
                    "removal_proofs_unread",
                    "removal_proofs holds a proof this program does not read",
                )
            }
            r => r,
        }
    }

    fn removal_proofs_read(
        &self,
        text: &str,
        removed: &[PublicKey],
        operator_accused: bool,
        uncredited: &[(crate::types::DepositId, u64)],
    ) -> DepositsResult<()> {
        let proofs: Vec<serde_json::Value> = match serde_json::from_str(text) {
            Ok(serde_json::Value::Array(a)) => a,
            // not something read as proofs: refused, and (`fraud::RECORD_RULES`) no verdict on
            // its signers
            _ => return fail("removal_proofs_unread", "removal_proofs is not a JSON array"),
        };
        let field = |p: &serde_json::Value, k: &str| -> String {
            p.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_ascii_lowercase()
        };
        if proofs
            .iter()
            .any(|p| field(p, "proof_type").is_empty() || field(p, "accused").is_empty())
        {
            return fail(
                "removal_proofs_unread",
                "removal_proofs holds something that is not a proof",
            );
        }
        // DEP-23 §5, DEP-06 §Proof Construction: a proof with an upper-case hex digit is no proof
        if proofs.iter().any(crate::fraud::has_upper_case_hex) {
            return fail("removal_proofs_unread", crate::fraud::UPPER_CASE_HEX);
        }
        // a proof names its accused by its 33-byte key; a key is convicted by its x-only key.
        // Its evidence convicts more: the signers of a faulty update, the keys that signed both
        // of an equivocation's updates.
        let convicted: Vec<Vec<bitcoin::secp256k1::XOnlyPublicKey>> = proofs
            .iter()
            .map(|p| {
                serde_json::from_value::<crate::fraud::FraudProof>(p.clone())
                    .map(|f| f.accused_keys())
                    .unwrap_or_default()
            })
            .collect();
        let accuses = |(i, p): (usize, &serde_json::Value), k: &PublicKey| {
            let a = field(p, "accused");
            let x = k.x_only_public_key().0;
            (a.len() == 66 && a[2..] == hex::encode(x.serialize())) || convicted[i].contains(&x)
        };
        for k in removed {
            if !proofs.iter().enumerate().any(|p| accuses(p, k)) {
                return fail(
                    "removal_proofs",
                    format!(
                        "no proof convicts the removed key {}",
                        hex::encode(k.serialize())
                    ),
                );
            }
        }
        if operator_accused {
            // the accused is found by x (DEP-06 "The accused is a party, not 33 bytes")
            let operator = hex::encode(self.operator_key.x_only_public_key().0.serialize());
            let id = self.ledger_id_hex();
            let hit = proofs.iter().any(|p| {
                let a = field(p, "accused");
                a.len() == 66
                    && a[2..] == operator
                    && (field(p, "proof_type") == "vaultsignaturerefusal"
                        || field(p, "ledger_id") == id)
            });
            if !hit {
                return fail("removal_proofs", "no proof accuses the operator");
            }
        }
        // Two forms of one proof (one `same_fault`) are one proof, and show a payment once.
        let mut shown: Vec<[u8; 32]> = Vec::new();
        for p in proofs.iter().filter(|p| {
            matches!(
                field(p, "proof_type").as_str(),
                "uncreditedonchainpayment" | "uncreditedlightningpayment"
            )
        }) {
            let fault = match serde_json::from_value::<crate::fraud::FraudProof>(p.clone()) {
                Ok(f) => f.same_fault(),
                Err(_) => {
                    use sha2::{Digest, Sha256};
                    Sha256::digest(p.to_string().as_bytes()).into()
                }
            };
            if !shown.contains(&fault) {
                shown.push(fault);
            }
        }
        if !uncredited.is_empty() && shown.is_empty() {
            return fail("removal_proofs", "uncredited payments, and no proof of one");
        }
        if uncredited.len() > shown.len() {
            return fail(
                "removal_proofs",
                format!(
                    "{} uncredited payments, and {} proofs of one: a proof shows a payment once",
                    uncredited.len(),
                    shown.len()
                ),
            );
        }
        Ok(())
    }

    /// DEP-23 §8.4. That the recorder is the draw's winner over the deciding block is the
    /// signer's check, on its own chain; the fold takes a vault key, during a vacancy or over a
    /// seat not yet rotated (a winner passed over).
    pub(super) fn apply_operator_seat(&mut self, op: &LedgerOperation) -> DepositsResult<()> {
        let LedgerOperation::OperatorSeat {
            deciding_block_height,
            ..
        } = op
        else {
            return Ok(());
        };
        let ctx = apply_ctx();
        if self.vacant.is_none() && self.seated.is_none() {
            return fail("not_vacant", "the ledger has an operator");
        }
        let Some(recorder) = ctx.operator.filter(|r| holds(&self.vault_keys(), r)) else {
            return fail(
                "seat_not_a_vault_key",
                "the seat goes to a key of the vault",
            );
        };
        // §8.1: a round whose seat is not recorded below D + s has ended
        if ctx.height >= deciding_block_height.saturating_add(onevault::SUCCESSION_BLOCKS) {
            return fail(
                "passed_over",
                format!(
                    "an OperatorSeat for the round decided at {}, signed at {}: that round had ended",
                    deciding_block_height, ctx.height
                ),
            );
        }
        self.operator_key = recorder;
        self.parent_pubkey = recorder;
        self.seated = Some(Seated {
            key: recorder,
            height: *deciding_block_height,
            staged: false,
        });
        self.vacant = None;
        self.next_quorum_members.clear();
        if !holds(&self.drawn, &recorder) {
            self.drawn.push(recorder);
        }
        Ok(())
    }

    /// DEP-23 §8.4: `op` is a drawn operator's `QuorumAddMember` or `QuorumRemoveMember`,
    /// before its first rotation, that leaves a full quorum staged.
    pub fn staging_completes(&self, op: &LedgerOperation) -> bool {
        let Some(seated) = &self.seated else {
            return false;
        };
        let (key, added_role) = match op {
            LedgerOperation::QuorumAddMember {
                quorum_member,
                role,
                ..
            } => (quorum_member, Some(*role)),
            LedgerOperation::QuorumRemoveMember { quorum_member, .. } => (quorum_member, None),
            _ => return false,
        };
        let standbys = self
            .next_quorum_members
            .iter()
            .filter(|m| m.pubkey != *key && m.role == Some(1))
            .count()
            + usize::from(added_role == Some(Some(1)));
        let total = self
            .next_quorum_members
            .iter()
            .filter(|m| m.pubkey != *key)
            .count()
            + usize::from(added_role.is_some());
        let has_winner = (added_role.is_some() && same_x(key, &seated.key))
            || self
                .next_quorum_members
                .iter()
                .any(|m| m.pubkey != *key && same_x(&m.pubkey, &seated.key));
        onevault::is_shape(total - standbys, standbys) && !has_winner
    }

    /// DEP-23 §4: what `op` needs at `height`. A record needs `T` signatures by the vault's
    /// keys, standbys included, at any height; a `QuorumBegin` that seats a key the vault does
    /// not have needs `T + 1`; a first `QuorumBegin`, `T` of the keys it seats. The update that
    /// completes a drawn operator's staging (§8.4) needs `T` of the vault's keys too. The
    /// recorder's own signature counts when its key is a vault key. Any other update is
    /// cosigned by a majority of the members, and after `quorum_expiry` only an establishment
    /// is.
    pub fn cosign_requirement(&self, op: &LedgerOperation, height: u32) -> VaultCosignRequirement {
        let vault = self.vault_keys();
        let majority = |n: usize| n / 2 + 1;
        if !vault.is_empty() && self.staging_completes(op) {
            return VaultCosignRequirement {
                required: majority(vault.len()),
                signers: vault,
                allowed: true,
            };
        }
        if is_record(op) {
            if !vault.is_empty() {
                let extra = usize::from(
                    matches!(op, LedgerOperation::QuorumBegin { .. })
                        && !self.new_vault_keys(op).is_empty(),
                );
                return VaultCosignRequirement {
                    required: majority(vault.len()) + extra,
                    signers: vault,
                    allowed: true,
                };
            }
            let staged = pubkeys(&self.next_quorum_members);
            return VaultCosignRequirement {
                required: if staged.is_empty() {
                    0
                } else {
                    majority(staged.len())
                },
                signers: staged,
                allowed: true,
            };
        }
        let members = pubkeys(&self.quorum_members);
        if members.is_empty() {
            return VaultCosignRequirement {
                required: 0,
                signers: vec![],
                allowed: true,
            };
        }
        if self.quorum_expiry.is_some_and(|e| height >= e) && !is_establishment(op) {
            return VaultCosignRequirement {
                required: 0,
                signers: members,
                allowed: false,
            };
        }
        VaultCosignRequirement {
            required: majority(members.len()),
            signers: members,
            allowed: true,
        }
    }

    /// The collateral DEP-05's floor asks of whoever takes this ledger's vault (DEP-23 §8.2).
    pub fn succession_floor_msats(&self) -> u64 {
        onevault::succession_floor_msats(
            self.reserves_amount,
            collateral_floor_bps(self.quorum_members.iter()),
        )
    }

    /// DEP-23 §8.2: who can be drawn, given the keys drawn in earlier rounds of this vacancy.
    pub fn succession_candidates(&self, drawn: &[PublicKey]) -> (Vec<PublicKey>, bool) {
        let all = self.vault_key_members();
        onevault::succession_candidates(
            &pubkeys(&self.quorum_members),
            &pubkeys(&self.quorum_standbys),
            drawn,
            &|k| {
                all.iter()
                    .find(|m| m.pubkey == *k)
                    .and_then(|m| m.succession_max_msats)
                    .unwrap_or(0)
            },
            self.succession_floor_msats(),
        )
    }
}
