//! DEP-06 §Phase 4 "The acquirer's rotation", the rules both sides of it apply: whom a lottery
//! winner seats, how the new vault divides, and what a member checks before it cosigns the
//! `QuorumBegin`. Pure functions shared with cl-deposits' `src/acquire.lisp` through
//! `tests/vectors/acquisition_quorum.json`.

use super::promise_policy::repeat_credit_slack_msat;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Network, Transaction, Txid};
use deposits_core::messages::LedgerOperation;
use deposits_core::tapscript_reserves::{
    TaprootReservesOutput, TapscriptReservesBuilder, VoterSet,
};

/// A consent counts toward an acquisition's quorum while its commitment runs at least this many
/// blocks past the tip: the vault is funded before its `QuorumBegin` can be cosigned.
pub(crate) const CONSENT_MARGIN: u32 = 432;
/// Spends between a claim and the vault a `QuorumBegin` names that a member follows back.
pub(crate) const MAX_HOPS: usize = 8;

/// The members a winner seats, from `former` (those of the quorum the dispute ended that consent,
/// in order) and `outsiders` (operators outside it that consent and have the collateral, in the
/// winner's random order). Three former members or more seat a quorum by themselves, the largest
/// valid size; fewer are completed to the smallest (3), never past it. With no former member the
/// outsiders alone would meet the new vault's tier-0 threshold, so nobody is seated.
/// `(seats, missing)`: `None` while it cannot be met, `missing` the outsiders it still needs.
pub(crate) fn seat_acquisition<T: PartialEq + Clone>(
    former: &[T],
    outsiders: &[T],
) -> (Option<Vec<T>>, usize) {
    let smallest = deposits_core::VALID_QUORUM_SIZES[0];
    if former.len() >= smallest {
        return (
            deposits_core::rotation_seat::seat_consenting(&[], former),
            0,
        );
    }
    let need = smallest - former.len();
    // Tier 0 of a vault of `smallest` members and the operator: 1 + floor(N/2).
    if need > (smallest + 1) / 2 {
        return (None, 0);
    }
    if outsiders.len() < need {
        return (None, need - outsiders.len());
    }
    let mut seats = former.to_vec();
    seats.extend_from_slice(&outsiders[..need]);
    (Some(seats), 0)
}

/// DEP-05 `min_member_collateral` for an outsider's seat in the quorum that will hold
/// `claim_sats`: the operator's own figure (`DEPOSITS_MIN_MEMBER_COLLATERAL_MSATS`), else a third
/// of it.
pub(crate) fn outsider_collateral_floor(claim_sats: u64) -> u64 {
    std::env::var("DEPOSITS_MIN_MEMBER_COLLATERAL_MSATS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| (claim_sats * 1000).div_ceil(3))
}

/// How a vault of `vault` msats divides into `(reserves, collateral)`: in the proportion the
/// ledger had, but reserves never below what it owes, and collateral never below the floor the
/// staged members ask (DEP-05). `None` when the vault cannot do both.
pub(crate) fn divide_vault(
    vault: u64,
    reserves: u64,
    collateral: u64,
    owed: u64,
    floor_bps: u16,
) -> Option<(u64, u64)> {
    let floor = (vault as u128 * floor_bps as u128).div_ceil(10_000) as u64;
    let all = reserves as u128 + collateral as u128;
    let share = (vault as u128 * collateral as u128)
        .checked_div(all)
        .unwrap_or(0) as u64;
    let c = floor.max(share.min(vault.checked_sub(owed)?));
    let r = vault.checked_sub(c)?;
    (r >= owed).then_some((r, c))
}

/// [`divide_vault`] for a vault whose reserves must cover `owed`, the ledger's obligations and the
/// residue, and keep [`repeat_credit_slack_msat`] and `hold` free beside it when they can
/// (`Node::acquisition_owed`): the 1 msat credits that slack is for are then never taken from the
/// residue's room. A vault is built with room for the slack; one an earlier release built may lack
/// it, and is begun all the same.
pub(crate) fn size_vault(
    vault: u64,
    reserves: u64,
    collateral: u64,
    owed: u64,
    hold: u64,
    floor_bps: u16,
) -> Option<(u64, u64)> {
    let slack = repeat_credit_slack_msat();
    [slack.saturating_add(hold), slack, 0]
        .into_iter()
        .find_map(|free| {
            let owed = owed.saturating_add(free);
            divide_vault(vault, reserves, collateral, owed, floor_bps)
        })
}

/// The smallest vault, in sats, [`divide_vault`] can divide.
pub(crate) fn least_vault_sats(owed: u64, floor_bps: u16) -> u64 {
    if floor_bps >= 10_000 {
        return u64::MAX / 1000;
    }
    let mut s = (owed as u128 * 10_000).div_ceil(1000 * (10_000 - floor_bps as u128)) as u64;
    while divide_vault(s * 1000, 0, 0, owed, floor_bps).is_none() {
        s += 1;
    }
    s
}

/// What one spend may take from the value it moves: 2%, or 500 sats if that is more.
pub(crate) fn fee_allowance(source_sats: u64) -> u64 {
    (source_sats / 50).max(500)
}

/// Where a vault's funding leads back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Descent {
    /// This many transactions moved output 0 of the claim into output 0 of the funding, each with
    /// the one before it as input 0; 1 when the funding spends the claim itself.
    Hops(usize),
    /// Not to the claim.
    No,
    /// A transaction on the way is not known to our chain view.
    Unknown,
}

pub(crate) fn claim_descent(
    tx_of: impl Fn(&Txid) -> Option<Transaction>,
    claim: &Txid,
    funding: &Txid,
) -> Descent {
    let mut at = *funding;
    for hops in 1..=MAX_HOPS {
        let Some(tx) = tx_of(&at) else {
            return Descent::Unknown;
        };
        match tx.input.first().map(|i| i.previous_output) {
            Some(p) if p.vout == 0 && p.txid == *claim => return Descent::Hops(hops),
            Some(p) if p.vout == 0 => at = p.txid,
            _ => return Descent::No,
        }
    }
    Descent::No
}

/// What is left of `sats` after `hops` spends that each took no more than [`fee_allowance`].
pub(crate) fn least_moved(sats: u64, hops: usize) -> u64 {
    (0..hops).fold(sats, |s, _| s.saturating_sub(fee_allowance(s)))
}

/// What a winner's claim should have left in its output, in sats: the lottery output it spent and the
/// pledge its arm declared, less the claim's fee. `pledge` is `None` where no arm of its declared
/// one, as before the rule. It counts as no less than every participant's had to be, the cover of
/// what the ledger owes (`obligations`, msat) in the proportion of the disputed vault's `reserves` and
/// `collateral` plus the claim's fee (DEP-03 §Eligibility snapshot): a winner can date a smaller arm
/// back. Of a fee above 2% or 5,000 sats only that much counts, or a miner's friend could pay itself.
pub(crate) fn first_vault_due(
    lottery_sats: u64,
    pledge: Option<u64>,
    obligations: u64,
    reserves: u64,
    collateral: u64,
    claim_fee: u64,
) -> u64 {
    use deposits_core::tapscript_reserves::CLAIM_FEE_FLOOR_SATS;
    let cover = (obligations as u128 * collateral as u128)
        .checked_div(reserves as u128)
        .unwrap_or(0)
        .div_ceil(1000) as u64;
    let pledge = pledge.map_or(0, |p| p.max(cover.saturating_add(CLAIM_FEE_FLOOR_SATS)));
    let all = lottery_sats.saturating_add(pledge);
    all - claim_fee.min((all / 50).max(CLAIM_FEE_FLOOR_SATS)).min(all)
}

/// Why a member refuses the amounts of an acquirer's first `QuorumBegin`, or `None`: the vault
/// holds the claim whole but for the fees, and what the claim should have paid (`due`,
/// [`first_vault_due`]) likewise, if only by a coin the winner added; and the reserves hold what the
/// ledger owes, the residue on record included.
pub(crate) fn value_refusal(
    claim_sats: u64,
    due: u64,
    hops: usize,
    vault_sats: u64,
    reserves: u64,
    owed: u64,
) -> Option<&'static str> {
    if vault_sats < least_moved(claim_sats, hops) {
        Some("vault_below_claim")
    } else if vault_sats < least_moved(due, hops) {
        Some("vault_below_declared")
    } else if reserves < owed {
        Some("reserves_below_obligations")
    } else {
        None
    }
}

/// Whether `op` may stand between a `DisputeAcquire` and the custodian's `QuorumBegin`: nobody
/// cosigns there, so only what seats the quorum may.
pub(crate) fn before_quorum_op(op: &LedgerOperation) -> bool {
    matches!(
        op,
        LedgerOperation::QuorumAddMember { .. }
            | LedgerOperation::QuorumRemoveMember { .. }
            | LedgerOperation::QuorumJoin { .. }
    )
}

/// DEP-06 §Phase 4: the position of the first of `ops`, what a custodian recorded between its
/// `DisputeAcquire` and its `QuorumBegin`, that a member refuses. Nobody cosigns there, so nothing
/// may move but what seats the quorum. What the confiscation left unpaid is owed all the same, so a
/// chain that credited it early (an earlier release did) stands: a `DepositOpen`, which moves
/// nothing; a `MigrationCredit` whose source notice and `QuorumBegin` `reached` holds of; and the
/// `OnchainCredit` of a payment of `owed` (its output, deposit and msats), whole, once.
pub(crate) fn early_op_refused(
    ops: &[LedgerOperation],
    owed: &[(bitcoin::OutPoint, [u8; 16], u64)],
    reached: impl Fn(&[u8], &[u8]) -> bool,
) -> Option<usize> {
    use bitcoin::hashes::Hash;
    let mut owed = owed.to_vec();
    ops.iter().position(|op| match op {
        op if before_quorum_op(op) => false,
        LedgerOperation::DepositOpen { .. } => false,
        LedgerOperation::MigrationCredit {
            source_notice_update,
            source_qb_update,
            ..
        } => !reached(source_notice_update, source_qb_update),
        LedgerOperation::OnchainCredit {
            txid,
            vout,
            deposit_id,
            amount,
            ..
        } => {
            let at = bitcoin::OutPoint::new(Txid::from_byte_array(*txid), *vout);
            match owed.iter().position(|o| *o == (at, *deposit_id, *amount)) {
                Some(i) => {
                    owed.remove(i);
                    false
                }
                None => true,
            }
        }
        _ => true,
    })
}

/// A vault by the fields its script is built from, as an `acquisition_sign` names it and as a
/// `QuorumBegin` declares it; the operator and the network complete it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct VaultSpec {
    /// 33-byte keys, hex.
    pub members: Vec<String>,
    pub quorum_expiry: u32,
    pub ledger_hash: String,
    pub protocol_version: String,
}

impl VaultSpec {
    /// The vault a `QuorumBegin` declares; `None` for any other operation.
    pub(crate) fn of_quorum_begin(op: &LedgerOperation) -> Option<Self> {
        match op {
            LedgerOperation::QuorumBegin {
                quorum_members,
                quorum_expiry,
                ledger_hash,
                protocol_version,
                ..
            } => Some(Self {
                members: quorum_members
                    .iter()
                    .map(|m| m.pubkey.to_string())
                    .collect(),
                quorum_expiry: *quorum_expiry,
                ledger_hash: hex::encode(ledger_hash),
                protocol_version: protocol_version.clone().unwrap_or_else(|| {
                    deposits_core::ruleset::resolve_or_current(None).name.into()
                }),
            }),
            _ => None,
        }
    }

    pub(crate) fn keys(&self) -> Result<Vec<PublicKey>, String> {
        self.members
            .iter()
            .map(|m| m.parse().map_err(|e| format!("member key: {e}")))
            .collect()
    }

    pub(crate) fn hash(&self) -> Result<[u8; 32], String> {
        hex::decode(&self.ledger_hash)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| "ledger_hash is not 32 bytes of hex".into())
    }

    /// The output its script makes under `operator`.
    pub(crate) fn output(
        &self,
        operator: &PublicKey,
        network: Network,
    ) -> Result<TaprootReservesOutput, String> {
        let ruleset = deposits_core::ruleset::lookup(&self.protocol_version)
            .ok_or_else(|| format!("unknown ruleset {}", self.protocol_version))?;
        let mut others = self.keys()?;
        others.retain(|k| k != operator);
        let voters = VoterSet::new(*operator, others);
        let config = (ruleset.tier_config_factory)(voters.total_count(), self.quorum_expiry);
        TapscriptReservesBuilder::new(voters, config, network, self.hash()?)
            .build()
            .map_err(|e| format!("the vault's script: {e:?}"))
    }
}

/// DEP-05 §QuorumBegin: `reserves_id` is the script of the quorum `op` declares, under `operator`.
/// An address the operator alone chose says nothing about who can spend it.
pub(crate) fn declared_vault_script(
    op: &LedgerOperation,
    operator: &PublicKey,
    network: Network,
) -> Result<bitcoin::ScriptBuf, String> {
    let (Some(spec), LedgerOperation::QuorumBegin { reserves_id, .. }) =
        (VaultSpec::of_quorum_begin(op), op)
    else {
        return Err("not a QuorumBegin".into());
    };
    let script = spec.output(operator, network)?.script_pubkey();
    if !super::acquire_rotation::pays_reserves(&script, reserves_id, network) {
        return Err(format!(
            "reserves_id {reserves_id} is not the vault of the quorum the QuorumBegin declares"
        ));
    }
    Ok(script)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::{sha256, Hash};
    use serde_json::Value;

    fn strings(v: &Value) -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    }

    /// `acquisition_quorum.json`, shared with cl-deposits and the spec (its `cases` are tested in
    /// acquire_rotation.rs).
    #[test]
    fn the_rules_match_the_shared_vector() {
        let v: Value =
            serde_json::from_str(include_str!("../../tests/vectors/acquisition_quorum.json"))
                .unwrap();
        let all = |k: &str| v[k].as_array().unwrap().clone();
        let n = |c: &Value, k: &str| c[k].as_u64().unwrap();
        assert_eq!(v["consent_margin"], CONSENT_MARGIN);
        for c in all("seats") {
            let (seats, missing) =
                seat_acquisition(&strings(&c["former"]), &strings(&c["outsiders"]));
            assert_eq!(serde_json::to_value(seats).unwrap(), c["seated"], "{c}");
            assert_eq!(missing as u64, n(&c, "missing"), "{c}");
        }
        for c in all("outsider_collateral") {
            assert_eq!(outsider_collateral_floor(n(&c, "claim")), n(&c, "msats"));
        }
        for c in all("amounts") {
            let (owed, bps) = (n(&c, "owed"), n(&c, "floor_bps") as u16);
            let got = divide_vault(
                n(&c, "vault"),
                n(&c, "reserves"),
                n(&c, "collateral"),
                owed,
                bps,
            );
            assert_eq!(serde_json::to_value(got).unwrap(), c["divided"], "{c}");
            assert_eq!(least_vault_sats(owed, bps), n(&c, "least"), "{c}");
        }
        let id = |s: &str| Txid::from_byte_array(sha256::Hash::hash(s.as_bytes()).to_byte_array());
        let mut txs = std::collections::HashMap::new();
        for (name, ins) in v["descent"]["txs"].as_object().unwrap() {
            let input = ins
                .as_array()
                .unwrap()
                .iter()
                .map(|i| bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint::new(
                        id(i[0].as_str().unwrap()),
                        i[1].as_u64().unwrap() as u32,
                    ),
                    ..Default::default()
                })
                .collect();
            txs.insert(
                id(name),
                Transaction {
                    version: bitcoin::transaction::Version::TWO,
                    lock_time: bitcoin::absolute::LockTime::ZERO,
                    input,
                    output: vec![],
                },
            );
        }
        for c in v["descent"]["cases"].as_array().unwrap() {
            let got = claim_descent(
                |t| txs.get(t).cloned(),
                &id("claim"),
                &id(c["funding"].as_str().unwrap()),
            );
            let want = match &c["hops"] {
                Value::Bool(false) => Descent::No,
                Value::String(_) => Descent::Unknown,
                h => Descent::Hops(h.as_u64().unwrap() as usize),
            };
            assert_eq!(got, want, "{c}");
        }
        for c in all("due") {
            let got = first_vault_due(
                n(&c, "lottery"),
                c["pledge"].as_u64(),
                n(&c, "obligations"),
                n(&c, "reserves"),
                n(&c, "collateral"),
                n(&c, "claim_fee"),
            );
            assert_eq!(got, n(&c, "due"), "{c}");
        }
        for c in all("values") {
            let got = value_refusal(
                n(&c, "claim"),
                c["due"].as_u64().unwrap_or(n(&c, "claim")),
                n(&c, "hops") as usize,
                n(&c, "vault"),
                n(&c, "reserves"),
                n(&c, "owed"),
            );
            assert_eq!(serde_json::to_value(got).unwrap(), c["refusal"], "{c}");
        }
        // The names are the operations' wire names; every other one is refused (but the residue's,
        // `winner_residue.json`).
        let key: PublicKey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            .parse()
            .unwrap();
        let join = LedgerOperation::QuorumJoin {
            operator_id: key,
            ledger_id: String::new(),
            membership_expires: 0,
        };
        let remove = LedgerOperation::QuorumRemoveMember {
            quorum_member: key,
            operator_signature: [0; 64],
        };
        assert!(before_quorum_op(&join) && before_quorum_op(&remove));
        assert!(!before_quorum_op(&LedgerOperation::LedgerClose));
        assert_eq!(
            strings(&v["before_quorum"]["allowed"]),
            ["quorum_add_member", "quorum_remove_member", "quorum_join"]
        );
    }
    /// `winner_residue.json`, shared with cl-deposits and the spec: what an acquirer's reserves are
    /// sized for, and what a member accepts between an acquire and its `QuorumBegin`.
    #[test]
    fn the_residue_matches_the_shared_vector() {
        use deposits_core::TlvDecode;
        let v: Value =
            serde_json::from_str(include_str!("../../tests/vectors/winner_residue.json")).unwrap();
        let n = |c: &Value, k: &str| c[k].as_u64().unwrap();
        let all = |k: &str| v[k].as_array().unwrap().clone();
        for c in all("due") {
            let due = c["quorum_begin"].as_u64().map(|q| {
                deposits_core::fraud::residue_due(
                    n(&c, "acquired") as u32,
                    n(&c, "service_response_blocks") as u32,
                    q as u32,
                )
            });
            assert_eq!(serde_json::to_value(due).unwrap(), c["due"], "{c}");
        }
        for c in all("amounts") {
            let got = size_vault(
                n(&c, "vault"),
                n(&c, "reserves"),
                n(&c, "collateral"),
                n(&c, "owed"),
                n(&c, "hold"),
                n(&c, "floor_bps") as u16,
            );
            assert_eq!(serde_json::to_value(got).unwrap(), c["divided"], "{c}");
        }
        let bytes = |v: &Value| hex::decode(v.as_str().unwrap()).unwrap();
        for c in all("early") {
            let ops: Vec<LedgerOperation> = c["ops"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| LedgerOperation::tlv_decode(&bytes(h)).unwrap())
                .collect();
            let owed: Vec<_> = c["owed"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| {
                    let txid = Txid::from_byte_array(bytes(&o["txid"]).try_into().unwrap());
                    (
                        bitcoin::OutPoint::new(txid, n(o, "vout") as u32),
                        bytes(&o["deposit_id"]).try_into().unwrap(),
                        n(o, "msats"),
                    )
                })
                .collect();
            let reached = c["migration_reached"] == true;
            let got = early_op_refused(&ops, &owed, |_, _| reached);
            assert_eq!(serde_json::to_value(got).unwrap(), c["refused"], "{c}");
        }
        assert_eq!(v["slack"], repeat_credit_slack_msat());
        assert_eq!(
            (all("due").len(), all("amounts").len(), all("early").len()),
            (9, 10, 13)
        );
    }
}
