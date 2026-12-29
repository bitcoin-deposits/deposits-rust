//! DEP-23, One Vault, One Move.
//!
//! A vault is one threshold of the quorum's keys (members and standbys) with no timelock, and the
//! operator holds none of them. Every spend is a move rebuilt from one ledger record: a rotation
//! (`QuorumBegin`) or a removal (`QuorumRemoval`). When the operator is removed the vault stays
//! with the quorum and a later block's hash draws the member that operates next.
//!
//! The first half of this module is arithmetic that names no transaction: thresholds, the keys
//! left after a removal, a removal's amounts (§6), the draw (§8.3) and its rounds (§8.1). The
//! second half is the vault on Bitcoin (§3), the rotation's transaction and ladder (DEP-03) and
//! the removal's (§6).

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::key::TweakedPublicKey;
use bitcoin::opcodes::all::{
    OP_CHECKSIG, OP_CHECKSIGADD, OP_DROP, OP_GREATERTHANOREQUAL, OP_RETURN,
};
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::secp256k1::{PublicKey, Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness,
};
use crate::fraud::same_x;
use sha2::{Digest, Sha256};

/// The only ruleset of DEP-23 (DEP-18 §one-vault-v10).
pub const RULESET: &str = "one-vault-v10";
/// Its reserves family.
pub const FAMILY: &str = "one-vault-v1";
/// DEP-23 §1: one round of succession.
pub const SUCCESSION_BLOCKS: u32 = 144;
/// DEP-23 §1: notice before a new key can hold a vault.
pub const KEY_NOTICE_BLOCKS: u32 = 144;
/// DEP-11 `inactivity_blocks` (default).
pub const INACTIVITY_BLOCKS: u32 = 144;
/// Sats: the smallest output a move makes.
pub const DUST: u64 = 330;
/// DEP-03 §Fee ladder: a move is signed at m, 2m, 4m and 8m.
pub const RUNGS: usize = 4;
/// sat/vB while no `reference_feerate_sat_vb` is recorded (DEP-03).
pub const DEFAULT_FEERATE: u64 = 2;
/// nSequence of every input of a move: replaceable, no relative lock.
pub const SEQUENCE_RBF: Sequence = Sequence(0xffff_fffd);
/// BIP-341's unspendable internal key.
pub const NUMS_POINT: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// DEP-23 §1: confirmations after which a move or a deciding block is final.
pub fn final_depth(network: Network) -> u32 {
    match network {
        Network::Bitcoin => 6,
        Network::Regtest => 1,
        _ => 3,
    }
}

// ---------------------------------------------------------------------------
// §2: shapes and thresholds

/// (members, standbys) a `QuorumBegin` may seat.
pub const SHAPES: [(usize, usize); 3] = [(3, 2), (5, 4), (7, 4)];

/// `T = floor(N / 2) + 1` over the keys a vault has.
pub fn threshold(n: usize) -> usize {
    n / 2 + 1
}

pub fn is_shape(members: usize, standbys: usize) -> bool {
    SHAPES.contains(&(members, standbys))
}

/// §5: removed keys leave, and each member seat they empty is filled by the first standby left,
/// in `standbys` order. Returns (members, standbys).
pub fn keys_left<K: PartialEq + Clone>(
    members: &[K],
    standbys: &[K],
    removed: &[K],
) -> (Vec<K>, Vec<K>) {
    let mut spare: std::collections::VecDeque<K> = standbys
        .iter()
        .filter(|k| !removed.contains(k))
        .cloned()
        .collect();
    let mut left = Vec::with_capacity(members.len());
    for m in members {
        if removed.contains(m) {
            if let Some(s) = spare.pop_front() {
                left.push(s);
            }
        } else {
            left.push(m.clone());
        }
    }
    (left, spare.into_iter().collect())
}

// ---------------------------------------------------------------------------
// §6: a removal's amounts. Amounts are sats unless named msats.

/// Which of §6's cases a removal is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemovalCase {
    /// The operator keeps its seat.
    Stays,
    /// The ledger has no operator already.
    Vacant,
    /// The operator is removed for fraud: its stake is forfeited.
    Fraud,
    /// The operator is removed as inactive, expired or resigned: its stake returns to it.
    Absent,
}

/// One rung of a removal: what the next vault holds, and each stake output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalRung {
    pub next_vault: u64,
    pub stakes: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalPlan {
    /// Rung 0 first.
    pub rungs: Vec<RemovalRung>,
    /// Msats credited to each `uncredited` entry, in its order.
    pub credits: Vec<u64>,
    pub reserves_msats: u64,
    pub collateral_msats: u64,
}

/// §6 "needs a splice-in": the amounts do not allow the removal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalShort(pub &'static str);

impl std::fmt::Display for RemovalShort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "removal: {}; it needs a splice-in", self.0)
    }
}

fn ceil_div(a: i128, b: i128) -> i128 {
    (a + b - 1).div_euclid(b)
}

/// DEP-23 §6. `vault` and `splice` are the spent vault's and the splice-in's values. `fee`
/// takes a rung and the number of stake outputs and returns that rung's fee. `uncredited` is
/// the msats proven uncredited (fraud only) and `recipients` the number of keys that share a
/// forfeited stake.
pub fn removal_plan(
    case: RemovalCase,
    vault: u64,
    splice: u64,
    obligations_msats: u64,
    reserves_msats: u64,
    fee: &dyn Fn(usize, usize) -> u64,
    uncredited: &[u64],
    recipients: usize,
) -> Result<RemovalPlan, RemovalShort> {
    let dust = DUST as i128;
    let input = vault as i128 + splice as i128;
    let fee = |i: usize, n: usize| fee(i, n) as i128;
    let obligations = obligations_msats as i128;
    match case {
        RemovalCase::Stays => {
            let v0 = input - fee(0, 0);
            let collateral = 1000 * v0 - reserves_msats as i128;
            if collateral < 0 || v0 < dust {
                return Err(RemovalShort("the collateral does not cover the fee"));
            }
            let mut rungs = vec![RemovalRung {
                next_vault: v0 as u64,
                stakes: vec![],
            }];
            for i in 1..RUNGS {
                let v = input - fee(i, 0);
                if v < dust || 1000 * (v0 - v) > collateral {
                    break;
                }
                rungs.push(RemovalRung {
                    next_vault: v as u64,
                    stakes: vec![],
                });
            }
            Ok(RemovalPlan {
                rungs,
                credits: vec![],
                reserves_msats,
                collateral_msats: collateral as u64,
            })
        }
        RemovalCase::Vacant => {
            let v0 = input - fee(0, 0);
            if v0 < dust || 1000 * v0 < obligations {
                return Err(RemovalShort("nothing pays the fee"));
            }
            Ok(RemovalPlan {
                rungs: vec![RemovalRung {
                    next_vault: v0 as u64,
                    stakes: vec![],
                }],
                credits: vec![],
                reserves_msats: (1000 * v0) as u64,
                collateral_msats: 0,
            })
        }
        RemovalCase::Fraud | RemovalCase::Absent => {
            let n = if case == RemovalCase::Fraud {
                recipients
            } else {
                1
            };
            let owed = ceil_div(obligations, 1000);
            // (credits, keep) with `n_out` stake outputs
            let amounts = |n_out: usize| -> Result<(Vec<u64>, i128), RemovalShort> {
                let stake = input - fee(0, n_out) - owed;
                if stake < 0 {
                    return Err(RemovalShort(
                        "the vault does not cover what is owed and the fee",
                    ));
                }
                let sum_u: i128 = uncredited.iter().map(|u| *u as i128).sum();
                let credits: Vec<u64> = if sum_u <= 1000 * stake {
                    uncredited.to_vec()
                } else {
                    uncredited
                        .iter()
                        .map(|u| ((*u as i128 * 1000 * stake).div_euclid(sum_u)) as u64)
                        .collect()
                };
                let owed_after = obligations + credits.iter().map(|c| *c as i128).sum::<i128>();
                Ok((credits, dust.max(ceil_div(owed_after, 1000))))
            };
            let stakes = |e: i128| -> Option<Vec<u64>> {
                if e < 0 {
                    return None;
                }
                if case == RemovalCase::Fraud {
                    let (q, r) = (e / n as i128, e % n as i128);
                    let mut s = vec![q as u64; n];
                    s[0] = (q + r) as u64;
                    Some(s)
                } else {
                    Some(vec![e as u64])
                }
            };
            let all_dust = |s: &Vec<u64>| s.iter().all(|a| *a as i128 >= dust);
            // whether there are stake outputs changes the fee, so try with them first
            let (credits, keep) = amounts(n)?;
            let s0 = if n > 0 {
                stakes(input - fee(0, n) - keep)
            } else {
                None
            };
            match s0 {
                Some(s0) if all_dust(&s0) => {
                    let mut rungs = vec![RemovalRung {
                        next_vault: keep as u64,
                        stakes: s0,
                    }];
                    for i in 1..RUNGS {
                        match stakes(input - fee(i, n) - keep) {
                            Some(s) if all_dust(&s) => rungs.push(RemovalRung {
                                next_vault: keep as u64,
                                stakes: s,
                            }),
                            _ => break,
                        }
                    }
                    Ok(RemovalPlan {
                        rungs,
                        credits,
                        reserves_msats: (1000 * keep) as u64,
                        collateral_msats: 0,
                    })
                }
                _ => {
                    // no stake outputs: one rung, everything stays in the vault
                    let (credits, keep) = amounts(0)?;
                    let v0 = input - fee(0, 0);
                    if v0 < keep {
                        return Err(RemovalShort(
                            "the vault does not cover what is owed and the fee",
                        ));
                    }
                    Ok(RemovalPlan {
                        rungs: vec![RemovalRung {
                            next_vault: v0 as u64,
                            stakes: vec![],
                        }],
                        credits,
                        reserves_msats: (1000 * v0) as u64,
                        collateral_msats: 0,
                    })
                }
            }
        }
    }
}

/// DEP-03 "Rotation transaction": `46 + 30 × voters + Σ (9 + len spk) + splice_vsize`, the
/// splice term 68 for a key-path or P2WPKH splice-in.
pub fn rotation_vsize(voters: usize, spk_lengths: &[usize], splice: bool) -> u64 {
    (46 + 30 * voters
        + spk_lengths.iter().map(|l| 9 + l).sum::<usize>()
        + if splice { 68 } else { 0 }) as u64
}

/// DEP-03's `rotation_vsize` over a removal's outputs: the next vault (34), the stake outputs (34
/// each, or `return_spk_len` for a named return) and the anchor (34).
pub fn removal_vsize(
    voters: usize,
    n_stakes: usize,
    splice: bool,
    return_spk_len: Option<usize>,
) -> u64 {
    let mut lens = vec![34usize];
    match return_spk_len {
        Some(l) => lens.push(l),
        None => lens.extend(std::iter::repeat(34).take(n_stakes)),
    }
    lens.push(34);
    rotation_vsize(voters, &lens, splice)
}

/// The fee of a removal's rung `i` with `n_stakes` stake outputs: `feerate × 2^i × vsize`.
pub fn removal_fee(
    voters: usize,
    feerate: u64,
    splice: bool,
    return_spk_len: Option<usize>,
    rung: usize,
    n_stakes: usize,
) -> u64 {
    let ret = if n_stakes > 0 { return_spk_len } else { None };
    feerate * (1u64 << rung) * removal_vsize(voters, n_stakes, splice, ret)
}

/// DEP-03 §Fee ladder: what each rung of `plan` leaves the next vault below rung 0's, in sats
/// and rung order: the rung's extra fee where the operator stays, 0 where the stake outputs
/// bear it.
pub fn plan_rung_fees(plan: &RemovalPlan) -> Vec<u64> {
    let v0 = plan.rungs.first().map_or(0, |r| r.next_vault);
    plan.rungs.iter().map(|r| v0.saturating_sub(r.next_vault)).collect()
}

/// DEP-03 §Fee ladder: what each of `rungs` rungs of a rotation pays above its rung 0, in sats
/// and rung order: `(2^i - 1) × fee_0`, `fee_0` the feerate times `rotation_vsize` over the
/// new vault, `extra_spk_lengths` and the anchor. `splice_vsize` is the splice-in's term (0
/// with none).
pub fn rotation_rung_fees(
    voters: usize,
    feerate: u64,
    extra_spk_lengths: &[usize],
    splice_vsize: u64,
    rungs: usize,
) -> Vec<u64> {
    let mut lens = vec![34usize];
    lens.extend_from_slice(extra_spk_lengths);
    lens.push(34);
    let fee0 = feerate * (rotation_vsize(voters, &lens, false) + splice_vsize);
    (0..rungs.clamp(1, RUNGS)).map(|i| ((1u64 << i) - 1) * fee0).collect()
}

/// The §6 plan of a removal of a vault from its ledger's books: the vault holds the reserves
/// and the collateral its record says less `short_sats`, the extra fee of the rung of that
/// record's move that confirmed (DEP-03 §Fee ladder: 0 for rung 0), and the fee is at its
/// reference feerate.
pub fn ledger_removal_plan(
    case: RemovalCase,
    reserves_msats: u64,
    collateral_msats: u64,
    obligations_msats: u64,
    voters: usize,
    reference_feerate: Option<u32>,
    uncredited: &[u64],
    recipients: usize,
    splice_msats: u64,
    return_spk_len: Option<usize>,
    short_sats: u64,
) -> Result<RemovalPlan, RemovalShort> {
    let feerate = reference_feerate.map(u64::from).unwrap_or(DEFAULT_FEERATE);
    let splice = splice_msats > 0;
    let vault = ((reserves_msats + collateral_msats) / 1000)
        .checked_sub(short_sats)
        .ok_or(RemovalShort("the vault holds less than the rung that made it paid"))?;
    removal_plan(
        case,
        vault,
        splice_msats / 1000,
        obligations_msats,
        reserves_msats,
        &|i, n| removal_fee(voters, feerate, splice, return_spk_len, i, n),
        uncredited,
        recipients,
    )
}

// ---------------------------------------------------------------------------
// §8: the draw and its rounds

/// BIP-340 tagged hash: `SHA256(SHA256(tag) ‖ SHA256(tag) ‖ parts…)`.
pub fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let th = Sha256::digest(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(th);
    h.update(th);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// §8.3: `seed = tagged_hash("deposits/succession", ledger_id ‖ block_hash)`, the block hash in
/// header byte order.
pub fn succession_seed(ledger_id: &[u8; 32], block_hash: &[u8; 32]) -> [u8; 32] {
    tagged_hash("deposits/succession", &[ledger_id, block_hash])
}

/// §8.3: `score(k) = tagged_hash("deposits/succession/score", seed ‖ k)`.
pub fn succession_score(seed: &[u8; 32], key: &PublicKey) -> [u8; 32] {
    tagged_hash("deposits/succession/score", &[seed, &key.serialize()])
}

/// §8.3: the candidate with the lowest score, compared as big-endian numbers. The first of
/// equal scores wins.
pub fn draw_winner(
    ledger_id: &[u8; 32],
    block_hash: &[u8; 32],
    candidates: &[PublicKey],
) -> Option<PublicKey> {
    let seed = succession_seed(ledger_id, block_hash);
    let mut best: Option<(PublicKey, [u8; 32])> = None;
    for k in candidates {
        let s = succession_score(&seed, k);
        if best.as_ref().map(|(_, b)| s < *b).unwrap_or(true) {
            best = Some((*k, s));
        }
    }
    best.map(|(k, _)| k)
}

/// §8.2: who can be drawn this round. `members` and `standbys` are the vault's keys as it
/// stands below the deciding block, `drawn` the keys drawn in earlier rounds of this vacancy,
/// `cap` each key's `succession_max_msats` (0 when it named none) and `floor_msats` the
/// collateral the vault's reserves need. The pool's members, else its standbys; with neither,
/// the keys drawn earlier are allowed again. Returns the candidates and whether they are such
/// a second draw.
pub fn succession_candidates(
    members: &[PublicKey],
    standbys: &[PublicKey],
    drawn: &[PublicKey],
    cap: &dyn Fn(&PublicKey) -> u64,
    floor_msats: u64,
) -> (Vec<PublicKey>, bool) {
    let pick = |drawn: &[PublicKey]| -> Vec<PublicKey> {
        let able = |ks: &[PublicKey]| -> Vec<PublicKey> {
            ks.iter()
                .filter(|k| !drawn.iter().any(|d| same_x(d, k)) && cap(k) >= floor_msats)
                .copied()
                .collect()
        };
        let m = able(members);
        if m.is_empty() {
            able(standbys)
        } else {
            m
        }
    };
    let fresh = pick(drawn);
    if fresh.is_empty() {
        (pick(&[]), !drawn.is_empty())
    } else {
        (fresh, false)
    }
}

/// §8.1: the height at which the round decided at `deciding_height` ends and its winner is
/// passed over, or `None` if the succession is over. `D + s` with no winner, or one that has
/// not by then recorded its `OperatorSeat` and staged a full quorum; `D + 2s + w` if it has,
/// and has not by then recorded its rotation.
pub fn round_end(
    deciding_height: u32,
    winner: bool,
    seated_and_staged: bool,
    rotated: bool,
) -> Option<u32> {
    if !winner || !seated_and_staged {
        Some(deciding_height + SUCCESSION_BLOCKS)
    } else if !rotated {
        Some(deciding_height + 2 * SUCCESSION_BLOCKS + KEY_NOTICE_BLOCKS)
    } else {
        None
    }
}

/// The collateral DEP-05's floor asks of whoever takes a vault holding `reserves_msats`: the
/// least `c` with `c / (reserves + c)` at `floor_bps`.
pub fn succession_floor_msats(reserves_msats: u64, floor_bps: u16) -> u64 {
    let bps = floor_bps as u128;
    ((bps * reserves_msats as u128 + (10000 - bps) - 1) / (10000 - bps)) as u64
}

// ---------------------------------------------------------------------------
// §3: the vault on Bitcoin

/// A vault: `T` of the x-only keys of a quorum's members and standbys, and the unspendable
/// commitment to the creating record's `ledger_hash`.
#[derive(Clone, Debug)]
pub struct Vault {
    /// The x-only keys in ascending byte order, as the signing leaf lists them.
    pub chain_keys: Vec<XOnlyPublicKey>,
    pub threshold: usize,
    pub ledger_hash: [u8; 32],
    pub leaf: ScriptBuf,
    pub commitment: ScriptBuf,
    pub spend_info: TaprootSpendInfo,
}

fn nums() -> XOnlyPublicKey {
    XOnlyPublicKey::from_slice(&NUMS_POINT).expect("the NUMS point is a valid x-only key")
}

impl Vault {
    /// §3. `keys` are the members and standbys, in any order.
    pub fn build(keys: &[PublicKey], ledger_hash: [u8; 32]) -> Result<Self, String> {
        let mut chain: Vec<XOnlyPublicKey> = keys.iter().map(|k| k.x_only_public_key().0).collect();
        chain.sort_by_key(|k| k.serialize());
        let n = chain.len();
        if !(1..=16).contains(&n) {
            return Err(format!("a vault has 1 to 16 keys, not {n}"));
        }
        if chain.windows(2).any(|w| w[0] == w[1]) {
            return Err("two keys of a vault share an x-only key".into());
        }
        let t = threshold(n);
        let mut b = Builder::new()
            .push_x_only_key(&chain[0])
            .push_opcode(OP_CHECKSIG);
        for k in &chain[1..] {
            b = b.push_x_only_key(k).push_opcode(OP_CHECKSIGADD);
        }
        let leaf = b
            .push_int(t as i64)
            .push_opcode(OP_GREATERTHANOREQUAL)
            .into_script();
        let commitment = Builder::new()
            .push_slice(ledger_hash)
            .push_opcode(OP_DROP)
            .push_int(0)
            .into_script();
        let secp = Secp256k1::verification_only();
        let spend_info = TaprootBuilder::new()
            .add_leaf(1, leaf.clone())
            .and_then(|b| b.add_leaf(1, commitment.clone()))
            .map_err(|e| format!("taproot tree: {e}"))?
            .finalize(&secp, nums())
            .map_err(|_| "taproot tree: not finalizable".to_string())?;
        Ok(Self {
            chain_keys: chain,
            threshold: t,
            ledger_hash,
            leaf,
            commitment,
            spend_info,
        })
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr_tweaked(self.spend_info.output_key())
    }

    pub fn address(&self, network: Network) -> Address {
        Address::p2tr_tweaked(self.spend_info.output_key(), network)
    }

    /// DEP-05 "the vault is the declared quorum's": is `reserves_id` this vault's address?
    pub fn is_named(&self, reserves_id: &str) -> bool {
        reserves_id
            .parse::<Address<bitcoin::address::NetworkUnchecked>>()
            .map(|a| a.assume_checked().script_pubkey() == self.script_pubkey())
            .unwrap_or(false)
    }

    pub fn leaf_hash(&self) -> TapLeafHash {
        TapLeafHash::from_script(&self.leaf, LeafVersion::TapScript)
    }

    /// The control block of the signing leaf: its sibling is the commitment leaf.
    pub fn control_block(&self) -> ControlBlock {
        self.spend_info
            .control_block(&(self.leaf.clone(), LeafVersion::TapScript))
            .expect("the signing leaf is in the tree")
    }

    /// The witness of a spend: for `k_{N−1}` down to `k_0` a signature or an empty item, then
    /// the leaf and its control block. `signatures` is parallel to `chain_keys`.
    pub fn witness(&self, signatures: &[Option<[u8; 64]>]) -> Witness {
        let mut w = Witness::new();
        for s in signatures.iter().rev() {
            match s {
                Some(s) => w.push(s),
                None => w.push([]),
            }
        }
        w.push(self.leaf.as_bytes());
        w.push(self.control_block().serialize());
        w
    }

    /// The keys whose signatures are in `witness`: its non-empty items, read against the
    /// leaf's key order. What a judge convicts (§10). `None` if the witness is not a spend of
    /// this vault's signing leaf.
    pub fn signers(&self, witness: &Witness) -> Option<Vec<XOnlyPublicKey>> {
        let n = self.chain_keys.len();
        if witness.len() != n + 2 || witness.nth(n) != Some(self.leaf.as_bytes()) {
            return None;
        }
        Some(
            self.chain_keys
                .iter()
                .enumerate()
                .filter(|(i, _)| {
                    witness
                        .nth(n - 1 - i)
                        .map(|s| !s.is_empty())
                        .unwrap_or(false)
                })
                .map(|(_, k)| *k)
                .collect(),
        )
    }

    /// BIP-341 script-path sighash (`SIGHASH_DEFAULT`) of input `index` for the signing leaf.
    pub fn sighash(
        &self,
        tx: &Transaction,
        index: usize,
        prevouts: &[TxOut],
    ) -> Result<[u8; 32], String> {
        use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
        SighashCache::new(tx)
            .taproot_script_spend_signature_hash(
                index,
                &Prevouts::All(prevouts),
                self.leaf_hash(),
                TapSighashType::Default,
            )
            .map(|h| h.to_byte_array())
            .map_err(|e| format!("sighash: {e}"))
    }
}

/// §6, "to a key": the BIP-86 output of the key, key path only.
pub fn pay_to_key(key: &PublicKey) -> ScriptBuf {
    let secp = Secp256k1::verification_only();
    ScriptBuf::new_p2tr(&secp, key.x_only_public_key().0, None)
}

/// DEP-03 §On-Chain State Anchor: `OP_RETURN <H>`, the last output of every move.
pub fn anchor_script(h: &[u8; 32]) -> ScriptBuf {
    Builder::new()
        .push_opcode(OP_RETURN)
        .push_slice(h)
        .into_script()
}

/// The 32-byte anchor of `tx`: its last output, zero-valued, script exactly `6a20 ‖ H`.
pub fn anchor_of(tx: &Transaction) -> Option<[u8; 32]> {
    let o = tx.output.last()?;
    let spk = o.script_pubkey.as_bytes();
    (o.value == Amount::ZERO && spk.len() == 34 && spk[0] == 0x6a && spk[1] == 0x20)
        .then(|| spk[2..].try_into().unwrap())
}

/// A splice-in: the outpoint and what it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpliceIn {
    pub outpoint: OutPoint,
    pub sats: u64,
}

fn move_tx(vault: OutPoint, splice: Option<&SpliceIn>, output: Vec<TxOut>) -> Transaction {
    let txin = |previous_output| TxIn {
        previous_output,
        script_sig: ScriptBuf::new(),
        sequence: SEQUENCE_RBF,
        witness: Witness::new(),
    };
    let mut input = vec![txin(vault)];
    if let Some(s) = splice {
        input.push(txin(s.outpoint));
    }
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output,
    }
}

/// DEP-03 "Rotation transaction", unsigned: version 2, nLockTime 0; input 0 the vault and
/// input 1 the splice-in; output 0 the new vault, then `extras` (the exits in recorded order,
/// then the migration), last the anchor. Rung `i` pays `feerate × 2^i × rotation_vsize`.
/// `None` if the new vault falls below 330 sats.
pub fn build_rotation(
    vault: OutPoint,
    vault_sats: u64,
    voters: usize,
    feerate: u64,
    new_vault_spk: &ScriptBuf,
    splice: Option<&SpliceIn>,
    extras: &[(ScriptBuf, u64)],
    anchor: &[u8; 32],
    rung: usize,
) -> Option<Transaction> {
    let mut lens = vec![new_vault_spk.len()];
    lens.extend(extras.iter().map(|(s, _)| s.len()));
    lens.push(34);
    let fee = feerate * (1u64 << rung) * rotation_vsize(voters, &lens, splice.is_some());
    let new = (vault_sats + splice.map(|s| s.sats).unwrap_or(0))
        .checked_sub(extras.iter().map(|(_, a)| a).sum::<u64>() + fee)?;
    if new < DUST {
        return None;
    }
    let mut output = vec![TxOut {
        value: Amount::from_sat(new),
        script_pubkey: new_vault_spk.clone(),
    }];
    output.extend(extras.iter().map(|(spk, sats)| TxOut {
        value: Amount::from_sat(*sats),
        script_pubkey: spk.clone(),
    }));
    output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: anchor_script(anchor),
    });
    Some(move_tx(vault, splice, output))
}

/// DEP-03 §Fee ladder: the rungs of a rotation, rung 0 first. Rung `i > 0` exists only while
/// its new vault is at least 330 sats and its extra fee over rung 0 is at most
/// `collateral_msats / 1000`. `max_rungs` is 1 for a rotation paying a migration output. Empty
/// if rung 0 itself is below dust.
pub fn build_ladder(
    vault: OutPoint,
    vault_sats: u64,
    voters: usize,
    feerate: u64,
    new_vault_spk: &ScriptBuf,
    splice: Option<&SpliceIn>,
    extras: &[(ScriptBuf, u64)],
    anchor: &[u8; 32],
    collateral_msats: u64,
    max_rungs: usize,
) -> Vec<Transaction> {
    let rung = |i| {
        build_rotation(
            vault,
            vault_sats,
            voters,
            feerate,
            new_vault_spk,
            splice,
            extras,
            anchor,
            i,
        )
    };
    let Some(r0) = rung(0) else {
        return vec![];
    };
    let v0 = r0.output[0].value.to_sat();
    let mut rungs = vec![r0];
    for i in 1..max_rungs.min(RUNGS) {
        match rung(i) {
            Some(r) if 1000 * (v0 - r.output[0].value.to_sat()) <= collateral_msats => {
                rungs.push(r)
            }
            _ => break,
        }
    }
    rungs
}

/// The unsigned transaction of one rung of a removal plan (§6): version 2, nLockTime 0; input
/// 0 the vault and input 1 the splice-in; output 0 the next vault, then the stake outputs to
/// `stake_spks` in order, last the anchor.
pub fn build_removal(
    vault: OutPoint,
    splice: Option<&SpliceIn>,
    next_vault_spk: &ScriptBuf,
    stake_spks: &[ScriptBuf],
    rung: &RemovalRung,
    anchor: &[u8; 32],
) -> Result<Transaction, String> {
    if !rung.stakes.is_empty() && rung.stakes.len() != stake_spks.len() {
        return Err("a removal pays one output per stake".into());
    }
    let mut output = vec![TxOut {
        value: Amount::from_sat(rung.next_vault),
        script_pubkey: next_vault_spk.clone(),
    }];
    output.extend(rung.stakes.iter().zip(stake_spks).map(|(sats, spk)| TxOut {
        value: Amount::from_sat(*sats),
        script_pubkey: spk.clone(),
    }));
    output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: anchor_script(anchor),
    });
    Ok(move_tx(vault, splice, output))
}

/// §6: where a removal's stake outputs pay. For fraud, each key of the spent vault that is
/// not removed, in ascending x-only order; for absence, `return_spk`; otherwise none.
pub fn stake_scripts(
    case: RemovalCase,
    vault_keys: &[PublicKey],
    removed: &[PublicKey],
    return_spk: Option<&ScriptBuf>,
) -> Vec<ScriptBuf> {
    match case {
        RemovalCase::Fraud => {
            let mut left: Vec<&PublicKey> =
                vault_keys.iter().filter(|k| !removed.contains(k)).collect();
            left.sort_by_key(|k| k.x_only_public_key().0.serialize());
            left.into_iter().map(pay_to_key).collect()
        }
        RemovalCase::Absent => return_spk.cloned().into_iter().collect(),
        RemovalCase::Stays | RemovalCase::Vacant => vec![],
    }
}

/// A transaction id in the byte order records carry it (internal order).
pub fn txid_bytes(txid: &Txid) -> [u8; 32] {
    txid.to_byte_array()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_by_shape() {
        for ((q, s), t) in SHAPES.iter().zip([3, 5, 6]) {
            assert_eq!(threshold(q + s), t);
            assert!(is_shape(*q, *s));
        }
        assert!(!is_shape(3, 3) && !is_shape(5, 2) && !is_shape(7, 2));
    }

    #[test]
    fn standbys_fill_emptied_seats_in_order() {
        assert_eq!(
            keys_left(&[1, 2, 3], &[4, 5], &[2]),
            (vec![1, 4, 3], vec![5])
        );
        assert_eq!(
            keys_left(&[1, 2, 3], &[4, 5], &[4]),
            (vec![1, 2, 3], vec![5])
        );
        assert_eq!(
            keys_left(&[1, 2, 3], &[4, 5], &[1, 2, 4]),
            (vec![5, 3], vec![])
        );
        assert_eq!(
            keys_left(&[1, 2, 3], &[4, 5], &[]),
            (vec![1, 2, 3], vec![4, 5])
        );
    }

    /// §6: a splice-in is spent whole. What it holds beyond the shortfall stays where the
    /// formulas put it, and one on a removal that needs none is no ground to refuse.
    #[test]
    fn a_splice_in_beyond_the_shortfall_stays_in_the_move() {
        let fee = |splice: bool| move |i: usize, n: usize| removal_fee(5, 2, splice, None, i, n);
        // the operator stays, and its collateral pays the fee without help: the splice-in's
        // 5000 sats, less the 136 sats its own input costs, are collateral
        let alone =
            removal_plan(RemovalCase::Stays, 39_000, 0, 0, 30_000_000, &fee(false), &[], 0).unwrap();
        let with =
            removal_plan(RemovalCase::Stays, 39_000, 5_000, 0, 30_000_000, &fee(true), &[], 0).unwrap();
        assert_eq!(with.reserves_msats, alone.reserves_msats);
        assert_eq!(with.collateral_msats, alone.collateral_msats + 1000 * (5_000 - 2 * 68));
        // a vacant ledger with no stake: the fee is the shortfall, and the rest is reserves
        let f0 = removal_fee(5, 2, true, None, 0, 0);
        let p = removal_plan(RemovalCase::Vacant, 10_000, 5_000, 10_000_000, 10_000_000, &fee(true), &[], 0)
            .unwrap();
        assert_eq!((p.reserves_msats, p.collateral_msats), (1000 * (15_000 - f0), 0));
        assert_eq!(p.rungs[0].next_vault, 15_000 - f0);
        // the operator is removed for absence: the rest returns with its stake
        let p = removal_plan(RemovalCase::Absent, 10_000, 5_000, 10_000_000, 10_000_000, &fee(true), &[], 0)
            .unwrap();
        assert_eq!(p.rungs[0].next_vault, 10_000);
        assert_eq!(p.rungs[0].stakes, vec![5_000 - removal_fee(5, 2, true, None, 0, 1)]);
    }

    #[test]
    fn a_stake_splits_with_the_remainder_first() {
        // V = 39000 sats, nothing owed, five keys, feerate 2, five voters
        let p = removal_plan(
            RemovalCase::Fraud,
            39_000,
            0,
            0,
            1_000_000,
            &|i, n| removal_fee(5, 2, false, None, i, n),
            &[],
            5,
        )
        .unwrap();
        assert_eq!(p.reserves_msats, 330_000);
        assert_eq!(p.collateral_msats, 0);
        assert_eq!(p.rungs.len(), 4);
        assert_eq!(p.rungs[0].next_vault, 330);
        assert_eq!(p.rungs[0].stakes, vec![7536, 7535, 7535, 7535, 7535]);
        assert_eq!(p.rungs[3].stakes, vec![6146, 6143, 6143, 6143, 6143]);
    }

    #[test]
    fn rounds_end_as_8_1_says() {
        assert_eq!(round_end(270, false, false, false), Some(414));
        assert_eq!(round_end(270, true, false, false), Some(414));
        assert_eq!(round_end(270, true, true, false), Some(702));
        assert_eq!(round_end(270, true, true, true), None);
    }

    // The values below are not a shared vector: they were printed by cl-deposits (e881aee),
    // `build-reserves`, `build-ladder` and `leaf-sighash`, for keys (1000 + 7i)·G.
    fn key(i: u32) -> PublicKey {
        let mut sk = [0u8; 32];
        sk[28..].copy_from_slice(&(1000 + 7 * i).to_be_bytes());
        let secp = Secp256k1::new();
        PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&sk).unwrap(),
        )
    }

    fn vault(q: u32, s: u32) -> Vault {
        let keys: Vec<PublicKey> = (1..=q)
            .map(key)
            .chain((1..=s).map(|i| key(20 + i)))
            .collect();
        Vault::build(&keys, Sha256::digest(b"throwaway").into()).unwrap()
    }

    #[test]
    fn the_vault_of_each_shape_is_cl_deposits() {
        let sibling = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0\
                       e0cda5304d6ea5fafaccdef58fb9cb9d284c614430da922e6a00405be7486ae8";
        for (q, s, t, address, parity) in [
            (
                3,
                2,
                3,
                "bcrt1ptfpcsd3q9a53vf3fwc08wtx04hd20tqscugyqumw979xpm47yzpqm6w2l8",
                "c1",
            ),
            (
                5,
                4,
                5,
                "bcrt1pa75kmllrj80h6qz9m2kwsnzr7ez2va35x857u38pn9qhdp2xewjsmxqq03",
                "c1",
            ),
            (
                7,
                4,
                6,
                "bcrt1p866ef7jgpcxr4kmw355qfyvhkjr8qczdjxwlrnu32dqlm69khtpqsf9rcc",
                "c0",
            ),
        ] {
            let v = vault(q, s);
            assert_eq!(v.threshold, t);
            assert_eq!(v.address(Network::Regtest).to_string(), address);
            assert!(v.is_named(address));
            assert_eq!(
                hex::encode(v.control_block().serialize()),
                format!("{parity}{sibling}")
            );
        }
    }

    #[test]
    fn a_rotation_ladder_is_cl_deposits() {
        let v = vault(5, 4);
        let anchor: [u8; 32] = Sha256::digest(b"throwaway").into();
        let op = |tag: &[u8], vout| OutPoint {
            txid: Txid::from_byte_array(Sha256::digest(tag).into()),
            vout,
        };
        let splice = SpliceIn {
            outpoint: op(b"splice", 2),
            sats: 40_000,
        };
        let extras = [(pay_to_key(&key(50)), 5000)];
        let rungs = build_ladder(
            op(b"vault", 1),
            200_000,
            9,
            3,
            &v.script_pubkey(),
            Some(&splice),
            &extras,
            &anchor,
            9_000_000,
            RUNGS,
        );
        let ids: Vec<String> = rungs
            .iter()
            .map(|t| hex::encode(txid_bytes(&t.compute_txid())))
            .collect();
        assert_eq!(
            ids,
            [
                "8348502131eae9eb72708f32a43f539a569aa947e47011dc10d0e37cdfcd6b44",
                "2d840f3f74e0ba598acdb993b668f33ed6b90ec3b1e32aac18776ccd1a1764c7",
                "e14c80b76c24e025cec7ed67710dac05aa3596592a519aab66169f64acb054c8",
            ]
        );
        assert_eq!(rungs[0].output[0].value.to_sat(), 0x38ff5);
        let prevouts = [
            TxOut {
                value: Amount::from_sat(200_000),
                script_pubkey: v.script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: pay_to_key(&key(51)),
            },
        ];
        assert_eq!(
            hex::encode(v.sighash(&rungs[0], 0, &prevouts).unwrap()),
            "4da96c31bbd053a3662a28c94d9bcafd594e3e20857515d78ab466d0bd809ffd"
        );
        // a witness of T signatures reads back as its signers
        let sigs: Vec<Option<[u8; 64]>> =
            (0..9).map(|i| (i % 2 == 0).then_some([7u8; 64])).collect();
        let signers = v.signers(&v.witness(&sigs)).unwrap();
        assert_eq!(
            signers,
            v.chain_keys.iter().step_by(2).copied().collect::<Vec<_>>()
        );
    }
}
