//! The chain a ledger's vault lives on, as the node sees it.
//!
//! DEP-23 keeps two things apart. Who signs, who is removed, who is drawn and who is paid are
//! the node's; what a vault is, what a move's bytes are, what a key signs on them and how a
//! spend is read are asked here ([`VaultChain`]). What the node reads from a Bitcoin node —
//! heights, block hashes, outputs, confirmations — and what it hands it to relay is
//! [`ChainView`]. [`BitcoinChain`] answers both with `deposits_protocol::onevault` over the
//! node's [`ChainBackend`]. Nothing outside this module names a Bitcoin transaction, script or
//! sighash on the one-vault paths.
//!
//! A ledger's keys are 33-byte secp256k1 keys. A vault orders and signs by [`ChainKey`], the
//! ledger key's x-only form.
//!
//! Amounts are in sats; ledger amounts are thousandths of a sat.

use std::sync::Arc;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness};
use deposits_core::onevault::{self, RemovalCase, RemovalPlan, SpliceIn, Vault};
use deposits_core::types::LedgerState;

use crate::chain_backend::ChainBackend;

/// A key as the chain orders and verifies it: the 32-byte x-only key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainKey(pub Vec<u8>);

/// What a move pays: the bytes of an output's script, or of an address.
pub type Destination = Vec<u8>;

/// A transaction of the chain, in the chain's own serialisation. Only ever handed back to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoveTx(pub Vec<u8>);

/// A vault: its quorum's ledger keys, the chain keys that sign for them in the chain's order,
/// its threshold, what the chain pays (`destination`) and its `reserves_id`.
#[derive(Clone, Debug)]
pub struct ChainVault {
    /// The ledger keys, members then standbys.
    pub voters: Vec<PublicKey>,
    /// The chain keys, in the order the chain lists them.
    pub keys: Vec<ChainKey>,
    pub threshold: usize,
    pub destination: Destination,
    pub reserves_id: String,
    /// The creating record's `ledger_hash`, where the chain's vault commits to it.
    pub ledger_hash: [u8; 32],
}

/// The keys a record seats, for [`VaultChain::make_vault`].
pub struct Seats<'a> {
    pub members: &'a [PublicKey],
    pub standbys: &'a [PublicKey],
    pub ledger_hash: [u8; 32],
}

/// An outpoint: the 32 bytes a record names a transaction by, and an output index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outpoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

/// What a move's signatures commit to of one output it spends: the transaction that made it,
/// what it holds and where it sits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpentOutput {
    pub txid: [u8; 32],
    pub amount: u64,
    pub destination: Destination,
}

/// A splice-in (DEP-20 §4): the outpoint, what it holds and where it sits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Splice {
    pub outpoint: Outpoint,
    pub amount: u64,
    pub destination: Destination,
}

/// An unspent output as the chain's node shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputInfo {
    pub amount: u64,
    pub destination: Destination,
    pub confirmations: u32,
}

/// A rotation's unsigned ladder, as DEP-03 builds it.
pub struct RotationSpec<'a> {
    pub vault: Outpoint,
    pub vault_amount: u64,
    /// The number of keys of the vault being spent.
    pub voters: usize,
    pub feerate: u64,
    pub new_vault: &'a ChainVault,
    /// The exits in recorded order, then the migration.
    pub extras: &'a [(Destination, u64)],
    pub splice: Option<&'a Splice>,
    pub anchor: [u8; 32],
    pub collateral_msats: u64,
    pub max_rungs: usize,
}

/// A removal's unsigned ladder, from its plan (DEP-23 §6).
pub struct RemovalSpec<'a> {
    pub plan: &'a RemovalPlan,
    pub vault: Outpoint,
    pub next: &'a ChainVault,
    /// Where the stake outputs pay, in the plan's order.
    pub stakes: &'a [Destination],
    pub anchor: [u8; 32],
    pub splice: Option<&'a Splice>,
}

/// Signs with this node's key: given the digest a move asks a key to sign (a BIP-341 sighash),
/// the BIP-340 signature by the ledger key. The node's signer gives it.
pub type RungSigner<'a> = &'a dyn Fn(&[u8; 32]) -> Result<Vec<u8>, String>;

/// What a vault and its moves are on a chain. Pure: no method here reads the chain's state.
pub trait VaultChain: Send + Sync {
    // ---- parameters (DEP-23 §1) ----
    /// Confirmations after which a move or a deciding block is final.
    fn final_depth(&self) -> u32;
    /// One round of succession.
    fn succession_blocks(&self) -> u32;
    /// Notice before a new key can hold a vault.
    fn key_notice_blocks(&self) -> u32;
    /// The most rungs a move's fee ladder has.
    fn max_rungs(&self) -> usize;

    /// The confirmations a ledger's first vault needs before a key signs its `QuorumBegin`,
    /// given the node's own policy.
    fn funding_depth(&self, policy: u32) -> u32 {
        policy
    }

    // ---- the vault, and paying a key ----
    /// DEP-23 §3: the vault of a quorum, from a record's keys.
    fn make_vault(&self, seats: &Seats) -> Result<ChainVault, String>;
    /// `reserves_id` (a record's field) names `vault`.
    fn vault_named(&self, vault: &ChainVault, reserves_id: &str) -> bool;
    /// What a move pays for `address`.
    fn destination(&self, address: &str) -> Result<Destination, String>;
    /// The key that signs on chain for the seated ledger key.
    fn chain_key(&self, key: &PublicKey) -> Option<ChainKey>;
    /// DEP-23 §6, "to a key": the destination that pays `key`.
    fn pay_to_key(&self, key: &PublicKey) -> Result<Destination, String>;

    // ---- moves, unsigned ----
    /// DEP-03 §Fee ladder: the unsigned rungs of a rotation, rung 0 first. Empty if rung 0
    /// leaves the new vault below dust.
    fn rotation_rungs(&self, spec: &RotationSpec) -> Result<Vec<MoveTx>, String>;
    /// DEP-23 §6: the amounts of a removal of the ledger's vault, which holds `short_sats`
    /// less than its books say (DEP-03 §Fee ladder: the extra fee of the rung that made it).
    /// `return_to` is where an absent operator's stake returns; `splice` the record's
    /// splice-in.
    fn removal_plan(
        &self,
        state: &LedgerState,
        case: RemovalCase,
        uncredited: &[u64],
        recipients: usize,
        splice_msats: u64,
        return_to: Option<&Destination>,
        splice: Option<&Outpoint>,
        short_sats: u64,
    ) -> Result<RemovalPlan, String>;
    /// The unsigned rungs of a removal's move from its plan.
    fn removal_rungs(&self, spec: &RemovalSpec) -> Result<Vec<MoveTx>, String>;
    /// What a move's signatures commit to of what it spends, in the order of its inputs: the
    /// vault's output of `amount` made by `txid`, and the splice-in.
    fn spent_outputs(
        &self,
        vault: &ChainVault,
        txid: &[u8; 32],
        amount: u64,
        splice: Option<&Splice>,
    ) -> Result<Vec<SpentOutput>, String>;

    // ---- a transaction's names and bytes ----
    /// The 32 bytes a record names `tx` by.
    fn tx_id(&self, tx: &MoveTx) -> Result<[u8; 32], String>;
    /// `tx` without its signatures, as signers compare it.
    fn tx_unsigned_bytes(&self, tx: &MoveTx) -> Result<Vec<u8>, String>;
    /// A transaction from the bytes a peer sent; refused if they are not one.
    fn parse_tx(&self, bytes: &[u8]) -> Result<MoveTx, String>;
    /// What `tx` pays `vault`, the vault it makes.
    fn vault_value(&self, tx: &MoveTx, vault: &ChainVault) -> Result<u64, String>;
    /// `new_outpoint_vout`: where `vault`'s output is in `tx`.
    fn vault_vout(&self, tx: &MoveTx, vault: &ChainVault) -> Result<u32, String>;
    /// `None`, or why the network would not relay `tx` whatever its signatures (DEP-20 §3).
    fn unrelayable(&self, tx: &MoveTx) -> Option<String>;

    // ---- signatures ----
    /// This node's signature for `vault` on input `input` of `tx`, which spends `spent`.
    fn sign_rung(
        &self,
        tx: &MoveTx,
        input: usize,
        spent: &[SpentOutput],
        vault: &ChainVault,
        sign: RungSigner,
    ) -> Result<Vec<u8>, String>;
    /// `signature` is the chain key `key`'s for `vault` on input `input` of `tx`.
    fn verify_rung(
        &self,
        tx: &MoveTx,
        input: usize,
        spent: &[SpentOutput],
        vault: &ChainVault,
        key: &ChainKey,
        signature: &[u8],
    ) -> bool;
    /// `tx` with `vault`'s signatures on input `input`.
    fn assemble(
        &self,
        tx: &MoveTx,
        input: usize,
        vault: &ChainVault,
        signatures: &[(ChainKey, Vec<u8>)],
    ) -> Result<MoveTx, String>;
    /// `tx`, signed, spends `spent` under the chain's own rules.
    fn verify_move(&self, tx: &MoveTx, spent: &[SpentOutput]) -> Result<(), String>;
    /// DEP-23 §6: `destination` pays the key `key` itself, and nothing else can spend it (a
    /// splice-in's script).
    fn own_output(&self, key: &PublicKey, destination: &Destination) -> bool;
    /// `tx` with `witness`, a list of stack items, on input `input`.
    fn with_input_witness(
        &self,
        tx: &MoveTx,
        input: usize,
        witness: &[Vec<u8>],
    ) -> Result<MoveTx, String>;
    /// Input `input` of `tx`, as it is signed, spends its output of `spent`, an output of one
    /// key's own (a splice-in), under the chain's own rules, and its signature commits to all
    /// of `tx`.
    fn verify_own_input(&self, tx: &MoveTx, input: usize, spent: &[SpentOutput]) -> Result<(), String>;

    // ---- reading a spend ----
    /// DEP-03 §On-Chain State Anchor: the 32 bytes `tx` anchors itself to. A caller that knows
    /// its updates' chain hashes may pass `is_update_hash` to tell an anchor from another
    /// output of the same shape (`None`: the move's one output of an anchor's shape).
    fn spend_anchor(
        &self,
        tx: &MoveTx,
        is_update_hash: Option<&dyn Fn(&[u8; 32]) -> bool>,
    ) -> Option<[u8; 32]>;
    /// The chain keys whose signatures in `tx` spend `vault`, when input `input` is a spend of
    /// it.
    fn spend_signers(&self, tx: &MoveTx, input: usize, vault: &ChainVault) -> Option<Vec<ChainKey>>;
}

/// What the node reads from a Bitcoin node, and hands it.
pub trait ChainView: Send + Sync {
    fn height(&self) -> Result<u32, String>;
    /// The hash of the block at `height` on the best chain, in header byte order (DEP-23 §8.3).
    fn block_hash(&self, height: u32) -> Result<Option<[u8; 32]>, String>;
    /// The output while it is unspent (a mempool spend spends it), else `None`.
    fn unspent_output(&self, outpoint: &Outpoint) -> Result<Option<OutputInfo>, String>;
    /// An output of a known transaction, spent or not.
    fn output(&self, outpoint: &Outpoint) -> Result<Option<SpentOutput>, String>;
    /// Confirmations of the transaction: 0 in the mempool, `None` when unknown.
    fn confirmations(&self, txid: &[u8; 32]) -> Result<Option<u32>, String>;
    /// The height of the block that holds the transaction.
    fn tx_height(&self, txid: &[u8; 32]) -> Result<Option<u32>, String>;
    /// Whether a confirmed transaction spends the output, as far as this view can tell.
    fn spent_confirmed(&self, outpoint: &Outpoint, destination: &Destination) -> Result<bool, String>;
    /// DEP-03 Reference feerate: the median over the six blocks below `height`, where the view
    /// can read them.
    fn median_feerate(&self, height: u32) -> Option<u64>;
    /// Hand a signed transaction to the network. Returns the 32 bytes records name it by.
    fn broadcast(&self, tx: &MoveTx) -> Result<[u8; 32], String>;
}

/// A chain as the node holds it.
pub trait Chain: VaultChain + ChainView {}
impl<T: VaultChain + ChainView> Chain for T {}

// ================================================================================================
// Bitcoin

/// DEP-23 §3 and §6 as `deposits_protocol::onevault` builds them.
pub struct BitcoinChain {
    pub network: Network,
    pub backend: Arc<dyn ChainBackend>,
}

fn txid_of(bytes: &[u8; 32]) -> Txid {
    Txid::from_byte_array(*bytes)
}

fn outpoint(o: &Outpoint) -> OutPoint {
    OutPoint::new(txid_of(&o.txid), o.vout)
}

impl BitcoinChain {
    pub fn new(network: Network, backend: Arc<dyn ChainBackend>) -> Self {
        Self { network, backend }
    }

    fn tx(&self, tx: &MoveTx) -> Result<Transaction, String> {
        bitcoin::consensus::deserialize(&tx.0).map_err(|e| format!("not a transaction: {e}"))
    }

    fn vault(&self, vault: &ChainVault) -> Result<Vault, String> {
        Vault::build(&vault.voters, vault.ledger_hash)
    }

    fn prevouts(spent: &[SpentOutput]) -> Vec<TxOut> {
        spent
            .iter()
            .map(|s| TxOut {
                value: bitcoin::Amount::from_sat(s.amount),
                script_pubkey: ScriptBuf::from_bytes(s.destination.clone()),
            })
            .collect()
    }

    fn splice_in(s: Option<&Splice>) -> Option<SpliceIn> {
        s.map(|s| SpliceIn {
            outpoint: outpoint(&s.outpoint),
            sats: s.amount,
        })
    }

    fn bytes(tx: &Transaction) -> MoveTx {
        MoveTx(bitcoin::consensus::serialize(tx))
    }
}

impl VaultChain for BitcoinChain {
    fn final_depth(&self) -> u32 {
        onevault::final_depth(self.network)
    }
    fn succession_blocks(&self) -> u32 {
        onevault::SUCCESSION_BLOCKS
    }
    fn key_notice_blocks(&self) -> u32 {
        onevault::KEY_NOTICE_BLOCKS
    }
    fn max_rungs(&self) -> usize {
        onevault::RUNGS
    }

    fn make_vault(&self, seats: &Seats) -> Result<ChainVault, String> {
        let voters: Vec<PublicKey> = seats.members.iter().chain(seats.standbys).copied().collect();
        let v = Vault::build(&voters, seats.ledger_hash)?;
        Ok(ChainVault {
            voters,
            keys: v
                .chain_keys
                .iter()
                .map(|k| ChainKey(k.serialize().to_vec()))
                .collect(),
            threshold: v.threshold,
            destination: v.script_pubkey().to_bytes(),
            reserves_id: v.address(self.network).to_string(),
            ledger_hash: seats.ledger_hash,
        })
    }

    fn vault_named(&self, vault: &ChainVault, reserves_id: &str) -> bool {
        self.destination(reserves_id)
            .is_ok_and(|d| d == vault.destination)
    }

    fn destination(&self, address: &str) -> Result<Destination, String> {
        address
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .map_err(|e| format!("address: {e}"))?
            .require_network(self.network)
            .map(|a| a.script_pubkey().to_bytes())
            .map_err(|e| format!("address: {e}"))
    }

    fn chain_key(&self, key: &PublicKey) -> Option<ChainKey> {
        Some(ChainKey(key.x_only_public_key().0.serialize().to_vec()))
    }

    fn pay_to_key(&self, key: &PublicKey) -> Result<Destination, String> {
        Ok(onevault::pay_to_key(key).to_bytes())
    }

    fn rotation_rungs(&self, spec: &RotationSpec) -> Result<Vec<MoveTx>, String> {
        let extras: Vec<(ScriptBuf, u64)> = spec
            .extras
            .iter()
            .map(|(d, a)| (ScriptBuf::from_bytes(d.clone()), *a))
            .collect();
        Ok(onevault::build_ladder(
            outpoint(&spec.vault),
            spec.vault_amount,
            spec.voters,
            spec.feerate,
            &ScriptBuf::from_bytes(spec.new_vault.destination.clone()),
            Self::splice_in(spec.splice).as_ref(),
            &extras,
            &spec.anchor,
            spec.collateral_msats,
            spec.max_rungs,
        )
        .iter()
        .map(Self::bytes)
        .collect())
    }

    fn removal_plan(
        &self,
        state: &LedgerState,
        case: RemovalCase,
        uncredited: &[u64],
        recipients: usize,
        splice_msats: u64,
        return_to: Option<&Destination>,
        _splice: Option<&Outpoint>,
        short_sats: u64,
    ) -> Result<RemovalPlan, String> {
        state
            .removal_plan_short(
                case,
                uncredited,
                recipients,
                splice_msats,
                return_to.map(|d| d.len()),
                short_sats,
            )
            .map_err(|e| e.to_string())
    }

    fn removal_rungs(&self, spec: &RemovalSpec) -> Result<Vec<MoveTx>, String> {
        let next = ScriptBuf::from_bytes(spec.next.destination.clone());
        let stakes: Vec<ScriptBuf> = spec
            .stakes
            .iter()
            .map(|d| ScriptBuf::from_bytes(d.clone()))
            .collect();
        let splice = Self::splice_in(spec.splice);
        spec.plan
            .rungs
            .iter()
            .map(|r| {
                onevault::build_removal(
                    outpoint(&spec.vault),
                    splice.as_ref(),
                    &next,
                    if r.stakes.is_empty() { &[] } else { &stakes },
                    r,
                    &spec.anchor,
                )
                .map(|t| Self::bytes(&t))
            })
            .collect()
    }

    fn spent_outputs(
        &self,
        vault: &ChainVault,
        txid: &[u8; 32],
        amount: u64,
        splice: Option<&Splice>,
    ) -> Result<Vec<SpentOutput>, String> {
        let mut out = vec![SpentOutput {
            txid: *txid,
            amount,
            destination: vault.destination.clone(),
        }];
        if let Some(s) = splice {
            out.push(SpentOutput {
                txid: s.outpoint.txid,
                amount: s.amount,
                destination: s.destination.clone(),
            });
        }
        Ok(out)
    }

    fn tx_id(&self, tx: &MoveTx) -> Result<[u8; 32], String> {
        Ok(self.tx(tx)?.compute_txid().to_byte_array())
    }

    fn tx_unsigned_bytes(&self, tx: &MoveTx) -> Result<Vec<u8>, String> {
        let mut t = self.tx(tx)?;
        for i in &mut t.input {
            i.witness = Witness::new();
        }
        Ok(bitcoin::consensus::serialize(&t))
    }

    fn parse_tx(&self, bytes: &[u8]) -> Result<MoveTx, String> {
        let tx = MoveTx(bytes.to_vec());
        self.tx(&tx)?;
        Ok(tx)
    }

    fn vault_value(&self, tx: &MoveTx, _vault: &ChainVault) -> Result<u64, String> {
        self.tx(tx)?
            .output
            .first()
            .map(|o| o.value.to_sat())
            .ok_or_else(|| "a move with no output".to_string())
    }

    fn vault_vout(&self, _tx: &MoveTx, _vault: &ChainVault) -> Result<u32, String> {
        Ok(0)
    }

    fn unrelayable(&self, tx: &MoveTx) -> Option<String> {
        match self.tx(tx) {
            Ok(t) => deposits_core::rotation_order::check_relayable(&t).err(),
            Err(e) => Some(e),
        }
    }

    fn sign_rung(
        &self,
        tx: &MoveTx,
        input: usize,
        spent: &[SpentOutput],
        vault: &ChainVault,
        sign: RungSigner,
    ) -> Result<Vec<u8>, String> {
        let h = self
            .vault(vault)?
            .sighash(&self.tx(tx)?, input, &Self::prevouts(spent))?;
        sign(&h)
    }

    fn verify_rung(
        &self,
        tx: &MoveTx,
        input: usize,
        spent: &[SpentOutput],
        vault: &ChainVault,
        key: &ChainKey,
        signature: &[u8],
    ) -> bool {
        use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1, XOnlyPublicKey};
        let (Ok(v), Ok(t)) = (self.vault(vault), self.tx(tx)) else {
            return false;
        };
        let (Ok(h), Ok(k), Ok(s)) = (
            v.sighash(&t, input, &Self::prevouts(spent)),
            XOnlyPublicKey::from_slice(&key.0),
            Signature::from_slice(signature),
        ) else {
            return false;
        };
        Secp256k1::verification_only()
            .verify_schnorr(&s, &Message::from_digest(h), &k)
            .is_ok()
    }

    fn assemble(
        &self,
        tx: &MoveTx,
        input: usize,
        vault: &ChainVault,
        signatures: &[(ChainKey, Vec<u8>)],
    ) -> Result<MoveTx, String> {
        let mut t = self.tx(tx)?;
        let sigs: Vec<Option<[u8; 64]>> = vault
            .keys
            .iter()
            .map(|k| {
                signatures
                    .iter()
                    .find(|(sk, _)| sk == k)
                    .and_then(|(_, s)| <[u8; 64]>::try_from(s.as_slice()).ok())
            })
            .collect();
        let w = self.vault(vault)?.witness(&sigs);
        t.input
            .get_mut(input)
            .ok_or_else(|| format!("no input {input}"))?
            .witness = w;
        Ok(Self::bytes(&t))
    }

    fn verify_move(&self, tx: &MoveTx, spent: &[SpentOutput]) -> Result<(), String> {
        let t = self.tx(tx)?;
        let prevouts = Self::prevouts(spent);
        if prevouts.len() != t.input.len() {
            return Err("a move's prevouts are one per input".into());
        }
        for i in 0..t.input.len() {
            if t.input[i].witness.len() >= 3 {
                verify_leaf_spend(&t, i, &prevouts)?;
            } else {
                deposits_core::rotation_order::verify_simple_input(&t, i, &prevouts)?;
            }
        }
        Ok(())
    }

    fn own_output(&self, key: &PublicKey, destination: &Destination) -> bool {
        let spk = ScriptBuf::from_bytes(destination.clone());
        // BIP-86, as §6 pays a key, or P2WPKH of the key in either form of it
        spk == onevault::pay_to_key(key) || {
            let mut other = key.serialize();
            other[0] ^= 1;
            [Some(*key), PublicKey::from_slice(&other).ok()]
                .into_iter()
                .flatten()
                .any(|k| spk == ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(k).wpubkey_hash()))
        }
    }

    fn with_input_witness(
        &self,
        tx: &MoveTx,
        input: usize,
        witness: &[Vec<u8>],
    ) -> Result<MoveTx, String> {
        let mut t = self.tx(tx)?;
        let i = t.input.get_mut(input).ok_or("the move has no such input")?;
        i.witness = Witness::from_slice(witness);
        Ok(MoveTx(bitcoin::consensus::encode::serialize(&t)))
    }

    fn verify_own_input(&self, tx: &MoveTx, input: usize, spent: &[SpentOutput]) -> Result<(), String> {
        let t = self.tx(tx)?;
        let prevouts = Self::prevouts(spent);
        if prevouts.len() != t.input.len() || input >= t.input.len() {
            return Err("a move's prevouts are one per input".into());
        }
        // the witness of a key's own output and no other: one signature on a key path (no
        // annex, no script), a signature and the key on P2WPKH; SIGHASH_DEFAULT or SIGHASH_ALL
        let spk = &prevouts[input].script_pubkey;
        let w = &t.input[input].witness;
        let sig = w.nth(0).unwrap_or_default();
        let whole = if spk.is_p2tr() {
            w.len() == 1 && (sig.len() == 64 || sig.len() == 65 && sig[64] == 1)
        } else {
            spk.is_p2wpkh() && w.len() == 2 && sig.last() == Some(&1)
        };
        if !whole {
            return Err("not the witness of a key's own output, signed over the whole move".into());
        }
        deposits_core::rotation_order::verify_simple_input(&t, input, &prevouts)
    }

    fn spend_anchor(
        &self,
        tx: &MoveTx,
        _is_update_hash: Option<&dyn Fn(&[u8; 32]) -> bool>,
    ) -> Option<[u8; 32]> {
        onevault::anchor_of(&self.tx(tx).ok()?)
    }

    fn spend_signers(&self, tx: &MoveTx, input: usize, vault: &ChainVault) -> Option<Vec<ChainKey>> {
        let t = self.tx(tx).ok()?;
        let signers = self.vault(vault).ok()?.signers(&t.input.get(input)?.witness)?;
        Some(
            signers
                .iter()
                .map(|k| ChainKey(k.serialize().to_vec()))
                .collect(),
        )
    }
}

/// Input `i` of `tx` spends a vault's signing leaf (DEP-23 §3): the leaf is in the tree the
/// prevout commits to, and at least its threshold of its keys signed.
fn verify_leaf_spend(tx: &Transaction, i: usize, prevouts: &[TxOut]) -> Result<(), String> {
    use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1, XOnlyPublicKey};
    use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash};
    let secp = Secp256k1::verification_only();
    let w = &tx.input[i].witness;
    let n = w.len() - 2;
    let leaf = ScriptBuf::from_bytes(w.nth(n).unwrap_or_default().to_vec());
    let cb = ControlBlock::decode(w.nth(n + 1).unwrap_or_default()).map_err(|e| e.to_string())?;
    let spk = &prevouts[i].script_pubkey;
    if !spk.is_p2tr() {
        return Err("a vault is a P2TR output".into());
    }
    let out_key = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..34]).map_err(|e| e.to_string())?;
    if !cb.verify_taproot_commitment(&secp, out_key, &leaf) {
        return Err("the leaf is not in the spent output's tree".into());
    }
    // <k_0> OP_CHECKSIG <k_1> OP_CHECKSIGADD ... <T> OP_GREATERTHANOREQUAL
    let b = leaf.as_bytes();
    if b.len() != 34 * n + 2 || b[b.len() - 1] != 0xa2 || !(0x51..=0x60).contains(&b[b.len() - 2]) {
        return Err("not a vault's signing leaf".into());
    }
    let threshold = (b[b.len() - 2] - 0x50) as usize;
    let h = SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            i,
            &Prevouts::All(prevouts),
            TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .map_err(|e| e.to_string())?;
    let msg = Message::from_digest(h.to_byte_array());
    let mut good = 0;
    for k in 0..n {
        let c = &b[34 * k..34 * k + 34];
        if c[0] != 0x20 || c[33] != if k == 0 { 0xac } else { 0xba } {
            return Err("not a vault's signing leaf".into());
        }
        let sig = w.nth(n - 1 - k).unwrap_or_default();
        if sig.is_empty() {
            continue;
        }
        let key = XOnlyPublicKey::from_slice(&c[1..33]).map_err(|e| e.to_string())?;
        let sig = Signature::from_slice(sig).map_err(|e| e.to_string())?;
        secp.verify_schnorr(&sig, &msg, &key)
            .map_err(|_| format!("the signature of key {k} does not verify"))?;
        good += 1;
    }
    if good < threshold {
        return Err(format!("{good} of {threshold} signatures"));
    }
    Ok(())
}

impl ChainView for BitcoinChain {
    fn height(&self) -> Result<u32, String> {
        self.backend.get_tip_height().map_err(|e| e.to_string())
    }

    fn block_hash(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        if height > self.height()? {
            return Ok(None);
        }
        self.backend
            .get_block_hash(height)
            .map(|h| Some(h.to_byte_array()))
            .map_err(|e| e.to_string())
    }

    fn unspent_output(&self, o: &Outpoint) -> Result<Option<OutputInfo>, String> {
        let txid = txid_of(&o.txid);
        let Some(out) = self.output(o)? else {
            return Ok(None);
        };
        match self
            .backend
            .is_output_unspent(&txid, o.vout)
            .map_err(|e| e.to_string())?
        {
            Some(true) => {}
            _ => return Ok(None),
        }
        Ok(Some(OutputInfo {
            amount: out.amount,
            destination: out.destination,
            confirmations: self.confirmations(&o.txid)?.unwrap_or(0),
        }))
    }

    fn output(&self, o: &Outpoint) -> Result<Option<SpentOutput>, String> {
        let tx = self
            .backend
            .get_tx(&txid_of(&o.txid))
            .map_err(|e| e.to_string())?;
        Ok(tx.and_then(|t| {
            t.output.get(o.vout as usize).map(|out| SpentOutput {
                txid: o.txid,
                amount: out.value.to_sat(),
                destination: out.script_pubkey.to_bytes(),
            })
        }))
    }

    fn confirmations(&self, txid: &[u8; 32]) -> Result<Option<u32>, String> {
        let id = txid_of(txid);
        if self.backend.get_tx(&id).map_err(|e| e.to_string())?.is_none() {
            return Ok(None);
        }
        match self.tx_height(txid)? {
            Some(h) => Ok(Some(self.height()?.saturating_sub(h) + 1)),
            None => Ok(Some(0)),
        }
    }

    fn tx_height(&self, txid: &[u8; 32]) -> Result<Option<u32>, String> {
        self.backend
            .get_tx_block_height(&txid_of(txid))
            .map_err(|e| e.to_string())
    }

    fn spent_confirmed(&self, o: &Outpoint, destination: &Destination) -> Result<bool, String> {
        use crate::chain_backend::ConfirmedSpend;
        let from = self.height()?.saturating_sub(1008);
        Ok(matches!(
            self.backend
                .confirmed_spend(&outpoint(o), &ScriptBuf::from_bytes(destination.clone()), from)
                .map_err(|e| e.to_string())?,
            ConfirmedSpend::SpentAt(_) | ConfirmedSpend::SpentBefore(_)
        ))
    }

    fn median_feerate(&self, height: u32) -> Option<u64> {
        let mut fs: Vec<u64> = (height.saturating_sub(6)..height)
            .map(|h| self.backend.block_feerate(h).ok().flatten())
            .collect::<Option<Vec<u64>>>()?;
        if fs.len() != 6 {
            return None;
        }
        fs.sort_unstable();
        Some((fs[2] + fs[3]) / 2)
    }

    fn broadcast(&self, tx: &MoveTx) -> Result<[u8; 32], String> {
        let t = self.tx(tx)?;
        self.backend
            .broadcast_tx(&t)
            .map(|id| id.to_byte_array())
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};

    fn chain() -> BitcoinChain {
        // No call below reaches the backend: a vault's moves and signatures need no chain.
        BitcoinChain::new(
            Network::Regtest,
            Arc::new(crate::esplora_backend::EsploraBackend::new("http://127.0.0.1:9")),
        )
    }

    fn keypair(i: u8) -> Keypair {
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[i; 32]).unwrap())
    }

    fn sign_with(kp: Keypair) -> impl Fn(&[u8; 32]) -> Result<Vec<u8>, String> {
        move |h| {
            let secp = Secp256k1::new();
            Ok(secp
                .sign_schnorr_no_aux_rand(&Message::from_digest(*h), &kp)
                .serialize()
                .to_vec())
        }
    }

    /// A rotation through the trait alone, as the node drives it: the vault of five keys, the
    /// rungs, three keys' signatures gathered one by one, the assembled move.
    #[test]
    fn a_rotation_is_built_signed_and_verified_through_the_trait() {
        let c = chain();
        let kps: Vec<Keypair> = (1..=5).map(keypair).collect();
        let keys: Vec<PublicKey> = kps.iter().map(|k| k.public_key()).collect();
        let seats = |hash: u8| Seats {
            members: &keys[..3],
            standbys: &keys[3..],
            ledger_hash: [hash; 32],
        };
        let old = c.make_vault(&seats(7)).unwrap();
        let new = c.make_vault(&seats(8)).unwrap();
        assert_eq!((old.keys.len(), old.threshold), (5, 3));
        assert_ne!(old.destination, new.destination);
        assert!(c.vault_named(&old, &old.reserves_id) && !c.vault_named(&old, &new.reserves_id));

        let vault = Outpoint {
            txid: [9; 32],
            vout: 0,
        };
        let amount = 50_000_000;
        let rungs = c
            .rotation_rungs(&RotationSpec {
                vault: vault.clone(),
                vault_amount: amount,
                voters: 5,
                feerate: 2,
                new_vault: &new,
                extras: &[],
                splice: None,
                anchor: [3; 32],
                collateral_msats: 30_000_000_000,
                max_rungs: c.max_rungs(),
            })
            .unwrap();
        assert!(!rungs.is_empty() && rungs.len() <= c.max_rungs());
        let spent = c.spent_outputs(&old, &vault.txid, amount, None).unwrap();
        let rung = &rungs[0];
        assert!(c.unrelayable(rung).is_none());
        assert_eq!(c.spend_anchor(rung, None), Some([3; 32]));
        assert!(c.vault_value(rung, &new).unwrap() < amount);

        let mut signatures = Vec::new();
        for kp in &kps[..3] {
            let key = c.chain_key(&kp.public_key()).unwrap();
            let sig = c.sign_rung(rung, 0, &spent, &old, &sign_with(*kp)).unwrap();
            assert!(c.verify_rung(rung, 0, &spent, &old, &key, &sig));
            let other = c.chain_key(&kps[4].public_key()).unwrap();
            assert!(!c.verify_rung(rung, 0, &spent, &old, &other, &sig));
            signatures.push((key, sig));
        }
        // two signatures are no move of a vault of five
        let short = c.assemble(rung, 0, &old, &signatures[..2]);
        assert!(short.is_err() || c.verify_move(&short.unwrap(), &spent).is_err());
        let signed = c.assemble(rung, 0, &old, &signatures).unwrap();
        c.verify_move(&signed, &spent).unwrap();
        assert_eq!(c.tx_id(&signed).unwrap(), c.tx_id(rung).unwrap());
        assert_eq!(
            c.tx_unsigned_bytes(&signed).unwrap(),
            c.tx_unsigned_bytes(rung).unwrap()
        );
        let mut signers = c.spend_signers(&signed, 0, &old).unwrap();
        let mut expected: Vec<ChainKey> = signatures.iter().map(|(k, _)| k.clone()).collect();
        signers.sort_by(|a, b| a.0.cmp(&b.0));
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(signers, expected);
        // signed for another vault's output, it is no spend of this one
        let wrong = c.spent_outputs(&new, &vault.txid, amount, None).unwrap();
        assert!(c.verify_move(&signed, &wrong).is_err());
    }
}
