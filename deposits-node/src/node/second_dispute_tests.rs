//! DEP-06 §Phase 4 "The acquirer's rotation" at the node's layer: a ledger that has changed hands
//! once and is disputed again, against `second_dispute.json` (deposits-core/tests/vectors, built by
//! cl-deposits' nodes and shared byte for byte; deposits-core's `second_dispute_vector` reads the
//! rest of it).

use std::collections::HashMap;
use std::path::Path;

use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{BlockHash, Network, OutPoint, Script, Transaction, Txid};
use deposits_core::custody::Acquisition;
use deposits_core::ledger::Ledger;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::DisputeState;
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use serde_json::Value;

use crate::chain_backend::{ChainBackend, ConfirmedSpend, UnspentOutput};
use crate::error::Error;
use crate::handler::DepositsHandler;

pub(crate) const LEDGER: &str = "6053abe3057a4024d658c3a187e6f682327d3564203b4cba1ad564019651b51e";

pub(crate) struct Fixture {
    pub v: Value,
    pub all: Vec<SignedLedgerUpdate>,
    txs: Vec<(u32, Transaction)>,
}

fn update(hex_: &Value) -> SignedLedgerUpdate {
    SignedLedgerUpdate::tlv_decode(&hex::decode(hex_.as_str().unwrap()).unwrap()).unwrap()
}

impl Fixture {
    pub(crate) fn load() -> Self {
        let v: Value = serde_json::from_str(include_str!(
            "../../../deposits-core/tests/vectors/second_dispute.json"
        ))
        .unwrap();
        assert_eq!(v["ledger_id"], LEDGER);
        Self::of(v)
    }

    /// A custodian that rotated twice, equivocated and was confiscated.
    fn cycle() -> Self {
        Self::of(
            serde_json::from_str(include_str!(
                "../../../deposits-core/tests/vectors/custodian_cycle.json"
            ))
            .unwrap(),
        )
    }

    /// The updates and the chain `v` records.
    pub(crate) fn of(v: Value) -> Self {
        let all = v["updates"].as_array().unwrap().iter().map(update).collect();
        let txs = v["txs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["height"].as_u64().unwrap() as u32,
                    bitcoin::consensus::deserialize(
                        &hex::decode(e["hex"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap(),
                )
            })
            .collect();
        Fixture { v, all, txs }
    }

    pub(crate) fn tx(&self, txid: &Txid) -> &Transaction {
        let mut found = self.txs.iter().map(|(_, t)| t);
        found.find(|t| t.compute_txid() == *txid).unwrap()
    }

    /// The updates that existed when the dispute `which` had armed.
    pub(crate) fn then(&self, which: &str) -> Vec<SignedLedgerUpdate> {
        self.all[..self.v[which]["updates"].as_u64().unwrap() as usize].to_vec()
    }

    fn vault(&self, which: &str) -> OutPoint {
        let vault = &self.v[which]["vault"];
        OutPoint::new(
            vault["txid"].as_str().unwrap().parse().unwrap(),
            vault["vout"].as_u64().unwrap() as u32,
        )
    }

    fn impostor(&self) -> Vec<SignedLedgerUpdate> {
        self.v["impostor"].as_array().into_iter().flatten().map(update).collect()
    }

    /// The updates below `tip` by its hash links, oldest first.
    pub(crate) fn chain_to(&self, tip: &SignedLedgerUpdate) -> Vec<SignedLedgerUpdate> {
        let mut out: Vec<SignedLedgerUpdate> = Vec::new();
        let mut want = tip.previous_hash;
        while let Some(u) = self.all.iter().find(|u| u.chain_hash() == want) {
            want = u.previous_hash;
            out.push(u.clone());
            if u.sequence_number == 0 {
                break;
            }
        }
        out.reverse();
        out
    }

    /// `chain` written as the log of `key` and read back, as a restart does.
    pub(crate) fn reload(&self, dir: &Path, key: &str, chain: &[SignedLedgerUpdate]) -> Ledger {
        let path = dir.join(format!("{key}.jsonl"));
        let mut text = String::from("{\"type\":\"Role\",\"role\":\"Partner\"}\n");
        for u in chain {
            let mut row = serde_json::to_value(u).unwrap();
            row["type"] = "Update".into();
            text.push_str(&format!("{row}\n"));
        }
        std::fs::write(&path, text).unwrap();
        DepositsHandler::load_single_ledger_from_jsonl(key, &path).expect("the log loads")
    }

    pub(crate) fn at(&self, height: u32) -> VectorChain<'_> {
        VectorChain { f: self, height }
    }

    /// The last arm of the dispute `which` by each disputant of it.
    fn arms(&self, which: &str) -> Vec<SignedLedgerUpdate> {
        let armers = strings(&self.v[which]["armers"]);
        let mut out: HashMap<String, SignedLedgerUpdate> = HashMap::new();
        for u in self.then(which) {
            let who = u.operator_id.x_only_public_key().0.to_string();
            if armers.contains(&who)
                && u.sequence_number > self.v[which]["fork_point"].as_u64().unwrap()
                && matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeArmed { .. })
                )
            {
                out.insert(who, u);
            }
        }
        assert_eq!(out.len(), armers.len());
        out.into_values().collect()
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

/// The chain the vector records, with its tip at `height`.
pub(crate) struct VectorChain<'a> {
    f: &'a Fixture,
    pub height: u32,
}

impl VectorChain<'_> {
    fn confirmed(&self) -> impl Iterator<Item = &(u32, Transaction)> {
        self.f.txs.iter().filter(|(h, _)| *h <= self.height)
    }
    fn spend(&self, o: &OutPoint) -> Option<&(u32, Transaction)> {
        self.confirmed()
            .find(|(_, t)| t.input.iter().any(|i| i.previous_output == *o))
    }
}

impl ChainBackend for VectorChain<'_> {
    fn get_tip_height(&self) -> Result<u32, Error> {
        Ok(self.height)
    }
    fn get_block_hash(&self, _: u32) -> Result<BlockHash, Error> {
        Err(Error::Wallet("no blocks".into()))
    }
    /// Only the blocks of the payments it names are known by their hash.
    fn get_block_height_if_in_best_chain(&self, b: &BlockHash) -> Result<Option<u32>, Error> {
        let b = hex::encode(AsRef::<[u8]>::as_ref(b));
        let mut named = self.f.v["payments"].as_array().into_iter().flatten();
        Ok(named.find(|p| p["block"] == b).map(|p| p["height"].as_u64().unwrap() as u32))
    }
    fn get_tx(&self, t: &Txid) -> Result<Option<Transaction>, Error> {
        Ok(self.confirmed().find(|(_, x)| x.compute_txid() == *t).map(|x| x.1.clone()))
    }
    fn get_tx_block_height(&self, t: &Txid) -> Result<Option<u32>, Error> {
        Ok(self.confirmed().find(|(_, x)| x.compute_txid() == *t).map(|x| x.0))
    }
    fn is_output_unspent(&self, t: &Txid, vout: u32) -> Result<Option<bool>, Error> {
        Ok(Some(self.spend(&OutPoint::new(*t, vout)).is_none()))
    }
    fn find_unspent_output_at(&self, _: &Script) -> Result<Option<UnspentOutput>, Error> {
        Ok(None)
    }
    fn find_spending_tx(
        &self,
        o: &OutPoint,
        _: &Script,
        _: u32,
    ) -> Result<Option<Transaction>, Error> {
        Ok(self.spend(o).map(|x| x.1.clone()))
    }
    fn confirmed_spend(&self, o: &OutPoint, _: &Script, _: u32) -> Result<ConfirmedSpend, Error> {
        Ok(self.spend(o).map_or(ConfirmedSpend::Unspent, |x| ConfirmedSpend::SpentAt(x.0)))
    }
    fn spent_within(
        &self,
        o: &OutPoint,
        _: &Script,
        from: u32,
        to: u32,
    ) -> Result<Option<u32>, Error> {
        Ok(self.spend(o).map(|x| x.0).filter(|h| (from..=to).contains(h)))
    }
    fn broadcast_tx(&self, _: &Transaction) -> Result<Txid, Error> {
        Err(Error::Wallet("no broadcast".into()))
    }
}

fn author_vector() -> Value {
    serde_json::from_str(include_str!(
        "../../../deposits-core/tests/vectors/acquire_author.json"
    ))
    .unwrap()
}

/// A claim leaf with any byte changed outside a key or a hash, or cut short, names nobody.
#[test]
fn a_witness_that_is_no_claims_names_nobody() {
    use deposits_core::tapscript_reserves::claim_claimant;
    let v = author_vector();
    let tx: Transaction = bitcoin::consensus::encode::deserialize_hex(
        v["cases"][0]["txs"][1]["hex"].as_str().unwrap(),
    )
    .unwrap();
    let items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(|i| i.to_vec()).collect();
    let claimant = |items: &[Vec<u8>]| claim_claimant(&bitcoin::Witness::from_slice(items));
    assert!(claimant(&items).is_some());
    let with_annex: Vec<Vec<u8>> = items.iter().cloned().chain([vec![0x50, 1]]).collect();
    assert_eq!(claimant(&with_annex), claimant(&items));
    // The commitment the leaf holds for the claimant is its own arm's: one of the preimages the
    // claim revealed hashes to it (what ties a claim to the arm its lottery was built from).
    let (key, commitment) = deposits_core::tapscript_reserves::claim_claimant_commitment(
        &bitcoin::Witness::from_slice(&items),
    )
    .unwrap();
    assert_eq!(Some(key), claimant(&items));
    assert!(items[..items.len() - 2].iter().any(|p| {
        use bitcoin::hashes::{hash160, Hash};
        Some(hash160::Hash::hash(p).to_byte_array()) == commitment
    }));
    let at = items.len() - 2;
    let with_leaf = |leaf: Vec<u8>| {
        let mut changed = items.clone();
        changed[at] = leaf;
        claimant(&changed)
    };
    let mut named = 0;
    for i in 0..items[at].len() {
        let mut leaf = items[at].clone();
        leaf[i] ^= 1;
        named += with_leaf(leaf).is_some() as usize;
        assert_eq!(with_leaf(items[at][..i].to_vec()), None, "cut at {i}");
    }
    // three hashes of 20 bytes and three keys of 32; a changed key may be no point at all
    assert!((60..=60 + 96).contains(&named), "{named}");
}

