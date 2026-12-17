//! The chain a vector gives its verifiers: its blocks, and the outputs its `output` lines name
//! ("output txid vout block_hash script sats", the txid in internal byte order).
#![allow(dead_code)]
use deposits_core::fraud::{BlockOracle, ChainOutput, LedgerProvider, Unproven};
use deposits_core::SignedLedgerUpdate;
use std::collections::HashMap;

#[derive(Clone)]
pub struct Output {
    txid: [u8; 32],
    vout: u32,
    block: [u8; 32],
    script: Vec<u8>,
    sats: u64,
}

impl Output {
    pub fn parse(w: &[&str]) -> Self {
        let b32 = |h: &str| hex::decode(h).unwrap().try_into().unwrap();
        Self {
            txid: b32(w[1]),
            vout: w[2].parse().unwrap(),
            block: b32(w[3]),
            script: hex::decode(w[4]).unwrap(),
            sats: w[5].parse().unwrap(),
        }
    }
}

pub struct Chain<'a>(pub &'a HashMap<[u8; 32], u32>, pub Vec<Output>);

/// The source ledgers' verified chains a vector takes as read, and our own vault scripts.
pub struct Sources(pub Vec<Vec<SignedLedgerUpdate>>);

impl LedgerProvider for Sources {
    fn ledger_history(&self, _: &str) -> Option<Vec<SignedLedgerUpdate>> {
        None
    }
    fn source_chains(
        &self,
        _: &[u8; 32],
        _: &[SignedLedgerUpdate],
    ) -> Vec<Vec<SignedLedgerUpdate>> {
        self.0.clone()
    }
    fn vault_script(&self, qb: &SignedLedgerUpdate) -> Result<Vec<u8>, Unproven> {
        deposits_core::vault_spend::vault_script(qb)
    }
}

/// [`Sources`], for an entry that forked from the accused's chain at `1`.
pub struct Through(pub Sources, pub u64);

impl LedgerProvider for Through {
    fn ledger_history(&self, _: &str) -> Option<Vec<SignedLedgerUpdate>> {
        None
    }
    fn source_chains(
        &self,
        id: &[u8; 32],
        carried: &[SignedLedgerUpdate],
    ) -> Vec<Vec<SignedLedgerUpdate>> {
        self.0.source_chains(id, carried)
    }
    fn answers_through(&self) -> u64 {
        self.1
    }
    fn vault_script(&self, qb: &SignedLedgerUpdate) -> Result<Vec<u8>, Unproven> {
        self.0.vault_script(qb)
    }
}

impl BlockOracle for Chain<'_> {
    fn confirms(&self, b: &[u8; 32]) -> Option<u32> {
        self.0.get(b).copied()
    }
    fn output_in_block(&self, txid: &[u8; 32], vout: u32, b: &[u8; 32]) -> ChainOutput {
        let Some(height) = self.confirms(b) else {
            return ChainOutput::NoBlock(1_000_000);
        };
        let at = |o: &&Output| o.txid == *txid && o.vout == vout && o.block == *b;
        match self.1.iter().find(at) {
            Some(o) => ChainOutput::Paid {
                height,
                script: o.script.clone(),
                sats: o.sats,
            },
            None => ChainOutput::Absent,
        }
    }
    fn output_confirmed(&self, txid: &[u8; 32], vout: u32) -> ChainOutput {
        match self.1.iter().find(|o| o.txid == *txid && o.vout == vout) {
            Some(o) => self.output_in_block(txid, vout, &o.block),
            None => ChainOutput::Absent,
        }
    }
}

/// A chain that holds every spend in the block its proof names, when it knows that block: the
/// reading the proof-10 vectors assume unless they say otherwise.
pub struct Held<F: Fn(&[u8; 32]) -> Option<u32>>(pub F);

impl<F: Fn(&[u8; 32]) -> Option<u32>> BlockOracle for Held<F> {
    fn confirms(&self, b: &[u8; 32]) -> Option<u32> {
        (self.0)(b)
    }
    fn output_in_block(&self, _: &[u8; 32], _: u32, b: &[u8; 32]) -> ChainOutput {
        match (self.0)(b) {
            Some(height) => ChainOutput::Paid {
                height,
                script: vec![],
                sats: 0,
            },
            None => ChainOutput::NoBlock(1_000_000),
        }
    }
}
