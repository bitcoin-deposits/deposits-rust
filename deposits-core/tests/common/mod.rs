//! The chain a vector gives its verifiers: its blocks, and the one output its `output` line names
//! ("output txid vout block_hash script sats", the txid in internal byte order).
use deposits_core::fraud::{BlockOracle, ChainOutput};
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

pub struct Chain<'a>(pub &'a HashMap<[u8; 32], u32>, pub Option<Output>);

impl BlockOracle for Chain<'_> {
    fn confirms(&self, b: &[u8; 32]) -> Option<u32> {
        self.0.get(b).copied()
    }
    fn output_in_block(&self, txid: &[u8; 32], vout: u32, b: &[u8; 32]) -> ChainOutput {
        let Some(height) = self.confirms(b) else {
            return ChainOutput::NoBlock(1_000_000);
        };
        match &self.1 {
            Some(o) if o.txid == *txid && o.vout == vout && o.block == *b => ChainOutput::Paid {
                height,
                script: o.script.clone(),
                sats: o.sats,
            },
            _ => ChainOutput::Absent,
        }
    }
}
