//! Live-path cost of one depositor-signed transfer against deposits holding
//! many accepted nonces (the signet soak's CPU growth: ref4 held 66 deposits,
//! up to 68,672 `seen_nonces` each, almost all with expiry u32::MAX).
//!
//! `cargo run --release -p deposits-protocol --example nonce_bench [ckpt.json]`
//!
//! Synthetic: 66 deposits x N nonces for N in 1k / 10k / 70k; one
//! `TransferLock` applied through `apply_with_verifier` (the live path: apply,
//! then conformance against the pre-state), the same base state each
//! iteration.  With a checkpoint path it also replays the same op against that
//! checkpoint's state (read-only; pass a scratch copy).

use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::types::{with_apply_ctx, AllowAll, ApplyCtx, DescriptorWitness};
use deposits_protocol::{Deposit, LedgerState};
use std::time::Instant;

const HEIGHT: u32 = 20_000;

fn synthetic(n: usize) -> LedgerState {
    let operator_key = bitcoin::secp256k1::PublicKey::from_slice(&[
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ])
    .unwrap();
    let mut state = LedgerState::new(operator_key, "bench_reserves".to_string(), 0);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for d in 0..66u32 {
        let mut deposit = Deposit::new(format!("pk({:066x})", 0x02u128 << 120 | d as u128), None);
        deposit.balance = 1_000_000_000;
        for i in 0..n {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // As on ref4: ~98% legacy u32::MAX, the rest live around the tip.
            let e = if i % 50 == 0 { HEIGHT + 100 } else { u32::MAX };
            deposit.seen_nonces.insert((x, e));
        }
        state.deposits.insert(deposit.deposit_id, deposit);
    }
    state.rebuild_balance_cache();
    state
}

fn transfer(src: [u8; 16], dst: [u8; 16], k: u64) -> LedgerOperation {
    let mut id = [0u8; 32];
    id[..8].copy_from_slice(&k.to_be_bytes());
    LedgerOperation::TransferLock {
        transfer_nonce: id,
        source_deposit_id: src,
        destination_deposit_id: dst,
        amount: 1000,
        fee: 0,
        completion_script:
            "sha256(0000000000000000000000000000000000000000000000000000000000000000)".to_string(),
        timeout_height: HEIGHT + 144,
        transfer_id: id,
        nonce: 0xFFFF_0000_0000_0000 | k,
        expiry: HEIGHT + 144,
        witness: DescriptorWitness::new(),
        commitment: None,
    }
}

fn bench(label: &str, state: &LedgerState, height: u32, iters: u64, ids: [[u8; 16]; 2]) {
    let nonces: usize = state.deposits.values().map(|d| d.seen_nonces.len()).sum();
    let largest = state
        .deposits
        .values()
        .map(|d| d.seen_nonces.len())
        .max()
        .unwrap_or(0);
    let ctx = ApplyCtx {
        height,
        seq: state.sequence + 1,
        hash: [0; 32],
        operator: None,
    };
    // warm up
    for k in 0..3 {
        let op = transfer(ids[0], ids[1], k);
        let _ = with_apply_ctx(ctx, || state.apply_with_verifier(&op, &AllowAll, height));
    }
    let t = Instant::now();
    let mut bad = 0;
    for k in 0..iters {
        let op = transfer(ids[0], ids[1], 1000 + k);
        let (_next, v) = with_apply_ctx(ctx, || state.apply_with_verifier(&op, &AllowAll, height))
            .expect("apply");
        if v.iter().any(|v| format!("{v:?}").contains("Nonce")) {
            bad += 1;
        }
    }
    let ms = t.elapsed().as_secs_f64() * 1000.0 / iters as f64;
    println!(
        "{label:<28} deposits={:<3} nonces={:<8} largest={:<6} {:>9.4} ms/op  (iters={iters}, replays={bad})",
        state.deposits.len(),
        nonces,
        largest,
        ms
    );
}

fn main() {
    for n in [1_000usize, 10_000, 70_000] {
        let s = synthetic(n);
        let iters = if n >= 70_000 { 50 } else { 200 };
        let ids: Vec<[u8; 16]> = s.deposits.keys().take(2).cloned().collect();
        bench(
            &format!("synthetic 66 x {n}"),
            &s,
            HEIGHT,
            iters,
            [ids[0], ids[1]],
        );
    }
    if let Some(path) = std::env::args().nth(1) {
        let text = std::fs::read_to_string(&path).expect("read checkpoint");
        let v: serde_json::Value = serde_json::from_str(&text).expect("json");
        let state: LedgerState = serde_json::from_value(v["state"].clone()).expect("state");
        let h = state
            .deposits
            .values()
            .map(|d| d.last_signed_activity)
            .max()
            .unwrap_or(0)
            + 1;
        // the real ledger's largest deposit as the source
        let src = *state
            .deposits
            .iter()
            .max_by_key(|(_, d)| d.seen_nonces.len())
            .unwrap()
            .0;
        let dst = *state.deposits.keys().find(|k| **k != src).unwrap();
        bench("ref4 checkpoint (real)", &state, h, 50, [src, dst]);
        // cosign-validate: what a member runs on a proposed update
        let iters = 50u64;
        let t = Instant::now();
        for k in 0..iters {
            let op = transfer(src, dst, 5000 + k);
            let v = state.check_speculative_at(&op, &AllowAll, h, h);
            assert!(!v.iter().any(|v| format!("{v:?}").contains("Nonce")));
        }
        println!(
            "{:<28} {:>9.4} ms/op",
            "ref4 cosign-validate",
            t.elapsed().as_secs_f64() * 1000.0 / iters as f64
        );
        // commit: apply under the update's envelope, then keep the new state (a chain of ops)
        let mut st = state.clone();
        let t = Instant::now();
        for k in 0..iters {
            let op = transfer(src, dst, 9000 + k);
            let ctx = ApplyCtx {
                height: h,
                seq: st.sequence + 1,
                hash: [0; 32],
                operator: None,
            };
            let (next, _) =
                with_apply_ctx(ctx, || st.apply_with_verifier(&op, &AllowAll, h)).expect("apply");
            st = next;
            st.sequence += 1;
        }
        println!(
            "{:<28} {:>9.4} ms/op",
            "ref4 commit (apply+keep)",
            t.elapsed().as_secs_f64() * 1000.0 / iters as f64
        );
        let t = Instant::now();
        let bytes = serde_json::to_vec(&st).unwrap();
        println!(
            "{:<28} {:>9.4} ms ({} bytes)",
            "ref4 state serialise",
            t.elapsed().as_secs_f64() * 1000.0,
            bytes.len()
        );
    }
}
