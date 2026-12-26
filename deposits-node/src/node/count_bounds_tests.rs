//! DEP-16 counts of `thresh` and `multi`, through a transfer's completion script, on a whole member:
//! what it cosigns, and what a judge makes of a completion the rest of its quorum committed.
//! (2026-12-22, found by the reviewer: cl read the count as the integer, Rust as `num() as usize`.)
use super::batch_rules_tests::{conforms, cosign, declared, deposit_of, funded, open, H, VICTIM};
use super::test_net::{Chain, TestNet};
use super::verified_inbound_tests::{arrived, disputed, kp, last, member, until, OP};
use deposits_core::messages::LedgerOperation as Op;
use deposits_core::types::DescriptorWitness;

const PAYEE: u8 = 61;

fn lock(script: &str, id: [u8; 32]) -> Op {
    let op = Op::TransferLock {
        transfer_nonce: id,
        source_deposit_id: deposit_of(VICTIM).1,
        destination_deposit_id: deposit_of(PAYEE).1,
        amount: 1_000_000,
        fee: 2 + 1_000_000 * 20 / 10_000,
        completion_script: script.to_string(),
        timeout_height: H + 50,
        transfer_id: id,
        nonce: 1,
        expiry: H + 144,
        witness: DescriptorWitness::new(),
        commitment: None,
    };
    deposits_core::signing::sign_op(op, &kp(VICTIM).secret_key()).unwrap()
}

fn complete(id: [u8; 32]) -> Op {
    Op::TransferComplete {
        fee: None,
        transfer_id: id,
        script_witness: DescriptorWitness { stack: Vec::new() },
        commitment: None,
        dest_commitment: None,
    }
}

/// The member (key 10) is asked to cosign the lock, then the completion with an empty witness; the
/// completion is then committed by the other two. Returns (lock cosigned?, completion cosigned?,
/// what the judge finds of the committed completion, whether the member disputed it).
async fn run(
    script: &str,
) -> (
    Result<(), String>,
    Result<(), String>,
    Result<(), String>,
    bool,
) {
    let id = [0xe1; 32];
    let setup = |m: &super::test_net::TestNode, c: &mut Chain| {
        funded(c, &[&m.kp, &kp(11), &kp(12)]);
        let op = declared(c, open(PAYEE));
        c.push(&kp(OP), op, H, &[&m.kp, &kp(11), &kp(12)]);
    };
    // one member asked to cosign the lock
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    setup(&m, &mut c);
    m.hold(&c);
    m.start().await;
    let l = declared(&c, lock(script, id));
    let locked = cosign(&m, &c, &l).await;
    // another, holding the lock as the whole quorum committed it, asked to cosign its completion
    let net = TestNet::new(H).await;
    let (mut m, mut c) = member(&net, 0, 0).await;
    setup(&m, &mut c);
    let l = declared(&c, lock(script, id));
    c.push(&kp(OP), l, H, &[&m.kp, &kp(11), &kp(12)]);
    m.hold(&c);
    m.start().await;
    let done = declared(&c, complete(id));
    let completed = cosign(&m, &c, &done).await;
    // and the completion committed by the other two
    let mut committed = c.clone();
    committed.push(&kp(OP), done, H, &[&kp(11), &kp(12)]);
    let judged = conforms(&committed);
    m.node
        .handle_ledger_update(arrived(&last(&committed)))
        .await;
    let disputes = until(20, || disputed(&m, &c)).await;
    (locked, completed, judged, disputes)
}

const K: &str = "02311091dd9860e8e20ee13473c1155f5f69635e394704eaa74009452246cfa9b3";

/// Counts outside 0 to 2^32 - 1, and the one-byte digest recorded on regtest and signet: a member refuses
/// the lock (its completion script is not valid, DEP-16), and a completion of one that is on a ledger
/// already is refused and, committed, proven non-conforming. Before 2026-12-22 a member cosigned every
/// lock, and both programs completed what they read differently: cl `thresh(-1,false)`, Rust
/// `multi(2^64,[K])`, each convicted by the other's judges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_completion_script_out_of_bounds_is_refused_at_the_lock() {
    for script in [
        "thresh(-1,false)".to_string(),
        format!("multi(-1,[{K}])"),
        "thresh(18446744073709551616,false)".to_string(),
        format!("multi(18446744073709551616,[{K}])"),
        format!("multi(18446744073709551617,[{K}])"),
        "thresh(4294967296,true)".to_string(),
        "sha256(00)".to_string(),
    ] {
        let (locked, completed, judged, disputes) = run(&script).await;
        let e = locked.unwrap_err();
        assert!(e.contains("UnparseableDescriptor"), "{script}: {e}");
        let e = completed.unwrap_err();
        assert!(e.contains("InvalidWitness"), "{script}: {e}");
        let e = judged.unwrap_err();
        assert!(e.contains("InvalidWitness"), "{script}: {e}");
        assert!(disputes, "{script}: the member disputes it");
    }
}

/// A valid count at its bound is cosigned and completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_count_in_bounds_is_cosigned() {
    let (locked, completed, judged, _) = run("thresh(1,true)").await;
    locked.unwrap();
    completed.unwrap();
    judged.unwrap();
}
