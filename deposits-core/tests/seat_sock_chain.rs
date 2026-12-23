//! RUN for decision 62 (seat-consent): the chain of a dispute winner that seated its own second key and
//! two strangers it holds, without consent, and cosigned its own first QuorumBegin (cl
//! inspect/seat-run.lisp, RUN 5, written with SEAT_CHAIN_OUT). Does Rust's reader take it? Each update is
//! decoded as published (authentic), checked by `acceptance::may_follow` (author and cosigners), and
//! folded. Skipped without SEAT_CHAIN.
use deposits_core::acceptance::may_follow;
use deposits_protocol::messages::LedgerOperation;
use deposits_protocol::tlv::TlvDecode;
use deposits_protocol::types::{LedgerState, SignedLedgerUpdate};

#[test]
fn a_reader_takes_a_winner_that_seats_its_own_keys() {
    let Ok(path) = std::env::var("SEAT_CHAIN") else {
        return;
    };
    let lines = std::fs::read_to_string(path).unwrap();
    let updates: Vec<SignedLedgerUpdate> = lines
        .lines()
        .map(|l| {
            SignedLedgerUpdate::decode_authentic(&hex::decode(l.trim()).unwrap())
                .expect("authentic")
        })
        .collect();
    let first = &updates[0];
    let mut state = LedgerState::new(first.operator_id, String::new(), 0);
    let mut after = None;
    for u in &updates {
        let op = LedgerOperation::tlv_decode(&u.message).unwrap();
        let verdict = may_follow(&state, after, u);
        println!(
            "seq {:2} {:?} by {}: {:?}",
            u.sequence_number,
            std::mem::discriminant(&op),
            &hex::encode(u.operator_id.serialize())[..10],
            verdict
        );
        verdict.expect("the reader takes it");
        if matches!(op, LedgerOperation::DisputeEnter { .. }) {
            after = Some(u.operator_id);
        }
        state.apply_update_in_place(u).expect("folds");
    }
    let seated: Vec<String> = state
        .quorum_members
        .iter()
        .map(|m| hex::encode(m.pubkey.serialize())[..10].to_string())
        .collect();
    println!("seated after the fold: {seated:?}");
    assert_eq!(seated.len(), 3);
}
