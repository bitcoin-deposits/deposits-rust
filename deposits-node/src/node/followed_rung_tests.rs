//! DEP-05 §When a rotation takes effect, "Disputes" (`confirmed-vault-v10`), over whole nodes
//! (test_net.rs): an operator records a rotation, broadcasts its rung and commits fraud before the
//! rung confirms, so the dispute's fork point has the old vault in effect while the chain spends it
//! into the new one. The members confiscate from whichever vault holds the reserves. Mirrors
//! cl-deposits' `inspect/followed-rung-node-test.lisp`.

use super::acquisition_tests::{add_under, kp};
use super::rotation_confirm_tests::{rung_of, Rotated};
use super::test_net::{Chain, TestNode};
use crate::chain_backend::ChainBackend as _;
use bitcoin::{OutPoint, Transaction};

const V10: &str = "confirmed-vault-v10";

/// The operator signs two updates after its rotation, and every member disputes it on them, forking
/// at the rotation while it is pending.
async fn betrayed(r: &Rotated) {
    let op = &r.all[0];
    let history = op.ledger(&r.id).history.clone();
    for u in &history {
        op.node.nostr.broadcast_ledger_update(u).await.unwrap();
    }
    let mut chain = Chain {
        id: hex::decode(&r.id).unwrap().try_into().unwrap(),
        opener: op.pk(),
        reserves: "bcrt1qrotates".into(),
        updates: history.iter().cloned().collect(),
    };
    let seat = |until| add_under(V10, &chain, &op.kp, &kp(99), &"9".repeat(64), Some(until));
    let (one, two) = (seat(9000), seat(9001));
    let mut other = chain.clone();
    chain.push(&op.kp, one, r.net.chain.tip(), &[]);
    other.push(&op.kp, two, r.net.chain.tip(), &[]);
    let (a, b) = (chain.updates.pop().unwrap(), other.updates.pop().unwrap());
    for u in [&a, &b] {
        op.node.nostr.broadcast_ledger_update(u).await.unwrap();
    }
    for m in &r.all[1..] {
        m.node.emit_equivocation_proof(a.clone(), b.clone()).await;
    }
}

/// The members propose and vote, a block at a time, until `vault` is spent.
async fn confiscated(r: &Rotated, vault: OutPoint) -> Option<Transaction> {
    for _ in 0..6 {
        r.mine(1);
        for t in &r.all[1..] {
            t.node.initiate_confiscations().await;
        }
        for _ in 0..100 {
            for t in &r.all[1..] {
                t.node.collect_confiscation_signatures().await;
            }
            if let Some(tx) = r.net.chain.spender(vault) {
                return Some(tx);
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    None
}

/// A judge's verdict on `tx`, from the relays: how many arms it counts.
async fn judged(r: &Rotated, judge: &TestNode, tx: &Transaction) -> Result<usize, String> {
    let updates = judge.node.fetch_settled_updates(&r.id).await;
    let scope = deposits_core::rotation_order::dispute_scope(&updates);
    let grounds = judge.node.grounds_verdicts(&scope).await;
    let chain = judge.node.wallet.chain_backend();
    super::confiscation_rebuild::rebuild_arm_set(
        &*chain,
        &hex::decode(&r.id).unwrap().try_into().unwrap(),
        &updates,
        bitcoin::Network::Regtest,
        tx,
        chain.get_tx_block_height(&tx.compute_txid()).unwrap(),
        &grounds,
    )
    .map(|a| a.len())
}

/// The confiscation of `vault` lands, and every node knows it for one.
async fn lands(r: &Rotated, vault: OutPoint, arms: usize) {
    let tx = confiscated(r, vault).await.expect("the vault is taken");
    r.mine(1);
    assert_eq!(judged(r, &r.all[1], &tx).await, Ok(arms));
    for t in &r.all {
        let updates = t.node.fetch_settled_updates(&r.id).await;
        let chain = t.node.wallet.chain_backend();
        let took = super::lottery_recovery::dispute_confiscation(&*chain, &updates);
        assert_eq!(took.map(|c| c.1), Some(tx.compute_txid()));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confiscation_follows_the_rung_that_confirmed() {
    let r = Rotated::new(V10).await;
    let (_, rungs) = r.second();
    let rung = rung_of(&r);
    betrayed(&r).await;
    let vault = *rungs.iter().find(|o| o.txid == rung).unwrap();
    lands(&r, vault, 3).await;
}

/// Control: no rung ever confirms, so the vault in effect at the fork point is the one taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confiscation_takes_the_old_vault_while_no_rung_confirms() {
    let r = Rotated::new(V10).await;
    for o in r.second().1 {
        r.net.chain.forget(o.txid);
    }
    betrayed(&r).await;
    lands(&r, r.first.0, 3).await;
}

/// The rotation seats another quorum: its members vote. The member that left plays
/// in the lottery, as everyone that entered and armed does, with no vote.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_new_quorum_votes_on_the_rung_that_confirmed() {
    let r = Rotated::to(V10, &[22, 23, 25]).await;
    let (_, rungs) = r.second();
    let rung = rung_of(&r);
    betrayed(&r).await;
    let vault = *rungs.iter().find(|o| o.txid == rung).unwrap();
    lands(&r, vault, 4).await;
}

/// What a dispute is read as, by the spend judged: shared with cl-deposits
/// (`inspect/followed-rung.lisp`).
#[test]
fn a_dispute_is_read_by_the_vault_spent() {
    use super::armers::{self, GroundsVerdicts, Verdict};
    use deposits_core::messages::LedgerOperation;
    use deposits_core::{rotation_order, SignedLedgerUpdate, TlvDecode};
    use serde_json::{json, Value};
    let v: Value =
        serde_json::from_str(include_str!("../../tests/vectors/followed_rung.json")).unwrap();
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        let updates: Vec<SignedLedgerUpdate> = c["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| {
                let bytes = hex::decode(u.as_str().unwrap()).unwrap();
                SignedLedgerUpdate::tlv_decode(&bytes).unwrap()
            })
            .collect();
        for want in c["spends"].as_array().unwrap() {
            let input: [u8; 32] = hex::decode(want["input"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            for reversed in [false, true] {
                let mut us = updates.clone();
                if reversed {
                    us.reverse();
                }
                let mut scope =
                    rotation_order::dispute_scope(&deposits_core::followed::follow(us, &input));
                // Following is idempotent, and scoping keeps it.
                assert_eq!(scope, rotation_order::dispute_scope(&scope));
                scope.sort_by_key(|u| u.sequence_number);
                let followed = scope
                    .iter()
                    .find(|u| deposits_core::followed::is_followed_rung(u))
                    .map(|u| match LedgerOperation::tlv_decode(&u.message).unwrap() {
                        LedgerOperation::RotationConfirm {
                            confirmed_quorum_begin: qb,
                            confirmed_rung_txid: rung,
                            ..
                        } => {
                            let at = scope.iter().find(|u| u.content_hash == qb).unwrap();
                            json!([at.sequence_number, hex::encode(rung)])
                        }
                        _ => unreachable!(),
                    });
                let lvs = armers::dispute_last_valid_sequence(&scope).unwrap();
                let basis =
                    super::replacement_collateral::collateral_basis_at(&scope, lvs).unwrap();
                let grounds = GroundsVerdicts::pure(&scope);
                let mut disputants: Vec<(String, &str)> = grounds
                    .by_key
                    .iter()
                    .map(|(k, (v, _))| {
                        let v = match v {
                            Verdict::Grounded => "grounded",
                            Verdict::Ungrounded => "ungrounded",
                            Verdict::Unknown => "unknown",
                        };
                        (hex::encode(k.serialize()), v)
                    })
                    .collect();
                disputants.sort();
                let (voters, _) = rotation_order::lottery_recovery_voters(&scope).unwrap();
                let mut voters: Vec<String> =
                    voters.iter().map(|k| hex::encode(k.serialize())).collect();
                voters.sort();
                let got = json!({
                    "input": hex::encode(input),
                    "followed": followed,
                    "q": rotation_order::dispute_quorum_begin_seq(&scope),
                    "fork_point": lvs,
                    "ruleset": grounds.ruleset,
                    "voters": voters,
                    "quorum_expiry": armers::governing_expiry_at(&scope, lvs),
                    "reserves": basis.qb_reserves_msat,
                    "collateral": basis.qb_collateral_msat,
                    "obligations": basis.obligations_msat,
                    "disputants": disputants,
                });
                assert_eq!(&got, want, "{} reversed {reversed}", c["name"]);
            }
            n += 1;
        }
    }
    assert!(n > 30, "{n}");
}
