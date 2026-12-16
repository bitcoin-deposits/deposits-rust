//! DEP-06 §Residue over whole nodes: what a confiscation left unpaid is credited by the lottery's
//! winner, after its `QuorumBegin` and cosigned by its new quorum. (As cl-deposits'
//! `inspect/winner-residue-test.lisp`.)

use super::*;
use crate::node::promise_policy::REPEAT_CREDIT_SLACK_MSAT;
use deposits_core::fraud::{FraudEvidence, FraudProof};

/// To the deposit already open, and to one that is not.
const DUST: [(u8, u64); 2] = [(99, 300), (96, 301)];
const OWED: u64 = 2_000_000_000;

async fn world(alone: impl FnOnce(&[FraudProof]) -> Vec<LedgerOperation>) -> World {
    World::owing(4, OWED, 49_000_000, &DUST, alone).await
}

/// The whole credit of the payment `p` proves, or `more` msats beyond it, its deposit opened.
fn credit_of(p: &FraudProof, more: u64) -> Vec<LedgerOperation> {
    let FraudEvidence::UncreditedOnchain {
        descriptor,
        txid,
        amount_sats,
        funding_address,
        ..
    } = &p.evidence
    else {
        panic!("not offer evidence")
    };
    let deposit_id = deposits_core::compute_deposit_id(descriptor);
    vec![
        LedgerOperation::DepositOpen {
            deposit_id,
            descriptor: descriptor.clone(),
            fees: None,
            transfer_fees: None,
            payment_hash: None,
            invoice: None,
            cosigner_guarantee_signature: None,
            receive_requires_sig: false,
            fee_change_after_blocks: None,
            fee_change_notice_blocks: None,
            fee_change_limit_bps: None,
            commitment: None,
        },
        LedgerOperation::OnchainCredit {
            txid: hex::decode(txid).unwrap().try_into().unwrap(),
            vout: 0,
            deposit_id,
            amount: amount_sats * 1000 + more,
            funding_address: funding_address.clone(),
            commitment: None,
        },
    ]
}

impl World {
    /// What the winner recorded since its acquire.
    fn since(&self) -> Vec<LedgerOperation> {
        let l = self.w.ledger(&self.id);
        let mut all = self.w.node.handler.complete_history(&self.id, l.history);
        let acquired = all
            .iter()
            .rfind(|u| {
                matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeAcquire { .. })
                )
            })
            .unwrap()
            .sequence_number;
        all.retain(|u| u.sequence_number > acquired);
        ops(&all)
    }

    /// The msats of each credit since the acquire, in order, and whether all follow a `QuorumBegin`.
    fn credits(&self) -> (Vec<u64>, bool) {
        let ops = self.since();
        let qb = ops
            .iter()
            .position(|o| matches!(o, LedgerOperation::QuorumBegin { .. }));
        let credits: Vec<(usize, u64)> = ops
            .iter()
            .enumerate()
            .filter_map(|(i, o)| match o {
                LedgerOperation::OnchainCredit { amount, .. } => Some((i, *amount)),
                _ => None,
            })
            .collect();
        (
            credits.iter().map(|(_, a)| *a).collect(),
            qb.is_some_and(|q| credits.iter().all(|(i, _)| *i > q)),
        )
    }

    fn pending(&self) -> bool {
        let l = self.w.ledger(&self.id);
        self.w
            .node
            .residue_pending(&self.id, &l, self.net.chain.tip())
    }

    /// Whole passes, a block apart, until nothing is left to do.
    async fn drive(&self, passes: usize) {
        for _ in 0..passes {
            if let Err(e) = self.w.node.drive_acquired(&self.id).await {
                tracing::warn!("acquisition pass: {e}");
            }
            if self.recorded().is_some() && !self.pending() {
                return;
            }
            self.mine(1);
        }
        panic!("not settled: {:?}", self.since());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_winner_credits_the_residue_under_its_new_quorum() {
    let w = world(|_| Vec::new()).await;
    let qb = w.settle(6).await.unwrap();
    let (_, reserves, _, _) = w.vault_of(&qb);
    assert!(reserves >= OWED + 601_000 + REPEAT_CREDIT_SLACK_MSAT);
    assert_eq!(w.credits().0, [0u64; 0], "nothing yet");
    assert!(w.pending());
    assert_eq!(w.w.node.residue_held(&w.id), 601_000, "promised to nobody");
    assert!(
        w.w.node.older_than_custody(&w.id, 1990) && !w.w.node.older_than_custody(&w.id, 1991),
        "an offer's payment older than the custody is the residue's"
    );

    w.drive(6).await;
    assert_eq!(w.credits(), (vec![300_000, 301_000], true));
    assert_eq!(w.w.node.residue_held(&w.id), 0);
    assert!(!w.w.node.older_than_custody(&w.id, 1990));
    w.w.node.drive_acquired(&w.id).await.unwrap();
    assert_eq!(w.credits().0.len(), 2, "once");
    in_step(&w).await;
    let deposit = deposits_core::compute_deposit_id(&format!("pk({})", kp(96).public_key()));
    for m in &w.ms {
        assert_eq!(m.ledger(&w.id).state.deposits[&deposit].balance, 301_000);
    }
}

/// The winner is killed as soon as each update is on its log, from its acquire to the last credit,
/// and goes on from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_winner_killed_after_every_step_credits_the_residue_once() {
    let mut w = world(|_| Vec::new()).await;
    let (mut kills, mut seen) = (0, w.since().len());
    for _ in 0..60 {
        let (node, id) = (w.w.node.clone(), w.id.clone());
        let pass =
            tokio::spawn(async move { node.drive_acquired(&id).await.map_err(|e| e.to_string()) });
        while !pass.is_finished() && w.since().len() == seen {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let killed = !pass.is_finished();
        pass.abort();
        let _ = pass.await;
        if w.since().len() == seen && w.recorded().is_some() && !w.pending() {
            break;
        }
        if killed || w.since().len() != seen {
            kills += 1;
            // another node stands in while the dead one's tasks end and its files are let go
            let dead = std::mem::replace(&mut w.w, w.net.node(200).await);
            let gone = Arc::downgrade(&dead.node);
            drop(dead);
            for _ in 0..500 {
                if gone.upgrade().is_none() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            w.w = w.net.node(2).await;
            w.w.start().await;
        }
        seen = w.since().len();
        w.mine(1);
    }
    // three members seated, the QuorumBegin, a deposit opened, two credits
    assert!(kills >= 7, "killed {kills} times: {:?}", w.since());
    assert_eq!(w.credits(), (vec![300_000, 301_000], true));
    assert!(!w.pending());
}

/// An earlier release credited right after the acquire, with no quorum: a chain that did so,
/// whole, is begun a quorum over, and one that took a millisat more is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn residue_credited_before_the_quorum_begin_stands() {
    let w = world(|p| credit_of(&p[1], 0)).await;
    let qb = w.settle(6).await.unwrap();
    assert!(w.vault_of(&qb).1 >= OWED + 601_000);
    w.drive(6).await;
    assert_eq!(w.credits(), (vec![301_000, 300_000], false), "one early");

    let w = world(|p| credit_of(&p[1], 1)).await;
    w.pass().await.unwrap();
    w.mine(1);
    in_step(&w).await;
    let (vault, sats) = funded(&w);
    let e = cosign_refusal(&w, &drafted(&w, vault, sats)).await.unwrap();
    assert!(e.contains("with no quorum to cosign it"), "{e}");
}

/// The vault the winner's plan funds.
fn funded(w: &World) -> (OutPoint, u64) {
    let plan = w.w.node.load_acquisition(&w.id).unwrap();
    let spend: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(&plan.txs[0]).unwrap()).unwrap();
    (
        OutPoint::new(spend.compute_txid(), 0),
        spend.output[0].value.to_sat(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_hold_the_new_reserves_to_the_residue_on_record() {
    let w = world(|_| Vec::new()).await;
    w.pass().await.unwrap();
    w.mine(1);
    in_step(&w).await;
    let (vault, sats) = funded(&w);
    let with = |reserves: u64| {
        let mut op = drafted(&w, vault, sats);
        if let LedgerOperation::QuorumBegin {
            amount,
            collateral_amount,
            ..
        } = &mut op
        {
            (*amount, *collateral_amount) = (reserves, sats * 1000 - reserves);
        }
        op
    };
    let e = cosign_refusal(&w, &with(OWED + 600_999)).await.unwrap();
    assert!(e.contains("residue included"), "{e}");
    assert_eq!(cosign_refusal(&w, &with(OWED + 601_000)).await, None);
}
