//! DEP-06 §Residue over whole nodes: what a confiscation left unpaid is credited by the lottery's
//! winner, after its `QuorumBegin` and cosigned by its new quorum. (As cl-deposits'
//! `inspect/winner-residue-test.lisp`.)

use super::swept_migration_tests::migrated;
use super::*;
use crate::node::promise_policy::repeat_credit_slack_msat;
use deposits_core::fraud::{FraudEvidence, FraudProof};
use deposits_core::TlvEncode;
use std::sync::atomic::Ordering;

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
    assert!(reserves >= OWED + 601_000 + repeat_credit_slack_msat());
    assert_eq!(w.credits().0, [0u64; 0], "nothing yet");
    assert!(w.pending());
    assert_eq!(
        w.w.node.residue_held(&w.id),
        Ok(601_000),
        "promised to nobody"
    );
    assert!(
        w.w.node.older_than_custody(&w.id, 1990) && !w.w.node.older_than_custody(&w.id, 1991),
        "an offer's payment older than the custody is the residue's"
    );

    // two passes at once credit each payment once (`credit_lock`)
    let pass = || w.w.node.credit_residue(&w.id);
    let (a, b) = tokio::join!(pass(), pass());
    assert_eq!(a.unwrap().0 + b.unwrap().0, 2);
    w.drive(6).await;
    assert_eq!(w.credits(), (vec![300_000, 301_000], true));
    assert_eq!(w.w.node.residue_held(&w.id), Ok(0));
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
    // Three members seated, the QuorumBegin, a deposit opened, two credits: seven steps, of which a
    // loaded machine may take two between our looks.
    assert!(kills >= 4, "killed {kills} times: {:?}", w.since());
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

/// A chain that is not read says nothing about what is owed: the room is unknown, not free, no
/// pass ends with the residue done, and it is credited once the chain answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chain_not_read_is_not_yet_never_nothing_owed() {
    let w = world(|_| Vec::new()).await;
    w.settle(6).await.unwrap();
    let conf = confiscating_acquire_of(&w);
    for (unread, blind) in [(Some(conf), false), (None, true)] {
        w.net.chain.unread.lock().unwrap().extend(unread);
        w.net.chain.blind.store(blind, Ordering::Relaxed);
        assert!(w.w.node.residue_held(&w.id).is_err());
        let deposit = [7; 16];
        let no =
            w.w.node
                .check_promise_room(&w.id, "offer", deposit, 1000, true, None);
        assert!(no.is_some_and(|e| e.contains("not yet")));
        let _ = w.w.node.drive_acquired(&w.id).await;
        assert_eq!(w.credits().0, [0u64; 0]);
        assert!(w.pending());
        w.net.chain.unread.lock().unwrap().clear();
        w.net.chain.blind.store(false, Ordering::Relaxed);
    }
    w.drive(6).await;
    assert_eq!(w.credits(), (vec![300_000, 301_000], true));
}

fn confiscating_acquire_of(w: &World) -> Txid {
    let h = w.w.ledger(&w.id).history;
    crate::node::residue::confiscating_acquire(&h)
        .unwrap()
        .1
        .unwrap()
}

/// The migration an accept waits for, its output confirmed, unknown or not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_migration_whose_output_is_not_read_is_undecided() {
    let w = world(|_| Vec::new()).await;
    let l = w.w.ledger(&w.id);
    let entry = deposits_core::messages::ManifestEntry {
        deposit_id: [5; 16],
        amount: 1_000_000,
        fees: Default::default(),
        descriptor: "pk(x)".into(),
    };
    let made = w.net.chain.fund(w.w.script(), 1000);
    let mut accept = w.chain.updates.last().unwrap().clone();
    accept.operator_id = w.w.pk();
    let src = migrated(&accept, w.w.pk(), [6; 32], &entry, made, 50);
    let [.., nu, qu] = &src.updates[..] else {
        panic!("a notice and a QuorumBegin")
    };
    let pair = (nu.tlv_encode(), qu.tlv_encode());

    let mut state = l.state.clone();
    state.dormancy_accept = Some(deposits_core::types::AcceptState {
        manifest_hash: [6; 32],
        expires: 100_000,
        total: 2_000_000,
        spk: Vec::new(),
        premium_deposit: None,
        source: None,
        resolved: false,
        outpoint: None,
        since_acquire: false,
    });
    let (acquire, conf) = crate::node::residue::confiscating_acquire(&l.history).unwrap();
    let conf = w.net.chain.get_tx(&conf.unwrap()).unwrap().unwrap();
    let owed = |conf: &bitcoin::Transaction| {
        let none: &[Vec<u8>] = &[];
        let r = w.w.node.residue_of(
            &state,
            &l.history,
            &acquire,
            conf,
            Some(pair.clone()),
            none,
            none,
            u64::MAX,
        );
        (
            r.items
                .iter()
                .map(|i| (i.msats, i.duty))
                .collect::<Vec<_>>(),
            r.undecided.len(),
        )
    };
    assert_eq!(owed(&conf), (vec![(1_000_000, false)], 0), "confirmed");
    w.net.chain.unread.lock().unwrap().insert(made.txid);
    assert_eq!(owed(&conf), (vec![], 1), "not read: not yet");
    let mut swept = conf.clone();
    swept.input.push(bitcoin::TxIn {
        previous_output: made,
        ..Default::default()
    });
    assert_eq!(
        owed(&swept),
        (vec![(1_000_000, true)], 0),
        "swept: no need to"
    );
    w.net.chain.unread.lock().unwrap().clear();
    w.net.chain.forget(made.txid);
    assert_eq!(owed(&conf), (vec![], 0), "never made: nothing");
}

/// An operator that lost its ledger and goes on as if it had not (signet F, regtest 0d3cffdf), with
/// a former member that still cosigns for it: what is paid to an address it sells is not the
/// winner's debt, however it is put on record. (As cl-deposits' `inspect/acquire-test.lisp`, "a
/// deposed operator that goes on"; what a wallet makes of it: `wallet_verify_tests`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposed_operator_that_goes_on_sells_nothing_of_the_winners() {
    use deposits_core::fraud::{self, FraudBroadcast};
    const ACQUIRED: u32 = 1990;
    let w = World::new(4, OWED, 49_000_000).await;
    let (deposed, bad) = (kp(1), &w.ms[2]);
    let (id, net) = (w.id.clone(), &w.net);
    let enters = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    let lvs = w.chain.ops().iter().position(enters).unwrap() - 1;
    let open = |seed: u8| {
        let descriptor = format!("pk({})", kp(seed).public_key());
        LedgerOperation::DepositOpen {
            deposit_id: deposits_core::compute_deposit_id(&descriptor),
            descriptor,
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
        }
    };

    // Its branch outgrows the winner's.
    let mut dead = w.chain.clone();
    dead.updates.truncate(lvs + 1);
    for i in 0..40 {
        let by: &[&Keypair] = if i % 2 == 0 { &[&bad.kp] } else { &[] };
        dead.push(&deposed, open(150 + i), 2000, by);
        w.publish(bad, dead.updates.last().unwrap()).await;
    }
    // It sells an address after the acquire, the member cosigns the offer, and somebody pays.
    let at = ACQUIRED + 5;
    let paid = net.chain.fund_at(at, offered().script_pubkey(), 3000);
    let accuse = |whom: &Keypair, seq: u64| {
        let mut p = offer_proof_of(&w.chain, &deposed, &bad.kp, *paid.txid.as_ref(), seq, 95, 3000);
        if let FraudEvidence::UncreditedOnchain {
            deadline_block,
            confirmed_at_block_hash,
            ..
        } = &mut p.evidence
        {
            *deadline_block = 2100;
            *confirmed_at_block_hash = test_net::FakeChain::hash_at(at);
        }
        super::super::offer_evidence_tests::sign_offer_evidence(&mut p, &deposed, &bad.kp, true);
        p.accused = whom.public_key().to_string();
        p
    };
    let acquired = w.chain.updates.len() as u64 - 1;
    let proofs = [
        accuse(&deposed, lvs as u64),
        accuse(&deposed, acquired - 1),
        accuse(&deposed, acquired),
        accuse(&deposed, acquired + 4),
        accuse(&w.w.kp, acquired + 4),
    ];
    for (n, p) in proofs.iter().enumerate() {
        let said = FraudBroadcast {
            embedding: None,
            causal_chain: vec![],
            proof: p.clone(),
        };
        spread(bad, &said, n + 1).await;
    }
    // The member has it on record as well, on a fork of the dispute dated before the acquire.
    let mut fork = w.chain.clone();
    fork.updates.truncate(lvs + 1);
    let mut steps = vec![w.chain.ops()[lvs + 1].clone()];
    steps.extend(proofs.iter().map(|p| LedgerOperation::ObligationRecord {
        source_notice_update: None,
        source_qb_update: None,
        uncredited_proof: Some(serde_json::to_vec(p).unwrap()),
    }));
    let arms = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeArmed { .. });
    steps.push(w.chain.ops().into_iter().find(arms).unwrap());
    for op in steps {
        fork.push(&bad.kp, op, 1800, &[]);
    }
    for n in [&w.w, &w.ms[0], &w.ms[1]] {
        let l = deposits_core::Ledger::from_export(deposits_core::validation::LedgerExport::new(
            fork.id,
            0,
            fork.opener,
            fork.reserves.clone(),
            fork.updates.clone(),
            1800,
        ))
        .unwrap();
        let key = format!("{id}:{}", bad.pk());
        let l = std::sync::Arc::new(std::sync::RwLock::new(l));
        n.node.handler.ledgers.lock().unwrap().insert(key, l);
        let (duty, noted) = n
            .node
            .payment_records(&w.chain.updates, w.chain.updates.last().unwrap(), &n.node.held_forks(&id))
            .unwrap();
        assert_eq!(duty.len() + noted.len(), proofs.len(), "the member's word is read");
    }

    let begun = w.settle(6).await.unwrap();
    in_step(&w).await;
    let (owed, conf) = w.w.node.residue_owed(&id).await.unwrap().unwrap();
    assert!(owed.items.is_empty() && owed.undecided.is_empty(), "{owed:?}");
    w.drive(6).await;
    assert_eq!(w.credits().0, [0u64; 0]);

    // Long past every deadline, the payment uncredited: nobody convicts the winner.
    w.mine(120);
    let mut on = w.chain.clone();
    on.updates = w.w.ledger(&id).history;
    let LedgerOperation::QuorumBegin { quorum_members, .. } = &begun else {
        panic!("not a quorum")
    };
    assert!(quorum_members.iter().any(|m| m.pubkey == bad.pk()), "it is seated still");
    let seated = |m: &&TestNode| quorum_members.iter().any(|q| q.pubkey == m.pk());
    let all: Vec<&Keypair> = w.ms.iter().filter(seated).map(|m| &m.kp).collect();
    on.push(&w.w.kp, open(94), w.net.chain.tip(), &all);
    let (later, acquire) = (on.updates.last().unwrap(), &w.chain.updates[acquired as usize]);
    w.publish(&w.w, later).await;
    for n in [&w.w, &w.ms[0], &w.ms[1]] {
        n.hold(&on);
        // all of it, counted by the claim or not: none is the winner's debt
        let (mut records, noted) =
            n.node.payment_records(&on.updates, acquire, &n.node.held_forks(&id)).unwrap();
        records.extend(noted);
        assert_eq!(records.len(), proofs.len());
        for p in proofs
            .iter()
            .cloned()
            .chain([accuse(&deposed, later.sequence_number), accuse(&w.w.kp, later.sequence_number)])
        {
            let json = serde_json::to_string(&p).unwrap();
            let body = FraudBroadcast {
                embedding: None,
                causal_chain: vec![],
                proof: p,
            };
            let why = n.node.verify_fraud_grounds(&body, later.sequence_number).await.expect_err("not owed");
            assert!(!why.is_empty());
            let eleven = fraud::unhonoured_obligation_proof(
                &on.updates, acquire, &conf, None, None, Some(&json), &records,
            );
            let Some(eleven) = eleven else { continue };
            let body = FraudBroadcast {
                embedding: None,
                causal_chain: vec![],
                proof: eleven,
            };
            let why = n.node.verify_fraud_grounds(&body, later.sequence_number).await.expect_err("no debt of the winner's");
            assert!(why.contains("does not verify before the custody change"), "{why}");
        }
        assert_eq!(n.ledger(&id).state.operator_key, w.w.pk());
    }
}

/// A winner owes what is on record beneath the arms its lottery drew among, as its claim names them,
/// and no more: any member could date a fork back, with a payment on it, and convict a winner that
/// never saw it (ruled 2026-12-16).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_winner_owes_what_is_beneath_the_arms_its_lottery_counted() {
    use deposits_core::tapscript_reserves::{build_claim_body, LotteryParticipant};
    use deposits_core::SignedLedgerUpdate;
    let w = World::owing(4, OWED, 49_000_000, &[], |_| Vec::new()).await;
    let history = w.w.ledger(&w.id).history;
    let is_enter = |u: &&SignedLedgerUpdate| {
        matches!(
            LedgerOperation::tlv_decode(&u.message),
            Ok(LedgerOperation::DisputeEnter { .. })
        )
    };
    let enter = history.iter().find(is_enter).unwrap();
    let enter_op = LedgerOperation::tlv_decode(&enter.message).unwrap();
    let json = b"{\"a\":\"payment\"}".to_vec();
    let arm = |commitment: u8| LedgerOperation::DisputeArmed {
        armed_block: 1802,
        commitment_hash: [commitment; 20],
        target_reserves: "t".into(),
        replacement_collateral: None,
        rearm_round: None,
    };
    // member `i`'s fork, with the payment on record or without, armed with `commitment`
    let fork = |i: usize, recorded: bool, commitment: u8| {
        let mut c = w.chain.clone();
        c.updates
            .retain(|u| u.sequence_number < enter.sequence_number);
        let from = c.updates.len();
        c.push(&w.ms[i].kp, enter_op.clone(), 1800, &[]);
        if recorded {
            let record = LedgerOperation::ObligationRecord {
                source_notice_update: None,
                source_qb_update: None,
                uncredited_proof: Some(json.clone()),
            };
            c.push(&w.ms[i].kp, record, 1800, &[]);
        }
        c.push(&w.ms[i].kp, arm(commitment), 1802, &[]);
        c.updates.split_off(from)
    };
    // a claim of a lottery drawn among the winner (1) and members 0 (2) and 1 (3)
    let drew = [(&w.w.kp, 1), (&w.ms[0].kp, 2), (&w.ms[1].kp, 3)]
        .map(|(k, c)| LotteryParticipant::new(k.x_only_public_key().0, [c; 20], String::new()));
    let leaf = build_claim_body(&drew);
    let all = w.net.chain.confirmed();
    let mut claim = all
        .into_iter()
        .find(|(t, _)| t.compute_txid() == w.claim.txid)
        .unwrap()
        .0;
    claim.input[0].witness =
        bitcoin::Witness::from_slice(&[&[7; 64][..], leaf.as_bytes(), &[0xc0; 33][..]]);
    claim.lock_time = bitcoin::absolute::LockTime::from_consensus(7);
    let mut acquire = history
        .iter()
        .rfind(|u| {
            u.sequence_number > enter.sequence_number
                && matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeAcquire { .. })
                )
        })
        .unwrap()
        .clone();
    let Ok(LedgerOperation::DisputeAcquire {
        new_custodian,
        new_reserves_address,
        confiscation_txid,
        ..
    }) = LedgerOperation::tlv_decode(&acquire.message)
    else {
        unreachable!()
    };
    acquire.message = LedgerOperation::DisputeAcquire {
        new_custodian,
        claim_txid: *claim.compute_txid().as_ref(),
        new_reserves_address,
        confiscation_txid,
    }
    .tlv_encode();
    let records = |forks: &[Vec<SignedLedgerUpdate>]| {
        let all =
            w.w.node
                .payment_records(&history, &acquire, &forks.concat());
        all.map(|(duty, noted)| (duty.len(), noted.len()))
    };
    let unread = records(&[fork(0, true, 2)]).unwrap_err();
    assert!(unread.contains("is not on our chain"), "{unread}");
    assert_eq!(
        records(&[fork(0, false, 2)]),
        Ok((0, 0)),
        "nothing to ask the claim for"
    );
    w.net.chain.confirm(claim);
    assert_eq!(records(&[fork(0, true, 2)]), Ok((1, 0)));
    assert_eq!(records(&[fork(2, true, 2)]), Ok((0, 1)), "not drawn among");
    assert_eq!(records(&[fork(0, true, 9)]), Ok((0, 1)), "another arm");
    let two = [fork(0, false, 2), fork(0, true, 2)];
    assert_eq!(records(&two), Ok((0, 1)), "a second fork of the same arm");
    let mut gapped = fork(0, true, 2);
    gapped.remove(0);
    assert_eq!(records(&[gapped.clone()]), Ok((0, 1)), "it reaches no entry");
    // decision 51: and what is beneath it is no verdict: the arm is unfollowed, not empty
    let counted = [(w.ms[0].kp.x_only_public_key().0, [2u8; 20])];
    let unfollowed = |f: &[SignedLedgerUpdate]| {
        deposits_core::fraud::unfollowed_counted_arms(&history, acquire.sequence_number, f, &counted)
    };
    assert_eq!(unfollowed(&fork(0, true, 2)), vec![], "followed whole");
    assert_eq!(unfollowed(&gapped), vec![counted[0].0], "a gap beneath a counted arm");
    let mut no_record = fork(0, true, 2);
    no_record.remove(1);
    assert_eq!(unfollowed(&no_record), vec![counted[0].0], "the record kept back");
    assert_eq!(unfollowed(&fork(2, true, 2)), vec![], "not counted: nobody's gap");
}

/// What only an arm the claim does not name has on record is no duty. The depositor of that payment did
/// nothing wrong, and our own winner credits it (DEP-06 §Residue).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_winner_credits_what_only_a_silent_arm_has_on_record() {
    let w = World::owing(4, OWED, 49_000_000, &[], |_| Vec::new()).await;
    let acquired = w.chain.updates.last().unwrap().clone();
    let (at, entry, lvs) = w
        .chain
        .updates
        .iter()
        .find_map(|u| {
            let op = LedgerOperation::tlv_decode(&u.message).unwrap();
            let LedgerOperation::DisputeEnter {
                last_valid_sequence,
                ..
            } = op
            else {
                return None;
            };
            Some((u.sequence_number, op, last_valid_sequence))
        })
        .unwrap();
    let mut fork = w.chain.clone();
    fork.updates.retain(|u| u.sequence_number < at);
    let paid = w.net.chain.fund_at(40, offered().script_pubkey(), 300);
    let member = w.ms[1].kp;
    let proof = offer_proof_of(&fork, &kp(1), &w.ms[0].kp, *paid.txid.as_ref(), lvs, 95, 300);
    let record = LedgerOperation::ObligationRecord {
        source_notice_update: None,
        source_qb_update: None,
        uncredited_proof: Some(serde_json::to_vec(&proof).unwrap()),
    };
    let arm = LedgerOperation::DisputeArmed {
        armed_block: 1802,
        commitment_hash: [2; 20],
        target_reserves: "t".into(),
        replacement_collateral: None,
        rearm_round: None,
    };
    for (op, h) in [(entry, 1800), (record, 1800), (arm, 1802)] {
        fork.push(&member, op, h, &[]);
    }
    let held = deposits_core::Ledger::from_export(deposits_core::validation::LedgerExport::new(
        fork.id,
        0,
        fork.opener,
        fork.reserves.clone(),
        fork.updates.clone(),
        1802,
    ))
    .unwrap();
    w.w.node.handler.ledgers.lock().unwrap().insert(
        format!("{}{}", w.id, member.public_key()),
        std::sync::Arc::new(std::sync::RwLock::new(held)),
    );
    let forks = w.w.node.held_forks(&w.id);
    let history = w.w.ledger(&w.id).history;
    let (duty, noted) = w.w.node.payment_records(&history, &acquired, &forks).unwrap();
    assert_eq!((duty.len(), noted.len()), (0, 1));
    w.settle(6).await.unwrap();
    w.drive(6).await;
    assert_eq!(w.credits(), (vec![300_000], true));
}

/// Decision 51 (ruled 2026-12-22): a record a member kept back beneath its counted arm, shown to a
/// judge once the residue is due, convicted the winner of a debt it could not have seen. Now the
/// judge gives the winner its `service_response_blocks` from its first sight, once, publishes the
/// record and the updates from it to the arm, and no update the winner signed before then convicts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_kept_back_beneath_a_counted_arm_gives_the_winner_its_time() {
    use deposits_core::SignedLedgerUpdate;
    let w = World::owing(4, OWED, 49_000_000, &[], |_| Vec::new()).await;
    w.settle(6).await.unwrap();
    let id = w.id.clone();
    let history = w.w.ledger(&id).history;
    let is = |u: &&SignedLedgerUpdate, f: fn(&LedgerOperation) -> bool| {
        LedgerOperation::tlv_decode(&u.message).is_ok_and(|o| f(&o))
    };
    let enter = history.iter().find(|u| is(u, |o| matches!(o, LedgerOperation::DisputeEnter { .. }))).unwrap();
    let acquire = (history.iter())
        .rfind(|u| is(u, |o| matches!(o, LedgerOperation::DisputeAcquire { .. })))
        .unwrap()
        .clone();
    let json = b"{\"a\":\"kept back\"}".to_vec();
    // member 0's fork: its entry, the record, its arm
    let mut c = w.chain.clone();
    c.updates.retain(|u| u.sequence_number < enter.sequence_number);
    let from = c.updates.len();
    c.push(&w.ms[0].kp, LedgerOperation::tlv_decode(&enter.message).unwrap(), 1800, &[]);
    let record = LedgerOperation::ObligationRecord {
        source_notice_update: None,
        source_qb_update: None,
        uncredited_proof: Some(json.clone()),
    };
    c.push(&w.ms[0].kp, record, 1800, &[]);
    let arm = LedgerOperation::DisputeArmed {
        armed_block: 1802,
        commitment_hash: [2; 20],
        target_reserves: "t".into(),
        replacement_collateral: None,
        rearm_round: None,
    };
    c.push(&w.ms[0].kp, arm, 1802, &[]);
    let forks = c.updates.split_off(from);
    let held = forks[1].clone();
    let proof = |pu: &SignedLedgerUpdate| FraudProof {
        proof_type: deposits_core::fraud::FraudProofType::UnhonouredObligation,
        accused: w.w.pk().to_string(),
        ledger_id: id.clone(),
        evidence: FraudEvidence::UnhonouredObligation {
            source_notice_update: String::new(),
            source_qb_update: String::new(),
            uncredited_proof: String::from_utf8(json.clone()).unwrap(),
            acquire_update: hex::encode(acquire.tlv_encode()),
            confiscation_tx: String::new(),
            proof_update: hex::encode(pu.tlv_encode()),
        },
    };
    let judge = &w.ms[1].node;
    let srb = deposits_core::fraud::governing_service_response_blocks(&history, acquire.sequence_number);
    let qb = deposits_core::fraud::acquirer_quorum_begin(&history, acquire.sequence_number).unwrap();
    let due = deposits_core::fraud::residue_due(acquire.block_height, srb, qb.block_height);
    w.mine(due.saturating_sub(w.net.chain.tip()) + 5);
    let seen = w.net.chain.tip();
    let old = history.last().unwrap().clone();
    let why = judge.winner_time_verdict(&proof(&old), &history, &forks).await.unwrap_err();
    assert!(why.contains("no verdict") && why.contains("decision 51"), "{why}");
    let until = seen + srb;
    assert!(why.contains(&format!("until block {until}")), "{why}");
    // it published the record and the updates from it to the arm
    let relay = w.ms[2].node.fetch_all_ledger_updates_paginated(&id).await;
    assert!(relay.iter().any(|u| u.chain_hash() == held.chain_hash()), "the record is on the relays");
    let published: Vec<[u8; 32]> = super::super::winner_time::kept_record_chain(&forks, &json)
        .iter()
        .map(|u| u.chain_hash())
        .collect();
    assert_eq!(published, vec![held.chain_hash(), forks[2].chain_hash()], "the record and the updates from it to the arm");
    // one T for a winner and a payment
    w.mine(3);
    let again = judge.winner_time_verdict(&proof(&old), &history, &forks).await.unwrap_err();
    assert!(again.contains(&format!("until block {until}")), "{again}");
    // at T, an update the winner signed before it says nothing
    w.mine(until.saturating_sub(w.net.chain.tip()));
    let early = judge.winner_time_verdict(&proof(&old), &history, &forks).await.unwrap_err();
    assert!(early.contains("before block"), "{early}");
    // one it signed at T or after, the payment uncredited, stands
    let mut on = w.chain.clone();
    on.updates = history.clone();
    on.push(&w.w.kp, LedgerOperation::QuorumChallenge { challenged_ledger_id: [9; 32], challenged_txid: [9; 32], challenged_anchor: [9; 32] }, until, &[]);
    let late = on.updates.last().unwrap().clone();
    assert_eq!(judge.winner_time_verdict(&proof(&late), &on.updates, &forks).await, Ok(()));
    // a payment on the winner's own chain: it had it all along, and no time is given
    if let Some(own) = deposits_core::fraud::recorded_payments(&history, acquire.sequence_number, &[], &[]).first() {
        let mut p = proof(&old);
        if let FraudEvidence::UnhonouredObligation { uncredited_proof, .. } = &mut p.evidence {
            *uncredited_proof = String::from_utf8(own.clone()).unwrap();
        }
        assert_eq!(judge.winner_time_verdict(&p, &history, &forks).await, Ok(()));
    }
}
