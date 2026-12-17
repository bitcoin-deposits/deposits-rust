//! DEP-10 §Completion: a payment is credited once, however long ago. A node keeps its newest updates
//! in memory and the rest in its log (`HISTORY_RETAIN`): what it credited must not be forgotten with
//! them, by the operator, by a member asked to cosign a second credit, or by the limit on what the
//! operator may sign. Mirrors cl-deposits' inspect/credit-window-test.lisp.

use bitcoin::hashes::Hash;
use bitcoin::Address;

use super::acquisition_tests::kp;
use super::auto_tasks::{OfferWatch, OwedPayment};
use super::request_auth::tests::Quorum;
use crate::handler::DepositsHandler;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_credited_long_ago_is_not_credited_again_nor_held_against_its_operator() {
    let q = Quorum::new().await;
    let node = &q.op.node;
    let descriptor = format!("pk({})", kp(99).public_key());
    let offer = node
        .create_deposit_offer(&q.id, &descriptor, 4000, 1000, 144, None)
        .unwrap();
    let address = offer.funding_address.parse::<Address<_>>().unwrap();
    let before = q.balance();
    let paid = q
        .net
        .chain
        .fund(address.assume_checked().script_pubkey(), 3000);
    node.auto_complete_deposits().await;
    let credited = before + 3_000_000;
    assert_eq!(q.balance(), credited);
    for seed in 60..70 {
        let d = format!("pk({})", kp(seed).public_key());
        node.open_deposit(&q.id, &d, None, None, false)
            .await
            .unwrap();
    }
    let txid = paid.txid.to_byte_array();
    let all = || std::iter::once(&q.op).chain(&q.ms);
    // a member applies the last update a moment after the operator commits it
    let tip = q.op.ledger(&q.id).state.sequence;
    for _ in 0..200 {
        if all().all(|n| n.ledger(&q.id).state.sequence == tip) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for restarted in [false, true] {
        for n in all() {
            let arc = n.node.handler.ledgers.lock().unwrap()[&q.id].clone();
            if restarted {
                let path = n
                    .node
                    .data_dir
                    .join("wallet/ledgers")
                    .join(format!("{}.jsonl", q.id));
                let read = DepositsHandler::load_single_ledger_from_jsonl(&q.id, &path).unwrap();
                *arc.write().unwrap() = read;
            }
            n.node.handler.cap_history(&q.id, &arc, 3);
            let held = arc.read().unwrap();
            assert!(held.history.len() <= 4, "{}", held.history.len());
            let seen = deposits_core::fraud::onchain_credit_seq(&held.history, &txid, 0);
            assert_eq!(seen, None, "the credit is still in memory");
        }
        // a dishonest operator asks its members for a second credit
        let credit = deposits_core::messages::LedgerOperation::OnchainCredit {
            txid,
            vout: paid.vout,
            deposit_id: offer.deposit_id,
            amount: 3_000_000,
            funding_address: offer.funding_address.clone(),
            commitment: None,
        };
        for m in &q.ms {
            let why = m.ledger(&q.id).repeat_credit_refusal(&credit);
            assert!(why.is_some_and(|w| w.contains("was credited at sequence")));
        }
        if !restarted {
            let again = node.commit_operation(&q.id, credit).await;
            assert_eq!(q.balance(), credited, "cosigned again: {again:?}");
        }
        // the payment is claimed again
        let _ = node
            .complete_deposit_offer(&offer.offer_id, paid.txid.to_string(), 0)
            .await;
        assert_eq!(q.balance(), credited, "credited again");
        // and one the watch noted as owed, whose credit has left memory since, stops nothing
        let mut st = node.load_offer_watch();
        let limit = |st: &OfferWatch| {
            node.save_offer_watch(st).unwrap();
            node.offer_sign_limit(&q.id, 1000)
        };
        let free = limit(&st);
        let owed = OwedPayment {
            offer_id: hex::encode(offer.offer_id),
            txid: paid.txid.to_string(),
            vout: paid.vout,
            sats: 3000,
            height: 1,
        };
        st.owed.push(owed);
        assert_eq!(limit(&st), free, "a payment credited long ago stops us");
        st.owed.clear();
        node.save_offer_watch(&st).unwrap();
    }
}
