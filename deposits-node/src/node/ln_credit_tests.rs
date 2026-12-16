//! DEP-10 §Receive on a whole node with a fake LND: an invoice the operator issued is credited
//! when the Lightning node's own record of the invoice says it is settled, and is kept until
//! that record says it is settled, or cancelled or expired with no payment in flight. Paid and
//! uncredited convicts (DEP-06), so an honest operator must not lose one.

use super::acquisition_tests::kp;
use super::ln_settle_tests::{fake_lnd, now, open_deposit};
use super::test_net::{Chain, TestNet};
use bitcoin::hashes::{sha256, Hash};

const RES: u64 = 20_000_000_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paid_invoice_is_credited_from_the_nodes_invoice_record() {
    let (lnd, _one) = fake_lnd().await;
    let net = TestNet::new(100).await;
    let mut op = net.node(1).await;
    let mut c = Chain::open(&op.kp, "bcrt1qopen", RES, RES);
    let payee = kp(98);
    let deposit = open_deposit(&mut c, &op.kp, &payee);
    let id = hex::encode(c.id);
    op.hold(&c);
    op.start().await;
    let balance = || op.ledger(&id).state.deposits[&deposit].balance;
    let pending = |h: &[u8; 32]| op.node.pending_invoices.lock().unwrap().contains_key(h);
    let invoice = |hash: [u8; 32], expires_at: u64| {
        op.node.pending_invoices.lock().unwrap().insert(
            hash,
            super::PendingInvoice {
                ledger_id: id.clone(),
                deposit_id: deposit,
                descriptor: format!("pk({})", payee.public_key()),
                amount_msat: 4_000_000,
                invoice: "lnbcrt-ours".into(),
                created_at: now() - 100,
                payment_hash_hex: hex::encode(hash),
                expires_at,
                by_owner: false,
            },
        );
    };
    let set = |preimage: [u8; 32], state: Option<(&'static str, u64)>| {
        let hash = sha256::Hash::hash(&preimage);
        lnd.lock()
            .unwrap()
            .pays
            .entry(hash.to_string())
            .or_default()
            .invoice = state;
        hash.to_byte_array()
    };

    // 1. Paid from outside. LND lists it among its invoices as SETTLED; its payments list
    //    (`/v1/payments`) holds only what the node itself paid, so nothing there.
    let paid = set([1; 32], Some(("SETTLED", 4_000_000)));
    invoice(paid, now() + 3600);
    op.node.auto_credit_received_payments().await;
    assert_eq!(
        balance(),
        4_000_000,
        "an invoice LND holds as settled is credited"
    );
    assert!(!pending(&paid));
    // Once: a second pass, and the same invoice put back, credit nothing more.
    invoice(paid, now() + 3600);
    op.node.auto_credit_received_payments().await;
    assert_eq!(balance(), 4_000_000, "one payment, one credit");
    assert!(!pending(&paid), "an invoice already credited is not kept");

    // 2. Expired by the clock with its payment in flight (an HTLC accepted, not yet settled):
    //    kept, and credited when it settles.
    let late = set([2; 32], Some(("ACCEPTED", 0)));
    invoice(late, now() - 5);
    op.node.auto_credit_received_payments().await;
    assert!(
        pending(&late),
        "an expired invoice with a payment in flight is kept"
    );
    set([2; 32], Some(("SETTLED", 4_000_000)));
    op.node.auto_credit_received_payments().await;
    assert_eq!(
        balance(),
        8_000_000,
        "and credited when the payment settles"
    );

    // 3. Just expired and still open: kept for a while yet (the node may be settling a payment
    //    that arrived in the invoice's last moment), dropped once it has stayed open past that.
    let open = set([3; 32], Some(("OPEN", 0)));
    invoice(open, now() - 5);
    op.node.auto_credit_received_payments().await;
    assert!(pending(&open), "not dropped the moment it expires");
    invoice(open, now() - 3600);
    op.node.auto_credit_received_payments().await;
    assert!(!pending(&open), "expired, and nothing in flight: dropped");

    // 4. Cancelled at the node: dropped. Paid short: not credited, kept.
    let cancelled = set([4; 32], Some(("CANCELED", 0)));
    invoice(cancelled, now() + 3600);
    let short = set([5; 32], Some(("SETTLED", 3_999_999)));
    invoice(short, now() + 3600);
    op.node.auto_credit_received_payments().await;
    assert!(!pending(&cancelled));
    assert!(pending(&short));
    assert_eq!(
        balance(),
        8_000_000,
        "less than the invoice asked is not a payment of it"
    );

    // 5. The node cannot be asked: nothing is dropped, expired or not.
    let unasked = set([6; 32], Some(("SETTLED", 4_000_000)));
    invoice(unasked, now() - 3600);
    lnd.lock().unwrap().down = true;
    op.node.auto_credit_received_payments().await;
    assert!(pending(&unasked), "an unreachable node drops no invoice");
    lnd.lock().unwrap().down = false;

    // 6. Across a restart: the pending invoices are on disk, and the payment that settled
    //    while we were down is credited by the first pass after.
    op.node.save_pending_invoices();
    let reloaded = crate::node::Node::load_pending_invoices(&op.node.data_dir);
    assert!(
        reloaded.contains_key(&unasked),
        "pending invoices survive a restart"
    );
    *op.node.pending_invoices.lock().unwrap() = reloaded;
    op.node.auto_credit_received_payments().await;
    assert_eq!(balance(), 12_000_000, "credited after the restart");
    assert!(!pending(&unasked));
}
