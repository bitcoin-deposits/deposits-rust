//! The table against the dispatcher, and each kind of caller through the handlers.

use super::super::acquisition_tests::{kp, with_vault};
use super::super::test_net::{ask, Chain, TestNet, TestNode};
use super::*;
use bitcoin::secp256k1::{Keypair, SecretKey};
use deposits_core::messages::LedgerOperation;

const RES: u64 = 20_000_000_000;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Every action named by an arm of `handle_ledger_request`'s dispatch.
fn dispatched() -> Vec<String> {
    let src = include_str!("inbound.rs");
    let from = src
        .find("= match request.action.as_str() {\n")
        .expect("the dispatch");
    let body = &src[from..];
    let body = &body[..body.find("\n            _ => {").expect("its default arm")];
    let mut out = Vec::new();
    for line in body.lines() {
        // Arms sit at twelve spaces; what they contain is deeper.
        let Some(arm) = line
            .strip_prefix("            ")
            .filter(|l| l.starts_with(['"', '|']))
        else {
            continue;
        };
        let pattern = arm.split("=>").next().unwrap();
        out.extend(pattern.split('"').skip(1).step_by(2).map(String::from));
    }
    out
}

#[test]
fn every_action_has_one_row_and_every_row_an_action() {
    let mut arms = dispatched();
    let mut rows: Vec<String> = REQUESTS.iter().map(|(a, _, _)| a.to_string()).collect();
    arms.sort();
    rows.sort();
    assert!(arms.len() > 40, "the dispatcher was not read: {arms:?}");
    assert_eq!(
        arms, rows,
        "an action needs a row in request_auth::REQUESTS (who may ask?), a row an action"
    );
    let mut once = rows.clone();
    once.dedup();
    assert_eq!(once, rows, "one row each");
    assert_eq!(request_rule("custody_transfer_sign"), None);
}

#[test]
fn an_authorised_request_is_taken_once_and_fresh() {
    let mut t = TakenRequests::default();
    t.take("a", 10_000, 10_000).unwrap();
    assert!(t.take("a", 10_000, 10_001).is_err(), "again");
    t.take("b", 10_000, 10_000 + AUTHORITY_WINDOW_SECS).unwrap();
    assert!(
        t.take("c", 10_000, 10_001 + AUTHORITY_WINDOW_SECS).is_err(),
        "stale"
    );
    assert!(
        t.take("d", 10_001 + AUTHORITY_WINDOW_SECS, 10_000).is_err(),
        "from the future"
    );
    // One signed ahead of our clock is remembered until it, too, is stale.
    t.take("e", 10_500, 10_000).unwrap();
    for at in [10_601, 11_100] {
        let _ = t.take(&format!("x{at}"), at, at);
        assert!(t.take("e", 10_500, at).is_err(), "again at {at}");
    }
    let _ = t.take("y", 20_000, 20_000);
    assert_eq!(t.0.len(), 1, "and no longer");
}

fn open_deposit(c: &mut Chain, by: &Keypair, owner: &Keypair, signers: &[&Keypair]) -> String {
    let descriptor = format!("pk({})", owner.public_key());
    let deposit_id = deposits_core::compute_deposit_id(&descriptor);
    c.push(
        by,
        LedgerOperation::DepositOpen {
            deposit_id,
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
        },
        30,
        signers,
    );
    hex::encode(deposit_id)
}

/// An operator and three members, all running, on a ledger with one deposit (`kp(99)`'s).
pub(crate) struct Quorum {
    pub(crate) net: TestNet,
    pub(crate) op: TestNode,
    pub(crate) ms: Vec<TestNode>,
    pub(crate) id: String,
    pub(crate) deposit: String,
}

impl Quorum {
    pub(crate) async fn new() -> Self {
        Self::with(false).await
    }

    /// `signers`: each member's key is held by a signer of its own, which keeps what it signed.
    async fn with(signers: bool) -> Self {
        let net = TestNet::new(100).await;
        let mut op = net.node(1).await;
        let mut ms = Vec::new();
        for i in 0..3 {
            ms.push(match signers {
                true => net.node_with_signer(10 + i).await,
                false => net.node(10 + i).await,
            });
        }
        let own = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
        let seats: Vec<_> = ms.iter().map(|m| (m.kp, hex::encode(own(m).id))).collect();
        let mut c = with_vault(&net, &op.kp, "bcrt1qopen", &seats, 9000, RES, RES);
        let signers: Vec<&Keypair> = seats.iter().map(|(k, _)| k).collect();
        let deposit = open_deposit(&mut c, &op.kp, &kp(99), &signers);
        let id = hex::encode(c.id);
        op.hold(&c);
        op.start().await;
        for m in &mut ms {
            let mut mine = own(m);
            mine.push(
                &m.kp,
                LedgerOperation::QuorumJoin {
                    operator_id: op.kp.public_key(),
                    ledger_id: id.clone(),
                    membership_expires: 9000,
                },
                22,
                &[],
            );
            m.hold(&mine);
            m.hold(&c);
            m.start().await;
        }
        Quorum {
            net,
            op,
            ms,
            id,
            deposit,
        }
    }

    pub(crate) async fn ask(
        &self,
        from: &SecretKey,
        action: &str,
        params: serde_json::Value,
    ) -> crate::nostr::LedgerResponse {
        ask(&self.net, from, &self.id, action, params, 20)
            .await
            .unwrap_or_else(|| panic!("{action}: no answer"))
    }

    pub(crate) fn balance(&self) -> u64 {
        let d: [u8; 16] = hex::decode(&self.deposit).unwrap().try_into().unwrap();
        self.op.ledger(&self.id).state.deposits[&d].balance
    }
}

/// `deposit_credit` credits on its caller's word: the members cosign it knowing nothing of any
/// payment, and the balance is as spendable as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_operator_credits_on_its_word() {
    let q = Quorum::new().await;
    // all the reserves, less the slack no credit of the operator's own may take
    const RES: u64 = 20_000_000_000 - crate::node::promise_policy::DEFAULT_REPEAT_CREDIT_SLACK_MSAT;
    let params =
        serde_json::json!({"deposit_id": q.deposit, "amount_msats": RES, "invoice_id": "nothing"});
    let thief = kp(99).secret_key();
    let r = q.ask(&thief, "deposit_credit", params.clone()).await;
    let e = r.error.unwrap_or_default();
    assert!(!r.success && e.contains("registered admin"), "{e}");
    assert_eq!(q.balance(), 0, "a depositor credited itself");
    // Nor may a member, which signs for this ledger, or the daemon's own Nostr key.
    for other in [
        q.ms[0].kp.secret_key(),
        SecretKey::from_slice(&[0x51; 32]).unwrap(),
    ] {
        let r = q.ask(&other, "deposit_credit", params.clone()).await;
        assert!(!r.success, "{other:?} credited");
    }
    let r = q
        .ask(&q.op.kp.secret_key(), "deposit_credit", params.clone())
        .await;
    assert!(r.success, "{:?}", r.error);
    assert_eq!(q.balance(), RES, "the operator's CLI");
    let u = q.op.ledger(&q.id).history.last().unwrap().clone();
    assert!(u.cosignatures.len() >= 2, "members cosign a bare credit");
}

/// What the operator of `on` asks its quorum to cosign `op` next with.
fn cosign_params(on: &deposits_core::ledger::Ledger, op: LedgerOperation, height: u32) -> serde_json::Value {
    let mut c = Chain {
        id: on.history[0].ledger_id,
        opener: on.operator_key(),
        reserves: String::new(),
        updates: on.history.clone(),
    };
    c.push(&kp(0x51), op, height, &[]);
    let u = c.updates.last().unwrap();
    serde_json::json!({
        "sequence_number": u.sequence_number,
        "cosign_data_hex": hex::encode(u.cosign_data()),
        "content_hash_hex": hex::encode(u.content_hash),
        "message_type": u.message_type,
    })
}

/// A stranger asks the members to cosign an update the operator never wrote, at its next sequence.
/// They must not: a member whose key a separate signer holds signs one update a sequence and
/// remembers it on disk, so the operator's own was refused ever after and the ledger stood still
/// (DEP-04 §Who may ask; the request carries no signature of the operator's but this one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_cannot_stop_a_ledger_by_having_an_update_cosigned() {
    for (signers, restart) in [(false, false), (true, false), (true, true)] {
        let mut q = Quorum::with(signers).await;
        let ledger = q.op.ledger(&q.id);
        let tip = q.net.chain.tip();
        let draft = super::super::batch_rules_tests::open(77);
        let draft = ledger.state.fill_balance_commitments_at(draft, tip);
        let params = cosign_params(&ledger, draft, tip);
        let stranger = SecretKey::from_slice(&[0x51; 32]).unwrap();
        for m in &q.ms {
            let request = LedgerRequest {
                action: "cosign_update".into(),
                ledger_id: q.id.clone(),
                params: params.clone(),
                event_id: "cd".repeat(32),
                sender: hex::encode(stranger.x_only_public_key(&Default::default()).0.serialize()),
                timestamp: now(),
                gift_wrap_sender: None,
                subkey_account: None,
                subkey_attestation: None,
                addressee: None,
            };
            let (ok, _, why) = m.node.process_cosign_request(&request).await;
            let why = why.unwrap_or_default();
            assert!(!ok && why.contains("is for this ledger's operator"), "cosigned: {why}");
        }
        if restart {
            q.ms.clear();
            for i in 0..3 {
                let mut m = q.net.node_with_signer(10 + i).await;
                m.start().await;
                q.ms.push(m);
            }
        }
        let credit = serde_json::json!({
            "deposit_id": q.deposit, "amount_msats": 1000, "invoice_id": "mine",
        });
        let r = q.ask(&q.op.kp.secret_key(), "deposit_credit", credit).await;
        assert!(r.success, "signers {signers}, restart {restart}: {:?}", r.error);
    }
}

/// A request on the operator's authority, sent again by whoever kept it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operators_request_acts_once() {
    let net = TestNet::new(100).await;
    let mut op = net.node(1).await;
    let mut c = Chain::open(&op.kp, "bcrt1qopen", RES, RES);
    let deposit = open_deposit(&mut c, &op.kp, &kp(99), &[]);
    let id = hex::encode(c.id);
    op.hold(&c);
    op.start().await;
    let credit = |event: &str, at: u64, invoice: &str| LedgerRequest {
        action: "deposit_credit".into(),
        ledger_id: id.clone(),
        params: serde_json::json!({
            "deposit_id": deposit, "amount_msats": 1000, "invoice_id": invoice,
        }),
        event_id: event.repeat(32),
        sender: hex::encode(op.pk().x_only_public_key().0.serialize()),
        timestamp: at,
        gift_wrap_sender: None,
        subkey_account: None,
        subkey_attestation: None,
        addressee: None,
    };
    let len = |op: &TestNode| op.ledger(&id).next_sequence();
    let before = len(&op);
    // The invoice differs each time so that nothing but the request itself stops the second.
    op.node
        .handle_ledger_request(credit("aa", now(), "one"))
        .await;
    assert_eq!(len(&op), before + 1);
    op.node
        .handle_ledger_request(credit("aa", now(), "two"))
        .await;
    assert_eq!(len(&op), before + 1, "the same event again");
    // A restart forgets what is only in memory.
    *op.node.taken_requests.lock().unwrap() = None;
    op.node
        .handle_ledger_request(credit("aa", now(), "three"))
        .await;
    assert_eq!(len(&op), before + 1, "the same event after a restart");
    op.node
        .handle_ledger_request(credit("bb", now() - 2 * AUTHORITY_WINDOW_SECS, "four"))
        .await;
    assert_eq!(len(&op), before + 1, "an old event");
    op.node
        .handle_ledger_request(credit("cc", now(), "five"))
        .await;
    assert_eq!(len(&op), before + 2, "a new one");
}

/// The operator's other actions: every one refuses a stranger, plain or wrapped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_gets_nothing_of_the_operators() {
    let net = TestNet::new(100).await;
    let mut op = net.node(1).await;
    let c = Chain::open(&op.kp, "bcrt1qopen", RES, RES);
    let id = hex::encode(c.id);
    op.hold(&c);
    op.start().await;
    let stranger = SecretKey::from_slice(&[0x51; 32]).unwrap();
    let mut asked = 0;
    for (action, caller, _) in REQUESTS {
        if !matches!(
            caller,
            Caller::Operator | Caller::Admin | Caller::OperatorKey
        ) {
            continue;
        }
        asked += 1;
        let r = ask(&net, &stranger, &id, action, serde_json::json!({}), 15)
            .await
            .unwrap_or_else(|| panic!("{action}: no answer"));
        let e = r.error.unwrap_or_default();
        assert!(
            !r.success
                && (e.contains("registered admin")
                    || e.contains("gift-wrapped")
                    || e.contains("operator's own")),
            "{action}: {e}"
        );
        // The same request wrapped, and from the operator: judged by the sealed sender.
        let wrapped = |who: &PublicKey| LedgerRequest {
            action: action.to_string(),
            ledger_id: id.clone(),
            params: serde_json::json!({}),
            event_id: hex::encode(who.serialize()) + action,
            sender: hex::encode(who.x_only_public_key().0.serialize()),
            timestamp: now(),
            gift_wrap_sender: Some(hex::encode(who.x_only_public_key().0.serialize())),
            subkey_account: None,
            subkey_attestation: None,
            addressee: None,
        };
        assert!(op
            .node
            .authorize_request(&wrapped(&kp(0x51).public_key()))
            .is_err());
        op.node.authorize_request(&wrapped(&op.pk())).unwrap();
    }
    assert!(asked > 25);
    assert_eq!(op.ledger(&id).next_sequence(), 1, "nothing was recorded");
    // An action nobody classified, and the one that signed any digest handed to it.
    for action in ["no_such_action", "custody_transfer_sign"] {
        let params = serde_json::json!({
            "ledger_id": id, "sighash": "11".repeat(32), "unsigned_tx": "", "new_custodian": "",
        });
        let r = ask(&net, &stranger, &id, action, params, 15).await.unwrap();
        assert!(r.error.unwrap_or_default().contains("Unknown action"));
    }
    // Whether we are up is anyone's to ask; what we run is not.
    for (who, full) in [(stranger, false), (op.kp.secret_key(), true)] {
        let r = ask(&net, &who, &id, "health_status", serde_json::json!({}), 15)
            .await
            .unwrap();
        assert!(r.success);
        assert_eq!(r.result.unwrap().get("ledgers").is_some(), full);
    }
}

/// DEP-10: a member's signature on an offer or an invoice proves a debt of the operator's. It signs
/// an offer only when the operator's own signature is on those terms, whoever asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_cosigns_offers_and_invoices_for_the_operator_only() {
    use deposits_core::types::DepositOffer;
    let q = Quorum::new().await;
    let descriptor = format!("pk({})", kp(99).public_key());
    let offer = |operator: &PublicKey, min: u64, by: &Keypair| {
        let mut o = DepositOffer {
            operator_id: *operator,
            ledger_id: q.id.clone(),
            deposit_id: deposits_core::compute_deposit_id(&descriptor),
            descriptor: descriptor.clone(),
            funding_address: "bcrt1qours".into(),
            max_amount_sats: 2000,
            min_amount_sats: min,
            deadline_block: 200,
            created_at_block: 100,
            offer_id: [7; 32],
            operator_signature: [0; 64],
            fees: Default::default(),
            transfer_fees: None,
        };
        let msg = bitcoin::secp256k1::Message::from_digest(o.digest());
        let sig = bitcoin::secp256k1::Secp256k1::new().sign_schnorr_no_aux_rand(&msg, by);
        o.operator_signature = sig.serialize();
        o
    };
    let params = |o: &DepositOffer| {
        serde_json::json!({
            "offer_id": hex::encode(o.offer_id), "deposit_id": hex::encode(o.deposit_id),
            "operator_id": o.operator_id.to_string(), "funding_address": o.funding_address,
            "deadline_block": o.deadline_block, "min_sats": o.min_amount_sats,
            "max_sats": o.max_amount_sats, "operator_signature": hex::encode(o.operator_signature),
        })
    };
    let good = params(&offer(&q.op.pk(), 1000, &q.op.kp));
    let invoice = serde_json::json!({
        "payment_hash": "33".repeat(32), "deposit_id": q.deposit, "amount_msat": 5000,
        "invoice": "lnbcrt1",
    });
    let stranger = SecretKey::from_slice(&[0x51; 32]).unwrap();
    let asks = q.op.kp.secret_key();
    for (action, params) in [("cosign_offer", good.clone()), ("cosign_invoice", invoice)] {
        for who in [stranger, q.ms[1].kp.secret_key()] {
            let r = q.ask(&who, action, params.clone()).await;
            let e = r.error.unwrap_or_default();
            assert!(!r.success && e.contains("this ledger's operator"), "{e}");
        }
        let r = q.ask(&asks, action, params.clone()).await;
        assert!(r.success, "{action}: {:?}", r.error);
    }
    let with = |k: &str, v: Option<serde_json::Value>| {
        let mut p = good.clone();
        let fields = p.as_object_mut().unwrap();
        match v {
            Some(v) => fields.insert(k.into(), v),
            None => fields.remove(k),
        };
        p
    };
    let another = params(&offer(&q.ms[0].pk(), 1000, &q.ms[0].kp));
    let r = q.ask(&asks, "cosign_offer", another).await;
    assert!(r.error.unwrap_or_default().contains("another operator"));
    // These it does not answer: another member may yet sign.
    let asked = LedgerRequest {
        action: "cosign_offer".into(),
        ledger_id: q.id.clone(),
        params: serde_json::Value::Null,
        event_id: "22".repeat(32),
        sender: hex::encode(q.op.pk().x_only_public_key().0.serialize()),
        timestamp: 0,
        gift_wrap_sender: None,
        subkey_account: None,
        subkey_attestation: None,
        addressee: None,
    };
    for (what, params, why) in [
        ("unsigned", with("operator_signature", None), "operator's signature"),
        // what the delegate that answers for the operator could ask for with its own key
        (
            "signed by another key",
            params(&offer(&q.op.pk(), 1000, &kp(0x51))),
            "operator's signature",
        ),
        (
            "for another address",
            with("funding_address", Some("bcrt1qmine".into())),
            "operator's signature",
        ),
        ("for more", with("max_sats", Some(2001.into())), "operator's signature"),
        ("without its range", with("min_sats", None), "min_sats and max_sats"),
        (
            "for nothing",
            params(&offer(&q.op.pk(), 2001, &q.op.kp)),
            "out of bounds",
        ),
    ] {
        let request = LedgerRequest {
            params,
            ..asked.clone()
        };
        let (signed, _, e) = q.ms[0].node.process_cosign_offer_request(&request).await;
        let e = e.unwrap_or_default();
        assert!(!signed && e.contains(why), "{what}: {e}");
    }
    // The operator's daemon asks with its own Nostr key, which its operator key attests.
    let ours = offer(&q.op.pk(), 1000, &q.op.kp);
    let got = q.op.node.request_offer_cosign(&q.id, &ours).await.unwrap();
    assert!(q.ms.iter().any(|m| m.pk() == got.cosigner_pubkey));
    let digest = ours.cosign_digest(&got.member_ledger_hash);
    assert!(deposits_core::signature_utils::schnorr_verifies(
        &got.cosigner_pubkey,
        &digest,
        &got.signature
    ));
}

/// The same file is cl-deposits' inspect/vectors/request_auth.json.
#[test]
fn whose_word_a_request_is() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../deposits-core/tests/vectors/request_auth.json"
    ))
    .unwrap();
    let mut for_it: Vec<&str> = REQUESTS
        .iter()
        .filter(|(_, c, _)| matches!(c, Caller::LedgerOperator | Caller::UpdatesOperator))
        .map(|(a, _, _)| *a)
        .collect();
    for_it.sort();
    assert_eq!(serde_json::json!(for_it), v["asked_by_the_operator"]);
    let operator: PublicKey = v["operator"].as_str().unwrap().parse().unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for c in cases {
        let s = |k: &str| c[k].as_str();
        assert_eq!(
            speaks_for(&operator, s("sender").unwrap(), s("v").zip(s("va"))),
            c["operators"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
    }
}

/// A Kind 9103 notice from anyone: it used to fork the ledger where the notice said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dispute_notice_is_no_ground() {
    let q = Quorum::new().await;
    let (judge, member, stranger) = (&q.ms[0], q.ms[1].kp, kp(0x51));
    let notice = |claimed: &Keypair, signer: &Keypair| {
        use bitcoin::secp256k1::{Message, Secp256k1};
        let mut d = crate::nostr::LedgerDispute {
            disputer_pubkey: claimed.public_key().to_string(),
            ledger_id: q.id.clone(),
            reason: "hash_chain_broken".into(),
            details: String::new(),
            last_valid_hash: "00".repeat(32),
            // at the tip: under the earlier ruleset a dispute below the QuorumBegin freezes nothing
            last_valid_sequence: 5,
            violation_sequence: None,
            signature: String::new(),
            event_id: String::new(),
            timestamp: 0,
        };
        d.signature = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(d.signing_digest().unwrap()), signer)
            .to_string();
        d
    };
    let forks = || {
        let l = judge.node.handler.ledgers.lock().unwrap();
        l.keys().filter(|k| k.len() > 64).count()
    };
    judge.node.handle_dispute(notice(&member, &member)).await;
    assert_eq!(forks(), 0, "a member's, with no proof to cite");
    // Under a ruleset that does not ask for grounds a member's word still counts, a stranger's not.
    judge.node.handler.ledgers.lock().unwrap()[&q.id]
        .write()
        .unwrap()
        .state
        .active_ruleset_name = "balance-anchor-v6".into();
    judge
        .node
        .handle_dispute(notice(&stranger, &stranger))
        .await;
    judge.node.handle_dispute(notice(&member, &stranger)).await;
    assert_eq!(forks(), 0, "a stranger's");
    judge.node.handle_dispute(notice(&member, &member)).await;
    assert_eq!(forks(), 1, "a member's");
    // And having disputed its operator, the member signs no invoice of its, as no offer.
    let (ok, _, why) = judge
        .node
        .process_cosign_invoice_request(&LedgerRequest {
            action: "cosign_invoice".into(),
            ledger_id: q.id.clone(),
            params: serde_json::json!({
                "payment_hash": "33".repeat(32), "deposit_id": q.deposit, "amount_msat": 5000,
            }),
            event_id: "ab".repeat(32),
            sender: hex::encode(q.op.pk().x_only_public_key().0.serialize()),
            timestamp: now(),
            gift_wrap_sender: None,
            subkey_account: None,
            subkey_attestation: None,
            addressee: None,
        })
        .await;
    assert!(
        !ok && why.as_deref().unwrap_or("").contains("deposed"),
        "{why:?}"
    );
}

/// DEP-06 Phase 3: our preimage waits for a confirmed confiscation, whoever asks for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_asks_our_lottery_preimage_out_of_us() {
    let net = TestNet::new(100).await;
    let mut op = net.node(1).await;
    let c = Chain::open(&op.kp, "bcrt1qopen", RES, RES);
    let id = hex::encode(c.id);
    op.hold(&c);
    std::fs::write(
        op.node
            .data_dir
            .join(format!("lottery_preimage_{}.hex", &id[..16])),
        "44".repeat(20),
    )
    .unwrap();
    op.start().await;
    let stranger = SecretKey::from_slice(&[0x51; 32]).unwrap();
    let r = ask(
        &net,
        &stranger,
        &id,
        "lottery_reveal",
        serde_json::json!({"ledger_id": id, "preimage": "55".repeat(20)}),
        15,
    )
    .await
    .unwrap();
    assert!(r.success);
    assert!(
        !op.node.have_revealed_lottery(&id).await,
        "a stranger's request published our preimage"
    );
    // Theirs is kept for the claim, and junk cannot fill our memory.
    for i in 0..300u32 {
        let params = serde_json::json!({"ledger_id": id, "preimage": format!("{i:040x}")});
        op.node
            .handle_ledger_request(LedgerRequest {
                action: "lottery_reveal".into(),
                ledger_id: id.clone(),
                params,
                event_id: format!("{i:064x}"),
                sender: "51".repeat(32),
                timestamp: now(),
                gift_wrap_sender: None,
                subkey_account: None,
                subkey_attestation: None,
                addressee: None,
            })
            .await;
    }
    assert_eq!(op.node.seen_lottery_reveals.lock().unwrap()[&id].len(), 256);
}

/// Anyone may ask for a resync; not for an unbounded number of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resyncs_are_bounded() {
    let net = TestNet::new(100).await;
    let op = net.node(1).await;
    let c = Chain::open(&op.kp, "bcrt1qopen", RES, RES);
    let id = hex::encode(c.id);
    op.hold(&c);
    let mut served = 0;
    for from in 0..200u64 {
        let (ok, _, _) = op
            .node
            .process_resync_request(&LedgerRequest {
                action: "resync".into(),
                ledger_id: id.clone(),
                params: serde_json::json!({"from_seq": 1000 + from}),
                event_id: format!("{from:064x}"),
                sender: "51".repeat(32),
                timestamp: now(),
                gift_wrap_sender: None,
                subkey_account: None,
                subkey_attestation: None,
                addressee: None,
            })
            .await;
        served += ok as u32;
    }
    assert_eq!(served, 64);
    assert_eq!(op.node.resync_last_broadcast.lock().unwrap().len(), 64);
}

/// The cooperative refund is for reserves that never existed: funded ones refuse, and so does not
/// being able to tell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refund_is_refused_unless_the_reserves_are_seen_empty() {
    let net = TestNet::new(100).await;
    let op = net.node(1).await;
    let addr = |k: &Keypair| {
        bitcoin::Address::p2wpkh(
            &bitcoin::CompressedPublicKey(k.public_key()),
            bitcoin::Network::Regtest,
        )
    };
    net.chain.fund(addr(&kp(5)).script_pubkey(), 1000);
    let judge = |a: String| op.node.reserves_never_funded(&a);
    judge(addr(&kp(6)).to_string()).unwrap();
    assert!(judge(addr(&kp(5)).to_string()).is_err());
    assert!(judge("not an address".into()).is_err());
}

/// Decision 57: an operator asks for one draft and its re-stage (the same update re-dated) and for
/// a draft of another operation at that sequence, then signs what it got. In-process, every member
/// cosigns all three; behind deposits-signer, each cosigns the draft and its re-stage (the same
/// restage digest) and refuses the other operation. Either way the Equivocation the operator can
/// build convicts it alone. (The adversarial review's double cosign, 2026-12-22, made a test.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_stage_is_cosigned_again_and_its_equivocation_convicts_the_operator_alone() {
    use bitcoin::secp256k1::{Message, Secp256k1};
    use deposits_core::fraud::{verify_equivocation, FraudEvidence, FraudProof, FraudProofType};
    use deposits_core::types::CosignEntry;
    use deposits_core::TlvEncode;
    for signers in [false, true] {
        let q = Quorum::with(signers).await;
        let ledger = q.op.ledger(&q.id);
        let tip = q.net.chain.tip();
        let op = |seed| ledger.state.fill_balance_commitments_at(super::super::batch_rules_tests::open(seed), tip);
        let draft = |o, h: u32| {
            let mut c = Chain {
                id: ledger.history[0].ledger_id,
                opener: ledger.operator_key(),
                reserves: String::new(),
                updates: ledger.history.clone(),
            };
            c.push(&q.op.kp, o, h, &[]);
            c.updates.last().unwrap().clone()
        };
        let (mut d1, mut d2, mut d3) = (draft(op(77), tip - 1), draft(op(77), tip), draft(op(78), tip));
        let opx = hex::encode(q.op.kp.x_only_public_key().0.serialize());
        let mut signed = Vec::new();
        for (name, d) in [("d1", &mut d1), ("d2", &mut d2), ("d3", &mut d3)] {
            let params = serde_json::json!({
                "sequence_number": d.sequence_number,
                "cosign_data_hex": hex::encode(d.cosign_data()),
                "content_hash_hex": hex::encode(d.content_hash),
                "message_type": d.message_type,
            });
            for (i, m) in q.ms.iter().enumerate() {
                let request = LedgerRequest {
                    action: "cosign_update".into(),
                    ledger_id: q.id.clone(),
                    params: params.clone(),
                    event_id: format!("{:02x}{}", i, name).repeat(16)[..64].to_string(),
                    sender: opx.clone(),
                    timestamp: now(),
                    gift_wrap_sender: None,
                    subkey_account: None,
                    subkey_attestation: None,
                    addressee: None,
                };
                let (ok, res, why) = m.node.process_cosign_request(&request).await;
                signed.push((name, ok, why));
                if let (true, Some(r)) = (ok, res) {
                    let v: serde_json::Value = serde_json::from_str(&r).unwrap();
                    let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
                    d.cosignatures.push(CosignEntry {
                        cosigner_pubkey: m.kp.public_key(),
                        cosign_signature: h("cosign_signature_hex").try_into().unwrap(),
                        member_ledger_hash: h("member_ledger_hash_hex").try_into().unwrap(),
                    });
                }
            }
            d.operator_signature = Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(d.operator_digest()), &q.op.kp)
                .serialize();
            d.content_hash = d.compute_hash();
        }
        let n = q.ms.len();
        let count = |which| signed.iter().filter(|(w, ok, _)| *w == which && *ok).count();
        assert_eq!((count("d1"), count("d2")), (n, n), "signers={signers}: the draft and its re-stage: {signed:?}");
        assert_eq!(count("d3"), if signers { 0 } else { n }, "signers={signers}: another operation: {signed:?}");
        for other in [&d2, &d3] {
            let proof = FraudProof {
                proof_type: FraudProofType::Equivocation,
                accused: hex::encode(q.op.kp.public_key().serialize()),
                ledger_id: q.id.clone(),
                evidence: FraudEvidence::Equivocation {
                    sequence: d1.sequence_number,
                    update_a_hex: hex::encode(d1.tlv_encode()),
                    update_b_hex: hex::encode(other.tlv_encode()),
                },
            };
            assert_eq!(verify_equivocation(&proof, &ledger.history), Ok(()));
            assert_eq!(proof.accused_keys(), vec![q.op.kp.x_only_public_key().0], "signers={signers}");
        }
    }
}
