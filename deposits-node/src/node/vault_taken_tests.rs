//! A vault taken by `T` of its keys stops the ledger's honest operator and members, and nothing
//! else does: not a move a record authorises, not one whose record comes late, not a spend that
//! has yet to confirm. cl-deposits' gate is `inspect/robbed-ledger-test.lisp`.

use super::acquisition_tests::{kp, standbys};
use super::batch_rules_tests::open;
use super::named_dispute_tests::state;
use super::test_net::{Chain, FakeChain, TestNet, TestNode};
use super::vault_taken::VAULT_TAKEN;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut};
use deposits_core::messages::LedgerOperation;

const H: u32 = 100;
const SATS: u64 = 50_000;

/// A ledger whose operator is a node, and the three members of its vault too, each with a ledger
/// of its own. `T` is three of five: a member and the two standbys, who run no node, can take it.
struct World {
    net: TestNet,
    op: TestNode,
    m: Vec<TestNode>,
    good: Chain,
    id: String,
    own: Vec<String>,
}

async fn world() -> World {
    let net = TestNet::new(H).await;
    let mut op = net.node(70).await;
    let name = "bcrt1qtaken";
    let (res, col) = (20_000_000, 30_000_000);
    let id = hex::encode(Chain::open(&op.kp, name, res, col).id);
    let (mut m, mut seats) = (Vec::new(), Vec::new());
    for seed in [31u8, 32, 33] {
        let node = net.node(seed).await;
        let mut own = Chain::open(&node.kp, &format!("bcrt1qown{seed}"), 0, 0);
        let joined = LedgerOperation::QuorumJoin {
            operator_id: op.pk(),
            ledger_id: id.clone(),
            membership_expires: 90_000,
        };
        own.push(&node.kp, joined, 20, &[]);
        node.hold(&own);
        seats.push((node.kp, hex::encode(own.id)));
        m.push(node);
    }
    let c = super::vault_recorder_tests::vault_of_successors(&net, &op.kp, name, &seats, col);
    let good = super::vault_recorder_tests::on(&c, &op.kp, 1, H, &[&seats[0].0, &seats[1].0]);
    for node in m.iter_mut().chain([&mut op]) {
        node.hold(&good);
        node.start().await;
        node.node.stale_joined_ledgers.lock().unwrap().clear();
    }
    let own = seats.into_iter().map(|(_, l)| l).collect();
    World { net, op, m, good, id, own }
}

impl World {
    fn nodes(&self) -> Vec<&TestNode> {
        self.m.iter().chain([&self.op]).collect()
    }

    /// The vault of `good`, spent to nobody of the ledger's by `signers`.
    fn spend(&self, anchor: Option<[u8; 32]>, signers: &[Keypair]) -> Transaction {
        let seq = (self.good.updates.iter().zip(self.good.ops()))
            .find(|(_, op)| matches!(op, LedgerOperation::QuorumBegin { .. }))
            .map(|(u, _)| u.sequence_number)
            .unwrap();
        let made = deposits_core::vault_spend::spent_vault(&self.good.updates, seq).unwrap();
        let (vault, _) = super::carried::current_vault(&self.good.updates).unwrap();
        let prevout = self.net.chain.output(vault);
        assert_eq!(prevout.value.to_sat(), SATS);
        let pay = |seed: u8| ScriptBuf::new_p2tr(&Secp256k1::new(), kp(seed).x_only_public_key().0, None);
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: vault, ..Default::default() }],
            output: vec![TxOut { value: Amount::from_sat(SATS - 1_000), script_pubkey: pay(66) }],
        };
        if let Some(h) = anchor {
            tx.output.push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return(h) });
        }
        let msg = Message::from_digest(made.vault.sighash(&tx, 0, &[prevout]).unwrap());
        let signatures: Vec<Option<[u8; 64]>> = (made.keys().iter())
            .map(|k| {
                let by = signers.iter().find(|s| s.x_only_public_key().0 == *k)?;
                Some(Secp256k1::new().sign_schnorr_no_aux_rand(&msg, by).serialize())
            })
            .collect();
        assert_eq!(signatures.iter().flatten().count(), made.threshold());
        tx.input[0].witness = made.vault.witness(&signatures);
        tx
    }

    /// [`Self::spend`] by the third member and the standbys.
    fn theft(&self, anchor: Option<[u8; 32]>) -> Transaction {
        let mut thieves = vec![self.m[2].kp];
        thieves.extend(standbys(3).into_iter().map(|(k, _)| k));
        self.spend(anchor, &thieves)
    }

    /// Every node's pass; who holds the vault taken after it, by place (the operator last).
    async fn look(&self) -> Vec<bool> {
        let mut out = Vec::new();
        for n in self.nodes() {
            n.node.watch_vaults_taken().await;
            out.push(n.node.vault_taken_refusal(&self.id, None).is_some());
        }
        out
    }

    /// The operator records an ordinary update now.
    async fn serve(&self, seed: u8) -> Result<String, String> {
        let op = self.op.ledger(&self.id).state.fill_balance_commitments_at(open(seed), self.net.chain.tip());
        self.op.node.commit_operation(&self.id, op).await.map_err(|e| e.to_string())
    }

    /// What `m` says to `op` asked of it as the next update.
    async fn asked(&self, m: &TestNode, op: LedgerOperation) -> Option<String> {
        let at = self.net.chain.tip();
        let mut c = self.good.clone();
        c.updates = m.node.whole_replica(&self.id).await;
        let op = state(&c).fill_balance_commitments_at(op, at);
        c.push(&self.op.kp, op, at, &[]);
        let u = c.updates.last().unwrap();
        let params = serde_json::json!({
            "sequence_number": u.sequence_number,
            "cosign_data_hex": hex::encode(u.cosign_data()),
            "content_hash_hex": hex::encode(u.content_hash),
            "message_type": u.message_type,
        });
        let mut req = super::verified_inbound_tests::request("cosign_update", &c, params);
        req.sender = self.op.pk().x_only_public_key().0.to_string();
        let (ok, _, why) = m.node.process_cosign_request(&req).await;
        assert_eq!(ok, why.is_none(), "{why:?}");
        why
    }
}

fn says_taken(why: &str) -> bool {
    why.contains(VAULT_TAKEN)
}

/// A challenge to some spend, as a judge records it on its own ledger.
fn challenge() -> LedgerOperation {
    LedgerOperation::QuorumChallenge {
        challenged_ledger_id: [0x5a; 32],
        challenged_txid: [8; 32],
        challenged_anchor: [7; 32],
    }
}

/// `T` colluding keys take the vault, with no anchor. Before the spend is as deep as a judge asks,
/// nothing changes. Then the operator records no ordinary update and its clients hear why; the two
/// honest members cosign none, and say why, also to an operator that has not seen it; a challenge
/// is still recorded on the robbed ledger by its operator and on a member's own, and a proof of the
/// theft still convicts. A restart knows it before its first look. A reorganisation that undoes the
/// spend ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_taken_vault_gets_no_ordinary_update() {
    let mut w = world().await;
    assert_eq!(w.look().await, [false; 4]);
    w.serve(2).await.expect("the ledger is in service");

    let tx = w.theft(None);
    let txid = tx.compute_txid();
    w.net.chain.accept(tx.clone());
    assert_eq!(w.look().await, [false; 4], "a spend in the mempool is none");
    w.net.mine(1, &w.nodes());
    let at = w.net.chain.tip();
    for deep in 0..3 {
        assert_eq!(w.look().await, [false; 4], "{deep} blocks below the tip");
        w.net.mine(1, &w.nodes());
    }
    w.serve(3).await.expect("nobody has looked at this tip");

    // the members look first: the operator hears it from them
    for m in &w.m {
        m.node.watch_vaults_taken().await;
    }
    let tip = w.op.ledger(&w.id).state.chain_tip_hash;
    w.serve(4).await.expect_err("no member but a thief signs");
    for m in &w.m[..2] {
        let why = w.asked(m, open(4)).await.expect("refused");
        assert!(why.starts_with(VAULT_TAKEN), "{why}");
        assert!(why.contains(&txid.to_string()) && why.contains(&format!("block {at}")), "{why}");
        assert!(super::inbound::cosign_refusal_is_sent(Some(&why)));
    }
    for action in ["cosign_offer", "cosign_invoice"] {
        let req = super::verified_inbound_tests::request(action, &w.good, serde_json::json!({}));
        let (ok, _, why) = match action {
            "cosign_offer" => w.m[0].node.process_cosign_offer_request(&req).await,
            _ => w.m[0].node.process_cosign_invoice_request(&req).await,
        };
        assert!(!ok && says_taken(&why.unwrap()), "{action}");
    }

    // a thief's own node knows its signature, and is no judge of the spend
    assert_eq!(w.look().await, [true, true, false, true]);
    let why = w.serve(4).await.expect_err("the operator stops");
    assert!(says_taken(&why), "{why}");
    assert_eq!(w.op.ledger(&w.id).state.chain_tip_hash, tip);
    for (action, params) in [
        ("make_offer", serde_json::json!({"deposit_id": "00", "amount": 1000})),
        ("make_invoice", serde_json::json!({})),
        ("deposit_open", serde_json::json!({})),
    ] {
        let r = super::test_net::ask(&w.net, &kp(99).secret_key(), &w.id, action, params, 20).await;
        let why = r.expect("answered").error.expect("refused");
        assert!(says_taken(&why), "{action}: {why}");
    }

    // what the protocol asks after such a spend
    w.op.node.commit_operation(&w.id, challenge()).await.expect("the operator challenges there");
    w.m[0].node.commit_operation(&w.own[0], challenge()).await.expect("a member, on its own");
    let prevout = w.net.chain.output(tx.input[0].previous_output);
    let prevouts = vec![format!("{}:{}", SATS, hex::encode(prevout.script_pubkey.as_bytes()))];
    let seq = (w.good.ops().iter()).position(|o| matches!(o, LedgerOperation::QuorumBegin { .. }));
    let proof = deposits_core::fraud::FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof: deposits_core::fraud::FraudProof {
            proof_type: deposits_core::fraud::FraudProofType::UnauthorizedVaultSpend,
            accused: w.m[2].pk().to_string(),
            ledger_id: w.own[2].clone(),
            evidence: deposits_core::fraud::FraudEvidence::UnauthorizedVaultSpend {
                spent_ledger_id: w.id.clone(),
                governing_quorumbegin_seq: seq.unwrap() as u64,
                spend_tx_hex: bitcoin::consensus::encode::serialize_hex(&tx),
                spend_block_hash: FakeChain::hash_at(at),
                prevouts,
                challenge_update: None,
                lapse_block_hash: None,
            },
        },
    };
    w.m[0].node.verify_fraud_grounds(&proof, u64::MAX).await.expect("the theft is proven");

    // both restarted
    let dir = w.op.node.data_dir.clone();
    assert!(dir.join("vault_taken.json").exists());
    let gone = (w.op, w.m.remove(0));
    drop(gone);
    w.op = w.net.node(70).await;
    w.m.insert(0, w.net.node(31).await);
    for n in [&w.op, &w.m[0]] {
        let why = n.node.vault_taken_refusal(&w.id, None).expect("known from the start");
        assert!(why.contains(&txid.to_string()));
    }
    w.op.start().await;
    w.m[0].start().await;
    for n in [&w.op, &w.m[0]] {
        n.node.wallet.fetch_block_info().unwrap();
        n.node.stale_joined_ledgers.lock().unwrap().clear();
    }
    assert_eq!(w.look().await, [true, true, false, true]);

    w.net.chain.reorg(at, None);
    w.net.chain.forget(txid);
    w.net.mine(1, &w.nodes());
    assert_eq!(w.look().await, [false; 4], "the spend left the chain");
    let mut served = w.serve(5).await;
    for _ in 0..200 {
        // a restarted operator signs once it has read its ledger back
        if !served.as_ref().is_err_and(|e| e.contains("ask again shortly")) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        served = w.serve(5).await;
    }
    served.expect("the ledger is in service again");
}

/// The same by a spend that names a place on the ledger's chain, or any at all, where no record
/// follows; on a chain backend that scans no blocks; and with a relay that does not finish an
/// answer, which is no verdict either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anchor_no_record_follows_is_no_answer() {
    for (anchored, scans) in [(true, true), (true, false), (false, false)] {
        let w = world().await;
        w.net.chain.no_scans.store(!scans, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(w.look().await, [false; 4]);
        let tx = w.theft(Some(if anchored { w.good.tip() } else { [9; 32] }));
        w.net.chain.accept(tx);
        w.net.mine(4, &w.nodes());
        let silent = |on| super::test_net::mute(&w.net.relay, on);
        if !scans && anchored {
            silent(true);
            w.op.node.watch_vaults_taken().await;
            assert!(w.op.node.vault_taken_refusal(&w.id, None).is_none(), "an answer may be there");
            silent(false);
        }
        assert_eq!(w.look().await, [true, true, false, true], "anchored {anchored}, scans {scans}");
        if !scans && anchored {
            silent(true);
            w.op.node.watch_vaults_taken().await;
            assert!(w.op.node.vault_taken_refusal(&w.id, None).is_some(), "the last verdict stands");
        }
    }
}

/// A removal's move and a rotation's (with a splice-in, by an operator the succession seated) are
/// spends of a vault too. Their records answer for them: on a node that holds them, on one that has
/// seen the spend and not the record, whose relay has it, and, once it comes, on one that could find
/// it nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_of_the_ledgers_is_no_theft() {
    use super::vault_rotation_tests as rot;
    let w = rot::world().await;
    let taken = |n: &TestNode| n.node.vault_taken_refusal(&w.id, None).is_some();
    for n in w.nodes() {
        n.node.watch_vaults_taken().await;
    }
    let winner = w.seated().await;
    w.net.mine(4, &w.nodes());
    for n in w.nodes() {
        n.node.watch_vaults_taken().await;
        assert!(!taken(n), "the removal's move");
    }
    rot::rotate_first(&w, winner, None).await;
    let whole = winner.node.whole_replica(&w.id).await;
    let record = whole.last().unwrap().clone();
    w.net.mine(4, &w.nodes());

    // a key that signed neither its record's move nor anything since, with the record yet to come
    let history = &whole[..whole.len() - 1];
    let seq = super::one_vault::latest_vault_record(history).unwrap().0.sequence_number;
    let vault = deposits_core::vault_spend::spent_vault(history, seq).unwrap();
    let made = OutPoint::new(bitcoin::hashes::Hash::from_byte_array(vault.rungs[0]), vault.vout);
    let spend = w.net.chain.spender(made).expect("the rotation's move");
    let prevouts: Vec<String> = (spend.input.iter())
        .map(|i| w.net.chain.output(i.previous_output))
        .map(|o| format!("{}:{}", o.value.to_sat(), hex::encode(o.script_pubkey.as_bytes())))
        .collect();
    let late = (w.keys.iter())
        .find(|n| !super::inbound::own_signature_on(&n.pk(), &spend, &prevouts, &vault))
        .expect("two keys of the five signed nothing");
    let chain = |updates: &[deposits_core::SignedLedgerUpdate]| Chain {
        id: w.good.id,
        opener: w.good.opener,
        reserves: w.good.reserves.clone(),
        updates: updates.to_vec(),
    };
    late.hold(&chain(history));
    late.node.watch_vaults_taken().await;
    assert!(!taken(late), "the relay has the record");
    super::test_net::lose(&w.net.relay, |e| [9100, 9112].contains(&e.kind.as_u16()));
    late.node.watch_vaults_taken().await;
    assert!(taken(late), "a spend whose record is nowhere");
    late.hold(&chain(&whole));
    late.node.watch_vaults_taken().await;
    assert!(!taken(late), "and here it is: seq {}", record.sequence_number);

    for n in w.nodes() {
        n.node.watch_vaults_taken().await;
        assert!(!taken(n), "the rotation's move");
    }
    // and it is the vault this move made that is watched now
    let op = winner.ledger(&w.id).state.fill_balance_commitments_at(open(9), w.net.chain.tip());
    winner.node.commit_operation(&w.id, op).await.expect("the ledger is in service");
}
