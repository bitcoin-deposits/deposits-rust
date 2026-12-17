//! DEP-10 §Offline receive, DEP-06 type 2: what a Lightning proof shows of the operator it accuses.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use deposits_core::fraud::{
    governing_service_response_blocks, FraudBroadcast, FraudEvidence, FraudProof, FraudProofType,
    ProofEmbedding,
};
use deposits_core::messages::LedgerOperation;
use deposits_core::types::DescriptorWitness;

use super::acquisition_tests::kp;
use super::armers::Verdict;
use super::offer_evidence_tests::World;

const PREIMAGE: [u8; 32] = [0x77; 32];
const AMOUNT: u64 = 9_000_000;
/// The payee's and the seated member that lies.
const PAYEE: u8 = 99;

fn hash() -> [u8; 32] {
    sha256::Hash::hash(&PREIMAGE).to_byte_array()
}

fn deposit(seed: u8) -> [u8; 16] {
    deposits_core::compute_deposit_id(&format!("pk({})", kp(seed).public_key()))
}

/// Evidence that the operator never credited the payment of `hash()` by its update `at`, of an
/// invoice `by` cosigned and `signer` signed in the operator's place.
fn proof(w: &World, signer: &Keypair, by: &Keypair, at: u64) -> FraudProof {
    use deposits_core::signature_utils as sigs;
    let ledger_id = hex::encode(w.chain.id);
    let tip = [6; 32];
    let sign = |digest: [u8; 32], by: &Keypair| {
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest), by);
        sig.serialize()
    };
    let terms = sigs::invoice_digest(&ledger_id, &hash(), &deposit(PAYEE), AMOUNT);
    let signature = sign(terms, signer);
    let digest = sigs::invoice_cosign_digest(&terms, &kp(1).public_key(), &signature, &tip);
    FraudProof {
        proof_type: FraudProofType::UncreditedLightningPayment,
        accused: kp(1).public_key().to_string(),
        ledger_id,
        evidence: FraudEvidence::UncreditedLightning {
            invoice: "lnbcrt90u1made".into(),
            payment_hash: hex::encode(hash()),
            deposit_id: deposit(PAYEE),
            amount_msat: AMOUNT,
            cosigner_pubkey: by.public_key().to_string(),
            cosigner_ledger_hash: hex::encode(tip),
            cosign_signature: hex::encode(sign(digest, by)),
            preimage: hex::encode(PREIMAGE),
            proof_sequence: at,
            operator_signature: Some(hex::encode(signature)),
            anchor_txid: None,
            anchor_vout: None,
            anchor_block_hash: None,
            anchor_path: Vec::new(),
        },
    }
}

/// A depositor's dust transfer to itself, whose nonce is the hash it embeds.
fn embed(hash: [u8; 32]) -> LedgerOperation {
    let op = LedgerOperation::TransferLock {
        transfer_nonce: hash,
        source_deposit_id: deposit(PAYEE),
        destination_deposit_id: deposit(PAYEE),
        amount: 1000,
        fee: 0,
        completion_script: format!("sha256({})", hex::encode([1; 32])),
        timeout_height: 900,
        transfer_id: [4; 32],
        nonce: 1,
        expiry: 400,
        witness: DescriptorWitness::new(),
        commitment: None,
    };
    deposits_core::signing::sign_op(op, &kp(PAYEE).secret_key()).unwrap()
}

fn credit(hash: [u8; 32]) -> LedgerOperation {
    LedgerOperation::InvoiceCredit {
        payment_hash: hash,
        deposit_id: deposit(PAYEE),
        amount: AMOUNT,
        invoice_id: "bolt11:lnbcrt90u1".into(),
        sequence_number: 1,
        wallet_authorization: None,
        commitment: None,
    }
}

/// `op` with the balance it leaves, as the ledger's rules have it say.
fn committed(w: &World, op: LedgerOperation, height: u32) -> LedgerOperation {
    super::verified_inbound_tests::state_of(&w.chain.updates)
        .fill_balance_commitments_at(op, height)
}

/// The payee's deposit, opened, with a balance to send dust from.
fn funded(w: &mut World) {
    let all = [w.m.kp, kp(11), kp(12)];
    let all: Vec<&Keypair> = all.iter().collect();
    let mut first = credit([8; 32]);
    if let LedgerOperation::InvoiceCredit { amount, .. } = &mut first {
        *amount = 1_000_000;
    }
    let open = LedgerOperation::DepositOpen {
        deposit_id: deposit(PAYEE),
        descriptor: format!("pk({})", kp(PAYEE).public_key()),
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
    };
    for op in [open, first] {
        let op = committed(w, op, 180);
        w.chain.push(&kp(1), op, 180, &all);
    }
    w.m.hold(&w.chain);
}

async fn receives(w: &World, proof: &FraudProof, embedded_at: u64) -> bool {
    w.m.node
        .handle_fraud_proof(crate::nostr::FraudProofEvent {
            broadcast: FraudBroadcast {
                embedding: Some(ProofEmbedding {
                    ledger_id: proof.ledger_id.clone(),
                    sequence: embedded_at,
                    update_hash: String::new(),
                    field: "transfer_nonce".into(),
                }),
                causal_chain: vec![],
                proof: proof.clone(),
            },
            event_id: "e".repeat(64),
            sender: String::new(),
        })
        .await;
    w.disputing()
}

async fn grounds(w: &World, proof: &FraudProof) -> Verdict {
    let mut fork = w.chain.clone();
    let body = FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof: proof.clone(),
    };
    fork.push(
        &kp(11),
        LedgerOperation::DisputeEnter {
            last_valid_sequence: fork.updates.last().unwrap().sequence_number,
            reason: "uncredited_lightning_payment".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: Some(proof.proof_hash()),
            fraud_proof: Some(serde_json::to_string(&body).unwrap()),
        },
        w.chain.updates.last().unwrap().block_height,
        &[],
    );
    let g = w.m.node.grounds_verdicts(&fork.updates).await;
    g.by_key[&kp(11).public_key()].0.clone()
}

/// A seated member cosigned an invoice its operator never made. Anybody makes a preimage, and a
/// payment between two strangers gives one to both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invoice_the_operator_never_made_convicts_nobody() {
    let mut w = World::new().await;
    funded(&mut w);
    let all = [w.m.kp, kp(11), kp(12)];
    let all: Vec<&Keypair> = all.iter().collect();
    let at = w.chain.updates.last().unwrap().sequence_number;
    // signed in its place by the member itself, or by nobody
    let signed = proof(&w, &kp(11), &kp(11), at);
    let mut unsigned = signed.clone();
    if let FraudEvidence::UncreditedLightning {
        operator_signature, ..
    } = &mut unsigned.evidence
    {
        *operator_signature = None;
    }
    for p in [signed, unsigned] {
        w.chain.push(&kp(1), embed(p.proof_hash()), 180, &all);
        w.m.hold(&w.chain);
        let at = w.chain.updates.last().unwrap().sequence_number;
        assert!(
            !receives(&w, &p, at).await,
            "an honest operator is disputed"
        );
        assert!(matches!(grounds(&w, &p).await, Verdict::Ungrounded));
    }
}

/// Whoever paid an invoice that was credited cites an update from before the credit, and has the hash
/// embedded afterwards: nothing dates the payment before the update it cites.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credited_payment_convicts_nobody_by_an_earlier_update() {
    let mut w = World::new().await;
    funded(&mut w);
    let all = [w.m.kp, kp(11), kp(12)];
    let all: Vec<&Keypair> = all.iter().collect();
    let before = w.chain.updates.last().unwrap().sequence_number;
    w.chain.push(&kp(1), credit(hash()), 181, &all);
    let p = proof(&w, &kp(1), &kp(11), before);
    w.m.hold(&w.chain);
    assert!(matches!(grounds(&w, &p).await, Verdict::Ungrounded));
    w.chain.push(&kp(1), embed(p.proof_hash()), 182, &all);
    let at = w.chain.updates.last().unwrap().sequence_number;
    w.m.hold(&w.chain);
    assert!(
        !receives(&w, &p, at).await,
        "an honest operator is disputed"
    );
    assert!(matches!(grounds(&w, &p).await, Verdict::Ungrounded));
}

/// A paid invoice never credited convicts, once the ledger's terms have passed since the payment was
/// known and no sooner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncredited_invoice_convicts_a_window_after_its_payment_was_known() {
    let mut w = World::new().await;
    funded(&mut w);
    let all = [w.m.kp, kp(11), kp(12)];
    let all: Vec<&Keypair> = all.iter().collect();
    let p = proof(&w, &kp(1), &kp(11), 0);
    w.chain.push(&kp(1), embed(p.proof_hash()), 181, &all);
    let at = w.chain.updates.last().unwrap().sequence_number;
    let terms = governing_service_response_blocks(&w.chain.updates, at);
    let citing = |w: &World| {
        let at = w.chain.updates.last().unwrap().sequence_number;
        proof(w, &kp(1), &kp(11), at)
    };
    w.chain.push(&kp(1), embed([9; 32]), 181 + terms - 1, &all);
    w.m.hold(&w.chain);
    let early = citing(&w);
    assert!(!receives(&w, &early, at).await, "inside the window");
    assert!(matches!(grounds(&w, &early).await, Verdict::Ungrounded));
    w.chain.push(&kp(1), embed([10; 32]), 181 + terms, &all);
    w.m.hold(&w.chain);
    let now = citing(&w);
    assert!(matches!(grounds(&w, &now).await, Verdict::Grounded));
    assert!(receives(&w, &now, at).await, "a theft goes unpunished");
}

/// Option A: who has no balance on the ledger has the hash in no update of it. A Bitcoin transaction
/// holds it instead, for several proofs at once, whoever sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anchored_proof_convicts_without_the_operators_help() {
    use deposits_core::fraud::{anchor_script, anchor_tree};
    use std::sync::atomic::Ordering;
    let mut w = World::new().await;
    funded(&mut w);
    let hash = proof(&w, &kp(1), &kp(11), 0).proof_hash();
    let (root, paths) = anchor_tree(&[[1; 32], hash, [2; 32]]);
    let out = w.net.chain.fund(anchor_script(&root).into(), 0);
    let at = w.chain.updates.last().unwrap().sequence_number;
    let terms = governing_service_response_blocks(&w.chain.updates, at);
    let anchored = |w: &World| {
        let at = w.chain.updates.last().unwrap().sequence_number;
        let mut p = proof(w, &kp(1), &kp(11), at);
        let FraudEvidence::UncreditedLightning {
            anchor_txid,
            anchor_vout,
            anchor_block_hash,
            anchor_path,
            ..
        } = &mut p.evidence
        else {
            unreachable!()
        };
        *anchor_txid = Some(hex::encode(out.txid.to_byte_array()));
        *anchor_vout = Some(out.vout);
        *anchor_block_hash = Some(super::test_net::FakeChain::hash_at(100));
        *anchor_path = paths[1].iter().map(hex::encode).collect();
        assert_eq!(p.proof_hash(), hash);
        p
    };
    assert!(
        100 + terms <= 180,
        "the last update is a window after the anchor"
    );
    let now = anchored(&w);
    let at = w.chain.updates.last().unwrap().sequence_number;
    let bare = proof(&w, &kp(1), &kp(11), at);
    assert!(matches!(grounds(&w, &bare).await, Verdict::Ungrounded));
    w.net.chain.blind.store(true, Ordering::Relaxed);
    assert!(!w.receives(&now).await);
    assert_eq!(w.parked(), 1, "no verdict while the chain is silent");
    w.net.chain.blind.store(false, Ordering::Relaxed);
    assert!(matches!(grounds(&w, &now).await, Verdict::Grounded));
    assert!(w.receives(&now).await, "a theft goes unpunished");
}

/// An Esplora server's answer to `GET /tx/<id>`, out of the fake chain.
async fn esplora(chain: std::sync::Arc<super::test_net::FakeChain>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut asked = [0; 4096];
            let n = s.read(&mut asked).await.unwrap();
            let asked = String::from_utf8_lossy(&asked[..n]).to_string();
            let txid = asked
                .split_whitespace()
                .nth(1)
                .unwrap()
                .strip_prefix("/tx/");
            let all = chain.confirmed();
            let tx = all
                .iter()
                .find(|(tx, _)| Some(tx.compute_txid().to_string().as_str()) == txid);
            let (code, body) = match tx {
                Some((tx, at)) => {
                    let script = |o: &bitcoin::TxOut| serde_json::json!({"scriptpubkey": o.script_pubkey.to_hex_string()});
                    let block =
                        bitcoin::BlockHash::from_byte_array(chain.hash_now(*at)).to_string();
                    let mined = *at <= chain.tip();
                    let status = if mined {
                        serde_json::json!({"confirmed": true, "block_height": at, "block_hash": block})
                    } else {
                        serde_json::json!({"confirmed": false})
                    };
                    let vout: Vec<_> = tx.output.iter().map(script).collect();
                    (
                        "200 OK",
                        serde_json::json!({"vout": vout, "status": status}).to_string(),
                    )
                }
                None => ("404 Not Found", String::new()),
            };
            let answer = format!(
                "HTTP/1.1 {code}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(answer.as_bytes()).await;
        }
    });
    url
}

/// Published, and on the relay: `broadcast_ledger_update` returns before the relay has it.
async fn carried(by: &super::test_net::TestNode, u: &deposits_core::SignedLedgerUpdate) {
    by.node.nostr.broadcast_ledger_update(u).await.unwrap();
    let id = hex::encode(u.ledger_id);
    for _ in 0..100 {
        let there = by
            .node
            .nostr
            .fetch_ledger_updates_at_seq(&id, u.sequence_number)
            .await
            .unwrap();
        if there.iter().any(|x| x.chain_hash() == u.chain_hash()) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the relay does not hold update {}", u.sequence_number);
}

fn script_in(said: &str) -> bitcoin::ScriptBuf {
    let script = said
        .split("script: ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    hex::decode(script).unwrap().into()
}

/// The wallet of who was paid, its invoice kept as `make_invoice` keeps it, and a chain server.
struct Robbed {
    by: super::test_net::TestNode,
    dir: std::path::PathBuf,
    relay: String,
    url: String,
    payment_hash: String,
}

impl Robbed {
    async fn new(w: &World, name: &str) -> Self {
        let by = w.net.node(77).await;
        for u in &w.chain.updates {
            carried(&by, u).await;
        }
        let FraudEvidence::UncreditedLightning {
            invoice,
            payment_hash,
            deposit_id,
            amount_msat,
            cosigner_pubkey,
            cosigner_ledger_hash,
            cosign_signature,
            operator_signature,
            ..
        } = proof(w, &kp(1), &kp(11), 0).evidence
        else {
            unreachable!()
        };
        let dir = std::env::temp_dir().join(format!("wallet-proof-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ledger_id = hex::encode(w.chain.id);
        let deposits = serde_json::json!([{"alias": "a", "ledger_id": ledger_id, "invoices": [{
            "invoice": invoice, "payment_hash": payment_hash, "deposit_id": hex::encode(deposit_id),
            "amount_msat": amount_msat, "cosigner_pubkey": cosigner_pubkey,
            "cosigner_ledger_hash": cosigner_ledger_hash, "cosign_signature": cosign_signature,
            "operator_signature": operator_signature, "operator_pubkey": kp(1).public_key().to_string(),
        }]}]);
        std::fs::write(dir.join("deposits.json"), deposits.to_string()).unwrap();
        let url = esplora(w.net.chain.clone()).await;
        let relay = w.net.relay.clone();
        Robbed {
            by,
            dir,
            relay,
            url,
            payment_hash,
        }
    }

    /// `deposits-wallet invoice_proof <words>`.
    async fn wallet(&self, words: &[&str]) -> Result<String, String> {
        let dir = self.dir.to_str().unwrap();
        let mut args: Vec<String> = words.iter().map(|a| a.to_string()).collect();
        args.extend(
            [
                "--data-dir",
                dir,
                "--relay",
                &self.relay,
                "--network",
                "regtest",
            ]
            .map(String::from),
        );
        // whatever it prints, an error as well, the preimage is not in it
        let said = deposits_wallet::wallet_cli::proof::run(&args)
            .await
            .map_err(|e| e.to_string());
        let text = format!("{said:?}");
        assert!(!text.contains(&hex::encode(PREIMAGE)[..16]), "{text}");
        said
    }

    async fn publish(&self, txid: &str) -> Result<String, String> {
        self.wallet(&["publish", &self.payment_hash, txid, "--esplora", &self.url])
            .await
    }
}

/// Who was robbed has the invoice its wallet kept and the preimage the payer gives it. Two commands and
/// one Bitcoin transaction make the proof, and the members dispute on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wallet_proves_a_payment_never_credited() {
    let mut w = World::new().await;
    funded(&mut w);
    let all = [w.m.kp, kp(11), kp(12)];
    let all: Vec<&Keypair> = all.iter().collect();
    let mut robbed = Robbed::new(&w, "robbed").await;
    let ledger_id = hex::encode(w.chain.id);
    let preimage = hex::encode(PREIMAGE);
    // not one this wallet has an invoice for, and not one at all
    assert!(robbed
        .wallet(&[&"12".repeat(32)])
        .await
        .unwrap_err()
        .contains("no invoice"));
    assert!(robbed
        .wallet(&[&format!("{preimage}0")])
        .await
        .unwrap_err()
        .contains("64 hex digits"));

    let said = robbed.wallet(&[&preimage]).await.unwrap();
    let script = script_in(&said);
    assert!(script.is_op_return() && script.len() == 38);
    let kept = robbed
        .dir
        .join("proofs")
        .join(format!("{}.json", robbed.payment_hash));
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&kept).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "it holds the preimage");
    }

    let height = w.chain.updates.last().unwrap().block_height;
    w.net.mine(height + 5 - w.net.chain.tip(), &[&w.m]);
    let tip = w.net.chain.tip();
    let terms = governing_service_response_blocks(&w.chain.updates, u64::MAX);
    let late = w
        .net
        .chain
        .fund_at(height + 1, script.clone(), 0)
        .txid
        .to_string();
    let other = w
        .net
        .chain
        .fund(bitcoin::ScriptBuf::new(), 5)
        .txid
        .to_string();
    let no_chain = robbed
        .wallet(&["publish", &robbed.payment_hash, &late])
        .await
        .unwrap_err();
    assert!(
        no_chain.contains("cannot see whether the anchor is confirmed"),
        "{no_chain}"
    );
    assert!(robbed
        .publish(&other)
        .await
        .unwrap_err()
        .contains("no output with this proof's anchor"));
    assert!(robbed
        .publish(&"ab".repeat(32))
        .await
        .unwrap_err()
        .contains("404"));
    let unmined = w
        .net
        .chain
        .fund_at(tip + 500, script.clone(), 1)
        .txid
        .to_string();
    assert!(robbed
        .publish(&unmined)
        .await
        .unwrap_err()
        .contains("in no block"));
    // the operator has its time from the anchor's block on
    let early = robbed.publish(&late).await.unwrap_err();
    assert!(
        early.contains(&format!("block {} or later", height + 1 + terms)),
        "{early}"
    );
    let op = committed(&w, credit([9; 32]), height + terms);
    w.chain.push(&kp(1), op, height + terms, &all);
    carried(&robbed.by, w.chain.updates.last().unwrap()).await;
    let a_block_short = robbed.publish(&late).await.unwrap_err();
    assert!(
        a_block_short.contains(&format!("is at block {}", height + terms)),
        "{a_block_short}"
    );
    assert!(w
        .m
        .node
        .nostr
        .fraud_proof_pages(&ledger_id)
        .next()
        .await
        .unwrap()
        .is_none_or(|p| p.is_empty()));

    let op = committed(&w, credit([10; 32]), height + 1 + terms);
    w.chain.push(&kp(1), op, height + 1 + terms, &all);
    carried(&robbed.by, w.chain.updates.last().unwrap()).await;
    w.net.mine(terms + 60, &[&w.m]);
    w.m.hold(&w.chain);
    assert_eq!(
        deposits_core::chain::first_rule_break(&w.chain.updates),
        Ok(None)
    );
    // what was read before is no ledger to accuse by, when the relay does not answer now
    let relay = std::mem::replace(&mut robbed.relay, "ws://127.0.0.1:1".into());
    let silent = robbed.publish(&late).await.unwrap_err();
    assert!(silent.contains("did not finish answering"), "{silent}");
    robbed.relay = relay;
    let said = robbed.publish(&late).await.unwrap();
    assert!(said.contains("Published"), "{said}");
    let page =
        w.m.node
            .nostr
            .fraud_proof_pages(&ledger_id)
            .next()
            .await
            .unwrap()
            .unwrap();
    assert_eq!(page.len(), 1);
    assert!(
        w.receives(&page[0].broadcast.proof).await,
        "the members dispute on it"
    );

    std::fs::remove_dir_all(&robbed.dir).unwrap();
}

/// A payment that is credited, if only after the proof was made, is proven by nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wallet_accuses_nobody_of_a_payment_credited() {
    let mut w = World::new().await;
    funded(&mut w);
    let all = [w.m.kp, kp(11), kp(12)];
    let all: Vec<&Keypair> = all.iter().collect();
    let robbed = Robbed::new(&w, "credited").await;
    let preimage = hex::encode(PREIMAGE);
    let said = robbed.wallet(&[&preimage]).await.unwrap();
    let height = w.chain.updates.last().unwrap().block_height;
    w.net.mine(height + 5 - w.net.chain.tip(), &[&w.m]);
    let late = w
        .net
        .chain
        .fund_at(height + 1, script_in(&said), 0)
        .txid
        .to_string();
    let op = committed(&w, credit(hash()), height + 2);
    w.chain.push(&kp(1), op, height + 2, &all);
    carried(&robbed.by, w.chain.updates.last().unwrap()).await;
    for e in [
        robbed.wallet(&[&preimage]).await.unwrap_err(),
        robbed.publish(&late).await.unwrap_err(),
    ] {
        assert!(e.contains("no proof") && e.contains("did credit"), "{e}");
    }
    std::fs::remove_dir_all(&robbed.dir).unwrap();
}
