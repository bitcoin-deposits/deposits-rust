//! A payment by Lightning that the operator never credited (DEP-06 §Uncredited Lightning payments).
//!
//! Whoever paid the invoice hands over the preimage, their receipt. `invoice_proof <preimage>` makes
//! the proof of it out of the invoice kept by `make_invoice`, keeps it, and says what to put in a
//! Bitcoin transaction so that everybody can see when the payment was known. `invoice_proof publish`
//! reads that transaction, and once the operator has had its time since, publishes the proof.
//!
//! The preimage is in the proof, and nowhere else: not in what these print, errors included.

use super::view::LedgerView;
use bitcoin::hashes::{sha256, Hash};
use deposits_core::fraud::{
    self, BlockOracle, ChainOutput, FraudBroadcast, FraudEvidence, FraudProof, FraudProofType,
};
use std::path::{Path, PathBuf};

type Failure = Box<dyn std::error::Error>;

const USAGE: &str =
    "Usage: deposits-wallet invoice_proof <preimage, or - to read it from stdin>\n       \
     deposits-wallet invoice_proof publish <payment_hash> <txid> --esplora <url>";

/// What a chain server says of the anchor: the one output looked for, and the block it is in.
pub struct Anchor {
    txid: [u8; 32],
    vout: u32,
    block: [u8; 32],
    height: u32,
    script: Vec<u8>,
}

impl BlockOracle for Anchor {
    fn confirms(&self, block: &[u8; 32]) -> Option<u32> {
        (*block == self.block).then_some(self.height)
    }
    fn output_in_block(&self, txid: &[u8; 32], vout: u32, block: &[u8; 32]) -> ChainOutput {
        if (txid, vout, block) != (&self.txid, self.vout, &self.block) {
            return ChainOutput::Unread("not the anchor".into());
        }
        ChainOutput::Paid {
            height: self.height,
            script: self.script.clone(),
            sats: 0,
        }
    }
}

struct NoChain;
impl BlockOracle for NoChain {
    fn confirms(&self, _: &[u8; 32]) -> Option<u32> {
        None
    }
}

/// The proof that the payment of `invoice`, a `make_invoice` answer, was not credited, but for what
/// dates the payment. Refuses one no member would take, whatever dates it.
pub fn prepare(
    view: &LedgerView,
    invoice: &serde_json::Value,
    preimage: &[u8; 32],
) -> Result<FraudProof, Failure> {
    let ledger = view.require("accuse its operator")?;
    let text = |k: &str| -> Result<String, Failure> {
        let text = invoice.get(k).and_then(|v| v.as_str());
        Ok(text
            .ok_or_else(|| format!("the kept invoice has no {k}"))?
            .to_string())
    };
    let hash = sha256::Hash::hash(preimage).to_byte_array();
    let deposit_id: [u8; 16] = hex::decode(text("deposit_id")?)?
        .try_into()
        .map_err(|_| "the kept invoice's deposit_id is malformed")?;
    let amount_msat = invoice["amount_msat"]
        .as_u64()
        .ok_or("the kept invoice has no amount_msat")?;
    // Who signed it: the ledger may have changed hands since.
    let terms = deposits_core::signature_utils::invoice_digest(
        &view.ledger_id,
        &hash,
        &deposit_id,
        amount_msat,
    );
    let signature = hex::decode(text("operator_signature")?)?;
    let accused = ledger
        .history
        .iter()
        .rev()
        .map(|u| u.operator_id)
        .find(|k| deposits_core::signature_utils::schnorr_verifies(k, &terms, &signature))
        .ok_or("nobody who operated this ledger signed that invoice")?;
    let at = cited(view, &accused.to_string())?;
    let mut proof = FraudProof {
        proof_type: FraudProofType::UncreditedLightningPayment,
        accused: accused.to_string(),
        ledger_id: view.ledger_id.clone(),
        evidence: FraudEvidence::UncreditedLightning {
            invoice: text("invoice")?,
            payment_hash: hex::encode(hash),
            deposit_id,
            amount_msat,
            cosigner_pubkey: text("cosigner_pubkey")?,
            cosigner_ledger_hash: text("cosigner_ledger_hash")?,
            cosign_signature: text("cosign_signature")?,
            preimage: hex::encode(preimage),
            proof_sequence: at.0,
            operator_signature: Some(hex::encode(signature)),
            anchor_txid: None,
            anchor_vout: None,
            anchor_block_hash: None,
            anchor_path: Vec::new(),
        },
    };
    // With an anchor nobody has read, all that can be missing is the reading of it.
    name_anchor(&mut proof, at.0, &[0; 32], 0, &[0; 32]);
    match fraud::verify_uncredited_lightning(&proof, &ledger.history, &NoChain) {
        Err(e) if fraud::is_no_verdict(&e) => {}
        Err(e) => return Err(format!("no proof: {e}").into()),
        Ok(()) => return Err("no proof: it was judged without its anchor".into()),
    }
    if let FraudEvidence::UncreditedLightning {
        anchor_txid,
        anchor_vout,
        anchor_block_hash,
        ..
    } = &mut proof.evidence
    {
        (*anchor_txid, *anchor_vout, *anchor_block_hash) = (None, None, None);
    }
    Ok(proof)
}

/// The ledger as the relays have it now: the credit may be in what they did not say.
async fn read_now(
    transport: &deposits_nostr::NostrTransport,
    ledger_id: &str,
    data_dir: &Path,
) -> Result<LedgerView, Failure> {
    let view = LedgerView::read(transport, ledger_id, Some(data_dir)).await;
    if view.verified().is_some() && !view.is_current() {
        return Err(
            "the relays did not finish answering: what the operator did lately is not known. Run this again"
                .into(),
        );
    }
    Ok(view)
}

/// Publish `proof`, and see that a relay holds it.
async fn publish(
    transport: &deposits_nostr::NostrTransport,
    proof: &FraudProof,
) -> Result<String, Failure> {
    let broadcast = FraudBroadcast {
        proof: proof.clone(),
        embedding: None,
        causal_chain: Vec::new(),
    };
    let event = transport.broadcast_fraud_proof(&broadcast).await?;
    for _ in 0..10 {
        let newest = transport.fraud_proof_pages(&proof.ledger_id).next().await?;
        if newest.is_some_and(|page| page.iter().any(|p| p.event_id == event)) {
            return Ok(event);
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    Err("no relay we asked holds the proof: it may not be published. Run this again".into())
}

/// The latest update of the accused's on the ledger: its sequence, and its height.
fn cited(view: &LedgerView, accused: &str) -> Result<(u64, u32), Failure> {
    let ledger = view.require("accuse its operator")?;
    let mut newest_first = ledger.history.iter().rev();
    let latest = newest_first.find(|u| u.operator_id.to_string() == accused);
    let latest = latest.ok_or("the accused signed nothing on this ledger")?;
    Ok((latest.sequence_number, latest.block_height))
}

fn name_anchor(proof: &mut FraudProof, at: u64, txid: &[u8; 32], vout: u32, block: &[u8; 32]) {
    if let FraudEvidence::UncreditedLightning {
        proof_sequence,
        anchor_txid,
        anchor_vout,
        anchor_block_hash,
        ..
    } = &mut proof.evidence
    {
        *proof_sequence = at;
        *anchor_txid = Some(hex::encode(txid));
        *anchor_vout = Some(vout);
        *anchor_block_hash = Some(*block);
    }
}

/// `proof` with its `anchor`, citing the accused's latest update, if that proves it now: judged here
/// as every member judges it.
pub fn complete(
    view: &LedgerView,
    mut proof: FraudProof,
    anchor: &Anchor,
) -> Result<FraudProof, Failure> {
    let history = &view.require("accuse its operator")?.history;
    let (at, height) = cited(view, &proof.accused)?;
    let window = fraud::credit_terms(
        fraud::governing_service_response_blocks(history, at),
        fraud::ANCHOR_DEPTH,
    );
    name_anchor(&mut proof, at, &anchor.txid, anchor.vout, &anchor.block);
    let judge =
        |oracle: &dyn BlockOracle| fraud::verify_uncredited_lightning(&proof, history, oracle);
    // Credited since, or no proof for another reason: that is worth saying before any waiting is.
    match judge(&NoChain) {
        Err(e) if !fraud::is_no_verdict(&e) => return Err(format!("no proof: {e}").into()),
        _ if height < anchor.height + window => {
            return Err(format!(
                "not yet: the anchor is in block {}, and the operator has {window} blocks from there. Its latest \
                 update is at block {height}; the proof needs one of block {} or later. Run this again then.",
                anchor.height,
                anchor.height + window
            )
            .into())
        }
        _ => judge(anchor).map_err(|e| format!("no proof: {e}"))?,
    }
    Ok(proof)
}

/// The output of `txid` that is `script`, as the Esplora server at `url` has it.
pub async fn read_anchor(url: &str, txid: &str, script: &[u8]) -> Result<Anchor, Failure> {
    let named: bitcoin::Txid = txid.parse().map_err(|_| "that is no transaction id")?;
    let ask = format!("{}/tx/{named}", url.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let answer = client.get(&ask).send().await?;
    if !answer.status().is_success() {
        return Err(format!("{ask}: {}", answer.status()).into());
    }
    let tx: serde_json::Value = answer.json().await?;
    let outputs = tx["vout"]
        .as_array()
        .ok_or("the chain server's answer lists no outputs")?;
    let script_hex = hex::encode(script);
    let vout = outputs
        .iter()
        .position(|o| o["scriptpubkey"].as_str() == Some(&script_hex))
        .ok_or("that transaction has no output with this proof's anchor")?;
    let status = &tx["status"];
    if status["confirmed"] != true {
        return Err("not yet: that transaction is in no block. Run this again when it is.".into());
    }
    let block: bitcoin::BlockHash = status["block_hash"].as_str().unwrap_or_default().parse()?;
    let height = status["block_height"]
        .as_u64()
        .and_then(|h| h.try_into().ok());
    Ok(Anchor {
        txid: named.to_byte_array(),
        vout: vout as u32,
        block: block.to_byte_array(),
        height: height.ok_or("the chain server names no height")?,
        script: script.to_vec(),
    })
}

fn kept_at(data_dir: &Path, payment_hash: &str) -> PathBuf {
    data_dir.join("proofs").join(format!("{payment_hash}.json"))
}

/// Readable by its owner only: the preimage is in it.
fn keep(path: &Path, proof: &FraudProof) -> Result<(), Failure> {
    use std::io::Write;
    std::fs::create_dir_all(path.parent().expect("in a directory"))?;
    let new = path.with_extension("new");
    let _ = std::fs::remove_file(&new);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(&new)?
        .write_all(serde_json::to_string_pretty(proof)?.as_bytes())?;
    Ok(std::fs::rename(new, path)?)
}

fn anchor_script_of(proof: &FraudProof) -> Vec<u8> {
    fraud::anchor_script(&fraud::anchor_root(&proof.proof_hash(), &[]))
}

pub async fn invoice_proof(args: &[String]) -> Result<(), Failure> {
    println!("{}", run(args).await?);
    Ok(())
}

/// [`invoice_proof`], and what it prints.
pub async fn run(args: &[String]) -> Result<String, Failure> {
    let (mut words, mut config_args, mut esplora) = (Vec::new(), Vec::new(), None);
    let mut args = args.iter();
    while let Some(a) = args.next() {
        if a == "--esplora" {
            esplora = args.next().cloned();
        } else if a.starts_with("--") {
            config_args.push(a.clone());
            config_args.extend(args.next().cloned());
        } else {
            words.push(a.as_str());
        }
    }
    let config = super::parse_config(&config_args)?;
    let relay = config
        .relays
        .first()
        .ok_or("No relay specified. Use --relay <url>")?;
    let transport = || async {
        let builder = deposits_nostr::NostrTransportBuilder::new(config.nostr_key()?);
        Ok::<_, Failure>(builder.relay(relay).build().await?)
    };
    match words[..] {
        ["publish", payment_hash, txid] => {
            let url = esplora.ok_or(
                "this wallet has no Bitcoin node, so it cannot see whether the anchor is confirmed: name \
                 an Esplora server to ask, with --esplora <url>",
            )?;
            if payment_hash.len() != 64 || !payment_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("that is no payment hash".into());
            }
            let path = kept_at(&config.data_dir, &payment_hash.to_lowercase());
            let text = std::fs::read_to_string(&path).map_err(|_| {
                "no proof is kept for that payment hash: `invoice_proof <preimage>` makes it"
            })?;
            // said without what the reader quotes: the preimage is in there
            let proof: FraudProof = serde_json::from_str(&text)
                .map_err(|_| format!("{} is no proof", path.display()))?;
            let anchor = read_anchor(&url, txid, &anchor_script_of(&proof)).await?;
            let transport = transport().await?;
            let view = read_now(&transport, &proof.ledger_id, &config.data_dir).await?;
            let proof = complete(&view, proof, &anchor)?;
            let event = publish(&transport, &proof).await?;
            keep(&path, &proof)?;
            Ok(format!(
                "Published: event {event}. The ledger's quorum members judge it on their own chains; `ledger custody \
                 {}` shows whether they dispute the operator.",
                proof.ledger_id
            ))
        }
        [given] if given != "publish" => {
            let mut given = given.to_string();
            if given == "-" {
                given.clear();
                std::io::stdin().read_line(&mut given)?;
            }
            // none of these says what was given
            let preimage: [u8; 32] = hex::decode(given.trim())
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("a preimage is 64 hex digits")?;
            let hash = hex::encode(sha256::Hash::hash(&preimage).to_byte_array());
            let deposits = std::fs::read_to_string(config.data_dir.join("deposits.json"))?;
            let deposits: Vec<serde_json::Value> = serde_json::from_str(&deposits)?;
            let (ledger_id, invoice) = deposits
                .iter()
                .find_map(|d| {
                    let mut invoices = d["invoices"].as_array()?.iter();
                    let invoice = invoices.find(|i| i["payment_hash"].as_str() == Some(&hash))?;
                    Some((d["ledger_id"].as_str()?, invoice))
                })
                .ok_or("that is the preimage of no invoice this wallet has kept")?;
            let transport = transport().await?;
            let view = read_now(&transport, ledger_id, &config.data_dir).await?;
            let proof = prepare(&view, invoice, &preimage)?;
            let path = kept_at(&config.data_dir, &hash);
            keep(&path, &proof)?;
            let script = anchor_script_of(&proof);
            Ok(format!(
                "The operator has not credited this payment. The proof is kept in {}; it holds the preimage.\n\n\
                 Nothing shows yet when the payment was known. Send, from any Bitcoin wallet, a transaction with \
                 an OP_RETURN output of these 36 bytes:\n\n  data:   {}\n  script: {}\n\n(with bitcoin-cli, as \
                 an output: {{\"data\":\"{}\"}}). It says nothing of the payment to anybody. When it is in a \
                 block:\n\n  deposits-wallet invoice_proof publish {hash} <txid> --esplora <url>",
                path.display(),
                hex::encode(&script[2..]),
                hex::encode(&script),
                hex::encode(&script[2..]),
            ))
        }
        _ => Err(USAGE.into()),
    }
}
