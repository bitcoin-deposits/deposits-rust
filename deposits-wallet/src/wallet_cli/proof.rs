//! A payment to a funding offer that its operator never credited, proven (DEP-06, proof type 1): the
//! offer as the operator signed it and a member of the quorum cosigned it, the payment on the chain,
//! and an update the operator signed after its time to credit it had run out. Published under the
//! ledger's tag it reaches every member; each judges it on its own chain, disputes the ledger on it,
//! and records it, so that whoever the ledger goes to owes the payment.

use bitcoin::hashes::Hash;
use deposits_core::fraud::{
    judge_uncredited_onchain, offer_address_script, BlockOracle, ChainOutput, FraudBroadcast,
    FraudEvidence, FraudProof, FraudProofType, Unproven,
};
use deposits_core::SignedLedgerUpdate;
use deposits_nostr::NostrTransportBuilder;
use serde_json::Value;

type Failure = Box<dyn std::error::Error>;

const USAGE: &str = "Usage: deposits-wallet prove-payment (<alias> | --offer <file>) <txid>[:<vout>] \
    (--explorer <url> | --block <hash> --height <n> --sats <n>) [--dry-run] --relay <url>\n\
    --offer: an offer as the web wallet shows it, for a payment to a deposit this wallet does not hold.\n\
    The explorer is an Esplora API, such as https://mempool.space/api. It learns which payment you ask about.";

/// Keep `offer` in a deposit's record, whole: `offer` is the newest, `offers` each one ever given. A
/// payment to an earlier offer is owed as one to the last, and only that offer proves it.
pub fn keep_offer(record: &mut serde_json::Map<String, Value>, offer: &Value) {
    let mut all = offers(&Value::Object(record.clone()));
    if !all.contains(offer) {
        all.push(offer.clone());
    }
    record.insert("offer".into(), offer.clone());
    record.insert("offers".into(), Value::Array(all));
}

/// Every offer a deposit's record holds. A record from before `offers` holds the last one only.
pub fn offers(record: &Value) -> Vec<Value> {
    let mut all = record
        .get("offers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if let Some(last) = record.get("offer").filter(|o| !all.contains(o)) {
        all.push(last.clone());
    }
    all
}

/// A confirmed output that pays an offer, as an explorer or the user says. Each member reads it again
/// from its own chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    /// As an explorer shows it.
    pub txid: String,
    pub vout: u32,
    pub sats: u64,
    pub address: String,
    pub block_hash: String,
    pub height: u32,
}

impl BlockOracle for Payment {
    fn confirms(&self, _block_hash: &[u8; 32]) -> Option<u32> {
        Some(self.height)
    }

    fn output_in_block(&self, _txid: &[u8; 32], _vout: u32, _block: &[u8; 32]) -> ChainOutput {
        match offer_address_script(&self.address) {
            Ok(script) => ChainOutput::Paid {
                height: self.height,
                script,
                sats: self.sats,
            },
            Err(e) => ChainOutput::Unread(e),
        }
    }
}

/// The outputs of a transaction that pay one of `addresses`, from an Esplora `GET /tx/<txid>`.
/// `Err` when it has not confirmed: nothing is owed for it yet.
pub fn payments_in(tx: &Value, addresses: &[String]) -> Result<Vec<Payment>, String> {
    let status = &tx["status"];
    let (Some(true), Some(block), Some(height)) = (
        status["confirmed"].as_bool(),
        status["block_hash"].as_str(),
        status["block_height"]
            .as_u64()
            .and_then(|h| u32::try_from(h).ok()),
    ) else {
        return Err("it has not confirmed: nothing is owed for it yet".into());
    };
    let txid = tx["txid"].as_str().ok_or("the explorer's answer names no txid")?;
    Ok(tx["vout"]
        .as_array()
        .ok_or("the explorer's answer lists no outputs")?
        .iter()
        .enumerate()
        .filter_map(|(i, out)| {
            let address = out["scriptpubkey_address"].as_str()?.to_string();
            addresses.contains(&address).then_some(())?;
            Some(Payment {
                txid: txid.to_string(),
                vout: u32::try_from(i).ok()?,
                sats: out["value"].as_u64()?,
                address,
                block_hash: block.to_string(),
                height,
            })
        })
        .collect())
}

/// The proof that `offer`, to the deposit of `descriptor`, was paid by `paid` and never credited on
/// the ledger whose verified chain `history` is, judged here by the rules each member judges it by,
/// on `paid`'s word. `Err` says why it would count for nothing, or not yet.
pub fn payment_proof(
    ledger_id: &str,
    history: &[SignedLedgerUpdate],
    descriptor: &str,
    offer: &Value,
    paid: &Payment,
) -> Result<FraudProof, String> {
    let text = |k: &str| {
        offer
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let number = |k: &str| offer.get(k).and_then(|v| v.as_u64());
    if text("operator_signature").is_empty() {
        return Err(
            "its operator did not sign this offer, so no member will count a proof of it. Ask the \
             operator to credit the payment; there is nothing to prove it with"
                .into(),
        );
    }
    if text("cosign_signature").is_empty() {
        return Err(
            "no member of the quorum cosigned this offer, so nobody will count a proof of it".into(),
        );
    }
    let accused = text("operator_id");
    // The operator's newest update: what it signed last, the payment still not on the ledger.
    let last = history
        .iter()
        .rfind(|u| hex::encode(u.operator_id.serialize()).eq_ignore_ascii_case(&accused))
        .ok_or("the operator that made this offer signed nothing on this ledger")?;
    // Byte order: a proof names the transaction as the node's own chain does.
    let txid: bitcoin::Txid = paid.txid.parse().map_err(|e| format!("txid: {e}"))?;
    let block: bitcoin::BlockHash = paid
        .block_hash
        .parse()
        .map_err(|e| format!("block hash: {e}"))?;
    let proof = FraudProof {
        proof_type: FraudProofType::UncreditedOnchainPayment,
        accused: accused.clone(),
        ledger_id: ledger_id.to_string(),
        evidence: FraudEvidence::UncreditedOnchain {
            offer_id: text("offer_id"),
            deposit_id: hex::encode(deposits_core::types::compute_deposit_id(descriptor)),
            descriptor: descriptor.to_string(),
            funding_address: text("funding_address"),
            accused_operator_pubkey: accused,
            deadline_block: number("deadline_block")
                .and_then(|d| u32::try_from(d).ok())
                .ok_or("the offer names no deadline")?,
            cosigner_pubkey: text("cosigner_pubkey"),
            cosigner_ledger_hash: text("cosigner_ledger_hash"),
            cosign_signature: text("cosign_signature"),
            txid: hex::encode(txid.to_byte_array()),
            vout: paid.vout,
            amount_sats: paid.sats,
            confirmed_at_block_hash: block.to_byte_array(),
            required_confirmations: 0,
            proof_sequence: last.sequence_number,
            min_sats: number("min_sats"),
            max_sats: number("max_sats"),
            operator_signature: Some(text("operator_signature")),
        },
    };
    match judge_uncredited_onchain(&proof, history, paid) {
        Ok(_) => Ok(proof),
        Err(Unproven::NoVerdict(e)) => Err(format!("it cannot be judged: {e}")),
        Err(Unproven::Invalid(e)) => {
            let terms = deposits_core::fraud::ledger_credit_terms(
                history,
                last.sequence_number,
                &text("funding_address"),
            );
            let due = paid.height.saturating_add(terms);
            // Nothing else wrong with it: the same proof, dated when the credit is overdue.
            if last.block_height < due && e.contains("blocks past funding block") {
                return Err(format!(
                    "too early: the payment confirmed at block {}, and the operator has until block \
                     {due} to credit it. Its newest update is dated block {}. Try again once it has \
                     signed one at block {due} or later",
                    paid.height, last.block_height
                ));
            }
            Err(e)
        }
    }
}

async fn ask_explorer(url: &str, txid: &str) -> Result<Value, Failure> {
    let url = format!("{}/tx/{txid}", url.trim_end_matches('/'));
    let answer = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?
        .get(&url)
        .send()
        .await?;
    if !answer.status().is_success() {
        return Err(format!("{url} answered {}", answer.status()).into());
    }
    Ok(answer.json().await?)
}

pub async fn prove_payment(args: &[String]) -> Result<(), Failure> {
    let (mut named, mut config_args) = (Vec::new(), Vec::new());
    let (mut explorer, mut block, mut height, mut sats, mut dry) = (None, None, None, None, false);
    let mut file = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().cloned().ok_or(format!("{a} needs a value\n{USAGE}"));
        match a.as_str() {
            "--explorer" => explorer = Some(value()?),
            "--block" => block = Some(value()?),
            "--height" => height = Some(value()?.parse::<u32>()?),
            "--sats" => sats = Some(value()?.parse::<u64>()?),
            "--offer" => file = Some(value()?),
            "--dry-run" => dry = true,
            _ if a.starts_with("--") => {
                config_args.push(a.clone());
                config_args.push(value()?);
            }
            _ => named.push(a.clone()),
        }
    }
    let (alias, output) = match (&file, named.as_slice()) {
        (Some(_), [output]) => ("", output),
        (None, [alias, output]) => (alias.as_str(), output),
        _ => return Err(USAGE.into()),
    };
    let (txid, vout) = match output.split_once(':') {
        Some((txid, vout)) => (txid, Some(vout.parse::<u32>()?)),
        None => (output.as_str(), None),
    };
    let txid = txid.parse::<bitcoin::Txid>()?.to_string();
    let config = super::parse_config(&config_args)?;
    if config.relays.is_empty() {
        return Err("No relay specified. Use --relay <url>".into());
    }
    let records: Vec<Value> = match &file {
        // An offer that names its ledger and descriptor itself.
        Some(file) => {
            let mut offer: Value = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            offer["alias"] = "".into();
            offer["offer"] = offer.clone();
            vec![offer]
        }
        None => serde_json::from_str(&std::fs::read_to_string(
            config.data_dir.join("deposits.json"),
        )?)?,
    };
    let record = records
        .iter()
        .find(|d| d["alias"].as_str() == Some(alias))
        .ok_or_else(|| format!("No deposit found with alias '{alias}'"))?;
    let ledger_id = record["ledger_id"].as_str().ok_or("the record names no ledger")?;
    let descriptor = match (record["descriptor"].as_str(), record["deposit_pubkey"].as_str()) {
        (Some(d), _) => d.to_string(),
        (None, Some(key)) => format!("pk({key})"),
        _ => return Err("the record names no descriptor".into()),
    };
    let offers = offers(record);
    let address = |o: &Value| o["funding_address"].as_str().unwrap_or_default().to_string();
    let addresses: Vec<String> = offers.iter().map(address).filter(|a| !a.is_empty()).collect();
    if addresses.is_empty() {
        return Err("this wallet holds no offer for that deposit: it has nothing to prove a payment with".into());
    }
    let paid: Vec<Payment> = match (explorer, block, height, sats, vout) {
        (Some(url), ..) => {
            let tx = ask_explorer(&url, &txid).await?;
            if tx["txid"].as_str() != Some(txid.as_str()) {
                return Err("the explorer answered about another transaction".into());
            }
            payments_in(&tx, &addresses)?
                .into_iter()
                .filter(|p| vout.is_none_or(|v| v == p.vout))
                .collect()
        }
        // Which offer the output paid is not said: the one whose proof holds.
        (None, Some(block), Some(height), Some(sats), Some(vout)) => addresses
            .iter()
            .map(|address| Payment {
                txid: txid.clone(),
                vout,
                sats,
                address: address.clone(),
                block_hash: block.clone(),
                height,
            })
            .collect(),
        _ => return Err(USAGE.into()),
    };
    if paid.is_empty() {
        return Err("that transaction pays none of the offers this wallet holds for the deposit".into());
    }
    let transport = NostrTransportBuilder::new(config.nostr_key()?)
        .relays(config.relays.iter().cloned())
        .build()
        .await?;
    let view = super::ledger_view(&transport, ledger_id).await;
    let history = &view.require("accuse its operator")?.history;
    let (mut proofs, mut why) = (Vec::new(), Vec::new());
    for p in &paid {
        for offer in offers.iter().filter(|o| address(o) == p.address) {
            match payment_proof(ledger_id, history, &descriptor, offer, p) {
                Ok(proof) => proofs.push((p, proof)),
                Err(e) => why.push(format!("{}:{} to {}: {e}", p.txid, p.vout, p.address)),
            }
        }
    }
    if proofs.is_empty() {
        return Err(format!("nothing was sent: {}", why.join("; ")).into());
    }
    for (p, proof) in proofs {
        let broadcast = FraudBroadcast {
            proof,
            embedding: None,
            causal_chain: Vec::new(),
        };
        println!("{} sats paid at block {} and not credited.", p.sats, p.height);
        if dry {
            println!("{}", serde_json::to_string_pretty(&broadcast)?);
            continue;
        }
        let (took, refused) = transport.publish_fraud_proof_confirmed(&broadcast).await?;
        println!("The proof is published on {}.", took.join(", "));
        for (url, e) in refused {
            eprintln!("WARNING: {url} did not take it: {e}");
        }
        println!("Every member of the quorum that reads there checks it on its own chain and disputes");
        println!("the ledger. Nobody has answered yet. Send it again if no dispute follows.");
    }
    Ok(())
}
