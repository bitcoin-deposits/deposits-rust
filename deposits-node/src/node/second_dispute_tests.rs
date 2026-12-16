//! DEP-06 §Phase 4 "The acquirer's rotation" at the node's layer: a ledger that has changed hands
//! once and is disputed again, against `second_dispute.json` (deposits-core/tests/vectors, built by
//! cl-deposits' nodes and shared byte for byte; deposits-core's `second_dispute_vector` reads the
//! rest of it).

use std::collections::HashMap;
use std::path::Path;

use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{BlockHash, Network, OutPoint, Script, Transaction, Txid};
use deposits_core::custody::Acquisition;
use deposits_core::ledger::Ledger;
use deposits_core::messages::LedgerOperation;
use deposits_core::types::DisputeState;
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use serde_json::Value;

use super::acquire_binding::{acquired, vault_at};
use super::armers::{arm_count, collect_armers, own_dispute};
use super::confiscation_rebuild::{is_authorised_confiscation, rebuild_arm_set};
use super::dispute::{fork_for_dispute, latest_dispute_armed, ForkChoice};
use super::dispute_era::{acquired_in, left_behind};
use crate::chain_backend::{ChainBackend, ConfirmedSpend, UnspentOutput};
use crate::error::Error;
use crate::handler::DepositsHandler;

pub(crate) const LEDGER: &str = "6053abe3057a4024d658c3a187e6f682327d3564203b4cba1ad564019651b51e";

pub(crate) struct Fixture {
    pub v: Value,
    pub all: Vec<SignedLedgerUpdate>,
    txs: Vec<(u32, Transaction)>,
}

fn update(hex_: &Value) -> SignedLedgerUpdate {
    SignedLedgerUpdate::tlv_decode(&hex::decode(hex_.as_str().unwrap()).unwrap()).unwrap()
}

impl Fixture {
    pub(crate) fn load() -> Self {
        let v: Value = serde_json::from_str(include_str!(
            "../../../deposits-core/tests/vectors/second_dispute.json"
        ))
        .unwrap();
        assert_eq!(v["ledger_id"], LEDGER);
        let all = v["updates"].as_array().unwrap().iter().map(update).collect();
        let txs = v["txs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["height"].as_u64().unwrap() as u32,
                    bitcoin::consensus::deserialize(
                        &hex::decode(e["hex"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap(),
                )
            })
            .collect();
        Fixture { v, all, txs }
    }

    pub(crate) fn tx(&self, txid: &Txid) -> &Transaction {
        let mut found = self.txs.iter().map(|(_, t)| t);
        found.find(|t| t.compute_txid() == *txid).unwrap()
    }

    /// The updates that existed when the dispute `which` had armed.
    fn then(&self, which: &str) -> Vec<SignedLedgerUpdate> {
        self.all[..self.v[which]["updates"].as_u64().unwrap() as usize].to_vec()
    }

    fn vault(&self, which: &str) -> OutPoint {
        let vault = &self.v[which]["vault"];
        OutPoint::new(
            vault["txid"].as_str().unwrap().parse().unwrap(),
            vault["vout"].as_u64().unwrap() as u32,
        )
    }

    fn impostor(&self) -> Vec<SignedLedgerUpdate> {
        self.v["impostor"].as_array().unwrap().iter().map(update).collect()
    }

    /// The updates below `tip` by its hash links, oldest first.
    pub(crate) fn chain_to(&self, tip: &SignedLedgerUpdate) -> Vec<SignedLedgerUpdate> {
        let mut out: Vec<SignedLedgerUpdate> = Vec::new();
        let mut want = tip.previous_hash;
        while let Some(u) = self.all.iter().find(|u| u.chain_hash() == want) {
            want = u.previous_hash;
            out.push(u.clone());
            if u.sequence_number == 0 {
                break;
            }
        }
        out.reverse();
        out
    }

    /// `chain` written as the log of `key` and read back, as a restart does.
    pub(crate) fn reload(&self, dir: &Path, key: &str, chain: &[SignedLedgerUpdate]) -> Ledger {
        let path = dir.join(format!("{key}.jsonl"));
        let mut text = String::from("{\"type\":\"Role\",\"role\":\"Partner\"}\n");
        for u in chain {
            let mut row = serde_json::to_value(u).unwrap();
            row["type"] = "Update".into();
            text.push_str(&format!("{row}\n"));
        }
        std::fs::write(&path, text).unwrap();
        DepositsHandler::load_single_ledger_from_jsonl(key, &path).expect("the log loads")
    }

    fn at(&self, height: u32) -> VectorChain<'_> {
        VectorChain { f: self, height }
    }

    /// The last arm of the dispute `which` by each disputant of it.
    fn arms(&self, which: &str) -> Vec<SignedLedgerUpdate> {
        let armers = strings(&self.v[which]["armers"]);
        let mut out: HashMap<String, SignedLedgerUpdate> = HashMap::new();
        for u in self.then(which) {
            let who = u.operator_id.x_only_public_key().0.to_string();
            if armers.contains(&who)
                && u.sequence_number > self.v[which]["fork_point"].as_u64().unwrap()
                && matches!(
                    LedgerOperation::tlv_decode(&u.message),
                    Ok(LedgerOperation::DisputeArmed { .. })
                )
            {
                out.insert(who, u);
            }
        }
        assert_eq!(out.len(), armers.len());
        out.into_values().collect()
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

/// The chain the vector records, with its tip at `height`.
struct VectorChain<'a> {
    f: &'a Fixture,
    height: u32,
}

impl VectorChain<'_> {
    fn confirmed(&self) -> impl Iterator<Item = &(u32, Transaction)> {
        self.f.txs.iter().filter(|(h, _)| *h <= self.height)
    }
    fn spend(&self, o: &OutPoint) -> Option<&(u32, Transaction)> {
        self.confirmed()
            .find(|(_, t)| t.input.iter().any(|i| i.previous_output == *o))
    }
}

impl ChainBackend for VectorChain<'_> {
    fn get_tip_height(&self) -> Result<u32, Error> {
        Ok(self.height)
    }
    fn get_block_hash(&self, _: u32) -> Result<BlockHash, Error> {
        Err(Error::Wallet("no blocks".into()))
    }
    fn get_block_height_if_in_best_chain(&self, _: &BlockHash) -> Result<Option<u32>, Error> {
        Ok(None)
    }
    fn get_tx(&self, t: &Txid) -> Result<Option<Transaction>, Error> {
        Ok(self.confirmed().find(|(_, x)| x.compute_txid() == *t).map(|x| x.1.clone()))
    }
    fn get_tx_block_height(&self, t: &Txid) -> Result<Option<u32>, Error> {
        Ok(self.confirmed().find(|(_, x)| x.compute_txid() == *t).map(|x| x.0))
    }
    fn is_output_unspent(&self, t: &Txid, vout: u32) -> Result<Option<bool>, Error> {
        Ok(Some(self.spend(&OutPoint::new(*t, vout)).is_none()))
    }
    fn find_unspent_output_at(&self, _: &Script) -> Result<Option<UnspentOutput>, Error> {
        Ok(None)
    }
    fn find_spending_tx(
        &self,
        o: &OutPoint,
        _: &Script,
        _: u32,
    ) -> Result<Option<Transaction>, Error> {
        Ok(self.spend(o).map(|x| x.1.clone()))
    }
    fn confirmed_spend(&self, o: &OutPoint, _: &Script, _: u32) -> Result<ConfirmedSpend, Error> {
        Ok(self.spend(o).map_or(ConfirmedSpend::Unspent, |x| ConfirmedSpend::SpentAt(x.0)))
    }
    fn spent_within(
        &self,
        o: &OutPoint,
        _: &Script,
        from: u32,
        to: u32,
    ) -> Result<Option<u32>, Error> {
        Ok(self.spend(o).map(|x| x.0).filter(|h| (from..=to).contains(h)))
    }
    fn broadcast_tx(&self, _: &Transaction) -> Result<Txid, Error> {
        Err(Error::Wallet("no broadcast".into()))
    }
}

/// Both confiscations are the ones the rules build, each against the operator whose vault it
/// spends: judged as it landed, from all the ledger became since, and with an impostor's acquire in
/// the list. One that is a sat short is not.
#[test]
fn each_confiscation_is_judged_against_the_operator_of_its_vault() {
    let f = Fixture::load();
    let lid: [u8; 32] = hex::decode(LEDGER).unwrap().try_into().unwrap();
    for which in ["first", "second"] {
        let e = &f.v[which];
        let tx: Transaction = bitcoin::consensus::deserialize(
            &hex::decode(e["confiscation"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(tx.compute_txid().to_string(), e["landed"]["txid"].as_str().unwrap());
        assert!(strings(&e["confiscation_txids"]).contains(&tx.compute_txid().to_string()));
        let landed = e["landed"]["height"].as_u64().unwrap() as u32;
        let mut short = tx.clone();
        short.output[0].value -= bitcoin::Amount::from_sat(1);

        let with = |mut ups: Vec<SignedLedgerUpdate>| {
            ups.extend(f.impostor());
            let chain = f.at(u32::MAX);
            let look = |t: &Txid| {
                let tx = chain.get_tx(t).unwrap()?;
                Some((tx, true))
            };
            let kept = deposits_core::custody::settled(&ups, |a| acquired(look, &ups, a));
            kept.into_owned()
        };
        for (name, ups, tip) in [
            ("then", f.then(which), landed),
            ("later", f.all.clone(), u32::MAX - 1),
            ("later, with an impostor", with(f.all.clone()), u32::MAX - 1),
        ] {
            let judge = |t: &Transaction| {
                is_authorised_confiscation(&f.at(tip), &lid, &ups, Network::Signet, t, Some(landed))
            };
            assert!(judge(&tx), "{which}, {name}");
            assert!(!judge(&short), "{which}, {name}: a sat short");
        }
        // the arms it was built over are this dispute's
        let grounds = super::armers::GroundsVerdicts::pure(&f.all);
        let set = rebuild_arm_set(
            &f.at(u32::MAX - 1),
            &lid,
            &f.all,
            Network::Signet,
            &tx,
            Some(landed),
            &grounds,
        )
        .unwrap();
        let mut got: Vec<String> =
            set.iter().map(|(k, _)| k.x_only_public_key().0.to_string()).collect();
        got.sort();
        let mut want = strings(&e["armers"]);
        want.sort();
        assert_eq!(got, want, "{which}: armers");
    }
}

/// The arms of the second dispute are its disputants': not the custodian's own of the dispute it
/// won, nor the losers' of that one.
#[test]
fn the_second_disputes_arms_are_its_own() {
    let f = Fixture::load();
    for which in ["first", "second"] {
        let scoped = deposits_core::rotation_order::dispute_scope(&f.then(which));
        let mut got: Vec<String> =
            collect_armers(&scoped).iter().map(|a| a.xonly().to_string()).collect();
        got.sort();
        let mut want = strings(&f.v[which]["armers"]);
        want.sort();
        assert_eq!(got, want, "{which}");
    }
}

/// Both real acquires moved custody; a loser's, naming the winner's claim, did not.
#[test]
fn an_acquire_naming_anothers_claim_moves_nothing() {
    let f = Fixture::load();
    let mut ups = f.all.clone();
    ups.extend(f.impostor());
    let chain = f.at(u32::MAX);
    let look = |t: &Txid| Some((chain.get_tx(t).unwrap()?, true));
    let judge = |acquire: &SignedLedgerUpdate, which: &str| {
        let Ok(LedgerOperation::DisputeAcquire { claim_txid, .. }) =
            LedgerOperation::tlv_decode(&acquire.message)
        else {
            panic!("not an acquire")
        };
        let vault = vec![f.vault(which)];
        acquired(look, &ups, &Acquisition { acquire, vault, claim_txid })
    };
    let winners = strings(&f.v["custodians"]);
    for (i, which) in ["first", "second"].into_iter().enumerate() {
        let real = f
            .all
            .iter()
            .find(|u| {
                u.sequence_number == f.v["acquires"][i].as_u64().unwrap()
                    && hex::encode(u.operator_id.serialize()) == winners[i + 1]
            })
            .unwrap();
        assert!(judge(real, which), "{which}");
    }
    assert!(!judge(&f.impostor()[0], "first"));
}

/// A disputant's fork of the second dispute carries the custodian's whole fork of the first (its
/// arm, its claim) below the fork point. None of that is the disputant's: before it arms it has no
/// arm, and what it disputes is the custodian's vault.
#[test]
fn a_second_disputes_fork_does_not_inherit_the_custodians_arm() {
    let f = Fixture::load();
    for arm in f.arms("second") {
        let me = arm.operator_id;
        let before = f.chain_to(&arm);
        let own = own_dispute(&before, &me);
        assert!(own.iter().all(|u| u.operator_id == me));
        assert!(matches!(
            LedgerOperation::tlv_decode(&own[0].message),
            Ok(LedgerOperation::DisputeEnter { .. })
        ));
        assert_eq!(own[0].sequence_number, f.v["second"]["fork_point"].as_u64().unwrap() + 1);
        assert!(latest_dispute_armed(&before).is_some(), "the custodian's");
        assert!(latest_dispute_armed(own).is_none());
        assert_eq!(arm_count(own), 0);

        assert_eq!(
            vault_at(&before, own[0].sequence_number).unwrap()[0],
            f.vault("second")
        );
    }
    // between the acquire and the custodian's QuorumBegin there is no vault
    let w = &f.v["window"];
    let enter = update(&w["enter"]);
    let acquire = w["acquire"].as_u64().unwrap();
    let below = f.chain_to(&enter);
    assert_eq!(below.last().unwrap().sequence_number, acquire);
    assert_eq!(vault_at(&below, acquire), None);
    assert!(vault_at(&below, acquire - 1).is_some());
}

/// A member that lost the first dispute and never yielded holds an Armed fork of it when the
/// custodian is disputed. That fork is over: it neither stands in for the second dispute's nor
/// hides it, and a base that says custody moved reads the same after a restart.
#[test]
fn a_fork_of_the_first_dispute_does_not_stand_in_for_the_second() {
    let f = Fixture::load();
    let me_key = SecretKey::from_slice(&[1u8; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let wallet = std::sync::Arc::new(crate::wallet::Wallet::new_mock(dir.path().to_path_buf()));
    let signer: std::sync::Arc<dyn deposits_signer_api::Signer> =
        std::sync::Arc::new(deposits_signer_api::LocalSigner::new(me_key));
    let me = signer.pubkey();
    let (handler, _rx) = DepositsHandler::new(signer, wallet, dir.path().to_path_buf(), false);

    let start = f.v["acquires"][0].as_u64().unwrap();
    let second_arm = f.arms("second").remove(0);
    let base_chain: Vec<_> = f
        .chain_to(&second_arm)
        .into_iter()
        .filter(|u| u.operator_id != second_arm.operator_id)
        .collect();
    let base = f.reload(dir.path(), LEDGER, &base_chain);
    assert_eq!(base.state.custody_start(), start);

    let first_arm = f.arms("first").remove(0);
    let key = |which: &str| {
        let lvs = f.v[which]["fork_point"].as_u64().unwrap();
        DepositsHandler::fork_tracking_key(LEDGER, lvs, &me)
    };
    let (k1, k2) = (key("first"), key("second"));
    assert!(left_behind(&k1, start) && !left_behind(&k2, start));
    let fork = |k: &str, arm: &SignedLedgerUpdate, with_arm: bool| {
        let mut chain = f.chain_to(arm);
        if with_arm {
            chain.push(arm.clone());
        }
        f.reload(dir.path(), k, &chain)
    };
    let old = fork(&k1, &first_arm, true);
    assert_eq!(old.state.dispute_state, DisputeState::Armed);
    let new = fork(&k2, &second_arm, false);
    assert_eq!(new.state.dispute_state, DisputeState::Disputed);

    let put = |k: &str, l: Ledger| {
        let l = std::sync::Arc::new(std::sync::RwLock::new(l));
        handler.ledgers.lock().unwrap().insert(k.into(), l);
    };
    put(&k1, old);
    // the first dispute: the fork is the one to find
    assert_eq!(handler.find_our_fork(LEDGER), Some(k1.clone()));
    put(LEDGER, base);
    put(&k2, new);
    // custody has moved: the Armed leftover no longer outranks the entered fork
    assert_eq!(handler.find_our_fork(LEDGER), Some(k2.clone()));

    // and a dispute of the custodian opens its own fork where the leftover is all we hold
    handler.ledgers.lock().unwrap().remove(&k2);
    let kinds = super::dispute::own_fork_kinds(&handler.ledgers.lock().unwrap(), LEDGER, &me);
    assert_eq!(
        fork_for_dispute(&k2, true, &kinds),
        ForkChoice::Create { bypassed: vec![] }
    );
}

/// "We won" is asked of one dispute: the winner of the first did not win the second, and the
/// winner of the second did not win the first.
#[test]
fn a_win_belongs_to_the_dispute_it_ended() {
    let f = Fixture::load();
    let winners: Vec<PublicKey> = strings(&f.v["custodians"])[1..]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let start = f.v["acquires"][0].as_u64().unwrap();
    assert!(acquired_in(&f.then("window"), &winners[0], 0));
    assert!(!acquired_in(&f.all, &winners[0], start));
    assert!(acquired_in(&f.all, &winners[1], start));
    assert!(!acquired_in(&f.then("second"), &winners[1], 0));
}
