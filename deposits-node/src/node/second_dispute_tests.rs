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
        Self::of(v)
    }

    /// A custodian that rotated twice, equivocated and was confiscated.
    fn cycle() -> Self {
        Self::of(
            serde_json::from_str(include_str!(
                "../../../deposits-core/tests/vectors/custodian_cycle.json"
            ))
            .unwrap(),
        )
    }

    /// The updates and the chain `v` records.
    pub(crate) fn of(v: Value) -> Self {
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
    pub(crate) fn then(&self, which: &str) -> Vec<SignedLedgerUpdate> {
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
        self.v["impostor"].as_array().into_iter().flatten().map(update).collect()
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

    pub(crate) fn at(&self, height: u32) -> VectorChain<'_> {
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
pub(crate) struct VectorChain<'a> {
    f: &'a Fixture,
    pub height: u32,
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
    /// Only the blocks of the payments it names are known by their hash.
    fn get_block_height_if_in_best_chain(&self, b: &BlockHash) -> Result<Option<u32>, Error> {
        let b = hex::encode(AsRef::<[u8]>::as_ref(b));
        let mut named = self.f.v["payments"].as_array().into_iter().flatten();
        Ok(named.find(|p| p["block"] == b).map(|p| p["height"].as_u64().unwrap() as u32))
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

/// The confiscations are the ones the rules build, each against the operator whose vault it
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
            let kept = deposits_core::custody::settled(&ups, |a| acquired(look, a));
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
            set.iter().map(|(k, ..)| k.x_only_public_key().0.to_string()).collect();
        got.sort();
        let mut want = strings(&e["armers"]);
        want.sort();
        assert_eq!(got, want, "{which}: armers");
    }
}

/// A custodian that rotated twice and equivocated: a member, judging the proof its disputants carry
/// itself, rebuilds the confiscation of the second rotation's vault, and from all that followed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cheating_custodians_confiscation_is_rebuilt() {
    let f = Fixture::cycle();
    let e = &f.v["dispute"];
    let lid: [u8; 32] =
        hex::decode(f.v["ledger_id"].as_str().unwrap()).unwrap().try_into().unwrap();
    let tx: Transaction =
        bitcoin::consensus::deserialize(&hex::decode(e["confiscation"].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(tx.compute_txid().to_string(), e["landed"]["txid"].as_str().unwrap());
    assert_eq!(tx.input[0].previous_output, f.vault("dispute"));
    let landed = e["landed"]["height"].as_u64().unwrap() as u32;
    let net = super::test_net::TestNet::new(landed).await;
    let judge = net.node(3).await;
    let id = f.v["ledger_id"].as_str().unwrap();
    let mut base = f.chain_to(&f.arms("dispute")[0]);
    base.retain(|u| u.sequence_number <= e["fork_point"].as_u64().unwrap());
    let logs = judge.node.handler.data_dir.join("ledgers");
    std::fs::create_dir_all(&logs).unwrap();
    let held = f.reload(&logs, id, &base);
    let held = std::sync::Arc::new(std::sync::RwLock::new(held));
    judge.node.handler.ledgers.lock().unwrap().insert(id.into(), held);
    let mut short = tx.clone();
    short.output[0].value -= bitcoin::Amount::from_sat(1);
    for (name, ups, tip) in
        [("then", f.then("dispute"), landed), ("later", f.all.clone(), u32::MAX - 1)]
    {
        let scope = super::confiscation_rebuild::before_custody_left(&ups, &tx, Some(landed)).into_owned();
        let grounds = judge.node.grounds_verdicts(&scope).await;
        let rebuild = |t: &Transaction| {
            rebuild_arm_set(&f.at(tip), &lid, &ups, Network::Signet, t, Some(landed), &grounds)
        };
        let mut got: Vec<String> = rebuild(&tx)
            .unwrap_or_else(|why| panic!("{name}: {why}"))
            .iter()
            .map(|(k, ..)| k.x_only_public_key().0.to_string())
            .collect();
        got.sort();
        assert_eq!(got, strings(&e["armers"]), "{name}");
        assert!(rebuild(&short).is_err(), "{name}: a sat short");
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
        acquired(look, &Acquisition { acquire, vault, claim_txid })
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

fn author_vector() -> Value {
    serde_json::from_str(include_str!(
        "../../../deposits-core/tests/vectors/acquire_author.json"
    ))
    .unwrap()
}

/// Whose `DisputeAcquire` a confirmed claim binds (DEP-06 §Phase 4 "An acquire binds once its claim
/// confirms"), against the vector shared with cl-deposits: its claimant's, whatever others declared.
#[test]
fn an_acquire_binds_only_its_claims_own_claimant() {
    use super::acquire_binding::{judge_own_acquire, AcquireVerdict, NamedClaim};
    use bitcoin::hashes::Hash;
    use deposits_core::tapscript_reserves::claim_claimant;
    let v = author_vector();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 34);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let txs: HashMap<Txid, (Transaction, bool)> = c["txs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                let tx: Transaction =
                    bitcoin::consensus::encode::deserialize_hex(t["hex"].as_str().unwrap()).unwrap();
                (tx.compute_txid(), (tx, t["confirmed"].as_bool().unwrap()))
            })
            .collect();
        let vaults: Vec<OutPoint> = c["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                let vout = o["vout"].as_u64().unwrap() as u32;
                OutPoint::new(o["txid"].as_str().unwrap().parse().unwrap(), vout)
            })
            .collect();
        let claim: Txid = c["claim_txid"].as_str().unwrap().parse().unwrap();
        let named = NamedClaim {
            txid: claim.to_byte_array(),
            author: c["author"].as_str().unwrap().parse().unwrap(),
            custodian: c["new_custodian"].as_str().unwrap().parse().unwrap(),
        };
        let (verdict, round) = judge_own_acquire(|t| txs.get(t).cloned(), &vaults, &named);
        assert_eq!(verdict.reason(), c["reason"].as_str().unwrap(), "{name}");
        assert_eq!(round as u64, c["round"].as_u64().unwrap(), "{name}: round");
        assert_eq!(
            verdict == AcquireVerdict::Binds && round as u64 >= c["min_round"].as_u64().unwrap(),
            c["moves_custody"].as_bool().unwrap(),
            "{name}: custody"
        );
        let who = claim_claimant(&txs[&claim].0.input[0].witness);
        assert_eq!(
            who.map(|k| k.to_string()).unwrap_or_default(),
            c["claimant"].as_str().unwrap(),
            "{name}: claimant"
        );
    }
}

/// A claim leaf with any byte changed outside a key or a hash, or cut short, names nobody.
#[test]
fn a_witness_that_is_no_claims_names_nobody() {
    use deposits_core::tapscript_reserves::claim_claimant;
    let v = author_vector();
    let tx: Transaction = bitcoin::consensus::encode::deserialize_hex(
        v["cases"][0]["txs"][1]["hex"].as_str().unwrap(),
    )
    .unwrap();
    let items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(|i| i.to_vec()).collect();
    let claimant = |items: &[Vec<u8>]| claim_claimant(&bitcoin::Witness::from_slice(items));
    assert!(claimant(&items).is_some());
    let with_annex: Vec<Vec<u8>> = items.iter().cloned().chain([vec![0x50, 1]]).collect();
    assert_eq!(claimant(&with_annex), claimant(&items));
    // The commitment the leaf holds for the claimant is its own arm's: one of the preimages the
    // claim revealed hashes to it (what ties a claim to the arm its lottery was built from).
    let (key, commitment) = deposits_core::tapscript_reserves::claim_claimant_commitment(
        &bitcoin::Witness::from_slice(&items),
    )
    .unwrap();
    assert_eq!(Some(key), claimant(&items));
    assert!(items[..items.len() - 2].iter().any(|p| {
        use bitcoin::hashes::{hash160, Hash};
        Some(hash160::Hash::hash(p).to_byte_array()) == commitment
    }));
    let at = items.len() - 2;
    let with_leaf = |leaf: Vec<u8>| {
        let mut changed = items.clone();
        changed[at] = leaf;
        claimant(&changed)
    };
    let mut named = 0;
    for i in 0..items[at].len() {
        let mut leaf = items[at].clone();
        leaf[i] ^= 1;
        named += with_leaf(leaf).is_some() as usize;
        assert_eq!(with_leaf(items[at][..i].to_vec()), None, "cut at {i}");
    }
    // three hashes of 20 bytes and three keys of 32; a changed key may be no point at all
    assert!((60..=60 + 96).contains(&named), "{named}");
}

/// A loser yields, then signs a `DisputeAcquire` naming the winner's claim and builds on it: the
/// deeper branch. A replica that rebuilds the ledger from the relays follows the winner, before and
/// after its rotation, and whoever fetched first.
#[test]
fn a_loser_naming_the_winners_claim_takes_no_replica() {
    use super::acquire_binding::{acquires_in, binds, unbound_acquires_on};
    use super::main_loop::{acquire_moves_custody_away, best_chain_from_genesis};
    let v = author_vector()["ledger"].clone();
    let key = |k: &str| v[k].as_str().unwrap().parse::<PublicKey>().unwrap();
    let (winner, thief) = (key("custodian"), key("thief"));
    let false_updates: Vec<SignedLedgerUpdate> =
        v["false_updates"].as_array().unwrap().iter().map(update).collect();
    let f = Fixture::of(v.clone());
    let chain = f.at(u32::MAX);
    let genesis = f.all[0].operator_id;
    let held = v["at_acquire"].as_u64().unwrap() as usize;
    for n in [held, f.all.len()] {
        let mut ups = f.all[..n].to_vec();
        ups.extend(false_updates.clone());
        // What it was: the branch with an acquire, the deeper.
        let before = best_chain_from_genesis(&ups, &Default::default(), Some(&genesis));
        assert_eq!(before.last().unwrap().operator_id, thief, "the attack, {n} updates");

        let unbound = unbound_acquires_on(&chain, &ups, &Default::default());
        assert_eq!(unbound, [false_updates[0].chain_hash()].into());
        let after = best_chain_from_genesis(&ups, &unbound, Some(&genesis));
        let tip = f.all[..n]
            .iter()
            .filter(|u| u.operator_id == winner)
            .max_by_key(|u| u.sequence_number)
            .unwrap();
        assert_eq!(after.last().unwrap().chain_hash(), tip.chain_hash(), "{n} updates");

        // A replica of the winner's is not moved away from it; one the thief took comes back.
        assert!(!acquire_moves_custody_away(&ups, &winner, None, true, binds));
        assert!(acquire_moves_custody_away(&ups, &thief, None, true, binds));
    }
    // While the chain cannot be read, a replica keeps the custodian it follows and takes no other.
    let mut ups = f.all.clone();
    ups.extend(false_updates.clone());
    let unseen: std::collections::HashSet<[u8; 32]> = ups
        .iter()
        .filter(|u| deposits_core::vault_spend::op_is(&u.message, 55))
        .map(|u| u.chain_hash())
        .collect();
    assert_eq!(unseen.len(), 2);
    let refs = acquires_in(&ups, usize::MAX, None);
    assert_eq!(refs.len(), 2);
    let trusted = unseen
        .iter()
        .copied()
        .filter(|h| *h != false_updates[0].chain_hash())
        .collect();
    let unread = super::acquire_binding::unbound_acquires(&ups, &trusted, |_| false, |_| true);
    assert_eq!(unread, [false_updates[0].chain_hash()].into());
}

/// Two acquires naming one claim are two candidates, whichever a member reads first: the winner's
/// ends the losers' arms, the loser's frees nobody's pledge.
#[test]
fn the_winners_acquire_is_not_hidden_by_a_losers() {
    use super::acquire_binding::{binds_round, note_verdicts};
    use super::dispute::dispute_acquire_candidates;
    let v = author_vector()["ledger"].clone();
    let key = |k: &str| v[k].as_str().unwrap().parse::<PublicKey>().unwrap();
    let (winner, thief) = (key("custodian"), key("thief"));
    let false_updates: Vec<SignedLedgerUpdate> =
        v["false_updates"].as_array().unwrap().iter().map(update).collect();
    let f = Fixture::of(v.clone());
    // the third member, and its own fork
    let other = f
        .all
        .iter()
        .filter(|u| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeArmed { .. })
            )
        })
        .map(|u| u.operator_id)
        .find(|k| *k != winner && *k != thief)
        .unwrap();
    let last = f
        .all
        .iter()
        .filter(|u| u.operator_id == other)
        .max_by_key(|u| u.sequence_number)
        .unwrap();
    let mut mine = f.chain_to(last);
    mine.push(last.clone());
    let (vault, found) =
        dispute_acquire_candidates(&mine, &[&false_updates, &f.all], &other).unwrap();
    let authors: Vec<PublicKey> = found.iter().map(|(c, _)| c.author).collect();
    assert_eq!(authors, [thief, winner]);
    let due: Vec<_> = found.iter().map(|(c, _)| (vault.clone(), *c)).collect();
    note_verdicts(&f.at(u32::MAX), &due);
    assert_eq!(binds_round(&vault, &found[0].0), None, "the thief's");
    assert_eq!(binds_round(&vault, &found[1].0), Some(1), "the winner's");
}

/// A stranger's parity copy of every arm on the relay, as the CLI reads a dispute
/// ([`super::armers::cli_dispute`]) and cuts its armers (`eligible_armers`): what `recovery refund`
/// and the lottery commands build a transaction from. Beside the arms, before them or after, the
/// participants are the disputants under the keys their arms are signed with, each with its one
/// replacement collateral. (Before the read took one update per update the cut already left the
/// copies out, as armers that never entered; they were armers only to `collect_armers`.) With an arm
/// on the relay ONLY under the other form of its signer's key, which is all a member seated under
/// one form and signing under the other is to a reader, the armer is the member as the ledger seats
/// it; read as it came there was no participant at all, and the command stopped.
#[test]
fn a_copy_of_an_arm_is_no_second_armer() {
    let f = Fixture::load();
    let copy = |u: &SignedLedgerUpdate| {
        let mut c = u.clone();
        let mut k = c.operator_id.serialize();
        k[0] ^= 1;
        c.operator_id = bitcoin::secp256k1::PublicKey::from_slice(&k).unwrap();
        assert!(c.verify_authentic().is_ok());
        c
    };
    for which in ["first", "second"] {
        let arms = f.arms(which);
        let chain = f.at(u32::MAX);
        // (key, collateral outpoint) of each participant after the cut, and how many were collected
        let cut = |ups: Vec<SignedLedgerUpdate>| {
            let read = super::armers::cli_dispute(&chain, ups, None).updates;
            let set = super::armers::eligible_armers(&chain, &read, None).unwrap();
            let mut got: Vec<(String, Option<([u8; 32], u32)>)> = (set.participants.iter())
                .map(|a| (a.key.to_string(), a.collateral.as_ref().map(|c| (c.txid, c.vout))))
                .collect();
            got.sort();
            (got, set.excluded.len(), collect_armers(&read).len())
        };
        let (want, excluded, collected) = cut(f.then(which));
        let mut keys: Vec<String> = arms.iter().map(|u| u.operator_id.to_string()).collect();
        keys.sort();
        assert_eq!(want.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(), keys, "{which}");
        assert!(want.iter().all(|(_, c)| c.is_some()), "{which}: each pledged a collateral");
        assert_eq!((excluded, collected), (0, keys.len()), "{which}");

        let mut before: Vec<SignedLedgerUpdate> = arms.iter().map(copy).collect();
        before.extend(f.then(which));
        let mut after = f.then(which);
        after.extend(arms.iter().map(copy));
        let hashes: Vec<[u8; 32]> = arms.iter().map(|u| u.chain_hash()).collect();
        let only: Vec<SignedLedgerUpdate> = (f.then(which).iter())
            .map(|u| if hashes.contains(&u.chain_hash()) { copy(u) } else { u.clone() })
            .collect();
        for (how, ups) in [("copies first", before), ("copies last", after), ("only copies", only)] {
            assert_eq!(cut(ups), (want.clone(), 0, keys.len()), "{which}, {how}");
        }
    }
}
