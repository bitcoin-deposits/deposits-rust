//! DEP-03 "Conflicting arms" (`confirmed-vault-v10`) over whole nodes (test_net.rs): an armer that shows
//! each voter another arm, or releases them one per attempt, stalls a confiscation for good
//! under `yield-evidence-v9` and for one attempt under `confirmed-vault-v10`. Mirrors cl-deposits'
//! `inspect/sibling-node-test.lisp`.

use super::acquisition_tests::{kp, with_vault_under};
use super::test_net::{spawn_relay, Chain, FakeChain, TestNet, TestNode};
use super::*;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Keypair;
use bitcoin::{OutPoint, ScriptBuf, Txid};
use deposits_core::messages::{LedgerOperation, ReplacementCollateral};
use deposits_core::SignedLedgerUpdate;

const V9: &str = "yield-evidence-v9";
const V10: &str = "confirmed-vault-v10";
const EXPIRY: u32 = 1990;
const PLEDGE: u64 = 60_000_000;

/// Operator `kp(1)`'s lapsed ledger, its members B, C, E and F running nodes and D a key alone.
/// The vault takes four members' signatures: all of the honest ones once D gives none.
struct Dispute {
    net: TestNet,
    id: String,
    vault: OutPoint,
    chain: Chain,
    honest: Vec<TestNode>,
    /// Each honest member's relay that only it reads.
    own_relay: Vec<String>,
    d: Keypair,
    /// D's fork through its `DisputeEnter`.
    fork: Chain,
    coin: OutPoint,
}

/// Arms D holds back, the next one last, and the voters it releases them to, in turn.
#[derive(Default)]
struct Held {
    arms: Vec<SignedLedgerUpdate>,
    to: Vec<usize>,
}

impl Dispute {
    async fn new(ruleset: &str) -> Dispute {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let net = TestNet::new(2000).await;
        let d = kp(44);
        let (mut honest, mut own_relay) = (Vec::new(), Vec::new());
        for seed in [22u8, 33, 66, 77] {
            let relay = spawn_relay().await;
            honest.push(net.node_reading(seed, Some(relay.clone())).await);
            own_relay.push(relay);
        }
        let own = |k: &Keypair| Chain::open(k, "bcrt1qown", 0, 0);
        let mut quorum: Vec<(Keypair, String)> = honest
            .iter()
            .map(|t| (t.kp, hex::encode(own(&t.kp).id)))
            .collect();
        quorum.push((d, hex::encode(own(&d).id)));
        let chain = with_vault_under(
            ruleset,
            &net,
            &kp(1),
            // A ledger of its own for each test: some of what a node remembers is the process's.
            &format!(
                "bcrt1qopen{}",
                N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ),
            &quorum,
            EXPIRY,
            15_600_000,
            23_400_000,
        );
        let Some(LedgerOperation::QuorumBegin {
            new_outpoint_txid, ..
        }) = chain.ops().pop()
        else {
            panic!("no QuorumBegin")
        };
        let vault = OutPoint::new(Txid::from_byte_array(new_outpoint_txid), 0);
        for t in &mut honest {
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let key = t.pk().x_only_public_key().0;
            net.chain.fund(t.script(), PLEDGE);
            net.chain
                .fund(ScriptBuf::new_p2tr(&secp, key, None), PLEDGE);
            t.hold(&own(&t.kp));
            t.hold(&chain);
            t.start().await;
            t.node.nostr.add_interested_ledger(hex::encode(chain.id));
        }
        for u in &chain.updates {
            let said = honest[0].node.nostr.broadcast_ledger_update(u).await;
            said.unwrap();
        }
        let mut fork = chain.clone();
        fork.push(
            &d,
            LedgerOperation::DisputeEnter {
                last_valid_sequence: chain.updates.len() as u64 - 1,
                reason: "quorum_expired".into(),
                anchor_block_hash: Some(FakeChain::hash_at(2000)),
                anchor_block_height: Some(2000),
                fraud_proof_hash: None,
                fraud_proof: None,
            },
            2000,
            &[],
        );
        let coin = net.chain.fund(
            ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(d.public_key()).wpubkey_hash()),
            PLEDGE,
        );
        let s = Dispute {
            id: hex::encode(chain.id),
            net,
            vault,
            chain,
            honest,
            own_relay,
            d,
            fork,
            coin,
        };
        let enter = s.fork.updates.last().unwrap().clone();
        s.publish(&enter, &[0, 1, 2, 3]).await;
        let lvs = s.chain.updates.len() as u64 - 1;
        for t in &s.honest {
            let anchor = Some((FakeChain::hash_at(2000), 2000));
            t.node
                .auto_arm_for_dispute_with_anchor(&s.id, lvs, anchor)
                .await
                .unwrap();
        }
        s
    }

    /// D publishes `u` over relays only the honest members `to` read.
    async fn publish(&self, u: &SignedLedgerUpdate, to: &[usize]) {
        let relays = to.iter().map(|&i| self.own_relay[i].clone()).collect();
        let t = crate::nostr::NostrTransport::new(self.d.secret_key(), relays)
            .await
            .unwrap();
        t.broadcast_ledger_update(u).await.unwrap();
        for &i in to {
            let node = &self.honest[i].node;
            for tries in 0.. {
                let got = node.fetch_all_ledger_updates_paginated(&self.id).await;
                if got.iter().any(|g| g.chain_hash() == u.chain_hash()) {
                    break;
                }
                assert!(tries < 100, "relay {i} never had it");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
    }

    /// `n` arms of D's at one sequence, every one with its own secret, the highest operator digest
    /// first. The first pledges its coin and then every other one, the rest no coin, so whichever
    /// counts, the next changes the cut.
    fn arms(&self, n: usize) -> Vec<SignedLedgerUpdate> {
        let mut out: Vec<SignedLedgerUpdate> = (0..8 * n as u8)
            .map(|i| {
                let mut c = self.fork.clone();
                c.push(
                    &self.d,
                    LedgerOperation::DisputeArmed {
                        armed_block: 2000,
                        commitment_hash: [i + 1; 20],
                        target_reserves: "bcrt1qd".into(),
                        replacement_collateral: Some(ReplacementCollateral {
                            txid: *self.coin.txid.as_ref(),
                            vout: if i % 2 == 0 { self.coin.vout } else { 7 },
                            amount: PLEDGE,
                        }),
                        rearm_round: None,
                    },
                    2000,
                    &[],
                );
                c.updates.pop().unwrap()
            })
            .collect();
        out.sort_by_key(|u| std::cmp::Reverse(u.operator_digest()));
        let pledges = |u: &SignedLedgerUpdate| match &test_net::ops(std::slice::from_ref(u))[0] {
            LedgerOperation::DisputeArmed {
                replacement_collateral: Some(rc),
                ..
            } => rc.vout == self.coin.vout,
            _ => unreachable!(),
        };
        let mut good = false;
        out.retain(|u| {
            let next = pledges(u) != good;
            good ^= next;
            next
        });
        assert!(out.len() >= n, "enough alternate");
        out.truncate(n);
        out
    }

    fn taken(&self) -> Option<bitcoin::Transaction> {
        self.net.chain.spender(self.vault)
    }

    /// The honest members propose and vote once a block, until the vault is taken: the attempts it
    /// took. Before each, D releases one more of the arms it holds back.
    async fn attempts(&self, max: usize, mut held: Held) -> Option<usize> {
        for attempt in 1..=max {
            if let Some(u) = held.arms.pop() {
                self.publish(&u, &[held.to[attempt % held.to.len()]]).await;
            }
            let all: Vec<&TestNode> = self.honest.iter().collect();
            self.net.mine(1, &all);
            for t in &self.honest {
                t.node.initiate_confiscations().await;
            }
            // Until it lands or every voter has answered every request.
            for tries in 0.. {
                let answered = self.answered().await;
                for t in &self.honest {
                    t.node.collect_confiscation_signatures().await;
                }
                if self.taken().is_some() {
                    return Some(attempt);
                }
                if answered {
                    break;
                }
                assert!(tries < 300, "voters never answered");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            // What is still pending times out, and each pays what it owes.
            let long_ago = std::time::Instant::now() - std::time::Duration::from_secs(121);
            for t in &self.honest {
                for p in t.node.pending_confiscations.lock().unwrap().values_mut() {
                    p.created_at = long_ago;
                }
                t.node.collect_confiscation_signatures().await;
                t.node.publish_siblings().await;
            }
        }
        None
    }

    /// Every request still pending has an answer, yes or no, from each of the other three.
    async fn answered(&self) -> bool {
        use nostr_sdk::{Filter, Kind, TagKind};
        let kind = Kind::Custom(crate::nostr::KIND_LEDGER_RESPONSE);
        let wait = Some(std::time::Duration::from_secs(5));
        let client = self.honest[0].node.nostr.client();
        let got = client.fetch_events(vec![Filter::new().kind(kind)], wait);
        let got = got.await.unwrap();
        let answers = |id: &str| {
            got.iter()
                .filter(|e| {
                    e.tags.iter().any(|t| {
                        t.kind() == TagKind::SingleLetter(crate::nostr::TAG_EVENT_REF)
                            && t.content() == Some(id)
                    })
                })
                .map(|e| e.pubkey)
                .collect::<std::collections::HashSet<_>>()
                .len()
        };
        self.honest.iter().all(|t| {
            let pending = t.node.pending_confiscations.lock().unwrap();
            pending.values().all(|p| answers(&p.request_id) >= 3)
        })
    }

    /// The cut member `i` would build now, sorted.
    async fn cut(&self, i: usize) -> Vec<PublicKey> {
        // Not `lottery_armer_set`: its fetches are cached per process, here for every node.
        let node = &self.honest[i].node;
        let updates = node.fetch_settled_updates(&self.id).await;
        let updates = deposits_core::rotation_order::dispute_scope(&updates);
        let grounds = node.grounds_verdicts(&updates).await;
        let chain = node.wallet.chain_backend();
        let set = armers::eligible_armers_grounded(&*chain, &updates, None, &grounds).unwrap();
        set.participants.iter().map(|a| a.key).collect()
    }

    fn keys(&self, with_d: bool) -> Vec<PublicKey> {
        let mut k: Vec<PublicKey> = self.honest.iter().map(|t| t.pk()).collect();
        k.extend(with_d.then(|| self.d.public_key()));
        k.sort_by_key(|k| k.x_only_public_key().0.serialize());
        k
    }
}

fn sorted(mut k: Vec<PublicKey>) -> Vec<PublicKey> {
    k.sort_by_key(|k| k.x_only_public_key().0.serialize());
    k
}

/// D's silence costs nothing by itself: what the next tests stall on is the arms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_arm_every_voter_sees_lands_at_the_first_attempt() {
    for ruleset in [V9, V10] {
        let s = Dispute::new(ruleset).await;
        s.publish(&s.arms(1)[0], &[0, 1, 2, 3]).await;
        for i in 0..4 {
            assert_eq!(sorted(s.cut(i).await), s.keys(true), "{ruleset}");
        }
        assert_eq!(s.attempts(3, Held::default()).await, Some(1), "{ruleset}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn voters_shown_different_arms_stall_for_one_attempt() {
    for ruleset in [V9, V10] {
        let s = Dispute::new(ruleset).await;
        let arms = s.arms(2);
        s.publish(&arms[0], &[0, 2, 3]).await;
        s.publish(&arms[1], &[1]).await;
        assert_ne!(s.cut(0).await, s.cut(1).await, "{ruleset}: two cuts");
        let took = s.attempts(5, Held::default()).await;
        if ruleset == V9 {
            assert_eq!(
                took, None,
                "{ruleset}: five attempts, and the vault is there"
            );
        } else {
            assert_eq!(took, Some(2), "{ruleset}");
            for i in 0..4 {
                assert_eq!(sorted(s.cut(i).await), s.keys(false), "{ruleset}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn arms_held_back_and_released_one_an_attempt_stall_for_one_attempt() {
    // To the one voter that differs, then to each in turn (which under v9 may happen to leave them
    // all with the same last one, so it is no control).
    for (ruleset, to) in [(V9, vec![1]), (V10, vec![1]), (V10, vec![0, 1, 2, 3])] {
        let s = Dispute::new(ruleset).await;
        let mut arms = s.arms(10);
        s.publish(&arms.remove(0), &[0, 2, 3]).await;
        s.publish(&arms.remove(0), &[1]).await;
        arms.reverse();
        let took = s.attempts(5, Held { arms, to }).await;
        if ruleset == V9 {
            assert_eq!(
                took, None,
                "{ruleset}: five attempts, and the vault is there"
            );
        } else {
            assert!(took.is_some_and(|n| n <= 2), "{ruleset}: {took:?}");
        }
    }
}

/// A confiscation signed before the second arm was known stands, over all five: each member finds its
/// lottery by the manifest, a judge excuses it, and a cut made now leaves D out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spend_signed_before_the_pair_was_known_stands() {
    let s = Dispute::new(V10).await;
    let arms = s.arms(2);
    s.publish(&arms[0], &[0, 1, 2, 3]).await;
    assert_eq!(s.attempts(3, Held::default()).await, Some(1));
    let tx = s.taken().unwrap();
    for t in &s.honest {
        t.node.publish_queued_manifests().await;
    }
    s.publish(&arms[1], &[0, 1, 2, 3]).await;
    let all: Vec<&TestNode> = s.honest.iter().collect();
    s.net.mine(1, &all);
    assert_eq!(sorted(s.cut(0).await), s.keys(false), "a cut made now");
    let node = &s.honest[2].node;
    let set = node.lottery_armer_set(&s.id).await.unwrap();
    let landed = set.participants.iter().map(|a| a.key).collect();
    assert_eq!(sorted(landed), s.keys(true), "the lottery it pays");
    let manifests = node.arm_manifests(&s.id, 1).await;
    let of_d = manifests
        .iter()
        .flatten()
        .find(|(k, _, _)| *k == s.d.public_key());
    assert_eq!(of_d.unwrap().2, Some(arms[0].operator_digest()));
    let at = node.wallet.chain_backend();
    let at = at.get_tx_block_height(&tx.compute_txid()).unwrap();
    assert!(at.is_some(), "confirmed");
    assert!(node.authorised_confiscation_spend(&s.id, &tx, at).await);
    // What each holds of the pair outlives it.
    let data = &s.honest[2].node.handler.data_dir;
    let again = siblings::SiblingStore::load(data);
    assert!(again.conflicting(&s.id, 0).contains(&s.d.public_key()));
}

/// The second arm costs D the ledger it operates: the member shown the pair proves it there, and
/// the ledger's members dispute it for that and accuse D alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fork_author_is_disputed_on_the_ledger_it_operates() {
    let s = Dispute::new(V10).await;
    let quorum: Vec<(Keypair, String)> = s.honest[..3]
        .iter()
        .map(|t| {
            (
                t.kp,
                hex::encode(t.kp.public_key().serialize())[..64].into(),
            )
        })
        .collect();
    let own = with_vault_under(
        V10, &s.net, &s.d, "bcrt1qsd", &quorum, 9000, 15_600_000, 23_400_000,
    );
    let id = hex::encode(own.id);
    for t in &s.honest[..3] {
        t.hold(&own);
        let mut joined = Chain::open(&t.kp, "bcrt1qown", 0, 0);
        let join = LedgerOperation::QuorumJoin {
            operator_id: s.d.public_key(),
            ledger_id: id.clone(),
            membership_expires: 9000,
        };
        joined.push(&t.kp, join, 30, &[]);
        t.hold(&joined);
        t.node.invalidate_joined_ledger_cache();
        t.node.nostr.add_interested_ledger(id.clone());
    }
    for u in &own.updates {
        let said = s.honest[0].node.nostr.broadcast_ledger_update(u).await;
        said.unwrap();
    }
    let node = &s.honest[0].node;
    let arms = s.arms(2);
    s.publish(&arms[0], &[0]).await;
    s.publish(&arms[1], &[0]).await;
    s.cut(0).await;
    node.publish_siblings().await;
    let kind = nostr_sdk::Kind::Custom(deposits_nostr::KIND_FRAUD_PROOF);
    let wait = Some(std::time::Duration::from_secs(5));
    let got = node.nostr.client();
    let got = got
        .fetch_events(vec![nostr_sdk::Filter::new().kind(kind)], wait)
        .await
        .unwrap();
    let said: deposits_core::fraud::FraudBroadcast =
        serde_json::from_str(&got.iter().next().expect("a proof").content).unwrap();
    assert_eq!(said.proof.ledger_id, id);
    assert_eq!(
        said.proof.accused_keys(),
        vec![s.d.x_only_public_key().0],
        "D alone"
    );
    // A member that was shown nothing.
    let other = &s.honest[1];
    assert!(other
        .node
        .verify_fraud_broadcast_locally(&said)
        .await
        .is_ok());
    let lvs = own.updates.len() as u64 - 1;
    let key = crate::handler::DepositsHandler::fork_tracking_key(&id, lvs, &other.pk());
    for tries in 0.. {
        if other
            .node
            .handler
            .ledgers
            .lock()
            .unwrap()
            .contains_key(&key)
        {
            break;
        }
        assert!(tries < 200, "no dispute of D's ledger");
        while let Some(b) = other.node.nostr.try_recv_fraud_proof() {
            other.node.handle_fraud_proof(b).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let fork = other.ledger(&key);
    let enter = test_net::ops(armers::own_dispute(&fork.history, &other.pk())).remove(0);
    assert!(matches!(
        enter,
        LedgerOperation::DisputeEnter { ref reason, fraud_proof_hash: Some(h), .. }
            if reason == "equivocation" && h == said.proof.proof_hash()
    ));
}

/// Vector `fork_siblings.json`, shared with cl-deposits, `manifests`: which arm a manifest names.
#[test]
fn a_manifest_names_one_arm_among_siblings() {
    use deposits_core::TlvDecode;
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../deposits-core/tests/vectors/fork_siblings.json"
    ))
    .unwrap();
    let cases = v["manifests"].as_array().unwrap();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let mut us: Vec<SignedLedgerUpdate> = c["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| hex::decode(h.as_str().unwrap()).unwrap())
            .map(|b| SignedLedgerUpdate::tlv_decode(&b).unwrap())
            .collect();
        let manifest = armers::parse_manifest(&c["arms"]).unwrap();
        let (opens, closes) = (c["opens"].as_i64().unwrap(), c["closes"].as_u64().unwrap());
        for _ in 0..us.len() {
            us.rotate_left(1);
            let got = armers::collect_manifest_armers(&us, &manifest, 1, opens, closes as u32);
            let named = got.ok().map(|a| hex::encode(a[0].digest));
            assert_eq!(named.as_deref(), c["expect"].as_str(), "{name}");
        }
    }
    assert!(cases.len() >= 8);
}
