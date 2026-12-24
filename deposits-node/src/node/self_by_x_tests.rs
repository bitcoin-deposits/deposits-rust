//! A node knows itself, and its seat, by the x-coordinate of its key (DEP-02 "Keys are compared by
//! x"). An operator may write a member's key into a `QuorumAddMember` / `QuorumBegin` in the parity
//! that member's node does not use. The vault's scripts are x-only, so the member's key IS in the
//! vault, and its node must act as the member it is: by whole nodes (test_net.rs).

use super::acquisition_rules::VaultSpec;
use super::acquisition_tests::{add, begin, kp};
use super::test_net::{ask, Chain, FakeChain, TestNet, TestNode};
use bitcoin::secp256k1::{Keypair, Message, PublicKey, Secp256k1};
use bitcoin::{OutPoint, Transaction};
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
use deposits_core::{CosignEntry, SignedLedgerUpdate, TlvDecode, TlvEncode};

const RES: u64 = 20_000_000_000;
const EXPIRY: u32 = 1000;

fn flip(k: &PublicKey) -> PublicKey {
    let mut b = k.serialize();
    b[0] ^= 1;
    PublicKey::from_slice(&b).unwrap()
}

fn x(k: &PublicKey) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}

/// `Chain::push`, each cosigner's entry under the key given for it.
fn push(c: &mut Chain, by: &Keypair, op: LedgerOperation, height: u32, cosigners: &[(Keypair, PublicKey)]) {
    let secp = Secp256k1::new();
    let mut u = SignedLedgerUpdate {
        message: op.tlv_encode(),
        message_type: op.message_type(),
        operator_id: by.public_key(),
        ledger_id: c.id,
        sequence_number: c.updates.last().map_or(0, |u| u.sequence_number + 1),
        previous_hash: c.tip(),
        content_hash: [0; 32],
        block_height: height,
        block_hash: FakeChain::hash_at(height),
        operator_signature: [0; 64],
        cosignatures: Vec::new(),
    };
    for (k, named) in cosigners {
        let msg = Message::from_digest(u.cosign_digest(&[0; 32]));
        u.cosignatures.push(CosignEntry {
            cosigner_pubkey: *named,
            cosign_signature: secp.sign_schnorr_no_aux_rand(&msg, k).serialize(),
            member_ledger_hash: [0; 32],
        });
    }
    u.operator_signature = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(u.operator_digest()), by)
        .serialize();
    u.content_hash = u.compute_hash();
    c.updates.push(u);
}

/// An operator and three members, all running, on a ledger with a funded vault and one deposit.
/// Member 0 is seated only under the other parity of its key: `seat`.
struct Seated {
    net: TestNet,
    op: TestNode,
    ms: Vec<TestNode>,
    seeds: Vec<u8>,
    id: String,
    chain: Chain,
    deposit: String,
    seat: PublicKey,
    vault: OutPoint,
}

impl Seated {
    /// `odd`: member 0's own key is a 03 key (seated as 02); else a 02 key (seated as 03).
    async fn new(odd: bool) -> Self {
        Self::with(odd, true).await
    }

    /// `flipped`: whether member 0 is seated under the other form of its key, or as any member is.
    async fn with(odd: bool, flipped: bool) -> Self {
        Self::sized(odd, flipped, 3).await
    }

    /// The same with `n` members.
    async fn sized(odd: bool, flipped: bool, members: usize) -> Self {
        static WORLDS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(7000);
        let n = WORLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let net = TestNet::new(100).await;
        net.chain.world.store(n, std::sync::atomic::Ordering::Relaxed);
        let mut op = net.node(1).await;
        let (mut ms, mut seeds) = (Vec::new(), Vec::new());
        for seed in 10.. {
            let m = net.node(seed).await;
            // member 0 of the parity asked for; the others as they come
            if !ms.is_empty() || (m.pk().serialize()[0] == 3) == odd {
                ms.push(m);
                seeds.push(seed);
            }
            if ms.len() == members {
                break;
            }
        }
        let seat = if flipped { flip(&ms[0].pk()) } else { ms[0].pk() };
        let own = |t: &TestNode| Chain::open(&t.kp, "bcrt1qown", 0, 0);
        let named: Vec<(Keypair, PublicKey, String)> = ms
            .iter()
            .enumerate()
            .map(|(i, m)| (m.kp, if i == 0 { seat } else { m.pk() }, hex::encode(own(m).id)))
            .collect();
        let mut c = Chain::open(&op.kp, &format!("bcrt1qseated{n}"), RES, RES);
        for (k, name, lid) in &named {
            let mut o = add(&c, &op.kp, k, lid, None);
            if let LedgerOperation::QuorumAddMember { quorum_member, .. } = &mut o {
                *quorum_member = *name;
            }
            c.push(&op.kp, o, 20, &[]);
        }
        let spec = VaultSpec {
            members: named.iter().map(|(_, k, _)| k.to_string()).collect(),
            quorum_expiry: EXPIRY,
            ledger_hash: hex::encode(c.tip()),
            protocol_version: deposits_core::ruleset::CURRENT.into(),
        };
        let out = spec.output(&op.pk(), bitcoin::Network::Regtest).unwrap();
        let vault = net.chain.fund(out.script_pubkey(), 2 * RES / 1000);
        let refs = named
            .iter()
            .map(|(_, k, l)| QuorumMemberRef::new(*k, l.clone()))
            .collect();
        let signers: Vec<(Keypair, PublicKey)> = named.iter().map(|(k, n, _)| (*k, *n)).collect();
        push(&mut c, &op.kp, begin(out.address.to_string(), vault, &spec, refs, RES, RES), 21, &signers);
        let descriptor = format!("pk({})", kp(99).public_key());
        let deposit_id = deposits_core::compute_deposit_id(&descriptor);
        push(
            &mut c,
            &op.kp,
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
            &signers,
        );
        let id = hex::encode(c.id);
        op.hold(&c);
        op.start().await;
        for m in &mut ms {
            net.chain.fund(m.script(), 60_000_000);
            let mut mine = own(m);
            mine.push(
                &m.kp,
                LedgerOperation::QuorumJoin {
                    operator_id: op.kp.public_key(),
                    ledger_id: id.clone(),
                    membership_expires: EXPIRY,
                },
                22,
                &[],
            );
            m.hold(&mine);
            m.hold(&c);
            m.start().await;
            m.node.subscribe_to_ledger(&id).await.unwrap();
        }
        let s = Seated {
            net,
            op,
            ms,
            seeds,
            id,
            deposit: hex::encode(deposit_id),
            chain: c,
            seat,
            vault,
        };
        for u in &s.chain.updates {
            s.op.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
        }
        s
    }

    fn mine(&self, n: u32) {
        let mut all: Vec<&TestNode> = self.ms.iter().collect();
        all.push(&self.op);
        self.net.mine(n, &all);
    }

    /// The operator credits the deposit on its word, and its quorum cosigns: the update.
    async fn credit(&self) -> SignedLedgerUpdate {
        let params = serde_json::json!({"deposit_id": self.deposit, "amount_msats": 1_000_000, "invoice_id": "nothing"});
        let r = ask(&self.net, &self.op.kp.secret_key(), &self.id, "deposit_credit", params, 30)
            .await
            .expect("the operator answers");
        assert!(r.success, "{:?}", r.error);
        self.op.ledger(&self.id).history.last().unwrap().clone()
    }

    /// One pass of a member's own work on a lapsed quorum, as its main loop runs it.
    async fn pass(&self, m: &TestNode) {
        m.node.wallet.fetch_block_info().unwrap();
        m.node.auto_dispute_expired_quorums().await;
    }

    /// The fork of member `m`'s own that it knows of, as held.
    fn fork(&self, m: &TestNode) -> Option<deposits_core::ledger::Ledger> {
        let k = m.node.handler.find_our_fork(&self.id)?;
        let l = m.node.handler.ledgers.lock().unwrap().get(&k)?.clone();
        let l = l.read().unwrap().clone();
        // "ours over another key's": what it returns may be somebody else's
        (x(&l.state.parent_pubkey) == x(&m.pk())).then_some(l)
    }
}

fn count(history: &[SignedLedgerUpdate], by: &PublicKey, is: fn(&LedgerOperation) -> bool) -> usize {
    history
        .iter()
        .filter(|u| x(&u.operator_id) == x(by))
        .filter(|u| LedgerOperation::tlv_decode(&u.message).is_ok_and(|o| is(&o)))
        .count()
}

fn enters(o: &LedgerOperation) -> bool {
    matches!(o, LedgerOperation::DisputeEnter { .. })
}

fn arms(o: &LedgerOperation) -> bool {
    matches!(o, LedgerOperation::DisputeArmed { .. })
}

/// (a) (b): the member seated under its other form holds its seat and cosigns as a member, under the
/// key the ledger names for it.
async fn cosigns(odd: bool) {
    let mut s = Seated::new(odd).await;
    // two of three cosign: with one member away, the one seated under its other form is needed
    drop(s.ms.pop());
    let m = &s.ms[0];
    assert_eq!(m.pk().serialize()[0] == 3, odd);
    let held = m.ledger(&s.id);
    assert!(
        held.state.quorum_members.iter().any(|q| q.pubkey == s.seat)
            && !held.state.quorum_members.iter().any(|q| q.pubkey == m.pk()),
        "the ledger seats it once, in the other form"
    );
    let u = s.credit().await;
    let named: Vec<PublicKey> = u.cosignatures.iter().map(|c| c.cosigner_pubkey).collect();
    assert!(
        named.iter().any(|k| x(k) == x(&m.pk())),
        "(b) the member seated under its other form cosigned the credit: {named:?}"
    );
    assert!(named.contains(&s.seat), "(b) under the key the ledger names for it: {named:?}");
    assert!(
        u.cosignatures.iter().all(|c| u.cosignature_verifies(c)),
        "(b) and every cosignature verifies"
    );
    let seats: Vec<PublicKey> = held.state.quorum_members.iter().map(|q| q.pubkey).collect();
    assert_eq!(u.verify_cosign_signatures(&seats, 2), Ok(()), "(b) and the seats' count takes it");
    // (e) its replica took the update the judges will read
    for _ in 0..40 {
        if m.ledger(&s.id).history.last().map(|l| l.sequence_number) == Some(u.sequence_number) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(m.ledger(&s.id).history.last().unwrap().compute_hash(), u.compute_hash());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_02_member_seated_as_03_cosigns_as_the_member_it_is() {
    cosigns(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_03_member_seated_as_02_cosigns_as_the_member_it_is() {
    cosigns(true).await;
}

/// (c) (d) (e): at a lapse it enters and arms for its ledger; after a restart and a re-read from the
/// relay it knows its fork, its entry and its arm and makes no second one; its replica, the other
/// members and a judge that reads only the relay name it alike, and the confiscation it takes part
/// in is excused.
async fn disputes(odd: bool) {
    let mut s = Seated::new(odd).await;
    let me = s.ms[0].pk();
    s.net.chain.mine(EXPIRY + 145 - s.net.chain.tip());
    s.mine(1);
    for _ in 0..3 {
        for m in &s.ms {
            s.pass(m).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let f = s.fork(&s.ms[0]).expect("(c) it entered a dispute for the ledger it is seated on");
    assert_eq!(count(&f.history, &me, enters), 1, "(c) one entry");
    assert_eq!(count(&f.history, &me, arms), 1, "(c) and one arm");
    assert_eq!(
        f.state.parent_pubkey, s.seat,
        "(c) its fork is written under the key the ledger names for it"
    );
    s.mine(1);
    // (e) what the others and a judge that reads only the relay see of it
    let judge = s.net.node(77).await;
    for (who, n) in [("a member", &s.ms[1]), ("a judge", &judge), ("itself", &s.ms[0])] {
        let ups = n.node.fetch_settled_updates(&s.id).await;
        let armers = super::armers::collect_armers(&ups);
        let mine: Vec<PublicKey> = armers.iter().map(|a| a.key).filter(|k| x(k) == x(&me)).collect();
        assert_eq!(mine, [s.seat], "(e) {who} sees it among the armers once, as the ledger names it");
        assert_eq!(armers.len(), 3, "(e) {who} sees three armers");
    }
    // (d) the process ends; another reads its data dir, and then the relay
    let seed = s.seeds[0];
    let old = s.ms.remove(0);
    drop(old);
    let mut again = s.net.node(seed).await;
    assert_eq!(again.pk(), me);
    again.start().await;
    again.node.subscribe_to_ledger(&s.id).await.unwrap();
    s.ms.insert(0, again);
    let f = s.fork(&s.ms[0]).expect("(d) after a restart it knows its fork");
    assert_eq!((count(&f.history, &me, enters), count(&f.history, &me, arms)), (1, 1));
    for _ in 0..2 {
        s.pass(&s.ms[0]).await;
        s.ms[0].node.auto_rearm_disputes().await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let ups = judge.node.fetch_settled_updates(&s.id).await;
    assert_eq!(count(&ups, &me, enters), 1, "(d) no second entry after the restart and the re-read");
    assert_eq!(count(&ups, &me, arms), 1, "(d) and no second arm");
    let forks = {
        let ledgers = s.ms[0].node.handler.ledgers.lock().unwrap();
        ledgers
            .iter()
            .filter(|(k, l)| k.len() > 64 && k.starts_with(&s.id) && x(&l.read().unwrap().state.parent_pubkey) == x(&me))
            .count()
    };
    assert_eq!(forks, 1, "(d) it holds one fork of its own");
    // it takes part: a confiscation with its arm in the draw, signed by it, is excused by a judge
    s.mine(5);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let taken = |s: &Seated| -> Option<Transaction> { s.net.chain.spender(s.vault) };
    while taken(&s).is_none() && std::time::Instant::now() < until {
        s.ms[0].node.initiate_confiscations().await;
        s.ms[0].node.collect_confiscation_signatures().await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let tx = taken(&s).expect("(e) the member seated under its other form confiscates with the others");
    s.mine(1);
    let h = s.net.chain.tip();
    assert!(
        judge.node.authorised_confiscation_spend(&s.id, &tx, Some(h)).await,
        "(e) and a judge that reads only the relay excuses it"
    );
}

/// The world at the point where every member has entered and armed once, and a judge on its relay.
async fn armed(odd: bool, flipped: bool) -> (Seated, TestNode) {
    let s = Seated::with(odd, flipped).await;
    let me = s.ms[0].pk();
    s.net.chain.mine(EXPIRY + 145 - s.net.chain.tip());
    s.mine(1);
    for _ in 0..3 {
        for m in &s.ms {
            s.pass(m).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    s.mine(1);
    let judge = s.net.node(77).await;
    let ups = judge.node.fetch_settled_updates(&s.id).await;
    assert_eq!((count(&ups, &me, enters), count(&ups, &me, arms)), (1, 1), "it entered and armed");
    (s, judge)
}

/// A new process of member 0's key on `net`, with an empty data dir: it holds its own ledger and
/// the disputed one, and none of its fork. Three passes of its own work on the lapsed quorum.
async fn restored(s: &Seated, net: &TestNet) -> TestNode {
    let mut fresh = net.node(s.seeds[0]).await;
    assert_eq!(fresh.pk(), s.ms[0].pk());
    fresh.hold(&Chain::open(&fresh.kp, "bcrt1qown", 0, 0));
    fresh.hold(&s.chain);
    fresh.start().await;
    fresh.node.subscribe_to_ledger(&s.id).await.unwrap();
    for _ in 0..3 {
        s.pass(&fresh).await;
        fresh.node.auto_rearm_disputes().await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    fresh
}

/// Every update member 0 signed that the relay holds, by (sequence, previous hash).
async fn acts(s: &Seated, judge: &TestNode) -> Vec<SignedLedgerUpdate> {
    let me = s.ms[0].pk();
    let mut all = judge.node.fetch_all_ledger_updates_paginated(&s.id).await;
    all.retain(|u| x(&u.operator_id) == x(&me));
    all.sort_by_key(|u| (u.sequence_number, u.content_hash));
    all
}

/// (d) with nothing kept: a member whose machine is restored with an empty data dir, on the relay
/// that holds its DisputeEnter and its DisputeArmed. Before it enters or arms it reads its own
/// acts back from the relay, by x, and takes its fork from them (`adopt_own_dispute`). It used to
/// enter again at the same sequence on the same parent and arm again: two updates of one key at
/// one sequence. Seated as it names itself, and under either other form.
async fn with_nothing_kept(odd: bool, flipped: bool) {
    let (s, judge) = armed(odd, flipped).await;
    let me = s.ms[0].pk();
    let before = acts(&s, &judge).await;
    let fresh = restored(&s, &s.net.on(s.net.relay.clone())).await;
    let after = acts(&s, &judge).await;
    assert_eq!(
        after.iter().map(|u| u.content_hash).collect::<Vec<_>>(),
        before.iter().map(|u| u.content_hash).collect::<Vec<_>>(),
        "(d) it signed nothing again: no second entry, no second arm"
    );
    let f = s.fork(&fresh).expect("(d) it holds its fork again, read back from the relay");
    assert_eq!((count(&f.history, &me, enters), count(&f.history, &me, arms)), (1, 1));
    assert_eq!(f.state.parent_pubkey, s.seat, "under the key the ledger names it by");
    assert_eq!(f.state.dispute_state, deposits_core::types::DisputeState::Armed);
    assert_eq!(f.history.last().unwrap().content_hash, before.last().unwrap().content_hash);
    // the arm it reads back is one it can answer: the preimage is derived, not kept
    use bitcoin::hashes::{hash160, Hash};
    let committed = f.history.iter().find_map(|u| match LedgerOperation::tlv_decode(&u.message) {
        Ok(LedgerOperation::DisputeArmed { commitment_hash, .. }) => Some(commitment_hash),
        _ => None,
    });
    let preimage = fresh.node.own_lottery_preimage(&s.id).expect("its preimage");
    assert_eq!(committed, Some(hash160::Hash::hash(&preimage).to_byte_array()), "(d) and can reveal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_nothing_kept_a_member_reads_its_dispute_back_from_the_relay() {
    with_nothing_kept(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_nothing_kept_a_02_member_seated_as_03_reads_its_dispute_back() {
    with_nothing_kept(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_nothing_kept_a_03_member_seated_as_02_reads_its_dispute_back() {
    with_nothing_kept(true, true).await;
}

/// What cannot be helped: the restored machine is on a relay that holds the ledger and none of
/// its acts. It enters and arms again, and its second DisputeEnter is at the SAME sequence on the
/// same parent as the first. What that pair is, once both relays' updates are in one place:
/// - no Equivocation: the proof is refused, a disputant does not operate the ledger at that
///   sequence (DEP-06 proof 3 is the operator's);
/// - one armer: the draw counts the member once, with one of its two arms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn where_the_relay_lacks_its_acts_a_restored_member_signs_one_sequence_twice() {
    let (s, judge) = armed(false, false).await;
    let me = s.ms[0].pk();
    let first = acts(&s, &judge).await;
    // a relay with the ledger's own chain and nothing of the dispute
    let elsewhere = s.net.beside(Vec::new()).await;
    let seeder = elsewhere.node(78).await;
    for u in &s.chain.updates {
        seeder.node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
    }
    let fresh = restored(&s, &elsewhere).await;
    let f = s.fork(&fresh).expect("it entered again");
    let second: Vec<SignedLedgerUpdate> =
        f.history.iter().filter(|u| x(&u.operator_id) == x(&me)).cloned().collect();
    let enter = |us: &[SignedLedgerUpdate]| {
        us.iter()
            .find(|u| LedgerOperation::tlv_decode(&u.message).is_ok_and(|o| enters(&o)))
            .cloned()
            .expect("an entry")
    };
    let (a, b) = (enter(&first), enter(&second));
    assert_ne!(a.content_hash, b.content_hash, "a second entry");
    assert_eq!(
        (a.sequence_number, a.previous_hash),
        (b.sequence_number, b.previous_hash),
        "at the same sequence on the same parent"
    );
    // both in one place: the first relay gets what the restored machine signed
    for u in &second {
        s.ms[1].node.nostr.broadcast_ledger_update_at(u, None).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let proof = deposits_core::fraud::FraudProof {
        proof_type: deposits_core::fraud::FraudProofType::Equivocation,
        accused: hex::encode(a.operator_id.serialize()),
        ledger_id: s.id.clone(),
        evidence: deposits_core::fraud::FraudEvidence::Equivocation {
            sequence: a.sequence_number,
            update_a_hex: hex::encode(a.tlv_encode()),
            update_b_hex: hex::encode(b.tlv_encode()),
        },
    };
    let verdict = deposits_core::fraud::verify_equivocation(&proof, &s.chain.updates);
    eprintln!("the pair as an Equivocation proof: {verdict:?}");
    assert!(verdict.is_err(), "the pair convicts nobody of equivocation");
    let ups = judge.node.fetch_settled_updates(&s.id).await;
    assert_eq!((count(&ups, &me, enters), count(&ups, &me, arms)), (2, 2), "a judge reads both");
    let armers = super::armers::collect_armers(&ups);
    let mine: Vec<_> = armers.iter().filter(|r| x(&r.key) == x(&me)).collect();
    assert_eq!((armers.len(), mine.len()), (3, 1), "and counts the member once");
    let pledged = |us: &[SignedLedgerUpdate]| -> Vec<[u8; 32]> {
        us.iter()
            .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                Ok(LedgerOperation::DisputeArmed { replacement_collateral: Some(c), .. }) => Some(c.txid),
                _ => None,
            })
            .collect()
    };
    eprintln!(
        "its two arms pledge {:?} and {:?}; the draw takes the arm that pledges {:?}",
        pledged(&first).iter().map(|t| hex::encode(&t[..4])).collect::<Vec<_>>(),
        pledged(&second).iter().map(|t| hex::encode(&t[..4])).collect::<Vec<_>>(),
        mine[0].collateral.as_ref().map(|c| hex::encode(&c.txid[..4])),
    );
}

/// The member seated under its other form through the whole dispute: it reveals, wins the draw (a
/// world is made until it does), claims, and its `DisputeAcquire` names it as the ledger does, in
/// its header and as `new_custodian`, which a judge takes only when the two are the same 33 bytes.
/// It then knows the ledger for its own.
async fn wins(odd: bool) {
    for attempt in 0..16 {
        // four members: the three others are the former quorum the winner asks for its new one
        let s = Seated::sized(odd, true, 4).await;
        let me = s.ms[0].pk();
        s.net.chain.mine(EXPIRY + 145 - s.net.chain.tip());
        s.mine(1);
        for _ in 0..3 {
            for m in &s.ms {
                s.pass(m).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        s.mine(6);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(300);
        while s.net.chain.spender(s.vault).is_none() && std::time::Instant::now() < until {
            s.ms[1].node.initiate_confiscations().await;
            s.ms[1].node.collect_confiscation_signatures().await;
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        let tx = s.net.chain.spender(s.vault).expect("confiscated");
        s.mine(3);
        for m in &s.ms {
            m.node.auto_reveal_on_confiscation().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let ctx = s.ms[1].node.lottery_context(&s.id).await.unwrap();
        assert_eq!(
            ctx.participants.iter().filter(|(k, _)| x(k) == x(&me)).map(|(k, _)| *k).collect::<Vec<_>>(),
            [s.seat],
            "it is in the draw once, as the ledger names it"
        );
        let super::lottery_recovery::LotteryClaimPath::Full(pre) =
            super::lottery_recovery::lottery_claim_path(&ctx.preimages, false)
        else {
            panic!("all three revealed, the one seated under its other form too");
        };
        let w = deposits_core::tapscript_reserves::LotteryOutput::calculate_winner(&pre).unwrap();
        if x(&ctx.participants[w].0) != x(&me) {
            eprintln!("attempt {attempt}: another member won the draw");
            continue;
        }
        let lottery = OutPoint::new(tx.compute_txid(), 0);
        for _ in 0..5 {
            for m in &s.ms {
                m.node.auto_lottery_claim_or_yield().await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            s.mine(1);
        }
        assert!(s.net.chain.spender(lottery).is_some(), "the winner claimed the lottery");
        let judge = s.net.node(77).await;
        let ups = judge.node.fetch_all_ledger_updates_paginated(&s.id).await;
        let acquires: Vec<(PublicKey, PublicKey)> = ups
            .iter()
            .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                Ok(LedgerOperation::DisputeAcquire { new_custodian, .. }) => Some((u.operator_id, new_custodian)),
                _ => None,
            })
            .collect();
        assert_eq!(acquires, [(s.seat, s.seat)], "its acquire names it as the ledger does, twice");
        let fork = s.fork(&s.ms[0]).expect("the winner holds its fork");
        assert!(s.ms[0].node.is_me(&fork.state.operator_key), "which it knows it operates");
        // its rotation as custodian: the former quorum consents to the operator the ledger names,
        // the new vault confirms, and its QuorumBegin is cosigned by the quorum it begins
        for _ in 0..14 {
            s.ms[0].node.auto_post_win_cleanup().await;
            let _ = s.ms[0].node.drive_acquired(&s.id).await;
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            s.mine(1);
        }
        assert!(s.ms[0].node.operates_ledger(&s.id), "it operates the ledger it won");
        let held = s.ms[0].ledger(&s.id);
        assert_eq!(held.state.operator_key, s.seat, "under the key the ledger names it by");
        let tip = held.history.last().unwrap().clone();
        assert!(
            matches!(LedgerOperation::tlv_decode(&tip.message), Ok(LedgerOperation::QuorumBegin { .. })),
            "its rotation ended in a QuorumBegin"
        );
        assert_eq!(tip.operator_id, s.seat);
        let seats: Vec<PublicKey> = held.state.quorum_members.iter().map(|q| q.pubkey).collect();
        assert_eq!(seats.len(), 3, "of the three former members");
        assert!(!seats.iter().any(|k| x(k) == x(&me)), "and not of itself under either form");
        assert_eq!(tip.verify_cosign_signatures(&seats, 2), Ok(()), "cosigned by the quorum it begins");
        let settled = judge.node.fetch_settled_updates(&s.id).await;
        let custody = deposits_core::custody::Custody::of(&settled).expect("the ledger's chain");
        assert!(custody.changed(), "a judge that reads only the relay finds that custody moved");
        assert_eq!(custody.operator(), s.seat, "to the member, under the key the ledger names it by");
        return;
    }
    panic!("the member seated under its other form never won the draw");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_02_member_seated_as_03_wins_and_acquires_under_its_seat() {
    wins(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_03_member_seated_as_02_wins_and_acquires_under_its_seat() {
    wins(true).await;
}

/// Whether `witness` spends the P2WPKH `prevout` as input `index` of `tx`: the key it shows is the
/// one the output commits to, and its ECDSA signature is that key's over the BIP-143 digest.
fn spends_p2wpkh(tx: &bitcoin::Transaction, index: usize, prevout: &bitcoin::TxOut, witness: &bitcoin::Witness) -> bool {
    use bitcoin::sighash::{EcdsaSighashType, SighashCache};
    let (Some(sig), Some(key)) = (witness.nth(0), witness.nth(1)) else { return false };
    let Ok(key) = bitcoin::CompressedPublicKey::from_slice(key) else { return false };
    if prevout.script_pubkey != bitcoin::ScriptBuf::new_p2wpkh(&key.wpubkey_hash()) {
        return false;
    }
    let Ok(sig) = bitcoin::ecdsa::Signature::from_slice(sig) else { return false };
    let h = SighashCache::new(tx)
        .p2wpkh_signature_hash(index, &prevout.script_pubkey, prevout.value, EcdsaSighashType::All)
        .unwrap();
    let msg = bitcoin::secp256k1::Message::from_digest(*h.as_ref());
    let mut s = sig.signature;
    s.normalize_s();
    bitcoin::secp256k1::Secp256k1::verification_only().verify_ecdsa(&msg, &s, &key.0).is_ok()
}

/// DEP-03 §Confiscation: a respectful confiscation pays its change to P2WPKH(hash160(the
/// operator's 33 bytes as the ledger writes them)) (`build_confiscation_tx`). A custodian the
/// ledger names in the form its own key does not have (it acquired under its seat) is paid to
/// the hash of that form: an output that takes that form's 33 bytes in the witness and an ECDSA
/// signature by the negated secret. The node spends the change under either form.
async fn the_change_of_a_respectful_confiscation(flipped: bool) {
    use deposits_core::tapscript_reserves::{build_confiscation_tx, ConfiscationTxParams};
    let net = TestNet::new(100).await;
    let node = net.node(11).await;
    let me = node.pk();
    let named = if flipped { flip(&me) } else { me };
    let vault = bitcoin::OutPoint { txid: { use bitcoin::hashes::Hash; bitcoin::Txid::from_byte_array([7; 32]) }, vout: 0 };
    let confiscation = build_confiscation_tx(&ConfiscationTxParams {
        vault: (vault, 1_000_000),
        swept: Vec::new(),
        lottery_spk: bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(kp(12).public_key()).wpubkey_hash()),
        voters: 4,
        lock_time: 0,
        respectful: true,
        obligations_sats: 100_000,
        residue_sats: 0,
        splice_outs: Vec::new(),
        operator: named,
        anchor: [9; 32],
        feerate_sat_vb: 2,
    });
    let wpkh = bitcoin::CompressedPublicKey(named).wpubkey_hash();
    let (vout, change) = confiscation
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.script_pubkey == bitcoin::ScriptBuf::new_p2wpkh(&wpkh))
        .map(|(i, o)| (i as u32, o.clone()))
        .expect("a respectful confiscation pays change to the operator as the ledger names it");
    assert!(change.value.to_sat() > 800_000);
    // spent to anywhere
    let spend = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint { txid: confiscation.compute_txid(), vout },
            ..Default::default()
        }],
        output: vec![bitcoin::TxOut {
            value: change.value - bitcoin::Amount::from_sat(500),
            script_pubkey: change.script_pubkey.clone(),
        }],
    };
    let witness = node.node.own_p2wpkh_witness(&spend, 0, &change);
    eprintln!("flipped {flipped}: {:?}", witness.as_ref().map(|w| w.len()));
    let witness = witness.expect("the node signs for its change");
    assert!(spends_p2wpkh(&spend, 0, &change, &witness), "and the witness spends it");
    // nobody else's
    let other = bitcoin::TxOut {
        value: change.value,
        script_pubkey: bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(kp(12).public_key()).wpubkey_hash()),
    };
    assert!(node.node.own_p2wpkh_witness(&spend, 0, &other).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_change_of_a_respectful_confiscation_is_spent_by_the_operator() {
    the_change_of_a_respectful_confiscation(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_change_of_a_respectful_confiscation_is_spent_by_a_custodian_named_in_its_other_form() {
    the_change_of_a_respectful_confiscation(true).await;
}

/// A spend of the vault we are seated on is ours to try outcomes for (`seated_on_spent_vault`),
/// whatever form of our key the QuorumBegin seats. By 33 bytes a member seated in its other
/// form was no member of the vault spent (merge9's code, found at the merge).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_seated_in_its_other_form_is_seated_on_the_vault_spent() {
    for odd in [false, true] {
        let s = Seated::new(odd).await;
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn { previous_output: s.vault, ..Default::default() }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        assert!(s.ms[1].node.seated_on_spent_vault(&s.id, &tx), "a member seated as it is");
        assert!(s.ms[0].node.seated_on_spent_vault(&s.id, &tx), "odd {odd}: the member seated in its other form");
        assert!(!s.op.node.seated_on_spent_vault(&s.id, &tx), "the operator is no member");
    }
}

/// A fault noted before a restart is ours to dispute if we were a member of the quorum it was
/// signed under (`faults_to_judge_at_start`), whatever form of our key that QuorumBegin seats.
/// By 33 bytes a member seated in its other form judged it only: "we were no member of the
/// quorum it was signed under" (merge9's code, found at the merge).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_seated_in_its_other_form_disputes_a_fault_noted_before_a_restart() {
    use super::inbound::AtStart;
    for odd in [false, true] {
        let s = Seated::new(odd).await;
        let signers: Vec<(Keypair, PublicKey)> =
            (s.ms.iter().enumerate()).map(|(i, m)| (m.kp, if i == 0 { s.seat } else { m.pk() })).collect();
        // an update the quorum cosigned, noted as a fault (the start does not judge it again here)
        let mut noted = s.chain.clone();
        let descriptor = format!("pk({})", kp(98).public_key());
        push(
            &mut noted,
            &s.op.kp,
            LedgerOperation::DepositOpen {
                deposit_id: deposits_core::compute_deposit_id(&descriptor),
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
            31,
            &signers,
        );
        let at = noted.updates.last().unwrap().sequence_number;
        for (i, m) in s.ms.iter().enumerate().take(2) {
            m.hold(&noted);
            m.node.handler.note_non_conforming(&s.id, at);
            let found = m.node.faults_to_judge_at_start().await;
            let why: Vec<_> = found.iter().map(|(f, w)| (f.update.sequence_number, *w)).collect();
            eprintln!("NOTED FAULT odd {odd} member {i}: {why:?}");
            assert_eq!(why, vec![(at, AtStart::Dispute)], "odd {odd} member {i}");
        }
    }
}

/// A cooperative refund (`recovery refund`: a ledger whose reserves were never funded, the armed
/// disputants pool their pledged coins into the lottery's script) spends each participant's
/// pledged coin, and what an input's signature commits to is that coin's own script, as the chain
/// has it. A member the ledger seats in the form its key does not have pledged a coin of its
/// wallet: a P2WPKH of the key it has, which no reader can derive from the key the ledger names
/// it by. The refund as its builder makes it (`refund_inputs`, `refund_sighashes`) is put to the
/// member, and what the member answers spends the coin.
async fn refunds(odd: bool, flipped: bool, excess: u64) {
    use super::request_handlers::cooperative_refund::{refund_inputs, refund_sighashes, refund_transaction};
    use deposits_core::tapscript_reserves::LotteryScriptBuilder;
    let (s, judge) = armed(odd, flipped).await;
    let me = s.ms[0].pk();
    // the reserves were never funded: nothing is, or was, at the vault's address
    s.net.chain.forget(s.vault.txid);
    let mut updates = judge.node.fetch_settled_updates(&s.id).await;
    updates.sort_by_key(|u| (u.sequence_number, u.operator_id));
    let set = judge.node.lottery_armer_set(&s.id).await.expect("the lottery's participants");
    let seated: Vec<PublicKey> = set.participants.iter().map(|a| a.key).filter(|k| x(k) == x(&me)).collect();
    assert_eq!(seated, [s.seat], "it takes part once, as the ledger names it");
    // its coin holds `excess` more than its arm declared
    let declared = set.participants.iter().find(|a| x(&a.key) == x(&me)).unwrap().collateral.clone().unwrap();
    let pledge = OutPoint::new(<bitcoin::Txid as bitcoin::hashes::Hash>::from_byte_array(declared.txid), declared.vout);
    s.net.chain.holds(pledge, declared.amount + excess);
    let inputs = refund_inputs(&*s.net.chain, &set).expect("every participant pledged");
    let (voters, threshold) = judge.node.lottery_voters(&updates).await.expect("the recovery voters");
    let lottery = LotteryScriptBuilder::new(set.lottery_participants(), voters, threshold, bitcoin::Network::Regtest)
        .build()
        .unwrap();
    let tx = refund_transaction(&inputs, lottery.address.script_pubkey()).unwrap();
    let digests = refund_sighashes(&tx, &inputs).unwrap();
    let i = inputs.iter().position(|n| x(&n.owner) == x(&me)).expect("its coin is an input");
    let coin = s.net.chain.output(inputs[i].outpoint);
    assert_eq!(coin.script_pubkey, s.ms[0].script(), "its pledge is a coin of its wallet: of the key it has");
    let request = crate::nostr::LedgerRequest {
        action: "cooperative_refund_sign".into(),
        ledger_id: s.id.clone(),
        params: serde_json::json!({
            "unsigned_tx": hex::encode(bitcoin::consensus::encode::serialize(&tx)),
            "input_index": i,
            "sighash": hex::encode(digests[i]),
        }),
        event_id: "0".repeat(64),
        sender: s.ms[1].pk().x_only_public_key().0.to_string(),
        timestamp: 0,
        gift_wrap_sender: None,
        subkey_account: None,
        subkey_attestation: None,
        addressee: None,
    };
    let (ok, result, error) = s.ms[0].node.process_cooperative_refund_sign_request(&request).await;
    assert!(ok, "the member signs the refund of its own coin: {error:?}");
    let r: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    let mut sig = hex::decode(r["signature_der"].as_str().unwrap()).unwrap();
    sig.push(bitcoin::sighash::EcdsaSighashType::All as u8);
    let mut w = bitcoin::Witness::new();
    w.push(&sig);
    w.push(hex::decode(r["pubkey"].as_str().unwrap()).unwrap());
    assert!(spends_p2wpkh(&tx, i, &coin, &w), "and what it answers spends the coin, at the value the coin holds");
    // what the refund pays is what was declared: the lottery's script gets the pledges less the
    // scheduled fee, and what a coin holds beyond its declaration goes with the fee
    let pledged: u64 = inputs.iter().map(|n| n.amount).sum();
    let held: u64 = inputs.iter().map(|n| s.net.chain.output(n.outpoint).value.to_sat()).sum();
    let scheduled = super::request_handlers::cooperative_refund::expected_cooperative_refund_fee(inputs.len());
    assert_eq!(tx.output[0].value.to_sat(), pledged - scheduled);
    assert_eq!(held - tx.output[0].value.to_sat(), scheduled + excess);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cooperative_refund_spends_a_pledge_that_holds_more_than_was_declared() {
    refunds(false, false, 5_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cooperative_refund_spends_such_a_pledge_of_a_member_seated_in_its_other_form() {
    refunds(true, true, 5_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_signs_the_cooperative_refund_of_its_pledge() {
    refunds(false, false, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_02_member_seated_as_03_signs_the_cooperative_refund_of_its_pledge() {
    refunds(false, true, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_03_member_seated_as_02_signs_the_cooperative_refund_of_its_pledge() {
    refunds(true, true, 0).await;
}
