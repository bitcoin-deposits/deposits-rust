//! A node knows itself, and its seat, by the x-coordinate of its key (DEP-02 "Keys are compared by
//! x"). An operator may write a member's key into a `QuorumAddMember` / `QuorumBegin` in the parity
//! that member's node does not use. The vault's scripts are x-only, so the member's key IS in the
//! vault, and its node must act as the member it is: by whole nodes (test_net.rs).

use super::acquisition_tests::{add, begin, kp, stage_standbys, VaultSpec};
use super::test_net::{ask, Chain, FakeChain, TestNet, TestNode};
use bitcoin::secp256k1::{Keypair, Message, PublicKey, Secp256k1};
use bitcoin::OutPoint;
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
use deposits_core::{CosignEntry, SignedLedgerUpdate, TlvEncode};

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
        // DEP-23 §2: a quorum is one of its shapes, standbys staged with the members
        stage_standbys(&mut c, &op.kp, named.len(), 20, &[]);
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

/// A member that operates several ledgers, each joined to this operator, cites the tip of the one
/// its seat names, in every cosignature: the takers look for what it cites on that ledger, and
/// took none that cited another (one-vault devnet, 2026-12-30).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_of_several_ledgers_cites_the_one_its_seat_names() {
    let s = Seated::with(false, false).await;
    for m in &s.ms {
        for i in 0..6 {
            let mut other = Chain::open(&m.kp, &format!("bcrt1qother{i}"), 0, 0);
            let join = LedgerOperation::QuorumJoin {
                operator_id: s.op.pk(),
                ledger_id: s.id.clone(),
                membership_expires: EXPIRY,
            };
            other.push(&m.kp, join, 23 + i, &[]);
            m.hold(&other);
        }
    }
    let seat_tip = |m: &TestNode| {
        let named = hex::encode(Chain::open(&m.kp, "bcrt1qown", 0, 0).id);
        m.ledger(&named).history.last().unwrap().content_hash
    };
    for m in &s.ms {
        assert_eq!(m.node.declared_tip(&s.id, &s.op.pk()).unwrap(), seat_tip(m), "a vault record's");
    }
    let u = s.credit().await;
    assert!(u.cosignatures.len() >= 2, "{} cosignatures", u.cosignatures.len());
    for c in &u.cosignatures {
        let m = s.ms.iter().find(|m| x(&m.pk()) == x(&c.cosigner_pubkey)).expect("a member's");
        assert_eq!(c.member_ledger_hash, seat_tip(m), "an update's");
    }
}
