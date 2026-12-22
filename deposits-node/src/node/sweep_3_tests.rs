//! What one key, or one member, made others believe (sweep 3, 2026-12-16), through a member's own
//! handlers and over a whole confiscation. The rules themselves: deposits-core's
//! `migration_evidence_vector`. (As cl-deposits' `inspect/sweep-3-test.lisp`.)

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, PublicKey};
use bitcoin::{OutPoint, ScriptBuf, Transaction};
use deposits_core::fraud::{FraudBroadcast, FraudEvidence, FraudProof, FraudProofType};
use deposits_core::messages::{encode_manifest, LedgerOperation, ManifestEntry, QuorumMemberRef};
use deposits_core::types::SignedLedgerUpdate;
use deposits_core::{TlvDecode, TlvEncode};

use super::acquisition_rules::VaultSpec;
use super::acquisition_tests::{add, begin, kp, with_vault};
use super::test_net::{Chain, FakeChain, TestNet, TestNode};
use crate::chain_backend::ChainBackend as _;

const RES: u64 = 20_000_000_000;
const COL: u64 = 30_000_000_000;

/// A deposit of the key of seed `of`.
pub(super) fn entry(of: u8, amount: u64) -> ManifestEntry {
    let descriptor = format!("pk({})", kp(of).public_key());
    ManifestEntry {
        deposit_id: deposits_core::compute_deposit_id(&descriptor),
        amount,
        fees: Default::default(),
        descriptor,
    }
}

pub(super) fn manifest_hash(m: &[ManifestEntry]) -> [u8; 32] {
    sha256::Hash::hash(&encode_manifest(m)).to_byte_array()
}

fn seats() -> Vec<(Keypair, String)> {
    (41..44).map(|s| (kp(s), "cd".repeat(32))).collect()
}

/// `seats` staged on `c`, for which a deposit is dormant at once.
fn stage(c: &mut Chain, by: &Keypair, height: u32, signers: &[&Keypair]) {
    for (m, lid) in seats() {
        let mut op = add(c, by, &m, &lid, None);
        if let LedgerOperation::QuorumAddMember {
            dormancy_blocks,
            dormancy_notice_blocks,
            ..
        } = &mut op
        {
            *dormancy_blocks = Some(1);
            *dormancy_notice_blocks = Some(1);
        }
        c.push(by, op, height, signers);
    }
}

/// What a `QuorumBegin` of `c`'s declares under `by`: its spec, its vault's output, its members.
fn vault(c: &Chain, by: &Keypair) -> (VaultSpec, String, ScriptBuf, Vec<QuorumMemberRef>) {
    let spec = VaultSpec {
        members: seats().iter().map(|(m, _)| m.public_key().to_string()).collect(),
        quorum_expiry: 9000,
        ledger_hash: hex::encode(c.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let out = spec.output(&by.public_key(), bitcoin::Network::Regtest).unwrap();
    let refs = seats()
        .iter()
        .map(|(m, l)| QuorumMemberRef::new(m.public_key(), l.clone()))
        .collect();
    (spec, out.address.to_string(), out.script_pubkey(), refs)
}

/// A source ledger that holds `e` for its dormant depositor, up to its vault at block 21.
pub(super) fn source(net: &TestNet, op: &Keypair, e: &ManifestEntry) -> Chain {
    let mut c = Chain::open(op, "bcrt1qsource", RES, COL);
    stage(&mut c, op, 20, &[]);
    let (spec, address, script, refs) = vault(&c, op);
    let at = net.chain.fund_at(21, script, (RES + COL) / 1000);
    let keys: Vec<Keypair> = seats().into_iter().map(|(k, _)| k).collect();
    let signers: Vec<&Keypair> = keys.iter().collect();
    c.push(op, begin(address, at, &spec, refs, RES, COL), 21, &signers);
    let open = LedgerOperation::DepositOpen {
        deposit_id: e.deposit_id,
        descriptor: e.descriptor.clone(),
        fees: None,
        transfer_fees: None,
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: None,
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: Some(deposits_core::messages::BalanceCommitment {
            balance_after: 0,
            locked_after: 0,
        }),
    };
    c.push(op, open, 22, &signers);
    let credit = LedgerOperation::OnchainCredit {
        txid: [0x51; 32],
        vout: 0,
        deposit_id: e.deposit_id,
        amount: e.amount,
        funding_address: "bcrt1qfund".into(),
        commitment: Some(deposits_core::messages::BalanceCommitment {
            balance_after: e.amount,
            locked_after: 0,
        }),
    };
    c.push(op, credit, 23, &signers);
    c
}

/// `src` notices with `accept` (of the ledger whose vault `rqb` opened) and rotates, migrating `e`,
/// in the tip's block: a migration as a source makes one, every cosignature and rule in place.
pub(super) fn migrates(
    net: &TestNet,
    src: &mut Chain,
    op: &Keypair,
    accept: &SignedLedgerUpdate,
    rqb: &SignedLedgerUpdate,
    e: &ManifestEntry,
) -> OutPoint {
    let Ok(LedgerOperation::DormancyAccept { exit_address, .. }) =
        LedgerOperation::tlv_decode(&accept.message)
    else {
        panic!("not an accept")
    };
    let keys: Vec<Keypair> = seats().into_iter().map(|(k, _)| k).collect();
    let signers: Vec<&Keypair> = keys.iter().collect();
    let tip = net.chain.tip();
    let notice = LedgerOperation::DormancyNotice {
        rotation_height: tip - 1,
        migration_receiver: Some(accept.operator_id),
        manifest_hash: Some(manifest_hash(std::slice::from_ref(e))),
        migration_manifest: vec![e.clone()],
        dormancy_accept: Some(accept.tlv_encode()),
        premium: None,
        receiver_quorum_begin: Some(rqb.tlv_encode()),
        skipped: Vec::new(),
    };
    src.push(op, notice, tip - 3, &signers);
    let noticed = sha256::Hash::hash(&src.updates.last().unwrap().message).to_byte_array();
    stage(src, op, tip - 1, &signers);
    let (spec, address, script, refs) = vault(src, op);
    let pays = |sats: u64, script_pubkey: ScriptBuf| bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(sats),
        script_pubkey,
    };
    let made = net.chain.confirm(Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::from_consensus(7),
        input: Vec::new(),
        output: vec![
            pays((RES + COL) / 1000, script),
            pays(e.amount / 1000, ScriptBuf::from_bytes(exit_address)),
        ],
    });
    let mut qb = begin(address, OutPoint::new(made, 0), &spec, refs, RES, COL);
    if let LedgerOperation::QuorumBegin {
        consumed_notice,
        migration_manifest,
        migration_receiver,
        migration_vout,
        exit_cutoff_height,
        ..
    } = &mut qb
    {
        *consumed_notice = Some(noticed);
        *migration_manifest = vec![e.clone()];
        *migration_receiver = Some(accept.operator_id);
        *migration_vout = Some(1);
        *exit_cutoff_height = Some(tip);
    }
    src.push(op, qb, tip, &signers);
    let proved = deposits_core::chain::verified_ledger(&src.updates, &hex::encode(src.id));
    let reach = proved.map(|l| l.history.len());
    assert_eq!(reach, Ok(src.updates.len()), "a chain anybody verifies");
    OutPoint::new(made, 1)
}

/// The notice and `QuorumBegin` anybody can sign under a ledger id `id`: `offered` noticed with
/// `accept`, `migrated` migrated at `out`, the source's vault said to be output 0 beside it.
pub(super) fn forged(
    id: [u8; 32],
    accept: &SignedLedgerUpdate,
    offered: &[ManifestEntry],
    migrated: &[ManifestEntry],
    out: OutPoint,
) -> Chain {
    let Ok(LedgerOperation::DormancyAccept { manifest_hash, .. }) =
        LedgerOperation::tlv_decode(&accept.message)
    else {
        panic!("not an accept")
    };
    let liar = kp(77);
    let mut c = Chain::open(&liar, "bcrt1qliar", 0, 0);
    c.id = id;
    let notice = LedgerOperation::DormancyNotice {
        rotation_height: 5,
        migration_receiver: Some(accept.operator_id),
        manifest_hash: Some(manifest_hash),
        migration_manifest: offered.to_vec(),
        dormancy_accept: Some(accept.tlv_encode()),
        premium: None,
        receiver_quorum_begin: None,
        skipped: Vec::new(),
    };
    c.push(&liar, notice, 1, &[]);
    let (spec, address, _, refs) = vault(&c, &liar);
    let mut qb = begin(address, OutPoint::new(out.txid, 0), &spec, refs, 0, 0);
    if let LedgerOperation::QuorumBegin {
        consumed_notice,
        migration_manifest,
        migration_receiver,
        migration_vout,
        ..
    } = &mut qb
    {
        let nu = c.updates.last().unwrap();
        *consumed_notice = Some(sha256::Hash::hash(&nu.message).to_byte_array());
        *migration_manifest = migrated.to_vec();
        *migration_receiver = Some(accept.operator_id);
        *migration_vout = Some(out.vout);
    }
    c.push(&liar, qb, 2, &[]);
    c
}

/// The notice and `QuorumBegin` `c` ends with.
pub(super) fn pair(c: &Chain) -> (Vec<u8>, Vec<u8>) {
    let is = |u: &&SignedLedgerUpdate| {
        matches!(
            LedgerOperation::tlv_decode(&u.message),
            Ok(LedgerOperation::DormancyNotice { .. })
        )
    };
    let notice = c.updates.iter().rfind(is).unwrap();
    (notice.tlv_encode(), c.updates.last().unwrap().tlv_encode())
}

/// A receiver's ledger, member `m` (and two who run no node) in its quorum, that has accepted `e`
/// of the source's, and the source's chain before it migrates.
struct Receiver {
    net: TestNet,
    m: TestNode,
    chain: Chain,
    src: Chain,
    e: ManifestEntry,
}

impl Receiver {
    async fn new() -> Self {
        let net = TestNet::new(100).await;
        let mut m = net.node(10).await;
        let seats: Vec<(Keypair, String)> = [m.kp, kp(11), kp(12)]
            .iter()
            .map(|k| (*k, hex::encode(Chain::open(k, "bcrt1qown", 0, 0).id)))
            .collect();
        let mut chain = with_vault(&net, &kp(1), "bcrt1qop", &seats, 5000, RES, COL);
        let e = entry(94, 420_000);
        let src = source(&net, &kp(40), &e);
        let LedgerOperation::QuorumBegin { reserves_id, .. } = chain.ops().pop().unwrap() else {
            panic!("no vault")
        };
        let spk = reserves_id
            .parse::<bitcoin::Address<_>>()
            .unwrap()
            .assume_checked()
            .script_pubkey();
        // a member that asks for more than the usual time to answer
        let mut asks = add(&chain, &kp(1), &kp(11), &seats[1].1, None);
        if let LedgerOperation::QuorumAddMember {
            service_response_blocks,
            ..
        } = &mut asks
        {
            *service_response_blocks = Some(76);
        }
        chain.push(&kp(1), asks, 90, &[&m.kp, &kp(11), &kp(12)]);
        let accept = LedgerOperation::DormancyAccept {
            premium_deposit: None,
            exit_address: spk.to_bytes(),
            expires_at_height: 400,
            manifest_hash: manifest_hash(std::slice::from_ref(&e)),
            offer_event_id: [0; 32],
            accepted_total: e.amount,
            source_ledger_id: Some(src.id),
        };
        chain.push(&kp(1), accept, 90, &[&m.kp, &kp(11), &kp(12)]);
        let mut own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
        own.push(
            &m.kp,
            LedgerOperation::QuorumJoin {
                operator_id: kp(1).public_key(),
                ledger_id: hex::encode(chain.id),
                membership_expires: 5000,
            },
            20,
            &[],
        );
        m.hold(&own);
        m.hold(&chain);
        m.start().await;
        Receiver { net, m, chain, src, e }
    }

    fn accept(&self) -> SignedLedgerUpdate {
        let is = |u: &&SignedLedgerUpdate| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DormancyAccept { .. })
            )
        };
        self.chain.updates.iter().rfind(is).unwrap().clone()
    }

    fn migrates(&mut self) -> OutPoint {
        let (accept, rqb) = (self.accept(), self.chain.updates[4].clone());
        let e = self.e.clone();
        migrates(&self.net, &mut self.src, &kp(40), &accept, &rqb, &e)
    }

    fn signs(&mut self, op: LedgerOperation, height: u32) {
        let m = self.m.kp;
        self.chain.push(&kp(1), op, height, &[&m, &kp(11), &kp(12)]);
    }

    /// An update the receiver signs long after the migration, which everyone holds.
    fn goes_on(&mut self) {
        self.net.mine(80, &[&self.m]);
        self.signs(
            LedgerOperation::QuorumJoin {
                operator_id: kp(1).public_key(),
                ledger_id: "x".into(),
                membership_expires: 5000,
            },
            180,
        );
        self.m.hold(&self.chain);
    }

    fn proof(&self, (notice, qb): (Vec<u8>, Vec<u8>)) -> FraudProof {
        FraudProof {
            proof_type: FraudProofType::UncreditedOnchainPayment,
            accused: kp(1).public_key().to_string(),
            ledger_id: hex::encode(self.chain.id),
            evidence: FraudEvidence::UncreditedMigration {
                source_notice_update: hex::encode(notice),
                source_qb_update: hex::encode(qb),
                proof_update: hex::encode(self.chain.updates.last().unwrap().tlv_encode()),
                confirmed_at_block_hash: FakeChain::hash_at(100),
                source_chain: Vec::new(),
            },
        }
    }

    async fn receives(&self, proof: &FraudProof) -> bool {
        let said = crate::nostr::FraudProofEvent {
            broadcast: FraudBroadcast {
                embedding: None,
                causal_chain: vec![],
                proof: proof.clone(),
            },
            event_id: String::new(),
            sender: String::new(),
        };
        self.m.node.handle_fraud_proof(said).await;
        self.disputes()
    }

    /// Whether the member disputes once its watch has passed over what it waits for.
    async fn driven(&self, p: &FraudProof) -> bool {
        assert!(!self.disputes(), "{:?}", p.proof_type);
        self.m.node.drive_accusations().await;
        self.disputes()
    }

    fn disputes(&self) -> bool {
        let id = hex::encode(self.chain.id);
        let ledgers = self.m.node.handler.ledgers.lock().unwrap();
        ledgers.keys().any(|k| k.starts_with(&id) && *k != id)
    }

    fn parked(&self) -> usize {
        self.m.node.parked_fraud_proofs.lock().unwrap().len()
    }

    async fn publish(&self, c: &Chain) {
        for u in &c.updates {
            let sent = self.m.node.nostr.broadcast_ledger_update_at(u, None).await;
            sent.unwrap();
        }
        // a publish returns once the update is on its socket, and what is judged is read over another
        let id = hex::encode(c.id);
        for _ in 0..100 {
            let got = self.m.node.fetch_ledger_updates_paginated_filtered(&id, &[]).await;
            if got.len() == c.updates.len() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("the relay never served all of it");
    }
}

/// A receiver that credited its migration, and a stranger's own notice and `QuorumBegin` carrying
/// the same accept: each was enough to have every member confiscate the receiver's vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_receiver_is_not_framed() {
    let mut w = Receiver::new().await;
    let made = w.migrates();
    let (source_notice_update, source_qb_update) = pair(&w.src);
    let credit = LedgerOperation::MigrationCredit {
        source_notice_update,
        source_qb_update,
        confiscation_tx: None,
    };
    w.signs(credit, 100);
    let tx = w.net.chain.get_tx(&made.txid).unwrap().unwrap();
    let spk = tx.output[1].script_pubkey.clone();
    let own = w.net.chain.fund(spk, 400);
    w.goes_on();
    w.publish(&w.src).await;
    let (accept, real, lie) = (w.accept(), [w.e.clone()], [entry(77, 400_000)]);
    for (what, c) in [
        ("a ledger of its own", forged([0xba; 32], &accept, &lie, &lie, own)),
        ("the source's id", forged(w.src.id, &accept, &lie, &lie, own)),
        ("the accepted manifest", forged(w.src.id, &accept, &real, &lie, own)),
        ("the real output, signed for again", forged(w.src.id, &accept, &real, &lie, made)),
    ] {
        assert!(!w.receives(&w.proof(pair(&c))).await, "{what}");
        assert_eq!(w.parked(), 0, "{what}: refused, not kept");
    }
    assert!(!w.receives(&w.proof(pair(&w.src))).await, "credited");
}

/// One that did not credit it is convicted, on the source ledger's own chain: from the relays, or
/// brought with the proof when they withhold it. Without either there is no verdict, and the proof
/// is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receiver_that_credits_nothing_is_convicted_on_its_sources_chain() {
    for carried in [false, true] {
        let mut w = Receiver::new().await;
        w.migrates();
        w.goes_on();
        let mut p = w.proof(pair(&w.src));
        assert!(!w.receives(&p).await, "the source is not read");
        assert_eq!(w.parked(), 1);
        if carried {
            let hash = p.proof_hash();
            p = p.with_source_chain(&w.src.updates);
            let FraudEvidence::UncreditedMigration { source_chain, .. } = &p.evidence else {
                panic!("a migration proof")
            };
            assert_eq!(source_chain.len(), w.src.updates.len());
            assert_eq!(p.proof_hash(), hash);
        } else {
            w.publish(&w.src).await;
        }
        if carried {
            // what governs the window is older than what memory holds of the ledger
            w.m.keep_only_the_newest(&hex::encode(w.chain.id));
        }
        // its window to answer runs from here, the first time this member could judge it
        assert!(!w.receives(&p).await, "its window is open");
        let window = deposits_core::fraud::answer_window(&p, &w.chain.updates);
        assert_eq!(window, 76, "its own terms, not the usual 72");
        w.net.mine(window - 1, &[&w.m]);
        assert!(!w.driven(&p).await, "nor a block before it closes");
        // a member that restarts remembers when it was
        *w.m.node.accusations.lock().unwrap() = None;
        w.net.mine(1, &[&w.m]);
        assert!(w.driven(&p).await, "carried: {carried}");
    }
}

/// One unpaid migration is accused once, however many updates the accused signs after it, and its window
/// is the first one's. An entry that an older build filed by proof is found again. And where the proof held
/// brings no source chain and the source cannot be read when the window closes, that refuses nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_migration_is_accused_once() {
    let mut w = Receiver::new().await;
    w.migrates();
    w.goes_on();
    let bare = w.proof(pair(&w.src));
    let whole = bare.clone().with_source_chain(&w.src.updates);
    assert!(!w.receives(&whole).await);
    let until = |w: &Receiver| {
        w.m.node.with_accusations(|held| {
            assert_eq!(held.len(), 1);
            (held.values().next().unwrap().until, false)
        })
    };
    let first = until(&w);
    w.net.mine(5, &[&w.m]);
    let joins = LedgerOperation::QuorumJoin {
        operator_id: kp(2).public_key(),
        ledger_id: "y".into(),
        membership_expires: 5000,
    };
    w.signs(joins, 200);
    w.m.hold(&w.chain);
    let later = w.proof(pair(&w.src)).with_source_chain(&w.src.updates);
    assert_ne!(later.proof_hash(), whole.proof_hash());
    assert!(!w.receives(&later).await);
    assert_eq!(until(&w), first);

    // as an older build left it: two entries, by proof, the later first
    let path = w.m.node.data_dir.join("accusations.json");
    let held: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut a = held.as_object().unwrap().values().next().unwrap().clone();
    a["broadcast"]["proof"] = serde_json::to_value(&bare).unwrap();
    let mut b = a.clone();
    b["until"] = (first + 20).into();
    let old = serde_json::json!({ hex::encode(later.proof_hash()): b, hex::encode(bare.proof_hash()): a });
    std::fs::write(&path, old.to_string()).unwrap();
    *w.m.node.accusations.lock().unwrap() = None;
    assert_eq!(until(&w), first);

    w.net.mine(first, &[&w.m]);
    assert!(!w.driven(&bare).await, "the source cannot be read: held");
    assert_eq!(until(&w), first);
    w.publish(&w.src).await;
    w.net.mine(1, &[&w.m]);
    assert!(w.driven(&bare).await, "it can, and the proof stands");
}

/// A `MigrationCredit` recorded after the proof update, and after the proof was judged, answers it.
/// A `DisputeEnter` is judged on the chain it forked from, which nothing signed later changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_credit_answers_the_proof() {
    let mut w = Receiver::new().await;
    w.migrates();
    w.goes_on();
    let p = w.proof(pair(&w.src)).with_source_chain(&w.src.updates);
    assert!(!w.receives(&p).await);
    let forked_at = w.chain.updates.last().unwrap().sequence_number;
    let (source_notice_update, source_qb_update) = pair(&w.src);
    let credit = LedgerOperation::MigrationCredit {
        source_notice_update,
        source_qb_update,
        confiscation_tx: None,
    };
    w.signs(credit, 181);
    w.m.hold(&w.chain);
    let b = FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof: p.clone(),
    };
    let grounds = |lvs| w.m.node.verify_fraud_grounds(&b, lvs);
    assert_eq!(grounds(forked_at).await, Ok(()));
    let no = grounds(forked_at + 1).await.unwrap_err();
    assert!(no.contains("credited"), "{no}");
    w.net.mine(200, &[&w.m]);
    assert!(!w.driven(&p).await, "credited before its window closed");
    assert!(!w.receives(&p).await, "nor when it is told again");
}

/// The chain the relays give of a ledger its reader holds no replica of is its operator's, whatever
/// a stranger that "acquired" it added.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_custody_change_does_not_move_the_chain_read() {
    let mut w = Receiver::new().await;
    w.migrates();
    let mut c = w.src.clone();
    let liar = kp(77);
    let qb = c.ops().pop().unwrap();
    let seq = c.updates.last().unwrap().sequence_number;
    for op in [
        LedgerOperation::DisputeEnter {
            last_valid_sequence: seq,
            reason: "quorum_expired".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: None,
            fraud_proof: None,
        },
        LedgerOperation::DisputeAcquire {
            new_custodian: liar.public_key(),
            claim_txid: [0xc1; 32],
            new_reserves_address: "bcrt1qx".into(),
            confiscation_txid: None,
        },
        qb,
    ] {
        c.push(&liar, op, 100, &[]);
    }
    w.publish(&c).await;
    let id = hex::encode(c.id);
    let all = w.m.node.fetch_ledger_updates_paginated_filtered(&id, &[]).await;
    assert_eq!(all.len(), c.updates.len(), "the relays serve the stranger's too");
    let hashes = |c: &[SignedLedgerUpdate]| c.iter().map(|u| u.chain_hash()).collect::<Vec<_>>();
    assert_eq!(hashes(&w.m.node.receiver_history(&id).await), hashes(&w.src.updates));
}

/// An operator signs its own ad again at every start. It took the newest ad anyone had published for
/// its ledger and signed that, with the stranger's delegate key (whose answers wallets then take as the
/// operator's), reserves address and fees in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_signs_no_strangers_ad_for_its_ledger() {
    let net = TestNet::new(1010).await;
    let mut n = net.node(1).await;
    let c = with_vault(&net, &n.kp, "bcrt1qad", &seats(), 9000, RES, COL);
    n.hold(&c);
    n.start().await;
    let (id, stranger) = (hex::encode(c.id), kp(88));
    let by_anyone = |k: Keypair| crate::nostr::NostrTransport::new(k.secret_key(), vec![net.relay.clone()]);
    let theirs = by_anyone(stranger).await.unwrap();
    let mut ad = crate::nostr::LedgerAdvertisement::new(
        id.clone(),
        n.pk().to_string(),
        "bcrt1qstranger".into(),
        "regtest".into(),
    );
    ad.delegate_pubkey = hex::encode(stranger.public_key().serialize());
    ad.deposit_fee_bps = 9_999;
    ad.description = Some("pay here".into());
    theirs.publish_ledger_advertisement(&ad).await.unwrap();

    assert!(crate::node_cli::republish_ledger_advertisements(&n.node).await >= 1);

    let author = nostr_sdk::PublicKey::from_slice(&n.pk().x_only_public_key().0.serialize()).unwrap();
    let reader = by_anyone(kp(89)).await.unwrap();
    let signed = reader.fetch_ledger_advertisement_by(&id, author).await.unwrap().unwrap();
    let ours = n.node.nostr.delegate_pubkey().expect("a delegate key");
    assert_eq!(signed.delegate_pubkey, hex::encode(ours.serialize()));
    assert_eq!(signed.operator_pubkey, n.pk().to_string());
    assert_ne!(signed.reserves_address, "bcrt1qstranger");
    assert_ne!(signed.deposit_fee_bps, 9_999);
    assert_eq!(signed.description, None);
}

/// Nothing that comes while an accused has its window to answer ends the accusation: not a copy of
/// the proof with anything spoiled that its hash leaves out, whether it came before or after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spoiled_copy_ends_no_accusation() {
    let mut lost = Vec::new();
    let mut tried = 0;
    for n in 0.. {
        let mut w = Receiver::new().await;
        w.migrates();
        w.goes_on();
        let p = w.proof(pair(&w.src)).with_source_chain(&w.src.updates);
        let b = FraudBroadcast {
            embedding: None,
            causal_chain: vec![],
            proof: p.clone(),
        };
        let copies = super::offer_evidence_tests::spoiled(&b);
        let Some((field, copy)) = copies.get(n / 2) else {
            break;
        };
        tried += 1;
        let order = if n % 2 == 0 { [&b, copy] } else { [copy, &b] };
        for b in order {
            let fp = crate::nostr::FraudProofEvent {
                broadcast: b.clone(),
                event_id: String::new(),
                sender: String::new(),
            };
            w.m.node.handle_fraud_proof(fp).await;
        }
        w.net.mine(200, &[&w.m]);
        if !w.driven(&p).await {
            lost.push(format!("{field}, {}", ["after", "before"][n % 2]));
        }
    }
    assert!(tried >= 8, "{tried}");
    assert!(lost.is_empty(), "{tried} tried, lost: {lost:#?}");
}

/// A member that was down, or whose chain did not answer, long past the window still judges the
/// accusation it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accusation_is_held_until_it_is_judged() {
    let mut w = Receiver::new().await;
    w.migrates();
    w.goes_on();
    let p = w.proof(pair(&w.src)).with_source_chain(&w.src.updates);
    assert!(!w.receives(&p).await);
    w.net.mine(500, &[&w.m]);
    w.net.chain.blind.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(!w.driven(&p).await, "the chain does not answer");
    w.net.mine(1, &[&w.m]);
    w.net.chain.blind.store(false, std::sync::atomic::Ordering::Relaxed);
    assert!(w.driven(&p).await);
}

/// A proof that takes longer than the loop has for it is verified beside the loop and then acted
/// on. It was dropped, each time it came. The source's chain is what takes long, and is asked for
/// last: a proof false on its face, which anyone can make of any long ledger, reads none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_that_takes_long_is_judged_beside_the_loop() {
    use std::time::Duration;
    let mut w = Receiver::new().await;
    w.migrates();
    w.goes_on();
    let p = w.proof(pair(&w.src)).with_source_chain(&w.src.updates);
    let node = &w.m.node;
    node.aside.lock().unwrap().in_loop = Some(Duration::ZERO);
    let event = |proof: &FraudProof| crate::nostr::FraudProofEvent {
        broadcast: FraudBroadcast {
            embedding: None,
            causal_chain: vec![],
            proof: proof.clone(),
        },
        event_id: "e".into(),
        sender: String::new(),
    };
    let held = |node: &crate::Node| node.with_accusations(|held| (held.len(), false));

    let mut false_one = p.clone();
    let FraudEvidence::UncreditedMigration {
        confirmed_at_block_hash,
        ..
    } = &mut false_one.evidence
    else {
        unreachable!()
    };
    *confirmed_at_block_hash = [9; 32];
    node.judge_in_time(event(&false_one)).await;
    assert_eq!(node.beside_the_loop(), 0, "refused, and nothing read for it");

    node.judge_in_time(event(&p)).await;
    assert_eq!(node.beside_the_loop(), 1);
    assert_eq!(held(node), 0);
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while held(node) == 0 {
        assert!(std::time::Instant::now() < until);
        node.drive_aside();
        match node.next_fraud_proof() {
            Some(fp) => node.judge_in_time(fp).await,
            None => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
}

/// One read on the relays after a restart, the same: until it is judged the mark of what was read
/// stays, so that the next restart reads it again. It had 30 seconds, and was lost when they ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missed_proof_that_takes_long_is_read_again_until_it_is_judged() {
    let mut w = Receiver::new().await;
    w.migrates();
    w.goes_on();
    let p = w.proof(pair(&w.src)).with_source_chain(&w.src.updates);
    let node = &w.m.node;
    let broadcast = FraudBroadcast {
        embedding: None,
        causal_chain: vec![],
        proof: p,
    };
    node.nostr.broadcast_fraud_proof(&broadcast).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let mark = node.data_dir.join("read_through");
    let _ = std::fs::remove_file(&mark);
    node.missed_proofs_handled.lock().unwrap().clear();
    node.aside.lock().unwrap().in_loop = Some(std::time::Duration::ZERO);
    for _ in 0..2 {
        assert!(!node.read_missed_proofs().await);
        assert_eq!(node.beside_the_loop(), 1);
        assert!(!mark.exists());
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while node.is_aside(&broadcast) {
        assert!(std::time::Instant::now() < until);
        node.drive_aside();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!node.read_missed_proofs().await, "verified, and not acted on");
    node.judge_in_time(node.next_fraud_proof().unwrap()).await;
    assert!(node.read_missed_proofs().await);
    assert!(mark.exists());
}

/// However many proofs come, the loop has three quarters of its time for all else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn judging_proofs_takes_a_quarter_of_the_loop() {
    use std::time::Duration;
    let w = Receiver::new().await;
    assert!(!w.m.node.rests_from_judging());
    w.m.node.rest_from_judging(Duration::from_millis(400));
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(w.m.node.rests_from_judging());
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!w.m.node.rests_from_judging());
}

impl Receiver {
    /// The source's ledger goes on for `n` updates.
    fn source_is_long(&mut self, n: usize) {
        let keys: Vec<Keypair> = seats().into_iter().map(|(k, _)| k).collect();
        let signers: Vec<&Keypair> = keys.iter().collect();
        let pad = LedgerOperation::QuorumJoin {
            operator_id: kp(1).public_key(),
            ledger_id: "x".into(),
            membership_expires: 5000,
        };
        for i in 0..n {
            self.src.push(&kp(40), pad.clone(), 24 + (i * 60 / n) as u32, &signers);
        }
    }

    /// The relay holds `updates`, ten to a second.
    async fn relay_holds(&self, updates: &[SignedLedgerUpdate]) {
        for u in updates {
            let at = 1_700_000_000 + u.sequence_number / 10;
            self.m.node.nostr.broadcast_ledger_update_at(u, Some(at)).await.unwrap();
        }
    }

    /// What the member answers the receiver asking it to cosign the credit of the migration, in
    /// the time it has for that, or that it did not.
    async fn cosigns_the_credit(&self) -> Result<(), String> {
        let (source_notice_update, source_qb_update) = pair(&self.src);
        let credit = LedgerOperation::MigrationCredit {
            source_notice_update,
            source_qb_update,
            confiscation_tx: None,
        };
        let mut next = self.chain.clone();
        next.push(&kp(1), credit, self.net.chain.tip(), &[]);
        let u = next.updates.last().unwrap();
        let request = crate::nostr::LedgerRequest {
            action: "cosign_update".into(),
            ledger_id: hex::encode(self.chain.id),
            params: serde_json::json!({
                "sequence_number": u.sequence_number,
                "cosign_data_hex": hex::encode(u.cosign_data()),
                "content_hash_hex": hex::encode(u.content_hash),
                "message_type": u.message_type,
            }),
            event_id: String::new(),
            sender: hex::encode(kp(1).x_only_public_key().0.serialize()),
            timestamp: 0,
            gift_wrap_sender: None,
            subkey_account: None,
            subkey_attestation: None,
            addressee: None,
        };
        let budget = std::time::Duration::from_secs(crate::Node::COSIGN_WORKER_BUDGET_SECS);
        match tokio::time::timeout(budget, self.m.node.process_cosign_request(&request)).await {
            Ok((true, ..)) => Ok(()),
            Ok((_, _, e)) => Err(e.unwrap_or_default()),
            Err(_) => Err("no answer".into()),
        }
    }
}

/// A source too long to be read while a member is asked to cosign the credit of a migration from
/// it: the reading goes on, the member says so at once, and has it when it is asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_credit_of_a_migration_from_a_long_ledger_is_cosigned() {
    let mut w = Receiver::new().await;
    w.migrates();
    w.publish(&w.src).await;
    let slow = std::time::Duration::from_secs(crate::Node::COSIGN_WORKER_BUDGET_SECS + 2);
    *w.m.node.slow_reads.lock().unwrap() = Some(slow);
    let mut said = Vec::new();
    for _ in 0..4 {
        said.push(w.cosigns_the_credit().await);
        if said.last() == Some(&Ok(())) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    }
    let Some((Ok(()), before)) = said.split_last() else {
        panic!("never cosigned: {said:?}")
    };
    let waits = |s: &Result<(), String>| matches!(s, Err(e) if e.starts_with("not yet"));
    assert!(!before.is_empty() && before.iter().all(waits), "{said:?}");
}

/// The watch does not hold the loop while it judges an accusation whose source takes long to read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_accusation_is_judged_beside_the_loop() {
    for credited in [false, true] {
        let mut w = Receiver::new().await;
        w.migrates();
        w.goes_on();
        w.publish(&w.src).await;
        let p = w.proof(pair(&w.src));
        assert!(!w.receives(&p).await, "its window is open");
        if credited {
            let (source_notice_update, source_qb_update) = pair(&w.src);
            let credit = LedgerOperation::MigrationCredit {
                source_notice_update,
                source_qb_update,
                confiscation_tx: None,
            };
            w.signs(credit, 181);
            w.m.hold(&w.chain);
        }
        let window = deposits_core::fraud::answer_window(&p, &w.chain.updates);
        w.net.mine(window, &[&w.m]);
        let node = w.m.node.clone();
        *node.slow_reads.lock().unwrap() = Some(std::time::Duration::from_secs(4));
        node.aside.lock().unwrap().in_loop = Some(std::time::Duration::from_millis(500));
        let began = std::time::Instant::now();
        node.drive_accusations().await;
        assert!(began.elapsed() < std::time::Duration::from_secs(3), "the loop is held");
        let held = || node.accusations.lock().unwrap().as_ref().map_or(0, |a| a.len());
        for _ in 0..400 {
            node.drive_aside();
            node.drive_accusations().await;
            if held() == 0 || w.disputes() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(held(), usize::from(!credited), "credited: {credited}");
        assert_eq!(w.disputes(), !credited, "credited: {credited}");
    }
}

/// How long a source may be for a member to cosign the credit of a migration from it in time. By
/// hand, optimised: `... how_long_a_source_may_be -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn how_long_a_source_may_be() {
    for n in [1_000, 5_000, 10_000, 20_000] {
        let mut w = Receiver::new().await;
        w.source_is_long(n);
        w.migrates();
        w.relay_holds(&w.src.updates).await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let began = std::time::Instant::now();
        let read = w.m.node.source_chains(&hex::encode(w.src.id), Vec::new()).await;
        let (read, took) = (read.first().map_or(0, Vec::len), began.elapsed().as_secs_f64());
        eprintln!("SOURCE {n:5} updates, read {read}: {took:6.1} s");
        for turn in 1..=6 {
            let began = std::time::Instant::now();
            let said = w.cosigns_the_credit().await;
            let took = began.elapsed().as_secs_f64();
            eprintln!("SOURCE {n:5} updates, asked {turn}: {took:6.1} s {said:?}");
        }
    }
}

/// A challenge of a spend is answered while the watch of a migration reads the receiver's ledger,
/// which is as long as the receiver likes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_challenge_is_answered_while_a_watch_reads_a_long_ledger() {
    answered_meanwhile(0, std::time::Duration::from_secs(20)).await;
}

/// The same with a ledger that is long: 50,000 updates, a minute's reading. By hand, optimised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn a_challenge_is_answered_while_fifty_thousand_updates_are_read() {
    answered_meanwhile(50_000, std::time::Duration::ZERO).await;
}

/// The receiver's ledger goes on for `n` updates, and to read it takes `slow` more.
async fn answered_meanwhile(n: usize, slow: std::time::Duration) {
    use std::time::{Duration, Instant};
    let mut w = Receiver::new().await;
    w.migrates();
    for i in 0..n {
        let op = LedgerOperation::QuorumJoin {
            operator_id: kp(1).public_key(),
            ledger_id: "x".into(),
            membership_expires: 5000,
        };
        w.signs(op, 100 + (i * 60 / n) as u32);
    }
    w.relay_holds(&w.chain.updates).await;
    let mut sm = w.net.node(41).await;
    sm.hold(&w.src);
    sm.start().await;
    let node = sm.node.clone();
    *node.slow_reads.lock().unwrap() = Some(slow);
    let (id, begun) = (hex::encode(w.src.id), w.src.updates.last().unwrap());
    let op = LedgerOperation::tlv_decode(&begun.message).unwrap();
    let spend = hex::encode(deposits_core::vault_spend::quorum_begin_rungs(&op)[0]);
    let anchor = hex::encode(begun.previous_hash);
    node.drive_watches();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let began = Instant::now();
    let nostr = &w.m.node.nostr;
    let kind = deposits_nostr::KIND_SPEND_CHALLENGE;
    nostr.publish_spend_challenge_event(kind, &id, &spend, &anchor, &[]).await.unwrap();
    loop {
        // a minute later
        *node.handler.challenge_answer_pass.lock().unwrap() = None;
        node.drive_watches();
        let by = [node.node_id.x_only_public_key().0.serialize()];
        if !nostr.fetch_challenge_answers(&id, &by, None).await.unwrap().is_empty() {
            break;
        }
        assert!(began.elapsed() < Duration::from_secs(12), "the answer waits for the watch");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let answered = began.elapsed();
    assert!(node.is_reading(&hex::encode(w.chain.id)), "the ledger is still being read");
    let began = Instant::now();
    node.drive_migration_watch().await;
    assert!(began.elapsed() < Duration::from_secs(8), "{:?}", began.elapsed());
    eprintln!("ANSWERED after {answered:?}, {n} updates being read");
}

/// The operator about to be disputed picked the ledger its accept names. An arm does not hold the
/// loop while that is read, records the migration once it is, and does not wait past its window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_arm_waits_for_a_long_source_and_not_past_its_window() {
    use std::time::{Duration, Instant};
    for late in [false, true] {
        let mut w = Receiver::new().await;
        w.migrates();
        w.publish(&w.src).await;
        *w.m.node.slow_reads.lock().unwrap() = Some(Duration::from_secs(12));
        let (id, tip) = (hex::encode(w.chain.id), w.chain.updates.len() as u64 - 1);
        let arm = || async {
            let began = Instant::now();
            let on = [7; 32];
            let said = w.m.node.auto_arm_for_dispute_on_proof(&id, tip, on, "equivocation").await;
            assert!(began.elapsed() < Duration::from_secs(10), "the loop is held");
            said.unwrap_err().to_string()
        };
        let recorded = || {
            let ledgers = w.m.node.handler.ledgers.lock().unwrap();
            let fork = ledgers.iter().find(|(k, _)| k.starts_with(&id) && **k != id).unwrap().1;
            let fork = fork.read().unwrap();
            super::test_net::ops(&fork.history)
                .iter()
                .any(|o| matches!(o, LedgerOperation::ObligationRecord { .. }))
        };
        let said = arm().await;
        assert!(said.contains("not arming") && said.contains("is being read"), "{said}");
        assert!(!recorded());
        if late {
            w.net.mine(400, &[&w.m]);
            *w.m.node.slow_reads.lock().unwrap() = Some(Duration::from_secs(60));
        } else {
            tokio::time::sleep(Duration::from_secs(9)).await;
        }
        // what it still lacks is a coin to pledge
        let said = arm().await;
        assert!(said.contains("replacement collateral"), "late: {late}: {said}");
        assert_eq!(recorded(), !late);
    }
}

async fn held_for<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
    let began = std::time::Instant::now();
    let out = f.await;
    eprintln!("HELD {what}: {:.1} s", began.elapsed().as_secs_f64());
    out
}

/// `n` updates of `c`'s tag, all authentic: a key of its own signs them.
fn filler(c: &Chain, n: usize) -> Chain {
    let liar = kp(66);
    let mut f = Chain::open(&liar, "bcrt1qfiller", 0, 0);
    f.id = c.id;
    for i in 0..n {
        f.push(
            &liar,
            LedgerOperation::QuorumJoin {
                operator_id: kp(1).public_key(),
                ledger_id: "x".into(),
                membership_expires: 5000,
            },
            20 + (i % 60) as u32,
            &[],
        );
    }
    f
}

/// How long a pass takes that reads a ledger its node does not hold. By hand, optimised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn how_long_the_watches_take() {
    for n in [0, 10_000, 50_000] {
        // the member of the source watches whether the receiver, whose ledger is long, credits it
        let mut w = Receiver::new().await;
        w.migrates();
        for i in 0..n {
            let op = LedgerOperation::QuorumJoin {
                operator_id: kp(1).public_key(),
                ledger_id: "x".into(),
                membership_expires: 5000,
            };
            w.signs(op, 100 + (i * 60 / n.max(1)) as u32);
        }
        w.relay_holds(&w.chain.updates).await;
        let mut sm = w.net.node(41).await;
        sm.hold(&w.src);
        sm.start().await;
        for turn in 1..=2 {
            let what = format!("{n} updates, migration watch, pass {turn}");
            held_for(&what, sm.node.drive_migration_watch()).await;
        }

        // the same with a short ledger and a stranger's updates under its tag
        let mut w = Receiver::new().await;
        w.migrates();
        w.relay_holds(&w.chain.updates).await;
        w.relay_holds(&filler(&w.chain, n).updates).await;
        let mut sm = w.net.node(41).await;
        sm.hold(&w.src);
        sm.start().await;
        for turn in 1..=2 {
            let what = format!("{n} updates of a stranger's, migration watch, pass {turn}");
            held_for(&what, sm.node.drive_migration_watch()).await;
        }

        // a member about to arm against an operator whose accept names a long source
        let mut w = Receiver::new().await;
        w.source_is_long(n.max(1));
        w.relay_holds(&w.src.updates).await;
        let (id, tip) = (hex::encode(w.chain.id), w.chain.updates.len() as u64 - 1);
        let arming = w.m.node.auto_arm_for_dispute_on_proof(&id, tip, [7; 32], "equivocation");
        let said = held_for(&format!("{n} updates, arming"), arming).await;
        eprintln!("     arming said {:?}", said.map_err(|e| e.to_string()));
    }
}
