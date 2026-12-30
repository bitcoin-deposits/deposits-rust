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

use super::acquisition_tests::VaultSpec;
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
    super::acquisition_tests::stage_standbys(c, by, seats().len(), height, signers);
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
        skipped: Vec::new(),
        rotation_height: tip - 1,
        migration_receiver: Some(accept.operator_id),
        manifest_hash: Some(manifest_hash(std::slice::from_ref(e))),
        migration_manifest: vec![e.clone()],
        dormancy_accept: Some(accept.tlv_encode()),
        premium: None,
        receiver_quorum_begin: Some(rqb.tlv_encode()),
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
        skipped: Vec::new(),
        rotation_height: 5,
        migration_receiver: Some(accept.operator_id),
        manifest_hash: Some(manifest_hash),
        migration_manifest: offered.to_vec(),
        dormancy_accept: Some(accept.tlv_encode()),
        premium: None,
        receiver_quorum_begin: None,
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
        let begins = |u: &&SignedLedgerUpdate| {
            matches!(LedgerOperation::tlv_decode(&u.message), Ok(LedgerOperation::QuorumBegin { .. }))
        };
        let rqb = self.chain.updates.iter().find(begins).unwrap().clone();
        let accept = self.accept();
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
        // under DEP-23: it holds grounds for a removal (§5), and forks nothing
        let id = hex::encode(self.chain.id);
        crate::node::one_vault::removal_grounds(&self.m.node.data_dir, &id).is_some()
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
    // and one whose proof is none any more (a hex digit in upper case): that one is lost, not all
    let mut unread = a.clone();
    let accused = unread["broadcast"]["proof"]["accused"].as_str().unwrap().to_uppercase();
    assert_ne!(accused, accused.to_lowercase());
    unread["broadcast"]["proof"]["accused"] = accused.into();
    let old = serde_json::json!({
        hex::encode(later.proof_hash()): b, hex::encode(bare.proof_hash()): a, "ff": unread,
    });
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

/// An admin request as the operator's own key sends it.
fn admin(n: &TestNode, action: &str, params: serde_json::Value) -> crate::nostr::LedgerRequest {
    let mut r: crate::nostr::LedgerRequest =
        serde_json::from_value(serde_json::json!({"action": action, "ledger_id": "", "params": params})).unwrap();
    r.gift_wrap_sender = Some(hex::encode(n.pk().x_only_public_key().0.serialize()));
    r
}

/// Review of 98b1fa7 (its probe, with what must hold): an operator retracts its active ledger's
/// advert. The node's own periodic republish found no advert and "published a first ad with default
/// terms": the advert was back within ten minutes. It stays down now, through the republish and a
/// restart, the reply and the status say so, and an explicit `advertise set` brings it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retracted_advert_is_not_put_back_by_the_republish_nor_after_a_restart() {
    let net = TestNet::new(1011).await;
    let mut n = net.node(1).await;
    let c = with_vault(&net, &n.kp, "bcrt1qad", &seats(), 9000, RES, COL);
    n.hold(&c);
    n.start().await;
    let id = hex::encode(c.id);
    crate::node_cli::republish_ledger_advertisements(&n.node).await;
    let author = nostr_sdk::PublicKey::from_slice(&n.pk().x_only_public_key().0.serialize()).unwrap();
    let reader = crate::nostr::NostrTransport::new(kp(89).secret_key(), vec![net.relay.clone()]).await.unwrap();
    let wait = || tokio::time::sleep(std::time::Duration::from_millis(500));
    wait().await;
    let there = || async { reader.fetch_ledger_advertisement_by(&id, author).await.unwrap().is_some() };
    assert!(there().await, "advertised at first");

    let (ok, reply, why) = n.node.process_advertise_retract_request(&admin(&n, "advertise_retract", serde_json::json!({"ledger_id": id}))).await;
    assert!(ok, "{why:?}");
    let reply: serde_json::Value = serde_json::from_str(&reply.unwrap()).unwrap();
    assert_eq!((reply["advertised"].as_bool(), reply["retracted_by_operator"].as_bool()), (Some(false), Some(true)), "{reply}");
    wait().await;
    assert!(!there().await, "retracted");

    let k = crate::node_cli::republish_ledger_advertisements(&n.node).await;
    wait().await;
    assert_eq!((k, there().await), (0, false), "the periodic republish leaves a retracted advert down");
    let status = |n: &TestNode| {
        let (node, req, id) = (n.node.clone(), admin(n, "advertise_status", serde_json::json!({})), id.clone());
        async move {
            let (_, body, _) = node.process_advertise_status_request(&req).await;
            let body: serde_json::Value = serde_json::from_str(&body.unwrap()).unwrap();
            let ad = body["ads"].as_array().unwrap().iter().find(|a| a["ledger_id"] == id.as_str()).unwrap().clone();
            (ad["advertised"].as_bool().unwrap(), ad["retracted_by_operator"].as_bool())
        }
    };
    assert_eq!(status(&n).await, (false, Some(true)));

    // the node is stopped and started again on the same data directory
    drop(n);
    let mut n = net.node(1).await;
    n.hold(&c);
    n.start().await;
    let k = crate::node_cli::republish_ledger_advertisements(&n.node).await;
    wait().await;
    assert_eq!((k, there().await), (0, false), "nor after a restart");
    assert_eq!(status(&n).await, (false, Some(true)));

    // the operator advertises again: that clears it
    let (ok, _, why) = n.node.process_advertise_set_request(&admin(&n, "advertise_set", serde_json::json!({"ledger_id": id, "annual_fee_bps": 150}))).await;
    assert!(ok, "{why:?}");
    wait().await;
    assert!(there().await, "advertised again at the operator's word");
    assert_eq!(status(&n).await, (true, Some(false)));
    assert_eq!(crate::node_cli::republish_ledger_advertisements(&n.node).await, 1);
}

/// The worse half: a relay that lost the advert, and a node started again. The republish found
/// nothing and published default terms in the operator's name over the fees it had set. It
/// publishes the terms the node holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_republish_publishes_the_terms_the_operator_set_and_not_defaults() {
    let net = TestNet::new(1012).await;
    let mut n = net.node(1).await;
    let c = with_vault(&net, &n.kp, "bcrt1qad", &seats(), 9000, RES, COL);
    n.hold(&c);
    n.start().await;
    let id = hex::encode(c.id);
    let (ok, _, why) = n.node.process_advertise_set_request(&admin(&n, "advertise_set", serde_json::json!({"ledger_id": id, "annual_fee_bps": 777, "withdrawal_fee_bps": 55}))).await;
    assert!(ok, "{why:?}");
    let author = nostr_sdk::PublicKey::from_slice(&n.pk().x_only_public_key().0.serialize()).unwrap();
    let reader = crate::nostr::NostrTransport::new(kp(89).secret_key(), vec![net.relay.clone()]).await.unwrap();
    let wait = || tokio::time::sleep(std::time::Duration::from_millis(500));
    wait().await;
    let terms = || async {
        let ad = reader.fetch_ledger_advertisement_by(&id, author).await.unwrap();
        ad.map(|a| (a.annual_fee_bps, a.withdrawal_fee_bps))
    };
    assert_eq!(terms().await, Some((777, 55)), "as the operator set them");

    // the relay loses the advert, and the node is started again
    super::test_net::lose(&net.relay, |e| e.kind.as_u16() == 39100);
    assert_eq!(terms().await, None, "lost");
    drop(n);
    let mut n = net.node(1).await;
    n.hold(&c);
    n.start().await;
    assert_eq!(crate::node_cli::republish_ledger_advertisements(&n.node).await, 1);
    wait().await;
    println!("REPUBLISH after the relay lost the advert and a restart: {:?}", terms().await);
    assert_eq!(terms().await, Some((777, 55)), "the terms held, not defaults");
}

/// A retraction, and new terms, that come while the republish is at work: the operator's word stands
/// on the relay, whichever came first (review 2026-12-24: a retraction up to 2 ms into the pass left
/// the advert up, marked retracted, and every later pass skipped it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operators_word_during_a_republish_stands() {
    let net = TestNet::new(1013).await;
    let mut n = net.node(1).await;
    let c = with_vault(&net, &n.kp, "bcrt1qad", &seats(), 9000, RES, COL);
    n.hold(&c);
    n.start().await;
    let id = hex::encode(c.id);
    let author = nostr_sdk::PublicKey::from_slice(&n.pk().x_only_public_key().0.serialize()).unwrap();
    let reader = crate::nostr::NostrTransport::new(kp(89).secret_key(), vec![net.relay.clone()]).await.unwrap();
    let set = |fee: u32| admin(&n, "advertise_set", serde_json::json!({"ledger_id": id, "annual_fee_bps": fee}));
    let mut left_up = Vec::new();
    for ms in [0u64, 1, 2, 3, 5, 10] {
        assert!(n.node.process_advertise_set_request(&set(100)).await.0);
        // (an advert is replaced only by one of a later second)
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let node = n.node.clone();
        let pass = tokio::spawn(async move { crate::node_cli::republish_ledger_advertisements(&node).await });
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
        let (ok, _, why) = n.node.process_advertise_retract_request(&admin(&n, "advertise_retract", serde_json::json!({"ledger_id": id}))).await;
        assert!(ok, "{why:?}");
        pass.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        if reader.fetch_ledger_advertisement_by(&id, author).await.unwrap().is_some() {
            left_up.push(ms);
        }
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    }
    assert!(left_up.is_empty(), "still served after a retraction begun so many ms into the pass: {left_up:?}");
    // a pass that began before new terms does not keep its own over them
    assert!(n.node.process_advertise_set_request(&set(100)).await.0);
    let before = n.node.held_adverts().unwrap()[&id].clone();
    assert!(n.node.process_advertise_set_request(&set(200)).await.0);
    n.node.note_republished(before.ad.as_ref().unwrap(), before.word).unwrap();
    assert_eq!(n.node.held_adverts().unwrap()[&id].ad.as_ref().unwrap().annual_fee_bps, 200);
}

/// A ledger whose quorum is not active: its advert is taken down once, not with a new deletion every
/// pass (review 2026-12-24), and it is advertised again, on the same terms, once it is active.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inactive_ledgers_advert_is_taken_down_once() {
    use nostr_sdk::prelude::*;
    let net = TestNet::new(1014).await;
    let mut n = net.node(1).await;
    let c = with_vault(&net, &n.kp, "bcrt1qad", &seats(), 9000, RES, COL);
    n.hold(&c);
    n.start().await;
    let id = hex::encode(c.id);
    let set = admin(&n, "advertise_set", serde_json::json!({"ledger_id": id, "annual_fee_bps": 321}));
    assert!(n.node.process_advertise_set_request(&set).await.0);
    let author = PublicKey::from_slice(&n.pk().x_only_public_key().0.serialize()).unwrap();
    let reader = crate::nostr::NostrTransport::new(kp(89).secret_key(), vec![net.relay.clone()]).await.unwrap();
    let state = |s: deposits_core::QuorumState| {
        n.node.handler.ledgers.lock().unwrap()[&id].write().unwrap().state.quorum_state = s;
    };
    let client = Client::default();
    client.add_relay(&net.relay).await.unwrap();
    client.connect().await;
    state(deposits_core::QuorumState::Expired);
    let mut deletions = Vec::new();
    for _ in 0..4 {
        assert_eq!(crate::node_cli::republish_ledger_advertisements(&n.node).await, 0);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let f = Filter::new().author(author).kind(Kind::EventDeletion);
        deletions.push(client.fetch_events(vec![f], Some(std::time::Duration::from_secs(5))).await.unwrap().len());
    }
    println!("DELETIONS after each pass: {deletions:?}");
    assert!(reader.fetch_ledger_advertisement_by(&id, author).await.unwrap().is_none(), "taken down");
    assert!(deletions[0] > 0 && deletions[3] == deletions[0], "{deletions:?}");
    state(deposits_core::QuorumState::Active);
    assert_eq!(crate::node_cli::republish_ledger_advertisements(&n.node).await, 1);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let ad = reader.fetch_ledger_advertisement_by(&id, author).await.unwrap().expect("advertised again");
    assert_eq!(ad.annual_fee_bps, 321, "on the terms it had");
}
