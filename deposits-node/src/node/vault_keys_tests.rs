//! Under one vault (DEP-23) the checks merge9 made "by party" know the vault's keys: who may
//! record, the set a record's cosignatures are judged against (§4), the script a `QuorumBegin`
//! declares (§3), and what a key reads before it attests an operator absent (§10).

use super::acquisition_tests::{kp, standbys, with_vault};
use super::named_dispute_tests::state;
use super::one_vault::absence_read;
use super::test_net::{Chain, TestNet};
use bitcoin::secp256k1::{Keypair, PublicKey};
use deposits_core::acceptance::may_follow;
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode};
use deposits_core::types::AllowAll;

const OP: u8 = 70;

fn other(k: &PublicKey) -> PublicKey {
    let mut b = k.serialize();
    b[0] ^= 1;
    PublicKey::from_slice(&b).unwrap()
}

async fn ledger() -> (TestNet, Chain, [Keypair; 3], Vec<Keypair>) {
    let net = TestNet::new(100).await;
    let members = [kp(11), kp(12), kp(13)];
    let seats: Vec<_> = members.iter().map(|k| (*k, "cd".repeat(32))).collect();
    let c = with_vault(&net, &kp(OP), "bcrt1qvaultkeys", &seats, 9000, 20_000_000, 30_000_000);
    let spare = standbys(3).into_iter().map(|(k, _)| k).collect();
    (net, c, members, spare)
}

/// A removal nobody would fold (its amounts are nothing), which is enough to ask who may record
/// and cosign it: those checks come first.
pub(super) fn removal() -> LedgerOperation {
    LedgerOperation::QuorumRemoval {
        reserves_id: String::new(),
        spending_txid: [1; 32],
        new_outpoint_txid: [1; 32],
        new_outpoint_vout: 0,
        amount: 0,
        ledger_hash: [0; 32],
        quorum_members: Vec::new(),
        quorum_standbys: Vec::new(),
        collateral_amount: 0,
        splice_in_outpoint: None,
        splice_in_amount: None,
        rotation_rungs: Vec::new(),
        removed_keys: Vec::new(),
        removal_proofs: None,
        vacate_reason: Some(3),
        vacate_height: None,
        uncredited: Vec::new(),
    }
}

fn next(c: &Chain, by: &Keypair, op: LedgerOperation, cosigners: &[&Keypair]) -> SignedLedgerUpdate {
    let mut c = c.clone();
    c.push(by, op, 100, cosigners);
    c.updates.pop().unwrap()
}

/// What `apply_signed` refuses `u` for.
fn refused(c: &Chain, u: &SignedLedgerUpdate) -> String {
    match state(c).apply_signed(u, &AllowAll) {
        Err(deposits_core::DepositsError::ProtocolViolation { violation_type, .. }) => violation_type,
        Err(e) => e.to_string(),
        Ok(_) => "taken".into(),
    }
}

/// §4: "T distinct keys of the ledger's current vault, members and standbys alike", and nobody
/// else's cosignature. The door merge9 built (`acceptance::may_follow`) and the fold
/// (`apply_signed`) judged every update against the members alone, and took a `QuorumRemoval`
/// only from the operator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_is_judged_against_the_vaults_keys() {
    let (_net, c, m, s) = ledger().await;
    let st = state(&c);
    let after = Some(c.opener);
    // a member records it; a member and both standbys make T = 3 of 5
    let u = next(&c, &m[0], removal(), &[&m[0], &s[0], &s[1]]);
    assert_eq!(may_follow(&st, after, &u), Ok(()));
    let why = refused(&c, &u);
    assert!(
        !["operator_id_mismatch", "insufficient_cosignatures", "taken"].contains(&why.as_str()),
        "refused for who signed it: {why}"
    );
    // its recorder's header key under the other parity byte is that member (DEP-02)
    let mut copy = u.clone();
    copy.operator_id = other(&u.operator_id);
    assert_eq!(may_follow(&st, after, &copy), Ok(()));
    assert_eq!(refused(&c, &copy), why);
    // a standby records one too
    let by_standby = next(&c, &s[0], removal(), &[&m[0], &s[0], &s[1]]);
    assert_eq!(may_follow(&st, after, &by_standby), Ok(()));
    // two are not T
    let short = next(&c, &m[0], removal(), &[&m[0], &s[0]]);
    assert!(may_follow(&st, after, &short).is_err());
    assert_eq!(refused(&c, &short), "insufficient_cosignatures");
    // a stranger records nothing, and the operator no removal of itself
    for by in [kp(99), kp(OP)] {
        let u = next(&c, &by, removal(), &[&m[0], &s[0], &s[1]]);
        let why = may_follow(&st, after, &u).unwrap_err();
        assert!(why.contains("a key of its vault"), "{why}");
        // (the fold names the operator's own case by the record's rule)
        let rule = if by == kp(OP) { "removal_recorder" } else { "operator_id_mismatch" };
        assert_eq!(refused(&c, &u), rule);
    }
    // a cosignature from outside the vault is refused, however many others there are
    let stranger = kp(99);
    let u = next(&c, &m[0], removal(), &[&m[0], &m[1], &m[2], &stranger]);
    let why = may_follow(&st, after, &u).unwrap_err();
    assert!(why.contains("not in the quorum"), "{why}");
    assert_eq!(refused(&c, &u), "insufficient_cosignatures");
    // and what is no record is the members' to cosign: a standby is outside that set
    let join = LedgerOperation::QuorumJoin {
        operator_id: kp(OP).public_key(),
        ledger_id: "x".into(),
        membership_expires: 9000,
    };
    let u = next(&c, &kp(OP), join.clone(), &[&m[0], &m[1], &s[0]]);
    let why = may_follow(&st, after, &u).unwrap_err();
    assert!(why.contains("not in the quorum"), "{why}");
    assert_eq!(refused(&c, &u), "insufficient_cosignatures");
    let mut c2 = c.clone();
    c2.push(&kp(OP), join, 100, &[&m[0], &m[1]]);
    assert_eq!(may_follow(&st, after, c2.updates.last().unwrap()), Ok(()));
}

/// DEP-23 §5: a key that holds a proof records it in a `DisputeEnter` on its own ledger, which it
/// operates. It is cosigned as any other update of that ledger, forks nothing and changes nothing.
/// Judged as the fork of the rulesets before, it was refused, and the replica stood still there for
/// good (devnet 2026-12-30: two keys stayed at seq 181 while the ledger went on to 191).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operators_dispute_enter_is_an_update_of_its_own_ledger() {
    let (_net, c, m, _s) = ledger().await;
    let st = state(&c);
    let after = c.updates.last().map(|u| u.operator_id);
    let enter = LedgerOperation::DisputeEnter {
        last_valid_sequence: 7,
        reason: "equivocation".into(),
        anchor_block_hash: None,
        anchor_block_height: None,
        fraud_proof_hash: Some([7; 32]),
        fraud_proof: Some("{}".into()),
    };
    let u = next(&c, &kp(OP), enter.clone(), &[&m[0], &m[1]]);
    assert_eq!(may_follow(&st, after, &u), Ok(()));
    let then = st.apply_signed(&u, &AllowAll).unwrap();
    assert_eq!(then.dispute_state, st.dispute_state);
    assert_eq!(then.quorum_at_fork, st.quorum_at_fork);
    assert_eq!(then.dispute_fork_sequence, st.dispute_fork_sequence);
    // the ledger goes on after it, by its operator and its members
    let mut c2 = c.clone();
    c2.push(&kp(OP), enter.clone(), 100, &[&m[0], &m[1]]);
    let join = LedgerOperation::QuorumJoin {
        operator_id: kp(OP).public_key(),
        ledger_id: "x".into(),
        membership_expires: 9000,
    };
    let u = next(&c2, &kp(OP), join, &[&m[0], &m[1]]);
    assert_eq!(may_follow(&then, Some(kp(OP).public_key()), &u), Ok(()));
    assert!(then.apply_signed(&u, &AllowAll).is_ok());
    // short of its threshold, or a member's on a ledger that is not its own, it is none
    assert!(may_follow(&st, after, &next(&c, &kp(OP), enter.clone(), &[&m[0]])).is_err());
    let why = may_follow(&st, after, &next(&c, &m[0], enter, &[&m[0], &m[1]])).unwrap_err();
    assert!(why.contains("is not its operator"), "{why}");
}

/// `own_dispute_enter.json`, shared with cl-deposits and the spec: `update_acceptance.json`'s form,
/// for a ledger under one vault. WRITE_VECTOR=1 writes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_dispute_enter_vector() {
    use deposits_core::TlvEncode;
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/own_dispute_enter.json");
    if std::env::var("WRITE_VECTOR").is_ok() {
        let (_net, c, m, s) = ledger().await;
        let enter = LedgerOperation::DisputeEnter {
            last_valid_sequence: 7,
            reason: "equivocation".into(),
            anchor_block_hash: None,
            anchor_block_height: None,
            fraud_proof_hash: Some([7; 32]),
            fraud_proof: Some("{}".into()),
        };
        let join = LedgerOperation::QuorumJoin {
            operator_id: kp(OP).public_key(),
            ledger_id: "x".into(),
            membership_expires: 9000,
        };
        let mut entered = c.clone();
        entered.push(&kp(OP), enter.clone(), 100, &[&m[0], &m[1]]);
        let hex = |u: &SignedLedgerUpdate| hex::encode(u.tlv_encode());
        let case = |name: &str, after: &str, by: &Keypair, op: &LedgerOperation, with: &[&Keypair], accepted: bool| {
            let u = next(if after == "seated" { &c } else { &entered }, by, op.clone(), with);
            serde_json::json!({"name": name, "after": after, "update": hex(&u), "accepted": accepted})
        };
        let two = [&m[0], &m[1]];
        let v = serde_json::json!({
            "_doc": "DEP-23 §5: a DisputeEnter is recorded on the recorder's own ledger, by its operator, cosigned as any other update of it; it forks nothing and changes nothing, so the ledger goes on after it. Shared cl-deposits / deposits-rust vector, as update_acceptance.json: `chains` are the updates (TLV hex) a replica holds, `cases` an `update` that follows the last of `after`, and whether it is `accepted` by its signatures. `seated`: a ledger under one-vault-v10 with three members and three standbys. `entered`: the same after its operator's DisputeEnter.",
            "chains": {
                "seated": c.updates.iter().map(hex).collect::<Vec<_>>(),
                "entered": entered.updates.iter().map(hex).collect::<Vec<_>>(),
            },
            "cases": [
                case("the operator's DisputeEnter, cosigned by a majority of its members", "seated", &kp(OP), &enter, &two, true),
                case("the same, one cosignature short", "seated", &kp(OP), &enter, &two[..1], false),
                case("the same, with none", "seated", &kp(OP), &enter, &[], false),
                case("the same, a standby among its cosigners", "seated", &kp(OP), &enter, &[&m[0], &m[1], &s[0]], false),
                case("a member's DisputeEnter: it is not the member's ledger", "seated", &m[0], &enter, &two, false),
                case("a member's, with no cosignature", "seated", &m[0], &enter, &[], false),
                case("a stranger's", "seated", &kp(99), &enter, &[], false),
                case("the operator's next update after it", "entered", &kp(OP), &join, &two, true),
                case("that with no cosignature: it is no fork of its author's", "entered", &kp(OP), &join, &[], false),
                case("a second DisputeEnter, of another proof", "entered", &kp(OP), &enter, &two, true),
            ],
        });
        std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let update = |h: &serde_json::Value| {
        SignedLedgerUpdate::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap()
    };
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let history: Vec<_> = (v["chains"][case["after"].as_str().unwrap()].as_array().unwrap())
            .iter()
            .map(update)
            .collect();
        let u = update(&case["update"]);
        let st = super::verified_inbound_tests::state_of(&history);
        let ok = u.verify_authentic().is_ok()
            && may_follow(&st, history.last().map(|u| u.operator_id), &u).is_ok()
            && st.apply_signed(&u, &AllowAll).is_ok();
        assert_eq!(ok, case["accepted"].as_bool().unwrap(), "{}", case["name"]);
    }
}

/// A reader restores a header key to the form the ledger seats that party in
/// (`acceptance::seated_keys`): a standby is seated too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_is_a_seated_key() {
    let (_net, c, m, s) = ledger().await;
    let st = state(&c);
    let seats = deposits_core::acceptance::seated_keys(&st);
    assert!(s.iter().all(|k| seats.contains(&k.public_key())));
    let mut u = next(&c, &m[0], removal(), &[&m[0], &s[0], &s[1]]);
    assert!(!deposits_core::acceptance::parity_copy(&st, &u));
    u.cosignatures[1].cosigner_pubkey = other(&s[0].public_key());
    assert!(deposits_core::acceptance::parity_copy(&st, &u), "a standby's copy is a copy");
}

/// §3: the vault a `QuorumBegin` declares is the one vault of the keys it seats. Whoever judges
/// a migration by that script (merge9 387bc895) built the tiered vault of the rulesets before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quorum_begin_declares_the_one_vault() {
    let (net, c, m, s) = ledger().await;
    let qb = (c.updates.iter())
        .find(|u| matches!(LedgerOperation::tlv_decode(&u.message), Ok(LedgerOperation::QuorumBegin { .. })))
        .unwrap();
    let Ok(LedgerOperation::QuorumBegin {
        new_outpoint_txid,
        new_outpoint_vout,
        ledger_hash,
        ..
    }) = LedgerOperation::tlv_decode(&qb.message)
    else {
        unreachable!()
    };
    let script = deposits_core::vault_spend::quorum_begin_vault_script(qb).unwrap();
    let keys: Vec<PublicKey> = m.iter().chain(&s).map(|k| k.public_key()).collect();
    let vault = deposits_core::onevault::Vault::build(&keys, ledger_hash).unwrap();
    assert_eq!(script, vault.script_pubkey());
    use bitcoin::hashes::Hash as _;
    let paid = net.chain.output(bitcoin::OutPoint::new(
        bitcoin::Txid::from_byte_array(new_outpoint_txid),
        new_outpoint_vout,
    ));
    assert_eq!(paid.script_pubkey, script, "what the chain holds");
    assert_eq!(deposits_core::vault_spend::vault_script(qb).unwrap(), script.to_bytes());
}

/// §10: "A key attests it only when the relays show its copy of the ledger whole ... A read
/// that did not finish is no answer." As merge9's watch of a lapsed quorum read the relays
/// before it disputed (expiry_watch.rs, gone with the dispute): only a finished read, and an
/// update of the operator's that follows our tip says our replica is behind, not that it is
/// absent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absence_is_attested_only_of_a_whole_read() {
    let (_net, c, m, _s) = ledger().await;
    let (operator, tip) = (kp(OP).public_key(), c.tip());
    let join = |n: &str| LedgerOperation::QuorumJoin {
        operator_id: operator,
        ledger_id: n.into(),
        membership_expires: 9000,
    };
    // nothing there, and the read finished
    assert_eq!(absence_read(Ok((vec![], true)), &operator, tip), Ok(()));
    // no answer
    let why = absence_read(Err("relay read not finished".into()), &operator, tip).unwrap_err();
    assert!(why.contains("we attest nothing"), "{why}");
    let why = absence_read(Ok((vec![], false)), &operator, tip).unwrap_err();
    assert!(why.contains("we attest nothing"), "{why}");
    // the operator went on from our tip
    let follows = next(&c, &kp(OP), join("a"), &[&m[0], &m[1]]);
    let why = absence_read(Ok((vec![follows.clone()], true)), &operator, tip).unwrap_err();
    assert!(why.contains("not absent"), "{why}");
    // whichever form the relay's copy gives its key
    let mut copy = follows.clone();
    copy.operator_id = other(&operator);
    assert!(absence_read(Ok((vec![copy], true)), &operator, tip).is_err());
    // a stranger's update there is nothing, nor the operator's at that sequence on another chain
    let strangers = next(&c, &kp(99), join("a"), &[]);
    let mut elsewhere = follows;
    elsewhere.previous_hash = [9; 32];
    assert_eq!(absence_read(Ok((vec![strangers, elsewhere], true)), &operator, tip), Ok(()));
}
