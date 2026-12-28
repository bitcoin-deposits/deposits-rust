//! DEP-23 §4, §5 and §8.3 where they follow DEP-02 "Keys are compared by x" and DEP-06 §Proof
//! Construction: who recorded a `QuorumRemoval` or an `OperatorSeat` is a party, whatever parity
//! byte its header key carries; a removal's proofs are read as any proof is. On the ledgers of
//! the shared vectors (`removal_fraud.json`, `operator_seat.json`).

use bitcoin::secp256k1::PublicKey;
use deposits_protocol::fraud::FraudProof;
use deposits_protocol::tlv::{TlvDecode, TlvEncode};
use deposits_protocol::types::{LedgerState, SignedLedgerUpdate};
use deposits_protocol::{AllowAll, DepositsError, LedgerOperation};
use serde_json::Value;

fn update(v: &Value) -> SignedLedgerUpdate {
    SignedLedgerUpdate::tlv_decode(&hex::decode(v.as_str().unwrap()).unwrap()).unwrap()
}

fn op(u: &SignedLedgerUpdate) -> LedgerOperation {
    LedgerOperation::tlv_decode(&u.message).unwrap()
}

/// `k` with its parity byte flipped: the same party.
fn other(k: &PublicKey) -> PublicKey {
    let mut b = k.serialize();
    b[0] ^= 1;
    PublicKey::from_slice(&b).unwrap()
}

/// The vector's ledger as a replica follows it (`apply_signed`), and its last record.
fn ledger(text: &str, record: &str) -> (LedgerState, SignedLedgerUpdate) {
    let v: Value = serde_json::from_str(text).unwrap();
    let history: Vec<_> = v["ledger"].as_array().unwrap().iter().map(update).collect();
    let LedgerOperation::LedgerOpen {
        operator_id,
        reserves_id,
        genesis_block,
        ..
    } = op(&history[0])
    else {
        panic!("a ledger starts with its LedgerOpen");
    };
    let mut state = LedgerState::new(operator_id, reserves_id, genesis_block);
    for u in &history {
        state = state.apply_signed(u, &AllowAll).unwrap();
    }
    (state, update(&v[record]))
}

fn rule(e: DepositsError) -> String {
    match e {
        DepositsError::ProtocolViolation {
            violation_type,
            details,
        } => format!("{violation_type}: {details}"),
        e => e.to_string(),
    }
}

/// The fold alone on `l`, with `r`'s operation replaced by `with`.
fn folded(l: &LedgerState, r: &SignedLedgerUpdate, with: &LedgerOperation) -> Result<(), String> {
    let mut u = r.clone();
    u.message = with.tlv_encode();
    l.clone().apply_update_in_place(&u).map(|_| ()).map_err(rule)
}

/// §4, §5: the removal's recorder under its other parity byte is the same key of the vault.
/// Its signature is by x and the byte is under no hash, so the copy is the record: a replica
/// that refused it would stop where another went on.
#[test]
fn a_removals_recorder_is_a_party() {
    let (l, r) = ledger(include_str!("vectors/removal_fraud.json"), "removal");
    let mut copy = r.clone();
    copy.operator_id = other(&r.operator_id);
    assert!(!l.vault_keys().contains(&copy.operator_id), "not by its 33 bytes");
    assert_eq!(copy.chain_hash(), r.chain_hash(), "one update");
    let after = l.apply_signed(&copy, &AllowAll).map_err(rule).unwrap();
    assert!(after.vacant.is_some());
    // and nobody else's key is
    let mut strangers = r.clone();
    strangers.operator_id = l.operator_key;
    assert!(l.apply_signed(&strangers, &AllowAll).is_err());
}

/// §8.3: an `OperatorSeat`'s recorder is compared with the winner by x, and a key drawn once
/// is out of the next round whichever form the seat's header gave it.
#[test]
fn a_seats_recorder_is_a_party() {
    let (l, seat) = ledger(include_str!("vectors/operator_seat.json"), "operator_seat");
    let winner = seat.operator_id;
    let mut copy = seat.clone();
    copy.operator_id = other(&winner);
    let after = l.apply_signed(&copy, &AllowAll).map_err(rule).unwrap();
    let seated = after.seated_operator().unwrap();
    assert_eq!(seated.x_only_public_key().0, winner.x_only_public_key().0);
    // the draw scores the key as the vault's record wrote it, never as a header gave it
    let (first, _) = l.succession_candidates(&[]);
    assert!(first.contains(&winner) && !first.contains(&other(&winner)));
    let (next, _) = l.succession_candidates(&[other(&winner)]);
    assert!(!next.contains(&winner), "drawn, by x");
    assert_eq!(next.len() + 1, first.len());
}

fn removal_with(r: &SignedLedgerUpdate, proofs: String, twice: bool) -> LedgerOperation {
    let mut o = op(r);
    let LedgerOperation::QuorumRemoval {
        removal_proofs,
        uncredited,
        ..
    } = &mut o
    else {
        panic!("not a removal")
    };
    *removal_proofs = Some(proofs);
    if twice {
        *uncredited = vec![([7; 16], 1_000), ([7; 16], 1_000)];
    }
    o
}

fn proofs_of(r: &SignedLedgerUpdate) -> Vec<Value> {
    let LedgerOperation::QuorumRemoval {
        removal_proofs: Some(text),
        ..
    } = op(r)
    else {
        panic!("a removal for fraud carries proofs")
    };
    serde_json::from_str(&text).unwrap()
}

/// §5: "a proof with an upper-case hex digit is no proof" (DEP-06 §Proof Construction). The fold
/// lower-cased the accused and went on.
#[test]
fn upper_case_hex_is_no_proof_in_a_removal() {
    let (l, r) = ledger(include_str!("vectors/removal_fraud.json"), "removal");
    let proofs = proofs_of(&r);
    let as_made = serde_json::to_string(&proofs).unwrap();
    folded(&l, &r, &removal_with(&r, as_made, false)).unwrap();
    let mut shouted = proofs.clone();
    let accused = shouted[0]["accused"].as_str().unwrap().to_uppercase();
    assert_ne!(accused, proofs[0]["accused"].as_str().unwrap(), "a letter among its digits");
    shouted[0]["accused"] = accused.into();
    let why = folded(&l, &r, &removal_with(&r, serde_json::to_string(&shouted).unwrap(), false))
        .unwrap_err();
    assert!(why.starts_with("removal_proofs_unread: ") && why.contains("lower-case"), "{why}");
}

/// §5: the operator a removal for fraud accuses is found by x, as every accused is.
#[test]
fn the_accused_operator_is_found_by_x() {
    let (l, r) = ledger(include_str!("vectors/removal_fraud.json"), "removal");
    let mut proofs = proofs_of(&r);
    let operator = hex::encode(l.operator_key.serialize());
    let hit = proofs
        .iter_mut()
        .find(|p| p["accused"] == operator.as_str())
        .expect("a proof accusing the operator");
    hit["accused"] = hex::encode(other(&l.operator_key).serialize()).into();
    folded(&l, &r, &removal_with(&r, serde_json::to_string(&proofs).unwrap(), false)).unwrap();
}

/// §5: "two forms of one proof (one `same_fault`) are one proof and show a payment once". A
/// second payment was credited from the stake on the same proof written with the accused's
/// other parity byte.
#[test]
fn two_forms_of_a_proof_show_a_payment_once() {
    let (l, r) = ledger(include_str!("vectors/removal_fraud.json"), "removal");
    let proofs = proofs_of(&r);
    let mut paid = proofs[0].clone();
    paid["proof_type"] = "UncreditedLightningPayment".into();
    let mut again = paid.clone();
    let accused: PublicKey = paid["accused"].as_str().unwrap().parse().unwrap();
    again["accused"] = hex::encode(other(&accused).serialize()).into();
    let read = |p: &Value| serde_json::from_value::<FraudProof>(p.clone()).unwrap();
    assert_ne!(read(&paid).proof_hash(), read(&again).proof_hash());
    assert_eq!(read(&paid).same_fault(), read(&again).same_fault());
    let with = |extra: &[&Value]| {
        let mut all = proofs.clone();
        all.extend(extra.iter().map(|p| (*p).clone()));
        folded(&l, &r, &removal_with(&r, serde_json::to_string(&all).unwrap(), true))
    };
    let why = with(&[&paid, &again]).unwrap_err();
    assert!(why.contains("a proof shows a payment once"), "{why}");
    // a second fault shows a second payment: what stops the removal then is not its proofs
    let mut second = paid.clone();
    second["ledger_id"] = "ab".repeat(32).into();
    assert_ne!(read(&paid).same_fault(), read(&second).same_fault());
    let why = with(&[&paid, &second]).unwrap_err();
    assert!(!why.starts_with("removal_proofs"), "{why}");
}

/// DEP-06 type 4 as DEP-23 links it: the accused member is a party. Named under the other
/// parity byte, or read from a copy whose header keys a relay restored the other way, the
/// proof says what it said (merge9 eafcf7a8 did this for the verifiers that were there).
#[test]
fn a_linked_dereliction_accuses_a_party() {
    use deposits_protocol::fraud_one_vault::{verify_dispute_dereliction, Verdict};
    let v: Value = serde_json::from_str(include_str!("vectors/linked_dereliction.json")).unwrap();
    let ledger = |name: &str| -> Vec<SignedLedgerUpdate> {
        let l = &v["ledgers"][v[name].as_str().unwrap()];
        l.as_array().unwrap().iter().map(update).collect()
    };
    let (d, m) = (ledger("defrauded_ledger"), ledger("member_ledger"));
    let case = &v["cases"][0];
    assert_eq!(case["verdict"], "proven");
    let proof: FraudProof = serde_json::from_value(case["proof"].clone()).unwrap();
    let proven = |p: &FraudProof, m: &[SignedLedgerUpdate], d: &[SignedLedgerUpdate]| {
        let got = verify_dispute_dereliction(p, m, m, d, None, None);
        assert!(matches!(got, Verdict::Proven), "{got:?}");
    };
    proven(&proof, &m, &d);
    // the accused under the other parity byte
    let accused: PublicKey = proof.accused.parse().unwrap();
    let mut named = proof.clone();
    named.accused = other(&accused).to_string();
    proven(&named, &m, &d);
    // every header key of both copies the other way: no hash covers the byte
    let flip = |l: &[SignedLedgerUpdate]| -> Vec<SignedLedgerUpdate> {
        l.iter()
            .map(|u| {
                let mut u = u.clone();
                u.operator_id = other(&u.operator_id);
                for c in &mut u.cosignatures {
                    c.cosigner_pubkey = other(&c.cosigner_pubkey);
                }
                u
            })
            .collect()
    };
    proven(&proof, &flip(&m), &d);
    proven(&proof, &m, &flip(&d));
    proven(&named, &flip(&m), &flip(&d));
}

/// §8.4: a staging is full without the winner's key, in either form.
#[test]
fn a_winner_staged_under_its_other_form_is_staged() {
    use deposits_protocol::types::staged_full;
    let (l, _) = ledger(include_str!("vectors/operator_seat.json"), "operator_seat");
    let seats: Vec<_> = l.quorum_members.iter().chain(&l.quorum_standbys).cloned().collect();
    assert!(deposits_protocol::onevault::is_shape(
        l.quorum_members.len(),
        l.quorum_standbys.len()
    ));
    let stranger: PublicKey = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        .parse()
        .unwrap();
    assert!(staged_full(&seats, &stranger));
    assert!(!staged_full(&seats, &seats[0].pubkey));
    assert!(!staged_full(&seats, &other(&seats[0].pubkey)));
}

/// An update at `seq` on `prev` that `by` signed over the cosignature of `cosigner`.
fn signed(
    seq: u64,
    prev: [u8; 32],
    n: u8,
    by: &bitcoin::secp256k1::Keypair,
    cosigner: &bitcoin::secp256k1::Keypair,
) -> SignedLedgerUpdate {
    use bitcoin::secp256k1::{Message, Secp256k1};
    let secp = Secp256k1::new();
    let sign = |d: [u8; 32], k: &bitcoin::secp256k1::Keypair| {
        secp.sign_schnorr_no_aux_rand(&Message::from_digest(d), k).serialize()
    };
    let mut u = SignedLedgerUpdate {
        message: vec![0, 1, 2, n],
        message_type: 1,
        operator_id: by.public_key(),
        ledger_id: [3; 32],
        sequence_number: seq,
        previous_hash: prev,
        content_hash: [0; 32],
        block_height: 100,
        block_hash: [4; 32],
        operator_signature: [0; 64],
        cosignatures: Vec::new(),
    };
    u.cosignatures.push(deposits_protocol::types::CosignEntry {
        cosigner_pubkey: cosigner.public_key(),
        cosign_signature: sign(u.cosign_digest(&[0; 32]), cosigner),
        member_ledger_hash: [0; 32],
    });
    u.content_hash = u.compute_hash();
    u.operator_signature = sign(u.operator_digest(), by);
    u
}

/// §5 with DEP-06 §What a signature covers: a removal removes a key its proofs convict, and an
/// `Equivocation` convicts a cosigner only across two parents. A key whose cosignature is on two
/// drafts of one update is not removed on that; one that cosigned updates on top of two
/// different updates is.
#[test]
fn a_removal_convicts_a_cosigner_only_across_two_parents() {
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    let (mut l, r) = ledger(include_str!("vectors/removal_fraud.json"), "removal");
    let secp = Secp256k1::new();
    let key = |i: u8| Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[i; 32]).unwrap());
    let (operator, standby) = (key(41), key(42));
    // a standby of the vault whose key we hold
    l.quorum_standbys.last_mut().unwrap().pubkey = standby.public_key();
    let proof = |a: &SignedLedgerUpdate, b: &SignedLedgerUpdate| {
        serde_json::json!({
            "proof_type": "Equivocation",
            "accused": hex::encode(operator.public_key().serialize()),
            "ledger_id": hex::encode([3u8; 32]),
            "evidence": {"Equivocation": {
                "sequence": a.sequence_number,
                "update_a_hex": hex::encode(a.tlv_encode()),
                "update_b_hex": hex::encode(b.tlv_encode()),
            }},
        })
    };
    let removing = |extra: Value| {
        let mut proofs = proofs_of(&r);
        let parsed: FraudProof = serde_json::from_value(extra.clone()).expect("a proof");
        assert!(parsed.accused_keys().contains(&operator.x_only_public_key().0));
        proofs.push(extra);
        let mut o = removal_with(&r, serde_json::to_string(&proofs).unwrap(), false);
        let LedgerOperation::QuorumRemoval { removed_keys, .. } = &mut o else {
            unreachable!()
        };
        *removed_keys = vec![standby.public_key()];
        folded(&l, &r, &o)
    };
    let (a, b) = (
        signed(7, [1; 32], 1, &operator, &standby),
        signed(7, [1; 32], 2, &operator, &standby),
    );
    let why = removing(proof(&a, &b)).unwrap_err();
    assert!(
        why.starts_with("removal_proofs: no proof convicts the removed key"),
        "two drafts on one update: {why}"
    );
    let (on_a, on_b) = (
        signed(8, a.chain_hash(), 3, &operator, &standby),
        signed(8, b.chain_hash(), 4, &operator, &standby),
    );
    // convicted: what stops the fold now is the rest of the record, which was made for no
    // removed key
    let why = removing(proof(&on_a, &on_b)).unwrap_err();
    assert!(!why.starts_with("removal_proofs"), "on top of two updates: {why}");
}
