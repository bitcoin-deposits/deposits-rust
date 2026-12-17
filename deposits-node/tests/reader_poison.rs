//! What a reader takes from a set of updates anyone can add to (review of 2026-12-16).
//! 1. A stranger's update at sequence 0 does not say whose ledger it is.
//! 2. A copy of an update with a key's parity byte flipped (the byte is in no hash, so the copy
//!    has the update's hashes and verifies) does not hide the update.
//!
//! Shared with cl-deposits: vector `reader_poison.json`, gate `reader-poison`.
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use deposits_core::{custody::Custody, SignedLedgerUpdate as U, TlvDecode, TlvEncode};
use deposits_node::node::confiscation_rebuild::dispute_view;
use deposits_wallet::wallet_cli::view::LedgerView;

fn case(name: &str) -> (String, Vec<U>) {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/verified_chain.json")).unwrap();
    let c = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
        .clone();
    let mut us: Vec<U> = c["updates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| U::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
        .collect();
    us.sort_by_key(|u| u.sequence_number);
    (c["ledger_id"].as_str().unwrap().to_string(), us)
}

/// The chain of `case(name)` alone.
fn chain(name: &str) -> (String, Vec<U>) {
    let (id, us) = case(name);
    let l = deposits_core::chain::verified_ledger(&us, &id).unwrap();
    (id, l.history)
}

/// A stranger's own update at sequence 0 under the ledger's id.
fn strangers_seq0(like: &U) -> U {
    let s = Secp256k1::new();
    let kp = Keypair::from_secret_key(&s, &SecretKey::from_slice(&[0x55; 32]).unwrap());
    let mut z = like.clone();
    z.operator_id = kp.public_key();
    z.cosignatures.clear();
    z.content_hash = z.compute_hash();
    z.operator_signature = *s
        .sign_schnorr_no_aux_rand(&Message::from_digest(z.operator_digest()), &kp)
        .as_ref();
    assert!(z.verify_authentic().is_ok());
    z
}

#[test]
fn a_strangers_sequence_0_does_not_say_whose_ledger_it_is() {
    let (id, us) = case("a ledger a member disputed and acquired");
    let id32: [u8; 32] = hex::decode(&id).unwrap().try_into().unwrap();
    let read = |x: &[U]| {
        let c = Custody::of(x).unwrap();
        (
            c.operator(),
            c.changed(),
            x.iter().filter(|u| c.on_chain(u)).cloned().collect::<Vec<_>>(),
            dispute_view(&id32, x),
        )
    };
    let genuine = read(&us);
    assert!(genuine.2.len() > 1);
    let z = strangers_seq0(&us[0]);
    let mut first = vec![z.clone()];
    first.extend(us.clone());
    let mut last = us.clone();
    last.push(z.clone());
    assert_eq!(read(&first), genuine, "the stranger's update first");
    assert_eq!(read(&last), genuine, "the stranger's update last");
    // and alone it is nobody's ledger
    assert!(Custody::of(&[z.clone()]).is_none());
    // a LedgerOpen copied under the stranger's signature is not the ledger's either
    let mut copied = us[0].clone();
    let s = Secp256k1::new();
    let kp = Keypair::from_secret_key(&s, &SecretKey::from_slice(&[0x56; 32]).unwrap());
    copied.operator_id = kp.public_key();
    copied.operator_signature = *s
        .sign_schnorr_no_aux_rand(&Message::from_digest(copied.operator_digest()), &kp)
        .as_ref();
    assert!(Custody::of(&[copied]).is_none());
}

fn changed_hands(us: &[U]) -> bool {
    us.iter().any(|u| deposits_core::vault_spend::op_is(&u.message, deposits_core::vault_spend::DISPUTE_ACQUIRE))
}

/// Every copy of `u` that differs only in parity bytes and still verifies, as it comes off the
/// wire.
fn copies(u: &U) -> Vec<U> {
    let n = u.cosignatures.len();
    let mut out = Vec::new();
    for mask in 1u32..(1 << (n + 1)) {
        let mut b = u.tlv_encode();
        let mut keys = vec![u.operator_id.serialize()];
        keys.extend(u.cosignatures.iter().map(|c| c.cosigner_pubkey.serialize()));
        for (i, key) in keys.iter().enumerate() {
            if mask >> i & 1 == 1 {
                let at = b.windows(33).position(|w| w == key).expect("key in encoding");
                b[at] ^= 1;
            }
        }
        let Ok(c) = U::tlv_decode(&b) else { continue };
        if c.verify_authentic().is_ok() && c.chain_hash() == u.chain_hash() && &c != u {
            out.push(c);
        }
    }
    out
}

#[test]
fn a_copy_with_a_parity_byte_flipped_hides_no_update() {
    let mut cosigner_copies = 0;
    for name in [
        "the lock a majority cosigned, among the forged ones",
        "a ledger a member disputed and acquired",
    ] {
        let (id, us) = chain(name);
        let tip = us.last().unwrap().sequence_number;
        let operator = LedgerView::of(&id, &us).operator();
        // after a custody change, a wallet with no explorer is told of none
        let tip = (!changed_hands(&us)).then_some(tip);
        assert_eq!(operator.is_some(), tip.is_some());
        let mut every = Vec::new();
        for u in &us {
            let all = copies(u);
            assert!(!all.is_empty(), "{name}: seq {} has no copy", u.sequence_number);
            cosigner_copies += all.iter().filter(|c| c.operator_id == u.operator_id).count();
            for f in &all {
                let mut first = vec![f.clone()];
                first.extend(us.clone());
                let mut last = us.clone();
                last.push(f.clone());
                for (order, set) in [("first", &first), ("last", &last)] {
                    let what = format!("{name}: a copy of seq {} {order}", u.sequence_number);
                    let l = deposits_core::chain::verified_ledger(set, &id).unwrap();
                    assert_eq!(l.history, us, "{what}");
                    let v = LedgerView::of(&id, set);
                    assert_eq!(v.verified().map(|l| l.state.sequence), tip, "{what}");
                    assert_eq!(v.operator(), operator, "{what}");
                }
                // The store keeps one update a content hash: the one that came last.
                let mut s = deposits_core::event_store::EventStore::new();
                assert!(s.insert(f.clone()));
                assert!(s.insert(u.clone()), "{name}: the store kept the copy");
                assert_eq!(s.get(&u.content_hash).map(|e| &e.update), Some(u));
                assert!(!s.insert(u.clone()));
            }
            every.extend(all);
        }
        // every copy of every update at once, before the updates
        every.extend(us.clone());
        let l = deposits_core::chain::verified_ledger(&every, &id).unwrap();
        assert_eq!(l.history, us, "{name}: every copy at once");
        let v = LedgerView::of(&id, &every);
        assert_eq!(v.verified().map(|l| l.state.sequence), tip);
        assert_eq!(v.operator(), operator);
    }
    assert!(cosigner_copies > 0, "no cosigner's copy was tried");
}

/// `vectors/reader_poison.json`, generated by cl-deposits and checked there too: what a reader
/// holds of each set, in the order given and reversed.
#[test]
fn reader_poison_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/reader_poison.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let id = c["ledger_id"].as_str().unwrap();
        let mut set: Vec<U> = c["updates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| U::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).unwrap())
            .collect();
        for order in ["as given", "reversed"] {
            let l = deposits_core::chain::verified_ledger(&set, id)
                .unwrap_or_else(|e| panic!("{name}, {order}: {e}"));
            let chain: Vec<serde_json::Value> = l
                .history
                .iter()
                .map(|u| hex::encode(u.tlv_encode()).into())
                .collect();
            assert_eq!(&chain, c["chain"].as_array().unwrap(), "{name}, {order}");
            assert_eq!(l.state.sequence, c["tip"].as_u64().unwrap(), "{name}, {order}");
            assert_eq!(
                hex::encode(l.state.parent_pubkey.serialize()),
                c["operator"].as_str().unwrap(),
                "{name}, {order}"
            );
            let view = LedgerView::of(id, &set);
            assert_eq!(
                view.operator().map(|k| hex::encode(k.serialize())).as_deref(),
                c["operator"].as_str().filter(|_| !changed_hands(&l.history)),
                "{name}, {order}: the wallet"
            );
            assert_eq!(
                hex::encode(Custody::of(&set).unwrap().operator().serialize()),
                c["custody_operator"].as_str().unwrap(),
                "{name}, {order}: custody"
            );
            set.reverse();
        }
    }
}
