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
        assert!(operator.is_some());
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
                    assert_eq!(v.verified().map(|l| l.state.sequence), Some(tip), "{what}");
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
        assert_eq!(v.verified().map(|l| l.state.sequence), Some(tip));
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
                c["operator"].as_str(),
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

/// `u`, altered by `f` and signed again by the stranger `key`.
fn by_stranger(u: &U, key: u8, f: impl Fn(&mut U)) -> U {
    let s = Secp256k1::new();
    let kp = Keypair::from_secret_key(&s, &SecretKey::from_slice(&[key; 32]).unwrap());
    let mut z = u.clone();
    z.operator_id = kp.public_key();
    z.cosignatures.clear();
    f(&mut z);
    z.content_hash = z.compute_hash();
    z.operator_signature = *s
        .sign_schnorr_no_aux_rand(&Message::from_digest(z.operator_digest()), &kp)
        .as_ref();
    assert!(z.verify_authentic().is_ok());
    z
}

/// A reader that follows a ledger piece by piece holds what one that reads it all at once does,
/// whatever the order and the size of the pieces.
#[test]
fn a_ledger_read_in_pieces_is_the_ledger() {
    use bitcoin::secp256k1::rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
    let mut rng = StdRng::seed_from_u64(1);
    let mut sets: Vec<(String, String, Vec<U>)> = Vec::new();
    for file in [
        include_str!("vectors/verified_chain.json"),
        include_str!("vectors/reader_poison.json"),
    ] {
        let v: serde_json::Value = serde_json::from_str(file).unwrap();
        for c in v["cases"].as_array().unwrap() {
            let us = c["updates"].as_array().unwrap().iter();
            let us = us
                .filter_map(|h| U::tlv_decode(&hex::decode(h.as_str().unwrap()).unwrap()).ok())
                .filter(|u| u.verify_authentic().is_ok())
                .collect();
            let text = |k: &str| c[k].as_str().unwrap().to_string();
            sets.push((text("name"), text("ledger_id"), us));
        }
    }
    let hashes = |l: &Result<deposits_core::ledger::Ledger, String>| {
        let l = l.as_ref().ok()?;
        let history: Vec<_> = l.history.iter().map(|u| u.chain_hash()).collect();
        assert_eq!(history.last(), Some(&l.state.chain_tip_hash));
        let mut deposits: Vec<_> = l.state.deposits.values().map(|d| (d.deposit_id, d.balance)).collect();
        deposits.sort();
        Some((history, l.state.sequence, l.state.parent_pubkey, deposits))
    };
    for (name, id, us) in &sets {
        let whole = hashes(&deposits_core::chain::verified_ledger(us, id));
        for round in 0..60 {
            let mut us = us.clone();
            if round % 2 == 0 {
                us.shuffle(&mut rng);
            }
            let mut r = deposits_core::chain::Reader::new(id);
            while !us.is_empty() {
                let n = rng.gen_range(1..=us.len().min(1 + round % 4));
                r.take(us.drain(..n).collect());
            }
            assert_eq!(hashes(r.ledger()), whole, "{name}, round {round}");
        }
    }
}

/// What a stranger publishes is neither replayed for, nor taken for a hole, nor kept without end.
#[test]
fn a_strangers_updates_cost_a_reader_nothing() {
    let (id, us) = chain("a ledger a member disputed and acquired");
    let dispute = us.iter().find(|u| u.operator_id != us[0].operator_id);
    let dispute = dispute.expect("the member's DisputeEnter").clone();
    let mut r = deposits_core::chain::Reader::new(&id);
    r.take(us[..1].to_vec());
    assert_eq!(r.judged, 1);
    for (i, u) in us.iter().enumerate().skip(1) {
        r.take(vec![u.clone()]);
        // At the tip and far past it; a dispute of its own, anywhere on the chain.
        r.take(vec![
            by_stranger(u, 0x57, |z| z.previous_hash = us[i].chain_hash()),
            by_stranger(u, 0x57, |z| z.sequence_number = 1 << 40),
            by_stranger(&dispute, 0x57, |z| z.previous_hash = us[i / 2].chain_hash()),
        ]);
        assert!(r.goes_on().is_none());
    }
    let l = r.ledger().as_ref().unwrap();
    assert_eq!(l.history, us);
    assert_eq!(r.judged, 1, "the whole chain was replayed");

    // A hole in the chain is one.
    let mut r = deposits_core::chain::Reader::new(&id);
    r.take(us[..2].to_vec());
    r.take(us[3..4].to_vec());
    assert!(r.goes_on().is_some());

    // Past a bound they are let go, and all is read again once someone is seated who might have
    // been one of them.
    let mut r = deposits_core::chain::Reader::new(&id);
    r.take(us[..1].to_vec());
    let many = (0..1100).map(|n| by_stranger(&us[1], 0x57, |z| z.sequence_number = 1000 + n));
    let taken = r.take(many.collect());
    assert_eq!(taken.keep.len(), deposits_core::chain::MAX_STRANGERS);
    assert!(!taken.reread);
    assert!(r.take(us[1..].to_vec()).reread);
    assert_eq!(r.ledger().as_ref().unwrap().history, us);
}
