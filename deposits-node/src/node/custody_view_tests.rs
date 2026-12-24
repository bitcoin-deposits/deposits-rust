//! What a wallet makes of a ledger it reads only the custody of (`LedgerView::read_custody`,
//! `deposits_core::custody_read`), off relays that hide, invent, disagree and are flooded.

use super::acquisition_tests::{add, begin, with_vault};
use super::test_net::{spawn_relay_with, Chain, TestNet};
use super::verified_inbound_tests::kp;
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::LedgerOperation;
use super::acquisition_rules::VaultSpec;
use deposits_core::messages::QuorumMemberRef;
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};
use deposits_nostr::NostrTransport;
use deposits_wallet::wallet_cli::view::{LedgerView, Watch};
use nostr_sdk::{Event, EventBuilder, Keys, Kind, Tag, Timestamp};

const OP: u8 = 1;
const FIRST: [u8; 3] = [10, 11, 12];
const SECOND: [u8; 3] = [20, 21, 22];

fn seats(seeds: [u8; 3]) -> Vec<(Keypair, String)> {
    seeds.iter().map(|s| (kp(*s), "cd".repeat(32))).collect()
}

/// `u` as `by` published it at `at`.
fn event(u: &SignedLedgerUpdate, by: &Keypair, at: u64) -> Event {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let tag = |k: &str, v: String| Tag::parse([k.to_string(), v]).unwrap();
    let mut tags = vec![
        tag("d", hex::encode(u.ledger_id)[..16].to_string()),
        tag("n", u.sequence_number.to_string()),
        tag("t", u.message[2].to_string()),
    ];
    if let Ok(op) = LedgerOperation::tlv_decode(&u.message) {
        let ids = op.affected_deposit_ids();
        tags.extend(ids.iter().map(|i| tag("i", hex::encode(i))));
    }
    EventBuilder::new(
        Kind::Custom(deposits_nostr::KIND_LEDGER_UPDATE),
        STANDARD.encode(u.tlv_encode()),
    )
    .tags(tags)
    .custom_created_at(Timestamp::from(at))
    .sign_with_keys(&Keys::new(by.secret_key().into()))
    .unwrap()
}

/// A relay that holds `us`, as their operators published them, the last a minute ago.
async fn relay(us: &[&SignedLedgerUpdate]) -> String {
    let last = us.iter().map(|u| u.sequence_number).max().unwrap();
    let at = |u: &SignedLedgerUpdate| Timestamp::now().as_u64() - 60 - (last - u.sequence_number);
    let by = |u: &SignedLedgerUpdate| {
        let keys = [OP, 10, 11, 12].map(kp);
        *keys.iter().find(|k| k.public_key() == u.operator_id).unwrap_or(&keys[0])
    };
    spawn_relay_with(us.iter().map(|u| event(u, &by(u), at(u))).collect()).await
}

async fn read(relays: &[&str], id: &[u8; 32]) -> LedgerView {
    let relays = relays.iter().map(|r| r.to_string()).collect();
    let t = NostrTransport::new(kp(88).secret_key(), relays).await.unwrap();
    LedgerView::read_custody(&t, &hex::encode(id)).await
}

fn members(v: &LedgerView) -> Vec<u8> {
    let state = &v.verified().expect("read").state;
    let is = |s: &u8| state.quorum_members.iter().any(|m| m.pubkey == kp(*s).public_key());
    (0..60).skip(1).filter(is).collect()
}

fn why(v: &LedgerView) -> String {
    v.require("test").unwrap_err().to_string()
}

fn opens(c: &mut Chain, seeds: std::ops::Range<u8>, height: u32, by: [u8; 3]) {
    let by = by.map(kp);
    for s in seeds {
        let descriptor = format!("pk({})", kp(s).public_key());
        let op = LedgerOperation::DepositOpen {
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
        };
        c.push(&kp(OP), op, height, &[&by[0], &by[1]]);
    }
}

/// `c` with a quorum of `seeds` until `expiry`, which `by` cosign.
fn renew(net: &TestNet, c: &mut Chain, seeds: [u8; 3], expiry: u32, height: u32, by: [u8; 3]) {
    let (op, by) = (kp(OP), by.map(kp));
    let signers = [&by[0], &by[1], &by[2]];
    for (m, lid) in seats(seeds) {
        let a = add(c, &op, &m, &lid, None);
        c.push(&op, a, height, &signers);
    }
    let spec = VaultSpec {
        members: seeds.iter().map(|m| kp(*m).public_key().to_string()).collect(),
        quorum_expiry: expiry,
        ledger_hash: hex::encode(c.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let out = spec.output(&op.public_key(), bitcoin::Network::Regtest).unwrap();
    let vault = net.chain.fund(out.script_pubkey(), 100_000);
    let refs = (seats(seeds).into_iter())
        .map(|(m, l)| QuorumMemberRef::new(m.public_key(), l))
        .collect();
    let b = begin(out.address.to_string(), vault, &spec, refs, 60_000_000, 40_000_000);
    c.push(&op, b, height, &signers);
}

/// A ledger with payments under a first quorum, until 1000, and under the one after it, until 2000:
/// the sequence of the second `QuorumBegin`.
fn renewed(net: &TestNet, second: [u8; 3]) -> (Chain, u64) {
    let mut c = with_vault(net, &kp(OP), "bcrt1qcustody", &seats(FIRST), 1000, 60_000_000, 40_000_000);
    opens(&mut c, 100..110, 30, FIRST);
    renew(net, &mut c, second, 2000, 500, FIRST);
    let at = c.updates.last().unwrap().sequence_number;
    (c, at)
}

fn hiding(c: &Chain, seq: u64) -> Vec<&SignedLedgerUpdate> {
    c.updates.iter().filter(|u| u.sequence_number != seq).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hidden_custody_update_leaves_no_reading() {
    let net = TestNet::new(100).await;
    let (mut c, begun) = renewed(&net, SECOND);
    opens(&mut c, 110..115, 510, SECOND);
    let all: Vec<_> = c.updates.iter().collect();
    let v = read(&[&relay(&all).await], &c.id).await;
    assert_eq!(members(&v), SECOND);
    assert_eq!(v.verified().unwrap().state.sequence, c.updates.len() as u64 - 1);

    // Its quorum's change hidden: what the ledger wrote since is signed by people it does not know.
    let some = relay(&hiding(&c, begun)).await;
    let v = read(&[&some], &c.id).await;
    assert!(why(&v).contains("a change of custody is missing"), "{}", why(&v));
    // Another relay that shows it is enough.
    let v = read(&[&some, &relay(&all).await], &c.id).await;
    assert_eq!(members(&v), SECOND);

    // A renewal of the same members hidden: seen as soon as they sign past the term it extends.
    let (mut c, begun) = renewed(&net, FIRST);
    opens(&mut c, 110..115, 510, FIRST);
    let v = read(&[&relay(&hiding(&c, begun)).await], &c.id).await;
    assert_eq!(members(&v), FIRST, "the quorum is the same");
    opens(&mut c, 115..120, 1001, FIRST);
    let v = read(&[&relay(&hiding(&c, begun)).await], &c.id).await;
    assert!(why(&v).contains("a change of custody is missing"), "{}", why(&v));

    // Its staging hidden: the quorum it seats is written out in the QuorumBegin itself.
    let v = read(&[&relay(&hiding(&c, begun - 1)).await], &c.id).await;
    assert!(v.verified().is_none_or(|l| l.state.quorum_expiry == Some(2000)));
}

/// What no reader of a relay can see: one that hides everything since a moment shows the ledger as
/// it was then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_hides_all_since_shows_the_ledger_as_it_was() {
    let net = TestNet::new(100).await;
    let (mut c, begun) = renewed(&net, SECOND);
    opens(&mut c, 110..115, 510, SECOND);
    let old: Vec<_> = c.updates[..begun as usize].iter().collect();
    let v = read(&[&relay(&old).await], &c.id).await;
    assert_eq!(members(&v), FIRST);
    assert_eq!(v.verified().unwrap().state.sequence, begun - 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_cosigned_custody_updates_at_one_sequence_leave_no_reading() {
    let net = TestNet::new(100).await;
    let (c, begun) = renewed(&net, SECOND);
    let mut other = c.clone();
    other.updates.truncate(begun as usize - 3);
    renew(&net, &mut other, [30, 31, 32], 2000, 500, FIRST);
    let (one, two) = (
        relay(&c.updates.iter().collect::<Vec<_>>()).await,
        relay(&other.updates.iter().collect::<Vec<_>>()).await,
    );
    assert_eq!(members(&read(&[&one], &c.id).await), SECOND);
    assert_eq!(members(&read(&[&two], &c.id).await), [30, 31, 32]);
    for relays in [[&*one, &*two], [&*two, &*one]] {
        let v = read(&relays, &c.id).await;
        assert!(why(&v).contains("both cosigned"), "{}", why(&v));
    }
}

/// A ledger a member won: hiding how, when the winner has seated a quorum, leaves no reading. Nobody
/// else is its operator, whatever they publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_false_operator_is_not_read() {
    let net = TestNet::new(100).await;
    let acquired = super::wallet_verify_tests::acquired_chain();
    let op = |u: &SignedLedgerUpdate| u.message[2];
    let winner = acquired.last().unwrap().operator_id;
    let id = acquired[0].ledger_id;
    for (name, all) in super::wallet_verify_tests::forged_custody(&net) {
        let now = Timestamp::now().as_u64();
        let events = (all.iter().enumerate())
            .map(|(i, u)| event(u, &kp(77), now - 60 - i as u64 / 7))
            .collect();
        let v = read(&[&spawn_relay_with(events).await], &id).await;
        assert_eq!(v.operator(), Some(winner), "{name}: {}", v.standing());
    }
    // a stranger's LedgerOpen, its own for this id, and its whole ledger after it
    let mut false_one = with_vault(&net, &kp(66), "bcrt1qfalse", &seats([66, 67, 68]), 1000, 60_000_000, 40_000_000);
    false_one.updates.iter_mut().for_each(|u| u.ledger_id = id);
    let mut both: Vec<_> = acquired.iter().chain(&false_one.updates).collect();
    both.reverse();
    let v = read(&[&relay(&both).await], &id).await;
    assert_eq!(v.operator(), Some(winner), "{}", v.standing());
    let v = read(&[&relay(&false_one.updates.iter().collect::<Vec<_>>()).await], &id).await;
    assert!(why(&v).contains("no LedgerOpen"), "{}", why(&v));

    let by = (10..13).map(kp).find(|k| k.public_key() == winner).unwrap();
    let mut c = with_vault(&net, &kp(66), "x", &seats([66, 67, 68]), 1000, 60_000_000, 40_000_000);
    (c.id, c.updates) = (id, acquired.clone());
    let height = acquired.last().unwrap().block_height + 1;
    for (m, lid) in seats(SECOND) {
        let a = add(&c, &by, &m, &lid, None);
        c.push(&by, a, height, &[]);
    }
    let first = acquired.iter().find(|u| op(u) == 12).unwrap();
    let Ok(LedgerOperation::QuorumBegin { .. }) = LedgerOperation::tlv_decode(&first.message) else {
        panic!("a QuorumBegin")
    };
    let spec = VaultSpec {
        members: SECOND.iter().map(|m| kp(*m).public_key().to_string()).collect(),
        quorum_expiry: height + 1000,
        ledger_hash: hex::encode(c.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let out = spec.output(&by.public_key(), bitcoin::Network::Regtest).unwrap();
    let vault = net.chain.fund(out.script_pubkey(), 100_000);
    let refs = (seats(SECOND).into_iter())
        .map(|(m, l)| QuorumMemberRef::new(m.public_key(), l))
        .collect();
    let s = SECOND.map(kp);
    let b = begin(out.address.to_string(), vault, &spec, refs, 60_000_000, 40_000_000);
    c.push(&by, b, height, &[&s[0], &s[1], &s[2]]);
    let all: Vec<_> = c.updates.iter().collect();
    let v = read(&[&relay(&all).await], &id).await;
    assert_eq!((v.operator(), members(&v)), (Some(winner), SECOND.to_vec()), "{}", v.standing());
    let without: Vec<_> = c.updates.iter().filter(|u| op(u) != 55).collect();
    let v = read(&[&relay(&without).await], &id).await;
    assert!(why(&v).contains("do not show the whole of the dispute"), "{}", why(&v));
}

/// A copy of an update with a key's parity byte flipped, which anyone can make, is that update
/// (DEP-02 "Keys are compared by x"): a relay that holds only the copies, of the `LedgerOpen`, of the
/// operator's updates or of what its members cosigned, shows the ledger the updates show.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_holds_only_parity_copies_shows_the_ledger() {
    let net = TestNet::new(100).await;
    let (c, _) = renewed(&net, SECOND);
    let flip = |k: &bitcoin::secp256k1::PublicKey| {
        let mut b = k.serialize();
        b[0] ^= 1;
        bitcoin::secp256k1::PublicKey::from_slice(&b).unwrap()
    };
    let header = |u: &SignedLedgerUpdate| {
        let mut u = u.clone();
        u.operator_id = flip(&u.operator_id);
        u
    };
    let cosigner = |u: &SignedLedgerUpdate| {
        let mut f = u.clone();
        if let [c] = &mut f.cosignatures[..] {
            c.cosigner_pubkey = flip(&c.cosigner_pubkey);
        }
        f
    };
    let shown = |v: &LedgerView| {
        let s = &v.verified().unwrap_or_else(|| panic!("{}", why(v))).state;
        (s.sequence, s.parent_pubkey, s.quorum_expiry, members(v))
    };
    let whole = c.updates.iter().collect::<Vec<_>>();
    let is = shown(&read(&[&relay(&whole).await], &c.id).await);
    let open_only: Vec<_> = (c.updates.iter().enumerate())
        .map(|(i, u)| if i == 0 { header(u) } else { u.clone() })
        .collect();
    let every: Vec<_> = c.updates.iter().map(header).collect();
    let both: Vec<_> = every.iter().map(cosigner).collect();
    for (what, us) in [("the LedgerOpen's", open_only), ("every update's", every), ("the cosigners' too", both)] {
        assert!(us.iter().all(|u| u.verify_authentic().is_ok()), "{what}: authentic");
        let v = read(&[&relay(&us.iter().collect::<Vec<_>>()).await], &c.id).await;
        assert_eq!(shown(&v), is, "{what} copies");
    }
}

/// Anyone can publish under a ledger's tag. Thousands of custody changes by strangers, all in one
/// second and the newest there is, change nothing and cost seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_under_the_tag_changes_nothing() {
    let net = TestNet::new(100).await;
    let (mut c, _) = renewed(&net, SECOND);
    opens(&mut c, 110..115, 510, SECOND);
    let now = Timestamp::now().as_u64();
    let mut events: Vec<Event> = (c.updates.iter())
        .map(|u| event(u, &kp(OP), now - 600 + u.sequence_number))
        .collect();
    let (last, stranger) = (c.updates.last().unwrap().clone(), kp(66));
    for n in 0..4000u32 {
        let take = LedgerOperation::DisputeAcquire {
            new_custodian: stranger.public_key(),
            claim_txid: [n as u8; 32],
            new_reserves_address: n.to_string(),
            confiscation_txid: None,
        };
        let mut u = last.clone();
        u.operator_id = stranger.public_key();
        u.message = take.tlv_encode();
        u.cosignatures.clear();
        u.content_hash = u.compute_hash();
        events.push(event(&u, &stranger, now - 30));
    }
    // and in the very second of the second quorum's beginning, which a relay then hands out in part
    let begun = c.updates.iter().rfind(|u| u.message[2] == 12).unwrap().clone();
    for n in 0..1500u32 {
        let mut u = begun.clone();
        u.operator_id = stranger.public_key();
        u.block_height = n;
        u.content_hash = u.compute_hash();
        events.push(event(&u, &stranger, now - 600 + begun.sequence_number));
    }
    let url = spawn_relay_with(events).await;
    let t = std::time::Instant::now();
    let v = read(&[&url], &c.id).await;
    assert_eq!(members(&v), SECOND, "{}", v.standing());
    println!("{:?}", t.elapsed());
    assert!(t.elapsed() < std::time::Duration::from_secs(30), "{:?}", t.elapsed());
}

/// A lock counts when the quorum in force at its sequence cosigned it, and not one settled since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lock_counts_by_the_quorum_of_its_time() {
    let net = TestNet::new(100).await;
    let (c, _) = renewed(&net, SECOND);
    let lock = |n: u8| {
        let op = super::wallet_verify_tests::lock(n);
        let LedgerOperation::TransferLock { destination_deposit_id, transfer_id, .. } = op else {
            panic!("a lock")
        };
        (op, destination_deposit_id, transfer_id)
    };
    let pending = async |c: &Chain| {
        let (_, to, _) = lock(1);
        let all: Vec<_> = c.updates.iter().collect();
        let url = relay(&all).await;
        let t = NostrTransport::new(kp(88).secret_key(), vec![url]).await.unwrap();
        let mut v = LedgerView::read_custody(&t, &hex::encode(c.id)).await;
        v.require("test").unwrap();
        v.watch(&t, Watch::To(to)).await;
        v.pending_lock(|_| true)
    };
    let (op, _, transfer_id) = lock(1);
    let (first, second) = (FIRST.map(kp), SECOND.map(kp));
    let mut past = c.clone();
    past.push(&kp(OP), op.clone(), 520, &[&second[0], &second[1]]);
    assert_eq!(pending(&past).await, Some(transfer_id));
    let mut few = c.clone();
    few.push(&kp(OP), op.clone(), 520, &[&second[0]]);
    assert_eq!(pending(&few).await, None, "one of three");
    let fail = LedgerOperation::TransferFail {
        transfer_id,
        block_hash: [1; 32],
        reason: 1,
        commitment: None,
    };
    let mut strangers = past.clone();
    strangers.push(&kp(66), fail.clone(), 521, &[]);
    assert_eq!(pending(&strangers).await, Some(transfer_id), "a stranger settles nothing");
    past.push(&kp(OP), fail, 521, &[&second[0], &second[2]]);
    assert_eq!(pending(&past).await, None, "it was refunded");
    let _ = first;
}

/// The whole chain, read once and kept: the next wallet adds what is new to it, though a stranger's
/// update dated years ahead lay beside it, and reads it all again where the file was altered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_whole_chain_is_added_to() {
    let net = TestNet::new(100).await;
    let c = super::wallet_verify_tests::funded(&net);
    let split = c.updates.len() - 3;
    let id = hex::encode(c.id);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("chains").join(format!("{id}.log"));
    let op = kp(OP);
    let (early, late) = c.updates.split_at(split);
    let stranger = kp(66);
    let mut ahead = late[0].clone();
    ahead.operator_id = stranger.public_key();
    ahead.content_hash = ahead.compute_hash();
    let ahead = event(&resign(&ahead, &stranger), &stranger, now + 100_000_000);
    let old = |u: &SignedLedgerUpdate| event(u, &op, now - 5000 + u.sequence_number);
    let read = |events: Vec<Event>| {
        let (id, dir) = (id.clone(), dir.path().to_path_buf());
        async move {
            let url = spawn_relay_with(events).await;
            let t = NostrTransport::new(kp(88).secret_key(), vec![url]).await.unwrap();
            let v = LedgerView::read(&t, &id, Some(&dir)).await;
            v.verified().map(|l| l.state.sequence)
        }
    };
    let first: Vec<Event> = early.iter().map(old).chain([ahead]).collect();
    assert_eq!(read(first).await, Some(split as u64 - 1));
    // a relay that has only what came since
    let since = late.iter().map(|u| event(u, &op, now)).collect();
    let tip = c.updates.len() as u64 - 1;
    assert_eq!(read(since).await, Some(tip));
    assert_eq!(read(vec![]).await, Some(tip), "what was kept stands by itself");
    let kept = std::fs::read_to_string(&file).unwrap();
    let cut = kept.lines().skip(3).map(|l| format!("{l}\n")).collect::<String>();
    std::fs::write(&file, cut).unwrap();
    assert_eq!(read(vec![]).await, None, "a file cut short is no chain");
    let all: Vec<Event> = c.updates.iter().map(old).collect();
    assert_eq!(read(all).await, Some(tip));
}

/// Write `custody_read.json`, shared with cl-deposits and the spec: what is read of a ledger off some
/// of its updates. `cargo test -p deposits-node --lib write_custody_read -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes deposits-core/tests/vectors/custody_read.json"]
async fn write_custody_read_vector() {
    let net = TestNet::new(100).await;
    let mut cases: Vec<serde_json::Value> = Vec::new();
    let mut case = |name: &str, updates: Vec<&SignedLedgerUpdate>, asked: &[u64]| {
        cases.push(serde_json::json!({
            "name": name,
            "ledger_id": hex::encode(updates[0].ledger_id),
            "updates": updates.iter().map(|u| hex::encode(u.tlv_encode())).collect::<Vec<_>>(),
            "asked": asked,
        }));
    };
    let op = |u: &SignedLedgerUpdate| u.message[2];
    // the updates a reader asks for, with the newest three
    let few = |c: &Chain| -> Vec<SignedLedgerUpdate> {
        let n = c.updates.len() as u64;
        let custody = |u: &&SignedLedgerUpdate| {
            deposits_core::custody_read::CUSTODY_OPS.contains(&u.message[2]) || u.sequence_number + 3 >= n
        };
        c.updates.iter().filter(custody).cloned().collect()
    };
    let (mut c, begun) = renewed(&net, SECOND);
    opens(&mut c, 110..115, 510, SECOND);
    let all = few(&c);
    let hiding = |seq: u64| all.iter().filter(|u| u.sequence_number != seq).collect::<Vec<_>>();
    case("two quorums, and the newest updates", all.iter().collect(), &[]);
    // A copy of the tip with a cosigner key's parity byte flipped verifies and has its hashes, and its key
    // is seated by nobody: it made the reading refuse the ledger (merging merge9's reader-poison, 2026-12-22).
    let tip = all.last().unwrap();
    for i in 0..tip.cosignatures.len() {
        let mut copy = tip.clone();
        let mut key = copy.cosignatures[i].cosigner_pubkey.serialize();
        key[0] ^= 1;
        copy.cosignatures[i].cosigner_pubkey = bitcoin::secp256k1::PublicKey::from_slice(&key).unwrap();
        case(
            &format!("the same, with a copy of its tip whose cosigner key {i} has its parity byte flipped, first"),
            std::iter::once(&copy).chain(all.iter()).collect(),
            &[],
        );
    }
    // Where only copies are held, a copy is the update (DEP-02 "Keys are compared by x").
    let copy = |u: &SignedLedgerUpdate| {
        let mut u = u.clone();
        let mut key = u.operator_id.serialize();
        key[0] ^= 1;
        u.operator_id = bitcoin::secp256k1::PublicKey::from_slice(&key).unwrap();
        u
    };
    let copies: Vec<_> = all.iter().map(copy).collect();
    case(
        "the first, with only a copy of its LedgerOpen whose operator key has its parity byte flipped",
        copies[..1].iter().chain(&all[1..]).collect(),
        &[],
    );
    case("the first, with only such copies of every update", copies.iter().collect(), &[]);
    case("without its LedgerOpen", hiding(0), &[]);
    case("without its second QuorumBegin", hiding(begun), &[]);
    case(
        "with nothing since the second QuorumBegin, nor it",
        all.iter().filter(|u| u.sequence_number < begun).collect(),
        &[],
    );
    let (mut same, again) = renewed(&net, FIRST);
    opens(&mut same, 110..115, 510, FIRST);
    let shown = few(&same);
    case(
        "a renewal of the same members hidden, before the term it extends ends",
        shown.iter().filter(|u| u.sequence_number != again).collect(),
        &[],
    );
    opens(&mut same, 115..120, 1001, FIRST);
    let shown = few(&same);
    case(
        "the same, once they sign past that term",
        shown.iter().filter(|u| u.sequence_number != again).collect(),
        &[],
    );
    let mut other = c.clone();
    other.updates.truncate(begun as usize - 3);
    renew(&net, &mut other, [30, 31, 32], 2000, 500, FIRST);
    let two = few(&other);
    let at = begun as usize - 3;
    case(
        "two second quorums at one sequence, the same quorum's signatures on both",
        all.iter().chain(two.iter().filter(|u| u.sequence_number as usize >= at)).collect(),
        &[],
    );
    let mut alone = c.clone();
    let mut b = c.updates[begun as usize].clone();
    b.cosignatures.truncate(1);
    b.content_hash = b.compute_hash();
    alone.updates[begun as usize] = resign(&b, &kp(OP));
    let shown = few(&alone);
    case(
        "a second QuorumBegin one of three cosigned, and nothing after it",
        shown.iter().filter(|u| u.sequence_number <= begun).collect(),
        &[],
    );
    // A change of custody on an update that is no change of custody.
    let mut won = with_vault(&net, &kp(OP), "bcrt1qwon", &seats(FIRST), 1000, 60_000_000, 40_000_000);
    opens(&mut won, 100..110, 30, FIRST);
    let fork = won.updates.len() as u64 - 4;
    let mut taken = won.clone();
    taken.updates.truncate(fork as usize);
    let winner = kp(11);
    let acquired = super::wallet_verify_tests::acquired_chain();
    for mut step in super::test_net::ops(&acquired) {
        match &mut step {
            LedgerOperation::DisputeEnter { last_valid_sequence, .. } => *last_valid_sequence = fork - 1,
            LedgerOperation::DisputeAcquire { new_custodian, .. } => *new_custodian = winner.public_key(),
            LedgerOperation::DisputeArmed { .. } => {}
            _ => continue,
        }
        taken.push(&winner, step, 1100, &[]);
    }
    let took = few(&taken);
    let mut both = few(&won);
    both.extend(took.iter().filter(|u| u.sequence_number >= fork).cloned());
    let parent = won.updates[fork as usize - 1].clone();
    case("a member acquired it, at an update that is not shown", both.iter().collect(), &[]);
    case(
        "the same, asked for and shown",
        both.iter().chain([&parent]).collect(),
        &[fork - 1],
    );
    case("the same, asked for and not shown", both.iter().collect(), &[fork - 1]);
    let mut seated = taken.clone();
    let height = 1101;
    for (m, lid) in seats(SECOND) {
        let a = add(&seated, &winner, &m, &lid, None);
        seated.push(&winner, a, height, &[]);
    }
    let spec = VaultSpec {
        members: SECOND.iter().map(|m| kp(*m).public_key().to_string()).collect(),
        quorum_expiry: 2100,
        ledger_hash: hex::encode(seated.tip()),
        protocol_version: deposits_core::ruleset::CURRENT.into(),
    };
    let out = spec.output(&winner.public_key(), bitcoin::Network::Regtest).unwrap();
    let vault = net.chain.fund(out.script_pubkey(), 100_000);
    let refs = (seats(SECOND).into_iter())
        .map(|(m, l)| QuorumMemberRef::new(m.public_key(), l))
        .collect();
    let b = begin(out.address.to_string(), vault, &spec, refs, 60_000_000, 40_000_000);
    let s = SECOND.map(kp);
    seated.push(&winner, b, height, &[&s[0], &s[1], &s[2]]);
    let mut all_of = few(&won);
    all_of.extend(few(&seated).into_iter().filter(|u| u.sequence_number >= fork));
    case("the winner seated a quorum, and what its dispute stands on is not shown", all_of.iter().collect(), &[fork - 1]);
    all_of.push(parent);
    case("the winner seated a quorum", all_of.iter().collect(), &[]);
    case(
        "the winner's quorum, and its acquire hidden",
        all_of.iter().filter(|u| op(u) != 55).collect(),
        &[],
    );
    // locks, under the second quorum
    let mut c = renewed(&net, SECOND).0;
    let s = SECOND.map(kp);
    let fail = |n: u8| LedgerOperation::TransferFail {
        transfer_id: [n; 32],
        block_hash: [1; 32],
        reason: 1,
        commitment: None,
    };
    let lock = super::wallet_verify_tests::lock;
    for (what, by) in [
        (lock(1), vec![&s[0], &s[1]]),
        (lock(2), vec![&s[0], &s[1]]),
        (fail(2), vec![&s[1], &s[2]]),
        (lock(4), vec![&s[0]]),
    ] {
        c.push(&kp(OP), what, 520, &by);
    }
    c.push(&kp(66), fail(1), 521, &[]);
    case("locks", c.updates.iter().collect(), &[]);
    cases.last_mut().unwrap()["locks"] = serde_json::json!([1, 2, 3, 4, 5].map(|n| hex::encode([n; 32])));
    for c in &mut cases {
        c["expect"] = deposits_core::custody_read::vector_result(c);
        println!("{}: {}", c["name"], c["expect"]);
    }
    let v = serde_json::json!({
        "_doc": "DEP-04 \u{a7} Reading a long ledger (PROPOSED): what a reader makes of some of a ledger's updates. updates: those read, in any order; asked: the sequences it has asked for already. expect: the operator, the members (sorted), expiry and sequence read; or wants, the sequences it must ask for; or unread. locks: what it makes of those transfers.",
        "cases": cases,
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../deposits-core/tests/vectors/custody_read.json");
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

/// `u`, altered, signed by `by` again.
fn resign(u: &SignedLedgerUpdate, by: &Keypair) -> SignedLedgerUpdate {
    let mut u = u.clone();
    u.operator_signature = *bitcoin::secp256k1::Secp256k1::new()
        .sign_schnorr_no_aux_rand(
            &bitcoin::secp256k1::Message::from_digest(u.operator_digest()),
            by,
        )
        .as_ref();
    u.content_hash = u.compute_hash();
    assert!(u.verify_authentic().is_ok());
    u
}
