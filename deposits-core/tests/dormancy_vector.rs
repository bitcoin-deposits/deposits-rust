//! DEP-20 §8 dormancy and DEP-03 reference feerate, pinned by the vector cl-deposits
//! generates (inspect/vectors/dormancy.txt there): pk() key-path addresses, the bucket's
//! spin-outs, the dormancy floor, and the feerate median and bounds.

use deposits_core::rotation_order::feerate_bounds;
use deposits_core::types::{pk_key_path_spk, Deposit, LedgerState, PendingExit};

fn cases() -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for line in include_str!("vectors/dormancy.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        if let Some(n) = line.strip_prefix("case ") {
            out.push((n.to_string(), Vec::new()));
        } else {
            out.last_mut().unwrap().1.push(line.to_string());
        }
    }
    out
}

fn state() -> LedgerState {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let sk = bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap();
    LedgerState::new(
        bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk),
        String::new(),
        0,
    )
}

#[test]
fn dormancy_vector_matches_cl() {
    let mut checked = 0;
    let mut bucket = None;
    for (name, lines) in cases() {
        match name.as_str() {
            "pk_address" => {
                for l in &lines {
                    let w: Vec<&str> = l.split(' ').collect();
                    let ours = pk_key_path_spk(w[1])
                        .map_or("-".to_string(), |s| hex::encode(s.as_bytes()));
                    assert_eq!(ours, w[2], "{}", w[1]);
                    checked += 1;
                }
            }
            "bucket" => {
                let mut st = state();
                st.vault_current = true;
                let mut kv = std::collections::HashMap::new();
                let mut ats = Vec::new();
                let mut offers: Vec<Vec<String>> = Vec::new();
                for l in &lines {
                    let w: Vec<&str> = l.split(' ').collect();
                    match w[0] {
                        "deposit" => {
                            let id: [u8; 16] = hex::decode(w[1]).unwrap().try_into().unwrap();
                            let mut d = Deposit::new(w[2].to_string(), None);
                            d.deposit_id = id;
                            d.balance = w[3].parse().unwrap();
                            d.locked_balance = w[4].parse().unwrap();
                            d.last_signed_activity = w[5].parse().unwrap();
                            st.deposits.insert(id, d);
                        }
                        "pending_exit" => {
                            let id: [u8; 16] = hex::decode(w[1]).unwrap().try_into().unwrap();
                            st.pending_exits.insert(
                                [0xee; 32],
                                PendingExit {
                                    deposit_id: id,
                                    amount: 1000,
                                    exit_address: vec![0],
                                    expires_at: None,
                                    block_height: 0,
                                    seq: 0,
                                },
                            );
                        }
                        "at" => ats.push(w.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
                        "offer" => offers.push(w.iter().map(|s| s.to_string()).collect::<Vec<_>>()),
                        k => {
                            kv.insert(k.to_string(), w[1].to_string());
                        }
                    }
                }
                st.reference_feerate = Some(kv["feerate"].parse().unwrap());
                st.dormancy_blocks = kv["dormancy_blocks"].parse().unwrap();
                st.dormancy_notice = Some((
                    kv["notice_height"].parse().unwrap(),
                    kv["rotation_height"].parse().unwrap(),
                ));
                assert_eq!(st.dormancy_amount_msats().to_string(), kv["floor_msat"]);
                bucket = Some(st.clone());
                for w in &offers {
                    let ours: Vec<String> = st
                        .dormancy_offer(w[1].parse().unwrap())
                        .iter()
                        .map(|e| format!("{}:{}", hex::encode(e.deposit_id), e.amount))
                        .collect();
                    assert_eq!(ours, w[2..].to_vec(), "offer at {}", w[1]);
                    checked += 1;
                }
                for w in ats {
                    let ours: Vec<String> = st
                        .dormancy_spin_outs(w[1].parse().unwrap())
                        .into_iter()
                        .map(|(id, bal, spk)| {
                            format!(
                                "{}:{}:{}",
                                hex::encode(id),
                                bal,
                                hex::encode(spk.as_bytes())
                            )
                        })
                        .collect();
                    assert_eq!(ours, w[2..].to_vec(), "spin-outs at {}", w[1]);
                    checked += 1;
                }
            }
            "migration" => {
                // DEP-20 §8.3 over the bucket above: manifest codec, hash, selection and output.
                use bitcoin::hashes::{sha256, Hash};
                use deposits_core::messages::{decode_manifest, encode_manifest};
                use deposits_core::types::MigrationNotice;
                let mut st = bucket.clone().expect("bucket case first");
                let mut kv = std::collections::HashMap::new();
                for l in &lines {
                    let w: Vec<&str> = l.split(' ').collect();
                    if w[0] != "total" {
                        kv.insert(w[0].to_string(), w[1].to_string());
                        continue;
                    }
                    let m = decode_manifest(&hex::decode(&kv["manifest"]).unwrap()).unwrap();
                    st.migration = Some(MigrationNotice {
                        receiver: bitcoin::secp256k1::PublicKey::from_secret_key(
                            &bitcoin::secp256k1::Secp256k1::new(),
                            &bitcoin::secp256k1::SecretKey::from_slice(&{
                                let mut k = [0u8; 32];
                                k[31] = 5;
                                k
                            })
                            .unwrap(),
                        ),
                        manifest: m.iter().map(|e| e.deposit_id).collect(),
                        spk: hex::decode(&kv["receiver_spk"]).unwrap(),
                        total: w[1].parse().unwrap(),
                        premium: kv["premium"].parse().unwrap(),
                        expires: u32::MAX,
                    });
                    let (sats, entries) = match st.dormancy_migration(1050, 1050) {
                        Some((e, _, s)) => (s, e),
                        None => (0, Vec::new()),
                    };
                    let ours: Vec<String> = entries
                        .iter()
                        .map(|e| format!("{}:{}", hex::encode(e.deposit_id), e.amount))
                        .collect();
                    assert_eq!(sats.to_string(), w[3], "migration sats under {}", w[1]);
                    assert_eq!(ours, w[4..].to_vec(), "migration under {}", w[1]);
                    checked += 1;
                }
                let enc = hex::decode(&kv["manifest"]).unwrap();
                assert_eq!(encode_manifest(&decode_manifest(&enc).unwrap()), enc);
                assert_eq!(
                    hex::encode(sha256::Hash::hash(&enc).to_byte_array()),
                    kv["manifest_hash"]
                );
            }
            "feerate" => {
                for l in &lines {
                    let w: Vec<&str> = l.split(' ').collect();
                    let mut fs: Vec<u64> = w[1..7].iter().map(|x| x.parse().unwrap()).collect();
                    fs.sort_unstable();
                    let m = (fs[2] + fs[3]) / 2;
                    let (lo, hi) = feerate_bounds(m);
                    assert_eq!(
                        (m, lo, hi),
                        (
                            w[8].parse().unwrap(),
                            w[10].parse().unwrap(),
                            w[12].parse().unwrap()
                        ),
                        "{l}"
                    );
                    checked += 1;
                }
            }
            _ => {}
        }
    }
    assert!(checked >= 9);
}

/// The fold: a notice, then the QuorumBegin consuming it must record exactly the spin-outs,
/// which it debits to zero; a notice too early, or a second one, is refused.
#[test]
fn dormancy_fold() {
    use deposits_core::messages::{ExitOutput, LedgerOperation};
    use deposits_core::types::{with_apply_ctx, ApplyCtx};
    let mut st = state();
    st.vault_current = true;
    st.dormancy_blocks = 5;
    st.dormancy_notice_blocks = 3;
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let k = bitcoin::secp256k1::PublicKey::from_secret_key(
        &secp,
        &bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap(),
    );
    let desc = format!("pk({})", hex::encode(k.serialize()));
    let mut d = Deposit::new(desc, None);
    d.balance = 3_000_000;
    let id = d.deposit_id;
    st.deposits.insert(id, d);
    st.rebuild_balance_cache();
    let at = |h| ApplyCtx {
        height: h,
        seq: 1,
        hash: [0; 32],
        operator: None,
    };
    let notice = |r| LedgerOperation::DormancyNotice {
        rotation_height: r,
        migration_receiver: None,
        manifest_hash: None,
        migration_manifest: Vec::new(),
        dormancy_accept: None,
        premium: None,
        receiver_quorum_begin: None,
    };
    assert!(
        with_apply_ctx(at(10), || st.apply(&notice(12))).is_err(),
        "less than notice_blocks ahead"
    );
    st = with_apply_ctx(at(10), || st.apply(&notice(13))).unwrap();
    assert!(
        with_apply_ctx(at(10), || st.apply(&notice(20))).is_err(),
        "one outstanding"
    );
    let qb = |outs: Vec<ExitOutput>| LedgerOperation::QuorumBegin {
        reserves_id: "x".into(),
        spending_txid: [0; 32],
        new_outpoint_txid: [0; 32],
        new_outpoint_vout: 0,
        amount: 45_000_000,
        quorum_expiry: 9000,
        ledger_hash: [0; 32],
        quorum_members: Vec::new(),
        collateral_amount: 20_000_000,
        protocol_version: Some("cltv-offset-v2".into()),
        exit_cutoff_height: Some(14),
        exit_outputs: Vec::new(),
        splice_in_outpoint: None,
        splice_in_amount: None,
        reference_feerate: None,
        dormancy_outputs: outs,
        migration_manifest: Vec::new(),
        migration_receiver: None,
        migration_vout: None,
        consumed_notice: None,
        rotation_rungs: vec![],
        collateral_return: None,
        max_op_expiry_blocks: None,
        quorum_standbys: Vec::new(),
    };
    let e = with_apply_ctx(at(14), || st.apply(&qb(Vec::new()))).unwrap_err();
    assert!(
        format!("{e:?}").contains("dormancy_outputs"),
        "omitting the spin-out: {e:?}"
    );
    let r = with_apply_ctx(at(14), || {
        st.apply(&qb(vec![ExitOutput {
            deposit_id: id,
            amount: 3_000_000,
            vout: 1,
        }]))
    });
    if let Err(e) = &r {
        assert!(
            !format!("{e:?}").contains("dormancy_outputs"),
            "the spin-out is accepted: {e:?}"
        );
    } else {
        let next = r.unwrap();
        assert_eq!(next.deposits[&id].balance, 0);
        assert!(next.dormancy_notice.is_none());
    }
}

/// DEP-20 §8.3 receiver fold: one outstanding accept within capacity, ordinary credits cannot eat
/// its reservation, and the receiver may not rotate while it is outstanding (until expiry + 6).
#[test]
fn migration_receiver_fold() {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::types::{with_apply_ctx, ApplyCtx};
    let mut st = state();
    st.vault_current = true;
    st.reserves_amount = 10_000_000;
    let mut d = Deposit::new("pk(02aa)".into(), None);
    d.balance = 0;
    let id = d.deposit_id;
    st.deposits.insert(id, d);
    st.rebuild_balance_cache();
    let at = |h| ApplyCtx {
        height: h,
        seq: 1,
        hash: [0; 32],
        operator: None,
    };
    let accept = |total| LedgerOperation::DormancyAccept {
        premium_deposit: None,
        exit_address: hex::decode(format!("5120{}", "ab".repeat(32))).unwrap(),
        expires_at_height: 100,
        manifest_hash: [9u8; 32],
        offer_event_id: [0; 32],
        accepted_total: total,
        source_ledger_id: None,
    };
    assert!(
        with_apply_ctx(at(10), || st.apply(&accept(10_000_001))).is_err(),
        "over capacity"
    );
    st = with_apply_ctx(at(10), || st.apply(&accept(6_000_000))).unwrap();
    assert!(
        with_apply_ctx(at(11), || st.apply(&accept(1_000))).is_err(),
        "one outstanding"
    );
    let credit = |amount| LedgerOperation::OnchainCredit {
        txid: [3; 32],
        vout: 0,
        deposit_id: id,
        amount,
        funding_address: "bcrt1qother".into(),
        commitment: None,
    };
    assert!(
        with_apply_ctx(at(12), || st.apply(&credit(4_000_001))).is_err(),
        "an ordinary credit cannot eat the reservation"
    );
    // Nor one that arrived by invoice: the reservation is against capacity, however it is used.
    let paid = |amount| LedgerOperation::InvoiceCredit {
        deposit_id: id,
        amount,
        payment_hash: [4; 32],
        invoice_id: "bolt11:paid".into(),
        sequence_number: 0,
        wallet_authorization: None,
        commitment: None,
    };
    assert!(
        with_apply_ctx(at(12), || st.apply(&paid(4_000_001))).is_err(),
        "an invoice credit cannot eat the reservation"
    );
    assert!(
        with_apply_ctx(at(12), || st.apply(&paid(4_000_000))).is_ok(),
        "one that leaves the reservation whole is taken"
    );
    assert!(
        with_apply_ctx(at(106), || st.apply(&paid(4_000_001))).is_ok(),
        "and once the accept has lapsed its reservation is released"
    );
    let qb = LedgerOperation::QuorumBegin {
        reserves_id: "x".into(),
        spending_txid: [0; 32],
        new_outpoint_txid: [0; 32],
        new_outpoint_vout: 0,
        amount: 15_000_000,
        quorum_expiry: 9000,
        ledger_hash: [0; 32],
        quorum_members: Vec::new(),
        collateral_amount: 20_000_000,
        protocol_version: Some("cltv-offset-v2".into()),
        exit_cutoff_height: Some(20),
        exit_outputs: Vec::new(),
        splice_in_outpoint: None,
        splice_in_amount: None,
        reference_feerate: None,
        dormancy_outputs: Vec::new(),
        migration_manifest: Vec::new(),
        migration_receiver: None,
        migration_vout: None,
        consumed_notice: None,
        rotation_rungs: vec![],
        collateral_return: None,
        max_op_expiry_blocks: None,
        quorum_standbys: Vec::new(),
    };
    let e = with_apply_ctx(at(20), || st.apply(&qb)).unwrap_err();
    assert!(format!("{e:?}").contains("migration_freeze"), "{e:?}");
    // Past expires + 6 the accept lapses: the freeze lifts and the reservation frees.
    let r = with_apply_ctx(at(106), || st.apply(&qb));
    assert!(
        !format!("{r:?}").contains("migration_freeze"),
        "the freeze lifts after expiry: {r:?}"
    );
    assert!(with_apply_ctx(at(106), || st.apply(&credit(4_000_001))).is_ok());
}

/// DEP-20 §8.3 (L4): the accept a notice carries must come from a quorum-backed receiver ledger
/// (its signed QuorumBegin, majority-cosigned, and the accept majority-cosigned by those members)
/// and pay the receiver operator's own address — the vector cl-deposits generates.
#[test]
fn migration_accept_vector_matches_cl() {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::types::{with_apply_ctx, ApplyCtx};
    use deposits_core::TlvDecode;
    let mut n = 0;
    for line in include_str!("vectors/migration_accept.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let w: Vec<&str> = line.split(' ').collect();
        let op = LedgerOperation::tlv_decode(&hex::decode(w[3]).unwrap()).unwrap();
        let st = state();
        let at = ApplyCtx {
            height: 100,
            seq: 1,
            hash: [0; 32],
            operator: None,
        };
        let got = match with_apply_ctx(at, || st.apply(&op)) {
            Ok(_) => "ok",
            Err(_) => "refuse",
        };
        assert_eq!(got, w[2], "case {}", w[1]);
        n += 1;
    }
    assert_eq!(n, 11);
}

/// DEP-20 §8.3 MigrationCredit (op 105): the source's signed notice and the QuorumBegin that
/// consumed it resolve the receiver's accept, crediting exactly what migrated — cl's vector.
#[test]
fn migration_credit_vector_matches_cl() {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::types::{with_apply_ctx, ApplyCtx};
    use deposits_core::TlvDecode;
    let at = |h| ApplyCtx {
        height: h,
        seq: 1,
        hash: [0; 32],
        operator: None,
    };
    let mut kv = std::collections::HashMap::new();
    let mut n = 0;
    for line in include_str!("vectors/migration_credit.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let w: Vec<&str> = line.split(' ').collect();
        if w[0] != "case" {
            kv.insert(w[0].to_string(), w[1].to_string());
            continue;
        }
        let operator =
            bitcoin::secp256k1::PublicKey::from_slice(&hex::decode(&kv["operator"]).unwrap())
                .unwrap();
        let mut st = LedgerState::new(operator, String::new(), 0);
        st.ledger_id = hex::decode(&kv["ledger"]).unwrap().try_into().unwrap();
        st.reserves_amount = kv["reserves"].parse().unwrap();
        let accept = LedgerOperation::tlv_decode(&hex::decode(&kv["accept"]).unwrap()).unwrap();
        st = with_apply_ctx(at(100), || st.apply(&accept)).unwrap();
        let credit = LedgerOperation::tlv_decode(&hex::decode(w[3]).unwrap()).unwrap();
        let r = with_apply_ctx(at(160), || st.apply(&credit));
        assert_eq!(
            if r.is_ok() { "ok" } else { "refuse" },
            w[2],
            "case {}: {:?}",
            w[1],
            r.as_ref().err()
        );
        if let Ok(next) = r {
            for b in &w[4..] {
                let (id, amt) = b.split_once(':').unwrap();
                let id: [u8; 16] = hex::decode(id).unwrap().try_into().unwrap();
                let bal = next.deposits.get(&id).map_or(0, |d| d.balance);
                assert_eq!(bal.to_string(), amt, "case {} balance", w[1]);
            }
        }
        n += 1;
    }
    assert_eq!(n, 8);
}

/// DEP-08 §Receive Authorization: a migration opens a deposit new on the receiver without
/// `receive_requires_sig`, and credits one that exists as it stands. A depositor who relies on the
/// flag opens the same descriptor flagged on the receiver first: run here on cl's `migrated` case.
#[test]
fn a_migration_keeps_the_flag_of_a_deposit_opened_first() {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::types::{with_apply_ctx, ApplyCtx, Deposit};
    use deposits_core::TlvDecode;
    let at = |h| ApplyCtx {
        height: h,
        seq: 1,
        hash: [0; 32],
        operator: None,
    };
    let text = include_str!("vectors/migration_credit.txt");
    let kv: std::collections::HashMap<&str, &str> = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.starts_with("case"))
        .filter_map(|l| l.split_once(' '))
        .collect();
    let case: Vec<&str> = text.lines().find(|l| l.starts_with("case migrated ok")).unwrap().split(' ').collect();
    let operator = bitcoin::secp256k1::PublicKey::from_slice(&hex::decode(kv["operator"]).unwrap()).unwrap();
    let mut st = LedgerState::new(operator, String::new(), 0);
    st.ledger_id = hex::decode(kv["ledger"]).unwrap().try_into().unwrap();
    st.reserves_amount = kv["reserves"].parse().unwrap();
    let accept = LedgerOperation::tlv_decode(&hex::decode(kv["accept"]).unwrap()).unwrap();
    st = with_apply_ctx(at(100), || st.apply(&accept)).unwrap();
    // the depositor of a1.. opened its deposit here first, flagged; b2.. did not
    let first: [u8; 16] = [0xa1; 16];
    let other: [u8; 16] = [0xb2; 16];
    let mut d = Deposit::new("pk(a1)".to_string(), None);
    d.deposit_id = first;
    d.receive_requires_sig = true;
    st.deposits.insert(first, d);
    let credit = LedgerOperation::tlv_decode(&hex::decode(case[3]).unwrap()).unwrap();
    let next = with_apply_ctx(at(160), || st.apply(&credit)).unwrap();
    assert!(next.deposits[&first].receive_requires_sig, "the deposit opened first keeps its flag");
    assert_eq!(next.deposits[&first].balance, 900_000, "and is credited");
    assert!(!next.deposits[&other].receive_requires_sig, "the one it opened has none");
    assert_eq!(next.deposits[&other].balance, 5_000_000);
}

/// DEP-20 §8.3 Splice across a custody change: what the next rotation must splice after an acquire,
/// and how a migration accepted since is credited. Generated by cl-deposits.
#[test]
fn migration_custody_vector_matches_cl() {
    use deposits_core::messages::LedgerOperation;
    use deposits_core::types::{with_apply_ctx, ApplyCtx};
    use deposits_core::TlvDecode;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/migration_custody.json")).unwrap();
    let text = |x: &serde_json::Value| x.as_str().unwrap().to_string();
    let bytes = |x: &serde_json::Value| hex::decode(text(x)).unwrap();
    let operator = bitcoin::secp256k1::PublicKey::from_slice(&bytes(&v["operator"])).unwrap();
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        let mut st = LedgerState::new(operator, String::new(), 0);
        st.ledger_id = bytes(&v["ledger"]).try_into().unwrap();
        st.reserves_amount = v["reserves"].as_u64().unwrap();
        for (i, s) in c["steps"].as_array().unwrap().iter().enumerate() {
            let at = ApplyCtx {
                height: s["height"].as_u64().unwrap() as u32,
                seq: 1,
                hash: [0; 32],
                operator: None,
            };
            let op = LedgerOperation::tlv_decode(&bytes(&s["op"])).unwrap();
            let r = with_apply_ctx(at, || st.apply(&op));
            let why = format!("{}, step {i}: {:?}", c["case"], r.as_ref().err());
            assert_eq!(r.is_ok(), s["applies"] == "yes", "{why}");
            if let Ok(next) = r {
                st = next;
            }
            let splice = st
                .dormancy_accept
                .as_ref()
                .and_then(|a| a.outpoint)
                .map(|(t, v)| format!("{}:{v}", hex::encode(t)));
            assert_eq!(splice.as_deref(), s["splice"].as_str(), "{why}");
            n += 1;
        }
        for b in c["balances"].as_array().unwrap() {
            let id: [u8; 16] = bytes(&b["deposit_id"]).try_into().unwrap();
            let has = st.deposits.get(&id).map_or(0, |d| d.balance);
            assert_eq!(b["msats"].as_u64(), Some(has), "{}", c["case"]);
        }
    }
    assert_eq!(n, 49);
}
