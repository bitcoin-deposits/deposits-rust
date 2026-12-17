//! DEP-03 §"Where a dispute starts", judged on chains and entries alone, against the vector shared
//! with cl-deposits (tests/vectors/fork_support.json). Each case's answer is written here by hand;
//! `WRITE_FORK_SUPPORT=<file>` records the updates beside it.

use super::acquisition_tests::{kp, with_vault};
use super::named_dispute_tests::state;
use super::test_net::{Chain, TestNet};
use bitcoin::secp256k1::{Keypair, PublicKey};
use deposits_core::fork_support::{dispute_readings, named_below_own_promise};
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

const EXPIRY: u32 = 1000;

/// A ledger of operator 1 and members 10, 11, 12 (a threshold of two), all in order to sequence 4,
/// its QuorumBegin.
pub(super) struct Book {
    pub op: Keypair,
    pub ms: Vec<Keypair>,
    pub chain: Chain,
    pub forks: Vec<SignedLedgerUpdate>,
    /// The block its members enter at.
    pub entered_at: u32,
}

impl Book {
    async fn new() -> Book {
        let net = TestNet::new(1010).await;
        let op = kp(1);
        let ms: Vec<Keypair> = [10, 11, 12].map(kp).to_vec();
        let quorum: Vec<(Keypair, String)> = ms
            .iter()
            .map(|m| (*m, hex::encode(Chain::open(m, "bcrt1qown", 0, 0).id)))
            .collect();
        let chain = with_vault(
            &net,
            &op,
            "bcrt1qsupport",
            &quorum,
            EXPIRY,
            20_000_000_000,
            30_000_000_000,
        );
        Book {
            op,
            ms,
            chain,
            forks: Vec::new(),
            entered_at: EXPIRY + 5,
        }
    }

    /// Open a deposit and credit it `sats`, the credit cosigned by the members `by`.
    fn credit(&mut self, seed: u8, sats: u64, by: &[usize]) {
        for step in credit(seed, sats) {
            let credits = matches!(step, LedgerOperation::OnchainCredit { .. });
            self.push(step, 300, if credits { by } else { &[0, 1] });
        }
    }

    fn push(&mut self, op: LedgerOperation, h: u32, by: &[usize]) {
        let op = state(&self.chain).fill_balance_commitments_at(op, h);
        let signers: Vec<&Keypair> = by.iter().map(|i| &self.ms[*i]).collect();
        self.chain.push(&self.op, op, h, &signers);
    }

    /// Another chain from this one's first `n` updates.
    fn branch(&self, n: usize) -> Chain {
        let mut c = Chain::open(
            &self.op,
            &self.chain.reserves,
            20_000_000_000,
            30_000_000_000,
        );
        c.updates = self.chain.updates[..n].to_vec();
        c
    }

    /// `who` enters at `lvs` on `on` and arms.
    fn enter(&mut self, who: &Keypair, on: &Chain, lvs: usize) {
        let mut f = Chain::open(&self.op, &on.reserves, 20_000_000_000, 30_000_000_000);
        f.updates = on.updates[..=lvs].to_vec();
        f.push(
            who,
            LedgerOperation::DisputeEnter {
                last_valid_sequence: lvs as u64,
                reason: "quorum_expired".into(),
                anchor_block_hash: None,
                anchor_block_height: None,
                fraud_proof_hash: None,
                fraud_proof: None,
            },
            self.entered_at,
            &[],
        );
        f.push(
            who,
            LedgerOperation::DisputeArmed {
                armed_block: self.entered_at,
                commitment_hash: [7; 20],
                target_reserves: "t".into(),
                replacement_collateral: None,
                rearm_round: None,
            },
            self.entered_at,
            &[],
        );
        self.forks.extend(f.updates[lvs + 1..].to_vec());
    }

    /// `who` signs another `DisputeEnter`, naming `lvs`, and another arm on the fork it has: as
    /// both implementations re-entered until 2026-12-16.
    fn append(&mut self, who: &Keypair, lvs: u64) {
        let mut f = Chain::open(
            &self.op,
            &self.chain.reserves,
            20_000_000_000,
            30_000_000_000,
        );
        let mine = self
            .forks
            .iter()
            .filter(|u| u.operator_id == who.public_key());
        f.updates = mine.cloned().collect();
        let had = f.updates.len();
        for op in [0, 1].map(|i| f.updates[i].message.clone()) {
            let mut op = LedgerOperation::tlv_decode(&op).unwrap();
            if let LedgerOperation::DisputeEnter {
                last_valid_sequence,
                ..
            } = &mut op
            {
                *last_valid_sequence = lvs;
            }
            f.push(who, op, EXPIRY + 6, &[]);
        }
        self.forks.extend(f.updates[had..].to_vec());
    }

    fn all(&self, beside: &[&Chain]) -> Vec<SignedLedgerUpdate> {
        let mut out = self.chain.updates.clone();
        for c in beside {
            for u in &c.updates {
                if !out.iter().any(|o| o.chain_hash() == u.chain_hash()) {
                    out.push(u.clone());
                }
            }
        }
        out.extend(self.forks.clone());
        out
    }
}

pub(super) fn credit(seed: u8, sats: u64) -> [LedgerOperation; 2] {
    let descriptor = format!("pk({})", kp(seed).public_key());
    let deposit_id = deposits_core::compute_deposit_id(&descriptor);
    [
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
        LedgerOperation::OnchainCredit {
            txid: [seed; 32],
            vout: 0,
            deposit_id,
            amount: sats * 1000,
            funding_address: "bcrt1qfund".into(),
            commitment: None,
        },
    ]
}

/// What a case says: each supported reading's fork point, who may win there and what is owed there
/// (sats); the lowest sequence named; and whether who named the first fork point had cosigned past
/// it.
struct Want {
    supported: Vec<(u64, Vec<usize>, u64)>,
    lowest: u64,
    below_promise: bool,
    /// The block of the spend, or the chain's height without one: no update is signed later.
    tip: Option<u32>,
}

async fn cases() -> Vec<(&'static str, Vec<SignedLedgerUpdate>, Want)> {
    let mut out = Vec::new();
    let mut want = |name, updates, supported: &[(u64, &[usize], u64)], lowest, below_promise| {
        out.push((
            name,
            updates,
            Want {
                supported: supported
                    .iter()
                    .map(|(s, w, o)| (*s, w.to_vec(), *o))
                    .collect(),
                lowest,
                below_promise,
                tip: None,
            },
        ))
    };
    // 2,000 sats owed at 6, 8,000 at 8: everything cosigned.
    let mut base = Book::new().await;
    base.credit(99, 2_000, &[0, 1]);
    base.credit(98, 6_000, &[0, 1]);
    let fresh = || Book {
        op: base.op,
        ms: base.ms.clone(),
        chain: base.branch(9),
        forks: Vec::new(),
        entered_at: EXPIRY + 5,
    };
    let tip = |b: &Book| b.branch(b.chain.updates.len());

    // one member names an old sequence: it moves nothing, and cannot win
    let mut b = fresh();
    let (c, m) = (tip(&b), b.ms.clone());
    b.enter(&m[0], &c, 6);
    b.enter(&m[1], &c, 8);
    b.enter(&m[2], &c, 8);
    want(
        "one_low_entry",
        b.all(&[]),
        &[(8, &[1, 2], 8_000)],
        6,
        false,
    );

    // nobody entered above a deposit that the one who entered had cosigned
    let mut b = fresh();
    b.enter(&m[0], &c, 6);
    want(
        "alone_below_its_own_promise",
        b.all(&[]),
        &[(6, &[0], 2_000)],
        6,
        true,
    );

    // the same by a member that had not cosigned it
    let mut b = fresh();
    b.enter(&m[2], &c, 6);
    want("alone_behind", b.all(&[]), &[(6, &[2], 2_000)], 6, false);

    // the operator signs a second update 7 that nobody cosigned, and a member enters on it: it is
    // not on the ledger's chain, so the entry names nothing, in the reading before the rule either
    let mut b = fresh();
    let mut sib = b.branch(7);
    let op = state(&sib).fill_balance_commitments_at(credit(97, 1)[0].clone(), 300);
    sib.push(&b.op, op, 300, &[]);
    b.enter(&m[0], &sib, 7);
    b.enter(&m[1], &c, 8);
    b.enter(&m[2], &c, 8);
    want(
        "uncosigned_sibling",
        b.all(&[&sib]),
        &[(8, &[1, 2], 8_000)],
        8,
        false,
    );

    // both versions of 7 cosigned by two members, and entered on: two branches, the higher first
    let mut b = fresh();
    let mut other = b.branch(7);
    let op = state(&other).fill_balance_commitments_at(credit(97, 1)[0].clone(), 300);
    other.push(&b.op, op, 300, &[&m[1], &m[2]]);
    b.enter(&m[1], &other, 7);
    b.enter(&m[0], &c, 8);
    want(
        "both_branches_cosigned",
        b.all(&[&other]),
        &[(8, &[0], 8_000), (7, &[1], 2_000)],
        7,
        false,
    );

    // the last credit has one cosignature of the two it needs: an entry there names nothing
    let mut b = fresh();
    b.credit(96, 5_000, &[0]);
    let (s, m) = (tip(&b), b.ms.clone());
    b.enter(&m[0], &s, 10);
    b.enter(&m[1], &s, 9);
    want(
        "short_of_its_threshold",
        b.all(&[]),
        &[(9, &[1], 8_000)],
        9,
        false,
    );

    // a cosigned update that breaks a rule (no balance commitment): the chain stands only up to the one before
    let mut b = fresh();
    let [_, uncommitted] = credit(98, 9_000);
    let signers: Vec<Keypair> = b.ms[..2].to_vec();
    let signers: Vec<&Keypair> = signers.iter().collect();
    b.chain.push(&b.op, uncommitted, 300, &signers);
    let s = tip(&b);
    b.enter(&m[0], &s, 9);
    b.enter(&m[1], &s, 8);
    want(
        "a_cosigned_fault",
        b.all(&[]),
        &[(8, &[1], 8_000)],
        8,
        false,
    );

    // a threshold cosigns a theft: a fee nobody agreed to. The chain stands up to the one before
    let theft = |seed: u8| {
        let LedgerOperation::OnchainCredit { deposit_id, .. } = credit(seed, 1)[1] else {
            unreachable!()
        };
        LedgerOperation::FeeCollect {
            deposit_id,
            amount: 1_000_000,
            block_height: 300,
            commitment: None,
        }
    };
    let mut b = fresh();
    b.push(theft(98), 300, &[0, 1]);
    let s = tip(&b);
    b.enter(&m[0], &s, 9);
    b.enter(&m[1], &s, 8);
    want(
        "a_cosigned_theft",
        b.all(&[]),
        &[(8, &[1], 8_000)],
        8,
        false,
    );

    // the same theft on a branch of its own, for a confiscation to be excused from
    let mut b = fresh();
    let mut other = b.branch(7);
    let op = state(&other).fill_balance_commitments_at(theft(99), 300);
    other.push(&b.op, op, 300, &[&m[0], &m[1]]);
    b.enter(&m[0], &other, 7);
    b.enter(&m[2], &c, 8);
    want(
        "a_branch_for_a_theft",
        b.all(&[&other]),
        &[(8, &[2], 8_000)],
        7,
        false,
    );

    // a member unseated after the quorum expired: no deposit moved, so an earlier entry still wins
    let mut b = fresh();
    b.push(
        LedgerOperation::QuorumRemoveMember {
            quorum_member: m[2].public_key(),
            operator_signature: [0; 64],
        },
        EXPIRY + 1,
        &[0, 1],
    );
    let s = tip(&b);
    b.enter(&m[0], &s, 9);
    b.enter(&m[1], &s, 8);
    b.enter(&m[2], &s, 6);
    want(
        "establishment_after_expiry",
        b.all(&[]),
        &[(9, &[0, 1], 8_000)],
        6,
        false,
    );

    // a member that was behind enters again at the fork point: its first arm is no arm any more
    let mut b = fresh();
    b.enter(&m[2], &c, 6);
    b.enter(&m[0], &c, 8);
    b.enter(&m[2], &c, 8);
    want(
        "entered_again",
        b.all(&[]),
        &[(8, &[0, 2], 8_000)],
        8,
        false,
    );

    // the same, appended to the fork it had: that names the fork point, but its ledger owes what
    // was owed where the fork starts, so it cannot win from there
    let mut b = fresh();
    b.enter(&m[2], &c, 6);
    b.append(&m[2], 8);
    want(
        "appended_past_a_deposit",
        b.all(&[]),
        &[(8, &[], 8_000)],
        8,
        false,
    );
    b.enter(&m[0], &c, 8);
    want(
        "appended_beside_one_at_the_tip",
        b.all(&[]),
        &[(8, &[0], 8_000)],
        8,
        false,
    );

    // appended past updates that moved nobody's money, it wins as one entered there
    let mut b = fresh();
    b.enter(&m[0], &c, 8);
    b.append(&m[0], 9);
    b.push(
        LedgerOperation::QuorumRemoveMember {
            quorum_member: m[2].public_key(),
            operator_signature: [0; 64],
        },
        EXPIRY + 1,
        &[0, 1],
    );
    want(
        "appended_past_establishment",
        b.all(&[]),
        &[(9, &[0], 8_000)],
        9,
        false,
    );

    // the operator signs two QuorumBegins of its own keys that nobody cosigned, one beside the
    // ledger's and one past its tip, and those keys enter on them: they take no part, not even for
    // the shape
    let mut b = fresh();
    b.enter(&m[0], &c, 8);
    b.enter(&m[1], &c, 8);
    let mut beside = Vec::new();
    for n in [4, 9] {
        let mut strange = b.branch(n);
        let mut qb = LedgerOperation::tlv_decode(&b.chain.updates[4].message).unwrap();
        let LedgerOperation::QuorumBegin { quorum_members, .. } = &mut qb else {
            unreachable!()
        };
        for (i, q) in quorum_members.iter_mut().enumerate() {
            q.pubkey = kp(201 + i as u8).public_key();
        }
        strange.push(&b.op, qb, 301, &[]);
        b.enter(&kp(201 + (n == 9) as u8), &strange, n);
        beside.push(strange);
    }
    want(
        "a_strange_quorum",
        b.all(&beside.iter().collect::<Vec<_>>()),
        &[(8, &[0, 1], 8_000)],
        8,
        false,
    );

    // a member entered before the quorum began again, and appends to its fork when it has: the
    // QuorumBegin it names is the ledger's, not one it entered beside
    let mut b = fresh();
    b.enter(&m[0], &c, 8);
    let mut again = LedgerOperation::tlv_decode(&b.chain.updates[4].message).unwrap();
    let LedgerOperation::QuorumBegin { quorum_expiry, .. } = &mut again else {
        unreachable!()
    };
    *quorum_expiry += 1000;
    b.push(again, 301, &[0, 1]);
    b.append(&m[0], 9);
    want(
        "appended_past_a_quorum_begin",
        b.all(&[]),
        &[(9, &[0], 8_000)],
        9,
        false,
    );

    // a stranger names the tip: a member's entry decides, and a stranger may win only there
    let mut b = fresh();
    b.enter(&kp(50), &c, 8);
    b.enter(&m[2], &c, 6);
    want(
        "a_stranger_higher",
        b.all(&[]),
        &[(6, &[2], 2_000)],
        6,
        false,
    );

    // What "cosigned" means past the expiry (DEP-05 §Lifecycle): each case a member at the tip, 8,
    // and another past what the operator signed after it, as of `tip`.
    let unseat = || LedgerOperation::QuorumRemoveMember {
        quorum_member: m[2].public_key(),
        operator_signature: [0; 64],
    };
    let mut past = |name, op: LedgerOperation, h: u32, by: &[&Keypair], tip: u32, stands: bool| {
        let mut b = fresh();
        b.entered_at = tip;
        let op = state(&b.chain).fill_balance_commitments_at(op, h);
        let operator = b.op;
        b.chain.push(&operator, op, h, by);
        let s = b.branch(10);
        b.enter(&m[0], &c, 8);
        b.enter(&m[1], &s, 9);
        let (seq, win): (u64, Vec<usize>) = if stands {
            (9, vec![0, 1])
        } else {
            (8, vec![0])
        };
        out.push((
            name,
            b.all(&[]),
            Want {
                supported: vec![(seq, win, 8_000)],
                lowest: 8,
                below_promise: false,
                tip: Some(tip),
            },
        ));
    };
    let (one, two, stranger) = (&m[0], &m[1], kp(50));
    past(
        "seated_by_the_minority",
        unseat(),
        EXPIRY + 720,
        &[one],
        EXPIRY + 730,
        true,
    );
    past(
        "the_minority_too_early",
        unseat(),
        EXPIRY + 719,
        &[one],
        EXPIRY + 730,
        false,
    );
    past(
        "alone_after_the_last_tier",
        unseat(),
        EXPIRY + 8064,
        &[],
        EXPIRY + 8070,
        true,
    );
    past(
        "dated_past_every_tier",
        unseat(),
        EXPIRY + 8064,
        &[],
        EXPIRY + 5,
        false,
    );
    let [open, _] = credit(97, 1_000);
    past(
        "value_moved_past_expiry",
        open,
        EXPIRY + 1,
        &[one, two],
        EXPIRY + 5,
        false,
    );
    past(
        "a_stranger_cosigned_as_well",
        unseat(),
        EXPIRY + 1,
        &[one, two, &stranger],
        EXPIRY + 5,
        false,
    );
    out
}

fn is(u: &SignedLedgerUpdate, what: impl Fn(&LedgerOperation) -> bool) -> bool {
    LedgerOperation::tlv_decode(&u.message).is_ok_and(|o| what(&o))
}

fn enters(updates: &[SignedLedgerUpdate]) -> usize {
    let enter = |o: &LedgerOperation| matches!(o, LedgerOperation::DisputeEnter { .. });
    updates.iter().filter(|u| is(u, enter)).count()
}

fn key(i: usize) -> PublicKey {
    kp(10 + i as u8).public_key()
}

/// `u` with a cosigner's key under its other parity: each such copy that still verifies (the order of the
/// cosigners' keys is signed, and a flip may change it).
fn other_parity(u: &SignedLedgerUpdate) -> Vec<SignedLedgerUpdate> {
    use bitcoin::secp256k1::Parity;
    let flipped = (0..u.cosignatures.len()).map(|i| {
        let mut c = u.clone();
        let (x, parity) = c.cosignatures[i].cosigner_pubkey.x_only_public_key();
        let other = match parity {
            Parity::Even => Parity::Odd,
            Parity::Odd => Parity::Even,
        };
        c.cosignatures[i].cosigner_pubkey = PublicKey::from_x_only_public_key(x, other);
        c
    });
    flipped
        .filter(|c| c.verify_authentic().is_ok() && c.chain_hash() == u.chain_hash())
        .collect()
}

#[tokio::test]
async fn the_highest_supported_entry_names_the_fork_point() {
    let cases = cases().await;
    let mut recorded = Vec::new();
    for (name, updates, want) in &cases {
        let mut counted = 0;
        let mut sets = vec![updates.clone()];
        sets.push(updates.iter().rev().cloned().collect());
        // Anyone can publish an update again with a cosigner's key under its other parity: it verifies
        // and has the same chain hash. It takes no honest copy's place, whichever is read first.
        let copies: Vec<_> = updates.iter().flat_map(other_parity).collect();
        assert!(!copies.is_empty(), "{name}");
        sets.push(copies.iter().chain(updates).cloned().collect());
        sets.push(updates.iter().chain(&copies).cloned().collect());
        for us in sets {
            let got = dispute_readings(&us, None, None, want.tip).unwrap();
            let supported: Vec<(u64, Vec<PublicKey>, u64)> = got
                .iter()
                .filter(|r| r.supported)
                .map(|r| {
                    let mut st = deposits_core::types::LedgerState::new(
                        r.updates[0].operator_id,
                        String::new(),
                        0,
                    );
                    let mut chain: Vec<_> = r
                        .updates
                        .iter()
                        .filter(|u| u.operator_id == r.updates[0].operator_id)
                        .collect();
                    chain.sort_by_key(|u| u.sequence_number);
                    assert_eq!(chain.last().unwrap().chain_hash(), r.fork.1, "{name}");
                    for u in chain {
                        let op = LedgerOperation::tlv_decode(&u.message).unwrap();
                        st = st.apply_for(u, &op).unwrap();
                    }
                    let mut w: Vec<PublicKey> = r
                        .updates
                        .iter()
                        .filter(|u| {
                            matches!(
                                LedgerOperation::tlv_decode(&u.message),
                                Ok(LedgerOperation::DisputeArmed { .. })
                            )
                        })
                        .map(|u| u.operator_id)
                        .collect();
                    w.sort();
                    w.dedup(); // an entry appended to its fork leaves its signer two arms
                    (r.fork.0, w, st.total_deposit_balance() / 1000)
                })
                .collect();
            let wanted: Vec<(u64, Vec<PublicKey>, u64)> = want
                .supported
                .iter()
                .map(|(s, w, o)| {
                    let mut w: Vec<PublicKey> = w.iter().map(|i| key(*i)).collect();
                    w.sort();
                    (*s, w, *o)
                })
                .collect();
            assert_eq!(supported, wanted, "{name}");
            // the same dispute by a manifest of those who may win there, and the same entries count
            let latest: std::collections::BTreeMap<PublicKey, &SignedLedgerUpdate> = us
                .iter()
                .filter(|u| {
                    got[0]
                        .updates
                        .iter()
                        .any(|g| g.chain_hash() == u.chain_hash())
                })
                .filter(|u| is(u, |o| matches!(o, LedgerOperation::DisputeArmed { .. })))
                .fold(Default::default(), |mut by, u| {
                    let at = by.entry(u.operator_id).or_insert(u);
                    if u.sequence_number > at.sequence_number {
                        *at = u;
                    }
                    by
                });
            let arms: Vec<_> = latest
                .values()
                .map(|u| (u.operator_id, u.sequence_number, Some(u.operator_digest())))
                .collect();
            counted = enters(&got[0].counted);
            if !arms.is_empty() {
                let named = dispute_readings(&us, Some(&arms), None, want.tip).unwrap();
                assert!(named[0].supported, "{name}, by its manifest");
                assert_eq!(named[0].fork, got[0].fork, "{name}, by its manifest");
                assert_eq!(
                    enters(&named[0].counted),
                    counted,
                    "{name}, by its manifest"
                );
                assert_eq!(
                    enters(&named[0].updates),
                    arms.len(),
                    "{name}, by its manifest"
                );
            }
            let low = got.last().unwrap();
            assert!(
                !low.supported,
                "{name}: the reading before the rule comes last"
            );
            assert_eq!(low.fork.0, want.lowest, "{name}: the lowest named");
            assert_eq!(
                named_below_own_promise(&us, &got[0], want.tip).is_some(),
                want.below_promise,
                "{name}: entered below its own promise"
            );
        }
        if *name == "a_strange_quorum" {
            assert_eq!(counted, 2, "the members' entries and no others");
        }
        let mut case = serde_json::json!({
            "name": name,
            "updates": updates.iter().map(|u| hex::encode(u.tlv_encode())).collect::<Vec<_>>(),
            "supported": want.supported.iter().map(|(s, w, o)| serde_json::json!({
                "fork_point": s,
                "may_win": w.iter().map(|i| key(*i).to_string()).collect::<Vec<_>>(),
                "owed_sats": o,
            })).collect::<Vec<_>>(),
            "lowest": want.lowest,
            "counted": counted,
            "below_own_promise": want.below_promise,
        });
        if let Some(t) = want.tip {
            case["tip"] = t.into();
        }
        recorded.push(case);
    }
    let v = serde_json::json!({
        "description": "DEP-03 \"Where a dispute starts\" (shared cl-deposits / deposits-rust; \
            written by deposits-rust fork_support_tests.rs): for the updates of one ledger, each \
            reading its quorum stands behind, the one that decides first: the fork point, who may \
            win there, and what the ledger owes there. `lowest`: the fork point before the rule, \
            which a judge still excuses by. `counted`: how many entries \
            give the shape and the accused, read so or by a manifest of those who may win. `below_own_promise`: who named the first fork point had \
            cosigned a deposit past it, and nobody builds from there. `tip`: the block no update is \
            taken to be signed after.",
        "cases": recorded,
    });
    let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
    if let Ok(f) = std::env::var("WRITE_FORK_SUPPORT") {
        std::fs::write(f, &text).unwrap();
        return;
    }
    assert_eq!(
        text,
        include_str!("../../tests/vectors/fork_support.json"),
        "the recorded vector is this one"
    );
}

/// What a quorum cosigned, by the kind of update, its block, who signed and the block it is read at:
/// every combination, judged as a judge does (by the `QuorumBegin`) and as a replica does (by its
/// state), against the vector shared with cl-deposits (tests/vectors/cosigned.json;
/// `WRITE_COSIGNED=<file>` records it).
#[tokio::test]
async fn cosigned_means_what_dep_05_asks_for_that_operation_at_that_height() {
    use deposits_core::custody::cosigned_on;
    let b = Book::new().await;
    let qb = b.chain.updates[4].clone();
    let begun = LedgerOperation::tlv_decode(&qb.message).unwrap();
    assert!(matches!(begun, LedgerOperation::QuorumBegin { .. }));
    let [open, _] = credit(99, 2_000);
    let unseat = LedgerOperation::QuorumRemoveMember {
        quorum_member: b.ms[2].public_key(),
        operator_signature: [0; 64],
    };
    let seat = LedgerOperation::tlv_decode(&b.chain.updates[1].message).unwrap();
    assert!(matches!(seat, LedgerOperation::QuorumAddMember { .. }));
    // of the three members, at and past the expiry: nothing can be enough, or how many are
    let needs: [(u32, Option<usize>, usize); 8] = [
        (EXPIRY - 1, Some(2), 2),
        (EXPIRY, None, 2),
        (EXPIRY + 719, None, 2),
        (EXPIRY + 720, None, 1),
        (EXPIRY + 4031, None, 1),
        (EXPIRY + 4032, None, 1),
        (EXPIRY + 8063, None, 1),
        (EXPIRY + 8064, None, 0),
    ];
    let stranger = kp(50);
    let sign = |op: &LedgerOperation, h: u32, by: &[&Keypair]| {
        let mut c = b.branch(5);
        c.push(&b.op, op.clone(), h, by);
        c.updates.pop().unwrap()
    };
    let mut rows = Vec::new();
    let mut judged = |name: String, u: SignedLedgerUpdate, tip: Option<u32>, want: bool| {
        assert_eq!(cosigned_on(&u, Some(&qb), tip), want, "{name}");
        rows.push(serde_json::json!({
            "name": name,
            "update": hex::encode(u.tlv_encode()),
            "tip": tip,
            "cosigned": want,
        }));
        u
    };
    let replica = state(&b.branch(5));
    for (kind, op, moves) in [
        ("value", &open, true),
        ("seat", &seat, false),
        ("unseat", &unseat, false),
        ("begin", &begun, false),
    ] {
        for (h, value, establish) in needs {
            let need = if moves { value } else { Some(establish) };
            for n in 0..=3 {
                let by: Vec<&Keypair> = b.ms[..n].iter().collect();
                let want = need.is_some_and(|k| n >= k);
                let u = judged(
                    format!("{kind} at {h} by {n}"),
                    sign(op, h, &by),
                    None,
                    want,
                );
                let ours = deposits_core::acceptance::cosigned(&replica, op, &u);
                assert_eq!(ours.is_ok(), want, "a replica: {kind} at {h} by {n}");
            }
            // enough of them, and one who is no member
            let mut by: Vec<&Keypair> = b.ms.iter().collect();
            by.push(&stranger);
            let name = format!("{kind} at {h} by 3 and a stranger");
            let want = false; // also where none is asked for
            let u = judged(name.clone(), sign(op, h, &by), None, want);
            let ours = deposits_core::acceptance::cosigned(&replica, op, &u);
            assert_eq!(ours.is_ok(), want, "a replica: {name}");
            // the same member twice, its key's parity flipped, is one
            if need == Some(2) {
                let mut u = sign(op, h, &[&b.ms[0]]);
                let mut again = u.cosignatures[0].clone();
                let mut k = again.cosigner_pubkey.serialize();
                k[0] ^= 1;
                again.cosigner_pubkey = PublicKey::from_slice(&k).unwrap();
                u.cosignatures.push(again);
                judged(format!("{kind} at {h} by 1 twice"), u, None, false);
            }
        }
        // dated past every tier, by nobody or by one, and read before: its signer's own word
        for (tip, n, want) in [
            (EXPIRY - 1, 1, false),
            (EXPIRY - 1, 2, true),
            (EXPIRY + 5, 1, false),
            (EXPIRY + 5, 2, !moves),
            (EXPIRY + 720, 0, false),
            (EXPIRY + 720, 1, !moves),
            (EXPIRY + 8063, 0, false),
            (EXPIRY + 8064, 0, !moves),
        ] {
            let by: Vec<&Keypair> = b.ms[..n].iter().collect();
            let u = sign(op, EXPIRY + 900_000, &by);
            judged(
                format!("{kind} dated far ahead by {n}, read at {tip}"),
                u,
                Some(tip),
                want,
            );
        }
    }
    let v = serde_json::json!({
        "description": "DEP-05 \"Lifecycle\" (shared cl-deposits / deposits-rust; written by \
            deposits-rust fork_support_tests.rs): whether the quorum of `quorum_begin` (three \
            members, until block 1000) cosigned each update, read no later than the block `tip`.",
        "quorum_begin": hex::encode(qb.tlv_encode()),
        "cases": rows,
    });
    let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
    if let Ok(f) = std::env::var("WRITE_COSIGNED") {
        std::fs::write(f, &text).unwrap();
        return;
    }
    assert_eq!(
        text,
        include_str!("../../tests/vectors/cosigned.json"),
        "the recorded vector"
    );
}

/// Which entries dated above the tip are waited for (DEP-03 "Nothing dated above the tip"):
/// `entry_ahead.json`, which cl-deposits reads too. `WRITE_AHEAD=<file>` writes it.
#[tokio::test]
async fn only_a_members_first_entry_is_waited_for() {
    const T: u32 = EXPIRY + 5;
    let mut base = Book::new().await;
    base.credit(99, 2_000, &[0, 1]);
    base.credit(98, 6_000, &[0, 1]);
    // two members at 6, dated T, and the third at `lvs`, `ahead` blocks later
    let third = |lvs: usize, ahead: u32| {
        let mut b = Book {
            op: base.op,
            ms: base.ms.clone(),
            chain: base.chain.clone(),
            forks: Vec::new(),
            entered_at: T,
        };
        let (m, c) = (b.ms.clone(), b.chain.clone());
        b.enter(&m[0], &c, 6);
        b.enter(&m[1], &c, 6);
        b.entered_at = T + ahead;
        b.enter(&m[2], &c, lvs);
        b
    };
    let again = {
        let mut b = third(8, 0);
        let m = b.ms[2];
        b.append(&m, 6); // dated T + 1
        b.all(&[])
    };
    // the same by another fork, as both enter again since 2026-12-16: a node that holds one fork of a
    // member has to remember the other
    let another_fork = {
        let mut b = third(8, 0);
        let (m, c) = (b.ms[2], b.chain.clone());
        b.entered_at = T + 3;
        b.enter(&m, &c, 6);
        b.all(&[])
    };
    // anybody can enter, under as many keys as it likes
    let stranger = {
        let mut b = third(8, 0);
        b.forks.truncate(4);
        let c = b.chain.clone();
        b.entered_at = T + 3;
        b.enter(&kp(50), &c, 8);
        b.all(&[])
    };
    let cases = [
        ("raises_the_fork_point", third(8, 3).all(&[]), T, true),
        (
            "until_the_chain_is_there",
            third(8, 3).all(&[]),
            T + 3,
            false,
        ),
        ("the_last_block_before", third(8, 3).all(&[]), T + 2, true),
        ("six_blocks", third(8, 6).all(&[]), T, true),
        ("seven_blocks", third(8, 7).all(&[]), T, false),
        ("adds_nothing", third(6, 3).all(&[]), T, false),
        ("it_had_entered", again, T, false),
        ("it_had_entered_on_another_fork", another_fork, T, false),
        ("a_strangers", stranger, T, false),
    ];
    let mut recorded = Vec::new();
    for (name, updates, tip, waits) in &cases {
        let net = TestNet::new(*tip).await;
        let n = net.node(77).await;
        assert_eq!(
            n.node.entry_ahead(updates).await.is_some(),
            *waits,
            "{name}"
        );
        let bytes = |u| hex::encode(deposits_core::TlvEncode::tlv_encode(u));
        recorded.push(serde_json::json!({
            "name": name, "height": tip, "waits": waits,
            "updates": updates.iter().map(bytes).collect::<Vec<_>>(),
        }));
    }
    // what the rule is for: its second entry would change the dispute, and one like it could follow
    let read = |closes| {
        let r =
            deposits_core::fork_support::dispute_readings(&cases[6].1, None, Some(closes), None);
        r.unwrap()[0].fork.0
    };
    assert_eq!((read(T), read(T + 1)), (8, 6));
    let v = serde_json::json!({
        "note": "DEP-03, nothing dated above the tip: does a builder or a voter at `height` wait for an entry dated above it? Written by deposits-rust's fork_support_tests.rs.",
        "ledger": hex::encode(base.chain.id),
        "member_keys": base.ms.iter().map(|k| hex::encode(k.secret_bytes())).collect::<Vec<_>>(),
        "transactions": [],
        "cases": recorded,
    });
    if let Ok(file) = std::env::var("WRITE_AHEAD") {
        std::fs::write(file, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    } else {
        let text = include_str!("../../tests/vectors/entry_ahead.json");
        assert_eq!(serde_json::from_str::<serde_json::Value>(text).unwrap(), v);
    }
}
