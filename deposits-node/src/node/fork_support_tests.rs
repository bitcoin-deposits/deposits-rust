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
            EXPIRY + 5,
            &[],
        );
        f.push(
            who,
            LedgerOperation::DisputeArmed {
                armed_block: EXPIRY + 5,
                commitment_hash: [7; 20],
                target_reserves: "t".into(),
                replacement_collateral: None,
                rearm_round: None,
            },
            EXPIRY + 5,
            &[],
        );
        self.forks.extend(f.updates[lvs + 1..].to_vec());
    }

    /// `who` signs another `DisputeEnter`, naming `lvs`, and another arm on the fork it has: as
    /// both implementations re-entered until 2026-12-16.
    fn append(&mut self, who: &Keypair, lvs: u64) {
        let mut f = Chain::open(&self.op, &self.chain.reserves, 20_000_000_000, 30_000_000_000);
        let mine = self.forks.iter().filter(|u| u.operator_id == who.public_key());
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

    // the operator signs a second update 7 that nobody cosigned, and a member enters on it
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
        7,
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
    want("appended_past_a_deposit", b.all(&[]), &[(8, &[], 8_000)], 8, false);
    b.enter(&m[0], &c, 8);
    want("appended_beside_one_at_the_tip", b.all(&[]), &[(8, &[0], 8_000)], 8, false);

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
    want("appended_past_establishment", b.all(&[]), &[(9, &[0], 8_000)], 9, false);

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
    out
}

fn key(i: usize) -> PublicKey {
    kp(10 + i as u8).public_key()
}

#[tokio::test]
async fn the_highest_supported_entry_names_the_fork_point() {
    let cases = cases().await;
    let mut recorded = Vec::new();
    for (name, updates, want) in &cases {
        let mut sets = vec![updates.clone()];
        sets.push(updates.iter().rev().cloned().collect());
        for us in sets {
            let got = dispute_readings(&us, None, None).unwrap();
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
            let low = got.last().unwrap();
            assert!(
                !low.supported,
                "{name}: the reading before the rule comes last"
            );
            assert_eq!(low.fork.0, want.lowest, "{name}: the lowest named");
            assert_eq!(
                named_below_own_promise(&us, &got[0]).is_some(),
                want.below_promise,
                "{name}: entered below its own promise"
            );
        }
        recorded.push(serde_json::json!({
            "name": name,
            "updates": updates.iter().map(|u| hex::encode(u.tlv_encode())).collect::<Vec<_>>(),
            "supported": want.supported.iter().map(|(s, w, o)| serde_json::json!({
                "fork_point": s,
                "may_win": w.iter().map(|i| key(*i).to_string()).collect::<Vec<_>>(),
                "owed_sats": o,
            })).collect::<Vec<_>>(),
            "lowest": want.lowest,
            "below_own_promise": want.below_promise,
        }));
    }
    let v = serde_json::json!({
        "description": "DEP-03 \"Where a dispute starts\" (shared cl-deposits / deposits-rust; \
            written by deposits-rust fork_support_tests.rs): for the updates of one ledger, each \
            reading its quorum stands behind, the one that decides first: the fork point, who may \
            win there, and what the ledger owes there. `lowest`: the fork point before the rule, \
            which a judge still excuses by. `below_own_promise`: who named the first fork point had \
            cosigned a deposit past it, and nobody builds from there.",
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
