//! DEP-05 §Joining "What a member writes for an asker": a granted consent puts a `QuorumJoin` on the
//! member's own ledger, and anyone can open a ledger and ask. What one is asked to write in a day is
//! bounded, counted on the ledger itself, so a restart forgets nothing. Shared with cl's
//! `consent-verdict`; vector `consent_bounds.json`.

use super::acquire_binding::qb_vault;
use super::*;
use deposits_core::messages::LedgerOperation;
use deposits_core::vault_spend::{op_is, QUORUM_BEGIN};
use deposits_core::{SignedLedgerUpdate, TlvDecode};

const QUORUM_JOIN: u8 = 46;
/// The blocks the counts run over, and the least a renewal adds.
pub(crate) const WINDOW: u32 = 144;
/// `QuorumJoin`s in a window for one operator's ledgers that do not seat us.
pub(crate) const PER_ASKER: usize = 8;
/// In a window for all such ledgers: the last the owner of a ledger with no vault gets.
pub(crate) const TOTAL_NO_VAULT: usize = 32;
/// And the last anybody gets.
pub(crate) const TOTAL: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConsentVerdict {
    /// Grant it and write the `QuorumJoin`.
    Write,
    /// Grant it on the `QuorumJoin` we have.
    OnRecord,
    Refuse,
}

/// What is known of one request.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Asked {
    pub tip: u32,
    /// The expiry the membership would get.
    pub expires: u32,
    /// The expiry of our `QuorumJoin` for this operator and ledger.
    pub held: Option<u32>,
    /// The ledger's quorum seats us.
    pub seated: bool,
    /// A vault of the ledger confirmed.
    pub vault: bool,
    /// The window's `QuorumJoin`s for ledgers that do not seat us: this operator's, everyone's.
    pub by_asker: usize,
    pub total: usize,
}

pub(crate) fn consent_verdict(a: &Asked) -> ConsentVerdict {
    if a.held.is_some_and(|h| {
        a.expires <= h || (a.expires < h.saturating_add(WINDOW) && h >= a.tip.saturating_add(WINDOW))
    }) {
        return ConsentVerdict::OnRecord;
    }
    let room = if a.vault { TOTAL } else { TOTAL_NO_VAULT };
    if a.seated || (a.by_asker < PER_ASKER && a.total < room) {
        ConsentVerdict::Write
    } else {
        ConsentVerdict::Refuse
    }
}

impl Node {
    /// Whether `operator`'s ledger `asking` (its updates as sent, while we hold none of it) may have
    /// a `QuorumJoin` until `expires` on our ledger `ours`: the verdict and the expiry on record.
    pub(crate) fn consent_asked(
        &self,
        ours: &str,
        operator: &PublicKey,
        asking: &str,
        sent: &[SignedLedgerUpdate],
        tip: u32,
        expires: u32,
    ) -> (ConsentVerdict, Option<u32>) {
        let me = self.node_id;
        let replica = |id: &str| self.handler.ledgers.lock().unwrap().get(id).cloned();
        let seats_us = |id: &str| {
            replica(id).is_some_and(|l| {
                let l = l.read().unwrap();
                l.state.quorum_members.iter().any(|m| m.pubkey == me)
            })
        };
        let mut a = Asked { tip, expires, seated: seats_us(asking), ..Default::default() };
        let mut window: Vec<(PublicKey, String)> = Vec::new();
        if let Some(l) = replica(ours) {
            let l = l.read().unwrap();
            a.held = l
                .state
                .joined_quorums
                .iter()
                .find(|j| j.operator_id == *operator && j.ledger_id == asking)
                .map(|j| j.membership_expires);
            for u in l.history.iter().rev().take_while(|u| u.block_height + WINDOW > tip) {
                if !op_is(&u.message, QUORUM_JOIN) {
                    continue;
                }
                if let Ok(LedgerOperation::QuorumJoin { operator_id, ledger_id, .. }) =
                    LedgerOperation::tlv_decode(&u.message)
                {
                    window.push((operator_id, ledger_id));
                }
            }
        }
        window.retain(|(_, id)| !seats_us(id));
        a.total = window.len();
        a.by_asker = window.iter().filter(|(o, _)| o == operator).count();
        let verdict = consent_verdict(&Asked { vault: true, ..a });
        // The chain is asked only where its answer decides.
        if verdict == consent_verdict(&a) {
            return (verdict, a.held);
        }
        a.vault = match replica(asking) {
            Some(l) => self.a_vault_confirmed(&l.read().unwrap().history.clone()),
            None => self.a_vault_confirmed(sent),
        };
        (consent_verdict(&a), a.held)
    }

    /// Whether a vault one of the newest `QuorumBegin`s of `updates` names confirmed, paying the
    /// `reserves_id` it names: that cost its operator a transaction, and a script is one ledger's.
    fn a_vault_confirmed(&self, updates: &[SignedLedgerUpdate]) -> bool {
        let begins = updates.iter().rev().filter(|u| op_is(&u.message, QUORUM_BEGIN));
        let chain = self.wallet.chain_backend();
        begins.take(2).any(|u| {
            let Ok(op) = LedgerOperation::tlv_decode(&u.message) else {
                return false;
            };
            let LedgerOperation::QuorumBegin { reserves_id, .. } = &op else {
                return false;
            };
            let Ok(script) = reserves_id
                .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                .map(|a| a.assume_checked().script_pubkey())
            else {
                return false;
            };
            qb_vault(&op).unwrap_or_default().iter().take(8).any(|o| {
                matches!(chain.get_tx_block_height(&o.txid), Ok(Some(_)))
                    && chain.get_tx(&o.txid).ok().flatten().is_some_and(|t| {
                        t.output
                            .get(o.vout as usize)
                            .is_some_and(|x| x.script_pubkey == script)
                    })
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::acquisition_tests::kp;
    use super::super::test_net::{Chain, TestNet, TestNode};
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use deposits_core::TlvEncode;

    #[test]
    fn consent_bounds_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/consent_bounds.json")).unwrap();
        let bounds = ["window", "per_asker", "total_no_vault", "total"].map(|k| v[k].as_u64().unwrap() as usize);
        assert_eq!(bounds, [WINDOW as usize, PER_ASKER, TOTAL_NO_VAULT, TOTAL]);
        for c in v["cases"].as_array().unwrap() {
            let n = |k: &str| c[k].as_u64().unwrap();
            let got = consent_verdict(&Asked {
                tip: n("tip") as u32,
                expires: n("expires") as u32,
                held: c["held"].as_u64().map(|h| h as u32),
                seated: c["seated"].as_bool().unwrap(),
                vault: c["vault"].as_bool().unwrap(),
                by_asker: n("by_asker") as usize,
                total: n("joins") as usize,
            });
            let want = match c["verdict"].as_str().unwrap() {
                "write" => ConsentVerdict::Write,
                "on-record" => ConsentVerdict::OnRecord,
                _ => ConsentVerdict::Refuse,
            };
            assert_eq!(got, want, "{}", c["name"]);
        }
    }

    fn asks(own: &str, by: &bitcoin::key::Keypair, c: &Chain, sender: &bitcoin::key::Keypair) -> crate::nostr::LedgerRequest {
        let history: Vec<String> = c.updates.iter().map(|u| STANDARD.encode(u.tlv_encode())).collect();
        crate::nostr::LedgerRequest {
            action: "consent_request".into(),
            ledger_id: own.into(),
            params: serde_json::json!({
                "operator_pubkey": by.public_key().to_string(),
                "operator_ledger_id": hex::encode(c.id),
                "ledger_history": history,
            }),
            event_id: "e1".into(),
            sender: sender.x_only_public_key().0.to_string(),
            timestamp: nostr_sdk::Timestamp::now().as_u64(),
            gift_wrap_sender: None,
            subkey_account: None,
            subkey_attestation: None,
            addressee: None,
        }
    }

    /// `by` asks `m`, at its ledger `own`, to sit in the quorum of `c`; sent by `sender`.
    async fn ask(m: &TestNode, own: &str, by: &bitcoin::key::Keypair, c: &Chain, sender: &bitcoin::key::Keypair) -> (bool, String) {
        let (ok, _, e) = m.node.process_consent_request(&asks(own, by, c, sender)).await;
        (ok, e.unwrap_or_default())
    }

    /// Anyone can ask, as their operator, for our consent on ledgers somebody else opened, and each is
    /// read as long as it is. Meanwhile an operator gets its consent, and our ledger's worker works.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn requests_that_name_long_ledgers_hold_up_no_other() {
        use std::time::{Duration, Instant};
        let net = TestNet::new(2000).await;
        let mut m = net.node(10).await;
        let own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
        m.hold(&own);
        m.start().await;
        let own = hex::encode(own.id);
        *m.node.slow_reads.lock().unwrap() = Some(Duration::from_secs(8));
        for i in 0..6 {
            let c = Chain::open(&kp(70), &format!("bcrt1qlong{i}"), 0, 0);
            m.node.to_ledger_worker(asks(&own, &kp(71), &c, &kp(71)));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        for i in 0..3 {
            let c = Chain::open(&kp(80 + i), "bcrt1qhonest", 0, 0);
            let began = Instant::now();
            m.node.to_ledger_worker(asks(&own, &kp(80 + i), &c, &kp(80 + i)));
            while m.ledger(&own).history.iter().filter(|u| op_is(&u.message, QUORUM_JOIN)).count() <= i as usize {
                assert!(began.elapsed() < Duration::from_secs(4), "request {i} waits for the others' ledgers");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }

    /// Anyone can open ledgers without end and ask a member to sit in the quorum of each: every ask
    /// was an update on the member's own ledger and a ledger more in its memory and on its disk.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stranger_cannot_fill_a_members_ledger() {
        let net = TestNet::new(2000).await;
        let mut m = net.node(10).await;
        let own = Chain::open(&m.kp, "bcrt1qown", 0, 0);
        m.hold(&own);
        m.start().await;
        let own = hex::encode(own.id);
        let joins = || m.ledger(&own).history.iter().filter(|u| op_is(&u.message, QUORUM_JOIN)).count();

        // Asked for the same ledger again and again: one join.
        let first = Chain::open(&kp(60), "bcrt1qfirst", 0, 0);
        for _ in 0..5 {
            let (ok, e) = ask(&m, &own, &kp(60), &first, &kp(60)).await;
            assert!(ok, "{e}");
        }
        assert_eq!(joins(), 1);
        // In another's name: nothing.
        let other = Chain::open(&kp(61), "bcrt1qother", 0, 0);
        let (ok, e) = ask(&m, &own, &kp(61), &other, &kp(62)).await;
        assert!(!ok && e.contains("for the operator it names"), "{e}");
        // One key's many ledgers, then many keys'.
        for i in 0..12 {
            let c = Chain::open(&kp(60), &format!("bcrt1qsame{i}"), 0, 0);
            ask(&m, &own, &kp(60), &c, &kp(60)).await;
        }
        assert_eq!(joins(), PER_ASKER);
        for i in 100..140 {
            let c = Chain::open(&kp(i), "bcrt1qmany", 0, 0);
            ask(&m, &own, &kp(i), &c, &kp(i)).await;
        }
        assert_eq!(joins(), TOTAL_NO_VAULT);
        // and of those refused we hold nothing
        assert_eq!(m.node.handler.ledgers.lock().unwrap().len(), TOTAL_NO_VAULT + 1);
        // One with a vault on the chain is still served.
        let quorum: Vec<_> = [kp(11), kp(12), kp(13)].into_iter().map(|k| (k, "cd".repeat(32))).collect();
        let c = super::super::acquisition_tests::with_vault(&net, &kp(70), "bcrt1qvault", &quorum, 9000, 1_000_000_000, 500_000_000);
        let (ok, e) = ask(&m, &own, &kp(70), &c, &kp(70)).await;
        assert!(ok, "{e}");
        assert_eq!(joins(), TOTAL_NO_VAULT + 1);
        // and a day later there is room again
        net.mine(WINDOW, &[&m]);
        let late = Chain::open(&kp(90), "bcrt1qlate", 0, 0);
        let (ok, e) = ask(&m, &own, &kp(90), &late, &kp(90)).await;
        assert!(ok, "{e}");
    }
}
