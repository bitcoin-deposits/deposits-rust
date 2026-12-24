//! `recovery start`, `agree` and `prepare` run whole, over a relay: what a stranger publishes under a
//! ledger's tag makes none of them sign anything, and the operator's own fault does, at its sequence
//! (docs/ADVERSARIAL.md, sweep 3, 2026-12-16).
use super::acquisition_tests::{kp, with_vault};
use super::test_net::{Chain, TestNet, TestNode};
use crate::node_cli::recovery::{recovery_agree, recovery_prepare, recovery_start};
use bitcoin::secp256k1::Keypair;
use deposits_core::messages::LedgerOperation;
use deposits_core::{SignedLedgerUpdate, TlvDecode};

struct World {
    net: TestNet,
    op: Keypair,
    quorum: Vec<(Keypair, String)>,
    chain: Chain,
    reader: TestNode,
}

impl World {
    /// A conforming ledger of three members on the relay.
    async fn new(tag: &str) -> World {
        let net = TestNet::new(1010).await;
        let op = kp(1);
        let quorum: Vec<(Keypair, String)> = (2..5)
            .map(|i| (kp(i), hex::encode(Chain::open(&kp(i), "own", 0, 0).id)))
            .collect();
        let chain = with_vault(
            &net,
            &op,
            &format!("bcrt1q{tag}"),
            &quorum,
            1000,
            20_000_000_000,
            30_000_000_000,
        );
        let reader = net.node(77).await;
        let w = World {
            net,
            op,
            quorum,
            chain,
            reader,
        };
        for u in &w.chain.updates {
            w.publish(u).await;
        }
        w
    }

    fn id(&self) -> String {
        hex::encode(self.chain.id)
    }

    async fn publish(&self, u: &SignedLedgerUpdate) {
        self.reader
            .node
            .nostr
            .broadcast_ledger_update_at(u, None)
            .await
            .unwrap();
    }

    /// The command line of the member whose seed is `seed`.
    fn args(&self, seed: u8) -> Vec<String> {
        let c = self.net.config(seed);
        std::fs::create_dir_all(&c.data_dir).unwrap();
        [
            self.id().as_str(),
            "--seed",
            &hex::encode(c.seed),
            "--network",
            "regtest",
            "--relay",
            &c.relays[0],
            "--electrum",
            &c.electrum_url,
            "--data-dir",
            c.data_dir.to_str().unwrap(),
        ]
        .map(String::from)
        .to_vec()
    }

    /// An update past the tip by `by`, naming `height`, cosigned by `cosigners`.
    fn next(&self, by: &Keypair, height: u32, cosigners: &[&Keypair]) -> SignedLedgerUpdate {
        let mut c = self.chain.clone();
        let descriptor = format!("pk({})", kp(99).public_key());
        c.push(by, deposit(&descriptor, height), height, cosigners);
        c.updates.pop().unwrap()
    }

    /// (disputes, agreements to the first, `DisputeEnter`s as (signer, sequence, last valid)).
    async fn said(
        &self,
    ) -> (
        Vec<deposits_nostr::LedgerDispute>,
        usize,
        Vec<(String, u64, u64)>,
    ) {
        let nostr = &self.reader.node.nostr;
        let disputes = nostr.fetch_disputes(&self.id()).await.unwrap();
        let agreed = match disputes.first() {
            Some(d) => nostr
                .fetch_recovery_agreements(&d.event_id)
                .await
                .unwrap()
                .len(),
            None => 0,
        };
        let ups = self
            .reader
            .node
            .fetch_all_ledger_updates_paginated(&self.id())
            .await;
        let enters = ups
            .iter()
            .filter_map(|u| match LedgerOperation::tlv_decode(&u.message) {
                Ok(LedgerOperation::DisputeEnter {
                    last_valid_sequence,
                    ..
                }) => Some((
                    u.operator_id.to_string(),
                    u.sequence_number,
                    last_valid_sequence,
                )),
                _ => None,
            })
            .collect();
        (disputes, agreed, enters)
    }
}

fn deposit(descriptor: &str, fee_blocks: u32) -> LedgerOperation {
    LedgerOperation::DepositOpen {
        deposit_id: deposits_core::compute_deposit_id(descriptor),
        descriptor: descriptor.into(),
        fees: None,
        transfer_fees: None,
        payment_hash: None,
        invoice: None,
        cosigner_guarantee_signature: None,
        receive_requires_sig: false,
        fee_change_after_blocks: Some(fee_blocks),
        fee_change_notice_blocks: None,
        fee_change_limit_bps: None,
        commitment: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_strangers_updates_make_no_recovery_command_sign() {
    let w = World::new("recoverystranger").await;
    let stranger = kp(180);
    // past the tip, past a gap, and beside an update of the chain
    let mut beside = w.next(&stranger, 301, &[]);
    for (seq, prev) in [
        (w.chain.updates.len() as u64, None),
        (w.chain.updates.len() as u64 + 3, None),
        (2, Some(1)),
    ] {
        beside.sequence_number = seq;
        if let Some(p) = prev {
            beside.previous_hash = w.chain.updates[p as usize].chain_hash();
        }
        beside.operator_signature = bitcoin::secp256k1::Secp256k1::new()
            .sign_schnorr_no_aux_rand(
                &bitcoin::secp256k1::Message::from_digest(beside.operator_digest()),
                &stranger,
            )
            .serialize();
        beside.content_hash = beside.compute_hash();
        w.publish(&beside).await;
    }
    recovery_start(&w.args(11)).await.unwrap();
    let (disputes, _, _) = w.said().await;
    assert!(
        disputes.is_empty(),
        "start disputed at {}",
        disputes[0].last_valid_sequence
    );
    // a dispute a stranger publishes itself: no member agrees to it
    w.reader
        .node
        .nostr
        .publish_dispute(
            &w.id(),
            "made up",
            "made up",
            [1; 32],
            2,
            Some(3),
            &deposits_signer_api::LocalSigner::new(stranger.secret_key()),
        )
        .await
        .unwrap();
    recovery_agree(&w.args(12)).await.unwrap();
    let prepared = recovery_prepare(&w.args(13)).await;
    let (disputes, agreed, enters) = w.said().await;
    assert_eq!((disputes.len(), agreed), (1, 0));
    assert!(enters.is_empty(), "prepare {prepared:?} signed {enters:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operators_second_update_is_disputed_at_its_sequence() {
    let w = World::new("recoveryfault").await;
    let cosigners: Vec<&Keypair> = w.quorum.iter().map(|(k, _)| k).collect();
    let tip = w.chain.updates.len() as u64 - 1;
    for h in [301, 302] {
        w.publish(&w.next(&w.op, h, &cosigners)).await;
    }
    recovery_start(&w.args(11)).await.unwrap();
    recovery_agree(&w.args(12)).await.unwrap();
    recovery_prepare(&w.args(13)).await.unwrap();
    let (disputes, agreed, enters) = w.said().await;
    assert_eq!((disputes.len(), agreed), (1, 1));
    assert_eq!(disputes[0].last_valid_sequence, tip);
    let me = crate::node_cli::derive_operator_secret(&[13; 32], bitcoin::Network::Regtest).unwrap();
    let me = me
        .public_key(&bitcoin::secp256k1::Secp256k1::new())
        .to_string();
    assert_eq!(enters, vec![(me, tip + 1, tip)]);
}

/// `recovery confiscate` signs nothing and asks nobody to, in either form: what it built convicted whoever
/// signed it, and where one signature is enough it needed nobody else (run on regtest, 2026-12-17).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_confiscate_command_refuses_before_it_signs() {
    let w = World::new("confiscate").await;
    for form in [&[][..], &["--respectful"]] {
        let mut args = w.args(11);
        args.splice(0..0, ["confiscate".to_string()]);
        args.extend(["--obligations-sats", "0"].map(String::from));
        args.extend(form.iter().map(|s| s.to_string()));
        let said = crate::node_cli::recovery::recovery_command(&args).await;
        let said = said.unwrap_err().to_string();
        assert!(said.contains("nothing was signed"), "{said}");
        assert!(said.contains("deposits-node run"), "{said}");
    }
    assert_eq!(
        w.net
            .chain
            .broadcasts
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

/// `reserves spend` is in no release build: what it builds spends the vault with no anchor, and every node
/// convicts whoever signed it (`a_reserves_spend_to_an_address_convicts_its_signers`).
#[cfg(not(feature = "dangerous-testing"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reserves_spend_command_is_only_for_testing() {
    let w = World::new("reserves-spend").await;
    let mut args = w.args(11);
    args.splice(
        0..0,
        [
            "spend".to_string(),
            "bcrt1qq2v6w8pz0c3kd6n0ujkx7lq2gjqgvj7yq7ll4c".to_string(),
        ],
    );
    let said = crate::node_cli::reserves::reserves_command(&args).await;
    let said = said.unwrap_err().to_string();
    assert!(
        said.contains("dangerous-testing") && said.contains("nothing was signed"),
        "{said}"
    );
    assert_eq!(
        w.net
            .chain
            .broadcasts
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}
