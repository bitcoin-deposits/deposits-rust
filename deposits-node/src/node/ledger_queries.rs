use super::operations::CREDITING;
use super::*;

/// What [`Node::credit_offer_output`] did with one payment to an offer's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OfferCredit {
    /// Credited now; the deposit's new balance, msat.
    Credited(u64),
    /// The ledger already credits this output.
    Already,
    /// Not owed a credit, and never will be: after the deadline, or below the minimum.
    NotOwed(String),
}

impl Node {
    /// Handle an inbound message
    pub(crate) fn handle_inbound(&self, inbound: InboundMessage) {
        tracing::debug!("Received message from {}", inbound.sender);
        if let Err(e) = self.handler.handle_message(inbound.message, inbound.sender) {
            tracing::error!("Failed to handle message: {}", e);
        }
    }

    /// Get the data directory path.
    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }

    /// Get the wallet balance
    pub fn wallet_balance(&self) -> Result<u64, Error> {
        self.wallet.get_wallet_balance()
    }

    /// Get a new address
    pub fn new_address(&self) -> Result<bitcoin::Address, Error> {
        self.wallet.get_new_address()
    }

    // ========================================================================
    // Ledger Management
    // ========================================================================

    /// Open a new ledger.
    ///
    /// `LedgerOpen` is a pure declaration: `reserves_amount = 0`,
    /// `collateral_amount = 0`, and a synthetic `reserves_id` derived
    /// from the operator pubkey. The first `quorum begin` populates
    /// the real amounts when it builds the Taproot Q=N vault from
    /// the ledger's pre-funded UTXOs.
    ///
    /// `collateral_bps` is reserved for callers that supply a pre-known
    /// split; under the genesis-only flow the first `quorum begin` is
    /// authoritative, so this is currently unused.
    /// [`Self::open_ledger`] as a running node does it: the ledger is then read back from the
    /// relays before anything more is signed on it. Its id is our key, `genesis:<key>` and the
    /// block height, so a node restored with an empty data dir that opens a ledger at the block
    /// it first did has the same ledger, at sequence 0, and would sign its sequence 1 a second
    /// time. Where the relays hold more of it than we could follow, this is an error and nothing
    /// is signed on it.
    pub(crate) async fn open_ledger_read(&self, collateral_bps: Option<u16>) -> Result<Ledger, Error> {
        let ledger = self.open_ledger(collateral_bps)?;
        let id = ledger.ledger_id_hex();
        self.handler.own_ledger_opened(&id);
        let read = self.catch_up_owned_ledger(&id).await;
        if let Some(why) = self.handler.own_ledger_refusal(&id) {
            return Err(Error::Protocol(format!(
                "ledger {} is held and not signed on: {why}{}; it is read again at the next start",
                &id[..16.min(id.len())],
                read.err().map(|e| format!(" ({e})")).unwrap_or_default()
            )));
        }
        self.get_ledger(&id).ok_or_else(|| Error::Protocol("the opened ledger is gone".into()))
    }

    pub fn open_ledger(&self, _collateral_bps: Option<u16>) -> Result<Ledger, Error> {
        let used_addresses: std::collections::HashSet<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .values()
                .map(|l| l.read().unwrap().state.reserves_key.clone())
                .collect()
        };

        // Synthetic reserves_id derived from the operator pubkey, with a
        // numeric suffix when the same operator opens multiple genesis
        // ledgers in one process lifetime.
        let synth = format!("genesis:{}", hex::encode(&self.node_id.serialize()[..16]));
        let mut reserves_id = synth.clone();
        let mut counter: u32 = 0;
        while used_addresses.contains(&reserves_id) {
            counter += 1;
            reserves_id = format!("{}.{}", synth, counter);
        }
        tracing::info!("open_ledger: reserves_id={}", reserves_id);
        let reserves_msats = 0u64;
        let collateral_msats = 0u64;

        // Funding outpoint is unknown until the first QuorumBegin builds
        // the activation tx; carry zeros in the handshake.
        let (funding_txid, funding_vout) = ([0u8; 32], 0u16);

        let ledger_arc = self
            .handler
            .try_get_or_create_ledger_with_outpoint(
                self.node_id,
                reserves_id.clone(),
                Some((reserves_msats, collateral_msats)),
                None,
            )
            .map_err(Error::Protocol)?;

        // Update state, get ledger_id
        let ledger_id = {
            let ledger_guard = ledger_arc.write().unwrap();
            // spend_to removed with legacy ReservesOutput struct
            ledger_guard.ledger_id_hex()
        };

        // Persist the ledger
        if let Err(e) = self.handler.persist_ledger_to_disk(&ledger_id) {
            tracing::error!("Failed to persist ledger: {}", e);
        }

        // Provision the per-ledger BDK wallet now so the operator can
        // hand `deposits-node ledger address <id>` to whoever is
        // pre-funding this ledger before `quorum begin` activates it.
        if let Err(e) = self.ensure_ledger_wallet(&ledger_id) {
            tracing::error!(
                "Failed to provision per-ledger wallet for {}: {}",
                ledger_id,
                e
            );
        }

        // Lazy-spawn an actor for this freshly-created ledger so
        // future inbound + commit events go through the single-writer
        // apply path. The initial actor pool was sized from
        // `handler.ledgers` at `Node::new` time and doesn't pick up
        // ledgers opened afterward.
        self.ensure_actor_for(&ledger_id);

        // Create handshake message to send to partner (wire protocol)
        // Note: For BDK self-ledger, this handshake may be sent to self or skipped
        let handshake_msg = deposits_core::messages::HandshakeMsg {
            protocol_version: deposits_core::messages::PROTOCOL_VERSION,
            min_protocol_version: deposits_core::messages::PROTOCOL_VERSION,
            features: 0,
            operator_id: self.node_id,
            reserves_id: reserves_id.clone(),
            funding_txid,
            funding_vout,
        };

        // Queue the handshake message (for BDK, sent to self as there's no remote partner)
        let _ = self.handler.queue_message(
            self.node_id,
            deposits_core::messages::DepositsMessage::Handshake(handshake_msg),
        );

        // Return the ledger (we already have ledger_arc from above)
        let ledger = ledger_arc.read().unwrap().clone();
        Ok(ledger)
    }

    /// List all ledgers
    pub fn list_ledgers(&self) -> HashMap<String, Arc<RwLock<Ledger>>> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        ledgers.clone()
    }

    /// Import a ledger from an export (validates before storing)
    pub fn import_ledger(
        &self,
        export: deposits_core::validation::LedgerExport,
    ) -> Result<(deposits_core::validation::ValidationReport, Ledger), String> {
        let (report, ledger_arc) = self.handler.import_ledger(export)?;
        let ledger = ledger_arc.read().unwrap().clone();
        // Lazy-spawn an actor for the imported ledger so subsequent
        // inbound updates from the operator go through the single-writer
        // apply path. (See Node::ensure_actor_for for context.)
        self.ensure_actor_for(&ledger.ledger_id_hex());
        Ok((report, ledger))
    }

    // ========================================================================
    // Quorum Member Management
    // ========================================================================

    /// Request a peer to be a quorum member
    pub async fn request_quorum_member(&self, peer: PublicKey) -> Result<(), Error> {
        // Create a coordination message for quorum membership request
        // For now, this is a simple handshake-like message
        let request_msg = deposits_core::messages::DepositsMessage::Handshake(
            deposits_core::messages::HandshakeMsg {
                protocol_version: deposits_core::messages::PROTOCOL_VERSION,
                min_protocol_version: deposits_core::messages::PROTOCOL_VERSION,
                features: 0x01, // Flag indicating partnership request
                operator_id: self.node_id,
                reserves_id: peer.to_string(),
                funding_txid: [0u8; 32],
                funding_vout: 0,
            },
        );

        // Send via Nostr
        self.nostr.send_message(peer, request_msg).await?;

        Ok(())
    }

    /// List all quorum members across all ledgers
    /// Returns (identifier, role) tuples where identifier is pubkey or ledger_id string
    /// Returns (our_ledgers, joined_quorums) for display.
    /// our_ledgers: Vec<(ledger_id, active_members, pending_members)>
    /// joined_quorums: grouped by our_ledger_id -> Vec<(operator_id, their_ledger_id, expires)>
    pub fn list_quorum_info(
        &self,
    ) -> (
        Vec<(String, Vec<PublicKey>, Vec<PublicKey>)>,
        Vec<(String, Vec<(PublicKey, String, u32)>)>,
    ) {
        let ledgers = self.handler.ledgers.lock().unwrap();

        let mut our_ledgers = Vec::new();
        // Map from our_ledger_id -> Vec<(operator, their_ledger, expires)>
        let mut joined_by_ledger: std::collections::BTreeMap<
            String,
            Vec<(PublicKey, String, u32)>,
        > = std::collections::BTreeMap::new();

        for (ledger_id, ledger_arc) in ledgers.iter() {
            let ledger = ledger_arc.read().unwrap();

            if self.is_me(&ledger.operator_key()) {
                let active: Vec<PublicKey> = ledger
                    .state
                    .quorum_members
                    .iter()
                    .map(|m| m.pubkey)
                    .collect();
                let pending: Vec<PublicKey> = ledger
                    .state
                    .next_quorum_members
                    .iter()
                    .filter(|m| !active.contains(&m.pubkey))
                    .map(|m| m.pubkey)
                    .collect();
                our_ledgers.push((ledger_id.clone(), active, pending));

                // Collect joined quorums only from our own ledgers
                for jq in &ledger.state.joined_quorums {
                    joined_by_ledger
                        .entry(ledger_id.clone())
                        .or_default()
                        .push((jq.operator_id, jq.ledger_id.clone(), jq.membership_expires));
                }
            }
        }

        our_ledgers.sort_by(|a, b| a.0.cmp(&b.0));
        let joined: Vec<_> = joined_by_ledger.into_iter().collect();

        (our_ledgers, joined)
    }

    /// Rotate reserves to use quorum-based Taproot spending
    ///
    /// This creates a new reserves output with tiered spending:
    /// - Tier 0: Majority of quorum + operator (immediate)
    /// - Tier 1: Operator only after first quorum member expires
    /// - Tier 2: Emergency recovery after extended timeout
    ///
    /// The rotation should be scheduled before the first quorum member expires
    /// to maintain quorum-based security.
    ///
    /// # Arguments
    /// * `ledger_id` - The ledger ID (hex-encoded hash)
    ///
    /// # Returns
    /// The new Taproot reserves address and txid, or error if rotation fails
    /// Rotate the reserves UTXO into a quorum-controlled Taproot
    /// output and commit a `QuorumBegin` operation that activates
    /// the quorum.
    ///
    /// `collateral_bps`:
    ///   - `Some(b)`: explicit override, used as-is (and carried
    ///     forward as the new "current ratio" for subsequent
    ///     rotations).
    ///   - `None`: preserve the ratio from current state. The
    ///     split was set at `ledger open` and propagates through
    ///     every rotation absent an explicit override.
    pub async fn rotate_reserves_to_quorum(
        &self,
        ledger_id: &str,
        collateral_bps: Option<u16>,
        amount_sats: Option<u64>,
        requested_ruleset: Option<&str>,
        expiry_blocks_override: Option<u32>,
    ) -> Result<RotateReservesResult, Error> {
        // --- Phase 1: snapshot membership + ledger state ---
        let ledger_arc = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?
                .clone()
        };

        // DEP-23: a ledger with no quorum yet is opened on the one vault of the keys staged
        // (vault_opening.rs), which refuses whatever it cannot seat before anything is spent.
        // What follows is the earlier design's, for a ledger that began under it.
        if ledger_arc.read().unwrap().state.quorum_state == deposits_core::QuorumState::PreQuorum {
            return self
                .open_one_vault(
                    ledger_id,
                    super::vault_opening::OpeningAsk {
                        collateral_bps,
                        amount_sats,
                        expiry_blocks: expiry_blocks_override,
                        ruleset: requested_ruleset.map(str::to_string),
                    },
                )
                .await;
        }
        // A one-vault ledger that has a quorum is rotated by a record its vault's keys sign
        // (`rotate_one_vault`), and while a removal's move is unconfirmed by nobody: never by
        // funding another vault from the ledger's wallet.
        if ledger_arc.read().unwrap().state.is_one_vault() {
            return Err(Error::Protocol(
                "this ledger's vault is rotated by a record of DEP-23, not funded anew; nothing \
                 was spent"
                    .to_string(),
            ));
        }

        let (
            quorum_members,
            member_ledger_ids,
            quorum_expiries,
            ledger_hash,
            total_collateral,
            new_ruleset_name,
        ) = {
            let ledger = ledger_arc.read().unwrap();

            // QuorumBegin promotes next_quorum_members -> quorum_members, so at rotation
            // time the members are still in next_quorum_members (pending).
            // Fall back to active quorum_members for re-rotation after an existing QuorumBegin.
            //
            // Build a parallel ledger_id list so the QuorumBegin we publish
            // below can carry both halves. The local `members` stays
            // Vec<PublicKey> because downstream code (taproot reconstruction,
            // logging, length checks) keys off pubkeys.
            let source = if !ledger.state.next_quorum_members.is_empty() {
                &ledger.state.next_quorum_members
            } else {
                &ledger.state.quorum_members
            };
            let members: Vec<PublicKey> = source.iter().map(|m| m.pubkey).collect();
            let lids: Vec<String> = source.iter().map(|m| m.ledger_id.clone()).collect();

            let current_block = self.wallet.get_block_height().unwrap_or(0);
            // Our window (a caller override, used by tests that need a
            // short-lived quorum, or the standard 30 days), shortened to the
            // members' commitments: DEP-05 lets the operator shorten a
            // member's `membership_until` but never extend it, and every
            // validator refuses a QuorumBegin past the shortest
            // (`quorum_expiry_exceeds_commitment`).
            let expiry = deposits_core::types::planned_quorum_expiry(
                source.iter(),
                current_block,
                expiry_blocks_override.unwrap_or(crate::node::DEFAULT_QUORUM_EXPIRY_BLOCKS),
            );
            let expiries: Vec<u32> = members.iter().map(|_| expiry).collect();

            let hash = ledger.hash();
            let collateral = ledger.state.total_collateral();

            // DEP-18 §operator policy (naming is policy, not consensus): keep a
            // balance-commit-v4 ledger on it, else name anchor-ladder-v5 when
            // every incoming member declares it, else keep the current ruleset.
            // Every pending member's support is checked below.
            let declarations: Vec<Vec<String>> = source
                .iter()
                .map(|m| m.supported_rulesets.clone())
                .collect();
            let rs = deposits_core::types::planned_ruleset(
                &ledger.state.active_ruleset_name,
                &declarations,
            );

            (members, lids, expiries, hash, collateral, rs)
        };

        if quorum_members.is_empty() {
            return Err(Error::Protocol(
                "No quorum members to rotate to. Add quorum members first.".to_string(),
            ));
        }
        // DEP-05 §"Born expired": members whose commitments end at or below the
        // current block would seat a quorum already past expiry; every validator
        // refuses it. Collect fresh consents (auto_quorum_refresh) first.
        if let Some(&expiry) = quorum_expiries.first() {
            let current_block = self.wallet.get_block_height().unwrap_or(0);
            if deposits_core::types::quorum_born_expired(expiry, current_block) {
                return Err(Error::Protocol(format!(
                    "quorum_expiry_not_after_block: the members' commitments end at {} \
                     (current block {}); collect fresh consents before rotating",
                    expiry, current_block
                )));
            }
        }

        // Resolve which ruleset this rotation will commit to and check
        // that this binary can actually enforce it. Migrating to an
        // unknown ruleset would produce a UTXO whose tapscript we can't
        // reconstruct.
        let new_ruleset_name = match requested_ruleset {
            Some(name) => {
                if deposits_core::ruleset::lookup(name).is_none() {
                    return Err(Error::Protocol(format!(
                        "Unknown protocol_version '{}' (this node supports: {:?})",
                        name,
                        deposits_core::ruleset::all_supported_names()
                    )));
                }
                name.to_string()
            }
            None => new_ruleset_name,
        };

        // Cross-check the chosen ruleset against every pending member's
        // signed support list. A member that didn't declare support
        // cannot validate operations under that ruleset, so committing
        // a QuorumBegin pinned to it would silently break their
        // ability to cosign — refuse here with a clear error.
        {
            let ledger = ledger_arc.read().unwrap();
            let source = if !ledger.state.next_quorum_members.is_empty() {
                &ledger.state.next_quorum_members
            } else {
                &ledger.state.quorum_members
            };
            let mut unsupported: Vec<String> = Vec::new();
            for m in source {
                if !deposits_core::ruleset::member_supports(
                    &m.supported_rulesets,
                    &new_ruleset_name,
                ) {
                    let declared: Vec<&str> =
                        m.supported_rulesets.iter().map(|s| s.as_str()).collect();
                    unsupported.push(format!(
                        "{} (supports: {:?})",
                        hex::encode(m.pubkey.serialize()),
                        declared
                    ));
                }
            }
            if !unsupported.is_empty() {
                return Err(Error::Protocol(format!(
                    "Cannot start quorum under ruleset '{}': {} member(s) did not declare support: {}",
                    new_ruleset_name,
                    unsupported.len(),
                    unsupported.join(", ")
                )));
            }
        }

        use crate::wallet::{TaprootReservesCreateResult, TaprootReservesInfo};
        use bitcoin::OutPoint;
        use deposits_core::QuorumState;

        // --- Phase 2: build the activation tx on the per-ledger wallet ---
        //
        // Each ledger has its own BDK wallet rooted at a per-ledger
        // BIP-32 account. Inputs come exclusively from that wallet's
        // own UTXOs, so concurrent `quorum begin` calls across ledgers
        // can't race for shared coins.
        //
        // First, detect a resume case: a previous QuorumBegin attempt
        // may have built and broadcast the activation tx and recorded
        // its TaprootReservesInfo, but timed out before the QuorumBegin
        // ledger op committed. The ledger stays PreQuorum and the
        // ledger wallet still has the entry. Reuse it instead of
        // building a fresh tx.
        let ledger_wallet = self.ensure_ledger_wallet(ledger_id)?;
        let sync_err: Option<String> = match ledger_wallet.sync() {
            Ok(()) => None,
            Err(e) => {
                tracing::warn!("Ledger wallet sync failed before quorum_begin: {}", e);
                Some(e.to_string())
            }
        };

        let (is_active, pre_quorum, committed_reserves_key) = {
            let l = ledger_arc.read().unwrap();
            (
                l.state.quorum_state == QuorumState::Active,
                l.state.quorum_state == QuorumState::PreQuorum,
                l.state.reserves_key.clone(),
            )
        };
        let recorded = ledger_wallet.taproot_reserves();

        // A rotation broadcast but never committed: the refresh branch below
        // persists the new vault right after broadcast, so on an Active ledger
        // a recorded vault that is NOT the one the last QuorumBegin committed
        // (`reserves_key`) is ours, in flight. Resume it — wait for depth,
        // cosign, commit — exactly as `pending_resume` does for a first
        // QuorumBegin. Rebuilding would spend the old vault a second time: it
        // is already spent by the tx that funded this one, and every retry
        // dead-ends in `bad-txns-inputs-missingorspent` until the quorum
        // expires (cl-deposits devnet, ledger 1306e885, after a restart during
        // the confirmation wait).
        let uncommitted_rotation = if is_active {
            recorded
                .clone()
                .filter(|t| t.taproot_output.address.to_string() != committed_reserves_key)
        } else {
            None
        };
        if let Some(t) = &uncommitted_rotation {
            if t.quorum_members != quorum_members {
                return Err(Error::Protocol(format!(
                    "ledger {}: a rotation to {} ({}:{}) was broadcast but never committed, \
                     and the staged members have changed since; the old vault is spent, so \
                     a fresh rotation cannot be built. Restore the staged set the in-flight \
                     vault was built for, or recover through the quorum.",
                    &ledger_id[..16.min(ledger_id.len())],
                    t.taproot_output.address,
                    t.outpoint.txid,
                    t.outpoint.vout
                )));
            }
        }

        // Detect a refresh case: ledger is already Active and has an
        // existing on-chain reserves UTXO. We rotate by spending the
        // existing UTXO via quorum cosign (tier-0 majority leaf) into
        // a new Taproot output with the staged (`next_quorum_members`)
        // key set. Fee is deducted from the reserves amount.
        let refresh_existing = if is_active && uncommitted_rotation.is_none() {
            recorded.clone()
        } else {
            None
        };

        let pending_resume = if pre_quorum {
            recorded.filter(|t| t.quorum_members == quorum_members)
        } else {
            uncommitted_rotation
        };

        let (result, pending_taproot): (TaprootReservesCreateResult, TaprootReservesInfo) =
            if let Some(existing) = refresh_existing {
                // Refresh path: spend the existing Taproot reserves UTXO
                // via majority cosign into a new Taproot output with the
                // rotated key set. Fee is deducted from the reserves
                // amount; the wpkh wallet is not consulted.
                let (result, pending) = self
                    .build_rotation_via_cosign(
                        ledger_id,
                        &existing,
                        quorum_members.clone(),
                        quorum_expiries.clone(),
                        ledger_hash,
                        &new_ruleset_name,
                    )
                    .await?;
                // DEP-03 §"Rotation ordering": the rotation is not broadcast until
                // its QuorumBegin commits, so the old vault is unspent until then and
                // a restart simply builds the rotation again; Phase 5 persists it.
                (result, pending)
            } else if let Some(existing) = pending_resume {
                tracing::info!(
                    "Detected half-finished QuorumBegin: reusing taproot UTXO {}:{} ({}sat) — \
                     skipping build+broadcast, jumping to confirmation+cosign",
                    existing.outpoint.txid,
                    existing.outpoint.vout,
                    existing.amount
                );
                let synth_result = TaprootReservesCreateResult {
                    outpoint: existing.outpoint,
                    address: existing.taproot_output.address.clone(),
                    amount: existing.amount,
                    tx: bitcoin::Transaction {
                        version: bitcoin::transaction::Version::TWO,
                        lock_time: bitcoin::absolute::LockTime::ZERO,
                        input: vec![],
                        output: vec![],
                    },
                    taproot_output: existing.taproot_output.clone(),
                    quorum_expiry: existing.quorum_expiry,
                    ledger_hash: existing.ledger_hash,
                };
                (synth_result, existing)
            } else {
                // amount_sats defaults to the ledger wallet's confirmed
                // balance minus a small fee buffer. With external
                // pre-funding, the operator has already sent the
                // activation amount to the ledger's deposit address.
                // Without an explicit amount the whole ledger wallet is swept
                // into the vault and the builder sizes the fee to the inputs
                // (a flat buffer fell short once the wallet held 3+ coins).
                let bal = ledger_wallet.balance_sats().unwrap_or(0);
                if amount_sats.is_none() && bal <= 1000 {
                    return Err(Error::Wallet(format!(
                        "QuorumBegin: insufficient ledger wallet balance: {} sats \
                         (need > 1000 sats to leave a fee buffer; \
                         use `deposits-node ledger address {}` and pre-fund it)",
                        bal,
                        &ledger_id[..16.min(ledger_id.len())]
                    )));
                }
                let chosen_amount = amount_sats.unwrap_or(bal);
                // Guard against the cryptic "Insufficient funds: 0 available"
                // that BDK's coin selector emits when the ledger wallet is
                // empty. With an explicit --amount-sats (the bootstrap always
                // passes one) the friendly balance check above is skipped, so a
                // wallet that simply hasn't seen its on-chain coins falls
                // straight through to a confusing error that looks like the
                // funds are gone. They almost never are — the usual cause is the
                // daemon's chain backend not seeing them (a stale daemon from an
                // earlier run keeps its original --esplora; or electrs isn't
                // fully synced). Surface that distinction here, including the
                // swallowed sync error if there was one.
                let confirmed = ledger_wallet.balance_sats().unwrap_or(0);
                if confirmed < chosen_amount {
                    return Err(Error::Wallet(format!(
                        "QuorumBegin: ledger {} wallet sees {} confirmed sats but needs {} to \
                         build the activation tx. If the funds are confirmed on-chain at the \
                         ledger deposit address, this daemon's chain backend isn't seeing them — \
                         check its --esplora and that electrs is fully synced, then retry. (A \
                         daemon left running from an earlier bootstrap keeps its original \
                         --esplora; restart it to pick up a corrected one.){}",
                        &ledger_id[..16.min(ledger_id.len())],
                        confirmed,
                        chosen_amount,
                        match &sync_err {
                            Some(e) => format!(" Wallet sync also errored: {}", e),
                            None => String::new(),
                        },
                    )));
                }
                tracing::info!(
                    "QuorumBegin: spending {} sats from ledger {} wallet into Q={} taproot vault",
                    chosen_amount,
                    &ledger_id[..16.min(ledger_id.len())],
                    quorum_members.len()
                );
                let (result, pending) = ledger_wallet.build_activation_tx(
                    &*self.handler.signer,
                    quorum_members.clone(),
                    quorum_expiries.clone(),
                    ledger_hash,
                    amount_sats,
                    5.0,
                    &new_ruleset_name,
                )?;
                let txid = ledger_wallet.broadcast(&result.tx)?;
                tracing::info!(
                    "Broadcast taproot activation: txid={}, address={}, {} members, first expiry at block {}",
                    txid,
                    result.address,
                    quorum_members.len(),
                    result.quorum_expiry
                );
                // Persist the pending taproot record NOW — before the
                // confirmation wait below (up to ~1h on mainnet, 6 confs), not
                // at Phase 5 after cosign. The activation tx is already
                // broadcast and has spent the ledger wallet's funding UTXO. If
                // begin times out or the daemon restarts during that long wait
                // (routine on mainnet), a later retry MUST find this entry and
                // resume via `pending_resume` above. Without the early persist
                // the retry rebuilds against a now-spent input and dead-ends at
                // "Insufficient funds: 0 available", with the funds stranded in
                // the vault and no local record of them. `confirmed` stays false
                // until the depth wait completes; Phase 5 re-commits the
                // identical record idempotently (save guard allows same
                // outpoint+script). This is the recoverability the Phase-5-only
                // commit previously failed to provide.
                if let Err(e) = ledger_wallet.commit_taproot_reserves(pending.clone()) {
                    tracing::warn!(
                        "failed to persist pending taproot reserves before conf-wait for \
                         ledger {} ({}): a restart during the wait would rebuild instead of \
                         resume",
                        &ledger_id[..16.min(ledger_id.len())],
                        e
                    );
                }
                (result, pending)
            };

        let txid = result.outpoint.txid;
        // The hash the vault's script commits to: a resumed QuorumBegin names the one its vault
        // was built under, which the chain may have moved past since.
        let ledger_hash = result.ledger_hash;

        // --- Phase 3: wait for the UTXO to reach the cosigner's required depth ---
        //
        // Staged members will refuse to cosign a QuorumBegin whose referenced
        // UTXO hasn't confirmed yet (they independently verify via Esplora).
        // Without this wait the cosign round immediately times out on every
        // first QuorumBegin. Timeout is generous so block-time variance
        // doesn't sporadically fail legitimate rotations; tune shorter if a
        // genuine bad-UTXO is suspected.
        let rotating = self
            .handler
            .pending_rotation_txs
            .lock()
            .unwrap()
            .contains_key(ledger_id);
        let required_confs =
            deposits_core::quorum_policy::default_quorum_begin_confs(self.wallet.network());
        // A rotation is recorded before it is broadcast (DEP-03 §"Rotation
        // ordering"): its cosigners verify the signed transaction, not the chain.
        if !rotating {
            wait_for_outpoint_confs(
                &self.wallet,
                txid,
                result.outpoint.vout,
                required_confs,
                // Budget ~30 min per required confirmation. On mainnet
                // `required_confs` is 6 (≈1h of blocks, longer on slow stretches),
                // so a single begin attempt waits it out rather than giving up at
                // ~1 conf (the old flat 600s). Scales with the network's
                // required_confs (regtest=1 → 30 min, ample).
                std::time::Duration::from_secs(required_confs.max(1) as u64 * 30 * 60),
            )
            .await?;
        }

        // --- Phase 4: stage + cosign + commit the QuorumBegin operation ---
        // Store the rotation txid in internal sha256d byte order (the natural
        // `to_byte_array()`). Cosigners reconstruct via `Txid::from_raw_hash`
        // which expects internal order, and the other QuorumBegin writer in
        // this file (`*rotate_txid.as_ref()`) uses the same convention.
        let txid_bytes: [u8; 32] = txid.to_byte_array();

        // Resolve the reserves/collateral split. Explicit override
        // wins; otherwise preserve the ratio from current state
        // (set at `ledger open`, carried forward through every
        // rotation).
        let total_msats = result.amount.saturating_mul(1000);
        let (reserves_msats, collateral_msats) = if let Some(bps) = collateral_bps {
            let collateral = (total_msats as u128 * bps as u128 / 10_000) as u64;
            (total_msats.saturating_sub(collateral), collateral)
        } else {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let l = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?
                .read()
                .unwrap();
            let prev_total = l
                .state
                .reserves_amount
                .saturating_add(l.state.collateral_amount);
            let pending_rotation = self
                .handler
                .pending_rotation_txs
                .lock()
                .unwrap()
                .get(ledger_id)
                .cloned();
            if let (true, Some(tx)) = (prev_total > 0, pending_rotation.as_ref()) {
                // DEP-20 §3 Amounts: collateral bears only its share of the fee; exits
                // come out of reserves.
                let vault_sats = prev_total / 1000;
                let added = self
                    .handler
                    .pending_rotation_splices
                    .lock()
                    .unwrap()
                    .get(ledger_id)
                    .map_or(0, |(_, _, s)| *s);
                let extras: u64 = tx.output[1..].iter().map(|o| o.value.to_sat()).sum();
                let cutoff = self
                    .handler
                    .pending_rotation_cutoffs
                    .lock()
                    .unwrap()
                    .get(ledger_id)
                    .copied();
                let (_, exits_cost, dorm_cost) = deposits_core::rotation_order::settlement_outputs(
                    &l.state,
                    self.wallet.get_block_height().unwrap_or(0),
                    cutoff,
                );
                let fee = (vault_sats + added)
                    .saturating_sub(extras)
                    .saturating_sub(result.amount)
                    .saturating_sub(exits_cost)
                    .saturating_sub(dorm_cost);
                // DEP-20 §4: the spliced value goes to collateral; §8.4: spin-outs' costs out of it.
                let premium = cutoff.map_or(0, |c| {
                    deposits_core::rotation_order::migration_premium_sats(
                        &l.state,
                        c,
                        self.wallet.get_block_height().unwrap_or(0),
                    )
                });
                let collateral =
                    deposits_core::rotation_order::rotation_collateral(&l.state, vault_sats, fee)
                        .saturating_sub((dorm_cost + premium) * 1000)
                        + added * 1000;
                (total_msats.saturating_sub(collateral), collateral)
            } else if prev_total > 0 {
                let collateral = (l.state.collateral_amount as u128 * total_msats as u128
                    / prev_total as u128) as u64;
                (total_msats.saturating_sub(collateral), collateral)
            } else {
                // Defensive: no prior amounts to anchor a ratio.
                // Treat the whole UTXO as reserves; the operator
                // can pass --collateral-ratio to fix.
                (total_msats, 0)
            }
        };
        tracing::info!(
            "QuorumBegin split: total={} msats, reserves={} msats, collateral={} msats ({}%)",
            total_msats,
            reserves_msats,
            collateral_msats,
            (collateral_msats * 100)
                .checked_div(total_msats)
                .unwrap_or(0),
        );

        // DEP-20 §3: settle the exits due under the rotation's cutoff.
        let (exit_cutoff_height, exit_outputs, dormancy_outputs, migration) = match self
            .handler
            .pending_rotation_cutoffs
            .lock()
            .unwrap()
            .remove(ledger_id)
        {
            Some(cutoff) if rotating => {
                let height = self.wallet.get_block_height().unwrap_or(0);
                let ledgers = self.handler.ledgers.lock().unwrap();
                let (entries, dentries, mig) = ledgers
                    .get(ledger_id)
                    .map(|arc| {
                        let st = &arc.read().unwrap().state;
                        let e = deposits_core::rotation_order::due_exit_entries(st, height, cutoff);
                        let d =
                            deposits_core::rotation_order::dormancy_entries(st, cutoff, e.len());
                        let m = deposits_core::rotation_order::migration_entries(
                            st,
                            cutoff,
                            height,
                            e.len(),
                            d.len(),
                        );
                        (e, d, m)
                    })
                    .unwrap_or_else(|| (Vec::new(), Vec::new(), (Vec::new(), None, None)));
                (Some(cutoff), entries, dentries, mig)
            }
            _ => (None, Vec::new(), Vec::new(), (Vec::new(), None, None)),
        };
        let splice_fields = if rotating {
            self.handler
                .pending_rotation_splices
                .lock()
                .unwrap()
                .remove(ledger_id)
        } else {
            None
        };
        let operation = LedgerOperation::QuorumBegin {
            exit_cutoff_height,
            exit_outputs,
            splice_in_outpoint: splice_fields.map(|(t, v, _)| (t, v)),
            splice_in_amount: splice_fields.map(|(_, _, s)| s * 1000),
            // DEP-03: the chain-derived reference feerate governs the next rotation.
            reference_feerate: self
                .wallet
                .median_feerate(self.wallet.get_block_height().unwrap_or(0))
                .map(|m| m.max(2) as u32),
            dormancy_outputs,
            migration_manifest: migration.0,
            migration_receiver: migration.1,
            migration_vout: migration.2,
            consumed_notice: None,
            rotation_rungs: vec![],
            max_op_expiry_blocks: Some(deposits_core::types::operator_max_op_expiry_blocks()),
            reserves_id: result.address.to_string(),
            spending_txid: txid_bytes,
            new_outpoint_txid: txid_bytes,
            new_outpoint_vout: result.outpoint.vout,
            // QuorumBegin's `amount` is the reserves portion only —
            // see the state-machine apply in ledger_state.rs.
            // Total UTXO = amount + collateral_amount.
            amount: reserves_msats,
            quorum_expiry: result.quorum_expiry,
            ledger_hash,
            quorum_members: quorum_members
                .iter()
                .zip(member_ledger_ids.iter())
                .map(|(pk, lid)| deposits_core::messages::QuorumMemberRef::new(*pk, lid.clone()))
                .collect(),
            collateral_amount: collateral_msats,
            // Pin the ledger to the same ruleset the rotation TX
            // built the on-chain UTXO under. Inherits the ledger's
            // active ruleset (legacy by default) — migrations to a
            // different ruleset are an explicit deployer action.
            protocol_version: Some(new_ruleset_name.clone()),
            collateral_return: None,
            quorum_standbys: Vec::new(),
        };

        // commit_operation runs the full stage → cosign → operator-sign →
        // apply → persist → broadcast flow. For a first QuorumBegin (state
        // is still PreQuorum here) it goes through request_cosign against
        // next_quorum_members and embeds their signatures into the update,
        // producing a result that peers' validators will accept.
        // DEP-03 §Fee ladder: a rotation's rungs are built on the tip the QuorumBegin extends
        // (their anchor), under the staging lock, and named by it.
        let mut rung0_txid: Option<bitcoin::Txid> = None;
        let committed = if rotating {
            let handler = self.handler.clone();
            let lid = ledger_id.to_string();
            let collateral = collateral_msats;
            let txid_cell = &mut rung0_txid;
            // DEP-06: the QuorumBegin answers a challenge of its rungs only at the spent tier's
            // floor (signet C, 2026-11-16); below it nothing is recorded and the plan stays
            // pending, to be re-planned at the tier then open.
            let floor = self
                .handler
                .pending_rotation_plans
                .lock()
                .unwrap()
                .get(ledger_id)
                .and_then(|p| p.answer_floor.clone());
            self.commit_operation_floored(ledger_id, floor, move |anchor| {
                let mut plans = handler.pending_rotation_plans.lock().unwrap();
                let plan = plans
                    .get_mut(&lid)
                    .ok_or_else(|| Error::Protocol("no pending rotation plan".to_string()))?;
                plan.params.anchor = anchor;
                let rungs = deposits_core::tapscript_reserves::build_rotation_ladder(
                    &plan.params,
                    collateral,
                    plan.max_rungs,
                )
                .ok_or_else(|| Error::Wallet("rotation leaves the new vault below dust".into()))?;
                let txids: Vec<[u8; 32]> = rungs
                    .iter()
                    .map(|r| r.compute_txid().to_byte_array())
                    .collect();
                *txid_cell = Some(rungs[0].compute_txid());
                // DEP-20 §4: a splice-in at our own key is signed now, on every rung; the
                // request to cosign the QuorumBegin carries the witnesses, and its cosigners
                // verify them before they sign. One at the vault's script is signed by the
                // vault's keys with the rungs.
                plan.splice_witnesses = match &plan.splice {
                    Some((_, _, prevout)) if !plan.params.splice_vault => rungs
                        .iter()
                        .map(|r| {
                            self.own_p2wpkh_witness(r, 1, prevout)
                                .map(|w| w.iter().map(|i| i.to_vec()).collect())
                                .map_err(|e| Error::Protocol(format!("splice: {e}")))
                        })
                        .collect::<Result<_, _>>()?,
                    _ => Vec::new(),
                };
                plan.rungs = rungs;
                let mut op = operation;
                if let LedgerOperation::QuorumBegin {
                    spending_txid,
                    new_outpoint_txid,
                    new_outpoint_vout,
                    rotation_rungs,
                    ..
                } = &mut op
                {
                    *spending_txid = txids[0];
                    *new_outpoint_txid = txids[0];
                    *new_outpoint_vout = 0;
                    *rotation_rungs = txids;
                }
                Ok(op)
            })
            .await
        } else {
            self.commit_operation(ledger_id, operation).await
        };
        self.handler
            .pending_rotation_txs
            .lock()
            .unwrap()
            .remove(ledger_id);
        committed?;
        let txid = rung0_txid.unwrap_or(txid);
        if rotating {
            // Recorded: now the members sign every rung (rotation_sign carries the final
            // QuorumBegin), and rung 0 is broadcast. A failure leaves the plan pending:
            // rebroadcast_inflight_rotations retries.
            let qb = {
                let ledgers = self.handler.ledgers.lock().unwrap();
                ledgers
                    .get(ledger_id)
                    .and_then(|l| l.read().unwrap().history.last().cloned())
            };
            if let Some(qb) = qb {
                if let Err(e) = self.sign_rotation_rungs(ledger_id, &qb).await {
                    tracing::warn!(
                        "auto_rotation: QuorumBegin recorded for {}...; its rungs await signatures: {}",
                        &ledger_id[..16],
                        e
                    );
                }
            }
        }

        // --- Phase 5: the ledger op has committed → confirm wallet state ---
        // The taproot record was already persisted right after broadcast (see
        // the fresh-build branch above), so a crash anywhere between broadcast
        // and here resumes via `pending_resume` rather than rebuilding against a
        // spent input. This re-commit is idempotent for the fresh path (same
        // outpoint + script) and is the *first* persist for the resume path
        // (where build+broadcast were skipped); both are required.
        ledger_wallet.commit_taproot_reserves(pending_taproot)?;

        tracing::info!(
            "Committed QuorumBegin operation to ledger: txid={}, quorum={} members",
            txid,
            quorum_members.len()
        );

        Ok(RotateReservesResult {
            txid: txid.to_string(),
            new_address: result.address.to_string(),
            amount_sats: result.amount,
            quorum_member_count: quorum_members.len(),
            quorum_expiry: result.quorum_expiry,
            ledger_hash,
        })
    }

    /// Build + cosign + broadcast a quorum rotation transaction.
    ///
    /// Spends the existing Taproot reserves UTXO via the tier-0 "majority
    /// immediate" leaf into a new Taproot output for the rotated key set
    /// (operator + `new_members`). The fee is deducted from the reserves
    /// amount; no wpkh wallet input is consumed.
    ///
    /// Returns `(TaprootReservesCreateResult, TaprootReservesInfo)` shaped
    /// identically to `build_activation_tx` so the caller's downstream
    /// phases (UTXO-depth wait, QuorumBegin op publish + cosign) work
    /// unchanged.
    #[allow(clippy::too_many_arguments)]
    async fn build_rotation_via_cosign(
        &self,
        ledger_id: &str,
        existing: &crate::wallet::TaprootReservesInfo,
        new_members: Vec<PublicKey>,
        new_expiries: Vec<u32>,
        new_ledger_hash: [u8; 32],
        new_ruleset_name: &str,
    ) -> Result<
        (
            crate::wallet::TaprootReservesCreateResult,
            crate::wallet::TaprootReservesInfo,
        ),
        Error,
    > {
        use deposits_core::tapscript_reserves::{TapscriptReservesBuilder, VoterSet};
        use deposits_core::TlvDecode;

        // the key the ledger names as its operator (after an acquisition: our seat's form), and
        // the key our wallet's own scripts are of
        let operator_key = self.key_on(ledger_id);
        let wallet_key = self.node_id;

        // Build the *new* Taproot output (rotated keys). This is what the
        // refresh rotates *to*.
        let new_others: Vec<PublicKey> = new_members
            .iter()
            .filter(|pk| **pk != operator_key)
            .copied()
            .collect();
        let new_voter_set = VoterSet::new(operator_key, new_others);
        let ruleset = deposits_core::ruleset::resolve_or_current(Some(new_ruleset_name));
        let new_first_expiry = *new_expiries.iter().min().unwrap_or(&0);
        let new_config =
            (ruleset.tier_config_factory)(new_voter_set.all_voters().len(), new_first_expiry);
        let new_taproot_output = TapscriptReservesBuilder::new(
            new_voter_set,
            new_config,
            self.wallet.network(),
            new_ledger_hash,
        )
        .build()
        .map_err(|e| Error::Wallet(format!("build rotated taproot output: {:?}", e)))?;
        let new_script_pubkey = new_taproot_output.script_pubkey();
        let new_address = new_taproot_output.address.clone();

        // Rebuild the *current* (pre-rotation) builder + config so we can
        // address any tier's leaf script for sighash + witness assembly.
        let cur_voters_others: Vec<PublicKey> = existing
            .quorum_members
            .iter()
            .filter(|pk| **pk != existing.operator)
            .copied()
            .collect();
        let cur_voter_set = VoterSet::new(existing.operator, cur_voters_others);
        let cur_ruleset = deposits_core::ruleset::resolve_or_current(Some(&existing.ruleset_name));
        let cur_config = (cur_ruleset.tier_config_factory)(
            cur_voter_set.all_voters().len(),
            existing.quorum_expiry,
        );

        // DEP-05 §Lifecycle: pick the highest-numbered tier whose CLTV
        // is satisfied at the current chain tip. Higher = more
        // degraded = fewer cosigner sigs required. All Tier N >= 1 use
        // CHECKSIGADD over the voter set (after the build_threshold_
        // leaf cleanup); the witness shape is uniform across tiers.
        // Tier 3 (operator-alone, `threshold == 1 &&
        // requires_tie_breaker`) is the one exception — single CHECKSIG
        // of the operator key, handled by `operator_alone` below.
        let current_height = self.wallet.get_block_height().unwrap_or(0);
        let (tier_index, tier) = {
            let mut chosen: Option<(usize, deposits_core::tapscript_reserves::ThresholdTier)> =
                None;
            for (idx, t) in cur_config.tiers.iter().enumerate() {
                if current_height < t.timelock_blocks {
                    continue; // CLTV not yet satisfied
                }
                chosen = Some((idx, t.clone()));
            }
            chosen.ok_or_else(|| {
                Error::Protocol(format!(
                    "no usable tier at chain tip {} for ledger expiry {} \
                     (ruleset={}, quorum_size={})",
                    current_height,
                    existing.quorum_expiry,
                    existing.ruleset_name,
                    cur_voter_set.all_voters().len(),
                ))
            })?
        };
        let tier_lock_time = tier.timelock_blocks;
        let operator_alone = tier.threshold == 1 && tier.requires_tie_breaker;

        // DEP-03 §"Rotation transaction": the deterministic rotation every
        // cosigner rebuilds byte for byte, paying the DEP-20 §3 exits due at the
        // cutoff (this height) after the new vault.
        let exit_cutoff = current_height;
        let rotation_feerate = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .map_or(2, |l| l.read().unwrap().state.rotation_feerate())
        };
        let exit_outputs = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let l = ledgers
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?
                .read()
                .unwrap();
            deposits_core::rotation_order::settlement_outputs(
                &l.state,
                current_height,
                Some(exit_cutoff),
            )
            .0
        };
        self.handler
            .pending_rotation_cutoffs
            .lock()
            .unwrap()
            .insert(ledger_id.to_string(), exit_cutoff);
        let prev_script_pubkey = existing.taproot_output.script_pubkey();
        // DEP-20 §4: a requested splice-in (our operator key's P2WPKH) is input 1.
        let splice = match self
            .handler
            .requested_splices
            .lock()
            .unwrap()
            .remove(ledger_id)
        {
            None => None,
            Some((stxid, svout)) => {
                let prevout = self
                    .wallet
                    .splice_prevout(stxid, svout, self.deposit_depth())
                    .map_err(Error::Protocol)?;
                // DEP-20 §8.3: a migration output sits at the vault's own script.
                // Our key in either form: a ledger that named us in the other one paid us there.
                if self.own_p2wpkh_form(&prevout.script_pubkey).is_none()
                    && prevout.script_pubkey != prev_script_pubkey
                {
                    return Err(Error::Protocol(
                        "splice-in must pay the operator key's P2WPKH or the vault's script"
                            .to_string(),
                    ));
                }
                Some((stxid, svout, prevout))
            }
        };
        // DEP-03 §Fee ladder: the vault is output 0 of whichever rung of the governing ladder
        // confirmed; the wallet records rung 0.
        let (vault_outpoint, vault_sats) = {
            let rungs: Vec<bitcoin::OutPoint> = {
                let latest_qb_rungs = |h: &[deposits_core::SignedLedgerUpdate]| {
                    h.iter().rev().find_map(|u| {
                        match deposits_core::LedgerOperation::tlv_decode(&u.message) {
                            Ok(op @ deposits_core::LedgerOperation::QuorumBegin { .. }) => {
                                Some(deposits_core::vault_spend::quorum_begin_rungs(&op))
                            }
                            _ => None,
                        }
                    })
                };
                let history: Vec<deposits_core::SignedLedgerUpdate> = {
                    let ledgers = self.handler.ledgers.lock().unwrap();
                    ledgers
                        .get(ledger_id)
                        .map(|l| l.read().unwrap().history.clone())
                        .unwrap_or_default()
                };
                // The governing QuorumBegin may be older than the in-memory history (capped at
                // `history_retain`): then read it from the disk log, never fall back to the
                // wallet's rung 0 (signet soak, 2026-11-14: a higher rung had confirmed, and every
                // later rotation spent a rung 0 that never existed).
                match latest_qb_rungs(&history) {
                    Some(r) => Some(r),
                    None => latest_qb_rungs(&self.handler.complete_history(ledger_id, history)),
                }
                .unwrap_or_default()
                .into_iter()
                .map(|t| {
                    bitcoin::OutPoint::new(
                        bitcoin::Txid::from_byte_array(t),
                        existing.outpoint.vout,
                    )
                })
                .collect()
            };
            // The ledger names the vault, not the wallet's record of it: a rotation planned but
            // never recorded (its QuorumBegin refused) once left the record on that plan's
            // rung 0, a transaction that never existed, and every later rotation spent it
            // while each member, rightly, built from the governing QuorumBegin's ladder
            // (signet soak, 2026-10-25 to 27: every reference rotation refused).
            if rungs.is_empty() {
                (existing.outpoint, existing.amount)
            } else {
                match self.wallet.vault_utxo_rungs(&rungs, &prev_script_pubkey)? {
                    Some((o, sats)) => {
                        if o != existing.outpoint {
                            tracing::warn!(
                                "rotation of {}...: the governing ladder's unspent rung is {} \
                                 (the wallet recorded {}); spending the ladder's",
                                &ledger_id[..16.min(ledger_id.len())],
                                o,
                                existing.outpoint
                            );
                        }
                        (o, sats)
                    }
                    None => {
                        return Err(Error::Protocol(self.explain_no_unspent_rung(
                            ledger_id,
                            &rungs.iter().map(|o| o.txid).collect::<Vec<_>>(),
                        )))
                    }
                }
            }
        };
        let splice_vault = splice
            .as_ref()
            .is_some_and(|(_, _, p)| p.script_pubkey == prev_script_pubkey);
        let params = deposits_core::tapscript_reserves::RotationTxParams {
            vault: vault_outpoint,
            vault_sats,
            voters: cur_voter_set.all_voters().len(),
            feerate_sat_vb: rotation_feerate,
            lock_time: tier_lock_time,
            new_vault_spk: new_script_pubkey.clone(),
            splice_in: splice.as_ref().map(|(t, v, p)| {
                (
                    bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array(*t), *v),
                    p.value.to_sat(),
                )
            }),
            splice_vault,
            extra_outputs: exit_outputs,
            // filled in at the QuorumBegin (its previous_hash); amounts do not depend on it
            anchor: [0; 32],
            rung: 0,
        };
        let migration = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers.get(ledger_id).is_some_and(|l| {
                let st = &l.read().unwrap().state;
                let (_, _, mig) = deposits_core::rotation_order::migration_entries(
                    st,
                    exit_cutoff,
                    current_height,
                    0,
                    0,
                );
                mig.is_some()
            })
        };
        let rotation_tx = deposits_core::tapscript_reserves::build_rotation_tx(&params)
            .ok_or_else(|| Error::Wallet("rotation leaves the new vault below dust".to_string()))?;
        let new_amount = rotation_tx.output[0].value.to_sat();

        let cur_builder = TapscriptReservesBuilder::new(
            cur_voter_set.clone(),
            cur_config,
            self.wallet.network(),
            existing.ledger_hash,
        );
        let leaf_script = cur_builder
            .build_threshold_leaf(&tier)
            .map_err(|e| Error::Wallet(format!("build tier-{} leaf: {:?}", tier_index, e)))?;
        let control_block = existing
            .taproot_output
            .control_block_for_tier(tier_index)
            .ok_or_else(|| Error::Protocol(format!("no control block for tier {}", tier_index)))?;
        let cosigner_threshold = if operator_alone {
            0
        } else {
            tier.threshold.saturating_sub(1)
        };
        if let Some((stxid, svout, prevout)) = &splice {
            self.handler
                .pending_rotation_splices
                .lock()
                .unwrap()
                .insert(
                    ledger_id.to_string(),
                    (*stxid, *svout, prevout.value.to_sat()),
                );
        }

        // DEP-03 §"Rotation ordering": nothing is signed yet. The QuorumBegin names every rung
        // (built on its tip); its cosigners rebuild them unsigned; once it is final the members
        // sign (sign_rotation_rungs).
        self.handler
            .pending_rotation_txs
            .lock()
            .unwrap()
            .insert(ledger_id.to_string(), rotation_tx.clone());
        self.handler.pending_rotation_plans.lock().unwrap().insert(
            ledger_id.to_string(),
            crate::handler::RotationPlan {
                params,
                rungs: Vec::new(),
                max_rungs: if migration {
                    1
                } else {
                    deposits_core::tapscript_reserves::ROTATION_RUNGS
                },
                tier_index,
                operator_alone,
                cosigner_threshold,
                answer_floor: deposits_core::vault_spend::answer_cosign_need(
                    &cur_builder,
                    &tier,
                    &existing.operator,
                ),
                cur_voter_set: cur_voter_set.clone(),
                prev_script_pubkey: prev_script_pubkey.clone(),
                leaf_script: leaf_script.clone(),
                control_block: control_block.serialize(),
                splice: splice.clone(),
                splice_witnesses: Vec::new(),
                active_set: existing.quorum_members.clone(),
            },
        );
        tracing::info!(
            "auto_rotation: rotation of ledger {}... planned ({} -> {} sats); its QuorumBegin records the ladder next",
            &ledger_id[..16],
            vault_sats,
            new_amount,
        );

        let new_outpoint = bitcoin::OutPoint {
            txid: rotation_tx.compute_txid(),
            vout: 0,
        };
        let synth_result = crate::wallet::TaprootReservesCreateResult {
            outpoint: new_outpoint,
            address: new_address,
            amount: new_amount,
            tx: rotation_tx,
            taproot_output: new_taproot_output.clone(),
            quorum_expiry: new_first_expiry,
            ledger_hash: new_ledger_hash,
        };
        let pending = crate::wallet::TaprootReservesInfo {
            outpoint: new_outpoint,
            amount: new_amount,
            operator: operator_key,
            quorum_members: new_members.clone(),
            quorum_expiry: new_first_expiry,
            ledger_hash: new_ledger_hash,
            taproot_output: new_taproot_output,
            ruleset_name: new_ruleset_name.to_string(),
            confirmed: false,
        };
        Ok((synth_result, pending))
    }

    /// DEP-03 §Rotation ordering, steps 3-4: `qb` (final, published) names the rungs of the
    /// pending rotation of `ledger_id`. Gather the spent vault's tier signatures on every rung
    /// (`rotation_sign`, carrying `qb`: a member signs only rungs a final QuorumBegin names),
    /// assemble, broadcast rung 0, publish every rung (Kind 9107) and keep them to rebroadcast and
    /// bump. Returns the signed rungs.
    pub(crate) async fn sign_rotation_rungs(
        &self,
        ledger_id: &str,
        qb: &deposits_core::types::SignedLedgerUpdate,
    ) -> Result<Vec<bitcoin::Transaction>, Error> {
        use bitcoin::Witness;
        use deposits_core::tapscript_reserves::ReservesSpendBuilder;
        use deposits_core::TlvEncode;
        use deposits_signer_api::{SigPurpose, SignContext};
        use nostr_sdk::{Filter, Kind};
        let plan = self
            .handler
            .pending_rotation_plans
            .lock()
            .unwrap()
            .get(ledger_id)
            .cloned()
            .ok_or_else(|| Error::Protocol("no pending rotation plan".to_string()))?;
        // the key the ledger names as its operator (after an acquisition: our seat's form), and
        // the key our wallet's own scripts are of
        let operator_key = self.key_on(ledger_id);
        let wallet_key = self.node_id;
        let more_prevouts: Vec<bitcoin::TxOut> =
            plan.splice.iter().map(|(_, _, p)| p.clone()).collect();
        let splice_vault = plan.params.splice_vault;
        let hashes = |i: usize| -> Result<Vec<[u8; 32]>, Error> {
            plan.rungs
                .iter()
                .map(|r| {
                    ReservesSpendBuilder::compute_sighash_with(
                        r,
                        i,
                        plan.params.vault_sats,
                        &plan.prev_script_pubkey,
                        &plan.leaf_script,
                        &more_prevouts,
                    )
                    .map(|h| *h.as_ref())
                    .map_err(|e| Error::Wallet(format!("rung sighash: {:?}", e)))
                })
                .collect()
        };
        let h0 = hashes(0)?;
        let h1 = if splice_vault { hashes(1)? } else { Vec::new() };
        let sign = |h: &[u8; 32]| {
            self.handler
                .signer
                .bip340_sign(&SignContext::no_ledger(SigPurpose::OnchainSighash), h)
                .map_err(|e| Error::Protocol(format!("operator rung sign: {}", e)))
        };
        // DEP-03 §Rotation ordering: the signatures are gathered ACROSS rounds, keyed by the
        // recording QuorumBegin, and an answer to any request we sent for it counts however late
        // it arrives (rung_signatures.rs: members answered 60-90 s after a 45 s round, for days).
        let key = crate::node::rung_signatures::RungSigKey {
            ledger_id: ledger_id.to_string(),
            qb_seq: qb.sequence_number,
            rungs: plan
                .rungs
                .iter()
                .map(|r| r.compute_txid().to_byte_array())
                .collect(),
        };
        let need = if plan.operator_alone {
            1
        } else {
            plan.cosigner_threshold + 1
        };
        let mut eligible = plan.active_set.clone();
        eligible.retain(|pk| *pk != operator_key);
        let held = |node: &Self| -> usize {
            node.handler
                .rung_signatures
                .lock()
                .unwrap()
                .get(ledger_id)
                .map_or(0, |a| a.sigs.len())
        };
        {
            let ours = (
                h0.iter().map(sign).collect::<Result<Vec<_>, _>>()?,
                h1.iter().map(sign).collect::<Result<Vec<_>, _>>()?,
            );
            let mut all = self.handler.rung_signatures.lock().unwrap();
            let acc = all.entry(ledger_id.to_string()).or_insert_with(|| {
                crate::node::rung_signatures::RungSigAccumulator::new(key.clone())
            });
            if acc.key != key {
                *acc = crate::node::rung_signatures::RungSigAccumulator::new(key.clone());
            }
            acc.retain_valid(&h0, &h1, splice_vault);
            acc.sigs.entry(operator_key).or_insert(ours);
            acc.drain_inbox(&h0, &h1, splice_vault, &eligible);
        }
        if held(self) < need {
            self.harvest_rung_signatures(ledger_id, &h0, &h1, splice_vault, &eligible)
                .await;
        }
        if held(self) < need {
            let now = nostr_sdk::Timestamp::now().as_u64();
            let due = self
                .handler
                .rung_signatures
                .lock()
                .unwrap()
                .get(ledger_id)
                .is_none_or(|a| a.request_due(now));
            if due {
                let params = serde_json::json!({
                    "quorum_begin": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, qb.tlv_encode()),
                    "unsigned_rungs": plan.rungs.iter().map(bitcoin::consensus::encode::serialize_hex).collect::<Vec<_>>(),
                    "tier_index": plan.tier_index,
                    "splice_in_outpoint": plan.splice.as_ref().map(|(t, v, _)| format!("{}:{}", hex::encode(t), v)),
                });
                let request_id = self
                    .nostr
                    .send_ledger_request(ledger_id, "rotation_sign", params)
                    .await
                    .map_err(|e| Error::Protocol(format!("publish rotation_sign: {:?}", e)))?;
                if let Some(acc) = self
                    .handler
                    .rung_signatures
                    .lock()
                    .unwrap()
                    .get_mut(ledger_id)
                {
                    acc.note_request(request_id, now);
                }
            }
            // Wait for answers (to this request or any earlier one), returning as soon as the
            // threshold is met: the subscription delivers them into the inbox; the relay is asked
            // too, for any the subscription missed.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
            let mut polls = 0u32;
            while std::time::Instant::now() < deadline && held(self) < need {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                polls += 1;
                if let Some(acc) = self
                    .handler
                    .rung_signatures
                    .lock()
                    .unwrap()
                    .get_mut(ledger_id)
                {
                    acc.drain_inbox(&h0, &h1, splice_vault, &eligible);
                }
                if polls % 3 == 0 && held(self) < need {
                    self.harvest_rung_signatures(ledger_id, &h0, &h1, splice_vault, &eligible)
                        .await;
                }
            }
        }
        let (sigs, requests) = {
            let all = self.handler.rung_signatures.lock().unwrap();
            let acc = all
                .get(ledger_id)
                .ok_or_else(|| Error::Protocol("rung signatures dropped".to_string()))?;
            (acc.sigs.clone(), acc.requests.len())
        };
        if sigs.len() < need {
            return Err(Error::Protocol(format!(
                "rotation: only {}/{} member signatures on its rungs (gathered over {} request(s); \
                 later answers still count)",
                sigs.len().saturating_sub(1),
                plan.cosigner_threshold,
                requests
            )));
        }
        // Assemble every rung: [sig_N .. sig_0, leaf, control] (empty where absent).
        let sorted = plan.cur_voter_set.sorted_x_only_pubkeys();
        let witness_for = |rung: usize, splice_input: bool| {
            let mut w = Witness::new();
            if plan.operator_alone {
                let (s0, s1) = &sigs[&operator_key];
                w.push(if splice_input { s1[rung] } else { s0[rung] });
            } else {
                for x in sorted.iter().rev() {
                    match sigs.iter().find(|(pk, _)| pk.x_only_public_key().0 == *x) {
                        Some((_, (s0, s1))) => {
                            w.push(if splice_input { s1[rung] } else { s0[rung] })
                        }
                        None => w.push([] as [u8; 0]),
                    }
                }
            }
            w.push(plan.leaf_script.as_bytes());
            w.push(&plan.control_block);
            w
        };
        let mut signed = Vec::new();
        for (i, rung) in plan.rungs.iter().enumerate() {
            let mut tx = rung.clone();
            tx.input[0].witness = witness_for(i, false);
            if splice_vault {
                tx.input[1].witness = witness_for(i, true);
            } else if let Some(w) = plan.splice_witnesses.get(i) {
                // the witness the QuorumBegin's cosigners verified
                tx.input[1].witness = Witness::from_slice(w);
            } else if let Some((_, _, prevout)) = &plan.splice {
                tx.input[1].witness = self
                    .own_p2wpkh_witness(&tx, 1, prevout)
                    .map_err(|e| Error::Protocol(format!("splice: {e}")))?;
            }
            signed.push(tx);
        }
        match self.wallet.broadcast(&signed[0]) {
            Ok(t) => {
                self.note_rung_sent(t);
                tracing::info!(
                    "auto_rotation: broadcast rung 0 {} after its QuorumBegin",
                    t
                )
            }
            Err(e) => tracing::warn!("rotation broadcast failed (members rebroadcast): {}", e),
        }
        for (i, tx) in signed.iter().enumerate() {
            self.publish_rotation_rung(ledger_id, qb.sequence_number, i, tx)
                .await;
        }
        self.handler.inflight_rotations.lock().unwrap().insert(
            signed[0].compute_txid(),
            crate::handler::InflightRotation {
                rungs: signed.iter().cloned().map(Some).collect(),
                qb_height: qb.block_height,
            },
        );
        self.handler
            .pending_rotation_plans
            .lock()
            .unwrap()
            .remove(ledger_id);
        self.handler
            .rung_signatures
            .lock()
            .unwrap()
            .remove(ledger_id);
        Ok(signed)
    }

    /// Ask the relay for answers to the `rotation_sign` requests we sent for `ledger_id`'s
    /// recorded rotation since the last time we asked, and keep every signature that verifies.
    async fn harvest_rung_signatures(
        &self,
        ledger_id: &str,
        h0: &[[u8; 32]],
        h1: &[[u8; 32]],
        splice_vault: bool,
        eligible: &[PublicKey],
    ) {
        use nostr_sdk::{Filter, Kind};
        let Some(since) = self
            .handler
            .rung_signatures
            .lock()
            .unwrap()
            .get(ledger_id)
            .and_then(|a| a.harvest_since())
        else {
            return;
        };
        let started = nostr_sdk::Timestamp::now().as_u64();
        let filter = Filter::new()
            .kind(Kind::Custom(crate::nostr::KIND_LEDGER_RESPONSE))
            .since(nostr_sdk::Timestamp::from(since));
        // The mark moves past what this read gives: a short one lost signatures for good.
        let events = match crate::nostr::fetch_eose(
            self.nostr.client(),
            vec![filter],
            std::time::Duration::from_secs(5),
        )
        .await
        {
            Ok(e) => e,
            Err(e) => {
                tracing::debug!("fetch rotation_sign responses: {}", e);
                return;
            }
        };
        let mut all = self.handler.rung_signatures.lock().unwrap();
        let Some(acc) = all.get_mut(ledger_id) else {
            return;
        };
        acc.last_harvest = started;
        for event in events.iter() {
            let ours = event.tags.iter().any(|t| {
                t.kind() == nostr_sdk::TagKind::SingleLetter(crate::nostr::TAG_EVENT_REF)
                    && t.content().is_some_and(|c| acc.owns_request(c))
            });
            if !ours {
                continue;
            }
            let Ok(resp) = serde_json::from_str::<crate::nostr::LedgerResponse>(&event.content)
            else {
                continue;
            };
            if !resp.success {
                tracing::debug!(
                    "auto_rotation: member refused the rungs: {}",
                    resp.error.clone().unwrap_or_default()
                );
                continue;
            }
            if let Some(result) = resp.result.as_ref() {
                acc.offer(result, h0, h1, splice_vault, eligible);
            }
        }
    }

    // ========================================================================
    // Deposit Offer Management (On-Chain Funding)
    // ========================================================================

    /// The longest descriptor we promise a credit under where the quorum declares no shorter limit
    /// (DEP-08): its `DepositOpen` must still reach the members, encrypted, in one relay event.
    pub(crate) const MAX_PROMISED_DESCRIPTOR_BYTES: usize = 8192;

    /// Why we promise no credit (an offer, an invoice) to the deposit of `descriptor`. The promise is
    /// a debt from the moment a payment confirms, and the first credit needs the deposit: one whose
    /// `DepositOpen` no member cosigns can never be paid, and a payment to it, of any size, convicted
    /// the operator, or stopped its ledger at the block it was due. A deposit that is open is credited
    /// whatever its descriptor.
    pub(crate) fn promised_descriptor_refusal(
        &self,
        ledger_id: &str,
        descriptor: &str,
    ) -> Option<String> {
        let ledger = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned();
        let Some(ledger) = ledger else {
            return Some("ledger not held".into());
        };
        let state = &ledger.read().unwrap().state;
        if state
            .deposits
            .contains_key(&compute_deposit_id(descriptor))
        {
            return None;
        }
        if descriptor.len() > Self::MAX_PROMISED_DESCRIPTOR_BYTES {
            return Some(format!(
                "a descriptor of {} bytes, the most is {}",
                descriptor.len(),
                Self::MAX_PROMISED_DESCRIPTOR_BYTES
            ));
        }
        let cosigner = deposits_core::dep16::Dep16Authorizer::new();
        state
            .descriptor_refusals("DepositOpen", descriptor, &cosigner)
            .first()
            .map(|why| format!("{why:?}"))
    }

    /// Create a deposit offer for on-chain funding
    ///
    /// This creates a signed commitment from the operator to credit a deposit
    /// with funds sent to a specific address, up to a maximum amount, before
    /// a deadline block.
    ///
    /// The `ledger_id` should be the 64-char hex hash that identifies the ledger
    /// (stable across custody transfers).
    pub fn create_deposit_offer(
        &self,
        ledger_id: &str,
        descriptor: &str,
        max_amount_sats: u64,
        min_amount_sats: u64,
        blocks_valid: u32,
        fees: Option<FeeStructure>,
    ) -> Result<DepositOffer, Error> {
        if let Some(why) = self.promised_descriptor_refusal(ledger_id, descriptor) {
            return Err(Error::Protocol(format!("offer refused: {why}")));
        }
        // Get current block height
        let current_block = self.wallet.get_block_height()?;
        let deadline_block = current_block + blocks_valid;

        // Generate a new funding address
        let funding_address = self.wallet.get_new_address()?;
        let funding_address_str = funding_address.to_string();

        // The descriptor is the source of identity; deposit_id is its hash.
        let deposit_id = compute_deposit_id(descriptor);

        let mut offer = DepositOffer {
            operator_id: self.key_on(ledger_id),
            ledger_id: ledger_id.to_string(),
            deposit_id,
            descriptor: descriptor.to_string(),
            funding_address: funding_address_str,
            max_amount_sats,
            min_amount_sats,
            deadline_block,
            created_at_block: current_block,
            offer_id: rand::random(),
            operator_signature: [0; 64],
            fees,
            transfer_fees: None,
        };
        offer.operator_signature = self
            .handler
            .signer
            .bip340_sign(
                &deposits_signer_api::SignContext::no_ledger(
                    deposits_signer_api::SigPurpose::DepositOffer,
                ),
                &offer.digest(),
            )
            .map_err(|e| Error::Protocol(format!("Failed to sign offer: {}", e)))?;

        // Stored, on disk too, before anyone sees our signature: with it any member we ever seat can
        // cosign the offer, whether or not it answers us, and a payment to it is then owed (DEP-10
        // §Completion).
        {
            let mut offers = self.deposit_offers.lock().unwrap();
            offers.insert(offer.offer_id, (offer.clone(), DepositOfferStatus::Pending));
        }

        // Persist to disk
        self.save_deposit_offers()?;

        tracing::info!(
            "Created deposit offer {} for {} sats to {}",
            hex::encode(&offer.offer_id[..8]),
            max_amount_sats,
            offer.funding_address
        );

        Ok(offer)
    }

    /// List all deposit offers
    pub fn list_deposit_offers(&self) -> Vec<(DepositOffer, DepositOfferStatus)> {
        let offers = self.deposit_offers.lock().unwrap();
        offers.values().cloned().collect()
    }

    /// Get a specific deposit offer by ID
    pub fn get_deposit_offer(
        &self,
        offer_id: &[u8; 32],
    ) -> Option<(DepositOffer, DepositOfferStatus)> {
        let offers = self.deposit_offers.lock().unwrap();
        offers.get(offer_id).cloned()
    }

    /// Update the status of a deposit offer
    pub fn update_deposit_offer_status(
        &self,
        offer_id: &[u8; 32],
        status: DepositOfferStatus,
    ) -> Result<(), Error> {
        {
            let mut offers = self.deposit_offers.lock().unwrap();
            if let Some((_, ref mut current_status)) = offers.get_mut(offer_id) {
                *current_status = status;
            } else {
                return Err(Error::Protocol("Deposit offer not found".to_string()));
            }
        }
        self.save_deposit_offers()
    }

    /// How long past its deadline an offer's address is still watched: a payment is owed only if
    /// it confirmed by the deadline, and this is the room a node that was behind, or a
    /// reorganisation, is given to show one.
    pub(crate) const OFFER_WATCH_PAST_DEADLINE: u32 = 144;

    /// Check for expired offers and update their status
    pub fn check_expired_offers(&self) -> Result<Vec<[u8; 32]>, Error> {
        let current_block = self.wallet.get_block_height()?;
        let mut expired = Vec::new();

        {
            let mut offers = self.deposit_offers.lock().unwrap();
            for (offer_id, (offer, status)) in offers.iter_mut() {
                if matches!(status, DepositOfferStatus::Pending) && offer.is_expired(current_block)
                {
                    *status = DepositOfferStatus::Expired {
                        expired_at_block: current_block,
                    };
                    expired.push(*offer_id);
                }
            }
        }

        if !expired.is_empty() {
            self.save_deposit_offers()?;
        }

        Ok(expired)
    }

    /// Load deposit offers from disk
    /// Load pending invoices from disk
    pub(crate) fn load_pending_invoices(data_dir: &PathBuf) -> HashMap<[u8; 32], PendingInvoice> {
        let path = data_dir.join("wallet").join("pending_invoices.json");
        if !path.exists() {
            return HashMap::new();
        }
        match std::fs::read_to_string(&path) {
            Ok(contents) => {
                let invoices: Vec<PendingInvoice> =
                    serde_json::from_str(&contents).unwrap_or_default();
                let mut map = HashMap::new();
                for inv in invoices {
                    if let Ok(hash_bytes) = hex::decode(&inv.payment_hash_hex) {
                        if hash_bytes.len() == 32 {
                            let mut key = [0u8; 32];
                            key.copy_from_slice(&hash_bytes);
                            map.insert(key, inv);
                        }
                    }
                }
                if !map.is_empty() {
                    tracing::info!("Loaded {} pending invoices from disk", map.len());
                }
                map
            }
            Err(e) => {
                tracing::warn!("Failed to read pending invoices: {}", e);
                HashMap::new()
            }
        }
    }

    /// Save pending invoices to disk
    pub(crate) fn save_pending_invoices(&self) {
        let path = self.data_dir.join("wallet").join("pending_invoices.json");
        let invoices: Vec<PendingInvoice> = self
            .pending_invoices
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        if let Ok(json) = serde_json::to_string_pretty(&invoices) {
            if let Err(e) = std::fs::write(&path, json) {
                tracing::warn!("Failed to save pending invoices: {}", e);
            }
        }
    }

    pub(crate) fn load_deposit_offers(
        data_dir: &PathBuf,
    ) -> Result<HashMap<[u8; 32], (DepositOffer, DepositOfferStatus)>, Error> {
        let offers_file = data_dir.join("wallet").join("deposit_offers.json");
        if !offers_file.exists() {
            return Ok(HashMap::new());
        }

        let contents = std::fs::read_to_string(&offers_file)
            .map_err(|e| Error::Wallet(format!("Failed to read deposit offers: {}", e)))?;

        let offers: Vec<(DepositOffer, DepositOfferStatus)> = serde_json::from_str(&contents)
            .map_err(|e| Error::Wallet(format!("Failed to parse deposit offers: {}", e)))?;

        let mut map = HashMap::new();
        for (offer, status) in offers {
            map.insert(offer.offer_id, (offer, status));
        }

        tracing::debug!("Loaded {} deposit offers from disk", map.len());
        Ok(map)
    }

    /// Save deposit offers to disk
    pub(crate) fn save_deposit_offers(&self) -> Result<(), Error> {
        let offers_file = self.data_dir.join("wallet").join("deposit_offers.json");

        let offers: Vec<(DepositOffer, DepositOfferStatus)> = {
            let offers = self.deposit_offers.lock().unwrap();
            offers.values().cloned().collect()
        };

        let contents = serde_json::to_string_pretty(&offers)
            .map_err(|e| Error::Wallet(format!("Failed to serialize deposit offers: {}", e)))?;

        std::fs::write(&offers_file, contents)
            .map_err(|e| Error::Wallet(format!("Failed to write deposit offers: {}", e)))?;

        tracing::info!("Saved {} deposit offers to disk", offers.len());

        // Update metrics
        self.update_pending_offers_metric();

        Ok(())
    }

    /// Update the pending deposit offers metric
    pub(crate) fn update_pending_offers_metric(&self) {
        let offers = self.deposit_offers.lock().unwrap();
        let pending_count = offers
            .values()
            .filter(|(_, status)| matches!(status, DepositOfferStatus::Pending))
            .count();
        metrics::set_pending_deposit_offers(pending_count);
    }

    /// Reload deposit offers from disk (merges with in-memory state)
    ///
    /// This is needed when CLI commands modify the deposit_offers file
    /// outside of the running daemon.
    pub(crate) fn reload_deposit_offers(&self) {
        let disk_offers = match Self::load_deposit_offers(&self.data_dir) {
            Ok(offers) => offers,
            Err(e) => {
                tracing::warn!("Failed to reload deposit offers: {}", e);
                return;
            }
        };

        let mut memory_offers = self.deposit_offers.lock().unwrap();

        // Update in-memory state with any changes from disk
        for (offer_id, (disk_offer, disk_status)) in disk_offers {
            if let Some((_, ref mut memory_status)) = memory_offers.get_mut(&offer_id) {
                // If disk has a "more complete" status, use it
                // Pending < FundingReceived < Completed/Expired/Cancelled
                let should_update = matches!(
                    (&*memory_status, &disk_status),
                    (
                        DepositOfferStatus::Pending,
                        DepositOfferStatus::FundingReceived { .. }
                    ) | (
                        DepositOfferStatus::Pending,
                        DepositOfferStatus::Completed { .. }
                    ) | (
                        DepositOfferStatus::Pending,
                        DepositOfferStatus::Expired { .. }
                    ) | (DepositOfferStatus::Pending, DepositOfferStatus::Cancelled)
                        | (
                            DepositOfferStatus::FundingReceived { .. },
                            DepositOfferStatus::Completed { .. },
                        )
                );

                if should_update {
                    tracing::debug!(
                        "Reloaded deposit offer {}...: {:?} -> {:?}",
                        hex::encode(&offer_id[..8]),
                        memory_status,
                        disk_status
                    );
                    *memory_status = disk_status;
                }
            } else {
                // New offer on disk, add to memory
                memory_offers.insert(offer_id, (disk_offer, disk_status));
            }
        }

        // Update metrics - need to count pending within the lock
        let pending_count = memory_offers
            .values()
            .filter(|(_, status)| matches!(status, DepositOfferStatus::Pending))
            .count();
        drop(memory_offers);
        metrics::set_pending_deposit_offers(pending_count);
    }

    // ========================================================================
    // On-Chain Withdrawal Management
    // ========================================================================

    /// Cancel a withdrawal (only if not yet broadcast)
    pub fn cancel_withdrawal(&self, withdrawal_id: &[u8; 32], reason: String) -> Result<(), Error> {
        let current_block = self.wallet.get_block_height()?;

        self.update_withdrawals(|all| match all.get_mut(withdrawal_id) {
            Some((_, status @ OnChainWithdrawalStatus::Locked { .. })) => {
                *status = OnChainWithdrawalStatus::Cancelled {
                    cancelled_at_block: current_block,
                    reason,
                };
                Ok(())
            }
            Some((_, status)) => Err(Error::Protocol(format!(
                "Cannot cancel withdrawal in state: {status:?}"
            ))),
            None => Err(Error::OfferNotFound),
        })
    }

    /// List all withdrawals
    pub fn list_withdrawals(&self) -> Vec<(OnChainWithdrawal, OnChainWithdrawalStatus)> {
        let withdrawals = self.withdrawals.lock().unwrap();
        withdrawals.values().cloned().collect()
    }

    /// Get a specific withdrawal by ID
    pub fn get_withdrawal(
        &self,
        withdrawal_id: &[u8; 32],
    ) -> Option<(OnChainWithdrawal, OnChainWithdrawalStatus)> {
        let withdrawals = self.withdrawals.lock().unwrap();
        withdrawals.get(withdrawal_id).cloned()
    }

    /// Fetch BTC/USD price and publish as a Nostr price oracle event.
    /// Publish a recorded rotation as Kind 9107 (DEP-03 §"Rotation ordering").
    /// Kind 9107: one signed rung of the rotation the QuorumBegin at `seq` names.
    pub(crate) async fn publish_rotation_rung(
        &self,
        ledger_id: &str,
        seq: u64,
        rung: usize,
        tx: &bitcoin::Transaction,
    ) {
        let hex = bitcoin::consensus::encode::serialize_hex(tx);
        if let Err(e) = self
            .nostr
            .publish_rotation_tx(ledger_id, seq, rung, &hex)
            .await
        {
            tracing::debug!("Failed to publish rotation rung: {}", e);
        }
    }

    /// DEP-03 §"Rotation ordering" and §Fee ladder: for every ledger we replicate whose latest
    /// QuorumBegin's rotation has no rung confirmed and is not held, take its rungs from the
    /// published Kind 9107 events (whoever published them); resume signing a rotation of ours
    /// recorded but not yet signed; then rebroadcast every rotation we hold, moving to rung
    /// i + 1 once rung i has been broadcast and has gone six blocks unconfirmed.
    pub(crate) async fn rebroadcast_inflight_rotations(&self) {
        use bitcoin::hashes::Hash;
        use deposits_core::TlvDecode;
        // Ours, recorded and never executed: complete it, whether or not its plan survived (a
        // restart loses it) and whether or not its QuorumBegin is still in the in-memory history
        // (signet L and D: the retries stopped when it aged out). The ladder is rebuilt from the
        // ledger on disk when needed (rung_recovery.rs).
        let owned: Vec<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(k, arc)| k.len() == 64 && self.is_me(&arc.read().unwrap().operator_key()))
                .map(|(k, _)| k.clone())
                .collect()
        };
        for ledger_id in &owned {
            if self.rotation_backing_off(ledger_id) {
                continue;
            }
            match self.complete_recorded_rotation(ledger_id).await {
                Ok(Some(txid)) => {
                    self.note_rotation_attempt(ledger_id, true);
                    tracing::info!(
                        "rotation of {}... completed: rung 0 {} signed and broadcast",
                        &ledger_id[..16],
                        txid
                    );
                }
                Ok(None) => {}
                Err(crate::node::rung_recovery::RebuildError::Signing(e)) => tracing::info!(
                    "rotation of {}... still awaits its rung signatures: {}",
                    &ledger_id[..16],
                    e
                ),
                Err(e) => {
                    let n = self.note_rotation_attempt(ledger_id, false);
                    tracing::warn!(
                        "rotation of {}... recorded but never executed, and it cannot be completed \
                         ({} attempt(s), backing off): {}",
                        &ledger_id[..16],
                        n,
                        e
                    );
                }
            }
        }
        // (ledger, its latest QuorumBegin update, rungs)
        let wanted: Vec<(
            String,
            deposits_core::types::SignedLedgerUpdate,
            Vec<[u8; 32]>,
        )> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(k, _)| k.len() == 64)
                .filter_map(|(k, arc)| {
                    let l = arc.read().unwrap();
                    l.history.iter().rev().find_map(|u| {
                        // discriminant 12 (the first TLV record) before a full decode
                        if u.message.get(..3) != Some(&[0u8, 1, 12][..]) {
                            return None;
                        }
                        match deposits_core::LedgerOperation::tlv_decode(&u.message) {
                            Ok(op @ deposits_core::LedgerOperation::QuorumBegin { .. }) => Some((
                                k.clone(),
                                u.clone(),
                                deposits_core::vault_spend::quorum_begin_rungs(&op),
                            )),
                            _ => None,
                        }
                    })
                })
                .collect()
        };
        for (ledger_id, qb, rungs) in wanted {
            let Some(first) = rungs.first() else { continue };
            let rung0 = bitcoin::Txid::from_byte_array(*first);
            // ours, recorded and not yet signed: the completion pass above signs it
            if self
                .handler
                .pending_rotation_plans
                .lock()
                .unwrap()
                .get(&ledger_id)
                .is_some_and(|p| p.rungs.first().map(|r| r.compute_txid()) == Some(rung0))
            {
                continue;
            }
            if self
                .handler
                .inflight_rotations
                .lock()
                .unwrap()
                .contains_key(&rung0)
            {
                continue;
            }
            if !self.handler.rotation_lookups.lock().unwrap().insert(rung0) {
                continue; // looked up once already
            }
            let deepest = rungs
                .iter()
                .map(|t| self.tx_confs(bitcoin::Txid::from_byte_array(*t)))
                .max()
                .unwrap_or(0);
            if deepest >= 1 {
                if deepest < self.quorum_begin_confs().max(1) {
                    // In a block a reorganisation may yet replace: look again while it is.
                    self.handler.rotation_lookups.lock().unwrap().remove(&rung0);
                }
                continue;
            }
            if let Ok(candidates) = self.nostr.fetch_rotation_txs(&ledger_id).await {
                let held: Vec<Option<bitcoin::Transaction>> = rungs
                    .iter()
                    .map(|t| deposits_core::rotation_order::published_rotation(*t, &candidates))
                    .collect();
                if held.iter().any(|t| t.is_some()) {
                    tracing::info!(
                        "rotation {} for {}... taken from Kind 9107 ({} of {} rungs)",
                        rung0,
                        &ledger_id[..16],
                        held.iter().filter(|t| t.is_some()).count(),
                        rungs.len()
                    );
                    self.handler.inflight_rotations.lock().unwrap().insert(
                        rung0,
                        crate::handler::InflightRotation {
                            rungs: held,
                            qb_height: qb.block_height,
                        },
                    );
                }
            }
        }
        self.rebroadcast_held_rotations();
    }

    /// DEP-03 §Fee ladder: blocks a rung may stay unconfirmed before the next replaces it.
    const RUNG_BUMP_BLOCKS: u32 = 6;

    /// Confirmations of `txid` itself on the best chain as it is now (0: in no block), whether
    /// or not its outputs are spent since. A rung is waited on by this, not by its new vault's
    /// unspent output: a vault spent before its rung settled read as unconfirmed for good, and
    /// the rung was held and sent again every pass.
    pub(crate) fn tx_confs(&self, txid: bitcoin::Txid) -> u32 {
        let backend = self.wallet.chain_backend();
        match (
            backend.get_tx_block_height(&txid),
            backend.get_tip_height(),
        ) {
            (Ok(Some(at)), Ok(tip)) if at <= tip => tip - at + 1,
            _ => 0,
        }
    }

    pub(crate) fn rebroadcast_held_rotations(&self) {
        let held: Vec<(bitcoin::Txid, crate::handler::InflightRotation)> = self
            .handler
            .inflight_rotations
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let tip = self.wallet.get_block_height().unwrap_or(0);
        // DEP-03's confirmations of a QuorumBegin's spend: under them a reorganisation may yet
        // take the rung out of its block, and its bytes are then wanted again.
        let settled = self.quorum_begin_confs().max(1);
        for (rung0, r) in held {
            let deepest = r
                .rungs
                .iter()
                .flatten()
                .map(|tx| self.tx_confs(tx.compute_txid()))
                .max()
                .unwrap_or(0);
            if deepest >= settled {
                self.handler
                    .inflight_rotations
                    .lock()
                    .unwrap()
                    .remove(&rung0);
                continue;
            }
            if deepest >= 1 {
                continue; // in a block, kept: nothing to send while it is
            }
            // Rotation ordering step 4: rung 0 first, whatever the record's age; rung i + 1
            // only once rung i was broadcast by us, or shown by our mempool, and six blocks
            // have been mined since. With nothing known sent, the highest rung the mempool
            // shows is where we are.
            let ids: Vec<Option<bitcoin::Txid>> = r
                .rungs
                .iter()
                .map(|t| t.as_ref().map(|t| t.compute_txid()))
                .collect();
            let backend = self.wallet.chain_backend();
            let tip = self.rung_clock_height();
            for id in ids.iter().flatten() {
                if matches!(backend.get_tx(id), Ok(Some(_))) {
                    self.note_rung_sent(*id);
                }
            }
            let top = {
                let sent = self.handler.rung_sent.lock().unwrap();
                ids.iter()
                    .enumerate()
                    .rev()
                    .find_map(|(i, id)| Some((i, *sent.get(id.as_ref()?)?)))
            };
            let want = match top {
                None => 0,
                Some((i, since))
                    if tip.saturating_sub(since) >= Self::RUNG_BUMP_BLOCKS
                        && r.rungs.get(i + 1).is_some_and(|t| t.is_some()) =>
                {
                    i + 1
                }
                Some((i, _)) => i,
            };
            let floor = top.map_or(0, |(i, _)| i);
            if let Some((i, tx)) = (r.rungs.iter().enumerate())
                .take(want + 1)
                .skip(floor)
                .rev()
                .find_map(|(i, t)| Some((i, t.as_ref()?)))
            {
                if self.wallet.broadcast(tx).is_ok() {
                    if let Some(id) = ids[i] {
                        self.note_rung_sent(id);
                    }
                }
            }
        }
        // the clocks of rotations no longer held
        let held: std::collections::HashSet<bitcoin::Txid> = self
            .handler
            .inflight_rotations
            .lock()
            .unwrap()
            .values()
            .flat_map(|r| r.rungs.iter().flatten().map(|t| t.compute_txid()))
            .collect();
        self.handler.rung_sent.lock().unwrap().retain(|id, _| held.contains(id));
    }

    /// The height the bump clock counts from and to: the chain's as its backend has it. The
    /// wallet's own height trails it while it syncs, and six blocks of catching up are not
    /// six blocks mined.
    pub(crate) fn rung_clock_height(&self) -> u32 {
        (self.wallet.chain_backend().get_tip_height())
            .unwrap_or_else(|_| self.wallet.get_block_height().unwrap_or(0))
    }

    /// A rung of a held rotation was broadcast, or seen in a mempool, now: the rung above it
    /// waits six blocks from the first such height.
    pub(crate) fn note_rung_sent(&self, rung: bitcoin::Txid) {
        let height = self.rung_clock_height();
        self.handler.rung_sent.lock().unwrap().entry(rung).or_insert(height);
    }

    pub(crate) async fn publish_price_oracle(&self) {
        // Fetch from mempool.space (or esplora — operator has its own)
        let url = "https://mempool.space/api/v1/prices";
        let price = match reqwest::get(url).await {
            Ok(resp) => match resp.json::<serde_json::Value>().await {
                Ok(data) => data.get("USD").and_then(|v| v.as_f64()).unwrap_or(0.0),
                Err(_) => return,
            },
            Err(_) => return,
        };
        if price <= 0.0 {
            return;
        }
        let tip = self.wallet.get_block_height().unwrap_or(0);
        if let Err(e) = self.nostr.publish_price(price, tip).await {
            tracing::debug!("Failed to publish price: {}", e);
        }
    }

    /// Load a line-based list from {data_dir}/{filename}.
    /// Returns empty set if file doesn't exist.
    pub(crate) fn load_list(
        data_dir: &std::path::Path,
        filename: &str,
    ) -> std::collections::HashSet<String> {
        let path = data_dir.join(filename);
        match std::fs::read_to_string(&path) {
            Ok(content) => {
                let list: std::collections::HashSet<String> = content
                    .lines()
                    .map(|l| l.trim().to_lowercase())
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect();
                if !list.is_empty() {
                    tracing::info!("{} loaded: {} entries", filename, list.len());
                }
                list
            }
            Err(_) => std::collections::HashSet::new(),
        }
    }

    /// Reload a single list file if changed.
    pub(crate) fn reload_list(
        data_dir: &std::path::Path,
        filename: &str,
        current: &RwLock<std::collections::HashSet<String>>,
    ) {
        let new_list = Self::load_list(data_dir, filename);
        let guard = current.read().unwrap();
        if *guard != new_list {
            let count = new_list.len();
            drop(guard);
            *current.write().unwrap() = new_list;
            tracing::info!("{} updated: {} entries", filename, count);
        }
    }

    /// Query relays for a lightning-verify attestation (kind 55502)
    /// for the given sender pubkey, then accept on either of two paths:
    ///
    ///   * `lightning_address` whose `@`-domain is in
    ///     `deposit_domain_allowlist` — the canonical NIP-05 / challenge
    ///     attestation flow.
    ///   * `allowlist_npub` that itself appears in `deposit_allowlist`
    ///     — the `proclaim` flow, where an already-trusted account
    ///     vouches for an ephemeral key without going through any
    ///     external proof.
    ///
    /// Returns a short matched-reason string on success (e.g.
    /// `"domain=example.com"` or `"allowlist_npub=ab12…"`) for logging.
    pub(crate) async fn check_attestation(
        &self,
        sender_hex: &str,
        allowed_domains: &std::collections::HashSet<String>,
        allowed_pubkeys: &std::collections::HashSet<String>,
    ) -> Option<String> {
        let verifier_hex = self.attestation_verifier_pubkey.as_ref()?;

        let verifier_pubkey = match nostr_sdk::PublicKey::from_hex(verifier_hex) {
            Ok(pk) => pk,
            Err(e) => {
                tracing::error!("Invalid ATTESTATION_VERIFIER_PUBKEY: {}", e);
                return None;
            }
        };

        let sender_pubkey = match nostr_sdk::PublicKey::from_hex(sender_hex) {
            Ok(pk) => pk,
            Err(e) => {
                tracing::warn!("Invalid sender pubkey for attestation lookup: {}", e);
                return None;
            }
        };

        // Query for kind 55502 from the verifier, tagged with the sender
        let filter = nostr_sdk::Filter::new()
            .kind(nostr_sdk::Kind::Custom(55502))
            .author(verifier_pubkey)
            .custom_tag(
                nostr_sdk::SingleLetterTag::lowercase(nostr_sdk::Alphabet::P),
                [sender_pubkey.to_hex()],
            );

        let events = match self
            .nostr
            .client()
            .fetch_events(vec![filter], Some(std::time::Duration::from_secs(5)))
            .await
        {
            Ok(events) => events,
            Err(e) => {
                tracing::warn!("Attestation query failed: {}", e);
                return None;
            }
        };

        for event in events.iter() {
            let content: serde_json::Value = match serde_json::from_str(&event.content) {
                Ok(v) => v,
                Err(_) => continue,
            };

            // Path A: lightning_address → domain allowlist
            if let Some(address) = content.get("lightning_address").and_then(|v| v.as_str()) {
                if let Some(domain) = address.split('@').nth(1) {
                    let domain_lower = domain.to_lowercase();
                    if allowed_domains.contains(&domain_lower) {
                        return Some(format!("domain={}", domain_lower));
                    }
                }
            }

            // Path B: allowlist_npub → manual pubkey allowlist (proclaim)
            if let Some(npub) = content.get("allowlist_npub").and_then(|v| v.as_str()) {
                let npub_lower = npub.to_lowercase();
                if allowed_pubkeys.contains(&npub_lower) {
                    return Some(format!(
                        "allowlist_npub={}",
                        &npub_lower[..16.min(npub_lower.len())]
                    ));
                }
            }

            // Path C: method = "ringsig" → trust the verifier wholesale.
            // The verifier has already confirmed ring membership and the
            // bound-pubkey binding proof; op0's job here is just to
            // confirm the attestation is signed by the configured
            // verifier (already enforced by the filter's `author`
            // clause above). No domain or pubkey allowlist applies —
            // the anonymity-set membership IS the access criterion.
            if content.get("method").and_then(|v| v.as_str()) == Some("ringsig") {
                return Some("method=ringsig".to_string());
            }
        }

        None
    }

    /// Reload all deposit access lists from disk.
    pub fn reload_allowlist(&self) {
        Self::reload_list(
            &self.data_dir,
            "deposit_allowlist.txt",
            &self.deposit_allowlist,
        );
        Self::reload_list(
            &self.data_dir,
            "deposit_denylist.txt",
            &self.deposit_denylist,
        );
        Self::reload_list(
            &self.data_dir,
            "deposit_domain_allowlist.txt",
            &self.deposit_domain_allowlist,
        );
    }

    /// Generate a random nonce for withdrawal uniqueness
    pub(crate) fn generate_nonce() -> [u8; 32] {
        use std::time::{SystemTime, UNIX_EPOCH};
        let mut nonce = [0u8; 32];

        // Use timestamp + some pseudo-randomness
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        nonce[0..16].copy_from_slice(&now.to_le_bytes());

        // Hash it for better distribution
        use bitcoin::hashes::{sha256, Hash};
        let hash = sha256::Hash::hash(&nonce);
        hash.to_byte_array()
    }

    /// Load withdrawals from disk
    pub(crate) fn load_withdrawals(
        data_dir: &PathBuf,
    ) -> Result<HashMap<[u8; 32], (OnChainWithdrawal, OnChainWithdrawalStatus)>, Error> {
        let withdrawals_file = data_dir.join("wallet").join("withdrawals.json");
        if !withdrawals_file.exists() {
            return Ok(HashMap::new());
        }

        let contents = std::fs::read_to_string(&withdrawals_file)
            .map_err(|e| Error::Wallet(format!("Failed to read withdrawals: {}", e)))?;

        let withdrawals: Vec<(OnChainWithdrawal, OnChainWithdrawalStatus)> =
            serde_json::from_str(&contents)
                .map_err(|e| Error::Wallet(format!("Failed to parse withdrawals: {}", e)))?;

        let mut map = HashMap::new();
        for (withdrawal, status) in withdrawals {
            map.insert(withdrawal.withdrawal_id, (withdrawal, status));
        }

        Ok(map)
    }

    // ========================================================================
    // Deposit Management
    // ========================================================================

    /// Get a deposit by deposit_id from a ledger
    pub fn get_deposit(&self, ledger_id: &str, deposit_id: DepositId) -> Option<Deposit> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        if let Some(ledger_arc) = ledgers.get(ledger_id) {
            let ledger = ledger_arc.read().unwrap();
            return ledger.state.deposits.get(&deposit_id).cloned();
        }
        None
    }

    /// List all deposits in a ledger
    pub fn list_deposits(&self, ledger_id: &str) -> Vec<(DepositId, Deposit)> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        if let Some(ledger_arc) = ledgers.get(ledger_id) {
            let ledger = ledger_arc.read().unwrap();
            return ledger
                .state
                .deposits
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect();
        }
        Vec::new()
    }

    /// DEP-10 §Completion: every output of `funding_txid` (display or internal hex) paying the
    /// offer's address, confirmed at a height <= the offer's deadline: (outpoint, sats) each.
    fn offer_funding_outputs(
        &self,
        offer: &deposits_core::types::DepositOffer,
        funding_txid: &str,
    ) -> Result<(u32, Vec<(bitcoin::OutPoint, u64)>), Error> {
        use bitcoin::hashes::Hash;
        let raw: [u8; 32] = hex::decode(funding_txid)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Protocol("Invalid txid".to_string()))?;
        let mut rev = raw;
        rev.reverse();
        let spk = offer
            .funding_address
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .map_err(|e| Error::Protocol(format!("offer address: {e}")))?
            .assume_checked()
            .script_pubkey();
        for txid in [
            bitcoin::Txid::from_byte_array(rev),
            bitcoin::Txid::from_byte_array(raw),
        ] {
            let Some(tx) = self.wallet.get_transaction(txid)? else {
                continue;
            };
            let paying: Vec<(bitcoin::OutPoint, u64)> = tx
                .output
                .iter()
                .enumerate()
                .filter(|(_, o)| o.script_pubkey == spk)
                .map(|(i, o)| (bitcoin::OutPoint::new(txid, i as u32), o.value.to_sat()))
                .collect();
            if paying.is_empty() {
                continue;
            }
            let h = self
                .wallet
                .tx_block_height(txid)?
                .ok_or_else(|| {
                    Error::Protocol(format!(
                        "not yet: the payment has 0 of {} confirmations",
                        self.deposit_depth()
                    ))
                })?;
            if h > offer.deadline_block {
                return Err(Error::Protocol(format!(
                    "funding confirmed at {h}, after the offer's deadline {}",
                    offer.deadline_block
                )));
            }
            return Ok((h, paying));
        }
        Err(Error::Protocol(
            "no output of that transaction pays the offer's address".to_string(),
        ))
    }

    /// The lock under which a credit on `ledger` is decided and committed as one step.
    ///
    /// 2026-12-16: one on-chain payment was credited twice when a named completion overlapped
    /// the watch (or `bump`, or the periodic task). Each read "is this output credited?" and
    /// the room it may take from the ledger's history, then committed through the actor, and
    /// nothing looked again in between: both found it uncredited, both appended a credit, and
    /// the members cosigned both. Whoever credits takes this lock first and reads the history
    /// under it, so the second caller reads the first one's credit. A repeated outpoint is not
    /// made invalid: recorded ledgers hold credits that name one outpoint many times.
    pub(crate) fn credit_lock(&self, ledger: &str) -> Arc<tokio::sync::Mutex<()>> {
        type Locks = Mutex<HashMap<(PathBuf, String), Arc<tokio::sync::Mutex<()>>>>;
        static LOCKS: std::sync::OnceLock<Locks> = std::sync::OnceLock::new();
        LOCKS
            .get_or_init(Default::default)
            .lock()
            .unwrap()
            .entry((self.data_dir.clone(), ledger.to_string()))
            .or_default()
            .clone()
    }

    /// DEP-10 §Depth: the confirmations a payment needs on our network before we credit it, or
    /// cosign its credit.
    pub(crate) fn deposit_depth(&self) -> u32 {
        self.quorum_begin_confs()
    }

    /// DEP-10 §Depth, member policy and never judged (whether an update conforms cannot hang on
    /// how deep a chain was when someone looked): why `op`, which credits the ledger in `state` with
    /// money from the chain, is not credited yet. An `OnchainCredit` that names a funding address
    /// must name an output that pays it, worth what is credited or more, [`Self::deposit_depth`]
    /// deep; one that names none is the operator's own word and is not looked at. A
    /// `MigrationCredit` of an accept its operator made (DEP-20 §8.3) needs the migration output as
    /// deep; one it took over with custody is owed whatever became of that output (DEP-06 §Residue),
    /// and one past the accept's expiry credits nothing. Mirrors cl-deposits' `credit-depth-refusal`.
    pub(crate) fn credit_depth_refusal(
        &self,
        state: &deposits_core::LedgerState,
        op: &LedgerOperation,
    ) -> Result<(), String> {
        use bitcoin::hashes::Hash;
        let deep = |txid: [u8; 32], vout: u32, spk: &[u8], msats: u64, what: &str| {
            let (id, depth) = (
                bitcoin::Txid::from_byte_array(txid),
                self.deposit_depth(),
            );
            let out = self
                .wallet
                .get_transaction(id)
                .map_err(|e| format!("not yet: {what} was not read: {e}"))?
                .and_then(|t| t.output.get(vout as usize).cloned())
                .ok_or_else(|| {
                    format!("not yet: {what}, {id}:{vout}, is not in our chain view")
                })?;
            if out.script_pubkey.as_bytes() != spk {
                return Err(format!(
                    "refused: {id}:{vout} does not pay the address {what} names"
                ));
            }
            let sats = out.value.to_sat();
            if sats.saturating_mul(1000) < msats {
                return Err(format!(
                    "refused: {id}:{vout} is {sats} sats, less than {msats} msat"
                ));
            }
            match self.tx_confs(id) {
                n if n < depth => Err(format!("not yet: {what} has {n} of {depth} confirmations")),
                _ => Ok(()),
            }
        };
        match op {
            LedgerOperation::Batch(ops) => ops
                .iter()
                .try_for_each(|op| self.credit_depth_refusal(state, op)),
            LedgerOperation::OnchainCredit {
                txid,
                vout,
                amount,
                funding_address,
                ..
            } if !funding_address.is_empty() => {
                let spk = funding_address
                    .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
                    .map_err(|e| format!("refused: funding address: {e}"))?
                    .assume_checked()
                    .script_pubkey();
                deep(*txid, *vout, spk.as_bytes(), *amount, "the payment")
            }
            LedgerOperation::MigrationCredit {
                source_notice_update,
                source_qb_update,
                ..
            } if state.accept_taken_over().is_none() => {
                let Some(accept) = &state.dormancy_accept else {
                    return Ok(()); // the fold refuses it
                };
                let ev = deposits_core::types::migration_evidence(
                    &state.ledger_id,
                    source_notice_update,
                    source_qb_update,
                )?;
                if !ev.to_us || ev.qb_update.block_height >= accept.expires {
                    return Ok(());
                }
                let owed = ev
                    .migrated
                    .iter()
                    .fold(ev.premium.unwrap_or(0), |n, m| n.saturating_add(m.amount));
                deep(ev.txid, ev.vout, &accept.spk, owed / 1000 * 1000, "the migration")
            }
            _ => Ok(()),
        }
    }

    /// DEP-10 §Depth: a migration accepted is owed its credit within the terms the accept is made
    /// under (DEP-20 §8.3 *Proof*), and is credited only once it is deep. Where the terms are
    /// shorter than that takes, accepting one is promising to be late: it is neither accepted nor
    /// cosigned.
    pub(crate) fn check_migration_terms(
        &self,
        history: &[deposits_core::SignedLedgerUpdate],
    ) -> Result<(), String> {
        let terms = deposits_core::fraud::governing_service_response_blocks(history, u64::MAX);
        let need = deposits_core::fraud::credit_terms(0, self.deposit_depth());
        if terms < need {
            return Err(format!(
                "the ledger's service_response_blocks, {terms}, leave no time to credit a \
                 migration {} confirmations deep ({need} needed)",
                self.deposit_depth()
            ));
        }
        Ok(())
    }

    /// DEP-10 §Completion: credit one output that pays `offer`'s address, `sats` confirmed at
    /// `confirmed_at` (the caller read all three from the chain), once. What tells a payment
    /// already credited is the ledger (an `OnchainCredit` naming its txid and vout), never the
    /// offer's record, and the offer's state refuses nothing: one completed by an earlier payment,
    /// expired or cancelled still owes a payment that confirmed by its deadline.
    pub(crate) async fn credit_offer_output(
        &self,
        offer: &deposits_core::types::DepositOffer,
        funding: bitcoin::OutPoint,
        sats: u64,
        confirmed_at: u32,
    ) -> Result<OfferCredit, Error> {
        CREDITING
            .scope((), self.credit_offer_output_inner(offer, funding, sats, confirmed_at))
            .await
    }

    async fn credit_offer_output_inner(
        &self,
        offer: &deposits_core::types::DepositOffer,
        funding: bitcoin::OutPoint,
        sats: u64,
        confirmed_at: u32,
    ) -> Result<OfferCredit, Error> {
        use deposits_core::types::DepositOfferStatus;
        let (reserves_id, _) = self
            .get_ledger_by_ledger_id(&offer.ledger_id)
            .ok_or_else(|| {
                Error::Protocol(format!(
                    "Ledger not found for ledger_id: {}",
                    &offer.ledger_id[..16.min(offer.ledger_id.len())]
                ))
            })?;
        // Internal byte order, as every txid on a ledger: recorded as the caller wrote it (the
        // display order), the credit did not answer evidence that names the payment (DEP-06).
        let txid_bytes: [u8; 32] = bitcoin::hashes::Hash::to_byte_array(funding.txid);
        // From here to the commit, one caller at a time: see `credit_lock`.
        let lock = self.credit_lock(&reserves_id);
        let _one = lock.lock().await;
        let credited = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers.get(&reserves_id).is_some_and(|l| {
                l.read()
                    .unwrap()
                    .onchain_credit_seq(&txid_bytes, funding.vout)
                    .is_some()
            })
        };
        if credited {
            return Ok(OfferCredit::Already);
        }
        if confirmed_at > offer.deadline_block {
            return Ok(OfferCredit::NotOwed(format!(
                "funding confirmed at {confirmed_at}, after the offer's deadline {}",
                offer.deadline_block
            )));
        }
        if sats < offer.min_amount_sats {
            return Ok(OfferCredit::NotOwed(format!(
                "Funding amount {} sats below minimum {} sats",
                sats, offer.min_amount_sats
            )));
        }
        // Before anything is recorded, the deposit it would open included: what a reorganisation
        // takes back now leaves nothing on the ledger.
        let confs = (self.wallet.get_block_height()? + 1).saturating_sub(confirmed_at);
        if confs < self.deposit_depth() {
            return Err(Error::Protocol(format!(
                "not yet: the payment has {confs} of {} confirmations",
                self.deposit_depth()
            )));
        }
        let credited_amount = sats.min(offer.max_amount_sats);
        // What the room holds; 1 msat of the slack when it holds nothing (promise_policy).
        let full_msat = credited_amount * 1000;
        let room = self
            .offer_credit_room(offer, &funding, sats)
            .map_err(Error::Protocol)?;
        let credit_msat = match room {
            Some(r) if full_msat > r.room => r.room.max(1),
            _ => full_msat,
        };
        if credit_msat < full_msat {
            tracing::warn!(
                "offer {}: payment {}:{} credited {} msat of {}: the ledger has no room for more; \
                 {} msat of it are owed back to its payer on the chain",
                hex::encode(&offer.offer_id[..8]),
                funding.txid,
                funding.vout,
                credit_msat,
                full_msat,
                sats * 1000 - credit_msat
            );
        }

        // First, open the deposit if it doesn't already exist (with co-signing)
        match self
            .open_deposit(
                &reserves_id,
                &offer.descriptor,
                offer.fees.clone(),
                offer.transfer_fees.clone(),
                false,
            )
            .await
        {
            Ok(_) => {
                tracing::info!(
                    "Opened deposit for {} in ledger {}",
                    hex::encode(offer.deposit_id),
                    &reserves_id[..16.min(reserves_id.len())]
                );
            }
            Err(e) => {
                // If deposit already exists, that's fine - continue to credit
                let err_msg = format!("{}", e);
                if !err_msg.contains("already exists") {
                    return Err(e);
                }
                tracing::debug!("Deposit already exists, proceeding to credit");
            }
        }

        // Credit the deposit with co-signing
        let balance = self
            .credit_deposit_onchain(
                &reserves_id,
                &offer.descriptor,
                credit_msat,
                txid_bytes,
                funding.vout,
                offer.funding_address.clone(),
            )
            .await?;
        if let Some(r) = room {
            super::promise_policy::note_slack(&offer.ledger_id, r.free.saturating_sub(credit_msat));
        }
        tracing::info!(
            "Completed deposit offer {}: credited {} msats to {} for {}:{}",
            hex::encode(&offer.offer_id[..8]),
            credited_amount * 1000,
            hex::encode(offer.deposit_id),
            funding.txid,
            funding.vout
        );

        // The offer's record: completed by its first payment (later ones are on the ledger).
        {
            let mut offers = self.deposit_offers.lock().unwrap();
            if let Some((_, ref mut current_status)) = offers.get_mut(&offer.offer_id) {
                if !matches!(current_status, DepositOfferStatus::Completed { .. }) {
                    *current_status = DepositOfferStatus::Completed {
                        txid: funding.txid.to_string(),
                        amount_sats: credited_amount,
                        confirmed_at_block: confirmed_at,
                    };
                }
            }
        }
        self.save_deposit_offers()?;
        Ok(OfferCredit::Credited(balance))
    }

    /// DEP-10 §Completion, when someone names the payment: credit every output of `funding_txid`
    /// that pays the offer's address and confirmed by its deadline, each once
    /// ([`Self::credit_offer_output`]).
    pub async fn complete_deposit_offer(
        &self,
        offer_id: &[u8; 32],
        funding_txid: String,
        funding_amount_sats: u64,
    ) -> Result<u64, Error> {
        let (offer, _) = self
            .get_deposit_offer(offer_id)
            .ok_or(Error::OfferNotFound)?;

        // Only the ledger operator may complete deposits
        if !self.is_operator_of_ledger(&offer.ledger_id) {
            return Err(Error::Protocol(
                "Cannot complete deposit: not the operator of this ledger".to_string(),
            ));
        }

        // The outputs' values (not the caller's claim) are credited, each at its own index (a
        // DEP-20 migration lands at an exit vout, not 0).
        let _ = funding_amount_sats;
        let (height, outputs) = self.offer_funding_outputs(&offer, &funding_txid)?;

        let mut balance = None;
        let mut already = false;
        let mut refused = None;
        for (funding, sats) in outputs {
            match self
                .credit_offer_output(&offer, funding, sats, height)
                .await?
            {
                OfferCredit::Credited(b) => balance = Some(b),
                OfferCredit::Already => already = true,
                OfferCredit::NotOwed(why) => refused = Some(Error::Protocol(why)),
            }
        }
        if let Some(b) = balance {
            return Ok(b);
        }
        if already {
            // Every output this names is credited: nothing to do, and no error.
            let Some((reserves_id, _)) = self.get_ledger_by_ledger_id(&offer.ledger_id) else {
                return Ok(0);
            };
            let ledgers = self.handler.ledgers.lock().unwrap();
            return Ok(ledgers
                .get(&reserves_id)
                .and_then(|l| {
                    l.read()
                        .unwrap()
                        .state
                        .deposits
                        .get(&offer.deposit_id)
                        .map(|d| d.balance)
                })
                .unwrap_or(0));
        }
        Err(refused.unwrap_or_else(|| {
            Error::Protocol("no output of that transaction pays the offer's address".into())
        }))
    }

    /// The unspent outputs, [`Self::deposit_depth`] deep, at an offer's address that the ledger has not credited:
    /// the display txid of each. An offer is watched in every state (a second payment to a
    /// completed offer, a payment that confirmed by the deadline of one since expired, are owed as
    /// the first is, DEP-10 §Completion) until [`OFFER_WATCH_PAST_DEADLINE`] blocks past its
    /// deadline, after which no payment that could still be owed can appear.
    pub(crate) fn uncredited_offer_payments(
        &self,
        offer: &deposits_core::types::DepositOffer,
    ) -> Result<Vec<String>, Error> {
        let spk = offer
            .funding_address
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .map_err(|e| Error::Protocol(format!("Invalid funding address: {}", e)))?
            .assume_checked()
            .script_pubkey();
        let Some(ledger) = self
            .get_ledger_by_ledger_id(&offer.ledger_id)
            .and_then(|(key, _)| self.handler.ledgers.lock().unwrap().get(&key).cloned())
        else {
            return Ok(Vec::new());
        };
        let mut txids = Vec::new();
        for (u, confirmations) in self
            .wallet
            .chain_backend()
            .find_unspent_outputs_at(spk.as_script())?
        {
            let txid = bitcoin::hashes::Hash::to_byte_array(u.outpoint.txid);
            if confirmations < self.deposit_depth()
                || ledger
                    .read()
                    .unwrap()
                    .onchain_credit_seq(&txid, u.outpoint.vout)
                    .is_some()
            {
                continue;
            }
            let txid = u.outpoint.txid.to_string();
            if !txids.contains(&txid) {
                txids.push(txid);
            }
        }
        Ok(txids)
    }

    /// Check if a deposit offer's funding address has received funds
    ///
    /// Returns Some((txid, amount_sats)) if funds are detected, None otherwise.
    /// This version syncs the wallet before checking - use for single-call CLI usage.
    pub fn check_deposit_offer_funding(
        &self,
        offer_id: &[u8; 32],
    ) -> Result<Option<(String, u64)>, Error> {
        // Sync wallet first for CLI/single-call usage
        self.wallet.sync()?;
        self.check_deposit_offer_funding_inner(offer_id, true)
    }

    /// Inner implementation of check_deposit_offer_funding
    ///
    /// If skip_sync is true, assumes wallet is already synced (for batch operations).
    pub(crate) fn check_deposit_offer_funding_inner(
        &self,
        offer_id: &[u8; 32],
        skip_sync: bool,
    ) -> Result<Option<(String, u64)>, Error> {
        let (offer, status) = self
            .get_deposit_offer(offer_id)
            .ok_or(Error::OfferNotFound)?;

        tracing::debug!(
            "check_deposit_offer_funding: offer {} status {:?}",
            hex::encode(&offer_id[..8]),
            status
        );

        // If already completed, return the completed info
        if let DepositOfferStatus::Completed {
            txid, amount_sats, ..
        } = &status
        {
            tracing::debug!("check_deposit_offer_funding: already completed");
            return Ok(Some((txid.clone(), *amount_sats)));
        }

        // Only check pending offers
        if !matches!(status, DepositOfferStatus::Pending) {
            tracing::debug!("check_deposit_offer_funding: skipping non-pending offer");
            return Ok(None);
        }

        // Parse the funding address and check for received funds
        let address = offer
            .funding_address
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .map_err(|e| Error::Protocol(format!("Invalid funding address: {}", e)))?;

        // Sync wallet if not already synced
        if !skip_sync {
            self.wallet.sync()?;
        }

        // Check if any transactions have been received to this address
        if let Some((txid, amount)) = self.wallet.check_address_received(&address)? {
            return Ok(Some((txid, amount)));
        }

        Ok(None)
    }

    /// Get ledger history (for display purposes)
    ///
    /// Returns the list of signed updates in the ledger's history.
    pub fn get_ledger_history(
        &self,
        ledger_id: &str,
    ) -> Option<Vec<deposits_core::types::SignedLedgerUpdate>> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        if let Some(ledger_arc) = ledgers.get(ledger_id) {
            let ledger = ledger_arc.read().unwrap();
            return Some(ledger.history.clone());
        }
        None
    }

    /// Get a specific ledger by ledger_id
    pub fn get_ledger(&self, ledger_id: &str) -> Option<Ledger> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        if let Some(ledger_arc) = ledgers.get(ledger_id) {
            let ledger = ledger_arc.read().unwrap();
            return Some(ledger.clone());
        }
        None
    }

    /// Get the primary ledger (operator ledger backed by reserves)
    /// Returns (ledger_id, ledger) tuple
    /// Only returns ledgers with non-zero reserves (the actual reserves ledger)
    pub fn get_primary_ledger(&self) -> Option<(String, Ledger)> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        for (ledger_id, ledger_arc) in ledgers.iter() {
            let ledger = ledger_arc.read().unwrap();
            if self.is_me(&ledger.operator_key()) {
                // Only return ledgers backed by reserves
                if ledger.reserves_amount() > 0 {
                    return Some((ledger_id.clone(), ledger.clone()));
                }
            }
        }
        None
    }

    /// Get a ledger by reserves_key (Bitcoin address string)
    /// Returns (ledger_id, ledger) tuple
    /// Searches all ledgers (both operator and partner roles)
    pub fn get_ledger_by_reserves_key(&self, reserves_key: &str) -> Option<(String, Ledger)> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        for (ledger_id, ledger_arc) in ledgers.iter() {
            let ledger = ledger_arc.read().unwrap();
            if ledger.reserves_key() == reserves_key {
                return Some((ledger_id.clone(), ledger.clone()));
            }
        }
        None
    }

    /// Get a ledger by ledger_id (64-char hex hash)
    /// Returns (ledger_id, ledger) tuple
    /// The ledger_id is stable across custody transfers
    pub fn get_ledger_by_ledger_id(&self, ledger_id_hex: &str) -> Option<(String, Ledger)> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        // Direct lookup since ledger_id is now the key
        if let Some(ledger_arc) = ledgers.get(ledger_id_hex) {
            let ledger = ledger_arc.read().unwrap();
            return Some((ledger_id_hex.to_string(), ledger.clone()));
        }
        None
    }

    /// Get a ledger by either ledger_id (64-char hex hash) or reserves_key (Bitcoin address)
    /// Returns (ledger_id, ledger) tuple
    /// Tries ledger_id first, then falls back to reserves_key lookup
    pub fn get_ledger_with_id(&self, identifier: &str) -> Option<(String, Ledger)> {
        // First try by ledger_id (more common after rotation)
        if let Some(result) = self.get_ledger_by_ledger_id(identifier) {
            return Some(result);
        }
        // Fall back to reserves_key (Bitcoin address)
        self.get_ledger_by_reserves_key(identifier)
    }

    /// Resolve a ledger_id or reserves_key to ledger_id
    /// Returns error string if ledger is not found
    pub(crate) fn resolve_to_ledger_id(&self, identifier: &str) -> Result<String, String> {
        // First try direct lookup by ledger_id
        if let Some((lid, _)) = self.get_ledger_by_ledger_id(identifier) {
            return Ok(lid);
        }
        // Fall back to reserves_key lookup
        if let Some((lid, _)) = self.get_ledger_by_reserves_key(identifier) {
            return Ok(lid);
        }
        Err(format!(
            "Ledger not found: {}",
            &identifier[..16.min(identifier.len())]
        ))
    }

    /// Check if a ledger exists by ledger_id (no clone).
    /// Resolve a possibly-truncated ledger ID to the full 64-char ID.
    /// Returns the input unchanged if already full-length or not found.
    pub(crate) fn resolve_ledger_id(&self, ledger_id: &str) -> String {
        if ledger_id.len() >= 64 {
            return ledger_id.to_string();
        }
        let ledgers = self.handler.ledgers.lock().unwrap();
        ledgers
            .keys()
            .find(|k| k.starts_with(ledger_id))
            .cloned()
            .unwrap_or_else(|| ledger_id.to_string())
    }

    pub(crate) fn has_ledger(&self, ledger_id: &str) -> bool {
        let ledgers = self.handler.ledgers.lock().unwrap();
        if ledgers.contains_key(ledger_id) {
            return true;
        }
        // Prefix match for truncated IDs (16-char tags from Nostr events)
        if ledger_id.len() < 64 {
            return ledgers.keys().any(|k| k.starts_with(ledger_id));
        }
        false
    }

    /// Check if a ledger exists by reserves_key (no clone).
    pub(crate) fn has_ledger_by_reserves_key(&self, reserves_key: &str) -> bool {
        let ledgers = self.handler.ledgers.lock().unwrap();
        ledgers
            .values()
            .any(|arc| arc.read().unwrap().reserves_key() == reserves_key)
    }

    /// Check if we are the operator of the given ledger.
    ///
    /// Returns true when either:
    /// - The ledger's original operator_key matches our node_id, OR
    /// - A DisputeAcquire operation transferred custody to our node_id.
    ///
    /// Results are cached by (ledger_id, tip scanned up to): see [`operator_of_cached`].
    /// Not on a one-vault ledger, whose seat changes hands.
    pub(crate) fn is_operator_of_ledger(&self, ledger_id: &str) -> bool {
        // Single lock: resolve canonical_id + get Arc clone
        let (canonical_id, arc) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            if let Some(arc) = ledgers.get(ledger_id) {
                (ledger_id.to_string(), arc.clone())
            } else if ledger_id.len() < 64 {
                // Prefix match for truncated IDs
                match ledgers.iter().find(|(k, _)| k.starts_with(ledger_id)) {
                    Some((lid, arc)) => (lid.clone(), arc.clone()),
                    None => return false,
                }
            } else {
                // Try reserves_key lookup
                match ledgers
                    .iter()
                    .find(|(_, a)| a.read().unwrap().reserves_key() == ledger_id)
                {
                    Some((lid, arc)) => (lid.clone(), arc.clone()),
                    None => return false,
                }
            }
        };

        // DEP-23 §5, §8: a one-vault ledger's operator is whoever its vault's records leave in
        // the seat. An operator is removed and a seated key passed over, so no answer is kept:
        // it is read off the state, and a seat we gave up (`give_up_seat`) is ours no more
        // though no record has taken it yet.
        {
            let l = arc.read().unwrap();
            if l.state.is_one_vault() {
                use deposits_core::acceptance::same_party;
                let ours = |k: &bitcoin::secp256k1::PublicKey| same_party(k, &self.node_id);
                let gave_up = l.state.seated.as_ref().is_some_and(|s| ours(&s.key))
                    && l.role != deposits_core::ledger::LedgerRole::Operator;
                return l.state.seated_operator().is_some_and(|o| ours(&o)) && !gave_up;
            }
        }

        let cached = self
            .operator_of_cache
            .lock()
            .unwrap()
            .get(&canonical_id)
            .copied();
        if let Some((true, _)) = cached {
            return true; // Permanent: we are the operator
        }
        let entry = {
            let ledger = arc.read().unwrap();
            operator_of_cached(cached, &ledger, &self.node_id)
        };
        if cached != Some(entry) {
            self.operator_of_cache
                .lock()
                .unwrap()
                .insert(canonical_id, entry);
        }
        entry.0
    }

    // ========================================================================
    // Per-ledger wallet management (phase 1c).
    // ========================================================================

    /// Return the per-ledger wallet for `ledger_id`, creating one at the
    /// next available BIP-32 account if it doesn't exist yet.
    ///
    /// Idempotent: a second call with the same `ledger_id` returns the
    /// existing wallet at the original account, without consuming an
    /// account index.
    /// Snapshot the staged quorum membership + ledger hash for a ledger, in
    /// the same (`next_quorum_members` first, else active) order
    /// `rotate_reserves_to_quorum` uses to build the activation tx. Used by
    /// the `recovery adopt-vault` path to re-derive a lost taproot record.
    pub fn quorum_snapshot(&self, ledger_id: &str) -> Result<(Vec<PublicKey>, [u8; 32]), Error> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        let l = ledgers
            .get(ledger_id)
            .ok_or_else(|| Error::Protocol(format!("Ledger not found: {}", ledger_id)))?
            .read()
            .unwrap();
        let source = if !l.state.next_quorum_members.is_empty() {
            &l.state.next_quorum_members
        } else {
            &l.state.quorum_members
        };
        let members: Vec<PublicKey> = source.iter().map(|m| m.pubkey).collect();
        Ok((members, l.hash()))
    }

    pub fn ensure_ledger_wallet(
        &self,
        ledger_id: &str,
    ) -> Result<Arc<crate::ledger_wallet::LedgerWallet>, Error> {
        if let Some(w) = self.ledger_wallets.read().unwrap().get(ledger_id).cloned() {
            return Ok(w);
        }
        let mut wallets = self.ledger_wallets.write().unwrap();
        // Re-check after lock upgrade in case another thread raced to create.
        if let Some(w) = wallets.get(ledger_id).cloned() {
            return Ok(w);
        }
        // Disk-side reconciliation: a sibling process (e.g. the CLI
        // `ledger address` invoked between `ledger open` and the next
        // daemon op) may have already created the ledger wallet on
        // disk. Detect that and `load` instead of refusing on the
        // "already exists" check.
        let existing_dir =
            crate::ledger_wallet::LedgerWallet::ledger_dir(&self.data_dir, ledger_id);
        let lw = if existing_dir.join("account_index.txt").exists() {
            crate::ledger_wallet::LedgerWallet::load(
                &*self.handler.signer,
                self.wallet.network(),
                ledger_id,
                &self.data_dir,
                self.electrum_url.clone(),
            )?
        } else {
            let mut next = self.next_ledger_account.lock().unwrap();
            let account = *next;
            let lw = crate::ledger_wallet::LedgerWallet::create(
                &*self.handler.signer,
                self.wallet.network(),
                account,
                ledger_id,
                &self.data_dir,
                self.electrum_url.clone(),
            )?;
            *next = next.checked_add(1).ok_or_else(|| {
                Error::Wallet("BIP-32 ledger-wallet account counter overflowed u32".into())
            })?;
            tracing::info!(
                "Created ledger wallet for {} at BIP-32 account {}",
                &ledger_id[..16.min(ledger_id.len())],
                account,
            );
            lw
        };
        let arc = Arc::new(lw);
        wallets.insert(ledger_id.to_string(), Arc::clone(&arc));
        // The on-disk counter may have advanced past `next_ledger_account`
        // if a sibling process bumped it; re-sync so the daemon doesn't
        // hand out a duplicate account on its next create.
        let on_disk_acct = arc.account_index();
        let mut next = self.next_ledger_account.lock().unwrap();
        if *next <= on_disk_acct {
            *next = on_disk_acct + 1;
        }
        Ok(arc)
    }

    /// Look up an existing per-ledger wallet without creating one.
    pub fn ledger_wallet(
        &self,
        ledger_id: &str,
    ) -> Option<Arc<crate::ledger_wallet::LedgerWallet>> {
        self.ledger_wallets.read().unwrap().get(ledger_id).cloned()
    }
}

/// Poll the chain until the given outpoint has at least `required` confirmations,
/// or `timeout` elapses (whichever first). Used by first-QuorumBegin flow where
/// the operator has just broadcast the rotation tx and must wait before
/// requesting cosigs — staged members refuse to cosign an under-confirmed UTXO.
async fn wait_for_outpoint_confs(
    wallet: &crate::wallet::Wallet,
    txid: bitcoin::Txid,
    vout: u32,
    required: u32,
    timeout: std::time::Duration,
) -> Result<u32, Error> {
    let start = std::time::Instant::now();
    let poll_interval = std::time::Duration::from_secs(3);
    loop {
        match wallet.get_outpoint_value_and_confs(txid, vout) {
            Ok(Some((_, confs))) if confs >= required => {
                tracing::debug!(
                    "Outpoint {}:{} reached {} confirmations (required {})",
                    txid,
                    vout,
                    confs,
                    required
                );
                return Ok(confs);
            }
            Ok(Some((_, confs))) => {
                tracing::debug!(
                    "Outpoint {}:{} has {} of {} required confirmations, waiting…",
                    txid,
                    vout,
                    confs,
                    required
                );
            }
            Ok(None) => {
                tracing::debug!(
                    "Outpoint {}:{} not yet visible on-chain, waiting…",
                    txid,
                    vout
                );
            }
            Err(e) => {
                // Transient Esplora errors shouldn't abort the whole rotation;
                // log and keep polling until the deadline.
                tracing::warn!(
                    "Outpoint {}:{} lookup error (will retry): {}",
                    txid,
                    vout,
                    e
                );
            }
        }
        if start.elapsed() > timeout {
            return Err(Error::Protocol(format!(
                "Timed out waiting for {}:{} to reach {} confirmations",
                txid, vout, required
            )));
        }
        tokio::time::sleep(poll_interval).await;
    }
}

/// One `is_operator_of_ledger` answer from its cache entry `cached` (result, the tip of
/// `ledger`'s history it was scanned up to): whether `node_id` operates `ledger`, by its
/// operator key or a `DisputeAcquire` naming it custodian, and the entry to cache.
///
/// A `true` is permanent. A `false` is re-checked only past the tip it was scanned to, and only
/// when the tip moved; when that tip is no longer in the history (trimmed from the front by
/// `cap_history`, or the tail replaced) the history is scanned whole. Keyed on the tip and not on
/// the history LENGTH: a trim followed by as many appends keeps the length and changes the
/// contents, and a length key answered `false` without ever reading the appended updates.
pub(crate) fn operator_of_cached(
    cached: Option<(bool, Option<super::main_loop::ScanMark>)>,
    ledger: &deposits_core::Ledger,
    node_id: &bitcoin::secp256k1::PublicKey,
) -> (bool, Option<super::main_loop::ScanMark>) {
    use super::main_loop::ScanMark;
    use deposits_core::TlvDecode;
    let tip = ScanMark::tip(&ledger.history);
    let mark = match cached {
        Some((true, m)) => return (true, m),
        Some((false, m)) if m == tip => return (false, m),
        Some((false, m)) => m,
        None => None,
    };
    let from = ScanMark::resume(mark, &ledger.history);
    let result = deposits_core::acceptance::same_party(&ledger.operator_key(), node_id)
        || ledger.history[from..].iter().rev().any(|u| {
            u.message_type == 55
                && matches!(
                    deposits_core::messages::LedgerOperation::tlv_decode(&u.message),
                    Ok(deposits_core::messages::LedgerOperation::DisputeAcquire { new_custodian, .. })
                        if deposits_core::acceptance::same_party(&new_custodian, node_id)
                )
        });
    (result, tip)
}
