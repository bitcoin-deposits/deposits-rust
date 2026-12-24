use super::*;

/// What the backward-`until` reimport pagination loop should do after a page.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReimportPage {
    /// Fetch another page with `until` lowered to this timestamp.
    Continue { until_ts: u64 },
    /// Stop — the whole chain has been walked (or a safety cap tripped).
    Stop,
}

/// Pure loop-control for paging a newest-first, cap-limited relay backwards.
///
/// `fresh` is the count of NEW (deduped) events in the page just fetched;
/// `page_min_ts` the oldest `created_at` in it. We keep going as long as pages
/// bring new events, terminating only on a short run of empty pages or the
/// page cap.
///
/// Crucially it NEVER stops based on page *size*. The relay caps each query
/// well below our requested limit (~500 vs 5000), so the old
/// `page_count < RELAY_FETCH_MIN_PAGE` (1000) exit fired on the very first page
/// and, combined with a forward-`since` cursor that only re-fetched the newest
/// page, left any member more than one page behind permanently stranded — the
/// root of the joined-ledger wedge. Terminating on a stall instead is robust to
/// whatever the relay's real cap turns out to be.
/// Where a scan of a ledger's in-memory history stopped: the update that was its tip, by
/// sequence number and chain hash.
///
/// A history's LENGTH does not say whether it changed: `cap_history` / compaction drops updates
/// from the FRONT, so a trim followed by as many appends leaves the length where it was and the
/// contents different (a cache keyed on the length then answers from updates it never saw). The
/// tip does say: an append, a trim-and-append and a replaced tail all move it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScanMark {
    pub seq: u64,
    pub chain_hash: [u8; 32],
}

impl ScanMark {
    /// The mark of `history`'s tip; `None` for an empty history.
    pub(crate) fn tip(history: &[deposits_core::SignedLedgerUpdate]) -> Option<ScanMark> {
        history.last().map(|u| ScanMark {
            seq: u.sequence_number,
            chain_hash: u.chain_hash(),
        })
    }

    /// The index in `history` of the first update a scan that stopped at `mark` has not seen:
    /// just past the marked update when it is still there, unchanged. Otherwise 0 (scan it
    /// whole): no mark, the mark trimmed away (everything held is newer than it), or the marked
    /// sequence gone or holding a different update (the tail was rolled back or replaced).
    pub(crate) fn resume(
        mark: Option<ScanMark>,
        history: &[deposits_core::SignedLedgerUpdate],
    ) -> usize {
        let Some(mark) = mark else { return 0 };
        let Some(front) = history.first() else { return 0 };
        // A history is consecutive by sequence, so the mark's slot is one subtraction away; the
        // search from the tip is only for a history that is not (then the mark is usually near
        // the end).
        let slot = mark
            .seq
            .checked_sub(front.sequence_number)
            .and_then(|d| usize::try_from(d).ok())
            .filter(|&i| history.get(i).is_some_and(|u| u.sequence_number == mark.seq))
            .or_else(|| history.iter().rposition(|u| u.sequence_number == mark.seq));
        match slot {
            Some(i) if history[i].chain_hash() == mark.chain_hash => i + 1,
            _ => 0,
        }
    }
}

/// The joined-ledger cache (`Node::get_joined_ledger_ids`): the ledger ids named by a
/// QuorumJoin in a ledger we operate, the tip of each of ours it scanned up to, and how many
/// ledgers were tracked then.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct JoinedCache {
    pub joined: Option<Vec<String>>,
    pub versions: std::collections::HashMap<String, Option<ScanMark>>,
    pub total: Option<usize>,
}

impl JoinedCache {
    /// Whether the cache still answers: filled, the tracked-ledger count is unchanged, and every
    /// ledger we operate (`ours`: id and the mark of its tip) is one it scanned, up to that same
    /// tip. The count compared is the TOTAL, not the number of our ledgers: comparing the
    /// two made the cache miss on every call of a node that tracks any ledger it does not
    /// operate (signet ref4: every call rescanned, 4-10 ms, up to 878 ms under lock contention).
    /// The tip, not the history length: a trimmed history can keep its length and change.
    pub(crate) fn fresh(
        &self,
        ledger_count: usize,
        ours: impl IntoIterator<Item = (String, Option<ScanMark>)>,
    ) -> bool {
        self.joined.is_some()
            && self.total == Some(ledger_count)
            && ours
                .into_iter()
                .all(|(id, mark)| self.versions.get(&id) == Some(&mark))
    }

    /// The cache a rescan fills: the cached ids (a rescan only adds), no versions yet.
    pub(crate) fn begin_rescan(&self, ledger_count: usize) -> JoinedCache {
        JoinedCache {
            joined: Some(self.joined.clone().unwrap_or_default()),
            versions: std::collections::HashMap::new(),
            total: Some(ledger_count),
        }
    }

    /// Scan our ledger `id`'s `history` past the tip `prev` scanned it to ([`ScanMark::resume`]:
    /// whole when that tip is gone), adding each QuorumJoin's ledger id; returns how many
    /// entries were scanned.
    pub(crate) fn scan(
        &mut self,
        prev: &JoinedCache,
        id: &str,
        history: &[deposits_core::SignedLedgerUpdate],
    ) -> usize {
        let from = ScanMark::resume(prev.versions.get(id).copied().flatten(), history);
        self.versions.insert(id.to_string(), ScanMark::tip(history));
        let joined = self.joined.get_or_insert_with(Vec::new);
        for update in &history[from..] {
            if update.message_type != deposits_core::messages::consts::QUORUM_JOIN {
                continue;
            }
            if let Ok(LedgerOperation::QuorumJoin { ledger_id, .. }) =
                LedgerOperation::tlv_decode(&update.message)
            {
                if !joined.contains(&ledger_id) {
                    joined.push(ledger_id);
                }
            }
        }
        history.len() - from
    }
}

/// What [`Node::fetch_ledger_updates_window`] read.
pub(crate) struct UpdatesWindow {
    pub updates: Vec<deposits_core::types::SignedLedgerUpdate>,
    pub newest_ts: Option<u64>,
    /// Every page read was finished (EOSE); false when the walk stopped at one that was not.
    pub whole: bool,
}

pub(crate) fn plan_reimport_page(
    fresh: usize,
    page_min_ts: Option<u64>,
    pages: u32,
    max_pages: u32,
    stalls: &mut u32,
) -> ReimportPage {
    if fresh == 0 {
        *stalls += 1;
        if *stalls > 3 {
            return ReimportPage::Stop;
        }
    } else {
        *stalls = 0;
    }
    if pages >= max_pages {
        return ReimportPage::Stop;
    }
    // `until` is inclusive, so keep the oldest timestamp and let dedup drop the
    // boundary events we've already ingested — unless the page brought nothing
    // new: then it lay entirely in seconds already walked and the same `until`
    // returns the same page. A second holding a full page of updates (a heal
    // pass) ended every walk there; step past it (see deposits-nostr
    // `plan_paged_fetch`).
    match page_min_ts {
        Some(ts) if fresh == 0 => ReimportPage::Continue {
            until_ts: ts.saturating_sub(1),
        },
        Some(ts) => ReimportPage::Continue { until_ts: ts },
        None => ReimportPage::Stop,
    }
}

/// Whether a backward reimport walk has reached our tip: it holds the
/// operator's update AT `local_next_seq`, the one that chains onto what we
/// hold. Any lower sequence is not enough: a heal pass republishes old
/// updates with a fresh `created_at`, and a member's fork branch shares the
/// ledger's tag at the fork's sequences. On the devnet ref3's replica of
/// ledger C (next seq 67860) met a heal pass's 7,067 republished updates
/// (seqs 17862-24928, all stamped the second between 67867 and 67868); the
/// walk stopped on them one page short of 67860-67867, so every reimport
/// began at 67868, broke the chain there and applied nothing.
pub(crate) fn reimport_reached_tip(
    fetched: &[deposits_core::SignedLedgerUpdate],
    local_next_seq: u64,
    operator: &bitcoin::secp256k1::PublicKey,
) -> bool {
    local_next_seq > 0
        && fetched
            .iter()
            .any(|u| u.sequence_number == local_next_seq && deposits_core::acceptance::same_party(&u.operator_id, operator))
}

/// The `DisputeAcquire`s a backward reimport walk holds with the whole branch they stand on: each
/// names a custodian other than `operator`, and every update below it is its author's own, down to
/// one we hold (`held(sequence)`). With each, that sequence. Anyone can sign such a branch: what it
/// says is judged by [`crate::Node::walk_reached_winner`].
///
/// The update it forks off may be held as another variant: the same operator's signature over the
/// same `cosign_data` (every field but the signatures, its previous hash included) with other
/// cosignatures. The branch then counts once the variant it names is here too, which is what the
/// rebuild connects it by, and judges. (Not the operator's digest: that covers the cosignatures.)
pub(crate) fn whole_branches<'h>(
    fetched: &[deposits_core::SignedLedgerUpdate],
    operator: &bitcoin::secp256k1::PublicKey,
    held: impl Fn(u64) -> Option<&'h deposits_core::SignedLedgerUpdate>,
) -> Vec<(super::acquire_binding::NamedClaim, u64)> {
    let acquires: Vec<_> = fetched
        .iter()
        .filter_map(|u| {
            let (txid, custodian) = super::acquire_binding::acquire_of(u)?;
            let author = u.operator_id;
            (!deposits_core::acceptance::same_party(&custodian, operator)).then_some((
                u,
                super::acquire_binding::NamedClaim {
                    txid,
                    author,
                    custodian,
                },
            ))
        })
        .collect();
    if acquires.is_empty() {
        return Vec::new();
    }
    let by_hash: std::collections::HashMap<[u8; 32], &deposits_core::SignedLedgerUpdate> =
        fetched.iter().map(|u| (u.chain_hash(), u)).collect();
    // A copy with a key's parity byte flipped verifies and has the same chain hash.
    let x = |k: &bitcoin::secp256k1::PublicKey| k.x_only_public_key().0;
    acquires
        .into_iter()
        .filter_map(|(acquire, claim)| {
            let mut u = acquire;
            loop {
                let below = u.sequence_number.checked_sub(1)?;
                let ours = held(below);
                if ours.is_some_and(|o| o.chain_hash() == u.previous_hash) {
                    return Some((claim, below));
                }
                let p = by_hash
                    .get(&u.previous_hash)
                    .filter(|p| p.sequence_number == below)?;
                if ours.is_some_and(|o| {
                    x(&o.operator_id) == x(&p.operator_id) && o.cosign_data() == p.cosign_data()
                }) {
                    return Some((claim, below));
                }
                if x(&p.operator_id) != x(&claim.author) {
                    return None;
                }
                u = p;
            }
        })
        .collect()
}

/// The fetched `DisputeAcquire`s that name a custodian other than `operator`, each with the
/// vault it is judged against (the latest `QuorumBegin` before it in the fetch, else
/// `fallback`, our local view's), filtered by `keep`.
pub(crate) fn foreign_acquire_claims(
    fetched: &[deposits_core::SignedLedgerUpdate],
    operator: &bitcoin::secp256k1::PublicKey,
    fallback: Option<super::acquire_binding::Vault>,
    keep: impl Fn(
        Option<&super::acquire_binding::Vault>,
        &super::acquire_binding::NamedClaim,
    ) -> bool,
) -> Vec<(
    Option<super::acquire_binding::Vault>,
    super::acquire_binding::NamedClaim,
)> {
    let mut out: Vec<_> =
        super::acquire_binding::acquires_in(fetched, usize::MAX, fallback)
            .into_iter()
            .filter(|a| !deposits_core::acceptance::same_party(&a.claim.custodian, operator) && keep(a.vault.as_ref(), &a.claim))
            .map(|a| (a.vault, a.claim))
            .collect();
    out.sort_unstable_by_key(|(v, c)| format!("{v:?} {c:?}"));
    out.dedup();
    out
}

/// Whether the fetch carries a `DisputeAcquire` that moves custody away from `operator`:
/// any such acquire before strict-lottery-v8, and under it only one that binds: its claim
/// confirmed AND spending its dispute's lottery outpoint (DEP-06 §Phase 4,
/// `acquire_binding`). Every acquire sits on a dispute fork, so "on a fork branch" alone says
/// nothing; one that does not bind is a branch that has not won.
pub(crate) fn acquire_moves_custody_away(
    fetched: &[deposits_core::SignedLedgerUpdate],
    operator: &bitcoin::secp256k1::PublicKey,
    fallback: Option<super::acquire_binding::Vault>,
    on_confirm: bool,
    binds: impl Fn(&[bitcoin::OutPoint], &super::acquire_binding::NamedClaim) -> bool,
) -> bool {
    // An acquire after its author's own yield (DEP-06 "A claim after the claimant's own yield")
    // moves custody only by the binding judgment with its round bound, under every ruleset.
    super::acquire_binding::acquires_in(fetched, usize::MAX, fallback)
        .iter()
        .filter(|a| !deposits_core::acceptance::same_party(&a.claim.custodian, operator))
        .any(|a| {
            if a.min_round > 0 {
                a.vault.as_ref().is_some_and(|v| {
                    binds(v, &a.claim)
                        && super::acquire_binding::binds_round(v, &a.claim)
                            .is_some_and(|r| r >= a.min_round)
                })
            } else {
                !on_confirm || a.vault.as_ref().is_some_and(|v| binds(v, &a.claim))
            }
        })
}

impl Node {
    /// The worker a request about `ledger_id` goes to: its own for a ledger we hold or follow (one
    /// we cosign may be known by our QuorumJoin alone), and one for all the rest. A request addressed
    /// to us (`#p`) may name any ledger at all, and a worker for each name would be a task, kept for
    /// good, for each request a stranger makes up.
    pub(crate) fn worker_key(&self, ledger_id: &str) -> String {
        if self.nostr.is_interested_in(ledger_id)
            || self.handler.ledgers.lock().unwrap().contains_key(ledger_id)
        {
            ledger_id.to_string()
        } else {
            "none of ours".to_string()
        }
    }

    /// Start listening for messages
    pub async fn start(&self) -> Result<(), Error> {
        self.nostr.start_listening().await?;

        // Ledgers whose JSONL skips sequences were replayed into wrong state:
        // fill the holes from the relay and rebuild them before the run loop
        // applies anything to them.
        self.repair_damaged_ledgers().await;

        // A dispute fork whose own updates never reached the relay (lost
        // before a restart, or by a binary that dropped them) is invisible
        // to the other disputants: queue our live forks for publication.
        self.queue_live_forks_for_publication();

        // Auto-subscribe to ledger requests/disputes for all our ledgers
        // Collect all ledger IDs we care about (owned + joined)
        let mut ledger_ids: Vec<String> = Vec::new();

        let ledgers = self.handler.ledgers.lock().unwrap().clone();
        for ledger_arc in ledgers.values() {
            let ledger = ledger_arc.read().unwrap();
            if self.is_me(&ledger.operator_key()) {
                ledger_ids.push(ledger.ledger_id_hex());
            }
        }

        // Add joined ledgers
        let joined_ids = self.get_joined_ledger_ids();
        ledger_ids.extend(joined_ids.clone());

        // Seed ALL locally-loaded ledgers (owned + joined) into stale_joined_ledgers
        // so the background gap-fill loop catches up from the relay after restart.
        // This recovers any updates that were deferred (mark_ledger_dirty) but not
        // flushed before the previous shutdown. Safe because reimport_joined_ledger()
        // already checks if fetched data is newer than local tip.
        {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let mut stale = self.stale_joined_ledgers.lock().unwrap();
            for lid in ledgers.keys() {
                stale.insert(lid.clone());
            }
            if !stale.is_empty() {
                tracing::info!("Seeded {} ledgers for background catch-up", stale.len());
            }
        }

        // Set up per-ledger filters for polling and interested ledger set
        if !ledger_ids.is_empty() {
            self.nostr
                .set_interested_ledgers(ledger_ids.iter().cloned());
            self.nostr.set_request_ledger_filter(ledger_ids.clone());
        }

        // Global subscription was already set up in new(), but ensure it's active
        if let Err(e) = self.nostr.subscribe_global().await {
            tracing::warn!("Failed to subscribe globally: {}", e);
        }

        tracing::info!(
            "Node started, listening for messages — deposits-node {} (sha {}, built {})",
            env!("CARGO_PKG_VERSION"),
            env!("GIT_SHA"),
            env!("BUILD_TIMESTAMP")
        );
        Ok(())
    }

    /// Register interest in a specific ledger for event routing.
    /// Call this after opening a new ledger to start watching it.
    /// Global subscription handles all kinds; this just adds to the interest set.
    pub async fn subscribe_to_ledger(&self, ledger_id: &str) -> Result<(), Error> {
        self.nostr.add_interested_ledger(ledger_id.to_string());
        Ok(())
    }

    /// Get ledger IDs of ledgers we've joined as a quorum member.
    ///
    /// Uses an incremental scan: on the first call, scans all history. On subsequent
    /// calls, only scans new entries since the last scan. This avoids the O(full_history)
    /// scan that was triggered every 2s reload when history grows during sustained load.
    pub(crate) fn get_joined_ledger_ids(&self) -> Vec<String> {
        // IMPORTANT: Clone cache data BEFORE acquiring handler.ledgers to avoid
        // ABBA deadlock: never hold a joined-cache lock while waiting for
        // handler.ledgers (another task holds handler.ledgers and then takes
        // the cache locks to store its result).
        let prev = JoinedCache {
            joined: self.joined_ledger_cache.lock().unwrap().clone(),
            versions: self.joined_ledger_cache_versions.lock().unwrap().clone(),
            total: *self.joined_ledger_cache_total.lock().unwrap(),
        };
        let t0 = std::time::Instant::now();
        let (joined, next, scanned_new) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            // One ledger lock at a time, as before: holding every read guard at once could
            // deadlock against a writer that takes two ledgers' locks.
            let ours: Vec<(String, Option<ScanMark>)> = ledgers
                .iter()
                .filter_map(|(lid, arc)| {
                    let l = arc.read().unwrap();
                    (self.is_me(&l.operator_key()))
                        .then(|| (lid.clone(), ScanMark::tip(&l.history)))
                })
                .collect();
            if prev.fresh(ledgers.len(), ours) {
                return prev.joined.unwrap_or_default();
            }
            let mut next = prev.begin_rescan(ledgers.len());
            let mut scanned_new = 0usize;
            for (lid, arc) in ledgers.iter() {
                let l = arc.read().unwrap();
                if self.is_me(&l.operator_key()) {
                    scanned_new += next.scan(&prev, lid, &l.history);
                }
            }
            (next.joined.clone().unwrap_or_default(), next, scanned_new)
        };
        let elapsed = t0.elapsed();
        if elapsed.as_millis() > 1 || scanned_new > 100 {
            tracing::info!(
                "[PROFILE] get_joined_ledger_ids: scanned {} new entries ({} ledgers) in {:?}",
                scanned_new,
                next.versions.len(),
                elapsed
            );
        }

        *self.joined_ledger_cache.lock().unwrap() = next.joined;
        *self.joined_ledger_cache_versions.lock().unwrap() = next.versions;
        *self.joined_ledger_cache_total.lock().unwrap() = next.total;
        joined
    }

    /// Whether `ledger_id` is a ledger we joined (a QuorumJoin in a ledger we operate): the
    /// answer of `get_joined_ledger_ids().contains(ledger_id)`. The cached list only ever grows
    /// between invalidations (a rescan starts from it), so a hit in it is the answer without
    /// the freshness check; only a miss rescans.
    pub(crate) fn is_joined_ledger(&self, ledger_id: &str) -> bool {
        if self
            .joined_ledger_cache
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|c| c.iter().any(|j| j == ledger_id))
        {
            return true;
        }
        self.get_joined_ledger_ids().iter().any(|j| j == ledger_id)
    }

    /// Force-invalidate the joined ledger cache.
    /// Only needed when ledger data changes externally (e.g., discover_new_ledgers).
    pub(crate) fn invalidate_joined_ledger_cache(&self) {
        let mut cache = self.joined_ledger_cache.lock().unwrap();
        *cache = None;
        self.joined_ledger_cache_versions.lock().unwrap().clear();
        *self.joined_ledger_cache_total.lock().unwrap() = None;
        // Also invalidate cosign member cache since QuorumJoin mappings may have changed
        self.cosign_member_cache.lock().unwrap().clear();
    }

    /// Ledger ids (64 hex, one a line, `#` comments) the operator has retired, from
    /// `<data_dir>/retired_ledgers.txt`: joined ledgers we no longer fetch. Read each time, so
    /// the file can be changed under a running node; absent, nothing is retired.
    pub(crate) fn retired_ledgers(&self) -> std::collections::HashSet<String> {
        std::fs::read_to_string(self.data_dir.join("retired_ledgers.txt"))
            .map(|s| {
                s.lines()
                    .map(|l| l.split('#').next().unwrap_or("").trim().to_lowercase())
                    .filter(|l| l.len() == 64)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Auto-import joined ledgers from Nostr so we can validate their updates.
    /// Called from the reload cycle when we discover joined ledger IDs not in our local map.
    pub(crate) async fn auto_import_joined_ledgers(&self, joined_ids: &[String]) {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use deposits_core::messages::LedgerOperation;
        use deposits_core::validation::LedgerExport;
        use deposits_core::TlvDecode;

        use nostr_sdk::{Filter, Kind};

        for ledger_id in joined_ids {
            // Skip if already in local map
            {
                let ledgers = self.handler.ledgers.lock().unwrap();
                if ledgers.contains_key(ledger_id) {
                    // Mark as imported so we don't check again
                    self.imported_joined_ledgers
                        .lock()
                        .unwrap()
                        .insert(ledger_id.clone());
                    continue;
                }
            }

            // Skip if already attempted import
            {
                let imported = self.imported_joined_ledgers.lock().unwrap();
                if imported.contains(ledger_id) {
                    continue;
                }
            }

            // Retired by the operator (`retired_ledgers.txt`): a ledger moved aside is not
            // fetched again, or we would hold it afresh as a member and dispute its expiry.
            if self.retired_ledgers().contains(ledger_id) {
                continue;
            }

            tracing::info!(
                "Auto-importing joined ledger {}...",
                &ledger_id[..16.min(ledger_id.len())]
            );

            // Fetch ledger updates from Nostr
            let filter = Filter::new()
                .kind(Kind::Custom(crate::nostr::KIND_LEDGER_UPDATE))
                .custom_tag(
                    crate::nostr::TAG_LEDGER_ID,
                    [crate::nostr::ledger_tag(ledger_id.as_str())],
                );

            let events = match crate::nostr::fetch_eose(
                self.nostr.fetch_client(),
                vec![filter],
                std::time::Duration::from_secs(60),
            )
            .await
            {
                Ok(events) => events,
                Err(e) => {
                    tracing::warn!(
                        "Failed to fetch ledger {} from Nostr: {}",
                        &ledger_id[..16],
                        e
                    );
                    // Mark as attempted so we don't retry every cycle
                    self.imported_joined_ledgers
                        .lock()
                        .unwrap()
                        .insert(ledger_id.clone());
                    continue;
                }
            };

            if events.is_empty() {
                tracing::debug!("No updates found on Nostr for ledger {}", &ledger_id[..16]);
                // Don't mark as imported — operator may not have exported yet
                continue;
            }

            // Decode events into SignedLedgerUpdate
            let mut updates: Vec<deposits_core::SignedLedgerUpdate> = Vec::new();
            for event in events.iter() {
                if let Ok(tlv_bytes) = BASE64.decode(&event.content) {
                    if let Ok(update) = deposits_core::SignedLedgerUpdate::decode_authentic(&tlv_bytes) {
                        if !crate::nostr::update_is_of(&update, ledger_id) {
                            continue;
                        }
                        updates.push(update);
                    }
                }
            }

            if updates.is_empty() {
                tracing::debug!("No valid updates decoded for ledger {}", &ledger_id[..16]);
                continue;
            }

            // Sort by sequence, dedup exact copies
            updates.sort_by_key(|u| {
                let key = (u.sequence_number, u.operator_id.serialize(), u.content_hash);
                (key, u.operator_signature)
            });
            updates.dedup_by(|a, b| {
                a.sequence_number == b.sequence_number
                    && a.operator_id == b.operator_id
                    && a.content_hash == b.content_hash
                    // the operator's signature is in the chain hash: another is another link
                    && a.operator_signature == b.operator_signature
            });

            // What a relay sent: a parity copy is the update it copies, under the key the ledger's
            // records name (`one_per_update`). Read as it came, a relay that holds a ledger's
            // updates only as copies gave no chain signed by the opener's 33 bytes: "No valid chain
            // found", and the ledger was marked tried and never imported.
            let updates = deposits_core::acceptance::one_per_update(updates);

            // Find LedgerOpen to get metadata
            let ledger_open = ledger_open_of(&updates, ledger_id);

            let Some((operator_id, reserves_id, genesis_block)) = ledger_open else {
                // The operator may not have published its LedgerOpen to this
                // relay yet (Phase 2 vs Phase 3 ordering races, slow relay
                // replication, etc.). Treat this as transient — same posture
                // as `events.is_empty()` above. Marking the ledger imported
                // here would give up forever even after the LedgerOpen later
                // arrives, leaving the member unable to fork the ledger when
                // a dispute fires.
                tracing::debug!(
                    "No LedgerOpen yet for ledger {}, will retry",
                    &ledger_id[..16]
                );
                continue;
            };

            // Build the best chain: the same walk as `reimport_joined_ledger`'s slow path
            // (prefer the branch carrying a DisputeAcquire, then the deeper; operator
            // continuity; genesis by the LedgerOpen's operator), over the updates whose operator
            // signature verifies. This was a copy of that walk with neither check, so a deeper
            // forged or stranger-signed branch was imported on first join.
            let (updates, dropped) = drop_unverified_off(updates).await;
            if dropped > 0 {
                tracing::warn!(
                    "auto_import_joined_ledgers {}...: dropped {} update(s) whose operator \
                     signature does not verify",
                    &ledger_id[..16],
                    dropped,
                );
            }
            let unbound = super::acquire_binding::unbound_acquires_on(
                self.wallet.chain_backend().as_ref(),
                &updates,
                &Default::default(),
            );
            let filtered = valid_chain_from_genesis(
                &updates,
                unbound,
                operator_id,
                &reserves_id,
                genesis_block,
            );

            if filtered.is_empty() {
                tracing::warn!("No valid chain found for ledger {}", &ledger_id[..16]);
                self.imported_joined_ledgers
                    .lock()
                    .unwrap()
                    .insert(ledger_id.clone());
                continue;
            }

            // Parse ledger_id bytes
            let ledger_id_bytes: [u8; 32] = match hex::decode(ledger_id) {
                Ok(bytes) if bytes.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    arr
                }
                _ => {
                    tracing::warn!("Invalid ledger_id hex: {}", &ledger_id[..16]);
                    self.imported_joined_ledgers
                        .lock()
                        .unwrap()
                        .insert(ledger_id.clone());
                    continue;
                }
            };

            let block_height = self.wallet.get_block_height().unwrap_or(0);

            let export = LedgerExport::new(
                ledger_id_bytes,
                genesis_block,
                operator_id,
                reserves_id,
                filtered.clone(),
                block_height,
            );

            match self.handler.import_ledger(export) {
                Ok((_report, _ledger_arc)) => {
                    tracing::info!(
                        "Auto-imported joined ledger {} ({} updates)",
                        &ledger_id[..16],
                        filtered.len()
                    );
                    // Lazy-spawn an actor for this newly-imported
                    // ledger so its inbound stream gets routed through
                    // the actor's single-writer apply path.
                    self.ensure_actor_for(ledger_id);
                }
                Err(e) => {
                    tracing::warn!("Failed to import ledger {}: {}", &ledger_id[..16], e);
                }
            }

            self.imported_joined_ledgers
                .lock()
                .unwrap()
                .insert(ledger_id.clone());
        }
    }

    /// Fetch every kind:9100 event tagged with `ledger_id` from the
    /// relay pool and decode the inner TLV SignedLedgerUpdates,
    /// paginating until exhaustion. Bounded by
    /// `RELAY_FETCH_MAX_PAGES` × `RELAY_FETCH_PAGE_LIMIT`.
    ///
    /// Single-page fetches with `.limit(N)` are insufficient on
    /// forks with thousands of rows (e.g. a fork with hundreds of
    /// duplicate QuorumAddMember entries from a pre-2d3ae43
    /// runaway loop) — the relay serves newest-first, so a 500-row
    /// fetch on a 1000-row fork misses the oldest entries, which
    /// is where DisputeEnter lives. Cosigners that need to see the
    /// full chain (tx-shape verification, fraud-proof type lookup,
    /// quorum-expired inline-evidence lookup) call this instead.
    ///
    /// Returns events deduped by content_hash. Empty Vec on relay
    /// error — caller falls back to local state.
    pub(crate) async fn fetch_all_ledger_updates_paginated(
        &self,
        ledger_id: &str,
    ) -> Vec<deposits_core::types::SignedLedgerUpdate> {
        self.fetch_ledger_updates_paginated_filtered(ledger_id, &[])
            .await
    }

    /// Like [`Self::fetch_all_ledger_updates_paginated`], restricted to the
    /// operations whose discriminants are in `op_types` (the relay-indexed
    /// `t` tag every update carries); all operations when it is empty. A
    /// dispute stage that needs only LedgerOpen, QuorumBegin and
    /// DisputeArmed gets a handful of events instead of paging a deep
    /// ledger's whole chain (C: ~25,000 events) inside a 10 s periodic.
    pub(crate) async fn fetch_ledger_updates_paginated_filtered(
        &self,
        ledger_id: &str,
        op_types: &[u8],
    ) -> Vec<deposits_core::types::SignedLedgerUpdate> {
        self.fetch_ledger_updates_window(ledger_id, op_types, None)
            .await
            .updates
    }

    /// The paginated fetch, from `since` (a `created_at`, inclusive) when given, else the
    /// whole chain; also the newest `created_at` seen, and whether every page it read was
    /// finished (`whole`): a walk cut at a page a relay did not finish is no answer to "is that
    /// all". (The page cap, [`Self::RELAY_FETCH_MAX_PAGES`], is a bound its callers know of: a
    /// long ledger's whole walk ends there by design, beside the `t`-filtered reads.)
    pub(crate) async fn fetch_ledger_updates_window(
        &self,
        ledger_id: &str,
        op_types: &[u8],
        since: Option<u64>,
    ) -> UpdatesWindow {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use deposits_core::TlvDecode;
        use nostr_sdk::{Filter, Kind, Timestamp};

        let client = self.nostr.fetch_client();
        let mut all = Vec::new();
        // Keyed by operator as well: disputants' fork DisputeEnters at one sequence, from one
        // fork point, carry the same content and differ only in who signed them; deduplicated
        // by content alone, all but one vanished and the rebuild lost their arms (DEP-06
        // authorised confiscation, CI 2026-10-14).
        // By whole encoding: a copy with a cosigner key's parity byte flipped has the operator and
        // content hash of the update, and a newer one read first dropped the update itself, so every
        // judge had no verdict (review 2026-12-22); copies are kept once at the end
        // (`one_per_update`), the one the ledger's records name.
        let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        // Page created_at BACKWARDS so the ENTIRE chain comes back, including
        // the genesis / QuorumBegin (the OLDEST events). The old forward
        // `.since` cursor against a newest-first relay only ever returned the
        // newest page, and `page_count < RELAY_FETCH_MIN_PAGE` exited after one
        // ~500-event page — so on a deep ledger (thousands of updates, e.g. a
        // long-lived disputed one) the early QuorumBegin never came back and
        // arm-time lottery-N derivation failed with "cannot determine lottery
        // N". Same bug/fix as `reimport_joined_ledger`; terminate on a stall,
        // never on page size (the relay caps below our requested limit).
        let mut until_ts: Option<u64> = None;
        let mut pages = 0u32;
        let mut stalls = 0u32;
        let mut newest_ts: Option<u64> = None;
        let mut whole = true;

        loop {
            let mut filter = Filter::new()
                .kind(Kind::Custom(crate::nostr::KIND_LEDGER_UPDATE))
                .custom_tag(
                    crate::nostr::TAG_LEDGER_ID,
                    [crate::nostr::ledger_tag(ledger_id)],
                )
                .limit(Self::RELAY_FETCH_PAGE_LIMIT);
            if !op_types.is_empty() {
                filter = filter.custom_tag(
                    crate::nostr::TAG_OP_TYPE,
                    op_types.iter().map(|t| t.to_string()),
                );
            }
            if let Some(ts) = until_ts {
                filter = filter.until(Timestamp::from(ts));
            }
            if let Some(ts) = since {
                filter = filter.since(Timestamp::from(ts));
            }

            let events = match crate::nostr::fetch_eose(
                client,
                vec![filter],
                std::time::Duration::from_secs(15),
            )
            .await
            {
                Ok(e) => e,
                Err(_) => {
                    whole = false;
                    break;
                }
            };
            if events.is_empty() {
                break;
            }

            let mut page_min_ts: Option<u64> = None;
            let mut fresh = 0usize;
            for event in events.iter() {
                let ts = event.created_at.as_u64();
                if page_min_ts.is_none() || ts < page_min_ts.unwrap() {
                    page_min_ts = Some(ts);
                }
                newest_ts = newest_ts.max(Some(ts));
                if let Ok(tlv) = BASE64.decode(&event.content) {
                    if let Ok(u) = deposits_core::types::SignedLedgerUpdate::decode_authentic(&tlv) {
                        if crate::nostr::update_is_of(&u, ledger_id)
                            && seen.insert(deposits_core::TlvEncode::tlv_encode(&u))
                        {
                            all.push(u);
                            fresh += 1;
                        }
                    }
                }
            }
            pages += 1;
            match plan_reimport_page(
                fresh,
                page_min_ts,
                pages,
                Self::RELAY_FETCH_MAX_PAGES,
                &mut stalls,
            ) {
                ReimportPage::Stop => break,
                ReimportPage::Continue { until_ts: next } => until_ts = Some(next),
            }
        }
        // a parity copy is the update it copies: no reader picks the copy
        // a window need not hold the LedgerOpen: what the replica seats names the forms, as a whole read's
        let seats = self.held_seats(ledger_id);
        let updates = deposits_core::acceptance::one_per_update_from(all, &seats);
        UpdatesWindow { updates, newest_ts, whole }
    }

    /// Whether a backward reimport walk of `ledger_id` holds, whole, the branch of a winner that
    /// custody moved to from `operator`, our replica's. A deposed operator's update at our next
    /// sequence never comes, so a walk that waited for that one ran to its last page: on signet's
    /// ledgers, 300 000 updates deep, for longer than it is given, and every member stayed with the
    /// deposed operator and could consent to no winner's quorum.
    ///
    /// The relay's word ends nothing: one and the same acquire has its whole branch here, is not
    /// one our chain already stands on, and binds on our own chain, under every ruleset, for the
    /// vault OUR replica names where that branch forks off it. A stranger's acquire, of the winner's
    /// claim or of one of another lottery, is a page like any other.
    pub(crate) fn walk_reached_winner(
        &self,
        ledger_id: &str,
        operator: &bitcoin::secp256k1::PublicKey,
        fetched: &[deposits_core::SignedLedgerUpdate],
    ) -> bool {
        let Some(arc) = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned() else {
            return false;
        };
        let branches = {
            let l = arc.read().unwrap();
            let first = l.history.first().map_or(0, |u| u.sequence_number);
            whole_branches(fetched, operator, |seq| {
                let u = l.history.get(seq.checked_sub(first)? as usize)?;
                (u.sequence_number == seq).then_some(u)
            })
        };
        if branches.is_empty() {
            return false;
        }
        self.remember_deep_vault(ledger_id);
        let claims: Vec<_> = {
            let l = arc.read().unwrap();
            let held: std::collections::HashSet<_> =
                super::acquire_binding::acquires_in(&l.history, usize::MAX, None)
                    .into_iter()
                    .map(|a| a.claim)
                    .collect();
            branches
                .into_iter()
                .filter(|(c, _)| !held.contains(c))
                .filter_map(|(c, fork)| {
                    let vault = super::acquire_binding::replica_vault_at(ledger_id, &l, fork)?;
                    Some((vault, c))
                })
                .collect()
        };
        super::acquire_binding::note_verdicts(self.wallet.chain_backend().as_ref(), &claims);
        claims
            .iter()
            .any(|(v, c)| super::acquire_binding::binds(v, c))
    }

    /// Whether a backward walk that has come `down_to` (created_at) is below anything new to us.
    /// The operator made the update after our tip, anchored at `tip_height`, once that block was
    /// mined; with no such update on the relay, a member that was up to date read a deep ledger's
    /// 50 pages to the end.
    ///
    /// `None`: no page can tell. Once the governing vault is spent, custody may have moved to a
    /// winner whose branch forks off below our tip, and only `walk_reached_winner` ends the walk. So
    /// it goes on unless our chain shows an output of our latest `QuorumBegin` unspent: a recorded
    /// rotation that is not on the chain, a vault we do not know and a chain source that does not
    /// answer all count as spent. Asked after the pages were read: an acquire follows its claim.
    pub(crate) async fn walk_passed_our_tip(
        &self,
        ledger_id: &str,
        tip_height: u32,
        down_to: u64,
        behind: bool,
    ) -> Option<bool> {
        /// A block's time may be two hours ahead of its miner's clock, and the operator's clock slow.
        const MARGIN: u64 = 3 * 3600;
        /// The same where the relay shows later updates than the one we lack, so it exists.
        const MARGIN_BEHIND: u64 = 24 * 3600;
        self.remember_deep_vault(ledger_id);
        let vault = {
            let arc = self.handler.ledgers.lock().unwrap().get(ledger_id).cloned()?;
            let l = arc.read().unwrap();
            super::acquire_binding::replica_vault_at(ledger_id, &l, u64::MAX)?
        };
        let chain = self.wallet.chain_backend();
        let margin = if behind { MARGIN_BEHIND } else { MARGIN };
        tokio::task::spawn_blocking(move || {
            if down_to.saturating_add(margin) >= chain.block_time(tip_height).ok()?? {
                return Some(false);
            }
            vault
                .iter()
                .any(|o| matches!(chain.is_output_unspent(&o.txid, o.vout), Ok(Some(true))))
                .then_some(true)
        })
        .await
        .ok()?
    }

    /// Whether `fetched` moves custody of `ledger_id` away from `operator`, its operator as our
    /// replica `ledger_arc` has it. Under strict-lottery-v8 that asks our chain about the claims
    /// not yet judged.
    fn relay_moves_custody_away(
        &self,
        ledger_id: &str,
        ledger_arc: &std::sync::RwLock<deposits_core::Ledger>,
        operator: &bitcoin::secp256k1::PublicKey,
        ruleset: &str,
        fetched: &[deposits_core::SignedLedgerUpdate],
    ) -> bool {
        let on_confirm = deposits_core::types::ruleset_acquire_on_confirm(ruleset);
        // The vault a fetched acquire is judged against when the relay window holds no
        // QuorumBegin before it: our local view's (the pre-dispute chain).
        self.remember_deep_vault(ledger_id);
        let local_vault = {
            let l = ledger_arc.read().unwrap();
            super::acquire_binding::replica_vault_at(ledger_id, &l, u64::MAX)
        };
        if on_confirm {
            let pending: Vec<(
                super::acquire_binding::Vault,
                super::acquire_binding::NamedClaim,
            )> = foreign_acquire_claims(fetched, operator, local_vault.clone(), |v, c| {
                v.is_some_and(|v| super::acquire_binding::pending(v, c))
            })
            .into_iter()
            .filter_map(|(v, c)| Some((v?, c)))
            .collect();
            if !pending.is_empty() {
                super::acquire_binding::note_verdicts(
                    self.wallet.chain_backend().as_ref(),
                    &pending,
                );
            }
        }
        // One our chain already holds moved custody before its present operator's did.
        let held: std::collections::HashSet<super::acquire_binding::NamedClaim> =
            super::acquire_binding::acquires_in(
                &ledger_arc.read().unwrap().history,
                usize::MAX,
                None,
            )
            .into_iter()
            .map(|a| a.claim)
            .collect();
        acquire_moves_custody_away(fetched, operator, local_vault, on_confirm, |v, c| {
            !held.contains(c) && super::acquire_binding::binds(v, c)
        })
    }

    /// Re-import a joined ledger from Nostr, replacing any stale local copy.
    ///
    /// Called when `handle_ledger_update` detects a gap between the local
    /// history and an incoming update sequence number.
    pub(crate) async fn reimport_joined_ledger(&self, ledger_id: &str) -> Result<(), Error> {
        self.catch_up_joined_ledger(ledger_id, false).await
    }

    /// [`Self::reimport_joined_ledger`]; with `in_turn`, a deep walk waits its turn (the background
    /// catch-up: someone waits for every other caller's).
    /// One cycle of the run loop's background gap-fill, for tests (a test node runs no run loop): the
    /// stale ledgers drained and each caught up from the relay, as the loop does but without its
    /// cooldown, and the parked fraud proofs judged again, as the loop does next.
    #[cfg(test)]
    pub(crate) async fn run_loop_gap_fill_cycle(&self) {
        let stale: Vec<String> = self.stale_joined_ledgers.lock().unwrap().drain().collect();
        for id in stale.iter().filter(|id| id.len() == 64) {
            if self.catch_up_ledger_from_event_store(id) > 0 {
                continue;
            }
            if let Err(e) = self.catch_up_joined_ledger(id, true).await {
                tracing::info!("gap-fill cycle: {}...: {e}", &id[..16]);
                // as the loop: a failed fetch, not a chain break, is tried again on a later cycle
                let e = e.to_string();
                if !(e.contains("wrong previous_hash") || e.contains("Chain break") || e.contains("unbridgeable")) {
                    self.stale_joined_ledgers.lock().unwrap().insert(id.clone());
                }
            }
        }
        self.rejudge_parked_fraud_proofs().await;
    }

    async fn catch_up_joined_ledger(&self, ledger_id: &str, in_turn: bool) -> Result<(), Error> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use deposits_core::messages::LedgerOperation;
        use deposits_core::validation::LedgerExport;
        use deposits_core::TlvDecode;

        use nostr_sdk::{Filter, Kind, Timestamp};

        // Only a ledger id names relay history. A fork tracking key (`<id>_<seq>_<pk>`) used to
        // reach here from fraud-proof gap-fill and stale-ledger lists, and each call walked the
        // ledger's whole relay history before failing to decode the id: seconds of main loop per
        // copy of a proof, enough to starve consent and cosign replies.
        if ledger_id.len() != 64 || !ledger_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Protocol(format!(
                "not a ledger id: {}",
                &ledger_id[..ledger_id.len().min(80)]
            )));
        }
        // Retired by the operator: an inbound update or proof naming it does not bring it back.
        if self.retired_ledgers().contains(&ledger_id.to_lowercase()) {
            return Ok(());
        }

        // Skip our own ledgers — they're managed via open_ledger, not reimport
        {
            let ledgers = self.handler.ledgers.lock().unwrap();
            let is_own = ledgers.iter().any(|(k, arc)| {
                k.starts_with(ledger_id) && self.is_me(&arc.read().unwrap().operator_key())
            });
            if is_own {
                return Ok(()); // silently skip our own ledger
            }
        }

        let (local_tip_seq, local_operator, local_tip_height) = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(ledger_id)
                .map(|arc| {
                    let l = arc.read().unwrap();
                    let height = l.history.last().map(|u| u.block_height);
                    (l.next_sequence(), Some(l.state.operator_key), height)
                })
                .unwrap_or((0, None, None))
        };

        // Paginate the FULL chain by walking created_at BACKWARDS. The relay
        // returns newest-first and caps each query at its own maxFilterLimit
        // (observed ~500, far below RELAY_FETCH_PAGE_LIMIT), so one query only
        // ever yields the newest page. Start at the tip and lower `until` to the
        // oldest event seen each round, deduping by event id, until a page
        // brings nothing new.
        //
        // The previous version advanced `since` FORWARD, which against a
        // newest-first relay just re-fetched the top page and stopped after one
        // round — and its `page_count < RELAY_FETCH_MIN_PAGE` (1000) exit fired
        // immediately because the relay's real page is ~500. Net effect: a
        // member more than one page behind could never catch up, which is
        // exactly how joined ledgers wedged. Terminate on a stall (no new
        // events), NOT on page size, so we don't depend on knowing the cap.
        let mut until_ts: Option<u64> = None;
        // Its pages outlive it when it is cut short, checked: anyone can publish under the tag.
        let mut walk = self.relay_walks.begin(ledger_id);
        let began = std::time::Instant::now();
        let mut stalls = 0u32;
        let max_pages = Self::RELAY_FETCH_MAX_PAGES;

        // Pages start small and grow: a member one update behind needs one
        // short page, not 5000 updates (7-10 s of the run loop for +1 update on
        // a 140k-update ledger, signet soak 2026-10-24); a member far behind
        // still reaches its tip in a few pages.
        let mut page_limit = Self::RELAY_FETCH_FIRST_PAGE;
        // Until the chain has said that nothing below can matter, or that it cannot say.
        let mut ends_at_our_tip = local_tip_height;
        loop {
            if in_turn {
                walk.pace().await;
            }
            let mut filter = Filter::new()
                .kind(Kind::Custom(crate::nostr::KIND_LEDGER_UPDATE))
                .custom_tag(
                    crate::nostr::TAG_LEDGER_ID,
                    [crate::nostr::ledger_tag(ledger_id)],
                )
                .limit(page_limit);

            if let Some(ts) = until_ts {
                filter = filter.until(Timestamp::from(ts));
            }

            let events = crate::nostr::fetch_eose(
                self.nostr.fetch_client(),
                vec![filter],
                std::time::Duration::from_secs(15),
            )
            .await
                .map_err(|e| Error::Protocol(format!("Failed to fetch: {}", e)))?;

            if events.is_empty() {
                break;
            }

            let mut page_min_ts: Option<u64> = None;
            let mut page_count = 0usize;
            let mut fresh = 0usize;
            let mut page_updates: Vec<deposits_core::SignedLedgerUpdate> = Vec::new();
            let mut page_ids = Vec::new();
            for event in events.iter() {
                let event_ts = event.created_at.as_u64();
                if page_min_ts.is_none() || event_ts < page_min_ts.unwrap() {
                    page_min_ts = Some(event_ts);
                }
                page_count += 1;
                // Dedup across pages: the oldest-timestamp boundary events
                // reappear on the next (inclusive `until`) query.
                page_ids.push(event.id);
                if !walk.is_new(&event.id) {
                    continue;
                }
                if let Ok(tlv_bytes) = BASE64.decode(&event.content) {
                    if let Ok(update) = deposits_core::SignedLedgerUpdate::tlv_decode(&tlv_bytes) {
                        page_updates.push(update);
                        fresh += 1;
                    }
                }
            }
            // Before anything reads them: the tip check below, the custody-transfer detection,
            // the fast path (`apply_updates_to_ledger` checks only the chain link and the state
            // transition) and the slow path's walk all take the relay's updates as given.
            let resumed_at = walk.add(page_ids, page_updates).await;
            let pages = walk.pages();

            page_limit = (page_limit * 4).min(Self::RELAY_FETCH_PAGE_LIMIT);
            tracing::debug!(
                "reimport_joined_ledger {}...: page {} fetched {} events ({} new, until_ts={:?}, min_ts={:?})",
                &ledger_id[..16.min(ledger_id.len())], pages, page_count, fresh, until_ts, page_min_ts,
            );

            // Stop once a page reaches what we already hold: walking the whole
            // chain (47k updates, 14 pages) for a member one update behind put
            // the main loop 5-9 s behind and every cosign it owed timed out.
            // "Reaches" means the operator's update at our next sequence, not
            // any lower one (see `reimport_reached_tip`).
            if local_operator
                .map(|op| reimport_reached_tip(walk.updates(), local_tip_seq, &op))
                .unwrap_or(false)
            {
                break;
            }

            // Nor does the walk go on once it holds the branch of the winner custody moved to.
            if local_operator.is_some_and(|op| self.walk_reached_winner(ledger_id, &op, walk.updates()))
            {
                break;
            }

            // Nor below where the update after our tip can lie.
            if let (Some(height), Some(down_to)) = (ends_at_our_tip, resumed_at.or(page_min_ts)) {
                let behind = local_operator.is_some_and(|op| {
                    (walk.updates().iter())
                        .any(|u| deposits_core::acceptance::same_party(&u.operator_id, &op) && u.sequence_number > local_tip_seq)
                });
                match self.walk_passed_our_tip(ledger_id, height, down_to, behind).await {
                    Some(true) => break,
                    Some(false) => {}
                    None => ends_at_our_tip = None,
                }
            }

            // Down to the pages an earlier walk left: go on from where it stopped.
            if let Some(next) = resumed_at.filter(|_| pages < max_pages) {
                until_ts = Some(next);
                page_limit = Self::RELAY_FETCH_PAGE_LIMIT;
                continue;
            }

            // A page with no new events means we've walked the whole chain (or
            // the relay is re-serving the boundary); bail after a few stalls.
            match plan_reimport_page(fresh, page_min_ts, pages, max_pages, &mut stalls) {
                ReimportPage::Stop => break,
                ReimportPage::Continue { until_ts: next } => {
                    walk.next(next);
                    until_ts = Some(next);
                }
            }
            tokio::task::yield_now().await;
        }
        let pages = walk.pages();
        let (all_fetched, dropped_unverified) = walk.finish();
        // a parity copy is the update it copies: of a set, the one the ledger's records name, so an
        // import never takes the copy for the update (review 2026-12-22: a newer copy with a
        // cosigner key flipped left a fault ledger's history without its update)
        let seats = self.held_seats(ledger_id);
        let mut all_fetched = deposits_core::acceptance::one_per_update_from(all_fetched, &seats);

        if dropped_unverified > 0 {
            tracing::warn!(
                "reimport_joined_ledger {}...: dropped {} update(s) whose operator signature does \
                 not verify",
                &ledger_id[..16.min(ledger_id.len())],
                dropped_unverified,
            );
        }

        if all_fetched.is_empty() {
            // If the ledger already exists locally, relay having no events is fine
            // (fast relay expires all events). Not an error — we're already caught up.
            let exists = self.handler.ledgers.lock().unwrap().contains_key(ledger_id);
            if exists {
                tracing::debug!(
                    "Relay has no events for {}... but ledger exists locally — already caught up",
                    &ledger_id[..16.min(ledger_id.len())],
                );
                return Ok(());
            }
            return Err(Error::Protocol("No events on Nostr".into()));
        }

        tracing::info!(
            "reimport_joined_ledger {}...: fetched {} updates in {} pages (local_tip_seq={}) in {:?}",
            &ledger_id[..16.min(ledger_id.len())],
            all_fetched.len(),
            pages,
            local_tip_seq,
            began.elapsed(),
        );

        // For existing ledgers (the common case — stale set only contains known
        // ledgers), skip the expensive LedgerOpen search and chain walk. After
        // history truncation, LedgerOpen (seq 0) is gone from memory, so the old
        // genesis-based chain walk always fails. Instead, filter the relay events
        // for updates beyond our tip and append directly.
        let existing = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers.get(ledger_id).cloned()
        };

        let mut need_full_reimport = existing.is_none();
        // What the local view a full reimport replaces holds, and the DisputeAcquires it follows. The
        // view stays in place until a chain that may replace it is found (`Held::refuses`).
        let mut held: Option<Held> = None;
        let mut followed: std::collections::HashSet<[u8; 32]> = Default::default();

        if let Some(ledger_arc) = existing {
            // --- Fast path: existing ledger, incremental update ---
            let (local_tip_hash, local_next_seq, main_chain_operator, ruleset) = {
                let ledger = ledger_arc.read().unwrap();
                // The main chain's operator is whoever signed
                // LedgerOpen — that's `state.operator_key`. Fork-branch
                // updates carry a different operator_id (the disputant)
                // but the same ledger_id tag on the relay, so we must
                // filter them out here — otherwise dedup_by_key(seq)
                // below can pick a fork-branch update at a contested
                // sequence, whose previous_hash chains off the fork's
                // parent (not the main chain's tail), producing the
                // spurious `Update N has wrong previous_hash` we see
                // when a disputed ledger is being re-imported.
                (
                    ledger.tail_hash(),
                    ledger.next_sequence(),
                    ledger.state.operator_key,
                    ledger.state.active_ruleset_name.clone(),
                )
            };

            // Custody-transfer detection (DEP-06 loser convergence). The
            // fast path filters relay events to `main_chain_operator` (our
            // current view's operator). But a resolved dispute rotates
            // custody to a DIFFERENT operator: the winner's DisputeAcquire
            // — and every op after it (QuorumBegin rotation, re-opened
            // DepositOpens) — is authored by that new custodian, so the
            // operator filter drops the ENTIRE resolved tail and we'd
            // report "already caught up" while stuck on the pre-dispute
            // chain. A loser cosigner would then never converge, and a
            // fresh deposit on the recovered ledger couldn't reach cosign
            // threshold. When the relay carries a DisputeAcquire that names
            // a `new_custodian` other than our current operator, force the
            // full genesis reimport so the branch-preferring `best_chain`
            // walk adopts the resolved (DisputeAcquire-bearing) chain.
            //
            // Under strict-lottery-v8 an acquire moves custody only once its claim confirms
            // (DEP-06 §Phase 4), as the co-sign policy already reads it: a fork branch's
            // acquire whose claim never confirmed (a phantom, or a loser's) must not drop the
            // main ledger. Ask the chain about the ones not yet known confirmed.
            let relay_transfers_custody_away = self.relay_moves_custody_away(
                ledger_id,
                &ledger_arc,
                &main_chain_operator,
                &ruleset,
                &all_fetched,
            );
            let followed_by = || -> std::collections::HashSet<[u8; 32]> {
                let l = ledger_arc.read().unwrap();
                if l.state.custody_start() == 0 {
                    return Default::default();
                }
                let history = l.history.clone();
                drop(l);
                self.handler
                    .complete_history(ledger_id, history)
                    .iter()
                    .filter(|u| {
                        deposits_core::vault_spend::op_is(
                            &u.message,
                            deposits_core::vault_spend::DISPUTE_ACQUIRE,
                        )
                    })
                    .map(|u| u.chain_hash())
                    .collect()
            };

            // A fetch is never taken for the whole ledger, though it hold the LedgerOpen: a relay
            // asked newest first also returns what was republished late, and on signet's F that was
            // the first 12 423 updates of 722 081, with nothing after them. The rebuild installed
            // those in place of the replica, in memory and on disk (ref6, 2026-12-15). So what we
            // hold goes in with it.
            let whole = || {
                let h = ledger_arc.read().unwrap().history.clone();
                self.handler.complete_history(ledger_id, h)
            };
            if relay_transfers_custody_away {
                let ours = whole();
                held = Some(Held::of(&ours));
                prefer(ours, &mut all_fetched);
            }
            if relay_transfers_custody_away && ledger_open_of(&all_fetched, ledger_id).is_none() {
                return Err(Error::Protocol(format!(
                    "unbridgeable: a DisputeAcquire moves custody of {}... away, but the relay \
                     window ({} updates) holds no LedgerOpen to rebuild from; keeping the local \
                     view at seq {}",
                    &ledger_id[..16.min(ledger_id.len())],
                    all_fetched.len(),
                    local_next_seq,
                )));
            }
            // Nor is a log we keep but do not vouch for: the relay's chain, judged strictly, ends
            // before the row in it that its quorum did not cosign.
            let kept = self.handler.unvouched(ledger_id, u64::MAX);
            if let Some(why) = kept.as_ref().filter(|_| relay_transfers_custody_away) {
                return Err(Error::Protocol(format!("Chain break: {why}; keeping our log")));
            }
            if relay_transfers_custody_away {
                tracing::warn!(
                    "Relay carries a DisputeAcquire transferring custody away from our \
                     current operator on ledger {}... — forcing full reimport so we \
                     converge onto the resolved chain",
                    &ledger_id[..16.min(ledger_id.len())],
                );
                // Let the slow path rebuild from genesis, preferring the resolved branch.
                followed = followed_by();
                need_full_reimport = true;
            }

            // Filter, sort, dedup relay events to those beyond our tip
            let mut new_updates: Vec<_> = all_fetched
                .iter()
                .filter(|u| {
                    !need_full_reimport
                        && u.sequence_number >= local_next_seq
                        && u.operator_id == main_chain_operator
                })
                .cloned()
                .collect();
            new_updates.sort_by_key(|u| u.sequence_number);
            // Two at our next sequence are not a break if either follows us.
            let follows = new_updates
                .iter()
                .any(|u| u.sequence_number == local_next_seq && u.previous_hash == local_tip_hash);

            if !need_full_reimport && new_updates.is_empty() {
                tracing::debug!(
                    "Ledger {}... already up to date (tip seq={})",
                    &ledger_id[..16.min(ledger_id.len())],
                    local_next_seq,
                );
                return Ok(()); // Already caught up — not an error
            }

            // Verify the first new update chains from our tip. Skipped when a
            // custody transfer already forced a full reimport (new_updates is
            // empty then — the resolved tail is authored by the winner, not
            // our current operator — so fall through to the genesis rebuild).
            if need_full_reimport {
                // Fall through to the slow path below.
            } else if let Some(why) = kept.filter(|_| {
                new_updates[0].sequence_number == local_next_seq && !follows
            }) {
                return Err(Error::Protocol(format!("Chain break: {why}; keeping our log")));
            } else if new_updates[0].sequence_number == local_next_seq
                && !follows
                && ledger_open_of(&all_fetched, ledger_id).is_none()
            {
                return Err(Error::Protocol(format!(
                    "Chain break on {}... at seq {}, and the relay window ({} updates) holds no \
                     LedgerOpen to rebuild from; keeping the local view",
                    &ledger_id[..16.min(ledger_id.len())],
                    local_next_seq,
                    all_fetched.len(),
                )));
            } else if new_updates[0].sequence_number == local_next_seq
                && !follows
            {
                tracing::warn!(
                    "Chain break on ledger {}... at seq {} — rebuilding from genesis",
                    &ledger_id[..16.min(ledger_id.len())],
                    local_next_seq,
                );
                let ours = whole();
                held = Some(Held::of(&ours));
                prefer(ours, &mut all_fetched);
                followed = followed_by();
                need_full_reimport = true;
            } else {
                match self
                    .handler
                    .apply_updates_to_ledger(ledger_id, new_updates.clone())
                {
                    Ok(applied) => {
                        tracing::info!(
                            "Re-imported joined ledger {} (+{} updates from relay, tip_seq {})",
                            &ledger_id[..16],
                            applied,
                            new_updates.last().map(|u| u.sequence_number).unwrap_or(0),
                        );
                        // Two the operator signed for one of the sequences just filled.
                        for u in all_fetched
                            .into_iter()
                            .filter(|u| u.sequence_number >= local_next_seq)
                            .filter(|u| self.conflict_with(ledger_id, u).is_some())
                        {
                            let conflict = super::ledger_actor::LedgerOutbound::Conflict {
                                update: Box::new(u),
                            };
                            let _ = self.actor_outbox_tx.send((ledger_id.to_string(), conflict));
                        }
                        return Ok(());
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Failed to apply relay updates to ledger {}: {}",
                            &ledger_id[..16],
                            e
                        );
                        return Err(Error::Protocol(format!("Apply updates failed: {}", e)));
                    }
                }
            }
        }

        if need_full_reimport {
            // --- Slow path: new ledger, full import from genesis ---
            tracing::debug!(
                "reimport_joined_ledger {}...: slow-path full reimport ({} fetched updates)",
                &ledger_id[..16.min(ledger_id.len())],
                all_fetched.len(),
            );
            let mut updates: Vec<deposits_core::SignedLedgerUpdate> = all_fetched;
            updates.sort_by_key(|u| {
                let key = (u.sequence_number, u.operator_id.serialize(), u.content_hash);
                (key, u.operator_signature)
            });
            updates.dedup_by(|a, b| {
                a.sequence_number == b.sequence_number
                    && a.operator_id == b.operator_id
                    && a.content_hash == b.content_hash
                    // the operator's signature is in the chain hash: another is another link
                    && a.operator_signature == b.operator_signature
            });

            let ledger_open = ledger_open_of(&updates, ledger_id);

            let Some((operator_id, reserves_id, genesis_block)) = ledger_open else {
                return Err(Error::Protocol("No LedgerOpen in fetched events".into()));
            };

            // The best chain from genesis that VALIDATES. The walk alone prefers the deeper
            // branch, and the deeper branch past an acquire can be invalid: on 28e7ac27 and
            // 50b631f0 (regtest) the new custodian's chain forks after its DisputeAcquire into a
            // QuorumBegin and a run of DepositOpens re-opening deposits that are open ("Deposit
            // already exists"), and on 2fea4c6b those DepositOpens follow the QuorumBegin. Every
            // reimport took the invalid branch, failed, and (the local view having been dropped
            // to make way for it) left the ledger absent, so the next cycle started from nothing
            // and failed identically: ~200 times an hour per ledger, holding the gap-fill slot.
            // An update that fails its state transition is excluded and the walk re-run, so the
            // import takes the valid branch, or the valid prefix of the only one.
            //
            // The walk also prefers a branch that carries a DisputeAcquire, so one that does not bind
            // (a loser's, naming the winner's claim or none) is excluded before it starts.
            let unbound = super::acquire_binding::unbound_acquires_on(
                self.wallet.chain_backend().as_ref(),
                &updates,
                &followed,
            );
            let ledger_id_bytes = deposits_core::types::LedgerState::compute_ledger_id(
                &operator_id,
                &reserves_id,
                genesis_block,
            );
            let block_height = self.wallet.get_block_height().unwrap_or(0);
            let filtered = valid_chain_from_genesis(
                &updates,
                unbound,
                operator_id,
                &reserves_id,
                genesis_block,
            );

            if filtered.is_empty() {
                // Diagnostic: the branch-walk found no chain from the
                // genesis previous_hash ([0;32]). Log the genesis linkage so
                // convergence stalls are debuggable instead of silent.
                let genesis_seqs: Vec<(u64, String, String)> = updates
                    .iter()
                    .filter(|u| u.sequence_number == 0)
                    .map(|u| {
                        (
                            u.sequence_number,
                            hex::encode(u.previous_hash),
                            hex::encode(u.chain_hash()),
                        )
                    })
                    .collect();
                tracing::warn!(
                    "reimport_joined_ledger {}...: best-chain walk produced EMPTY chain from \
                     {} updates — genesis(seq0) links {:?}",
                    &ledger_id[..16.min(ledger_id.len())],
                    updates.len(),
                    genesis_seqs,
                );
                return Err(Error::Protocol("No valid chain found".into()));
            }
            tracing::debug!(
                "reimport_joined_ledger {}...: best-chain walk selected {} updates (tip_seq {})",
                &ledger_id[..16.min(ledger_id.len())],
                filtered.len(),
                filtered.last().map(|u| u.sequence_number).unwrap_or(0),
            );

            if let Some(held) = &held {
                let acquired = held.first_new_acquire(&filtered);
                if let Some((Some(vault), claim)) = &acquired {
                    super::acquire_binding::note_verdicts(
                        self.wallet.chain_backend().as_ref(),
                        &[(vault.clone(), *claim)],
                    );
                }
                let binds = |v: &super::acquire_binding::Vault, c: &_| {
                    super::acquire_binding::binds(v, c)
                };
                if let Some(why) = held.refuses(&filtered, acquired, binds) {
                    tracing::warn!(
                        "reimport_joined_ledger {}...: not replacing our replica: {}",
                        &ledger_id[..16.min(ledger_id.len())],
                        why
                    );
                    return Err(Error::Protocol(format!("not replacing our replica: {why}")));
                }
            }

            let export = LedgerExport::new(
                ledger_id_bytes,
                genesis_block,
                operator_id,
                reserves_id,
                filtered.clone(),
                block_height,
            );

            let imported = match held {
                Some(_) => self.handler.replace_ledger(export),
                None => self.handler.import_ledger(export).map(|_| ()),
            };
            match imported {
                Ok(()) => {
                    self.cosign_member_cache.lock().unwrap().remove(ledger_id);
                    self.invalidate_joined_ledger_cache();
                    tracing::info!(
                        "Imported new joined ledger {} ({} updates, tip_seq {} from relay)",
                        &ledger_id[..16],
                        filtered.len(),
                        filtered.last().map(|u| u.sequence_number).unwrap_or(0)
                    );
                    self.ensure_actor_for(ledger_id);
                    Ok(())
                }
                Err(e) => {
                    tracing::warn!("Failed to import ledger {}: {}", &ledger_id[..16], e);
                    Err(Error::Protocol(format!("Import failed: {}", e)))
                }
            }
        } else {
            Ok(())
        }
    }

    /// Catch up a joined ledger's history from the event store's validated chain.
    ///
    /// Pure in-memory operation — no relay I/O. Returns the number of
    /// events forwarded to the ledger's actor for apply. The apply is
    /// async (actor processes off its own task) so the in-memory chain
    /// may still trail this return value by a tick; callers using the
    /// count for "did we make progress" decisions accept that lag.
    /// The keys the replica's own state of `ledger_id` seats (none when it holds none): what names the
    /// forms of a read that need not hold the ledger's `LedgerOpen` (`one_per_update_from`).
    pub(crate) fn held_seats(&self, ledger_id: &str) -> Vec<bitcoin::secp256k1::PublicKey> {
        let arc = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers.get(ledger_id).cloned()
        };
        arc.map(|a| deposits_core::acceptance::seated_keys(&a.read().unwrap().state))
            .unwrap_or_default()
    }

    pub(crate) fn catch_up_ledger_from_event_store(&self, ledger_id: &str) -> usize {
        let ledger_arc = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            match ledgers.get(ledger_id) {
                Some(arc) => arc.clone(),
                None => return 0,
            }
        };

        let (ledger_id_bytes, operator_id, tip, local_next_seq) = {
            let ledger = ledger_arc.read().unwrap();
            (
                ledger.state.ledger_id,
                ledger.state.parent_pubkey,
                ledger.state.chain_tip_hash,
                ledger.next_sequence(),
            )
        };
        let to_append: Vec<_> = self
            .handler
            .event_store
            .lock()
            .unwrap()
            .following(&ledger_id_bytes, &operator_id, tip)
            .into_iter()
            .filter(|u| u.sequence_number >= local_next_seq)
            .cloned()
            .collect();

        if to_append.is_empty() {
            return 0;
        }

        // Forward each update to the ledger's actor instead of applying
        // directly. The actor enforces the same chain-continuity checks
        // and is the single writer; routing through it eliminates the
        // race with the inbound apply path.
        let forwarded = to_append.len();
        // Lazy-spawn if needed (joined-ledger imports that haven't
        // yet had ensure_actor_for called).
        self.ensure_actor_for(ledger_id);
        let mut dropped = false;
        if let Some(handle) = self.ledger_actors.lock().unwrap().get(ledger_id) {
            for update in to_append {
                dropped |=
                    !handle.try_send(super::ledger_actor::LedgerEvent::Inbound(Box::new(update)));
            }
        } else {
            tracing::debug!(
                "catch_up_ledger_from_event_store: no actor for ledger {}; dropping {} updates",
                &ledger_id[..16.min(ledger_id.len())],
                forwarded
            );
            return 0;
        }
        if dropped {
            self.stale_joined_ledgers
                .lock()
                .unwrap()
                .insert(ledger_id.to_string());
        }

        if forwarded > 0 {
            tracing::info!(
                "Forwarded {} event-store entries to actor for ledger {}... (local next_seq={})",
                forwarded,
                &ledger_id[..16.min(ledger_id.len())],
                local_next_seq,
            );
        }

        forwarded
    }

    /// Whether to ask `ledger_id`'s operator for a resync now, at most once per
    /// [`Self::RESYNC_COOLDOWN`]; saying yes starts the next wait. It has its own clock: timed from
    /// the last relay fetch, it was asked right after one, and the answer was always no.
    pub(crate) fn resync_due(&self, ledger_id: &str) -> bool {
        let mut asked = self.last_resync_requests.lock().unwrap();
        let now = std::time::Instant::now();
        if asked
            .get(ledger_id)
            .is_some_and(|t| now.duration_since(*t) < Self::RESYNC_COOLDOWN)
        {
            return false;
        }
        asked.insert(ledger_id.to_string(), now);
        true
    }

    /// Send a resync request to the operator of a joined ledger asking them
    /// to re-broadcast updates from our local sequence onward. Fire-and-forget.
    pub(crate) async fn send_resync_request_if_needed(&self, ledger_id: &str) {
        // Find the operator pubkey for this ledger
        let operator_pubkey = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            match ledgers.get(ledger_id) {
                Some(arc) => {
                    let ledger = arc.read().unwrap();
                    hex::encode(ledger.operator_key().serialize())
                }
                None => return,
            }
        };

        // Get our local sequence
        let from_seq = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            match ledgers.get(ledger_id) {
                Some(arc) => arc.read().unwrap().next_sequence(),
                None => return,
            }
        };

        let params = serde_json::json!({
            "from_seq": from_seq,
            "requester": hex::encode(self.node_id.serialize()),
        });

        match self
            .nostr
            .send_ledger_request(ledger_id, "resync", params)
            .await
        {
            Ok(event_id) => {
                tracing::info!(
                    "Sent resync request for ledger {}... from_seq={} to operator {}...",
                    &ledger_id[..16.min(ledger_id.len())],
                    from_seq,
                    &operator_pubkey[..16.min(operator_pubkey.len())],
                );
                self.sent_events.lock().unwrap().insert(event_id);
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to send resync request for ledger {}...: {}",
                    &ledger_id[..16.min(ledger_id.len())],
                    e,
                );
            }
        }
    }

    /// Run the main event loop.
    /// Takes `&Arc<Self>` to enable per-ledger parallel dispatch via `tokio::spawn`.
    /// Fetch the relay's chain for one of our OWN ledgers and adopt anything
    /// newer than our local tip (see `adopt_owned_updates`). Used by the
    /// one-shot startup catch-up and the `recovery resync-owned` command.
    pub(crate) async fn catch_up_owned_ledger(&self, ledger_id: &str) -> Result<usize, Error> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        use nostr_sdk::{Filter, Kind, Timestamp};

        // Page created_at BACKWARDS to retrieve the FULL owned chain from
        // genesis (a forward `.since` cursor + `page_count < MIN_PAGE` exit only
        // ever fetched the newest page — `recovery resync-owned from 0` and
        // deep-ledger catch-up would silently drop everything older). Same
        // fix/pattern as `fetch_all_ledger_updates_paginated` /
        // `reimport_joined_ledger`; terminate on a stall, not on page size.
        let mut all_fetched: Vec<deposits_core::SignedLedgerUpdate> = Vec::new();
        // By whole encoding: a copy with a cosigner key's parity byte flipped has the operator and
        // content hash of the update, and a newer one read first dropped the update itself, so every
        // judge had no verdict (review 2026-12-22); copies are kept once at the end
        // (`one_per_update`), the one the ledger's records name.
        let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut until_ts: Option<u64> = None;
        let mut pages = 0u32;
        let mut stalls = 0u32;
        loop {
            let mut filter = Filter::new()
                .kind(Kind::Custom(crate::nostr::KIND_LEDGER_UPDATE))
                .custom_tag(
                    crate::nostr::TAG_LEDGER_ID,
                    [crate::nostr::ledger_tag(ledger_id)],
                )
                .limit(Self::RELAY_FETCH_PAGE_LIMIT);
            if let Some(ts) = until_ts {
                filter = filter.until(Timestamp::from(ts));
            }
            let events = crate::nostr::fetch_eose(
                self.nostr.fetch_client(),
                vec![filter],
                std::time::Duration::from_secs(15),
            )
            .await
            .map_err(|e| {
                self.handler.own_ledger_unreadable(
                    ledger_id,
                    format!("its relays could not be read ({e}); ask again shortly"),
                );
                Error::Protocol(format!("catch_up fetch: {}", e))
            })?;
            if events.is_empty() {
                break;
            }
            let mut page_min_ts: Option<u64> = None;
            let mut fresh = 0usize;
            for event in events.iter() {
                let ts = event.created_at.as_u64();
                if page_min_ts.is_none() || ts < page_min_ts.unwrap() {
                    page_min_ts = Some(ts);
                }
                if let Ok(b) = BASE64.decode(&event.content) {
                    if let Ok(u) = deposits_core::SignedLedgerUpdate::decode_authentic(&b) {
                        if crate::nostr::update_is_of(&u, ledger_id)
                            && seen.insert(deposits_core::TlvEncode::tlv_encode(&u))
                        {
                            all_fetched.push(u);
                            fresh += 1;
                        }
                    }
                }
            }
            pages += 1;
            match plan_reimport_page(
                fresh,
                page_min_ts,
                pages,
                Self::RELAY_FETCH_MAX_PAGES,
                &mut stalls,
            ) {
                ReimportPage::Stop => break,
                ReimportPage::Continue { until_ts: next } => until_ts = Some(next),
            }
            tokio::task::yield_now().await;
        }

        // a catch-up from the replica's tip holds no LedgerOpen: the keys its state seats name the forms
        let seats = self.held_seats(ledger_id);
        let read = deposits_core::acceptance::one_per_update_from(all_fetched, &seats);
        let adopted = self.handler.adopt_owned_updates(ledger_id, read.clone());
        // signed and never kept: that very update before anything else, or nothing at its sequence
        match self.handler.complete_signed_draft(ledger_id) {
            Ok(Some(u)) => {
                if let Err(e) = self.nostr.broadcast_ledger_update_at(&u, None).await {
                    tracing::warn!(
                        "our ledger {}: seq {} completed, not yet sent to the relays: {e}",
                        &ledger_id[..16.min(ledger_id.len())],
                        u.sequence_number
                    );
                }
            }
            Ok(None) => {}
            Err(why) => {
                tracing::error!("our ledger {}: {why}", &ledger_id[..16.min(ledger_id.len())]);
                self.handler.own_ledger_unreadable(ledger_id, why);
                return Ok(adopted);
            }
        }
        // and only now is anything signed on it
        if self.handler.own_ledger_read(ledger_id, &read) {
            // the relays hold nothing of it and the data dir is whole: what we hold, to them
            // all of it, from the log: memory holds only the newest updates of a long ledger, and
            // a relay given those alone holds a ledger nobody can read from its start
            let ours: Vec<deposits_core::SignedLedgerUpdate> = self.handler.whole_replica(ledger_id);
            for u in &ours {
                if let Err(e) = self.nostr.broadcast_ledger_update_at(u, None).await {
                    tracing::warn!(
                        "our ledger {}: seq {} not sent to the relays again: {e}",
                        &ledger_id[..16.min(ledger_id.len())],
                        u.sequence_number
                    );
                }
            }
        }
        Ok(adopted)
    }

    /// Route requests the background poll found (the subscription missed them) to the same
    /// per-ledger workers the run loop's drain uses; returns how many were new.
    fn dispatch_polled_requests(
        self: &Arc<Self>,
        requests: Vec<crate::nostr::LedgerRequest>,
    ) -> usize {
        let mut poll_processed = 0usize;
        let mut poll_by_ledger: std::collections::HashMap<
            String,
            Vec<crate::nostr::LedgerRequest>,
        > = std::collections::HashMap::new();
        for request in requests {
            let already_processed = {
                let processed = self.processed_requests.lock().unwrap();
                if processed.contains(&request.event_id) {
                    true
                } else {
                    self.processed_requests_prev
                        .lock()
                        .unwrap()
                        .contains(&request.event_id)
                }
            };
            if !already_processed {
                tracing::debug!(
                    "Request via polling: action={}, event={}...",
                    request.action,
                    &request.event_id[..16.min(request.event_id.len())]
                );
                self.processed_requests
                    .lock()
                    .unwrap()
                    .insert(request.event_id.clone());
                poll_by_ledger
                    .entry(request.ledger_id.clone())
                    .or_default()
                    .push(request);
                poll_processed += 1;
            }
        }
        if !poll_by_ledger.is_empty() {
            // Dispatch poll requests to workers (non-blocking)
            for (_lid, reqs) in poll_by_ledger {
                for req in reqs {
                    if req.action == "cosign_update"
                        || req.action == "cosign_offer"
                        || req.action == "cosign_invoice"
                    {
                        // Dispatch to cosign worker
                        let lid = req.ledger_id.clone();
                        let mut workers = self.cosign_workers.lock().unwrap();
                        let tx = workers.entry(lid.clone()).or_insert_with(|| {
                            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<
                                crate::nostr::LedgerRequest,
                            >();
                            let node = Arc::clone(self);
                            let lid_for_task = lid.clone();
                            tokio::spawn(async move {
                                while let Some(r) = rx.recv().await {
                                    let _ = tokio::time::timeout(
                                        std::time::Duration::from_secs(
                                            Self::COSIGN_WORKER_BUDGET_SECS,
                                        ),
                                        node.handle_ledger_request(r),
                                    )
                                    .await;
                                }
                                tracing::info!(
                                    "Cosign worker (poll) exiting for {}...",
                                    &lid_for_task[..16.min(lid_for_task.len())]
                                );
                            });
                            tx
                        });
                        let _ = tx.send(req);
                    } else {
                        // Dispatch to ledger worker
                        let lid = req.ledger_id.clone();
                        let mut workers = self.ledger_workers.lock().unwrap();
                        let tx = workers.entry(lid.clone()).or_insert_with(|| {
                            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<
                                crate::nostr::LedgerRequest,
                            >();
                            let node = Arc::clone(self);
                            let lid_for_task = lid.clone();
                            tokio::spawn(async move {
                                while let Some(r) = rx.recv().await {
                                    let _ = tokio::time::timeout(
                                        std::time::Duration::from_secs(5),
                                        node.handle_ledger_request(r),
                                    )
                                    .await;
                                }
                                tracing::info!(
                                    "Per-ledger worker (poll) exiting for {}...",
                                    &lid_for_task[..16.min(lid_for_task.len())]
                                );
                            });
                            tx
                        });
                        let _ = tx.send(req);
                    }
                }
            }
        }
        poll_processed
    }

    /// One-shot at startup: for every ledger WE operate, adopt any newer
    /// cosigned seqs the relay holds (local state can regress on restart and
    /// lose updates we'd already published + the quorum cosigned). Without this
    /// the operator would re-issue a conflicting seq and fork. Backgrounded by
    /// the caller so relay fetches don't delay the main loop.
    pub(crate) async fn catch_up_owned_ledgers_at_startup(self: &Arc<Self>) {
        let owned: Vec<String> = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .iter()
                .filter(|(_, a)| self.is_me(&a.read().unwrap().operator_key()))
                .map(|(k, _)| k.clone())
                .collect()
        };
        for lid in owned {
            match self.catch_up_owned_ledger(&lid).await {
                Ok(n) if n > 0 => tracing::info!(
                    "startup catch-up: owned ledger {}… adopted {} update(s) from relay",
                    &lid[..16.min(lid.len())],
                    n
                ),
                Ok(_) => {}
                Err(e) => tracing::warn!(
                    "startup catch-up: owned ledger {}… failed: {}",
                    &lid[..16.min(lid.len())],
                    e
                ),
            }
        }
        // A ledger of ours that could not be read back, or not followed, is signed on by nobody
        // until a read succeeds: keep reading.
        loop {
            let unread: Vec<String> =
                self.handler.own_unread.lock().unwrap().keys().cloned().collect();
            if unread.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            for lid in unread {
                let _ = self.catch_up_owned_ledger(&lid).await;
            }
        }
    }

    pub async fn run(self: &Arc<Self>) -> Result<(), Error> {
        // Apply-edge dispute driver. When an actor signals
        // `dispute_wakeup` (after observing a fork-branch
        // DisputeArmed), fire `auto_confiscate` immediately instead
        // of waiting for the next `periodic_interval`. The periodic
        // loop still runs `auto_confiscate` on schedule as a safety
        // net for markers missed at startup or retried after the
        // per-request 120s timeout.
        {
            let node = Arc::clone(self);
            let wakeup = self.dispute_wakeup.clone();
            tokio::spawn(async move {
                loop {
                    wakeup.notified().await;
                    tracing::debug!(
                        "dispute_wakeup signaled — running auto_confiscate immediately"
                    );
                    // Hard timeout matches the periodic batch's 10s
                    // budget so a stuck cosig fetch can't hang the
                    // event-driven path.
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        node.auto_confiscate(),
                    )
                    .await;
                }
            });
        }

        tokio::spawn(Arc::clone(self).watch_one_signature_tiers());

        // One-shot startup catch-up: adopt any newer cosigned seqs the relay has
        // for ledgers WE operate (local state may have regressed on restart).
        // Backgrounded so the paginated relay fetches don't delay the main loop;
        // it advances the shared Arc in place, so the operator resumes writing
        // from the real tip once it lands.
        {
            let node = Arc::clone(self);
            tokio::spawn(async move {
                node.catch_up_owned_ledgers_at_startup().await;
                // for good: a ledger opened later, while its relays could not be read, is unread too
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    let unread: Vec<String> =
                        node.handler.own_unread.lock().unwrap().keys().cloned().collect();
                    for lid in unread {
                        let _ = node.catch_up_owned_ledger(&lid).await;
                    }
                }
            });
        }

        self.dispute_faults();

        // Actor outbox drainer. `Node::new` parks the rx because the
        // drainer needs `Arc<Node>` for `request_cosign` /
        // `broadcast_ledger_update` callbacks that don't exist until
        // `Self` is constructed. Pick it up here with
        // `Arc::clone(self)` in scope and route every actor-emitted
        // event to its real handler.
        if let Some(rx) = self.actor_outbox_rx.lock().unwrap().take() {
            let node = Arc::clone(self);
            tokio::spawn(async move {
                use super::ledger_actor::LedgerOutbound;
                let mut rx = rx;
                while let Some((lid, ev)) = rx.recv().await {
                    let lid_short = &lid[..16.min(lid.len())];
                    match ev {
                        LedgerOutbound::MaybeConfiscate { ledger_id } => {
                            tracing::debug!(
                                "actor_outbox[{}…] MaybeConfiscate for {}… — waking dispute pipeline",
                                lid_short,
                                &ledger_id[..16.min(ledger_id.len())]
                            );
                            node.dispute_wakeup.notify_one();
                        }
                        LedgerOutbound::Conflict { update } => node.report_conflict(&lid, &update),
                        LedgerOutbound::Broadcast { update, reply } => {
                            // Fire-and-forget when reply is None;
                            // sync (await event id) when set. Always
                            // spawn so a slow relay can't stall the
                            // drainer.
                            let node = Arc::clone(&node);
                            let lid = lid.clone();
                            tokio::spawn(async move {
                                // Broadcast via the timestamp-aware
                                // variant so we can record the
                                // Nostr `created_at` the builder
                                // picked. Any future re-broadcast
                                // of the same SignedLedgerUpdate
                                // (e.g. via a peer's resync request)
                                // will pin to this timestamp and the
                                // relay will dedupe on event id.
                                let res =
                                    node.nostr.broadcast_ledger_update_at(&update, None).await;
                                match &res {
                                    Ok((_event_id, used_ts)) => {
                                        // Record + persist the minted timestamp so a
                                        // re-broadcast after restart reuses it (stable
                                        // event id → relay dedupe).
                                        node.handler.record_created_at(
                                            &lid,
                                            update.content_hash,
                                            *used_ts,
                                        );
                                        tracing::trace!(
                                            "actor_outbox[{}…] Broadcast seq={} ok",
                                            &lid[..16.min(lid.len())],
                                            update.sequence_number
                                        );
                                    }
                                    Err(e) => tracing::warn!(
                                        "actor_outbox[{}…] Broadcast seq={} failed: {}",
                                        &lid[..16.min(lid.len())],
                                        update.sequence_number,
                                        e
                                    ),
                                }
                                if let Some(reply) = reply {
                                    let _ = reply
                                        .send(res.map(|(id, _ts)| id).map_err(|e| e.to_string()));
                                }
                            });
                        }
                        LedgerOutbound::RequestCosig { update, reply, .. } => {
                            // Cosig collection talks to peers over
                            // Nostr; spawn so the drainer doesn't
                            // serialize on a multi-second round-trip.
                            let node = Arc::clone(&node);
                            let lid = lid.clone();
                            tokio::spawn(async move {
                                // QuorumBegin only: a cosign timeout on the
                                // FIRST round is usually a member that hasn't
                                // ingested the staged-quorum history yet — and
                                // that same failed round marks the member
                                // stale, triggering its immediate gap-fill
                                // (see cosign.rs stale_joined_ledgers). The
                                // draft is not yet operator-signed (the actor
                                // signs after the cosignatures are in), so
                                // re-running the message round is free; give
                                // the member's refetch a chance instead of
                                // stranding the activation tx on-chain.
                                //
                                // Before each attempt, and after a stale-height
                                // refusal, the round asks whether the draft has
                                // fallen behind the cosigners' window: then it
                                // answers `CosignFailure::Stale` and the actor
                                // re-stages it at our tip instead of resending
                                // the same bytes (cosign_restage; regtest
                                // 1121-101522).
                                let is_quorum_begin = matches!(
                                    deposits_core::LedgerOperation::tlv_decode(&update.message),
                                    Ok(deposits_core::LedgerOperation::QuorumBegin { .. })
                                );
                                let result = super::cosign_restage::drive_cosign_round(
                                    &update,
                                    is_quorum_begin,
                                    || node.wallet.get_block_height().unwrap_or(0),
                                    || node.request_cosign_typed(&lid, &update),
                                    tokio::time::Duration::from_secs(8),
                                )
                                .await;

                                if let Err(ref e) = result {
                                    tracing::warn!(
                                        "actor_outbox[{}…] RequestCosig seq={} failed: {}",
                                        &lid[..16.min(lid.len())],
                                        update.sequence_number,
                                        e
                                    );
                                }
                                let _ = reply.send(result);
                            });
                        }
                    }
                }
                tracing::info!("actor_outbox drainer: all actors gone, exiting");
            });
        }

        // Track last ledger reload time
        let mut last_reload = tokio::time::Instant::now();
        let reload_interval = if self.fast_poll {
            tokio::time::Duration::from_secs(2)
        } else {
            tokio::time::Duration::from_secs(5)
        };

        // Track last request poll time (fallback for missed subscription events)
        let mut last_poll = tokio::time::Instant::now();
        let poll_inflight = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Relay-deaf guard: re-issue the global subscription on relay reconnect,
        // plus a slow heartbeat as a backstop for silent REQ drops (where the
        // socket stays up but the relay forgot our subscription).
        let mut was_relay_connected = true;
        let mut last_sub_refresh = tokio::time::Instant::now();
        let poll_interval = tokio::time::Duration::from_secs(30); // Safety net only — subscriptions handle real-time delivery

        // Track last periodic tasks time (wallet sync, auto-complete deposits, etc.)
        let mut last_periodic = tokio::time::Instant::now();
        let periodic_interval = if self.fast_poll {
            tokio::time::Duration::from_secs(5)
        } else {
            tokio::time::Duration::from_secs(60)
        };

        // Full wallet sync is expensive (~40 HTTP requests to Electrs).
        // Run it much less frequently than the periodic tasks.
        let mut last_wallet_sync = tokio::time::Instant::now();
        let wallet_sync_interval = if self.fast_poll {
            tokio::time::Duration::from_secs(30)
        } else {
            tokio::time::Duration::from_secs(60)
        };

        // Ensure every operator ledger stays advertised (Kind 39100). Startup
        // already runs this once; the periodic pass is self-healing — it
        // publishes a first ad for any ledger that has never been advertised
        // (e.g. a hub-bootstrapped cluster, otherwise invisible to wallets and
        // the explorer) and refreshes the rest. Heavier than the per-cycle
        // remirror (fetch+publish per ledger), so it runs on a slow cadence and
        // is spawned so it never blocks the loop.
        let mut last_advertise = tokio::time::Instant::now();
        let advertise_interval = if self.fast_poll {
            tokio::time::Duration::from_secs(20)
        } else {
            tokio::time::Duration::from_secs(600)
        };

        // What the relays lack of our ledgers (see `node::heal`): at the start, as soon as we are
        // connected, and then again and again. Spawned, so that it never blocks the loop.
        let mut last_gap_check = None;
        let gap_interval = if self.fast_poll {
            tokio::time::Duration::from_secs(30)
        } else {
            tokio::time::Duration::from_secs(300)
        };

        if self.fast_poll {
            tracing::info!(
                "Fast poll mode enabled: periodic=5s, wallet_sync=30s, poll=30s, reload=2s"
            );
        }

        // Adaptive timeout: short when busy (more requests likely coming),
        // longer when idle (save CPU). Starts idle.
        let mut had_requests_last_iteration = false;

        let mut loop_iteration: u64 = 0;
        loop {
            let loop_start = std::time::Instant::now();
            loop_iteration += 1;

            // Watchdog: log every 100th iteration so we can see if the loop is running
            if loop_iteration.is_multiple_of(100) {
                tracing::debug!("run loop iteration {}", loop_iteration);
            }

            // Full wallet sync (every 30s fast / 60s normal) — expensive, ~40 blocking
            // HTTP requests, each with a 60 s timeout. Off the loop, one at a time: inline,
            // a busy chain backend stalled the loop for minutes and every request routed
            // through it (consent, cosign responses) timed out (regtest, 2026-10-03).
            if last_wallet_sync.elapsed() >= wallet_sync_interval {
                if !self
                    .wallet_sync_running
                    .load(std::sync::atomic::Ordering::Acquire)
                {
                    let node = Arc::clone(self);
                    tokio::task::spawn_blocking(move || {
                        if let Some(Err(e)) = node.sync_wallet_exclusive() {
                            tracing::warn!("Full wallet sync failed: {}", e);
                        }
                    });
                }
                last_wallet_sync = tokio::time::Instant::now();
            }

            // Self-healing ledger advertisement (every 10 min, spawned).
            if last_advertise.elapsed() >= advertise_interval {
                let node = Arc::clone(self);
                tokio::spawn(async move {
                    crate::node_cli::republish_ledger_advertisements(&node).await;
                });
                last_advertise = tokio::time::Instant::now();
            }

            if last_gap_check.is_none_or(|at: tokio::time::Instant| at.elapsed() >= gap_interval) {
                let node = Arc::clone(self);
                tokio::spawn(async move {
                    node.fill_relay_gaps().await;
                });
                last_gap_check = Some(tokio::time::Instant::now());
            }

            // Periodic tasks (every 5s fast / 60s normal)
            if last_periodic.elapsed() >= periodic_interval {
                let periodic_start = std::time::Instant::now();
                tracing::debug!("[CANARY] entering periodic section (v2-timeout-all)");
                // Block height sync (2 blocking HTTP requests): off the loop, one at a time.
                if !self
                    .height_sync_running
                    .swap(true, std::sync::atomic::Ordering::AcqRel)
                {
                    let node = Arc::clone(self);
                    tokio::task::spawn_blocking(move || {
                        if let Err(e) = node.sync_block_height() {
                            tracing::warn!("Block height sync failed: {}", e);
                        }
                        node.height_sync_running
                            .store(false, std::sync::atomic::Ordering::Release);
                    });
                }

                // Withdraw expiry disputes whose quorum came back. Its
                // confiscation check pages the ledger's history from the relay,
                // which on a deep ledger outlasts the 10 s cap on the periodic
                // tasks below; so it runs on its own, one run at a time.
                if !self
                    .expiry_stand_down_running
                    .swap(true, std::sync::atomic::Ordering::AcqRel)
                {
                    let node = Arc::clone(self);
                    tokio::spawn(async move {
                        // A loser yield we published but never recorded (before b758991): adopt
                        // the exact relay bytes so the fork concludes and its pledge is free.
                        node.reconcile_published_yields().await;
                        // Write-ahead: what was saved and never published goes out, as saved.
                        node.publish_pending_updates().await;
                        if let Err(e) = node.republish_under_our_operator_key().await {
                            tracing::warn!("our old updates under our operator key: {e}; trying again");
                        }
                        node.stand_down_reestablished_expiry_disputes().await;
                        node.expiry_stand_down_running
                            .store(false, std::sync::atomic::Ordering::Release);
                    });
                }

                // Spawn cosign-heavy periodic tasks as background work so the main
                // loop stays free to pump events and route cosign responses.
                // These tasks call sign_and_broadcast → request_cosign, which needs
                // the main loop to be running to route responses via process_events.
                {
                    let node = Arc::clone(self);
                    tokio::spawn(async move {
                        macro_rules! timed_periodic {
                            ($name:expr, $call:expr) => {
                                match tokio::time::timeout(
                                    std::time::Duration::from_secs(10),
                                    $call,
                                )
                                .await
                                {
                                    Ok(()) => {}
                                    Err(_) => tracing::error!(
                                        "Periodic task '{}' timed out after 10s",
                                        $name
                                    ),
                                }
                            };
                        }
                        timed_periodic!("auto_complete_deposits", node.auto_complete_deposits());
                        timed_periodic!(
                            "auto_credit_received_payments",
                            node.auto_credit_received_payments()
                        );
                        timed_periodic!(
                            "auto_complete_outbound_payments",
                            node.auto_complete_outbound_payments()
                        );
                        timed_periodic!(
                            "auto_complete_withdrawals",
                            node.auto_complete_withdrawals()
                        );
                        timed_periodic!("auto_collect_fees", node.auto_collect_fees());
                        timed_periodic!("auto_timeout_transfers", node.auto_timeout_transfers());
                        timed_periodic!("auto_quorum_refresh", node.auto_quorum_refresh());
                        timed_periodic!(
                            "auto_drip_self_liquidity",
                            node.auto_drip_self_liquidity()
                        );

                        // Auto-expire old deposit offers
                        if let Ok(expired) = node.check_expired_offers() {
                            if !expired.is_empty() {
                                tracing::info!("Expired {} deposit offers", expired.len());
                            }
                        }

                        // Dispute-related periodic tasks
                        timed_periodic!(
                            "auto_dispute_expired_quorums",
                            node.auto_dispute_expired_quorums()
                        );
                        // Untimed: its collateral scans retry for up to a
                        // minute. One pass at a time.
                        {
                            static REARM_RUNNING: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            if !REARM_RUNNING.swap(true, std::sync::atomic::Ordering::AcqRel) {
                                let node = Arc::clone(&node);
                                tokio::spawn(async move {
                                    // Cleared on drop, so a panicking pass
                                    // does not stop the next one.
                                    struct Done;
                                    impl Drop for Done {
                                        fn drop(&mut self) {
                                            REARM_RUNNING
                                                .store(false, std::sync::atomic::Ordering::Release);
                                        }
                                    }
                                    let _done = Done;
                                    node.auto_rearm_disputes().await;
                                });
                            }
                        }
                        timed_periodic!(
                            "auto_lottery_claim_or_yield",
                            node.auto_lottery_claim_or_yield()
                        );
                        // DEP-06 Phase 4 re-arm rounds (rearm.rs): arm, propose, reveal, claim.
                        // One pass at a time; each dispute at most every 30 s.
                        {
                            static DRIVE_REARMS_RUNNING: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            if !DRIVE_REARMS_RUNNING.swap(true, std::sync::atomic::Ordering::AcqRel)
                            {
                                let node = Arc::clone(&node);
                                tokio::spawn(async move {
                                    struct Done;
                                    impl Drop for Done {
                                        fn drop(&mut self) {
                                            DRIVE_REARMS_RUNNING
                                                .store(false, std::sync::atomic::Ordering::Release);
                                        }
                                    }
                                    let _done = Done;
                                    node.drive_rearms().await;
                                });
                            }
                        }
                        timed_periodic!("retry_fork_publications", node.retry_fork_publications());
                        // Untimed and one pass at a time: it reads who acted to the end.
                        {
                            static DERELICT_RUNNING: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            if !DERELICT_RUNNING.swap(true, std::sync::atomic::Ordering::AcqRel) {
                                let node = Arc::clone(&node);
                                tokio::spawn(async move {
                                    struct Done;
                                    impl Drop for Done {
                                        fn drop(&mut self) {
                                            DERELICT_RUNNING
                                                .store(false, std::sync::atomic::Ordering::Release);
                                        }
                                    }
                                    let _done = Done;
                                    node.auto_report_derelict_members().await;
                                });
                            }
                        }
                        // Untimed and one pass at a time: it reads blocks.
                        {
                            static VAULT_WATCH_RUNNING: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            if !VAULT_WATCH_RUNNING.swap(true, std::sync::atomic::Ordering::AcqRel)
                            {
                                let node = Arc::clone(&node);
                                tokio::spawn(async move {
                                    struct Done;
                                    impl Drop for Done {
                                        fn drop(&mut self) {
                                            VAULT_WATCH_RUNNING
                                                .store(false, std::sync::atomic::Ordering::Release);
                                        }
                                    }
                                    let _done = Done;
                                    // First: the watch may wait long on a chain that does not answer.
                                    node.answer_spend_challenges().await;
                                    node.note_relays_gone().await;
                                    node.weed_outbox().await;
                                    // Neither asks anything of the chain.
                                    node.read_missed_proofs().await;
                                    node.mend_manifests(false).await;
                                    node.drive_vault_watch().await;
                                    node.drive_migration_watch().await;
                                    node.drive_obligation_watch().await;
                                });
                            }
                        }
                        // On its own: behind the watches above it waited many minutes for its turn
                        // on a node with long ledgers (signet D, H and J: not once in 17 minutes),
                        // and a rotation recorded and not executed is the most urgent thing here.
                        {
                            static ROTATIONS_RUNNING: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            if !ROTATIONS_RUNNING.swap(true, std::sync::atomic::Ordering::AcqRel) {
                                let node = Arc::clone(&node);
                                tokio::spawn(async move {
                                    struct Done;
                                    impl Drop for Done {
                                        fn drop(&mut self) {
                                            ROTATIONS_RUNNING
                                                .store(false, std::sync::atomic::Ordering::Release);
                                        }
                                    }
                                    let _done = Done;
                                    node.rebroadcast_inflight_rotations().await;
                                });
                            }
                        }
                        timed_periodic!("auto_confiscate", node.auto_confiscate());
                        timed_periodic!(
                            "auto_reveal_on_confiscation",
                            node.auto_reveal_on_confiscation()
                        );
                        timed_periodic!("auto_post_win_cleanup", node.auto_post_win_cleanup());
                        node.drive_acquisition_rotations();

                        // Reload allowlist (non-async, fast)
                        node.reload_allowlist();

                        // Publish price oracle (~every periodic cycle)
                        node.publish_price_oracle().await;

                        // Re-mirror advertisements to durable relay (handles relay restarts)
                        node.nostr.remirror_advertisements().await;
                    });
                }

                // Drain and log events
                let events = self.handler.drain_events();
                for event in events {
                    tracing::info!("Protocol event: {:?}", event);
                }

                // Two-generation cleanup for processed_requests.
                // Swap current → prev each period. Lookups check both generations,
                // so no entry is lost within the last period. This prevents
                // reprocessing of transfer_lock/transfer_complete (one-time nonces)
                // while capping memory at ~2 periods of entries.
                {
                    let mut current = self.processed_requests.lock().unwrap();
                    let mut prev = self.processed_requests_prev.lock().unwrap();
                    metrics::set_processed_requests_current(current.len());
                    metrics::set_processed_requests_prev(prev.len());
                    if current.len() > 1_000 {
                        let cur_len = current.len();
                        let prev_len = prev.len();
                        *prev = std::mem::take(&mut *current);
                        tracing::debug!(
                            "Rotated processed_requests: current={} -> prev (dropped {} old)",
                            cur_len,
                            prev_len
                        );
                    }
                }

                // Two-generation cleanup for sent_events (same pattern as processed_requests).
                // Prevents the atomic clear() bug where wiping all entries at once creates
                // a window for reprocessing our own broadcast events.
                {
                    let mut current = self.sent_events.lock().unwrap();
                    let mut prev = self.sent_events_prev.lock().unwrap();
                    if current.len() > 1_000 {
                        *prev = std::mem::take(&mut *current);
                    }
                }

                // Rotate notification-level dedup set
                self.nostr.rotate_seen_events();

                // Cap joined ledger histories in RAM to prevent unbounded memory
                // growth. This is a RAM-only backstop: `compact_ledger` already
                // caps in-memory history for every ledger (owned AND joined —
                // `ledgers_needing_compaction` is not owner-filtered) and never
                // truncates the durable on-disk JSONL. This drain must NOT shrink
                // disk either — it only mutates the in-memory Vec; the full chain
                // stays on disk via `persist_ledger_to_disk` (append-only). Kept
                // at the same ceiling as the owned cap (`HISTORY_RETAIN`, 50k) so
                // joined replicas keep as much of the recent chain hot in RAM as
                // owned ledgers do; the on-disk copy is always complete regardless.
                // Like compaction it drops only updates already written
                // (`cap_history`); a bare drain here would take unwritten ones
                // with it.
                if let Ok(ledgers) = self.handler.ledgers.try_lock() {
                    const JOINED_HISTORY_RETAIN: usize = 50_000;
                    for (lid, arc) in ledgers.iter() {
                        let before = arc.read().unwrap().history.len();
                        if before > JOINED_HISTORY_RETAIN * 2 {
                            let after = self.handler.cap_history(lid, arc, JOINED_HISTORY_RETAIN);
                            tracing::debug!(
                                "Truncated history for {}: {} -> {} entries",
                                &lid[..16.min(lid.len())],
                                before,
                                after
                            );
                        }
                    }
                }

                metrics::record_run_loop_phase("periodic", periodic_start.elapsed());
                last_periodic = tokio::time::Instant::now();
            }

            // Discover new/updated ledger files and refresh quorum membership cache
            if last_reload.elapsed() >= reload_interval {
                tracing::debug!("[CANARY] entering reload section (v2-timeout-all)");
                // Pre-check: skip entire reload if ledgers lock is contended
                // (orphaned JoinSet tasks may still hold it after abort_all+drain timeout).
                if self.handler.ledgers.try_lock().is_err() {
                    tracing::warn!("reload section: ledgers lock contended, skipping this cycle");
                    last_reload = tokio::time::Instant::now();
                } else {
                    let reload_start = std::time::Instant::now();
                    // Per-step timings, logged when the whole reload is slow, so a
                    // slow reload names the step that made it slow.
                    let mut reload_mark = std::time::Instant::now();
                    let mut reload_steps: Vec<(&'static str, u128)> = Vec::new();
                    macro_rules! reload_step {
                        ($name:expr) => {{
                            reload_steps.push(($name, reload_mark.elapsed().as_millis()));
                            reload_mark = std::time::Instant::now();
                        }};
                    }
                    let discovered = self.handler.discover_new_ledgers();
                    if discovered > 0 {
                        // Force-invalidate: external process changed ledger files
                        self.invalidate_joined_ledger_cache();
                    }
                    // Otherwise, get_joined_ledger_ids() self-validates via version check
                    reload_step!("discover");

                    // Single pass over ledgers: collect IDs, emit metrics, gather event store keys.
                    // This avoids two separate iterations and eliminates the nested
                    // event_store + ledgers lock that risked deadlock with catch_up paths.
                    let mut all_ledger_ids = self.get_joined_ledger_ids();
                    let mut owned_ids = Vec::new();
                    let mut tip_queries: Vec<(String, [u8; 32], bitcoin::secp256k1::PublicKey)> =
                        Vec::new();
                    {
                        let ledgers = match self.handler.ledgers.try_lock() {
                            Ok(l) => l,
                            Err(_) => {
                                tracing::warn!(
                                    "reload section: ledgers lock contended, skipping this cycle"
                                );
                                last_reload = tokio::time::Instant::now();
                                continue;
                            }
                        };
                        metrics::set_ledger_count(ledgers.len());
                        let mut total_balance_sats: u64 = 0;
                        let mut total_history_bytes: u64 = 0;
                        for (ledger_id, ledger_arc) in ledgers.iter() {
                            let ledger = ledger_arc.read().unwrap();
                            if self.is_me(&ledger.operator_key()) {
                                all_ledger_ids.push(ledger_id.clone());
                                owned_ids.push(ledger.ledger_id_hex());
                            }
                            let hist_len = ledger.history.len();
                            metrics::set_ledger_history_length(ledger_id, hist_len);
                            // ~570 bytes per entry (370 struct + ~200 avg message Vec)
                            total_history_bytes += hist_len as u64 * 570;
                            // Emit per-ledger and per-deposit balance metrics
                            let mut ledger_balance_sats: u64 = 0;
                            for (dep_id_bytes, deposit) in &ledger.state.deposits {
                                let balance_sats = deposit.balance / 1000;
                                ledger_balance_sats += balance_sats;
                                let dep_id = hex::encode(dep_id_bytes);
                                metrics::set_deposit_balance_sats(&dep_id, balance_sats);
                            }
                            metrics::set_ledger_deposit_balance_sats(
                                ledger_id,
                                ledger_balance_sats,
                            );
                            total_balance_sats += ledger_balance_sats;
                            tip_queries.push((
                                ledger_id.clone(),
                                ledger.state.ledger_id,
                                ledger.state.parent_pubkey,
                            ));
                        }
                        metrics::set_total_deposit_balance_sats(total_balance_sats);
                        metrics::set_history_memory_estimate_bytes(total_history_bytes);
                    }
                    reload_step!("ledger_metrics");

                    // Emit event store validated tips — separate lock, no nesting
                    {
                        let store = self.handler.event_store.lock().unwrap();
                        for (ledger_id, ledger_id_bytes, parent_pubkey) in &tip_queries {
                            if let Some(tip) = store.validated_tip(ledger_id_bytes, parent_pubkey) {
                                metrics::set_event_store_validated_tip(ledger_id, tip);
                            }
                        }
                    }

                    // Update interested ledgers + poll filter
                    self.nostr
                        .set_interested_ledgers(all_ledger_ids.iter().cloned());
                    self.nostr.set_request_ledger_filter(all_ledger_ids.clone());
                    reload_step!("store_tips_filters");

                    // Auto-import joined ledgers from Nostr (so we can validate their updates)
                    let joined_ids = self.get_joined_ledger_ids();
                    if !joined_ids.is_empty() {
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            self.auto_import_joined_ledgers(&joined_ids),
                        )
                        .await
                        {
                            Ok(()) => {}
                            Err(_) => {
                                tracing::error!("auto_import_joined_ledgers timed out after 10s")
                            }
                        }
                    }
                    reload_step!("auto_import");
                    self.relay_walks.expire();

                    // Subscribe with compacted global filters (5 filters instead of 36+ per-ledger).
                    // Per-ledger filtering happens in-process via interested_ledgers.
                    //
                    // Re-issue the subscription on relay reconnect (and on a 60s
                    // backstop for silent drops) so the daemon can't go
                    // "relay-deaf" — publishing ads but answering nothing.
                    // subscribe_global() no-ops once subscribed, so it can't
                    // self-heal a dropped REQ on its own.
                    {
                        let connected = self.nostr.any_relay_connected().await;
                        let reconnected = connected && !was_relay_connected;
                        was_relay_connected = connected;
                        let backstop_due =
                            last_sub_refresh.elapsed() >= std::time::Duration::from_secs(60);
                        let r = if reconnected || backstop_due {
                            last_sub_refresh = tokio::time::Instant::now();
                            if reconnected {
                                tracing::info!(
                                    "relay reconnected — refreshing global subscription"
                                );
                            }
                            tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                self.nostr.refresh_global_subscription(),
                            )
                            .await
                        } else {
                            tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                self.nostr.subscribe_global(),
                            )
                            .await
                        };
                        match r {
                            Ok(Err(e)) => tracing::debug!("Global subscribe failed: {}", e),
                            Err(_) => {
                                tracing::error!("subscribe/refresh global timed out after 5s")
                            }
                            _ => {}
                        }
                    }

                    reload_step!("subscribe");

                    // Background gap-fill for stale joined ledgers.
                    // Try event store first (free, in-memory), then fall back to relay fetch
                    // (one per cycle, 30s cooldown per ledger) for post-restart recovery.
                    // A ledger with a live gap (`early_updates`) does not wait behind those
                    // refreshes, nor take their turn: it has a fetch per cycle of its own.
                    {
                        let mut stale_ids: Vec<String> = {
                            let mut stale = self.stale_joined_ledgers.lock().unwrap();
                            stale.drain().collect()
                        };
                        let live = self.live_gaps();
                        let queued: std::collections::HashSet<_> =
                            stale_ids.iter().cloned().collect();
                        stale_ids.extend(live.difference(&queued).cloned());
                        // Healthy ledgers first: one relay fetch a cycle, and a ledger whose
                        // fetch keeps failing must not be the one that takes it.
                        super::early_updates::fill_order(
                            &mut stale_ids,
                            &live,
                            &relay_fetch_failures().lock().unwrap(),
                            &self.last_relay_fetch_times.lock().unwrap(),
                        );

                        // [routine, live]
                        let mut relay_fetched_this_cycle = [false; 2];
                        let relay_cooldown = Self::RELAY_FETCH_COOLDOWN;

                        for stale_id in &stale_ids {
                            // Only a ledger id names relay history; a fork tracking key
                            // (`<id>_<seq>_<pk>`) reaching the stale set failed its fetch
                            // and was re-queued every cycle. Drop it.
                            if stale_id.len() != 64 {
                                continue;
                            }
                            // Try event store first (free, in-memory)
                            let caught_up = self.catch_up_ledger_from_event_store(stale_id);
                            if caught_up > 0 {
                                tracing::debug!(
                                    "Background gap-fill: ledger {}... +{} events from event store",
                                    &stale_id[..16.min(stale_id.len())],
                                    caught_up,
                                );
                                metrics::record_gap_fill("from_store");
                                continue; // Resolved — don't re-queue
                            }

                            // Event store empty (typical after restart). Try relay fetch
                            // — one per cycle to avoid blocking the run loop.
                            let lane = usize::from(live.contains(stale_id));
                            if !relay_fetched_this_cycle[lane] {
                                let should_fetch = {
                                    let failed = relay_fetch_failures()
                                        .lock()
                                        .unwrap()
                                        .get(stale_id)
                                        .copied()
                                        .unwrap_or(0);
                                    let cooldown = relay_fetch_backoff(relay_cooldown, failed);
                                    let times = self.last_relay_fetch_times.lock().unwrap();
                                    match times.get(stale_id) {
                                        Some(last) => last.elapsed() >= cooldown,
                                        None => true,
                                    }
                                };

                                if should_fetch {
                                    relay_fetched_this_cycle[lane] = true;
                                    self.last_relay_fetch_times
                                        .lock()
                                        .unwrap()
                                        .insert(stale_id.clone(), std::time::Instant::now());

                                    let local_seq = {
                                        let ledgers = self.handler.ledgers.lock().unwrap();
                                        ledgers
                                            .get(stale_id)
                                            .map(|arc| arc.read().unwrap().next_sequence())
                                            .unwrap_or(0)
                                    };

                                    // Off the run loop: a deep ledger's fetch must never hold up
                                    // requests and cosign replies behind it (25 s reloads with
                                    // cosigns dropped as stale, signet soak 2026-10-24). One fetch
                                    // per ledger in flight; the task re-queues on failure.
                                    static INFLIGHT: std::sync::OnceLock<
                                        std::sync::Mutex<std::collections::HashSet<String>>,
                                    > = std::sync::OnceLock::new();
                                    let inflight = INFLIGHT.get_or_init(Default::default);
                                    if !inflight.lock().unwrap().insert(stale_id.clone()) {
                                        continue; // already being fetched
                                    }
                                    let node = Arc::clone(self);
                                    let stale_id = stale_id.clone();
                                    tokio::spawn(async move {
                                        struct Done(String);
                                        impl Drop for Done {
                                            fn drop(&mut self) {
                                                if let Some(m) = INFLIGHT.get() {
                                                    m.lock().unwrap().remove(&self.0);
                                                }
                                            }
                                        }
                                        let _done = Done(stale_id.clone());
                                        match tokio::time::timeout(
                                            std::time::Duration::from_secs(120),
                                            node.catch_up_joined_ledger(&stale_id, true),
                                        )
                                        .await
                                        {
                                            Err(_) => {
                                                // The next goes on from the pages it left.
                                                if !node.relay_walks.unfinished(&stale_id) {
                                                    note_relay_fetch_failure(&stale_id);
                                                }
                                                tracing::error!(
                                                    "reimport_joined_ledger timed out for {}...",
                                                    &stale_id[..16.min(stale_id.len())]
                                                );
                                                // Re-queue for next cycle
                                                node.stale_joined_ledgers
                                                    .lock()
                                                    .unwrap()
                                                    .insert(stale_id.clone());
                                            }
                                            Ok(Ok(())) => {
                                                let new_seq = {
                                                    let ledgers =
                                                        node.handler.ledgers.lock().unwrap();
                                                    ledgers
                                                        .get(&stale_id)
                                                        .map(|arc| {
                                                            arc.read().unwrap().next_sequence()
                                                        })
                                                        .unwrap_or(0)
                                                };
                                                // Nothing new, and updates past our tip still
                                                // held: the relay lacks the ones between.
                                                if new_seq <= local_seq
                                                    && node.live_gaps().contains(&stale_id)
                                                {
                                                    note_relay_fetch_failure(&stale_id);
                                                } else {
                                                    relay_fetch_failures()
                                                        .lock()
                                                        .unwrap()
                                                        .remove(&stale_id);
                                                }
                                                tracing::debug!(
                                                "Background gap-fill: relay fetch succeeded for {}... (seq {} -> {})",
                                                &stale_id[..16.min(stale_id.len())], local_seq, new_seq,
                                            );
                                                if new_seq > local_seq {
                                                    metrics::record_gap_fill("from_relay");
                                                    // Persist the updated ledger
                                                    node.dirty_ledgers
                                                        .lock()
                                                        .unwrap()
                                                        .insert(stale_id.clone());
                                                    return; // Resolved — don't re-queue
                                                }
                                                // Relay had no new events — ask operator to re-broadcast.
                                                // Only resync every 5 minutes to avoid spamming.
                                                // Only for a gap its operator's own signature shows: a routine
                                                // refresh that finds nothing new is no reason to ask.
                                                let should_resync = node
                                                    .live_gaps()
                                                    .contains(&stale_id)
                                                    && node.resync_due(&stale_id);
                                                if should_resync {
                                                    tracing::info!(
                                                    "Background gap-fill: relay had no new events for {}..., requesting resync",
                                                    &stale_id[..16.min(stale_id.len())],
                                                );
                                                    metrics::record_gap_fill("relay_empty");
                                                    let _ = tokio::time::timeout(
                                                        std::time::Duration::from_secs(5),
                                                        node.send_resync_request_if_needed(
                                                            &stale_id,
                                                        ),
                                                    )
                                                    .await;
                                                } else {
                                                    tracing::debug!(
                                                    "Background gap-fill: relay empty for {}..., resync on cooldown",
                                                    &stale_id[..16.min(stale_id.len())],
                                                );
                                                }
                                                // Local tip == relay tip. Drop from the stale set;
                                                // the inbound path (inbound.rs) will re-mark it
                                                // stale if a future event arrives with a sequence
                                                // gap. Without this, every joined ledger gets
                                                // re-fetched every RELAY_FETCH_COOLDOWN forever.
                                                return;
                                            }
                                            Ok(Err(e)) => {
                                                let err_str = format!("{}", e);
                                                // Chain break = unbridgeable gap (operator history truncated).
                                                // Don't resync — it will just repeat the same failure.
                                                if err_str.contains("wrong previous_hash")
                                                    || err_str.contains("Chain break")
                                                    || err_str.contains("unbridgeable")
                                                {
                                                    tracing::info!(
                                                    "Background gap-fill: chain break for {}... — dropping from stale queue (gap is unbridgeable)",
                                                    &stale_id[..16.min(stale_id.len())],
                                                );
                                                    metrics::record_gap_fill("chain_break");
                                                    // A live gap asks again by itself: slowly.
                                                    note_relay_fetch_failure(&stale_id);
                                                    return; // Don't re-queue
                                                }
                                                let failed = note_relay_fetch_failure(&stale_id);
                                                tracing::warn!(
                                                "Background gap-fill: relay fetch failed for {}... (failure {}, next try in {:?}): {}",
                                                &stale_id[..16.min(stale_id.len())],
                                                failed,
                                                relay_fetch_backoff(Self::RELAY_FETCH_COOLDOWN, failed),
                                                e,
                                            );
                                                metrics::record_gap_fill("relay_failed");
                                                // Only resync every 5 minutes
                                                let should_resync = node.resync_due(&stale_id);
                                                if should_resync {
                                                    let _ = tokio::time::timeout(
                                                        std::time::Duration::from_secs(5),
                                                        node.send_resync_request_if_needed(
                                                            &stale_id,
                                                        ),
                                                    )
                                                    .await;
                                                }
                                            }
                                        }
                                        // Timed out or failed: try again on a later cycle.
                                        node.stale_joined_ledgers
                                            .lock()
                                            .unwrap()
                                            .insert(stale_id.clone());
                                    });
                                    continue;
                                }
                            }

                            // Re-queue for next cycle. Reaches here when:
                            //   - relay fetch was deferred (cooldown active or another
                            //     ledger took this cycle's single fetch slot)
                            //   - relay fetch failed with a non-chain-break error
                            // The "fetch succeeded but at-tip" and "fetch succeeded with
                            // new events" cases continue earlier; chain breaks and
                            // cosign-pending defers handle their own re-queue / drop.
                            self.stale_joined_ledgers
                                .lock()
                                .unwrap()
                                .insert(stale_id.clone());
                        }

                        let remaining = self.stale_joined_ledgers.lock().unwrap().len();
                        metrics::set_stale_joined_ledgers(remaining);
                    }
                    reload_step!("gap_fill");

                    // Emit event store stats
                    {
                        let store = self.handler.event_store.lock().unwrap();
                        metrics::set_event_store_total(store.len());
                        metrics::set_event_store_unknown(store.unknown_count());
                        metrics::set_event_store_by_parent_size(store.by_parent_len());
                        metrics::set_event_store_evictions(store.evicted_total());
                    }
                    reload_step!("event_store_stats");

                    // Emit process-level metrics (CPU, memory, I/O) + per-thread CPU
                    metrics::emit_process_metrics();
                    reload_step!("process_metrics");
                    metrics::emit_thread_cpu_metrics();
                    reload_step!("thread_cpu_metrics");

                    // Check for paid Lightning invoices — spawn as a task so it doesn't
                    // block the main loop (credit_deposit → sign_and_broadcast → request_cosign
                    // needs the main loop to pump events for response delivery).
                    if !self.pending_invoices.lock().unwrap().is_empty() {
                        let node = Arc::clone(self);
                        tokio::spawn(async move {
                            node.auto_credit_received_payments().await;
                        });
                    }

                    reload_step!("invoices");
                    if reload_start.elapsed() >= std::time::Duration::from_secs(1) {
                        let parts: Vec<String> = reload_steps
                            .iter()
                            .map(|(n, ms)| format!("{}={}ms", n, ms))
                            .collect();
                        tracing::warn!(
                            "[RELOAD_BREAKDOWN] total={}ms {}",
                            reload_start.elapsed().as_millis(),
                            parts.join(" ")
                        );
                    }
                    metrics::record_run_loop_phase("reload", reload_start.elapsed());
                    last_reload = tokio::time::Instant::now();
                } // else (reload body)
            }

            // Poll for recent requests — safety net for missed subscription events.
            // OFF the run loop: the fetch is a relay round trip (up to its 5 s timeout), and
            // inline it stalled every request and cosign reply behind it (ref6, regtest
            // 2026-12-11: a 5 s stall every ~35 s, 143 of them in two hours, and the cosign
            // requests that arrived meanwhile dropped as stale). One poll in flight at a time.
            if last_poll.elapsed() >= poll_interval
                && !poll_inflight.swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                last_poll = tokio::time::Instant::now();
                let node = Arc::clone(self);
                let inflight = Arc::clone(&poll_inflight);
                tokio::spawn(async move {
                    let poll_start = std::time::Instant::now();
                    match node.nostr.fetch_recent_requests(7).await {
                        Ok(requests) => {
                            node.dispatch_polled_requests(requests);
                        }
                        Err(e) => tracing::debug!("request poll failed: {}", e),
                    }
                    metrics::record_run_loop_phase("polling_bg", poll_start.elapsed());
                    inflight.store(false, std::sync::atomic::Ordering::Release);
                });
            }

            // Process subscription notifications — adaptive timeout:
            // 1ms when busy (previous iteration processed requests, more likely coming)
            // 10ms when idle (responsive to cosign requests), 1ms when active
            let events_timeout_ms: u64 = if had_requests_last_iteration { 1 } else { 10 };
            metrics::record_events_timeout_ms(events_timeout_ms);
            let process_events_start = std::time::Instant::now();
            let _ = self
                .nostr
                .process_events_with_timeout(events_timeout_ms)
                .await;
            metrics::record_run_loop_phase("process_events", process_events_start.elapsed());

            // Handle P2P messages
            while let Some(inbound) = self.nostr.try_recv() {
                self.handle_inbound(inbound);
            }

            // Handle ledger requests — persistent per-ledger worker dispatch.
            //
            // Each ledger gets a dedicated mpsc channel and a persistent tokio task.
            // The main loop routes requests to channels. Workers process requests
            // one at a time with zero spawn/reap overhead. Cosign requests are
            // still processed inline (fast, time-critical).
            let subscription_batch_size = {
                let drain_start = std::time::Instant::now();

                // Drain requests from Nostr
                let drain_budget = std::time::Duration::from_millis(5);
                let mut total_drained = 0usize;
                let mut cosign_count = 0usize;

                // Priority lane first: a waiting quorum cosign request is always
                // pulled ahead of wallet requests, so a wallet-request flood
                // can't bury it past its staleness deadline (head-of-line fix).
                while let Some(request) = self
                    .nostr
                    .try_recv_priority_request()
                    .or_else(|| self.nostr.try_recv_request())
                {
                    let already_processed = {
                        let processed = self.processed_requests.lock().unwrap();
                        if processed.contains(&request.event_id) {
                            true
                        } else {
                            self.processed_requests_prev
                                .lock()
                                .unwrap()
                                .contains(&request.event_id)
                        }
                    };
                    if already_processed {
                        if drain_start.elapsed() >= drain_budget {
                            break;
                        }
                        continue;
                    }

                    self.processed_requests
                        .lock()
                        .unwrap()
                        .insert(request.event_id.clone());
                    // Every request at DEBUG; a late one (2 s or more old when the
                    // loop reaches it, a backed-up run loop) at INFO.
                    let age_ms = {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        now.saturating_sub(request.timestamp) * 1000
                    };
                    if age_ms >= 2000 {
                        tracing::info!(
                            "RECV late request: action={}, ledger={}..., sender={}..., age={}ms",
                            request.action,
                            &request.ledger_id[..16.min(request.ledger_id.len())],
                            &request.sender[..12.min(request.sender.len())],
                            age_ms,
                        );
                    } else {
                        tracing::debug!(
                            "RECV request: action={}, ledger={}..., sender={}..., age={}ms",
                            request.action,
                            &request.ledger_id[..16.min(request.ledger_id.len())],
                            &request.sender[..12.min(request.sender.len())],
                            age_ms,
                        );
                    }

                    // Cosign requests: dispatch to per-ledger cosign worker (non-blocking)
                    // These are requests from PARTNERS asking US to co-sign their updates.
                    // Must not block main loop — main loop needs to pump process_events +
                    // drain_responses so our OWN outbound cosign responses get routed.
                    if request.action == "cosign_update"
                        || request.action == "cosign_offer"
                        || request.action == "cosign_invoice"
                    {
                        let lid = self.worker_key(&request.ledger_id);
                        let mut workers = self.cosign_workers.lock().unwrap();
                        let tx = workers.entry(lid.clone()).or_insert_with(|| {
                            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<
                                crate::nostr::LedgerRequest,
                            >();
                            let node = Arc::clone(self);
                            let lid_for_task = lid.clone();
                            tokio::spawn(async move {
                                while let Some(req) = rx.recv().await {
                                    let _ = tokio::time::timeout(
                                        std::time::Duration::from_secs(
                                            Self::COSIGN_WORKER_BUDGET_SECS,
                                        ),
                                        node.handle_ledger_request(req),
                                    )
                                    .await;
                                }
                                tracing::info!(
                                    "Cosign worker exiting for {}...",
                                    &lid_for_task[..16.min(lid_for_task.len())]
                                );
                            });
                            tx
                        });
                        let _ = tx.send(request);
                        cosign_count += 1;
                    } else {
                        // Route to persistent per-ledger worker
                        let lid = self.worker_key(&request.ledger_id);
                        let mut workers = self.ledger_workers.lock().unwrap();
                        let tx = workers.entry(lid.clone()).or_insert_with(|| {
                            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<crate::nostr::LedgerRequest>();
                            let node = Arc::clone(self);
                            let lid_for_task = lid.clone();
                            tokio::spawn(async move {
                                while let Some(req) = rx.recv().await {
                                    let action = req.action.clone();
                                    let event_id = req.event_id.clone();
                                    match tokio::time::timeout(
                                        std::time::Duration::from_secs(30),
                                        node.handle_ledger_request(req),
                                    ).await {
                                        Ok(()) => {},
                                        Err(_) => {
                                            tracing::warn!(
                                                "Request timed out after 30s: ledger={}... action={}, event={}...",
                                                &lid_for_task[..16.min(lid_for_task.len())],
                                                action, &event_id[..16.min(event_id.len())]
                                            );
                                        }
                                    }
                                }
                                tracing::info!("Per-ledger worker exiting for {}...", &lid_for_task[..16.min(lid_for_task.len())]);
                            });
                            tx
                        });
                        if request.action == "consent_request" {
                            // Every winner asks us at a ledger of ours, so one worker's queue
                            // held them all behind the first that had a deep ledger to read.
                            let (node, tx) = (Arc::clone(self), tx.clone());
                            tokio::spawn(async move {
                                node.follow_asker(&request).await;
                                let _ = tx.send(request);
                            });
                        } else if let Err(e) = tx.send(request) {
                            tracing::warn!(
                                "Per-ledger worker channel closed for {}...: {}",
                                &lid[..16.min(lid.len())],
                                e
                            );
                            workers.remove(&lid);
                        }
                        total_drained += 1;
                    }

                    if drain_start.elapsed() >= drain_budget {
                        break;
                    }
                }

                if cosign_count > 0 {
                    tracing::trace!("Processed {} cosign requests (serial)", cosign_count);
                }
                if total_drained > 0 {
                    metrics::record_request_drain_batch_size(total_drained);
                }
                metrics::record_run_loop_phase("drain_requests", drain_start.elapsed());
                total_drained
            };

            // Flush any ledgers modified during request processing

            let flush_start = std::time::Instant::now();
            self.flush_dirty_ledgers();
            metrics::record_run_loop_phase("flush", flush_start.elapsed());

            // Background compaction: check if any ledgers need compaction and spawn
            // a blocking task so the run loop stays free to pump events and cosigns.
            {
                let needs_compaction = self.handler.ledgers_needing_compaction();
                if !needs_compaction.is_empty() {
                    let handler = self.handler.clone();
                    tokio::task::spawn_blocking(move || {
                        for ledger_id in &needs_compaction {
                            if let Err(e) = handler.compact_ledger(ledger_id) {
                                tracing::warn!(
                                    "Background compaction failed for {}: {}",
                                    &ledger_id[..16.min(ledger_id.len())],
                                    e
                                );
                            }
                        }
                    });
                }
            }

            // Handle disputes
            {
                let phase_start = std::time::Instant::now();
                // Bounded per iteration: a flood (one theft fans out to every ledger the
                // signers operate) must not keep the loop from routing responses.
                while phase_start.elapsed() < std::time::Duration::from_secs(2) {
                    let Some(dispute) = self.nostr.try_recv_dispute() else {
                        break;
                    };
                    tracing::info!(
                        "RECV dispute: ledger={}..., reason={}, from={}...",
                        &dispute.ledger_id[..16.min(dispute.ledger_id.len())],
                        dispute.reason,
                        &dispute.disputer_pubkey[..12.min(dispute.disputer_pubkey.len())]
                    );
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        self.handle_dispute(dispute),
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(_) => {
                            tracing::error!("handle_dispute timed out after 5s");
                            break;
                        }
                    }
                }
                metrics::record_run_loop_phase("drain_disputes", phase_start.elapsed());
            }

            // Handle fraud proofs
            {
                let phase_start = std::time::Instant::now();
                while phase_start.elapsed() < std::time::Duration::from_secs(2) {
                    let Some(fp) = self.nostr.try_recv_fraud_proof() else {
                        break;
                    };
                    tracing::info!(
                        "RECV fraud_proof: from={}..., event={}...",
                        &fp.sender[..12.min(fp.sender.len())],
                        &fp.event_id[..16.min(fp.event_id.len())]
                    );
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        self.handle_fraud_proof(fp),
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(_) => {
                            tracing::error!("handle_fraud_proof timed out after 5s");
                            break;
                        }
                    }
                }
                metrics::record_run_loop_phase("drain_fraud_proofs", phase_start.elapsed());
            }

            // Handle responses (for auto-recording attestations)
            {
                let phase_start = std::time::Instant::now();
                while let Some(response) = self.nostr.try_recv_response() {
                    tracing::debug!(
                        "RECV response: request={}..., success={}, error={:?}",
                        &response.request_id[..16.min(response.request_id.len())],
                        response.success,
                        response.error.as_deref().unwrap_or("")
                    );
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        self.handle_ledger_response(response),
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(_) => {
                            tracing::error!("handle_ledger_response timed out after 5s");
                            break;
                        }
                    }
                }
                metrics::record_run_loop_phase("drain_responses", phase_start.elapsed());
            }

            // Handle ledger updates (validate and auto-dispute on invalid)
            {
                let phase_start = std::time::Instant::now();
                while let Some(update) = self.nostr.try_recv_ledger_update() {
                    tracing::debug!(
                        "RECV update: ledger={}..., seq={}",
                        &update.ledger_id[..16.min(update.ledger_id.len())],
                        update.update.sequence_number
                    );
                    self.handle_ledger_update(update).await;
                }
                metrics::record_run_loop_phase("drain_updates", phase_start.elapsed());
            }

            // Updates that arrived early, once the gap before them has closed.
            self.replay_early_updates().await;

            // Fraud proofs parked while our replica was behind, judged again
            // once the updates they rest on have arrived.
            self.rejudge_parked_fraud_proofs().await;
            self.drive_accusations().await;

            // Check for outbound messages (non-blocking)
            while let Ok(outbound) = self.outbound_rx.lock().unwrap().try_recv() {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    self.nostr.send_message(outbound.peer, outbound.message),
                )
                .await
                {
                    Ok(Err(e)) => tracing::error!("Failed to send message: {}", e),
                    Err(_) => {
                        tracing::error!("send_message timed out after 5s");
                        break;
                    }
                    _ => {}
                }
            }

            // Update adaptive timeout: use short timeout next iteration if we
            // processed any requests OR have active spawned tasks (cosign responses
            // need process_events + drain_responses to route to the oneshot channel).
            // With persistent per-ledger workers, always use short timeout when
            // workers exist (they may have in-flight cosign requests needing event pump).
            let has_workers = {
                let workers = self.ledger_workers.lock().unwrap();
                !workers.is_empty()
            };
            had_requests_last_iteration = subscription_batch_size > 0 || has_workers;

            // Record run loop iteration duration
            let loop_elapsed = loop_start.elapsed();
            metrics::record_run_loop_iteration(loop_elapsed);
            if loop_elapsed.as_millis() > 500 {
                tracing::warn!("[SLOW_LOOP] Run loop iteration took {:?}", loop_elapsed);
            }
        }
    }
}

/// Consecutive failed background relay fetches per ledger, reset by a success.
fn relay_fetch_failures() -> &'static std::sync::Mutex<std::collections::HashMap<String, u32>> {
    static M: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, u32>>> =
        std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// Count one more failed fetch of `ledger_id`; returns the new count.
fn note_relay_fetch_failure(ledger_id: &str) -> u32 {
    let mut m = relay_fetch_failures().lock().unwrap();
    let n = m.entry(ledger_id.to_string()).or_insert(0);
    *n = n.saturating_add(1);
    *n
}

/// Longest a failing ledger waits between background relay fetches.
pub(crate) const RELAY_FETCH_MAX_BACKOFF: std::time::Duration =
    std::time::Duration::from_secs(30 * 60);

/// How long a ledger whose last `failures` background fetches failed waits before the next:
/// `base` doubled per failure, at most [`RELAY_FETCH_MAX_BACKOFF`]. A ledger whose import fails
/// the same way every time (three on ref6, regtest 2026-12-11, ~200 failed reimports an hour
/// each) then costs a fetch every half hour, not every 30 s, and the cycle's one relay fetch goes
/// to ledgers that can make progress: ref6 applied seq 6 of b3fe1c56 only at 03:35.
pub(crate) fn relay_fetch_backoff(base: std::time::Duration, failures: u32) -> std::time::Duration {
    base.checked_mul(1u32 << failures.min(16))
        .unwrap_or(RELAY_FETCH_MAX_BACKOFF)
        .min(RELAY_FETCH_MAX_BACKOFF)
}

/// `ours` added to `fetched`, in the place of its copies of the same updates: a copy may list the
/// cosignatures in another order, or carry a key's other parity byte.
fn prefer(
    ours: Vec<deposits_core::SignedLedgerUpdate>,
    fetched: &mut Vec<deposits_core::SignedLedgerUpdate>,
) {
    let hashes: std::collections::HashSet<[u8; 32]> = ours.iter().map(|u| u.chain_hash()).collect();
    fetched.retain(|u| !hashes.contains(&u.chain_hash()));
    fetched.extend(ours);
}

/// What a replica holds, as far as a chain that would replace it is compared with it.
pub(crate) struct Held {
    /// (sequence, chain hash), oldest first.
    chain: Vec<(u64, [u8; 32])>,
    /// Its `QuorumBegin`s and `DisputeAcquire`s: the vault it had at each sequence.
    vaults: Vec<deposits_core::SignedLedgerUpdate>,
}

impl Held {
    pub(crate) fn of(ours: &[deposits_core::SignedLedgerUpdate]) -> Self {
        use deposits_core::vault_spend::{op_is, DISPUTE_ACQUIRE, QUORUM_BEGIN};
        let about_vault = |u: &&deposits_core::SignedLedgerUpdate| {
            op_is(&u.message, QUORUM_BEGIN) || op_is(&u.message, DISPUTE_ACQUIRE)
        };
        Held {
            chain: ours
                .iter()
                .map(|u| (u.sequence_number, u.chain_hash()))
                .collect(),
            vaults: ours.iter().filter(about_vault).cloned().collect(),
        }
    }

    /// The last of our sequences `chain` (from genesis) has the same as we do.
    fn fork_point(&self, chain: &[deposits_core::SignedLedgerUpdate]) -> Option<u64> {
        let same = |(s, h): &&(u64, [u8; 32])| {
            chain
                .get(*s as usize)
                .is_some_and(|u| u.sequence_number == *s && u.chain_hash() == *h)
        };
        self.chain.iter().take_while(same).last().map(|(s, _)| *s)
    }

    /// The first `DisputeAcquire` of `chain` past where it leaves ours, with OUR vault there.
    pub(crate) fn first_new_acquire(
        &self,
        chain: &[deposits_core::SignedLedgerUpdate],
    ) -> Option<(
        Option<super::acquire_binding::Vault>,
        super::acquire_binding::NamedClaim,
    )> {
        let fork = self.fork_point(chain);
        chain
            .iter()
            .filter(|u| fork.is_none_or(|f| u.sequence_number > f))
            .find_map(|u| {
                let (txid, custodian) = super::acquire_binding::acquire_of(u)?;
                let vault = super::acquire_binding::vault_at(&self.vaults, fork?);
                let author = u.operator_id;
                Some((
                    vault,
                    super::acquire_binding::NamedClaim {
                        txid,
                        author,
                        custodian,
                    },
                ))
            })
    }

    /// Why `chain` must not take the place of the replica, if it must not. It may when it goes on
    /// from ours; when custody moved where it leaves ours, by an acquire that `binds` on our own
    /// vault; or when, custody not moved, it reaches at least as far. `acquired` is
    /// [`Self::first_new_acquire`].
    pub(crate) fn refuses(
        &self,
        chain: &[deposits_core::SignedLedgerUpdate],
        acquired: Option<(
            Option<super::acquire_binding::Vault>,
            super::acquire_binding::NamedClaim,
        )>,
        binds: impl Fn(&super::acquire_binding::Vault, &super::acquire_binding::NamedClaim) -> bool,
    ) -> Option<String> {
        let ours = self.chain.last()?.0;
        let fork = self.fork_point(chain);
        if fork == Some(ours) {
            return (chain.last()?.sequence_number == ours)
                .then(|| format!("nothing beyond the seq {ours} we hold"));
        }
        let whole = |(i, u): (usize, &deposits_core::SignedLedgerUpdate)| {
            u.sequence_number == i as u64
        };
        if !chain.iter().enumerate().all(whole) {
            return Some("the chain found skips sequences".into());
        }
        let tip = chain.last().map(|u| u.sequence_number);
        match acquired {
            Some((Some(v), c)) if binds(&v, &c) => None,
            Some((_, c)) => Some(format!(
                "the acquire by {} past seq {fork:?} does not bind on the vault we hold",
                c.author
            )),
            None if tip >= Some(ours) => None,
            None => Some(format!(
                "the chain found ends at seq {tip:?}, ours at {ours}, and custody did not move"
            )),
        }
    }
}

pub(crate) use super::relay_walk::drop_unverified_off;
pub(crate) use deposits_core::chain::{
    best_chain_from_genesis, invalid_update_to_exclude, ledger_open_of, valid_chain_from_genesis,
};

#[cfg(test)]
mod pagination_tests {
    use super::{plan_reimport_page, ReimportPage};

    /// The regression that stranded lagging members: the relay caps each query
    /// far below our requested limit, so a full-but-capped page must NOT be read
    /// as end-of-data. As long as the page brought new events, keep paging.
    #[test]
    fn capped_full_page_keeps_paging() {
        let mut stalls = 0;
        // 500 fresh events (relay cap), requested limit was 5000. Must continue,
        // lowering `until` to the oldest timestamp seen.
        assert_eq!(
            plan_reimport_page(500, Some(1_000), 1, 50, &mut stalls),
            ReimportPage::Continue { until_ts: 1_000 }
        );
        assert_eq!(stalls, 0);
    }

    /// Walking backward eventually re-serves only already-seen boundary events
    /// (fresh == 0). Tolerate a few such stalls, then stop.
    #[test]
    fn stops_after_a_run_of_empty_pages() {
        let mut stalls = 0;
        // Three empty pages still continue (relay might be re-serving a boundary
        // timestamp); the fourth ends it.
        for _ in 0..3 {
            assert_eq!(
                plan_reimport_page(0, Some(42), 5, 50, &mut stalls),
                ReimportPage::Continue { until_ts: 41 }
            );
        }
        assert_eq!(
            plan_reimport_page(0, Some(42), 5, 50, &mut stalls),
            ReimportPage::Stop
        );
    }

    /// A second holding a full page (a heal pass publishes 500 in one second):
    /// the next inclusive-until page is the same one, nothing new. Step below
    /// that second rather than stalling on it and ending the walk there.
    #[test]
    fn a_page_with_nothing_new_steps_past_its_second() {
        let mut stalls = 0;
        assert_eq!(
            plan_reimport_page(500, Some(1_000), 1, 50, &mut stalls),
            ReimportPage::Continue { until_ts: 1_000 }
        );
        assert_eq!(
            plan_reimport_page(0, Some(1_000), 2, 50, &mut stalls),
            ReimportPage::Continue { until_ts: 999 }
        );
        assert_eq!(
            plan_reimport_page(120, Some(990), 3, 50, &mut stalls),
            ReimportPage::Continue { until_ts: 990 }
        );
        assert_eq!(stalls, 0);
    }

    /// A page with new events resets the stall counter, so an intermittent empty
    /// page doesn't prematurely end a long walk.
    #[test]
    fn fresh_events_reset_stall_counter() {
        let mut stalls = 0;
        plan_reimport_page(0, Some(10), 1, 50, &mut stalls); // stall 1
        plan_reimport_page(0, Some(9), 2, 50, &mut stalls); // stall 2
        assert_eq!(stalls, 2);
        plan_reimport_page(500, Some(8), 3, 50, &mut stalls); // progress
        assert_eq!(stalls, 0);
    }

    /// The page cap is a hard safety valve even while events keep arriving.
    #[test]
    fn stops_at_max_pages() {
        let mut stalls = 0;
        assert_eq!(
            plan_reimport_page(500, Some(1), 50, 50, &mut stalls),
            ReimportPage::Stop
        );
    }

    fn upd(
        seq: u64,
        operator_id: bitcoin::secp256k1::PublicKey,
    ) -> deposits_core::SignedLedgerUpdate {
        deposits_core::SignedLedgerUpdate {
            message: Vec::new(),
            message_type: 0x8001,
            operator_id,
            ledger_id: [0u8; 32],
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: [0u8; 32],
            block_height: 0,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        }
    }

    fn key(seed: u8) -> bitcoin::secp256k1::PublicKey {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        PublicKey::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[seed; 32]).unwrap(),
        )
    }

    /// ref3 on ledger C (next seq 67860): the newest pages held 67868..101369
    /// plus a heal pass's republished 17862..24928, and the walk stopped on
    /// those, a page short of 67860..67867. Only the operator's update at our
    /// next sequence means the walk has reached us.
    #[test]
    fn reimport_stops_only_at_the_update_that_bridges_our_tip() {
        use super::reimport_reached_tip;
        let (operator, member) = (key(1), key(2));
        let mut fetched: Vec<_> = (67_868..67_900).map(|s| upd(s, operator)).collect();
        fetched.extend((17_862..17_900).map(|s| upd(s, operator)));
        // our own fork branch at the fork's sequences, same ledger tag
        fetched.extend((67_860..67_864).map(|s| upd(s, member)));
        assert!(!reimport_reached_tip(&fetched, 67_860, &operator));
        fetched.push(upd(67_860, operator));
        assert!(reimport_reached_tip(&fetched, 67_860, &operator));
        // No local ledger: walk the whole chain.
        assert!(!reimport_reached_tip(&fetched, 0, &operator));
        // nor does it matter which form of the operator's key the relay's copy names (DEP-02)
        let mut other = operator.serialize();
        other[0] ^= 1;
        let other = bitcoin::secp256k1::PublicKey::from_slice(&other).unwrap();
        assert!(reimport_reached_tip(&fetched, 67_860, &other));
    }

    /// A view is dropped for a rebuild from genesis only when the fetch can
    /// rebuild one: the newest 240k updates of a 337k-update ledger carry the
    /// DisputeAcquire but not the LedgerOpen (signet ref2/ref4, 2026-11-18).
    #[test]
    fn a_rebuild_needs_the_ledger_open_in_the_fetch() {
        use super::ledger_open_of;
        use deposits_core::messages::LedgerOperation;
        use deposits_core::TlvEncode;
        let operator = key(1);
        let mut fetched: Vec<_> = (97_000..97_050).map(|s| upd(s, operator)).collect();
        let id = |op| {
            hex::encode(deposits_core::types::LedgerState::compute_ledger_id(op, "r", 100))
        };
        assert!(ledger_open_of(&fetched, &id(&operator)).is_none());
        assert!(ledger_open_of(&[], &id(&operator)).is_none());
        let mut open = upd(0, operator);
        open.message = LedgerOperation::LedgerOpen {
            operator_id: operator,
            reserves_id: "r".into(),
            genesis_block: 100,
            reserves_amount: 1,
            collateral_amount: 1,
            protocol_version: None,
        }
        .tlv_encode();
        fetched.push(open);
        assert!(ledger_open_of(&fetched, &id(&operator)).is_some());
        // nor does a stranger's own LedgerOpen, published under this ledger's tag, open it
        assert!(ledger_open_of(&fetched, &id(&key(2))).is_none());
    }

    /// A fork branch's acquire drops the main ledger only when it moves custody: under
    /// strict-lottery-v8, once it binds (its claim confirmed and spending its dispute's
    /// lottery outpoint). Before, the reimport took ANY fetched acquire naming another
    /// custodian, a phantom's or a loser's included.
    #[test]
    fn only_a_binding_acquire_moves_custody_under_v8() {
        use super::{acquire_moves_custody_away, foreign_acquire_claims};
        use deposits_core::messages::LedgerOperation;
        use deposits_core::TlvEncode;
        let (operator, winner) = (key(1), key(2));
        let acquire = |custodian, claim: u8| {
            let mut u = upd(9, custodian);
            u.message = LedgerOperation::DisputeAcquire {
                new_custodian: custodian,
                claim_txid: [claim; 32],
                new_reserves_address: "tb1q".into(),
                confiscation_txid: None,
            }
            .tlv_encode();
            u
        };
        let vault = bitcoin::OutPoint::new(
            {
                use bitcoin::hashes::Hash;
                bitcoin::Txid::from_byte_array([7; 32])
            },
            0,
        );
        let v = Some(vec![vault]);
        // Each acquire here makes its author custodian.
        let named = |custodian, claim: u8| super::super::acquire_binding::NamedClaim {
            txid: [claim; 32],
            author: custodian,
            custodian,
        };
        let mut fetched: Vec<_> = (1..9).map(|s| upd(s, operator)).collect();
        assert!(!acquire_moves_custody_away(
            &fetched,
            &operator,
            v.clone(),
            true,
            |_, _| true
        ));
        // The operator's own acquire never moves custody away from it.
        fetched.push(acquire(operator, 1));
        assert!(!acquire_moves_custody_away(
            &fetched,
            &operator,
            v.clone(),
            false,
            |_, _| true
        ));
        // A fork's acquire that does not bind: custody stays under v8, moves before it.
        fetched.push(acquire(winner, 2));
        assert!(!acquire_moves_custody_away(
            &fetched,
            &operator,
            v.clone(),
            true,
            |_, _| false
        ));
        assert!(acquire_moves_custody_away(
            &fetched,
            &operator,
            v.clone(),
            false,
            |_, _| false
        ));
        assert!(acquire_moves_custody_away(
            &fetched,
            &operator,
            v.clone(),
            true,
            |o, c| o == [vault] && *c == named(winner, 2)
        ));
        assert!(!acquire_moves_custody_away(
            &fetched,
            &operator,
            v.clone(),
            true,
            |_, c| *c == named(winner, 1)
        ));
        // Binding is judged per vault: the same confirmed claim for another dispute's vault
        // (regtest 1120-090836's shape) moves nothing.
        assert!(!acquire_moves_custody_away(
            &fetched,
            &operator,
            v.clone(),
            true,
            |o, c| o != [vault] && *c == named(winner, 2)
        ));
        // No vault to judge against (no QuorumBegin in the fetch, no local view): never binds.
        assert!(!acquire_moves_custody_away(
            &fetched,
            &operator,
            None,
            true,
            |_, _| true
        ));
        assert_eq!(
            foreign_acquire_claims(&fetched, &operator, v.clone(), |_, _| true),
            vec![(v, named(winner, 2))]
        );
    }

    /// No oldest timestamp (empty page decoded to nothing) ends the walk.
    #[test]
    fn missing_min_ts_stops() {
        let mut stalls = 0;
        assert_eq!(
            plan_reimport_page(1, None, 1, 50, &mut stalls),
            ReimportPage::Stop
        );
    }
}

#[cfg(test)]
mod joined_cache_tests {
    use super::JoinedCache;
    use deposits_core::messages::LedgerOperation;
    use deposits_core::tlv::TlvEncode;
    use deposits_core::SignedLedgerUpdate;

    fn key(b: u8) -> bitcoin::secp256k1::PublicKey {
        use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
    }

    fn upd(seq: u64, join: Option<&str>) -> SignedLedgerUpdate {
        let (message, message_type) = match join {
            Some(id) => {
                let op = LedgerOperation::QuorumJoin {
                    operator_id: key(9),
                    ledger_id: id.to_string(),
                    membership_expires: 0,
                };
                (op.tlv_encode(), op.message_type())
            }
            None => {
                let op = LedgerOperation::dispute_yield();
                (op.tlv_encode(), op.message_type())
            }
        };
        SignedLedgerUpdate {
            message,
            message_type,
            operator_id: key(1),
            ledger_id: [0u8; 32],
            sequence_number: seq,
            previous_hash: [0u8; 32],
            content_hash: [seq as u8; 32],
            block_height: 0,
            block_hash: [0u8; 32],
            operator_signature: [0u8; 64],
            cosignatures: Vec::new(),
        }
    }

    /// What `get_joined_ledger_ids` must answer: every QuorumJoin in every ledger we operate,
    /// plus whatever the cache held (a rescan never forgets).
    fn full_scan(ours: &[(String, Vec<SignedLedgerUpdate>)]) -> Vec<String> {
        use deposits_core::TlvDecode;
        let mut out = Vec::new();
        for (_, h) in ours {
            for u in h {
                if let Ok(LedgerOperation::QuorumJoin { ledger_id, .. }) =
                    LedgerOperation::tlv_decode(&u.message)
                {
                    if !out.contains(&ledger_id) {
                        out.push(ledger_id);
                    }
                }
            }
        }
        out
    }

    /// One `get_joined_ledger_ids` call over `total` tracked ledgers of which `ours` are ours:
    /// the same two steps it takes (freshness, then the incremental rescan).
    fn call(
        cache: &mut JoinedCache,
        total: usize,
        ours: &[(String, Vec<SignedLedgerUpdate>)],
    ) -> (Vec<String>, usize) {
        if cache.fresh(
            total,
            ours.iter().map(|(id, h)| (id.clone(), super::ScanMark::tip(h))),
        ) {
            return (cache.joined.clone().unwrap_or_default(), 0);
        }
        let mut next = cache.begin_rescan(total);
        let mut scanned = 0;
        for (id, h) in ours {
            scanned += next.scan(cache, id, h);
        }
        *cache = next;
        (cache.joined.clone().unwrap(), scanned)
    }

    fn sorted(mut v: Vec<String>) -> Vec<String> {
        v.sort();
        v
    }

    /// The cache answers exactly what a full scan answers, through growth, a new ledger of ours,
    /// a tracked ledger that is not ours, and a truncated history; and a call with nothing
    /// changed scans nothing. Before the fix the freshness check compared the number of TRACKED
    /// ledgers with the number of OURS, so with one non-ours ledger every call rescanned.
    #[test]
    fn the_cache_answers_as_a_full_scan_and_hits_when_nothing_changed() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let mut ours = vec![(
            "own1".to_string(),
            vec![upd(0, None), upd(1, Some(&a)), upd(2, None)],
        )];
        let mut c = JoinedCache::default();
        // 3 tracked ledgers, 1 ours.
        let (got, scanned) = call(&mut c, 3, &ours);
        assert_eq!(sorted(got), sorted(full_scan(&ours)));
        assert_eq!(scanned, 3);
        // Nothing changed: a hit, nothing scanned (it rescanned every call before).
        let (got, scanned) = call(&mut c, 3, &ours);
        assert_eq!(sorted(got), vec![a.clone()]);
        assert_eq!(scanned, 0);
        assert_ne!(
            c.versions.len(),
            3,
            "the old check (tracked != versions) was always stale"
        );

        // Our history grows: only the new entries are scanned.
        ours[0].1.push(upd(3, Some(&b)));
        let (got, scanned) = call(&mut c, 3, &ours);
        assert_eq!(sorted(got), sorted(full_scan(&ours)));
        assert_eq!(scanned, 1);

        // A new tracked ledger that is not ours: stale by count, nothing new to find.
        let (got, scanned) = call(&mut c, 4, &ours);
        assert_eq!(sorted(got.clone()), sorted(full_scan(&ours)));
        assert_eq!(scanned, 0);
        assert_eq!(call(&mut c, 4, &ours), (got, 0));

        // A ledger that becomes ours in place (custody acquired), count unchanged: scanned whole.
        let cdx = "c".repeat(64);
        ours.push(("own2".to_string(), vec![upd(0, Some(&cdx))]));
        let (got, scanned) = call(&mut c, 4, &ours);
        assert_eq!(sorted(got), sorted(full_scan(&ours)));
        assert_eq!(scanned, 1);

        // A truncated history rescans from its new end and forgets nothing.
        ours[0].1.truncate(1);
        let (got, _) = call(&mut c, 4, &ours);
        assert_eq!(sorted(got), sorted(vec![a.clone(), b.clone(), cdx.clone()]));
        ours[0].1.push(upd(9, None));
        let (got, scanned) = call(&mut c, 4, &ours);
        assert_eq!(sorted(got), sorted(vec![a, b, cdx]));
        assert_eq!(scanned, 1);
    }

    /// Membership by the cached list is membership by the rescanned one: a rescan starts from
    /// the cached ids and only adds, so `is_joined_ledger`'s early hit agrees with
    /// `get_joined_ledger_ids().contains`.
    #[test]
    fn a_rescan_only_adds_to_the_cached_ids() {
        let a = "a".repeat(64);
        let mut c = JoinedCache::default();
        let ours = vec![("own".to_string(), vec![upd(0, Some(&a))])];
        call(&mut c, 1, &ours);
        let cached = c.joined.clone().unwrap();
        // Any later state, even with the joining ledger gone: the rescan keeps the cached ids.
        for (total, o) in [(1, ours.clone()), (2, vec![]), (5, ours.clone())] {
            let (got, _) = call(&mut c, total, &o);
            assert!(cached.iter().all(|id| got.contains(id)));
        }
    }
}

#[cfg(test)]
mod reimport_branch_tests {
    use super::{best_chain_from_genesis, invalid_update_to_exclude};
    use deposits_core::validation::ValidationError;
    use deposits_core::SignedLedgerUpdate;
    use std::collections::HashSet;

    fn child(parent: Option<&SignedLedgerUpdate>, tag: u8) -> SignedLedgerUpdate {
        let key = bitcoin::secp256k1::PublicKey::from_secret_key(
            &bitcoin::secp256k1::Secp256k1::new(),
            &bitcoin::secp256k1::SecretKey::from_slice(&[7u8; 32]).unwrap(),
        );
        let mut u = SignedLedgerUpdate {
            message: Vec::new(),
            message_type: 0x8001,
            operator_id: key,
            ledger_id: [0u8; 32],
            sequence_number: parent.map_or(0, |p| p.sequence_number + 1),
            previous_hash: parent.map_or([0u8; 32], |p| p.chain_hash()),
            content_hash: [0; 32],
            block_height: tag.into(),
            block_hash: [0u8; 32],
            operator_signature: [tag; 64],
            cosignatures: Vec::new(),
        };
        u.content_hash = u.compute_hash();
        u
    }

    fn seqs_and_tags(chain: &[SignedLedgerUpdate]) -> Vec<(u64, u8)> {
        chain
            .iter()
            .map(|u| (u.sequence_number, u.block_height as u8))
            .collect()
    }

    /// 28e7ac27 / 50b631f0 (regtest): past the acquire the chain forks into a one-update branch
    /// (a QuorumBegin) and a deeper one whose first update fails ("Deposit already exists").
    /// The walk takes the deeper branch; with that update excluded it takes the other.
    #[test]
    fn excluding_the_failing_update_takes_the_valid_sibling() {
        let g = child(None, 1);
        let acquire = child(Some(&g), 2);
        let qb = child(Some(&acquire), 3);
        let reopen1 = child(Some(&acquire), 4);
        let reopen2 = child(Some(&reopen1), 5);
        let all = vec![
            g.clone(),
            acquire.clone(),
            qb.clone(),
            reopen1.clone(),
            reopen2,
        ];

        let first = best_chain_from_genesis(&all, &HashSet::new(), None);
        assert_eq!(seqs_and_tags(&first), vec![(0, 1), (1, 2), (2, 4), (3, 5)]);

        let failed = ValidationError::StateTransitionFailed {
            sequence: 2,
            reason: "Deposit already exists".into(),
        };
        let bad = invalid_update_to_exclude(&first, Some(failed)).expect("seq 2 is excluded");
        assert_eq!(bad.chain_hash(), reopen1.chain_hash());

        let banned: HashSet<[u8; 32]> = [bad.chain_hash()].into_iter().collect();
        let second = best_chain_from_genesis(&all, &banned, None);
        assert_eq!(seqs_and_tags(&second), vec![(0, 1), (1, 2), (2, 3)]);
    }

    /// 2fea4c6b: no sibling, the invalid run follows the valid QuorumBegin. Excluding its first
    /// update leaves the valid prefix.
    #[test]
    fn excluding_an_invalid_tail_leaves_the_valid_prefix() {
        let g = child(None, 1);
        let qb = child(Some(&g), 2);
        let reopen = child(Some(&qb), 3);
        let all = vec![g, qb, reopen.clone()];
        let banned: HashSet<[u8; 32]> = [reopen.chain_hash()].into_iter().collect();
        assert_eq!(
            seqs_and_tags(&best_chain_from_genesis(&all, &banned, None)),
            vec![(0, 1), (1, 2)]
        );
    }

    #[test]
    fn only_a_state_transition_failure_names_an_update() {
        let g = child(None, 1);
        let chain = vec![g];
        assert!(invalid_update_to_exclude(&chain, None).is_none());
        assert!(invalid_update_to_exclude(&chain, Some(ValidationError::EmptyLedger)).is_none());
        let past_end = ValidationError::StateTransitionFailed {
            sequence: 9,
            reason: String::new(),
        };
        assert!(invalid_update_to_exclude(&chain, Some(past_end)).is_none());
    }

    /// `child`, signed by the operator key over its operator digest (after every field it
    /// covers is set; `chain_hash` covers the signature, so a child links to the SIGNED parent).
    fn signed_child(parent: Option<&SignedLedgerUpdate>, tag: u8) -> SignedLedgerUpdate {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[7u8; 32]).unwrap());
        let mut u = child(parent, tag);
        u.operator_signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(u.operator_digest()), &kp)
            .serialize();
        assert!(u.verify_operator_signature().is_ok());
        u
    }

    /// Red team: a DEEPER sibling branch whose operator signatures do not verify was adopted by
    /// the walk (it prefers depth and checks no signature). Dropped first, the walk takes the
    /// valid chain.
    #[test]
    fn a_deeper_branch_with_forged_operator_signatures_is_not_adopted() {
        use crate::node::relay_walk::drop_unverified;
        let g = signed_child(None, 1);
        let a = signed_child(Some(&g), 2);
        let b = signed_child(Some(&a), 3);
        // The forged branch forks at seq 1 and runs deeper: right links, bad signatures.
        let mut f1 = signed_child(Some(&g), 0x41);
        f1.operator_signature[0] ^= 1;
        assert!(f1.verify_operator_signature().is_err());
        let f2 = child(Some(&f1), 0x42);
        let f3 = child(Some(&f2), 0x43);
        let all = vec![
            g.clone(),
            a.clone(),
            b.clone(),
            f1.clone(),
            f2.clone(),
            f3.clone(),
        ];

        // Unfiltered, the walk takes the forgery (the attack).
        assert_eq!(
            seqs_and_tags(&best_chain_from_genesis(&all, &HashSet::new(), None)),
            vec![(0, 1), (1, 0x41), (2, 0x42), (3, 0x43)]
        );

        let (kept, dropped) = drop_unverified(all);
        assert_eq!(dropped, 3);
        assert_eq!(
            seqs_and_tags(&best_chain_from_genesis(&kept, &HashSet::new(), None)),
            vec![(0, 1), (1, 2), (2, 3)]
        );
    }

    fn pubkey(seed: u8) -> bitcoin::secp256k1::PublicKey {
        bitcoin::secp256k1::PublicKey::from_secret_key(
            &bitcoin::secp256k1::Secp256k1::new(),
            &bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap(),
        )
    }

    /// `child` authored by `pubkey(seed)` carrying `op` (None: an undecodable message, i.e.
    /// not a DisputeEnter).
    fn child_by(
        parent: Option<&SignedLedgerUpdate>,
        tag: u8,
        seed: u8,
        op: Option<deposits_core::messages::LedgerOperation>,
    ) -> SignedLedgerUpdate {
        use deposits_core::tlv::TlvEncode;
        let mut u = child(parent, tag);
        u.operator_id = pubkey(seed);
        if let Some(op) = op {
            u.message_type = op.message_type();
            u.message = op.tlv_encode();
        }
        u
    }

    /// Red team (check-invalid-branch.sh): 20 deeper sibling branches, each validly self-signed
    /// by a STRANGER and starting with an ordinary (non-DisputeEnter) update, chained off the
    /// honest genesis. The walk linked them on previous_hash, each failed validation and cost an
    /// exclusion, and 17 exhausted the 16 a walk allowed. With operator continuity none is a
    /// candidate: the valid chain comes back from the first walk, with no exclusion.
    #[test]
    fn stranger_branches_are_not_walked() {
        let honest = 7u8; // `child`'s key
        let g = child(None, 1);
        let a = child(Some(&g), 2);
        let b = child(Some(&a), 3);
        let mut all = vec![g.clone(), a.clone(), b.clone()];
        for i in 0..20u8 {
            let stranger = 100 + i;
            let s1 = child_by(Some(&g), 0x40 + i, stranger, None);
            let s2 = child_by(Some(&s1), 0x80 + i, stranger, None);
            let s3 = child_by(Some(&s2), 0xC0 + i, stranger, None);
            all.extend([s1, s2, s3]);
        }
        // A stranger also continuing the honest tip, and a stranger genesis.
        all.push(child_by(Some(&b), 0x3F, 99, None));
        all.push(child_by(None, 0x3E, 98, None));
        let expect = vec![(0, 1), (1, 2), (2, 3)];
        assert_eq!(
            seqs_and_tags(&best_chain_from_genesis(
                &all,
                &HashSet::new(),
                Some(&pubkey(honest))
            )),
            expect
        );
        // Without a genesis operator the stranger genesis is a candidate too; it is shallower,
        // and its own branch is all it reaches.
        assert_eq!(
            seqs_and_tags(&best_chain_from_genesis(&all, &HashSet::new(), None)),
            expect
        );
    }

    /// The legitimate shape the continuity rule must keep: a dispute fork off the honest chain,
    /// opened by a disputant's DisputeEnter, run by the disputant (DisputeArmed), resolved by its
    /// DisputeAcquire naming the disputant, and continued by the new custodian (QuorumBegin and
    /// on). The honest branch past the fork point is deeper; the acquire branch is taken.
    #[test]
    fn a_dispute_winner_branch_is_still_taken() {
        use deposits_core::messages::LedgerOperation;
        let (honest, winner) = (7u8, 50u8);
        let g = child(None, 1);
        let a = child(Some(&g), 2);
        // The honest operator keeps going.
        let h1 = child(Some(&a), 3);
        let h2 = child(Some(&h1), 4);
        let h3 = child(Some(&h2), 5);
        let h4 = child(Some(&h3), 6);
        let enter = child_by(
            Some(&a),
            0x10,
            winner,
            Some(LedgerOperation::DisputeEnter {
                last_valid_sequence: 1,
                reason: "expired".into(),
                anchor_block_hash: None,
                anchor_block_height: None,
                fraud_proof_hash: None,
                fraud_proof: None,
            }),
        );
        let armed = child_by(Some(&enter), 0x11, winner, None);
        let acquire = child_by(
            Some(&armed),
            0x12,
            winner,
            Some(LedgerOperation::DisputeAcquire {
                new_custodian: pubkey(winner),
                claim_txid: [3u8; 32],
                new_reserves_address: "bcrt1q".into(),
                confiscation_txid: None,
            }),
        );
        let begin = child_by(Some(&acquire), 0x13, winner, None);
        let all = vec![g, a, h1, h2, h3, h4, enter, armed, acquire, begin];
        assert_eq!(
            seqs_and_tags(&best_chain_from_genesis(
                &all,
                &HashSet::new(),
                Some(&pubkey(honest))
            )),
            vec![(0, 1), (1, 2), (2, 0x10), (3, 0x11), (4, 0x12), (5, 0x13)]
        );
    }

    /// Continuity applies inside a branch too: a disputant's fork whose later updates switch to a
    /// third key stops where the switch is, so it is not the deeper branch.
    #[test]
    fn a_branch_switching_keys_mid_way_is_cut_there() {
        use deposits_core::messages::LedgerOperation;
        let g = child(None, 1);
        let h1 = child(Some(&g), 2);
        let h2 = child(Some(&h1), 3);
        let enter = child_by(
            Some(&g),
            0x10,
            50,
            Some(LedgerOperation::DisputeEnter {
                last_valid_sequence: 0,
                reason: String::new(),
                anchor_block_hash: None,
                anchor_block_height: None,
                fraud_proof_hash: None,
                fraud_proof: None,
            }),
        );
        let x1 = child_by(Some(&enter), 0x11, 51, None);
        let x2 = child_by(Some(&x1), 0x12, 51, None);
        let x3 = child_by(Some(&x2), 0x13, 51, None);
        let all = vec![g, h1, h2, enter, x1, x2, x3];
        assert_eq!(
            seqs_and_tags(&best_chain_from_genesis(&all, &HashSet::new(), None)),
            vec![(0, 1), (1, 2), (2, 3)]
        );
    }
}

#[cfg(test)]
mod relay_backoff_tests {
    use super::{relay_fetch_backoff, RELAY_FETCH_MAX_BACKOFF};
    use std::time::Duration;

    #[test]
    fn a_failing_fetch_backs_off_to_a_bound() {
        let base = Duration::from_secs(30);
        assert_eq!(
            relay_fetch_backoff(base, 0),
            base,
            "a healthy ledger keeps the cooldown"
        );
        assert_eq!(relay_fetch_backoff(base, 1), Duration::from_secs(60));
        assert_eq!(relay_fetch_backoff(base, 3), Duration::from_secs(240));
        assert_eq!(relay_fetch_backoff(base, 6), RELAY_FETCH_MAX_BACKOFF);
        assert_eq!(relay_fetch_backoff(base, u32::MAX), RELAY_FETCH_MAX_BACKOFF);
    }
}
