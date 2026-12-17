//! Which of the updates published under a ledger's tag are the ledger: the chain from the
//! `LedgerOpen` its id derives from, each update judged as a replica judges it on arrival
//! ([`crate::acceptance`]). A node rebuilds a replica with this and a wallet reads a ledger with
//! it ([`verified_ledger`]); what it leaves out is, to both, absent.

/// How many refused updates a walk steps around before it settles for what came before the next.
pub const MAX_EXCLUSIONS: usize = 64;

/// The `LedgerOpen` fields of the genesis of `ledger_id` among `updates`. Anyone can sign a
/// `LedgerOpen` of its own and publish it under this ledger's tag: the one that opens this ledger
/// is the one the id is derived from.
///
/// `None` also says that a fetch does not reach genesis, and a view must not be dropped to rebuild
/// from it: on a ledger deeper than the fetch's page cap (240k of a 337k-update ledger, signet
/// 2026-11-18) the custody-transfer branch dropped the local view, the rebuild failed, and every
/// later gap-fill pass refetched the whole window from `local_tip_seq=0`.
pub fn ledger_open_of(
    updates: &[crate::SignedLedgerUpdate],
    ledger_id: &str,
) -> Option<(bitcoin::secp256k1::PublicKey, String, u32)> {
    use crate::messages::LedgerOperation;
    use crate::types::LedgerState;
    use crate::TlvDecode;
    updates.iter().filter(|u| u.sequence_number == 0).find_map(
        |u| match LedgerOperation::tlv_decode(&u.message) {
            Ok(LedgerOperation::LedgerOpen {
                operator_id,
                reserves_id,
                genesis_block,
                ..
            }) if hex::encode(LedgerState::compute_ledger_id(
                &operator_id,
                &reserves_id,
                genesis_block,
            )) == ledger_id =>
            {
                Some((operator_id, reserves_id, genesis_block))
            }
            _ => None,
        },
    )
}

/// Whether `child` may follow `parent` on a chain (operator continuity, DEP-02/DEP-06): signed
/// by the parent's operator, or a `DisputeEnter` (the ONE exception: a dispute fork's first
/// update, signed by the disputant; after it the fork's own operator continues), or by the
/// custodian a `DisputeAcquire` parent names (in practice the fork's own author, so the
/// first rule already holds). With no parent (`genesis_operator`) the child is the genesis and
/// must be signed by the LedgerOpen's operator when one is given.
///
/// Without this a child was linked on `previous_hash` alone, so a deeper branch validly
/// self-signed by a STRANGER key chained off an honest update was walked, failed validation and
/// cost one exclusion; 17 such branches exhausted `REIMPORT_MAX_EXCLUSIONS` and the reimport
/// failed every cycle (red team, check-invalid-branch.sh).
///
/// A stranger branch that starts with its OWN `DisputeEnter` is still linked here; its state
/// refuses the author (`crate::acceptance`), at the cost of one exclusion.
fn continues_chain(
    parent: Option<&crate::SignedLedgerUpdate>,
    child: &crate::SignedLedgerUpdate,
    genesis_operator: Option<&bitcoin::secp256k1::PublicKey>,
) -> bool {
    use crate::messages::LedgerOperation;
    use crate::TlvDecode;
    let Some(parent) = parent else {
        return genesis_operator.is_none_or(|op| child.operator_id == *op);
    };
    if child.operator_id == parent.operator_id {
        return true;
    }
    if matches!(
        LedgerOperation::tlv_decode(&child.message),
        Ok(LedgerOperation::DisputeEnter { .. })
    ) {
        return true;
    }
    matches!(
        LedgerOperation::tlv_decode(&parent.message),
        Ok(LedgerOperation::DisputeAcquire { new_custodian, .. }) if new_custodian == child.operator_id
    )
}

/// The chain from genesis a full reimport adopts, over `updates` less the ones whose chain hash
/// is in `banned`: at each fork the branch carrying a `DisputeAcquire` anywhere on it, else the
/// deeper branch. A child is a candidate only if it [`continues_chain`] from its parent; the
/// genesis must be signed by `genesis_operator` (the LedgerOpen's operator) when given.
pub fn best_chain_from_genesis(
    updates: &[crate::SignedLedgerUpdate],
    banned: &std::collections::HashSet<[u8; 32]>,
    genesis_operator: Option<&bitcoin::secp256k1::PublicKey>,
) -> Vec<crate::SignedLedgerUpdate> {
    use crate::messages::LedgerOperation;
    use crate::TlvDecode;
    type U = crate::SignedLedgerUpdate;
    let updates: Vec<&U> = updates
        .iter()
        .filter(|u| !banned.contains(&u.chain_hash()))
        .collect();
    let by_prev: std::collections::HashMap<[u8; 32], Vec<&U>> = {
        let mut map = std::collections::HashMap::new();
        for u in updates.iter().copied() {
            map.entry(u.previous_hash).or_insert_with(Vec::new).push(u);
        }
        map
    };
    // The children of `parent` (the genesis candidates when None) that continue its chain.
    let children_of = |parent: Option<&U>| -> Vec<&U> {
        let key = parent.map_or([0u8; 32], |p| p.chain_hash());
        by_prev
            .get(&key)
            .map(|cs| {
                cs.iter()
                    .copied()
                    .filter(|c| continues_chain(parent, c, genesis_operator))
                    .collect()
            })
            .unwrap_or_default()
    };
    let is_acquire = |u: &U| {
        LedgerOperation::tlv_decode(&u.message)
            .map(|op| matches!(op, LedgerOperation::DisputeAcquire { .. }))
            .unwrap_or(false)
    };

    // Walk links parent→child on the parent's `chain_hash()`
    // (= SHA256(content_hash || operator_signature)) — the value
    // held in each `previous_hash` and keyed in `by_prev`. Stepping
    // via `content_hash` (an older copy of this walk in
    // `auto_import_joined_ledgers`) stopped at seq 0 under the unified
    // dispute-recovery chaining convention.
    let mut chain: Vec<&U> = Vec::new();
    loop {
        let children = children_of(chain.last().copied());
        let next = match children.len() {
            0 => break,
            1 => children[0],
            _ => {
                let mut best_child: Option<&U> = None;
                let mut best_has_acquire = false;
                let mut best_depth = 0usize;
                for &child in &children {
                    // Walk this branch to its end, recording BOTH its depth AND whether a
                    // DisputeAcquire appears ANYWHERE on it — not just as the immediate child.
                    // The DisputeAcquire sits several ops past the fork point (after the
                    // rotation QuorumAddMembers + DisputeArmed), so an immediate-child-only
                    // check never sees it and the resolved branch loses the tiebreak to the
                    // stale disputed branch. Only continuing children are followed, so a
                    // stranger's run off this branch adds no depth.
                    let mut has_acquire = is_acquire(child);
                    let mut depth = 1usize;
                    let mut cur = child;
                    while let Some(&first) = children_of(Some(cur)).first() {
                        if is_acquire(first) {
                            has_acquire = true;
                        }
                        cur = first;
                        depth += 1;
                    }
                    let is_better = best_child.is_none()
                        || (has_acquire && !best_has_acquire)
                        || (has_acquire == best_has_acquire && depth > best_depth);
                    if is_better {
                        best_child = Some(child);
                        best_has_acquire = has_acquire;
                        best_depth = depth;
                    }
                }
                match best_child {
                    Some(c) => c,
                    None => break,
                }
            }
        };
        chain.push(next);
    }
    chain.into_iter().cloned().collect()
}

/// By chain hash, the updates of `updates` that share it with another that is not the same
/// update: copies that differ only in the parity bytes of their keys, which no hash covers
/// (`crate::acceptance::parity_copy_among`). Empty unless someone made such a copy.
pub fn parity_copies(
    updates: &[crate::SignedLedgerUpdate],
) -> std::collections::HashMap<[u8; 32], Vec<crate::SignedLedgerUpdate>> {
    let mut by_hash: std::collections::HashMap<[u8; 32], Vec<&crate::SignedLedgerUpdate>> =
        std::collections::HashMap::new();
    for u in updates {
        let group = by_hash.entry(u.chain_hash()).or_default();
        if !group.contains(&u) {
            group.push(u);
        }
    }
    by_hash
        .into_iter()
        .filter(|(_, group)| group.len() > 1)
        .map(|(hash, group)| (hash, group.into_iter().cloned().collect()))
        .collect()
}

/// [`best_chain_from_genesis`] that VALIDATES: an update its state, its author or its cosigners
/// refuse is excluded and the walk re-run, so this is the best valid branch, or the valid prefix of
/// the only one. After [`MAX_EXCLUSIONS`] it is what came before the next refusal.
pub fn valid_chain_from_genesis(
    updates: &[crate::SignedLedgerUpdate],
    mut banned: std::collections::HashSet<[u8; 32]>,
    operator_id: bitcoin::secp256k1::PublicKey,
    reserves_id: &str,
    genesis_block: u32,
) -> Vec<crate::SignedLedgerUpdate> {
    valid_chain(updates, &mut banned, operator_id, reserves_id, genesis_block)
}

/// [`valid_chain_from_genesis`], adding to `banned` what it refused.
fn valid_chain(
    updates: &[crate::SignedLedgerUpdate],
    banned: &mut std::collections::HashSet<[u8; 32]>,
    operator_id: bitcoin::secp256k1::PublicKey,
    reserves_id: &str,
    genesis_block: u32,
) -> Vec<crate::SignedLedgerUpdate> {
    use crate::validation::{LedgerConformanceValidator, LedgerExport};
    let id = crate::types::LedgerState::compute_ledger_id(&operator_id, reserves_id, genesis_block);
    let copies = parity_copies(updates);
    let mut excluded = 0;
    loop {
        let mut chain = best_chain_from_genesis(updates, banned, Some(&operator_id));
        let probe = LedgerExport::new(
            id,
            genesis_block,
            operator_id,
            reserves_id.into(),
            chain.clone(),
            0,
        );
        let outcome =
            LedgerConformanceValidator::validate_state_transitions_among(&probe, &copies);
        let outcome = match outcome {
            // the chain as the state took it: where it refused a copy, the update itself
            Ok(ledger) => return ledger.history,
            Err(e) => Some(e),
        };
        let Some(bad) = invalid_update_to_exclude(&chain, outcome) else {
            return chain;
        };
        tracing::info!(
            "ledger {}...: seq {} ({}) is refused; re-walking without it",
            &hex::encode(id)[..16],
            bad.sequence_number,
            &hex::encode(bad.chain_hash())[..12],
        );
        banned.insert(bad.chain_hash());
        if excluded == MAX_EXCLUSIONS {
            let seq = bad.sequence_number;
            chain.retain(|u| u.sequence_number < seq);
            return chain;
        }
        excluded += 1;
    }
}

/// The update to exclude from a reimport's chain, given how its validation went: the one at the
/// sequence that its state refused, or that its author or cosigners could not write. `None` when it validated or failed otherwise.
pub fn invalid_update_to_exclude(
    chain: &[crate::SignedLedgerUpdate],
    outcome: Option<crate::validation::ValidationError>,
) -> Option<&crate::SignedLedgerUpdate> {
    match outcome? {
        crate::validation::ValidationError::StateTransitionFailed { sequence, .. }
        | crate::validation::ValidationError::SignatureInvalid { sequence, .. } => {
            chain.iter().find(|u| u.sequence_number == sequence)
        }
        _ => None,
    }
}

/// The ledger `ledger_id` as `updates` (whatever a relay returned under its tag) prove it: the
/// state and history of the best valid chain from the `LedgerOpen` the id derives from. Every
/// update on it is authentic, written by whoever could write it, cosigned at its tier's
/// threshold, and applies. `Err` says what is missing; nothing in `updates` is then proven to be
/// the ledger's, though an update may still be shown to be signed by the key it names.
pub fn verified_ledger(
    updates: &[crate::SignedLedgerUpdate],
    ledger_id: &str,
) -> Result<crate::ledger::Ledger, String> {
    let authentic: Vec<crate::SignedLedgerUpdate> = updates
        .iter()
        .filter(|u| u.verify_authentic().is_ok())
        .cloned()
        .collect();
    ledger_of_authentic(&authentic, ledger_id)
}

/// [`verified_ledger`] for a caller that has already checked each of `authentic`
/// ([`crate::SignedLedgerUpdate::verify_authentic`]) and keeps them where no one else writes.
///
/// A reader acts on what it reads (it reveals a preimage against a lock), so its chain also
/// holds no update that breaks a rule: one that does, though its operator signed it and its
/// quorum cosigned it, is evidence against them (DEP-06), and it and what follows it are absent.
pub fn ledger_of_authentic(
    authentic: &[crate::SignedLedgerUpdate],
    ledger_id: &str,
) -> Result<crate::ledger::Ledger, String> {
    ledger_of_authentic_but(authentic, ledger_id, &mut Default::default())
}

/// [`ledger_of_authentic`], passing over the updates whose chain hash is in `refused` and adding
/// to it those it refuses itself. A chain hash commits to everything before it, so what is
/// refused once is refused for good (but for a copy with the same hash: [`parity_copies`]).
fn ledger_of_authentic_but(
    authentic: &[crate::SignedLedgerUpdate],
    ledger_id: &str,
    refused: &mut std::collections::HashSet<[u8; 32]>,
) -> Result<crate::ledger::Ledger, String> {
    let mut id = [0u8; 32];
    hex::decode_to_slice(ledger_id, &mut id).map_err(|_| "not a ledger id".to_string())?;
    let of_it: Vec<crate::SignedLedgerUpdate> = authentic
        .iter()
        .filter(|u| u.ledger_id == id)
        .cloned()
        .collect();
    let (operator, reserves, genesis_block) =
        ledger_open_of(&of_it, ledger_id).ok_or_else(|| {
            format!(
                "no LedgerOpen that derives this ledger's id among the {} authentic updates read",
                of_it.len()
            )
        })?;
    let mut broken = 0;
    loop {
        let chain = valid_chain(&of_it, refused, operator, &reserves, genesis_block);
        let (ledger, broke) = conforming(operator, &reserves, genesis_block, &chain)?;
        match broke {
            // Step around it, as around any refused update: another branch may be the ledger.
            Some(bad) if broken < MAX_EXCLUSIONS => {
                refused.insert(bad);
                broken += 1;
            }
            _ => return Ok(ledger),
        }
    }
}

/// `chain` replayed, each update applied and judged against the rules (as a cosigner judges it
/// before it signs): the ledger up to the first that breaks one, and that one's chain hash.
fn conforming(
    operator: bitcoin::secp256k1::PublicKey,
    reserves: &str,
    genesis_block: u32,
    chain: &[crate::SignedLedgerUpdate],
) -> Result<(crate::ledger::Ledger, Option<[u8; 32]>), String> {
    let (ledger, broke) = conforming_until(operator, reserves, genesis_block, chain)?;
    Ok((ledger, broke.map(|(hash, _, _)| hash)))
}

/// The first update of `history` (a chain from its `LedgerOpen`) that breaks a rule, as
/// `(sequence, the rule)`; `None` when none does, `Err` when the history does not replay.
pub fn first_rule_break(
    history: &[crate::SignedLedgerUpdate],
) -> Result<Option<(u64, String)>, String> {
    let Some((operator, reserves, genesis_block)) = history
        .first()
        .and_then(|u| ledger_open_of(std::slice::from_ref(u), &hex::encode(u.ledger_id)))
    else {
        return Err("does not start with the LedgerOpen that derives its id".into());
    };
    let (_, broke) = conforming_until(operator, &reserves, genesis_block, history)?;
    Ok(broke.map(|(_, seq, rule)| (seq, rule)))
}

type Broke = ([u8; 32], u64, String);

fn conforming_until(
    operator: bitcoin::secp256k1::PublicKey,
    reserves: &str,
    genesis_block: u32,
    chain: &[crate::SignedLedgerUpdate],
) -> Result<(crate::ledger::Ledger, Option<Broke>), String> {
    use crate::ledger::{Ledger, LedgerRole};
    let authorizer = crate::dep16::Dep16Authorizer::new();
    let mut ledger = Ledger::new(
        operator,
        reserves.to_string(),
        LedgerRole::Partner,
        Vec::new(),
        genesis_block,
    );
    for update in chain {
        if let Some(rule) = apply_conforming(&mut ledger, update, &authorizer)? {
            let seq = update.sequence_number;
            return Ok((ledger, Some((update.chain_hash(), seq, rule))));
        }
    }
    Ok((ledger, None))
}

/// Apply `update` to `ledger` and judge it against the rules: the rule it breaks, if it breaks
/// one (the ledger is then as it was). `Err` when it does not apply.
fn apply_conforming(
    ledger: &mut crate::ledger::Ledger,
    update: &crate::SignedLedgerUpdate,
    authorizer: &crate::dep16::Dep16Authorizer,
) -> Result<Option<String>, String> {
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    let seq = update.sequence_number;
    let op = LedgerOperation::tlv_decode(&update.message)
        .map_err(|e| format!("seq {seq}: does not decode: {e:?}"))?;
    let ctx = deposits_protocol::types::ApplyCtx {
        height: update.block_height,
        seq,
        hash: update.chain_hash(),
    };
    let (next, violations) = deposits_protocol::types::with_apply_ctx(ctx, || {
        ledger
            .state
            .apply_with_verifier(&op, authorizer, update.block_height)
    })
    .map_err(|e| format!("seq {seq}: the chain does not replay: {e}"))?;
    if let Some(v) = violations
        .iter()
        .find(|v| deposits_protocol::fraud::proves_non_conformance(v))
    {
        tracing::warn!(
            "ledger {}...: seq {seq} breaks a rule ({v}); it and what follows are not read",
            &hex::encode(update.ledger_id)[..16]
        );
        return Ok(Some(v.to_string()));
    }
    ledger.state = next;
    ledger.state.sequence = seq;
    ledger.state.chain_tip_hash = update.chain_hash();
    if matches!(op, LedgerOperation::QuorumBegin { .. }) {
        ledger
            .state
            .note_quorum_begin(update.block_height, seq, update.content_hash);
    }
    ledger.history.push(update.clone());
    Ok(None)
}

/// A ledger as a reader follows it: [`ledger_of_authentic`] of everything it has been given,
/// without judging the whole again for each update that comes.
///
/// An update that follows the tip is judged on the state there. Anything else can change the
/// ledger only as another branch of it, and only a key the ledger has seated can write one; so
/// the whole is judged again when such a branch is there that the walk would prefer, or when two
/// updates could follow the tip. What a stranger signs costs nothing but the look at its key.
pub struct Reader {
    ledger_id: String,
    ledger: Result<crate::ledger::Ledger, String>,
    /// Where each update of the ledger's chain is in it.
    on_chain: std::collections::HashMap<[u8; 32], usize>,
    /// The keys the ledger has ever seated: the only ones that could have written any of it.
    seated: std::collections::HashSet<bitcoin::secp256k1::PublicKey>,
    /// Given, and not on the chain.
    beside: Vec<crate::SignedLedgerUpdate>,
    refused: std::collections::HashSet<[u8; 32]>,
    /// How many of `beside` a key the ledger never seated wrote.
    strangers: usize,
    /// Strangers' updates were let go ([`MAX_STRANGERS`]).
    let_go: bool,
    /// How often the whole was judged.
    pub judged: usize,
}

/// Updates kept that no key the ledger has seated wrote. One may yet matter, if the ledger seats
/// its author in an update still to come.
pub const MAX_STRANGERS: usize = 1000;

/// What became of updates given to a [`Reader`].
#[derive(Debug, Default, PartialEq)]
pub struct Taken {
    /// Those worth keeping on disk: all but the strangers' it let go.
    pub keep: Vec<crate::SignedLedgerUpdate>,
    /// A key was seated after strangers' updates were let go, and some may have been its own:
    /// everything has to be read again.
    pub reread: bool,
}

impl Reader {
    pub fn new(ledger_id: &str) -> Self {
        Reader {
            ledger_id: ledger_id.into(),
            ledger: Err("nothing read".into()),
            on_chain: Default::default(),
            seated: Default::default(),
            beside: Vec::new(),
            refused: Default::default(),
            strangers: 0,
            let_go: false,
            judged: 0,
        }
    }

    pub fn ledger(&self) -> &Result<crate::ledger::Ledger, String> {
        &self.ledger
    }

    pub fn set_unread(&mut self, why: String) {
        if self.ledger.is_err() {
            self.ledger = Err(why);
        }
    }

    pub fn is_on_chain(&self, chain_hash: &[u8; 32]) -> bool {
        self.on_chain.contains_key(chain_hash)
    }

    /// Whether something a seated key wrote lies past the chain's end: there may be a hole before
    /// it. Without a chain, whether anything was read at all.
    pub fn has_loose_ends(&self) -> bool {
        match &self.ledger {
            Ok(l) => self.beside.iter().any(|u| {
                u.sequence_number > l.state.sequence
                    && self.seated.contains(&u.operator_id)
                    && !self.refused.contains(&u.chain_hash())
            }),
            Err(_) => !self.beside.is_empty(),
        }
    }

    /// Take `fresh`, each authentic ([`crate::SignedLedgerUpdate::verify_authentic`]) and not
    /// given before.
    pub fn take(&mut self, fresh: Vec<crate::SignedLedgerUpdate>) -> Taken {
        let id = self.ledger_id.clone();
        let mut fresh: Vec<_> = fresh
            .into_iter()
            .filter(|u| hex::encode(u.ledger_id) == id && !self.is_on_chain(&u.chain_hash()))
            .collect();
        if fresh.is_empty() && self.judged > 0 {
            return Taken::default();
        }
        for u in &fresh {
            // Another copy of one refused: its keys may be the genuine ones.
            self.refused.remove(&u.chain_hash());
        }
        let keep = fresh.clone();
        self.beside.append(&mut fresh);
        let seated = self.seated.len();
        if self.ledger.is_err() || !self.follow_tip() || self.outgrown() {
            self.judge();
        }
        let reread = self.let_go && self.seated.len() > seated;
        let dropped = self.let_strangers_go();
        Taken {
            keep: keep
                .into_iter()
                .filter(|u| !dropped.contains(&u.chain_hash()))
                .collect(),
            reread,
        }
    }

    /// Append what follows the tip. False if two updates could: which is the ledger is then for
    /// the whole to say.
    fn follow_tip(&mut self) -> bool {
        let Ok(ledger) = &mut self.ledger else {
            return false;
        };
        let authorizer = crate::dep16::Dep16Authorizer::new();
        let mut after: std::collections::HashMap<[u8; 32], Vec<usize>> = Default::default();
        for (i, u) in self.beside.iter().enumerate() {
            after.entry(u.previous_hash).or_default().push(i);
        }
        let mut placed = false;
        let mut one = true;
        while let Some(next) = after.get(&ledger.state.chain_tip_hash) {
            let last = ledger.history.last();
            let author = last.map(|u| u.operator_id);
            let able: Vec<&crate::SignedLedgerUpdate> = next
                .iter()
                .map(|i| &self.beside[*i])
                .filter(|u| !self.refused.contains(&u.chain_hash()))
                .filter(|u| continues_chain(last, u, None))
                .filter(|u| crate::acceptance::may_follow(&ledger.state, author, u).is_ok())
                .collect();
            let Some(first) = able.first() else {
                break;
            };
            if able.iter().any(|u| u.chain_hash() != first.chain_hash()) {
                one = false;
                break;
            }
            if !matches!(apply_conforming(ledger, first, &authorizer), Ok(None)) {
                self.refused.insert(first.chain_hash());
                break;
            }
            placed = true;
            self.on_chain
                .insert(first.chain_hash(), ledger.history.len() - 1);
            self.seated
                .extend(crate::acceptance::seated_keys(&ledger.state));
        }
        if placed {
            let on_chain = &self.on_chain;
            self.beside
                .retain(|u| !on_chain.contains_key(&u.chain_hash()));
        }
        one
    }

    /// Whether a branch beside the chain is one [`best_chain_from_genesis`] would take instead.
    fn outgrown(&self) -> bool {
        use crate::messages::LedgerOperation;
        use crate::TlvDecode;
        let Ok(ledger) = &self.ledger else {
            return true;
        };
        let is_acquire = |u: &crate::SignedLedgerUpdate| {
            matches!(
                LedgerOperation::tlv_decode(&u.message),
                Ok(LedgerOperation::DisputeAcquire { .. })
            )
        };
        let able: Vec<&crate::SignedLedgerUpdate> = self
            .beside
            .iter()
            .filter(|u| self.seated.contains(&u.operator_id))
            .filter(|u| !self.refused.contains(&u.chain_hash()))
            .collect();
        let mut after: std::collections::HashMap<[u8; 32], Vec<&crate::SignedLedgerUpdate>> =
            Default::default();
        for u in &able {
            after.entry(u.previous_hash).or_default().push(u);
        }
        able.iter().any(|start| {
            let Some(at) = self.on_chain.get(&start.previous_hash).copied() else {
                return false;
            };
            if !continues_chain(Some(&ledger.history[at]), start, None) {
                return false;
            }
            // Every way on from `start`: how far it goes, and whether an acquire is on it.
            let (mut depth, mut acquired) = (0, false);
            let mut open = vec![(*start, 1)];
            while let Some((u, d)) = open.pop() {
                depth = depth.max(d);
                acquired |= is_acquire(u);
                for next in after.get(&u.chain_hash()).into_iter().flatten() {
                    if continues_chain(Some(u), next, None) {
                        open.push((next, d + 1));
                    }
                }
            }
            let ours = &ledger.history[at + 1..];
            let ours_acquired = || ours.iter().any(is_acquire);
            if acquired {
                depth > ours.len() || !ours_acquired()
            } else {
                depth > ours.len() && !ours_acquired()
            }
        })
    }

    /// Judge everything again.
    fn judge(&mut self) {
        use crate::messages::LedgerOperation;
        use crate::TlvDecode;
        self.judged += 1;
        let mut all = match std::mem::replace(&mut self.ledger, Err(String::new())) {
            Ok(l) => l.history,
            Err(_) => Vec::new(),
        };
        all.append(&mut self.beside);
        self.ledger = ledger_of_authentic_but(&all, &self.ledger_id, &mut self.refused);
        self.on_chain.clear();
        if let Ok(l) = &self.ledger {
            for (i, u) in l.history.iter().enumerate() {
                self.on_chain.insert(u.chain_hash(), i);
                self.seated.insert(u.operator_id);
                if let Ok(LedgerOperation::QuorumAddMember { quorum_member, .. }) =
                    LedgerOperation::tlv_decode(&u.message)
                {
                    self.seated.insert(quorum_member);
                }
            }
            self.seated
                .extend(crate::acceptance::seated_keys(&l.state));
        }
        let on_chain = &self.on_chain;
        all.retain(|u| !on_chain.contains_key(&u.chain_hash()));
        self.beside = all;
    }

    /// Forget the strangers' updates past [`MAX_STRANGERS`], newest first; their chain hashes.
    fn let_strangers_go(&mut self) -> std::collections::HashSet<[u8; 32]> {
        let mut gone = std::collections::HashSet::new();
        if self.ledger.is_ok() {
            let (seated, mut kept) = (&self.seated, 0);
            self.beside.retain(|u| {
                kept += !seated.contains(&u.operator_id) as usize;
                let stays = seated.contains(&u.operator_id) || kept <= MAX_STRANGERS;
                if !stays {
                    gone.insert(u.chain_hash());
                }
                stays
            });
            self.strangers = kept.min(MAX_STRANGERS);
            self.let_go |= !gone.is_empty() || self.strangers == MAX_STRANGERS;
        }
        gone
    }
}
