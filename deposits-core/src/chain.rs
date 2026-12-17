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
    // What a branch holds from an update on: a DisputeAcquire, and how many updates. Kept, or a
    // walk past F forks of N updates takes F * N steps, and anybody makes a fork of every update:
    // a copy with a cosigner's parity byte flipped has its hash.
    let mut reach: std::collections::HashMap<*const U, (bool, usize)> =
        std::collections::HashMap::new();
    let mut reach_of = |child: &U| -> (bool, usize) {
        let mut walked: Vec<&U> = Vec::new();
        let mut cur = Some(child);
        let (mut has_acquire, mut depth) = (false, 0usize);
        while let Some(u) = cur {
            if let Some(known) = reach.get(&std::ptr::from_ref(u)) {
                (has_acquire, depth) = *known;
                break;
            }
            walked.push(u);
            cur = children_of(Some(u)).first().copied();
        }
        for u in walked.into_iter().rev() {
            has_acquire |= is_acquire(u);
            depth += 1;
            reach.insert(std::ptr::from_ref(u), (has_acquire, depth));
        }
        (has_acquire, depth)
    };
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
                    let (has_acquire, depth) = reach_of(child);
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
    use crate::validation::{LedgerConformanceValidator, LedgerExport};
    let id = crate::types::LedgerState::compute_ledger_id(&operator_id, reserves_id, genesis_block);
    let copies = parity_copies(updates);
    let mut excluded = 0;
    loop {
        let mut chain = best_chain_from_genesis(updates, &banned, Some(&operator_id));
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
    let mut banned = std::collections::HashSet::new();
    loop {
        let chain =
            valid_chain_from_genesis(&of_it, banned.clone(), operator, &reserves, genesis_block);
        let (ledger, broke) = conforming(operator, &reserves, genesis_block, &chain)?;
        match broke {
            // Step around it, as around any refused update: another branch may be the ledger.
            Some(bad) if banned.len() < MAX_EXCLUSIONS => {
                banned.insert(bad);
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
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvDecode;
    let authorizer = crate::dep16::Dep16Authorizer::new();
    let mut ledger = Ledger::new(
        operator,
        reserves.to_string(),
        LedgerRole::Partner,
        Vec::new(),
        genesis_block,
    );
    for update in chain {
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
                .apply_with_verifier(&op, &authorizer, update.block_height)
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
            return Ok((ledger, Some((update.chain_hash(), seq, v.to_string()))));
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
    }
    Ok((ledger, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::LedgerOperation;
    use crate::tlv::TlvEncode;
    use crate::types::{CosignEntry, SignedLedgerUpdate};
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

    /// A copy with a cosigner's parity byte flipped has its update's hash and verifies, so each is
    /// a fork, and at each fork both branches were walked to their ends.
    #[test]
    fn a_chain_of_which_anybody_copied_every_update_is_walked_once() {
        let key = SecretKey::from_slice(&[7; 32]).unwrap();
        let by = PublicKey::from_secret_key(&Secp256k1::new(), &key);
        let mut chain: Vec<SignedLedgerUpdate> = Vec::new();
        for seq in 0..3000u64 {
            let o = LedgerOperation::QuorumJoin {
                operator_id: by,
                ledger_id: "x".into(),
                membership_expires: 5000,
            };
            let prev = chain.last().map_or([0; 32], |u| u.chain_hash());
            let mut u = SignedLedgerUpdate {
                message: o.tlv_encode(),
                message_type: o.message_type(),
                operator_id: by,
                ledger_id: [5; 32],
                sequence_number: seq,
                previous_hash: prev,
                content_hash: [0; 32],
                block_height: 1,
                block_hash: [9; 32],
                operator_signature: [seq as u8; 64],
                cosignatures: vec![CosignEntry {
                    cosigner_pubkey: by,
                    cosign_signature: [1; 64],
                    member_ledger_hash: [1; 32],
                }],
            };
            u.content_hash = u.compute_hash();
            chain.push(u);
        }
        let flipped = chain.iter().map(|u| {
            let mut u = u.clone();
            u.cosignatures[0].cosigner_pubkey = by.negate(&Secp256k1::new());
            u
        });
        let all: Vec<_> = flipped.chain(chain.iter().cloned()).collect();
        let began = std::time::Instant::now();
        let best = best_chain_from_genesis(&all, &Default::default(), Some(&by));
        let took = began.elapsed();
        let hashes = |c: &[SignedLedgerUpdate]| c.iter().map(|u| u.chain_hash()).collect::<Vec<_>>();
        assert_eq!(hashes(&best), hashes(&chain));
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }
}
