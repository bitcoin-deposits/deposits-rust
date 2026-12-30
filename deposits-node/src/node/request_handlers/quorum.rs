//! Quorum request handlers — split out of the monolithic
//! request_handlers.rs. See the sibling mod.rs.

use super::super::*;
use crate::node::consent_bounds::ConsentVerdict;

/// [`ConsentVerdict::Refuse`], to the asker.
const TOO_MANY_JOINS: &str =
    "not now: we joined as many new quorums as we do in a day; ask again in 144 blocks";

/// Least time between two relay reads of one ledger that consent requests cause (cl-deposits'
/// `*consent-catchup-min-interval-ms*`).
const CONSENT_FETCH_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
/// For how many blocks we join a quorum (about a week).
const JOIN_BLOCKS: u32 = 1000;
/// How long our own quorum may take to cosign a `QuorumJoin` before other requests pass it over.
const JOIN_PATIENCE: std::time::Duration =
    std::time::Duration::from_secs(if cfg!(test) { 1 } else { 8 });
/// How much longer the request that asked waits: within the 30 s a request is given.
const JOIN_WAIT: std::time::Duration =
    std::time::Duration::from_secs(if cfg!(test) { 1 } else { 16 });
/// After this a join we stopped waiting for is recorded or never will be (a cosign round is 30 s).
const JOIN_SETTLES: std::time::Duration = std::time::Duration::from_secs(45);
/// How long a ledger of ours that failed to take one is passed over.
const JOIN_STALL: std::time::Duration = std::time::Duration::from_secs(300);

impl Node {
    pub(crate) async fn process_quorum_add_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        use std::str::FromStr;

        tracing::info!(
            "Processing quorum_add request for ledger {}...",
            &request.ledger_id[..16.min(request.ledger_id.len())]
        );

        let member_pubkey_hex = match request.params.get("member_pubkey").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => {
                return (
                    false,
                    None,
                    Some("Missing member_pubkey parameter".to_string()),
                )
            }
        };
        let member_ledger_id = match request
            .params
            .get("member_ledger_id")
            .and_then(|v| v.as_str())
        {
            Some(s) => s.to_string(),
            None => {
                return (
                    false,
                    None,
                    Some("Missing member_ledger_id parameter".to_string()),
                )
            }
        };

        let quorum_member = match PublicKey::from_str(member_pubkey_hex) {
            Ok(pk) => pk,
            Err(e) => return (false, None, Some(format!("Invalid member_pubkey: {}", e))),
        };

        if member_ledger_id.len() != 64 || !member_ledger_id.chars().all(|c| c.is_ascii_hexdigit())
        {
            return (
                false,
                None,
                Some("member_ledger_id must be 64 hex chars".to_string()),
            );
        }

        // Resolve ledger_id
        let ledger_id = if request.ledger_id.len() == 64
            && request.ledger_id.chars().all(|c| c.is_ascii_hexdigit())
        {
            request.ledger_id.clone()
        } else {
            match self.get_ledger_by_reserves_key(&request.ledger_id) {
                Some((_, ledger)) => ledger.ledger_id_hex(),
                None => {
                    return (
                        false,
                        None,
                        Some(format!("Ledger not found: {}", &request.ledger_id[..16])),
                    )
                }
            }
        };

        // Extract fee limits the member is imposing (from their advertisement)
        let min_fee_bps = request
            .params
            .get("min_fee_bps")
            .and_then(|v| v.as_u64())
            .map(|v| v as u16);
        let min_fee_fixed = request.params.get("min_fee_fixed").and_then(|v| v.as_u64());
        let max_fee_period = request
            .params
            .get("max_fee_period")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);

        // Extract membership duration from request
        let membership_until = request
            .params
            .get("membership_until")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);

        // The ruleset proposed to the member: the one the next QuorumBegin
        // will commit to (rotations move to the current ruleset rather than
        // inheriting); a later QuorumBegin reaffirms it.
        // DEP-18 §operator policy: a balance-commit-v4 ledger stays on it
        // (anchor-ladder-v5 lacks MissingBalanceCommitment); otherwise propose
        // the policy target. Naming is policy; members' declarations are what
        // the QuorumBegin is judged on.
        // DEP-18 §operator policy (proposed_ruleset): propose what this member is known to
        // support, from its last signed declaration on this ledger (staged, else seated). A
        // member on an older release refuses a ruleset it does not know, so proposing the
        // policy target blind failed every rotation while versions were mixed.
        let chosen_ruleset = {
            let ledgers = self.handler.ledgers.lock().unwrap();
            ledgers
                .get(&ledger_id)
                .map(|l| {
                    let st = &l.read().unwrap().state;
                    let declaration = st
                        .next_quorum_members
                        .iter()
                        .chain(st.quorum_members.iter())
                        .find(|m| m.pubkey == quorum_member)
                        .map(|m| m.supported_rulesets.clone());
                    let current =
                        if st.active_ruleset_name.is_empty() && st.quorum_members.is_empty() {
                            deposits_core::types::NEW_LEDGER_RULESET.to_string()
                        } else {
                            st.active_ruleset_name.clone()
                        };
                    deposits_core::types::proposed_ruleset(&current, declaration.as_deref())
                })
                .unwrap_or_else(|| deposits_core::types::NEW_LEDGER_RULESET.to_string())
        };

        // DEP-20 §8: the depositors' dormancy terms are the members' declarations; a quorum that
        // declares none resets them to the defaults.
        let blocks = |k: &str| {
            request
                .params
                .get(k)
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok())
        };
        let dormancy = (blocks("dormancy_blocks"), blocks("dormancy_notice_blocks"));
        // DEP-23 §2: "role" (0 a member, 1 a standby) and "succession_max_msats", the seat a
        // one-vault ledger stages the key in and what the key would take over (§8.2).
        let role = match request.params.get("role").map(|v| v.as_u64()) {
            None => None,
            Some(Some(r @ 0..=1)) => Some(r as u8),
            Some(_) => return (false, None, Some("role is 0 (member) or 1 (standby)".to_string())),
        };
        let succession_max_msats = request
            .params
            .get("succession_max_msats")
            .and_then(|v| v.as_u64());

        let proposed_terms = crate::node::coordination::ConsentProposedTerms {
            chosen_ruleset: &chosen_ruleset,
            min_fee_bps,
            min_fee_fixed,
            max_fee_period,
            membership_until,
        };

        // Request consent from the member — they sign and record QuorumJoin
        let consent_result = match self
            .request_consent(&quorum_member, &member_ledger_id, &ledger_id, proposed_terms)
            .await
        {
            Ok(result) => result,
            Err(e) => {
                tracing::error!("Consent request failed: {}", e);
                return (false, None, Some(format!("Member consent failed: {}", e)));
            }
        };

        let member_ledger_id = consent_result
            .member_ledger_id
            .clone()
            .unwrap_or(member_ledger_id);
        match self
            .add_quorum_member(
                &ledger_id,
                quorum_member,
                &member_ledger_id,
                consent_result.consent_signature,
                min_fee_bps,
                min_fee_fixed,
                max_fee_period,
                membership_until,
                consent_result.member_response,
                consent_result.member_signature,
                dormancy,
                (role, succession_max_msats),
            )
            .await
        {
            Ok(event_id) => {
                let result = serde_json::json!({
                    "status": "SUCCESS",
                    "event_id": event_id,
                    "member": member_pubkey_hex,
                    "member_ledger_id": member_ledger_id,
                });
                (true, Some(result.to_string()), None)
            }
            Err(e) => {
                tracing::error!("quorum_add failed: {}", e);
                (false, None, Some(e.to_string()))
            }
        }
    }

    pub(crate) async fn process_quorum_remove_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        use std::str::FromStr;

        let member_pubkey_hex = match request.params.get("member_pubkey").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => {
                return (
                    false,
                    None,
                    Some("Missing member_pubkey parameter".to_string()),
                )
            }
        };

        let quorum_member = match PublicKey::from_str(member_pubkey_hex) {
            Ok(pk) => pk,
            Err(e) => return (false, None, Some(format!("Invalid member_pubkey: {}", e))),
        };

        let ledger_id = &request.ledger_id;

        tracing::info!(
            "Removing quorum member {}... from ledger {}...",
            &member_pubkey_hex[..16.min(member_pubkey_hex.len())],
            &ledger_id[..16.min(ledger_id.len())]
        );

        let operation = LedgerOperation::QuorumRemoveMember {
            quorum_member,
            operator_signature: [0u8; 64], // filled by commit_operation
        };

        match self.commit_operation(ledger_id, operation).await {
            Ok(_) => {
                tracing::info!(
                    "Quorum member removed: {}...",
                    &member_pubkey_hex[..16.min(member_pubkey_hex.len())]
                );
                let result = serde_json::json!({ "removed": member_pubkey_hex });
                (true, Some(result.to_string()), None)
            }
            Err(e) => (
                false,
                None,
                Some(format!("Failed to remove quorum member: {}", e)),
            ),
        }
    }

    pub(crate) async fn process_quorum_join_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        use std::str::FromStr;

        tracing::info!(
            "Processing quorum_join request for ledger {}...",
            &request.ledger_id[..16.min(request.ledger_id.len())]
        );

        let target_operator_hex = match request
            .params
            .get("target_operator")
            .and_then(|v| v.as_str())
        {
            Some(s) => s,
            None => {
                return (
                    false,
                    None,
                    Some("Missing target_operator parameter".to_string()),
                )
            }
        };
        let target_ledger_id = match request
            .params
            .get("target_ledger_id")
            .and_then(|v| v.as_str())
        {
            Some(s) => s.to_string(),
            None => {
                return (
                    false,
                    None,
                    Some("Missing target_ledger_id parameter".to_string()),
                )
            }
        };
        let membership_expires = match request
            .params
            .get("membership_expires")
            .and_then(|v| v.as_u64())
        {
            Some(v) => v as u32,
            None => {
                return (
                    false,
                    None,
                    Some("Missing membership_expires parameter".to_string()),
                )
            }
        };

        let target_operator = match PublicKey::from_str(target_operator_hex) {
            Ok(pk) => pk,
            Err(e) => return (false, None, Some(format!("Invalid target_operator: {}", e))),
        };

        if target_ledger_id.len() != 64 || !target_ledger_id.chars().all(|c| c.is_ascii_hexdigit())
        {
            return (
                false,
                None,
                Some("target_ledger_id must be 64 hex chars".to_string()),
            );
        }

        // Resolve our ledger_id
        let our_ledger_id = if request.ledger_id.len() == 64
            && request.ledger_id.chars().all(|c| c.is_ascii_hexdigit())
        {
            request.ledger_id.clone()
        } else {
            match self.get_ledger_by_reserves_key(&request.ledger_id) {
                Some((_, ledger)) => ledger.ledger_id_hex(),
                None => {
                    return (
                        false,
                        None,
                        Some(format!("Ledger not found: {}", &request.ledger_id[..16])),
                    )
                }
            }
        };

        // Sign consent: COLLATERAL_CONSENT || operator_pubkey(33 bytes) || ledger_id(string bytes)
        let _signature = {
            use bitcoin::hashes::{sha256, Hash};
            use deposits_signer_api::{SigPurpose, SignContext};

            let mut sign_content = Vec::new();
            sign_content.extend_from_slice(b"COLLATERAL_CONSENT");
            sign_content.extend_from_slice(&target_operator.serialize());
            sign_content.extend_from_slice(target_ledger_id.as_bytes());

            let hash = sha256::Hash::hash(&sign_content);
            match self.handler.signer.bip340_sign(
                &SignContext::no_ledger(SigPurpose::Bip340Untagged),
                hash.as_byte_array(),
            ) {
                Ok(sig) => sig,
                Err(e) => return (false, None, Some(format!("collateral consent sign: {}", e))),
            }
        };

        match self
            .record_quorum_join(
                &our_ledger_id,
                target_operator,
                &target_ledger_id,
                membership_expires,
            )
            .await
        {
            Ok(event_id) => {
                let result = serde_json::json!({
                    "status": "SUCCESS",
                    "event_id": event_id,
                    "target_operator": target_operator_hex,
                    "target_ledger_id": target_ledger_id,
                    "membership_expires": membership_expires,
                });
                (true, Some(result.to_string()), None)
            }
            Err(e) => {
                tracing::error!("quorum_join failed: {}", e);
                (false, None, Some(e.to_string()))
            }
        }
    }

    /// Whether a consent request about `ledger_id` may read the relays now: at most once per
    /// ledger per [`CONSENT_FETCH_MIN_INTERVAL`], as the cosign catch-up gate does.
    fn admit_consent_fetch(&self, ledger_id: &str) -> bool {
        let mut last = self.consent_fetches.lock().unwrap();
        let now = std::time::Instant::now();
        last.retain(|_, t| now.duration_since(*t) < CONSENT_FETCH_MIN_INTERVAL);
        if last.contains_key(ledger_id) {
            return false;
        }
        last.insert(ledger_id.to_string(), now);
        true
    }

    /// Follow the custody of the ledger a consent request is about to who asks, before the request
    /// takes its turn on our ledger's worker. Winners ask at about the same time, at the same
    /// ledger of ours, and each may stand on a deep one: read in turn on that worker, the requests
    /// behind the first few ran out of their askers' time. Nothing is answered or recorded here.
    ///
    /// Anyone can name any ledger we hold, a deep one under dispute included, which takes far longer
    /// than 30 s to read. So a place is kept for a few seconds at a time, the pages read staying for
    /// the next turn; a ledger takes one place however many ask about it, and who asks while it is
    /// read waits for what that finds.
    pub(crate) async fn follow_asker(&self, request: &crate::nostr::LedgerRequest) {
        let param = |k| request.params.get(k).and_then(|v| v.as_str());
        let (Some(theirs), Some(asker)) = (param("operator_ledger_id"), param("operator_pubkey"))
        else {
            return;
        };
        // One we do not hold arrives with the request itself.
        let moved = || {
            let held = self.handler.ledgers.lock().unwrap().get(theirs).cloned();
            held.is_some_and(|l| l.read().unwrap().state.operator_key.to_string() != asker)
        };
        if !self.is_operator_of_ledger(&self.resolve_ledger_id(&request.ledger_id)) || !moved() {
            return;
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            let _only = self.relay_walks.follow(theirs).await;
            if !moved() || !self.admit_consent_fetch(theirs) {
                return;
            }
            loop {
                let _place = self.relay_walks.askers.acquire().await;
                let turn = self.reimport_joined_ledger(theirs);
                match tokio::time::timeout(crate::node::relay_walk::ASKER_TURN, turn).await {
                    Ok(Ok(())) => return,
                    Ok(Err(e)) => return tracing::warn!("consent_request: following {theirs}: {e}"),
                    Err(_) if !self.relay_walks.unfinished(theirs) => return,
                    Err(_) => {}
                }
            }
        })
        .await;
        // Where that did not find the asker, the worker does not read it all again.
        let mut read = self.consent_fetches.lock().unwrap();
        if let Some(at) = read.get_mut(theirs) {
            *at = std::time::Instant::now();
        }
    }

    /// Our `QuorumJoin` for the ledger `theirs`, on the ledger of ours `asked` or, where that one's
    /// quorum does not cosign, on another that takes it: the ledger it is on, and when it expires.
    ///
    /// A ledger whose quorum keeps us waiting is passed over for a while: other winners' requests
    /// are behind this one (signet rehearsal: two of ref6's three ledgers had silent quorums, and
    /// each request at them held the rest for 30 s and was then given up without an answer).
    ///
    /// One seat, one join. One we hold is used, or renewed where it stands; and while a ledger of
    /// ours may still commit one, the asker is told to come back, and no other is tried.
    ///
    /// What a day may bring (DEP-05 §Joining) is counted on the ledger the join would go on, by the
    /// joins recorded there: one a silent quorum never cosigned counts nowhere. Refused, or on record
    /// already, nothing is asked of a quorum and nobody waits. `Err` is for the asker.
    async fn record_join_on_one_of_ours(
        &self,
        asked: &str,
        operator: PublicKey,
        theirs: &str,
        height: u32,
        until: Option<u32>,
    ) -> Result<(String, u32), String> {
        // The operator names the height it stages us until (`membership_until`); without one,
        // about a week.
        let expires = until.filter(|u| *u > height).unwrap_or(height + JOIN_BLOCKS);
        let no = |why: String| Err(format!("Failed to record QuorumJoin: {why}"));
        let mut failed = String::from("their quorums do not cosign at present");
        loop {
            let held = self.held_join(operator, theirs, height);
            let asked_at = |ours: &str| {
                self.consent_asked(ours, &operator, theirs, &[], height, expires)
            };
            if let Some((ours, until)) = &held {
                if asked_at(ours).0 == ConsentVerdict::OnRecord {
                    self.joins_under_way.lock().unwrap().remove(theirs);
                    return Ok((ours.clone(), *until));
                }
            }
            if let Some(since) = self.joins_under_way.lock().unwrap().get(theirs) {
                if since.elapsed() < JOIN_SETTLES {
                    return no("not yet: our quorum is still asked to cosign our join; retry".into());
                }
            }
            let ours = held.map_or_else(|| self.joining_ledger(asked), |(ours, _)| ours);
            if self.joins_stall(&ours) {
                return no(format!("no ledger of ours takes a join now: {failed}"));
            }
            if asked_at(&ours).0 == ConsentVerdict::Refuse {
                return Err(TOO_MANY_JOINS.to_string());
            }
            // Left standing when we are cut off below or by the request's own limit.
            let now = std::time::Instant::now();
            (self.joins_under_way.lock().unwrap()).insert(theirs.to_string(), now);
            let stalls = || {
                let now = std::time::Instant::now();
                self.stalled_joins.lock().unwrap().insert(ours.clone(), now);
            };
            let mut join = Box::pin(self.record_quorum_join(&ours, operator, theirs, expires));
            let done = match tokio::time::timeout(JOIN_PATIENCE, &mut join).await {
                Ok(done) => done,
                Err(_) => {
                    stalls();
                    match tokio::time::timeout(JOIN_WAIT, &mut join).await {
                        Ok(done) => done,
                        Err(_) => continue,
                    }
                }
            };
            self.joins_under_way.lock().unwrap().remove(theirs);
            match done {
                Ok(_) => {
                    self.stalled_joins.lock().unwrap().remove(&ours);
                    return Ok((ours.clone(), expires));
                }
                Err(e) => {
                    stalls();
                    tracing::warn!("QuorumJoin on our ledger {ours:.16}: {e}");
                    failed = e.to_string();
                }
            }
        }
    }

    /// The ledger of ours that holds an unexpired `QuorumJoin` of ours for `theirs`, with its expiry.
    fn held_join(&self, operator: PublicKey, theirs: &str, height: u32) -> Option<(String, u32)> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        (ledgers.iter().filter(|(id, _)| id.len() == 64))
            .filter_map(|(id, l)| {
                let l = l.read().unwrap();
                let ours = self.is_me(&l.state.operator_key)
                    && l.state.dispute_state == deposits_core::types::DisputeState::Normal;
                let join = (l.state.joined_quorums.iter())
                    .find(|j| j.operator_id == operator && j.ledger_id == theirs)
                    .filter(|j| ours && j.membership_expires > height)?;
                Some((id.clone(), join.membership_expires))
            })
            .max_by_key(|(_, until)| *until)
    }

    /// Whether `ours` failed to take a join lately.
    pub(crate) fn joins_stall(&self, ours: &str) -> bool {
        (self.stalled_joins.lock().unwrap().get(ours)).is_some_and(|t| t.elapsed() < JOIN_STALL)
    }

    /// Handle a consent_request from an operator wanting us to join their quorum.
    ///
    /// Auto-consents: signs the consent content, records QuorumJoin on our ledger,
    /// and returns the signature so the operator can record QuorumAddMember.
    pub(crate) async fn process_consent_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        use std::str::FromStr;

        // The relay broadcasts kind:20101 events to every interested
        // subscriber, and our consent-time piggyback adds the operator's
        // ledger to our interested set. As a side effect, future
        // consent_requests targeting that operator's *member* ledger also
        // reach us — we'd then try to record QuorumJoin on a ledger we
        // don't operate, which the state machine rejects with
        // `quorum_join_wrong_role`. Drop silently when we're not the
        // intended recipient.
        if !self.is_operator_of_ledger(&request.ledger_id) {
            tracing::debug!(
                "Ignoring consent_request for ledger {}... (not our operator ledger)",
                &request.ledger_id[..16.min(request.ledger_id.len())]
            );
            // Unless it names US (`#p`): then the asker picked a ledger we do not operate, and
            // waiting out its timeout tells it nothing (signet rehearsal 2026-12-16: a cl winner
            // asked at its own ledger's id and could never seat us). Who operates a ledger is
            // public, so the answer gives a stranger nothing.
            if request
                .addressee
                .as_ref()
                .is_some_and(|a| self.nostr.is_self_addressed(a))
            {
                return (
                    false,
                    None,
                    Some(format!(
                        "we do not operate ledger {}: ask at a ledger we operate",
                        &request.ledger_id[..16.min(request.ledger_id.len())]
                    )),
                );
            }
            return (false, None, None);
        }

        tracing::info!(
            "Processing consent_request for ledger {}...",
            &request.ledger_id[..16.min(request.ledger_id.len())]
        );

        let claimed_tip = match crate::node::carried::asked_sequence(&request.params) {
            Ok(tip) => tip,
            Err(e) => return (false, None, Some(e)),
        };

        let operator_pubkey_hex = match request
            .params
            .get("operator_pubkey")
            .and_then(|v| v.as_str())
        {
            Some(s) => s,
            None => {
                return (
                    false,
                    None,
                    Some("Missing operator_pubkey parameter".to_string()),
                )
            }
        };
        let operator_ledger_id = match request
            .params
            .get("operator_ledger_id")
            .and_then(|v| v.as_str())
        {
            Some(s) => s.to_string(),
            None => {
                return (
                    false,
                    None,
                    Some("Missing operator_ledger_id parameter".to_string()),
                )
            }
        };

        let operator_pubkey = match PublicKey::from_str(operator_pubkey_hex) {
            Ok(pk) => pk,
            Err(e) => return (false, None, Some(format!("Invalid operator_pubkey: {}", e))),
        };
        // The operator's word (DEP-04 §Who may ask): a consent puts a `QuorumJoin` on our ledger, and
        // what we write for askers is bounded. Anyone's word would use that up in others' names.
        let attestation = request
            .subkey_account
            .as_deref()
            .zip(request.subkey_attestation.as_deref());
        if !crate::node::request_auth::speaks_for(&operator_pubkey, &request.sender, attestation) {
            return (
                false,
                None,
                Some("consent_request is for the operator it names".to_string()),
            );
        }

        if operator_ledger_id.len() != 64
            || !operator_ledger_id.chars().all(|c| c.is_ascii_hexdigit())
        {
            return (
                false,
                None,
                Some("operator_ledger_id must be 64 hex chars".to_string()),
            );
        }

        // Validate the operator's ledger before consenting. The operator
        // piggybacks its full update history in `ledger_history`; we decode,
        // validate the chain via LedgerConformanceValidator (inside
        // import_ledger), and only sign if the ledger is well-formed and the
        // claimed operator_pubkey/operator_ledger_id match what's in the
        // genesis. Without this gate a member would attest blind, and the
        // dispute path later can't fork a ledger we never imported.
        {
            use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
            use deposits_core::messages::LedgerOperation;
            use deposits_core::types::LedgerState;
            use deposits_core::types::SignedLedgerUpdate;
            use deposits_core::validation::LedgerExport;
            use deposits_core::{TlvDecode, TlvEncode as _};

            let history_b64 = match request.params.get("ledger_history") {
                Some(serde_json::Value::Array(arr)) => arr,
                _ => {
                    return (
                        false,
                        None,
                        Some(
                            "Missing ledger_history (operator must piggyback ledger updates)"
                                .to_string(),
                        ),
                    );
                }
            };

            let mut updates: Vec<SignedLedgerUpdate> = Vec::with_capacity(history_b64.len());
            for (i, entry) in history_b64.iter().enumerate() {
                let s = match entry.as_str() {
                    Some(s) => s,
                    None => {
                        return (
                            false,
                            None,
                            Some(format!("ledger_history[{}] is not a string", i)),
                        );
                    }
                };
                let bytes = match BASE64.decode(s) {
                    Ok(b) => b,
                    Err(e) => {
                        return (
                            false,
                            None,
                            Some(format!("ledger_history[{}] base64 decode failed: {}", i, e)),
                        );
                    }
                };
                match SignedLedgerUpdate::tlv_decode(&bytes) {
                    Ok(u) => updates.push(u),
                    Err(e) => {
                        return (
                            false,
                            None,
                            Some(format!("ledger_history[{}] tlv decode failed: {:?}", i, e)),
                        );
                    }
                }
            }

            // Genesis must be the first update and a LedgerOpen.
            let (claimed_operator, reserves_id, genesis_block) = match updates.first() {
                Some(u) => match LedgerOperation::tlv_decode(&u.message) {
                    Ok(LedgerOperation::LedgerOpen {
                        operator_id,
                        reserves_id,
                        genesis_block,
                        ..
                    }) => (operator_id, reserves_id, genesis_block),
                    _ => {
                        return (
                            false,
                            None,
                            Some("ledger_history[0] must be a LedgerOpen operation".to_string()),
                        );
                    }
                },
                None => {
                    return (
                        false,
                        None,
                        Some("ledger_history is empty (no LedgerOpen)".to_string()),
                    );
                }
            };

            // The computed ledger_id must match the claimed operator_ledger_id.
            let computed_ledger_id =
                LedgerState::compute_ledger_id(&claimed_operator, &reserves_id, genesis_block);
            if hex::encode(computed_ledger_id) != operator_ledger_id {
                return (
                    false,
                    None,
                    Some(format!(
                        "operator_ledger_id mismatch: param={}, computed={}",
                        operator_ledger_id,
                        hex::encode(computed_ledger_id)
                    )),
                );
            }

            let block_height = self.wallet.get_block_height().unwrap_or(0);
            // Before we hold and store a ledger for an asker we would refuse.
            if !self.handler.ledgers.lock().unwrap().contains_key(&operator_ledger_id) {
                let (verdict, _) = self.consent_asked(
                    &self.joining_ledger(&request.ledger_id),
                    &operator_pubkey,
                    &operator_ledger_id,
                    &updates,
                    block_height,
                    block_height + JOIN_BLOCKS,
                );
                if verdict == ConsentVerdict::Refuse {
                    return (false, None, Some(TOO_MANY_JOINS.to_string()));
                }
            }
            let export = LedgerExport::new(
                computed_ledger_id,
                genesis_block,
                claimed_operator,
                reserves_id,
                updates,
                block_height,
            );

            if let Err(e) = self.handler.import_ledger(export) {
                return (
                    false,
                    None,
                    Some(format!(
                        "Refusing consent: operator's ledger failed validation: {}",
                        e
                    )),
                );
            }
            if let Some(why) = self.handler.unvouched(&operator_ledger_id, u64::MAX) {
                return (false, None, Some(format!("Refusing consent: {}", why)));
            }
            // A long ledger arrives as a LedgerOpen-rooted prefix plus
            // `ledger_sequence` (see request_consent); the rest gap-fills.
            tracing::info!(
                "Validated and imported operator ledger {}... before consenting ({} updates sent, operator tip {:?})",
                &operator_ledger_id[..16],
                history_b64.len(),
                claimed_tip
            );
            self.ensure_actor_for(&operator_ledger_id);

            // DEP-05 §Consent: the asker is the ledger's operator: its LedgerOpen's, or, after a
            // dispute, the custodian its latest binding DisputeAcquire names. A winner gathers
            // its new quorum's consents before that quorum exists (DEP-06 §Phase 4).
            let holder = |node: &Self| {
                node.get_ledger(&operator_ledger_id)
                    .map(|l| l.state.operator_key)
            };
            if holder(self) != Some(operator_pubkey) {
                // A stranger can ask about any ledger it likes, and each such question would walk
                // that ledger's whole relay history: once per ledger in a while, whoever asks.
                if !self.admit_consent_fetch(&operator_ledger_id) {
                    return (
                        false,
                        None,
                        Some(format!(
                            "not yet: we read the relays for {}... moments ago; retry",
                            &operator_ledger_id[..16]
                        )),
                    );
                }
                if let Err(e) = self.reimport_joined_ledger(&operator_ledger_id).await {
                    tracing::warn!(
                        "consent_request for {}...: following its custody: {}",
                        &operator_ledger_id[..16],
                        e
                    );
                }
                if holder(self) != Some(operator_pubkey) {
                    return (
                        false,
                        None,
                        Some(format!(
                            "operator_pubkey mismatch: param={}, LedgerOpen={}, and no binding \
                             DisputeAcquire we hold names it",
                            operator_pubkey_hex,
                            hex::encode(claimed_operator.serialize())
                        )),
                    );
                }
                self.ensure_actor_for(&operator_ledger_id);
            }
        }

        // Member policy (ruled 2026-11-14): a seat on a quorum past its expiry is
        // offered, never owed. Declined with DEPOSITS_REFUSE_POST_EXPIRY_ROTATION=1.
        {
            let expiry = self
                .handler
                .ledgers
                .lock()
                .unwrap()
                .get(&operator_ledger_id)
                .and_then(|l| l.read().unwrap().state.quorum_expiry);
            let tip = self.wallet.get_block_height().unwrap_or(0);
            if !deposits_core::types::member_cosigns_post_expiry(
                tip,
                expiry,
                true,
                deposits_core::types::cosign_post_expiry_policy(),
            ) {
                return (
                    false,
                    None,
                    Some(format!(
                        "member policy: we do not join a rotation past quorum_expiry {:?}",
                        expiry
                    )),
                );
            }
        }

        // Sign consent: COLLATERAL_CONSENT || operator_pubkey(33 bytes) || ledger_id(string bytes)
        let mut sign_content = Vec::new();
        sign_content.extend_from_slice(b"COLLATERAL_CONSENT");
        sign_content.extend_from_slice(&operator_pubkey.serialize());
        sign_content.extend_from_slice(operator_ledger_id.as_bytes());

        let signature = {
            use bitcoin::hashes::{sha256, Hash};
            use deposits_signer_api::{SigPurpose, SignContext};

            let hash = sha256::Hash::hash(&sign_content);
            match self.handler.signer.bip340_sign(
                &SignContext::no_ledger(SigPurpose::Bip340Untagged),
                hash.as_byte_array(),
            ) {
                Ok(sig) => sig,
                Err(e) => return (false, None, Some(format!("collateral consent sign: {}", e))),
            }
        };

        // Q1: build + sign the canonical QuorumMemberResponse blob carrying
        // chosen ruleset and member terms. Operator-proposed terms are echoed
        // straight back; future Q2 work lets the member negotiate them.
        let chosen_ruleset = request
            .params
            .get("chosen_ruleset")
            .and_then(|v| v.as_str())
            .unwrap_or(deposits_core::ruleset::CURRENT)
            .to_string();

        // Refuse to attest to a ruleset this binary can't enforce. Without
        // this gate a member could silently sign a blob promising semantics
        // it has no implementation for, and the resulting QuorumBegin would
        // be invalid against this peer at every later validation step.
        if deposits_core::ruleset::lookup(&chosen_ruleset).is_none() {
            return (
                false,
                None,
                Some(format!(
                    "Refusing consent: operator proposed ruleset '{}' which this node does not support (supports: {:?})",
                    chosen_ruleset,
                    deposits_core::ruleset::all_supported_names()
                )),
            );
        }
        // Record QuorumJoin on a ledger of ours: the response names it.
        let current_block = self.wallet.get_block_height().unwrap_or(0);
        let (our_ledger_id, membership_expires) = match self
            .record_join_on_one_of_ours(
                &request.ledger_id,
                operator_pubkey,
                &operator_ledger_id,
                current_block,
                request
                    .params
                    .get("membership_until")
                    .and_then(|v| v.as_u64())
                    .and_then(|u| u32::try_from(u).ok()),
            )
            .await
        {
            Ok(join) => join,
            Err(e) => {
                tracing::warn!(
                    "consent refused to {}... for ledger {}...: {}",
                    &operator_pubkey_hex[..16.min(operator_pubkey_hex.len())],
                    &operator_ledger_id[..16],
                    e
                );
                return (false, None, Some(e));
            }
        };

        let proposed_min_fee_bps = request
            .params
            .get("min_fee_bps")
            .and_then(|v| v.as_u64())
            .map(|v| v as u16);
        let proposed_min_fee_fixed = request.params.get("min_fee_fixed").and_then(|v| v.as_u64());
        let proposed_max_fee_period = request
            .params
            .get("max_fee_period")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);
        let proposed_membership_until = request
            .params
            .get("membership_until")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);

        let our_pubkey = match PublicKey::from_str(&self.node_id_hex) {
            Ok(pk) => pk,
            Err(e) => return (false, None, Some(format!("our pubkey: {}", e))),
        };
        let response_blob = {
            use deposits_core::types::{QuorumMemberResponse, QUORUM_MEMBER_RESPONSE_VERSION};
            use deposits_core::TlvEncode as _;
            let supported_rulesets: Vec<String> = deposits_core::ruleset::all_supported_names()
                .iter()
                .map(|s| s.to_string())
                .collect();
            let r = QuorumMemberResponse {
                response_version: QUORUM_MEMBER_RESPONSE_VERSION,
                member_pubkey: our_pubkey,
                operator_pubkey,
                operator_ledger_id: operator_ledger_id.clone(),
                chosen_ruleset,
                supported_rulesets,
                member_ledger_id: our_ledger_id.clone(),
                min_fee_bps: proposed_min_fee_bps,
                min_fee_fixed: proposed_min_fee_fixed,
                max_fee_period: proposed_max_fee_period,
                membership_until: proposed_membership_until,
                dispute_response_blocks: None,
                dispute_arm_blocks: None,
                service_response_blocks: None,
                max_transfer_timeout_blocks: None,
                max_descriptor_bytes: None,
                compensation_bps: None,
                compensation_deposit_id: None,
                compensation_frequency_blocks: None,
            };
            r.tlv_encode()
        };
        let response_signature = {
            use deposits_core::types::quorum_member_response_digest;
            use deposits_signer_api::{SigPurpose, SignContext};
            let digest = quorum_member_response_digest(&response_blob);
            match self
                .handler
                .signer
                .bip340_sign(&SignContext::no_ledger(SigPurpose::Bip340Untagged), &digest)
            {
                Ok(sig) => sig,
                Err(e) => return (false, None, Some(format!("member response sign: {}", e))),
            }
        };

        // Subscribe to the operator's ledger so future cosign requests
        // (kind 20101 with #l = operator_ledger_id) aren't dropped by
        // the interested-ledgers filter before they reach the handler.
        self.nostr.add_interested_ledger(operator_ledger_id.clone());

        tracing::info!(
            "Consent granted: recorded QuorumJoin for operator {}... on our ledger {}...",
            &operator_pubkey_hex[..16.min(operator_pubkey_hex.len())],
            &our_ledger_id[..16]
        );
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let result = serde_json::json!({
            "status": "CONSENT_GRANTED",
            "consent_signature": hex::encode(signature),
            "membership_expires": membership_expires,
            "member_ledger_id": our_ledger_id,
            "member_response": BASE64.encode(&response_blob),
            "member_signature": hex::encode(response_signature),
        });
        (true, Some(result.to_string()), None)
    }

    /// DEP-18 off-chain consensus-version upgrade. Builds a `QuorumUpgrade`
    /// op and commits it through the normal cosign+append path. Conformance
    /// (run by every cosigner) enforces that the target is a known ruleset in
    /// the same reserves-cascade family — so this never moves reserves on-chain.
    pub(crate) async fn process_quorum_upgrade_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        let new_version = match request
            .params
            .get("new_protocol_version")
            .and_then(|v| v.as_str())
        {
            Some(s) => s.to_string(),
            None => {
                return (
                    false,
                    None,
                    Some("Missing new_protocol_version parameter".to_string()),
                )
            }
        };

        // Fail fast on an unknown ruleset with a clear message (conformance
        // would also reject it, but only after building/cosigning).
        if deposits_core::ruleset::lookup(&new_version).is_none() {
            return (
                false,
                None,
                Some(format!("unknown ruleset {:?}", new_version)),
            );
        }

        let op = deposits_core::messages::LedgerOperation::QuorumUpgrade {
            new_protocol_version: new_version.clone(),
        };
        match self.commit_operation(&request.ledger_id, op).await {
            Ok(content_hash) => (
                true,
                Some(
                    serde_json::json!({
                        "new_protocol_version": new_version,
                        "content_hash": content_hash,
                    })
                    .to_string(),
                ),
                None,
            ),
            Err(e) => (false, None, Some(format!("quorum_upgrade failed: {}", e))),
        }
    }

    pub(crate) async fn process_quorum_begin_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        tracing::info!(
            "Processing quorum_begin request for ledger {}...",
            &request.ledger_id[..16.min(request.ledger_id.len())]
        );

        // Resolve ledger_id
        let ledger_id = if request.ledger_id.len() == 64
            && request.ledger_id.chars().all(|c| c.is_ascii_hexdigit())
        {
            request.ledger_id.clone()
        } else {
            match self.get_ledger_by_reserves_key(&request.ledger_id) {
                Some((_, ledger)) => ledger.ledger_id_hex(),
                None => {
                    return (
                        false,
                        None,
                        Some(format!("Ledger not found: {}", &request.ledger_id[..16])),
                    )
                }
            }
        };

        // DEP-23: a one-vault ledger's vault is rotated by the record its keys sign
        if self.rotates_one_vault(&ledger_id) {
            // the opening it was kept for is recorded: what a crash left of it goes
            crate::node::vault_opening::forget_opening(&self.data_dir, &ledger_id);
            return self.process_one_vault_rotation(&ledger_id, request).await;
        }

        // Sync wallet to see current UTXOs
        if let Err(e) = self.wallet.sync() {
            tracing::warn!("Wallet sync failed before quorum_begin: {}", e);
        }

        // Optional collateral-ratio override. When set, the new
        // QuorumBegin uses this ratio (and it carries forward as
        // the new "current ratio" for subsequent rotations). When
        // unset, the ratio from state is preserved.
        let collateral_bps = request
            .params
            .get("collateral_bps")
            .and_then(|v| v.as_u64())
            .map(|v| v as u16);

        // Optional amount_sats — used only by the genesis path (no
        // legacy reserves UTXO). Ignored when rotating an existing
        // reserves UTXO; that path uses the existing UTXO's amount.
        let amount_sats = request.params.get("amount_sats").and_then(|v| v.as_u64());

        // Optional protocol_version override. Falls back to the
        // ledger's currently-active ruleset if absent.
        let protocol_version = request
            .params
            .get("protocol_version")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        // Optional expiry_blocks override. None → daemon picks
        // a sensible default (currently `current_block + 1000`).
        let expiry_blocks = request
            .params
            .get("expiry_blocks")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);

        // DEP-20 §4: "splice_in_outpoint": "<txid hex, internal byte order>:<vout>", a confirmed
        // UTXO paying the operator key's P2WPKH, added at this rotation.
        if let Some(sp) = request
            .params
            .get("splice_in_outpoint")
            .and_then(|v| v.as_str())
        {
            let parsed = sp.split_once(':').and_then(|(t, v)| {
                Some((
                    <[u8; 32]>::try_from(hex::decode(t).ok()?).ok()?,
                    v.parse::<u32>().ok()?,
                ))
            });
            match parsed {
                Some(p) => {
                    self.handler
                        .requested_splices
                        .lock()
                        .unwrap()
                        .insert(request.ledger_id.clone(), p);
                }
                None => return (false, None, Some("bad splice_in_outpoint".to_string())),
            }
        }

        match self
            .rotate_reserves_to_quorum(
                &ledger_id,
                collateral_bps,
                amount_sats,
                protocol_version.as_deref(),
                expiry_blocks,
            )
            .await
        {
            Ok(result) => {
                // commit_operation inside rotate_reserves_to_quorum already
                // broadcasts the cosigned update via Nostr, so no separate
                // broadcast_last_update is needed here.

                let response = serde_json::json!({
                    "status": "SUCCESS",
                    "txid": result.txid,
                    "new_address": result.new_address,
                    "amount_sats": result.amount_sats,
                    "quorum_member_count": result.quorum_member_count,
                    "quorum_expiry": result.quorum_expiry,
                    "ledger_hash": hex::encode(&result.ledger_hash[..8]),
                });
                (true, Some(response.to_string()), None)
            }
            Err(e) => {
                tracing::error!("quorum_begin failed: {}", e);
                (false, None, Some(e.to_string()))
            }
        }
    }

    /// `quorum_begin` on a one-vault ledger that has a vault (DEP-23 §4, DEP-03 Rotation
    /// ordering): record the `QuorumBegin` that seats the staged quorum and gather the
    /// signatures of its move. "splice_in_outpoint" (`<txid hex, internal byte order>:<vout>`)
    /// adds a confirmed P2WPKH output of our key (DEP-20 §4), "splice_collateral_sats" of it
    /// to collateral (default: all), the rest to reserves.
    async fn process_one_vault_rotation(
        &self,
        ledger_id: &str,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        let splice = match request.params.get("splice_in_outpoint").map(|v| v.as_str()) {
            None => None,
            Some(Some(sp)) => match crate::node::vault_rotation::parse_outpoint(sp) {
                Some(o) => Some(o),
                None => return (false, None, Some("bad splice_in_outpoint".to_string())),
            },
            Some(None) => return (false, None, Some("bad splice_in_outpoint".to_string())),
        };
        let ask = crate::node::vault_rotation::RotationAsk {
            splice,
            splice_collateral_msats: request
                .params
                .get("splice_collateral_sats")
                .and_then(|v| v.as_u64())
                .map(|s| s * 1000),
            expiry_blocks: request
                .params
                .get("expiry_blocks")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32),
        };
        match self.rotate_one_vault(ledger_id, ask).await {
            Ok((update, rung0)) => {
                let mut txid = rung0;
                if let Some(t) = txid.as_mut() {
                    t.reverse();
                }
                let response = serde_json::json!({
                    "status": "SUCCESS",
                    "sequence_number": update.sequence_number,
                    "txid": txid.map(hex::encode),
                    "cosignatures": update.cosignatures.len(),
                });
                (true, Some(response.to_string()), None)
            }
            Err(e) => {
                tracing::error!("quorum_begin (one vault) failed: {}", e);
                (false, None, Some(e))
            }
        }
    }

    /// `first_rotation` (DEP-23 §8.5): name the outpoint that brings the collateral of a
    /// ledger whose seat we took. "splice_in_outpoint" as `quorum_begin` takes it;
    /// "collateral_sats" of its value is collateral (default: all), the rest adds to reserves.
    /// The watch records the rotation once the staged quorum's notice has run; the answer
    /// says whether that is now.
    pub(crate) async fn process_first_rotation_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        let ledger_id = match self.resolve_to_ledger_id(&request.ledger_id) {
            Ok(id) => id,
            Err(e) => return (false, None, Some(e)),
        };
        let Some(outpoint) = (request.params.get("splice_in_outpoint"))
            .and_then(|v| v.as_str())
            .and_then(crate::node::vault_rotation::parse_outpoint)
        else {
            return (
                false,
                None,
                Some("splice_in_outpoint is <txid hex>:<vout>".to_string()),
            );
        };
        let collateral_msats = request
            .params
            .get("collateral_sats")
            .and_then(|v| v.as_u64())
            .map(|s| s * 1000);
        match self.set_seat_splice(&ledger_id, outpoint, collateral_msats) {
            Ok(due) => (
                true,
                Some(serde_json::json!({ "status": "SUCCESS", "due": due }).to_string()),
                None,
            ),
            Err(e) => (false, None, Some(e)),
        }
    }

    /// `removal_splice` (DEP-23 §6): name the outpoint of ours ("splice_in_outpoint" as
    /// `quorum_begin` takes it) that a removal we record on a ledger whose vault we hold a key
    /// of may splice in. Only a removal that cannot pay its way without one takes it.
    pub(crate) async fn process_removal_splice_request(
        &self,
        request: &crate::nostr::LedgerRequest,
    ) -> (bool, Option<String>, Option<String>) {
        let ledger_id = match self.resolve_to_ledger_id(&request.ledger_id) {
            Ok(id) => id,
            Err(e) => return (false, None, Some(e)),
        };
        let Some(outpoint) = (request.params.get("splice_in_outpoint"))
            .and_then(|v| v.as_str())
            .and_then(crate::node::vault_rotation::parse_outpoint)
        else {
            return (
                false,
                None,
                Some("splice_in_outpoint is <txid hex>:<vout>".to_string()),
            );
        };
        match self.set_removal_splice(&ledger_id, outpoint) {
            Ok(()) => (
                true,
                Some(serde_json::json!({ "status": "SUCCESS" }).to_string()),
                None,
            ),
            Err(e) => (false, None, Some(e)),
        }
    }
}
