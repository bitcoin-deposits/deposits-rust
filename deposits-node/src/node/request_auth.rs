//! Who may ask this node for what (DEP-04 §Who may ask; cl-deposits docs/ADVERSARIAL.md lists why).
//!
//! Every action the relay can bring us is in [`REQUESTS`]; one that is not is refused.
//! `handle_ledger_request` reads the table before it dispatches, and a test compares the two, so a
//! new `match` arm has to say here who may call it.

use super::*;
use crate::nostr::LedgerRequest;

/// Whose word a request needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Caller {
    /// Our operator key, or the admin registered at bootstrap. Taken once, and only fresh.
    Operator,
    /// The same two, in a gift wrap: the answer or the parameters are not for the relay to read.
    Admin,
    /// Our operator key alone. Taken once, and only fresh.
    OperatorKey,
    /// The operator of the ledger the request names: its key, or one it attests (`v`/`va`).
    LedgerOperator,
    /// The same, judged by the handler once our replica has caught up: after a custody change the
    /// request may be what brings us the custodian (`process_cosign_request`).
    UpdatesOperator,
    /// Anyone: the operation inside carries its depositor's authorisation, bound to the deposit
    /// and to one use, and every cosigner checks it.
    Depositor,
    /// Anyone: we sign only what we rebuild from the ledger's own history, or only act on evidence
    /// that proves itself.
    Evidence,
    /// Anyone, by design.
    Anyone,
}

/// Which ledgers we answer a request about; about any other we are silent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum About {
    /// One we operate.
    Operated,
    /// One we hold, ours or a replica.
    Held,
    /// One whose quorum we sit in; a request is dropped once its requester has stopped waiting.
    Cosigned,
    /// Any: the handler judges from the ledger's public history.
    Any,
    /// None: it is about this node.
    Node,
}

pub(crate) const REQUESTS: &[(&str, Caller, About)] = {
    use About::*;
    use Caller::*;
    &[
        // The operator's hands: the quorum, credit by its own word, maintenance.
        ("quorum_add", Operator, Operated),
        ("quorum_remove", Operator, Operated),
        ("quorum_join", Operator, Operated),
        ("quorum_begin", Operator, Operated),
        ("quorum_upgrade", Operator, Operated),
        ("deposit_credit", Operator, Operated),
        ("bump", Operator, Operated),
        ("health_ping", Operator, Operated),
        ("dormancy_offer", OperatorKey, Operated),
        ("dormancy_accept", OperatorKey, Operated),
        ("dormancy_notice", OperatorKey, Operated),
        ("dormancy_credit", OperatorKey, Operated),
        ("ledger_open", Admin, Node),
        ("ledger_drop", Admin, Node),
        ("admin_status", Admin, Node),
        ("admin_resync_owned", Admin, Node),
        ("admin_buffer_open", Admin, Node),
        ("admin_buffer_fill", Admin, Node),
        ("admin_buffer_drain", Admin, Node),
        ("admin_buffer_list", Admin, Node),
        ("advertise_status", Admin, Node),
        ("advertise_set", Admin, Node),
        ("advertise_retract", Admin, Node),
        ("advertise_refresh", Admin, Node),
        ("liquidity_list", Admin, Node),
        ("liquidity_create", Admin, Node),
        ("liquidity_pause", Admin, Node),
        ("liquidity_resume", Admin, Node),
        ("liquidity_remove", Admin, Node),
        // An operator asking its quorum.
        ("cosign_update", UpdatesOperator, Cosigned),
        ("cosign_offer", LedgerOperator, Cosigned),
        ("cosign_invoice", LedgerOperator, Cosigned),
        ("consent_request", Evidence, Operated),
        // Transactions we rebuild from public state and compare before signing.
        ("rotation_sign", Evidence, Any),
        ("acquisition_sign", Evidence, Any),
        ("confiscation_sign", Evidence, Any),
        ("forfeit_sweep_sign", Evidence, Any),
        ("lottery_subset_attest", Evidence, Any),
        ("lottery_rearm_sign", Evidence, Any),
        ("cooperative_refund_sign", Evidence, Held),
        ("lottery_reveal", Evidence, Held),
        // A depositor's own operations.
        ("withdraw", Depositor, Operated),
        ("transfer_lock", Depositor, Operated),
        ("transfer_complete", Depositor, Operated),
        ("exit_request", Depositor, Operated),
        ("exit_cancel", Depositor, Operated),
        ("pay_invoice", Depositor, Operated),
        // Ways in, and public reads.
        ("deposit_open", Anyone, Operated),
        ("make_offer", Anyone, Operated),
        ("complete_offer", Anyone, Operated),
        ("make_invoice", Anyone, Operated),
        ("quote_invoice", Anyone, Operated),
        ("offer_status", Anyone, Operated),
        ("balance_query", Anyone, Operated),
        ("custodian_query", Anyone, Held),
        ("delivery_embed", Anyone, Operated),
        ("resync", Anyone, Operated),
        ("health_status", Anyone, Held),
    ]
};

/// Who may ask for `action`, and about which ledgers. `None`: it is not ours to answer.
pub(crate) fn request_rule(action: &str) -> Option<(Caller, About)> {
    REQUESTS
        .iter()
        .find(|(a, _, _)| *a == action)
        .map(|(_, c, l)| (*c, *l))
}

/// How old, or how far ahead of our clock, a request on the operator's authority may be.
pub(crate) const AUTHORITY_WINDOW_SECS: u64 = 600;

/// The requests taken on the operator's authority within the window, on disk: whoever reads the
/// relay can send any of them again, and the dispatcher's own memory of events is rotated and does
/// not outlive a restart.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct TakenRequests(std::collections::HashMap<String, u64>);

impl TakenRequests {
    /// Take `event_id`, signed at `at`: refused if it is stale, from the future, or taken before.
    pub fn take(&mut self, event_id: &str, at: u64, now: u64) -> Result<(), String> {
        if now.abs_diff(at) > AUTHORITY_WINDOW_SECS {
            return Err(format!(
                "signed {} s {}; one made within {AUTHORITY_WINDOW_SECS} s is needed",
                now.abs_diff(at),
                if at < now { "ago" } else { "from now" }
            ));
        }
        // An entry is needed as long as its event could pass the check above.
        self.0.retain(|_, t| *t + AUTHORITY_WINDOW_SECS >= now);
        if self.0.insert(event_id.to_string(), at).is_some() {
            return Err("already taken".to_string());
        }
        Ok(())
    }
}

/// The message by which `account` lets `sender` speak for it (DEP-04 §Subkeys).
fn attestation_digest(sender_xonly_hex: &str) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash};
    sha256::Hash::hash(format!("nostr301:{sender_xonly_hex}").as_bytes()).to_byte_array()
}

/// Whether a request sent by `sender`, carrying `attestation` (`v`, `va`), is `operator`'s: sent by
/// its key, or by one its key attests.
pub(crate) fn speaks_for(
    operator: &PublicKey,
    sender: &str,
    attestation: Option<(&str, &str)>,
) -> bool {
    use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1};
    let operator = operator.x_only_public_key().0;
    let ours = hex::encode(operator.serialize());
    if sender == ours {
        return true;
    }
    let Some((account, sig)) = attestation else {
        return false;
    };
    account == ours
        && hex::decode(sig)
            .ok()
            .and_then(|b| Signature::from_slice(&b).ok())
            .is_some_and(|sig| {
                Secp256k1::verification_only()
                    .verify_schnorr(
                        &sig,
                        &Message::from_digest(attestation_digest(sender)),
                        &operator,
                    )
                    .is_ok()
            })
}

impl Node {
    /// Whether `request` may be acted on at all. `Err` says why not, for the requester.
    pub(crate) fn authorize_request(&self, request: &LedgerRequest) -> Result<(), String> {
        let Some((caller, _)) = request_rule(&request.action) else {
            return Err(format!("Unknown action: {}", request.action));
        };
        match caller {
            Caller::Operator => self.check_quorum_authorized(request)?,
            Caller::Admin => self
                .check_admin_authorized(request)
                .map_err(|(_, _, why)| why.unwrap_or_default())?,
            Caller::OperatorKey => {
                if !speaks_for(&self.node_id, &request.sender, None) {
                    return Err(format!("{} is the operator's own", request.action));
                }
            }
            Caller::LedgerOperator => return self.check_asked_by_operator(request),
            Caller::UpdatesOperator | Caller::Depositor | Caller::Evidence | Caller::Anyone => {
                return Ok(())
            }
        }
        self.take_authorized(request)
    }

    /// A request on the operator's authority acts once (see [`TakenRequests`]).
    fn take_authorized(&self, request: &LedgerRequest) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let path = self.data_dir.join("taken_requests.json");
        let mut slot = self.taken_requests.lock().unwrap();
        let taken = slot.get_or_insert_with(|| {
            std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
        });
        taken
            .take(&request.event_id, request.timestamp, now)
            .map_err(|why| format!("{} refused: {why}", request.action))?;
        // Recorded before it acts: a crash in between loses the action, never repeats it.
        let json = serde_json::to_vec(&*taken).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, json)
            .and_then(|_| std::fs::rename(&tmp, &path))
            .map_err(|e| format!("cannot record the request: {e}"))
    }

    /// The operator of a ledger whose quorum we sit in: our replica's, else the one we joined.
    fn operator_of_cosigned(&self, ledger_id: &str) -> Option<PublicKey> {
        let ledgers = self.handler.ledgers.lock().unwrap();
        if let Some(arc) = ledgers.get(ledger_id) {
            return Some(arc.read().unwrap().state.parent_pubkey);
        }
        ledgers.values().find_map(|arc| {
            let l = arc.read().unwrap();
            if l.operator_key() != self.node_id {
                return None;
            }
            l.state
                .joined_quorums
                .iter()
                .find(|jq| jq.ledger_id == ledger_id)
                .map(|jq| jq.operator_id)
        })
    }

    /// DEP-10: a member signs an offer or an invoice only at the request of the ledger's operator.
    /// Its signature is evidence of a debt: given to anyone, it lets them make the operator owe,
    /// or a wallet pay, an address of their own.
    pub(crate) fn check_asked_by_operator(&self, request: &LedgerRequest) -> Result<(), String> {
        let operator = self
            .operator_of_cosigned(&request.ledger_id)
            .ok_or("not a quorum member")?;
        let attestation = request
            .subkey_account
            .as_deref()
            .zip(request.subkey_attestation.as_deref());
        if !speaks_for(&operator, &request.sender, attestation) {
            return Err(format!(
                "{} is for this ledger's operator, not {}",
                request.action,
                &request.sender[..16.min(request.sender.len())]
            ));
        }
        // An offer also names its operator.
        if let Some(named) = request.params.get("operator_id").and_then(|v| v.as_str()) {
            if named != operator.to_string() {
                return Err("the offer names another operator".to_string());
            }
        }
        Ok(())
    }

    /// Our operator key's word that the daemon's own Nostr key (the delegate) asks for it:
    /// (`v`, `va`) for a request to our quorum.
    pub(crate) fn operator_attestation(&self) -> Result<(String, String), Error> {
        use deposits_signer_api::{SigPurpose, SignContext};
        let sender = self
            .nostr
            .delegate_pubkey()
            .map(|pk| hex::encode(pk.x_only_public_key().0.serialize()))
            .ok_or_else(|| Error::Protocol("no Nostr key to attest".to_string()))?;
        let sig = self
            .handler
            .signer
            .bip340_sign(
                &SignContext::no_ledger(SigPurpose::Attestation),
                &attestation_digest(&sender),
            )
            .map_err(|e| Error::Protocol(format!("attest our Nostr key: {e}")))?;
        Ok((
            hex::encode(self.node_id.x_only_public_key().0.serialize()),
            hex::encode(sig),
        ))
    }
}

#[cfg(test)]
#[path = "request_auth_tests.rs"]
pub(super) mod tests;
