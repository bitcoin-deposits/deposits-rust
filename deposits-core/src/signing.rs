// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Cryptographic signing and verification for the Bitcoin Deposits protocol.
//!
//! This module contains all functions that perform actual crypto operations
//! (signing and verification). Pure data construction functions (signing message
//! builders) live in `deposits_protocol::signature_utils`.

use crate::error::DepositsError;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr::Signature, Keypair, Message, PublicKey, Secp256k1, SecretKey};
use deposits_protocol::messages::LedgerOperation;

/// Create a deposit guarantee signature (Bob's commitment to credit specific deposit)
/// Bob's private key signs: "DEPOSIT_GUARANTEE:{invoice}:{deposit_pubkey}"
/// This allows Charlie to verify that paying the invoice will credit his specific deposit
pub fn create_deposit_guarantee_signature(
    private_key: &SecretKey,
    invoice: &str,
    deposit_pubkey: &PublicKey,
) -> Result<[u8; 64], DepositsError> {
    // Create the guarantee message that Bob signs
    // Format: "DEPOSIT_GUARANTEE:{invoice}:{deposit_pubkey}"
    let guarantee_message = format!("DEPOSIT_GUARANTEE:{}:{}", invoice, deposit_pubkey);

    // Hash the message
    let message_hash = sha256::Hash::hash(guarantee_message.as_bytes());
    let secp_message = Message::from_digest_slice(message_hash.as_ref()).map_err(|_| {
        DepositsError::ProtocolViolation {
            violation_type: "invalid_message_hash".to_string(),
            details: "Failed to create secp256k1 message from hash".to_string(),
        }
    })?;

    // Sign the message with Schnorr (BIP-340)
    let secp = Secp256k1::signing_only();
    let keypair = Keypair::from_secret_key(&secp, private_key);
    let signature = secp.sign_schnorr_no_aux_rand(&secp_message, &keypair);

    Ok(signature.serialize())
}

/// Verify a deposit guarantee signature
/// Verifies that Bob committed to crediting the specified deposit when the invoice is paid
pub fn verify_deposit_guarantee_signature(
    signature: &[u8; 64],
    bob_pubkey: &PublicKey,
    invoice: &str,
    deposit_pubkey: &PublicKey,
) -> Result<bool, DepositsError> {
    // Recreate the same guarantee message Bob signed
    let guarantee_message = format!("DEPOSIT_GUARANTEE:{}:{}", invoice, deposit_pubkey);

    // Hash the message
    let message_hash = sha256::Hash::hash(guarantee_message.as_bytes());
    let secp_message = Message::from_digest_slice(message_hash.as_ref()).map_err(|_| {
        DepositsError::ProtocolViolation {
            violation_type: "invalid_message_hash".to_string(),
            details: "Failed to create secp256k1 message from hash".to_string(),
        }
    })?;

    // Parse signature
    let signature =
        Signature::from_slice(signature).map_err(|_| DepositsError::ProtocolViolation {
            violation_type: "invalid_signature".to_string(),
            details: "Failed to parse signature".to_string(),
        })?;

    // Verify Schnorr signature
    let secp = Secp256k1::verification_only();
    let (xonly, _parity) = bob_pubkey.x_only_public_key();
    match secp.verify_schnorr(&signature, &secp_message, &xonly) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Verify a Schnorr signature proving ownership of a deposit's scriptpubkey
///
/// The signed message is: SHA256(pubkey || payment_id || amount)
/// This proves the deposit owner authorized this specific payment.
///
/// Returns true if the signature is valid, false otherwise.
pub fn verify_payment_signature(
    pubkey: &PublicKey,
    payment_id: &[u8; 32],
    amount: u64,
    signature: &[u8; 64],
) -> bool {
    use bitcoin::secp256k1::schnorr::Signature;

    // Build the message to verify
    let mut message_data = Vec::with_capacity(33 + 32 + 8);
    message_data.extend_from_slice(&pubkey.serialize());
    message_data.extend_from_slice(payment_id);
    message_data.extend_from_slice(&amount.to_le_bytes());

    let message_hash = sha256::Hash::hash(&message_data);
    let secp = Secp256k1::verification_only();

    // Parse the signature
    let sig = match Signature::from_slice(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };

    // Get x-only pubkey for Schnorr verification
    let x_only = pubkey.x_only_public_key().0;
    let msg = Message::from_digest(message_hash.to_byte_array());

    secp.verify_schnorr(&sig, &msg, &x_only).is_ok()
}

/// Create a payment signature for invoice lock/fulfill operations
///
/// The signed message is: SHA256(pubkey || payment_id || amount)
/// This proves the deposit owner authorized this specific payment.
///
/// Returns the 64-byte Schnorr signature.
pub fn create_payment_signature(
    secret_key: &SecretKey,
    payment_id: &[u8; 32],
    amount: u64,
) -> Result<[u8; 64], DepositsError> {
    use bitcoin::secp256k1::schnorr::Signature;
    use bitcoin::secp256k1::Keypair;

    let secp = Secp256k1::new();

    // Derive the public key
    let pubkey = PublicKey::from_secret_key(&secp, secret_key);

    // Build the message to sign
    let mut message_data = Vec::with_capacity(33 + 32 + 8);
    message_data.extend_from_slice(&pubkey.serialize());
    message_data.extend_from_slice(payment_id);
    message_data.extend_from_slice(&amount.to_le_bytes());

    let message_hash = sha256::Hash::hash(&message_data);
    let msg = Message::from_digest(message_hash.to_byte_array());

    // Create keypair for Schnorr signing
    let keypair = Keypair::from_secret_key(&secp, secret_key);

    // Sign with Schnorr (no aux rand for deterministic signing)
    let sig: Signature = secp.sign_schnorr_no_aux_rand(&msg, &keypair);

    Ok(sig.serialize())
}

/// Create a payment authorization signature (for testing and wallet integration)
/// The deposit owner's private key signs: "PAY:{amount}:{invoice}:{preimage_hex}"
pub fn create_payment_authorization_signature(
    private_key: &SecretKey,
    amount: u64,
    invoice_to_pay: &str,
    payment_preimage: &[u8; 32],
) -> Result<Vec<u8>, DepositsError> {
    // Create the message that should be signed
    // Format: "PAY:{amount}:{invoice}:{preimage_hex}"
    let preimage_hex = hex::encode(payment_preimage);
    let authorization_message = format!("PAY:{}:{}:{}", amount, invoice_to_pay, preimage_hex);

    // Hash the message
    let message_hash = sha256::Hash::hash(authorization_message.as_bytes());
    let secp_message = Message::from_digest_slice(message_hash.as_ref()).map_err(|_| {
        DepositsError::ProtocolViolation {
            violation_type: "invalid_message_hash".to_string(),
            details: "Failed to create secp256k1 message from hash".to_string(),
        }
    })?;

    // Sign the message with Schnorr (BIP-340)
    let secp = Secp256k1::signing_only();
    let keypair = Keypair::from_secret_key(&secp, private_key);
    let signature = secp.sign_schnorr_no_aux_rand(&secp_message, &keypair);

    Ok(signature.serialize().to_vec())
}

/// Create a deposit offer signature (operator's commitment to credit deposit with on-chain funds)
///
/// The operator signs the offer parameters to commit to crediting the deposit
/// when funds are received at the specified address.
pub fn create_deposit_offer_signature(
    operator_secret: &SecretKey,
    operator_id: &PublicKey,
    ledger_id: &str,
    deposit_id: &crate::types::DepositId,
    funding_address: &str,
    max_amount_sats: u64,
    min_amount_sats: u64,
    deadline_block: u32,
) -> Result<[u8; 64], DepositsError> {
    let message_hash = deposit_offer_signing_digest(
        operator_id,
        ledger_id,
        deposit_id,
        funding_address,
        max_amount_sats,
        min_amount_sats,
        deadline_block,
    );

    let secp_message = Message::from_digest(message_hash);

    // Sign the message with Schnorr (BIP-340)
    let secp = Secp256k1::signing_only();
    let keypair = Keypair::from_secret_key(&secp, operator_secret);
    let signature = secp.sign_schnorr_no_aux_rand(&secp_message, &keypair);

    Ok(signature.serialize())
}

/// Build the 32-byte digest a deposit-offer signature commits to.
///
/// Splitting the digest construction out of [`create_deposit_offer_signature`]
/// lets daemon-path callers feed the digest into a `Signer` (e.g. the
/// remote-signer abstraction in `deposits-signer-api`) instead of reaching
/// for the raw operator secret.
pub fn deposit_offer_signing_digest(
    operator_id: &PublicKey,
    ledger_id: &str,
    deposit_id: &crate::types::DepositId,
    funding_address: &str,
    max_amount_sats: u64,
    min_amount_sats: u64,
    deadline_block: u32,
) -> [u8; 32] {
    use crate::types::DepositOffer;
    let signing_message = DepositOffer::signing_message(
        operator_id,
        ledger_id,
        deposit_id,
        funding_address,
        max_amount_sats,
        min_amount_sats,
        deadline_block,
    );
    sha256::Hash::hash(signing_message.as_bytes()).to_byte_array()
}

/// Verify a deposit offer signature
///
/// Verifies that the operator committed to the specified deposit offer parameters.
pub fn verify_deposit_offer_signature(
    offer: &crate::types::DepositOffer,
) -> Result<bool, DepositsError> {
    // Get the signing message
    let signing_message = offer.get_signing_message();

    // Hash the message
    let message_hash = sha256::Hash::hash(signing_message.as_bytes());
    let secp_message = Message::from_digest_slice(message_hash.as_ref()).map_err(|_| {
        DepositsError::ProtocolViolation {
            violation_type: "invalid_message_hash".to_string(),
            details: "Failed to create secp256k1 message from hash".to_string(),
        }
    })?;

    // Parse Schnorr signature
    let signature = Signature::from_slice(&offer.operator_signature).map_err(|_| {
        DepositsError::ProtocolViolation {
            violation_type: "invalid_signature".to_string(),
            details: "Failed to parse deposit offer signature".to_string(),
        }
    })?;

    // Verify Schnorr signature against operator's x-only public key
    let secp = Secp256k1::verification_only();
    let (xonly, _parity) = offer.operator_id.x_only_public_key();
    match secp.verify_schnorr(&signature, &secp_message, &xonly) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

// verify_withdrawal_witness / verify_invoice_lock_witness /
// verify_transfer_lock_witness / verify_transfer_complete_witness
// deleted — these were per-operation wrappers that composed an
// op-specific signing message with the generic descriptor
// `verify_witness`. Conformance now runs the same check directly
// at `LedgerState::check_conformance` time (see
// `deposits_protocol::types::ledger_state::check_conformance` —
// matches on each Lock/Fulfill op variant, builds the same
// signing message, calls `verifier.verify_witness`).

/// Pick a fresh per-deposit dep-16 nonce. Returns a high-resolution-timestamp-derived
/// u64 that is monotonically increasing in practice (one nanosecond per call's worst
/// case) and astronomically unlikely to collide with any previously-used nonce on any
/// deposit. Suitable for the wallet-side or operator-side choice of `nonce` on a
/// signature-bearing `LedgerOperation`.
///
/// The protocol's replay protection (phase 5c) catches collisions explicitly — a
/// duplicate nonce within an unexpired window produces a `NonceReplay` violation —
/// so the only correctness requirement on the chosen value is uniqueness within the
/// window, not strict ordering.
pub fn fresh_op_nonce() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Sign a signature-bearing `LedgerOperation` against the dep-17 operation preimage and
/// return the same operation with the signature inserted into its witness stack.
///
/// The input operation should be constructed with an empty (or placeholder) witness — the
/// helper computes the dep-17 operation sighash from the rest of the op's fields, signs
/// it with `secret_key`'s Schnorr key, and returns a new operation with
/// `witness = DescriptorWitness { stack: vec![sig] }`. The sighash binds to op_type +
/// args + nonce + expiry + deposit_id; signatures are not replayable across deposits,
/// op types, nonces, or expiries.
///
/// Returns `None` for variants that don't go through dep-16 authorization (fulfills,
/// administrative ops) — callers shouldn't try to sign these.
///
/// `bound` is the form the ledger takes ([`deposits_protocol::signing_form`]): under
/// `confirmed-vault-v10` the signature names the ledger whose chain carries the operation.
pub fn sign_op(
    op: deposits_protocol::messages::LedgerOperation,
    secret_key: &SecretKey,
    bound: deposits_protocol::signing_form::BoundLedger,
) -> Option<deposits_protocol::messages::LedgerOperation> {
    use deposits_protocol::messages::LedgerOperation;
    use deposits_protocol::types::DescriptorWitness;

    let sighash = crate::dep16::operations::operation_sighash(&op, bound)?;
    // Sign with the same algorithm Dep16Authorizer verifies with (ECDSA over
    // the dep-17 preimage). secp256k1 produces a low-s signature by default,
    // matching the verifier's rejection of high-s twins.
    let secp = Secp256k1::new();
    let msg = Message::from_digest(sighash);
    let ecdsa_sig = secp.sign_ecdsa(&msg, secret_key);
    let witness = DescriptorWitness {
        stack: vec![ecdsa_sig.serialize_compact().to_vec()],
    };
    Some(match op {
        LedgerOperation::InvoiceLock {
            deposit_id,
            amount,
            payment_id,
            sequence_number,
            nonce,
            expiry,
            timeout_height,
            fee,
            ..
        } => LedgerOperation::InvoiceLock {
            deposit_id,
            amount,
            payment_id,
            sequence_number,
            nonce,
            expiry,
            timeout_height,
            fee,
            witness,
            commitment: None,
        },
        LedgerOperation::OnchainLock {
            deposit_id,
            amount,
            fee_sats,
            destination_address,
            withdrawal_id,
            nonce,
            expiry,
            ..
        } => LedgerOperation::OnchainLock {
            deposit_id,
            amount,
            fee_sats,
            destination_address,
            withdrawal_id,
            nonce,
            expiry,
            witness,
            commitment: None,
        },
        LedgerOperation::TransferLock {
            transfer_nonce,
            source_deposit_id,
            destination_deposit_id,
            amount,
            fee,
            completion_script,
            timeout_height,
            transfer_id,
            nonce,
            expiry,
            ..
        } => LedgerOperation::TransferLock {
            transfer_nonce,
            source_deposit_id,
            destination_deposit_id,
            amount,
            fee,
            completion_script,
            timeout_height,
            transfer_id,
            nonce,
            expiry,
            witness,
            commitment: None,
        },
        LedgerOperation::DepositKeyRotate {
            deposit_id,
            new_descriptor,
            nonce,
            expiry,
            witness: _,
        } => LedgerOperation::DepositKeyRotate {
            deposit_id,
            new_descriptor,
            nonce,
            expiry,
            witness,
        },
        LedgerOperation::ExitRequest {
            deposit_id,
            amount,
            exit_address,
            expires_at_height,
            nonce,
            expiry,
            witness: _,
        } => LedgerOperation::ExitRequest {
            deposit_id,
            amount,
            exit_address,
            expires_at_height,
            nonce,
            expiry,
            witness,
        },
        LedgerOperation::ExitCancel {
            deposit_id,
            exit_request_id,
            nonce,
            expiry,
            witness: _,
        } => LedgerOperation::ExitCancel {
            deposit_id,
            exit_request_id,
            nonce,
            expiry,
            witness,
        },
        LedgerOperation::TransferComplete { transfer_id, .. } => {
            LedgerOperation::TransferComplete {
                transfer_id,
                script_witness: witness,
                commitment: None,
                dest_commitment: None,
            }
        }
        // operation_sighash returned Some only for signature-bearing variants —
        // unreachable for any other.
        other => return Some(other),
    })
}

/// Sign `op` in the form `ledger_id` takes and have `send` deliver it.
///
/// The form (DEP-17 §"the ledger-bound preimage") follows the ledger's ruleset as last heard
/// ([`deposits_protocol::signing_form::form_for`]). An operator that refuses the operation because
/// the ledger has moved to another ruleset says which, and it is signed and sent again, once: same
/// nonce, expiry and ids, so at most one of the two can ever be on the ledger. `error` reads the
/// error of a response that refuses.
pub async fn send_signed<R, E, F>(
    ledger_id: &str,
    op: LedgerOperation,
    secret_key: &SecretKey,
    send: impl Fn(LedgerOperation) -> F,
    error: impl Fn(&R) -> Option<&str>,
) -> Result<R, E>
where
    E: From<&'static str>,
    F: std::future::Future<Output = Result<R, E>>,
{
    use deposits_protocol::signing_form::{form_for, note_refusal};
    let mut again = true;
    loop {
        let signed = sign_op(op.clone(), secret_key, form_for(ledger_id))
            .ok_or("this operation is not one a depositor signs")?;
        let response = send(signed).await?;
        let moved = error(&response).is_some_and(|e| note_refusal(ledger_id, e));
        if !(moved && again) {
            return Ok(response);
        }
        again = false;
    }
}

/// The `transfer_lock` request of a signed TransferLock.
pub fn transfer_lock_params(signed: &LedgerOperation) -> serde_json::Value {
    let LedgerOperation::TransferLock {
        transfer_nonce,
        source_deposit_id,
        destination_deposit_id,
        amount,
        fee,
        completion_script,
        timeout_height,
        transfer_id,
        nonce,
        expiry,
        witness,
        ..
    } = signed
    else {
        unreachable!("signing keeps the variant")
    };
    serde_json::json!({
        "transfer_nonce": hex::encode(transfer_nonce),
        "source_deposit_id": hex::encode(source_deposit_id),
        "destination_deposit_id": hex::encode(destination_deposit_id),
        "amount": amount,
        "fee": fee,
        "completion_script": completion_script,
        "timeout_height": timeout_height,
        "transfer_id": hex::encode(transfer_id),
        "op_nonce": nonce,
        "op_expiry": expiry,
        "signature": hex::encode(&witness.stack[0]),
    })
}

/// The witness of a signed InvoiceLock or OnchainLock, which its request carries whole.
pub fn lock_witness(signed: &LedgerOperation) -> &deposits_protocol::types::DescriptorWitness {
    match signed {
        LedgerOperation::InvoiceLock { witness, .. }
        | LedgerOperation::OnchainLock { witness, .. } => witness,
        _ => unreachable!("signing keeps the variant"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::SecretKey;

    fn create_test_keypair() -> (SecretKey, PublicKey) {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[1u8; 32]).unwrap();
        let public = PublicKey::from_secret_key(&secp, &secret);
        (secret, public)
    }

    #[test]
    fn test_deposit_guarantee_roundtrip() {
        let (secret, public) = create_test_keypair();
        let invoice = "lnbc1000n1ptest";
        let deposit_pubkey = public; // Use same key for simplicity

        // Create signature
        let sig = create_deposit_guarantee_signature(&secret, invoice, &deposit_pubkey).unwrap();

        // Verify signature
        let valid =
            verify_deposit_guarantee_signature(&sig, &public, invoice, &deposit_pubkey).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_deposit_guarantee_wrong_invoice() {
        let (secret, public) = create_test_keypair();
        let invoice = "lnbc1000n1ptest";
        let wrong_invoice = "lnbc2000n1ptest";
        let deposit_pubkey = public;

        // Create signature with original invoice
        let sig = create_deposit_guarantee_signature(&secret, invoice, &deposit_pubkey).unwrap();

        // Verify with wrong invoice should fail
        let valid =
            verify_deposit_guarantee_signature(&sig, &public, wrong_invoice, &deposit_pubkey)
                .unwrap();
        assert!(!valid);
    }

    #[test]
    fn test_payment_authorization() {
        let (secret, _public) = create_test_keypair();
        let amount = 1000u64;
        let invoice = "lnbc1000n1ptest";
        let preimage = [42u8; 32];

        // Should successfully create authorization signature
        let sig =
            create_payment_authorization_signature(&secret, amount, invoice, &preimage).unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn test_verify_payment_signature_zero_rejected() {
        // The all-zero signature used to be accepted as a development
        // placeholder (see commit history). It MUST now be rejected
        // like any other forged signature — without this, anyone could
        // forge `PaymentLock` / `PaymentFulfill` operations against any
        // deposit by sending 64 zero bytes as the witness.
        let (_secret, public) = create_test_keypair();
        let payment_id = [1u8; 32];
        let amount = 1000u64;
        let placeholder_sig = [0u8; 64];

        assert!(!verify_payment_signature(
            &public,
            &payment_id,
            amount,
            &placeholder_sig
        ));
    }

    #[test]
    fn test_verify_payment_signature_invalid() {
        let (_secret, public) = create_test_keypair();
        let payment_id = [1u8; 32];
        let amount = 1000u64;
        let invalid_sig = [1u8; 64]; // Non-zero but invalid signature

        // Invalid signatures should be rejected
        assert!(!verify_payment_signature(
            &public,
            &payment_id,
            amount,
            &invalid_sig
        ));
    }

    #[test]
    fn test_deposit_offer_signature_roundtrip() {
        use crate::types::{compute_deposit_id, DepositOffer};

        let (operator_secret, operator_pubkey) = create_test_keypair();

        // Create another keypair for partner
        let secp = Secp256k1::new();
        let partner_secret = SecretKey::from_slice(&[2u8; 32]).unwrap();
        let partner_pubkey = PublicKey::from_secret_key(&secp, &partner_secret);

        // And one for deposit - create descriptor and compute deposit_id
        let deposit_secret = SecretKey::from_slice(&[3u8; 32]).unwrap();
        let deposit_pubkey = PublicKey::from_secret_key(&secp, &deposit_secret);
        let descriptor = format!("pk({})", hex::encode(deposit_pubkey.serialize()));
        let deposit_id = compute_deposit_id(&descriptor);

        let funding_address = "bc1qtest123456789";
        let max_amount_sats = 1_000_000u64;
        let min_amount_sats = 10_000u64;
        let deadline_block = 800_000u32;

        let partner_reserves_id = partner_pubkey.to_string();

        // Create signature
        let sig = create_deposit_offer_signature(
            &operator_secret,
            &operator_pubkey,
            &partner_reserves_id,
            &deposit_id,
            funding_address,
            max_amount_sats,
            min_amount_sats,
            deadline_block,
        )
        .unwrap();

        // Create the offer struct
        let signing_message = DepositOffer::signing_message(
            &operator_pubkey,
            &partner_reserves_id,
            &deposit_id,
            funding_address,
            max_amount_sats,
            min_amount_sats,
            deadline_block,
        );
        let offer_id = DepositOffer::compute_offer_id(&signing_message);

        let offer = DepositOffer {
            operator_id: operator_pubkey,
            ledger_id: partner_reserves_id.clone(),
            deposit_id,
            descriptor,
            funding_address: funding_address.to_string(),
            max_amount_sats,
            min_amount_sats,
            deadline_block,
            created_at_block: 799_000,
            offer_id,
            operator_signature: sig,
            fees: None,
            transfer_fees: None,
        };

        // Verify signature
        let valid = verify_deposit_offer_signature(&offer).unwrap();
        assert!(valid, "Deposit offer signature should be valid");
    }

    #[test]
    fn test_deposit_offer_signature_wrong_amount() {
        use crate::types::{compute_deposit_id, DepositOffer};

        let (operator_secret, operator_pubkey) = create_test_keypair();
        let secp = Secp256k1::new();
        let partner_secret = SecretKey::from_slice(&[2u8; 32]).unwrap();
        let partner_pubkey = PublicKey::from_secret_key(&secp, &partner_secret);
        let deposit_secret = SecretKey::from_slice(&[3u8; 32]).unwrap();
        let deposit_pubkey = PublicKey::from_secret_key(&secp, &deposit_secret);
        let descriptor = format!("pk({})", hex::encode(deposit_pubkey.serialize()));
        let deposit_id = compute_deposit_id(&descriptor);

        let funding_address = "bc1qtest123456789";
        let max_amount_sats = 1_000_000u64;
        let min_amount_sats = 10_000u64;
        let deadline_block = 800_000u32;
        let partner_reserves_id = partner_pubkey.to_string();

        // Create signature with original amount
        let sig = create_deposit_offer_signature(
            &operator_secret,
            &operator_pubkey,
            &partner_reserves_id,
            &deposit_id,
            funding_address,
            max_amount_sats,
            min_amount_sats,
            deadline_block,
        )
        .unwrap();

        // Create offer with different amount
        let signing_message = DepositOffer::signing_message(
            &operator_pubkey,
            &partner_reserves_id,
            &deposit_id,
            funding_address,
            max_amount_sats + 1000, // Different amount!
            min_amount_sats,
            deadline_block,
        );
        let offer_id = DepositOffer::compute_offer_id(&signing_message);

        let offer = DepositOffer {
            operator_id: operator_pubkey,
            ledger_id: partner_reserves_id.clone(),
            deposit_id,
            descriptor,
            funding_address: funding_address.to_string(),
            max_amount_sats: max_amount_sats + 1000, // Different amount!
            min_amount_sats,
            deadline_block,
            created_at_block: 799_000,
            offer_id,
            operator_signature: sig, // Signed with original amount
            fees: None,
            transfer_fees: None,
        };

        // Verify should fail - signature doesn't match modified amount
        let valid = verify_deposit_offer_signature(&offer).unwrap();
        assert!(!valid, "Signature should be invalid for modified amount");
    }

    // test_withdrawal_signature_roundtrip / _wrong_amount deleted
    // along with `verify_withdrawal_witness`. The withdrawal witness
    // is now exercised by the OnchainLock conformance path; tests of
    // the OP_RETURN encoding live in `types::core` where the methods
    // do.

    /// `sign_op` round-trips: given a partially-built InvoiceLock with empty witness,
    /// the helper computes the dep-17 sighash, signs it via ECDSA (the algorithm
    /// `Dep16Authorizer`'s `EcdsaVerifier` checks against), and returns the op with
    /// the signature inserted. The witness signature must verify under the deposit
    /// key — confirming the helper signs the right bytes with the right algorithm.
    #[test]
    fn sign_op_round_trip() {
        use bitcoin::secp256k1::ecdsa::Signature as EcdsaSig;
        use deposits_protocol::messages::LedgerOperation;
        use deposits_protocol::types::DescriptorWitness;

        let (sk, pk) = create_test_keypair();
        let secp = Secp256k1::new();

        let proto = LedgerOperation::InvoiceLock {
            deposit_id: [0xde; 16],
            amount: 50_000,
            payment_id: [0xab; 32],
            sequence_number: 1,
            nonce: 1,
            expiry: u32::MAX,
            timeout_height: None,
            fee: None,
            witness: DescriptorWitness::new(),
            commitment: None,
        };
        let signed = sign_op(proto.clone(), &sk, None).expect("InvoiceLock is signature-bearing");
        let sighash = crate::dep16::operations::operation_sighash(&proto, None).unwrap();

        let witness = match &signed {
            LedgerOperation::InvoiceLock { witness, .. } => witness,
            _ => panic!("variant changed"),
        };
        assert_eq!(witness.stack.len(), 1);
        assert_eq!(witness.stack[0].len(), 64);
        let sig = EcdsaSig::from_compact(&witness.stack[0]).unwrap();
        let msg = Message::from_digest(sighash);
        secp.verify_ecdsa(&msg, &sig, &pk)
            .expect("signature must verify against the dep-17 sighash");
    }

    /// Non-signature-bearing variants (DepositOpen, fulfills, administrative ops)
    /// return `None` — `sign_op` won't pretend to sign things that don't have a
    /// witness slot in the dep-16 sense.
    #[test]
    fn sign_op_returns_none_for_unsignable_variants() {
        use deposits_protocol::messages::LedgerOperation;
        let (sk, _) = create_test_keypair();
        let close = LedgerOperation::DepositClose {
            deposit_id: [0xde; 16],
            commitment: None,
        };
        assert!(sign_op(close, &sk, None).is_none());
    }
}
