//! The high-water mark of a daemon that holds its own key: the highest sequence it has signed as
//! the operator of each ledger it operates, in deposits-signer's `anti_equivocation.json`
//! (`SeqPolicy`), written and fsynced before the signature is given out.
//!
//! - The floor at every operator signature on a ledger we operate: at or below the mark, refused.
//! - A file that is there and cannot be read (torn, empty): nothing is signed as operator, and
//!   the refusal says why. It is never read as "no mark".
//! - A write that fails poisons the process: no operator signature until it is restarted. The
//!   signature that needed the write is not given, so the update is neither kept nor published.
//! - No file while the data dir holds ledgers we operate: a loud line at start, and the record
//!   begins at the data dir's tips ([`MarkedSigner::begin`]).
//! - Updates of a dispute fork (`bip340_sign_on_fork`) are another's ledger at our own fork's
//!   sequences: not counted. Cosignatures are not counted here either.
//!
//! As cl-deposits' signed marks. The file is beside the data dir's other state by default; kept
//! where the data dir's backups are not (`--signed-marks`), it is what says a restored dir is
//! behind.

use bitcoin::secp256k1::{ecdsa, PublicKey, XOnlyPublicKey};
use deposits_signer::policy::SeqPolicy;
use deposits_signer_api::{KeyPath, SigRole, SignContext, Signer, SignerError};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const FILE: &str = "anti_equivocation.json";

/// What a start says when the marks are kept inside the data dir.
pub fn inside_the_data_dir(at: &std::path::Path) -> String {
    format!(
        "the signed marks are inside the data dir ({}): a backup of this data dir must never \
         bring this file back older than it is, or an update signed since can be signed again. \
         Keep them on other storage with --signed-marks <path> (with --seed-file they are kept \
         beside the key, <seed file>.signed)",
        at.display()
    )
}

pub struct MarkedSigner {
    inner: Arc<dyn Signer>,
    path: PathBuf,
    /// The record, or why it cannot be read.
    policy: Result<SeqPolicy, String>,
    /// Why nothing more is signed as operator in this process.
    poisoned: Mutex<Option<String>>,
    /// Whether the file was there when we started.
    found: bool,
}

impl MarkedSigner {
    pub fn open(inner: Arc<dyn Signer>, path: PathBuf) -> Self {
        let found = path.exists();
        let policy = SeqPolicy::load_strict(&path).map_err(|e| {
            format!(
                "the signed marks {} cannot be read ({e}): signing nothing as operator until \
                 the file is put right",
                path.display()
            )
        });
        if let Err(why) = &policy {
            tracing::error!("{why}");
        }
        Self { inner, path, policy, poisoned: Mutex::new(None), found }
    }

    /// At start, with the ledgers we operate and their tips as the data dir holds them. With no
    /// file, the record begins there, loudly: nothing says the data dir is whole. A mark for a
    /// ledger the data dir does not hold, or holds behind the mark, is a data dir being restored.
    pub fn begin(&self, operated: &[([u8; 32], u64)]) {
        let Ok(policy) = &self.policy else { return };
        if !self.found && !operated.is_empty() {
            tracing::error!(
                "NO SIGNED MARKS at {} and this data dir holds {} ledger(s) we operate: nothing \
                 says how far we have signed. Beginning the record at the data dir's tips; if \
                 this data dir is a backup, an update signed after it can be signed again",
                self.path.display(),
                operated.len()
            );
            for (id, seq) in operated {
                if let Err(e) = policy.begin_operator(id, *seq) {
                    self.poison(format!("the signed marks could not be written ({e})"));
                    return;
                }
            }
        }
        for (ledger, mark) in policy.operator_marks() {
            match operated.iter().find(|(id, _)| hex::encode(id) == ledger) {
                None => tracing::error!(
                    "signed mark for ledger {} (seq {mark}) and this data dir holds no such \
                     ledger of ours: it is being restored, nothing is signed on it",
                    &ledger[..16.min(ledger.len())]
                ),
                Some((_, tip)) if *tip < mark => tracing::error!(
                    "this data dir holds ledger {} at seq {tip}, behind its signed mark (seq \
                     {mark}): it is being restored, nothing is signed on it",
                    &ledger[..16.min(ledger.len())]
                ),
                _ => {}
            }
        }
    }

    fn poison(&self, why: String) {
        let why = format!("{why}: signing nothing more as operator until this process is restarted");
        tracing::error!("{why}");
        *self.poisoned.lock().unwrap() = Some(why);
    }

    fn refusal(&self) -> Option<String> {
        if let Some(why) = self.poisoned.lock().unwrap().clone() {
            return Some(why);
        }
        self.policy.as_ref().err().cloned()
    }
}

impl Signer for MarkedSigner {
    fn pubkey(&self) -> PublicKey {
        self.inner.pubkey()
    }

    fn xonly_pubkey(&self) -> XOnlyPublicKey {
        self.inner.xonly_pubkey()
    }

    fn pubkey_at(&self, key_path: KeyPath) -> Result<PublicKey, SignerError> {
        self.inner.pubkey_at(key_path)
    }

    fn bip340_sign(&self, ctx: &SignContext, digest: &[u8; 32]) -> Result<[u8; 64], SignerError> {
        if let SigRole::OperatorUpdate { .. } = &ctx.role {
            if let Some(why) = self.refusal() {
                return Err(SignerError::PolicyRefused(why));
            }
            let policy = self.policy.as_ref().expect("readable: refusal() was None");
            use deposits_signer::policy::PolicyError;
            match policy.check_and_record_digest(&ctx.role, Some(digest)) {
                Ok(()) => {}
                Err(e @ PolicyError::SeqRegression { .. }) => {
                    return Err(SignerError::PolicyRefused(e.to_string()))
                }
                Err(e) => {
                    self.poison(format!("the signed marks could not be written ({e})"));
                    return Err(SignerError::PolicyRefused(self.refusal().unwrap_or_default()));
                }
            }
        }
        self.inner.bip340_sign(ctx, digest)
    }

    fn bip340_sign_on_fork(
        &self,
        ctx: &SignContext,
        digest: &[u8; 32],
    ) -> Result<[u8; 64], SignerError> {
        self.inner.bip340_sign(ctx, digest)
    }

    fn operator_mark(&self, ledger_id: &[u8; 32]) -> Result<Option<u64>, SignerError> {
        match &self.policy {
            // begun from the data dir and nothing signed since: it says what the data dir said
            Ok(p) if p.operator_mark_is_begun(ledger_id) => Err(SignerError::Unsupported(format!(
                "its signed mark (seq {}) was begun from this data dir, not by a signature",
                p.operator_mark(ledger_id).unwrap_or(0)
            ))),
            Ok(p) => Ok(p.operator_mark(ledger_id)),
            Err(why) => Err(SignerError::PolicyRefused(why.clone())),
        }
    }

    fn operator_mark_digest(&self, ledger_id: &[u8; 32]) -> Result<Option<[u8; 32]>, SignerError> {
        Ok(self.policy.as_ref().ok().and_then(|p| p.operator_mark_digest(ledger_id)))
    }

    fn ecdsa_sign_sighash(
        &self,
        ctx: &SignContext,
        sighash: &[u8; 32],
    ) -> Result<ecdsa::Signature, SignerError> {
        self.inner.ecdsa_sign_sighash(ctx, sighash)
    }

    fn ecdh(&self, peer: &PublicKey) -> Result<[u8; 32], SignerError> {
        self.inner.ecdh(peer)
    }

    fn nip04_shared_key(&self, peer: &PublicKey) -> Result<[u8; 32], SignerError> {
        self.inner.nip04_shared_key(peer)
    }

    fn issue_nostr_secret(&self) -> Result<[u8; 32], SignerError> {
        self.inner.issue_nostr_secret()
    }

    fn wallet_account_xpub(&self, account: u32) -> Result<bitcoin::bip32::Xpub, SignerError> {
        self.inner.wallet_account_xpub(account)
    }

    fn master_xpub(&self) -> Result<bitcoin::bip32::Xpub, SignerError> {
        self.inner.master_xpub()
    }

    fn derive_dispute_lottery_preimage(
        &self,
        ledger_id: &str,
        last_valid_sequence: u64,
    ) -> Result<[u8; 32], SignerError> {
        self.inner.derive_dispute_lottery_preimage(ledger_id, last_valid_sequence)
    }
}
