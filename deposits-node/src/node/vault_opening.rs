//! DEP-23 as the operator of a one-vault ledger opens it: the vault of the keys staged (§2, §3),
//! its funding from the ledger's own wallet, and the ledger's first `QuorumBegin` (§4: "A
//! ledger's first `QuorumBegin` has no vault before it. `T` of the keys it seats sign it").
//!
//! The order is: everything that can be checked here is checked (the staged shape and roles,
//! every key's declared ruleset, the expiry, the ledger's own rules over the record as it will
//! be written); then the funding is signed, and kept on disk with the vault it pays before it
//! is broadcast; then, once it is as deep as a key asks, the record is cosigned and committed.
//! A restart anywhere after the broadcast finds what was kept and goes on from it: the same
//! vault, never a second funding.
//!
//! What a key checks of the record lives in `one_vault.rs` (`check_first_vault`), and the
//! record this node writes is held to it before anyone is asked. Mirrors cl-deposits'
//! `prepare-quorum` and the first branch of `begin-quorum`; a later `QuorumBegin` is a
//! rotation (`vault_rotation.rs`).

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::PublicKey;
use deposits_core::acceptance::same_party;
use deposits_core::messages::{LedgerOperation, QuorumMemberRef};
use deposits_core::types::LedgerState;
use deposits_core::QuorumState;

use super::one_vault;
use crate::vault_chain::{ChainVault, MoveTx, Outpoint, Seats};

/// What the operator asks of the opening beyond seating what is staged.
#[derive(Clone, Debug, Default)]
pub(crate) struct OpeningAsk {
    /// The share of the vault that is collateral, in basis points. `None`: the share the
    /// ledger's books already have, and with none there, nothing.
    pub collateral_bps: Option<u16>,
    /// What the vault is funded with. `None`: all the ledger's wallet holds, less the fee.
    pub amount_sats: Option<u64>,
    /// The quorum's window, shortened to its keys' commitments.
    pub expiry_blocks: Option<u32>,
    /// The ruleset the record names. `None`: the operator's policy over what the keys declared.
    pub ruleset: Option<String>,
}

/// The seats a first `QuorumBegin` gives the staged keys, and what it says of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpeningPlan {
    pub members: Vec<QuorumMemberRef>,
    pub standbys: Vec<QuorumMemberRef>,
    pub quorum_expiry: u32,
    pub ruleset: String,
}

impl OpeningPlan {
    fn keys(refs: &[QuorumMemberRef]) -> Vec<PublicKey> {
        refs.iter().map(|m| m.pubkey).collect()
    }

    fn hex(refs: &[QuorumMemberRef]) -> Vec<String> {
        refs.iter().map(|m| hex::encode(m.pubkey.serialize())).collect()
    }
}

/// DEP-23 §2: the first `QuorumBegin` of `state`'s ledger, recorded by `operator` at `height`,
/// as far as the ledger alone says it: the staged keys in the roles they were staged in make
/// one of §2's shapes, no two share an x-only key, the operator's is not among them, every one
/// declared the ruleset (§1), and the quorum is not born expired (DEP-05). `Err` says which of
/// these does not hold. Nothing on any chain is looked at.
pub(crate) fn plan_opening(
    state: &LedgerState,
    operator: &PublicKey,
    height: u32,
    ask: &OpeningAsk,
) -> Result<OpeningPlan, String> {
    if state.quorum_state != QuorumState::PreQuorum || state.vault_current {
        return Err("the ledger has a quorum already: its next QuorumBegin is a rotation".into());
    }
    if !same_party(&state.operator_key, operator) || state.vacant.is_some() {
        return Err("not our ledger to open".into());
    }
    let staged = &state.next_quorum_members;
    if staged.is_empty() {
        return Err("No quorum members to seat. Add quorum members first.".into());
    }
    let named = |standby: bool| -> Vec<QuorumMemberRef> {
        staged
            .iter()
            .filter(|m| (m.role == Some(1)) == standby)
            .map(|m| QuorumMemberRef::new(m.pubkey, m.ledger_id.clone()))
            .collect()
    };
    let (members, standbys) = (named(false), named(true));
    if staged.iter().any(|m| m.role.is_some_and(|r| r > 1))
        || !deposits_core::onevault::is_shape(members.len(), standbys.len())
    {
        return Err(format!(
            "quorum_size_invalid: {} members and {} standbys are staged, which is not a shape of \
             DEP-23 (3 + 2, 5 + 4 or 7 + 4); nothing was spent",
            members.len(),
            standbys.len()
        ));
    }
    let mut xonly: Vec<[u8; 32]> = staged
        .iter()
        .map(|m| m.pubkey.x_only_public_key().0.serialize())
        .collect();
    xonly.sort();
    if xonly.windows(2).any(|w| w[0] == w[1]) {
        return Err("quorum_key_repeated: two staged keys share an x-only key".into());
    }
    if staged.iter().any(|m| same_party(&m.pubkey, operator)) {
        return Err("operator_holds_vault_key: our own key is staged, and the operator's is not among its vault's".into());
    }
    // DEP-18 §operator policy: what every staged key declared, or what was asked for
    let ruleset = match &ask.ruleset {
        Some(name) => name.clone(),
        None => {
            let declarations: Vec<Vec<String>> =
                staged.iter().map(|m| m.supported_rulesets.clone()).collect();
            deposits_core::types::planned_ruleset(&state.active_ruleset_name, &declarations)
        }
    };
    if deposits_core::ruleset::lookup(&ruleset).is_none()
        || !deposits_core::types::ruleset_one_vault(&ruleset)
    {
        return Err(format!(
            "this node opens a ledger only under a one-vault ruleset it enforces ({:?}), not '{}'",
            deposits_core::ruleset::all_supported_names(),
            ruleset
        ));
    }
    let unsupported: Vec<String> = staged
        .iter()
        .filter(|m| !deposits_core::ruleset::member_supports(&m.supported_rulesets, &ruleset))
        .map(|m| format!("{} (supports: {:?})", hex::encode(m.pubkey.serialize()), m.supported_rulesets))
        .collect();
    if !unsupported.is_empty() {
        return Err(format!(
            "Cannot start quorum under ruleset '{}': {} key(s) did not declare support: {}",
            ruleset,
            unsupported.len(),
            unsupported.join(", ")
        ));
    }
    let quorum_expiry = deposits_core::types::planned_quorum_expiry(
        staged.iter(),
        height,
        ask.expiry_blocks.unwrap_or(super::DEFAULT_QUORUM_EXPIRY_BLOCKS),
    );
    if deposits_core::types::quorum_born_expired(quorum_expiry, height) {
        return Err(format!(
            "quorum_expiry_not_after_block: the keys' commitments end at {quorum_expiry} \
             (current block {height}); collect fresh consents before beginning"
        ));
    }
    Ok(OpeningPlan { members, standbys, quorum_expiry, ruleset })
}

/// A vault's value as the record declares it: (reserves, collateral), msats, which sum to it.
/// `collateral_bps` of it is collateral; without one, the share the books have.
pub(crate) fn opening_amounts(
    state: &LedgerState,
    amount_sats: u64,
    collateral_bps: Option<u16>,
) -> (u64, u64) {
    let total = amount_sats.saturating_mul(1000);
    let collateral = match collateral_bps {
        Some(bps) => (total as u128 * (bps as u128).min(10_000) / 10_000) as u64,
        None => {
            let before = state.reserves_amount.saturating_add(state.collateral_amount);
            if before == 0 {
                0
            } else {
                (state.collateral_amount as u128 * total as u128 / before as u128) as u64
            }
        }
    };
    (total - collateral, collateral)
}

/// The first `QuorumBegin` of a ledger: `plan`'s seats on `vault`, funded by `outpoint` with
/// `amount_sats`. It names no rungs and no cutoff: there is no vault to move (DEP-03).
pub(crate) fn opening_record(
    state: &LedgerState,
    plan: &OpeningPlan,
    vault: &ChainVault,
    outpoint: &Outpoint,
    amount_sats: u64,
    collateral_bps: Option<u16>,
) -> LedgerOperation {
    let (reserves, collateral) = opening_amounts(state, amount_sats, collateral_bps);
    LedgerOperation::QuorumBegin {
        reserves_id: vault.reserves_id.clone(),
        spending_txid: outpoint.txid,
        new_outpoint_txid: outpoint.txid,
        new_outpoint_vout: outpoint.vout,
        amount: reserves,
        quorum_expiry: plan.quorum_expiry,
        ledger_hash: vault.ledger_hash,
        quorum_members: plan.members.clone(),
        collateral_amount: collateral,
        protocol_version: Some(plan.ruleset.clone()),
        exit_cutoff_height: None,
        exit_outputs: Vec::new(),
        splice_in_outpoint: None,
        splice_in_amount: None,
        // DEP-03: a rotating QuorumBegin records the feerate; this one rotates nothing
        reference_feerate: None,
        dormancy_outputs: Vec::new(),
        migration_manifest: Vec::new(),
        migration_receiver: None,
        migration_vout: None,
        consumed_notice: None,
        rotation_rungs: Vec::new(),
        max_op_expiry_blocks: Some(deposits_core::types::operator_max_op_expiry_blocks()),
        collateral_return: None,
        quorum_standbys: plan.standbys.clone(),
    }
}

/// The ledger's own rules over `op` as its operator would record it on `state` at `height`
/// (what every replica folds): why it would not be taken, or nothing.
pub(crate) fn opening_conforms(
    state: &LedgerState,
    op: &LedgerOperation,
    height: u32,
) -> Result<(), String> {
    let LedgerOperation::QuorumBegin { amount, .. } = op else {
        return Err("not a QuorumBegin".into());
    };
    // §11.1: "A first QuorumBegin covers what the ledger already owes"
    if *amount < state.total_deposit_balance() {
        return Err(format!(
            "reserves of {amount} msat would not cover the {} msat the ledger already owes",
            state.total_deposit_balance()
        ));
    }
    let ctx = deposits_core::types::ApplyCtx {
        height,
        seq: state.sequence + 1,
        hash: [0u8; 32],
        operator: Some(state.operator_key),
    };
    let violations = deposits_core::types::with_apply_ctx(ctx, || {
        state.check_speculative_at(op, &deposits_core::dep16::Dep16Authorizer::new(), height, height)
    });
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!("the QuorumBegin would not conform: {violations:?}"))
    }
}

/// The vault funded for a ledger's first `QuorumBegin`: kept from before its funding is
/// broadcast until the record is committed.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Opening {
    /// The funding transaction's id in internal byte order, hex, and the vault's output.
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    /// The keys the vault is of, 33 bytes hex, in the order the record seats them.
    pub members: Vec<String>,
    pub standbys: Vec<String>,
    /// The hash the vault's commitment leaf carries (§3), hex.
    pub ledger_hash: String,
    pub reserves_id: String,
    /// The signed funding transaction, hex: sent again by whoever resumes.
    pub tx: String,
}

impl Opening {
    pub(crate) fn outpoint(&self) -> Result<Outpoint, String> {
        let txid = hex::decode(&self.txid)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or("an opening names 32 bytes of txid")?;
        Ok(Outpoint { txid, vout: self.vout })
    }

    fn ledger_hash(&self) -> Result<[u8; 32], String> {
        hex::decode(&self.ledger_hash)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| "an opening names 32 bytes of ledger hash".to_string())
    }

    /// Whether the vault kept is that of `plan`'s seats.
    pub(crate) fn seats(&self, plan: &OpeningPlan) -> bool {
        self.members == OpeningPlan::hex(&plan.members)
            && self.standbys == OpeningPlan::hex(&plan.standbys)
    }
}

/// The openings in flight, by ledger.
const OPENINGS: &str = "vault_openings.json";

pub(crate) fn read_openings(
    data_dir: &std::path::Path,
) -> Result<std::collections::BTreeMap<String, Opening>, String> {
    match std::fs::read(data_dir.join(OPENINGS)) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| {
            // never taken for "nothing funded": a second funding would follow
            format!("{OPENINGS} does not read ({e}): what it held may be a funded vault")
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
        Err(e) => Err(format!("{OPENINGS}: {e}")),
    }
}

fn write_openings(
    data_dir: &std::path::Path,
    all: &std::collections::BTreeMap<String, Opening>,
) -> Result<(), String> {
    use std::io::Write as _;
    let path = data_dir.join(OPENINGS);
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(all).map_err(|e| e.to_string())?;
    std::fs::File::create(&tmp)
        .and_then(|mut f| f.write_all(&bytes).and_then(|_| f.sync_all()))
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| format!("{OPENINGS}: {e}"))
}

pub(crate) fn keep_opening(
    data_dir: &std::path::Path,
    ledger_id: &str,
    opening: &Opening,
) -> Result<(), String> {
    let mut all = read_openings(data_dir)?;
    all.insert(ledger_id.to_string(), opening.clone());
    write_openings(data_dir, &all)
}

pub(crate) fn forget_opening(data_dir: &std::path::Path, ledger_id: &str) {
    if let Ok(mut all) = read_openings(data_dir) {
        if all.remove(ledger_id).is_some() {
            if let Err(e) = write_openings(data_dir, &all) {
                tracing::warn!("{e}");
            }
        }
    }
}

/// The ledgers whose opening a call of this process is carrying out now: a second call beside
/// it would read "nothing funded yet" and fund again.
fn in_progress() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static S: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

struct InProgress(String);

impl InProgress {
    fn claim(data_dir: &std::path::Path, ledger_id: &str) -> Option<Self> {
        let key = format!("{}|{ledger_id}", data_dir.display());
        in_progress().lock().unwrap().insert(key.clone()).then_some(Self(key))
    }
}

impl Drop for InProgress {
    fn drop(&mut self) {
        in_progress().lock().unwrap().remove(&self.0);
    }
}

impl super::Node {
    /// The vault of `plan`'s seats that commits to `ledger_hash` (§3).
    fn opening_vault(&self, plan: &OpeningPlan, ledger_hash: [u8; 32]) -> Result<ChainVault, String> {
        self.chain().make_vault(&Seats {
            members: &OpeningPlan::keys(&plan.members),
            standbys: &OpeningPlan::keys(&plan.standbys),
            ledger_hash,
        })
    }

    /// The opening of `ledger_id` kept on disk, if one is in flight.
    pub(crate) fn opening_kept(&self, ledger_id: &str) -> Result<Option<Opening>, String> {
        Ok(read_openings(&self.data_dir)?.remove(ledger_id))
    }

    /// Sign the funding of `vault` from the ledger's own wallet, hold the record it will be
    /// named by to the ledger's rules, keep both, and only then broadcast.
    fn fund_opening(
        &self,
        ledger_id: &str,
        state: &LedgerState,
        plan: &OpeningPlan,
        vault: &ChainVault,
        height: u32,
        ask: &OpeningAsk,
    ) -> Result<Opening, crate::Error> {
        use crate::Error;
        let short = &ledger_id[..16.min(ledger_id.len())];
        let ledger_wallet = self.ensure_ledger_wallet(ledger_id)?;
        let sync_err = ledger_wallet.sync().err().map(|e| e.to_string());
        if let Some(e) = &sync_err {
            tracing::warn!("Ledger wallet sync failed before quorum_begin: {}", e);
        }
        let balance = ledger_wallet.balance_sats().unwrap_or(0);
        let wanted = ask.amount_sats.unwrap_or(1001);
        if balance < wanted {
            return Err(Error::Wallet(format!(
                "QuorumBegin: ledger {short} wallet sees {balance} confirmed sats and needs {} to \
                 fund its vault; nothing was spent. Pre-fund it (`deposits-node ledger address \
                 {short}`); if the funds are confirmed on chain, this daemon's chain backend is \
                 not seeing them.{}",
                if ask.amount_sats.is_some() { wanted.to_string() } else { "more than 1000".into() },
                sync_err.map_or(String::new(), |e| format!(" Wallet sync also errored: {e}")),
            )));
        }
        let script = bitcoin::ScriptBuf::from_bytes(vault.destination.clone());
        let (tx, vout) =
            ledger_wallet.pay_to_script(&*self.handler.signer, script, ask.amount_sats, 5.0)?;
        let txid = tx.compute_txid();
        let amount_sats = tx.output[vout as usize].value.to_sat();
        let opening = Opening {
            txid: hex::encode(txid.to_byte_array()),
            vout,
            amount_sats,
            members: OpeningPlan::hex(&plan.members),
            standbys: OpeningPlan::hex(&plan.standbys),
            ledger_hash: hex::encode(vault.ledger_hash),
            reserves_id: vault.reserves_id.clone(),
            tx: bitcoin::consensus::encode::serialize_hex(&tx),
        };
        // the record exactly as it will be written, under the ledger's own rules
        let op = opening_record(
            state,
            plan,
            vault,
            &opening.outpoint().map_err(Error::Protocol)?,
            amount_sats,
            ask.collateral_bps,
        );
        opening_conforms(state, &op, height)
            .map_err(|e| Error::Protocol(format!("{e}; nothing was spent")))?;
        // Kept before it is sent: a restart from here on finds the vault and its funding.
        keep_opening(&self.data_dir, ledger_id, &opening)
            .map_err(|e| Error::Protocol(format!("{e}; nothing was spent")))?;
        tracing::info!(
            "QuorumBegin: funding the vault {} of ledger {short} ({} members, {} standbys) with {} sats: {}:{}",
            vault.reserves_id,
            plan.members.len(),
            plan.standbys.len(),
            amount_sats,
            txid,
            vout
        );
        if let Err(e) = ledger_wallet.broadcast(&tx) {
            // Sent or not, we cannot tell from an error: the opening stays kept, and the next
            // `quorum begin` sends the same transaction again.
            return Err(Error::Wallet(format!(
                "QuorumBegin: the funding {txid} of ledger {short}'s vault was not accepted ({e}); \
                 it is kept, and `quorum begin` sends the same transaction again"
            )));
        }
        Ok(opening)
    }

    /// Wait until `opening`'s outpoint is `depth` deep on our chain, sending its funding again
    /// while the chain does not know it.
    async fn await_opening(
        &self,
        opening: &Opening,
        depth: u32,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        let chain = self.chain();
        let outpoint = opening.outpoint()?;
        let start = std::time::Instant::now();
        let mut shown = outpoint.txid;
        shown.reverse();
        loop {
            match chain.unspent_output(&outpoint) {
                Ok(Some(info)) if info.confirmations >= depth => return Ok(()),
                Ok(Some(_)) => {}
                Ok(None) => {
                    if chain.output(&outpoint).ok().flatten().is_some() {
                        return Err(format!(
                            "the vault's funding {}:{} was spent before its QuorumBegin was recorded",
                            hex::encode(shown),
                            outpoint.vout
                        ));
                    }
                    // the chain does not know it: a broadcast that was lost, or a restart
                    // between keeping it and sending it
                    if let Ok(bytes) = hex::decode(&opening.tx) {
                        if !bytes.is_empty() {
                            if let Err(e) = chain.broadcast(&MoveTx(bytes)) {
                                tracing::debug!("the vault's funding is not accepted yet: {e}");
                            }
                        }
                    }
                }
                Err(e) => tracing::warn!("the vault's funding is not read (will retry): {e}"),
            }
            if start.elapsed() > timeout {
                return Err(format!(
                    "Timed out waiting for {}:{} to reach {depth} confirmations; it is kept, and \
                     `quorum begin` goes on from it",
                    hex::encode(shown),
                    outpoint.vout
                ));
            }
            tokio::time::sleep(std::time::Duration::from_secs(if cfg!(test) { 1 } else { 3 })).await;
        }
    }

    /// DEP-23 §2-§4 on a ledger we operate that has no quorum yet: seat the staged keys on the
    /// vault they make. Checks first, then the funding (or the one kept by an earlier call),
    /// then the `QuorumBegin`, signed by `T` of the keys it seats.
    pub(crate) async fn open_one_vault(
        &self,
        ledger_id: &str,
        ask: OpeningAsk,
    ) -> Result<super::RotateReservesResult, crate::Error> {
        use crate::Error;
        let short = &ledger_id[..16.min(ledger_id.len())];
        let _claim = InProgress::claim(&self.data_dir, ledger_id).ok_or_else(|| {
            Error::Protocol(format!(
                "the opening of ledger {short} is in progress: its vault's funding awaits depth, \
                 or its QuorumBegin its cosignatures"
            ))
        })?;
        let state = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .map(|a| a.read().unwrap().state.clone())
            .ok_or_else(|| Error::Protocol(format!("Ledger not found: {ledger_id}")))?;
        let height = self.wallet.get_block_height().unwrap_or(0);
        let plan = plan_opening(&state, &self.node_id, height, &ask).map_err(Error::Protocol)?;
        // A ledger of ours we may not sign on yet (not read back from its relays since we
        // started) takes no record: found here, not after its vault is funded.
        if let Some(why) = self.handler.own_ledger_refusal(ledger_id) {
            return Err(Error::Protocol(why));
        }

        let kept = self.opening_kept(ledger_id).map_err(Error::Protocol)?;
        let (opening, vault) = match kept {
            Some(o) if o.seats(&plan) => {
                let vault = self
                    .opening_vault(&plan, o.ledger_hash().map_err(Error::Protocol)?)
                    .map_err(Error::Protocol)?;
                if vault.reserves_id != o.reserves_id {
                    return Err(Error::Protocol(format!(
                        "the opening kept for ledger {short} names the vault {}, and its keys make {}",
                        o.reserves_id, vault.reserves_id
                    )));
                }
                tracing::info!(
                    "QuorumBegin: ledger {short} has a vault funded already ({}, {} sats): going on from it",
                    o.reserves_id,
                    o.amount_sats
                );
                (o, vault)
            }
            Some(o) => {
                return Err(Error::Protocol(format!(
                    "ledger {short}: the vault {} was funded for the keys staged then, and the \
                     staged keys have changed since. Stage those keys again in their roles \
                     (members {:?}, standbys {:?}); no second vault is funded",
                    o.reserves_id, o.members, o.standbys
                )))
            }
            None => {
                // §3: the commitment leaf carries the hash of the tip the vault is built on
                let vault = self
                    .opening_vault(&plan, state.chain_tip_hash)
                    .map_err(Error::Protocol)?;
                let o = self.fund_opening(ledger_id, &state, &plan, &vault, height, &ask)?;
                (o, vault)
            }
        };

        // A key signs only over a vault as deep as its policy asks (DEP-03 §QuorumBegin).
        let chain = self.chain();
        let depth = chain.funding_depth(deposits_core::quorum_policy::default_quorum_begin_confs(
            self.wallet.network(),
        ));
        self.await_opening(
            &opening,
            depth,
            std::time::Duration::from_secs(depth.max(1) as u64 * 30 * 60),
        )
        .await
        .map_err(Error::Protocol)?;

        let outpoint = opening.outpoint().map_err(Error::Protocol)?;
        let amount_sats = opening.amount_sats;
        let collateral_bps = ask.collateral_bps;
        let committed = self
            .commit_operation_with(ledger_id, |_anchor| {
                // the ledger as it stands now, under the staging lock: the wait may have been long
                let now = (self.handler.ledgers.lock().unwrap().get(ledger_id))
                    .map(|a| a.read().unwrap().state.clone())
                    .ok_or_else(|| Error::Protocol(format!("Ledger not found: {ledger_id}")))?;
                let height = self.wallet.get_block_height().unwrap_or(height);
                let plan_now =
                    plan_opening(&now, &self.node_id, height, &ask).map_err(Error::Protocol)?;
                if plan_now.members != plan.members || plan_now.standbys != plan.standbys {
                    return Err(Error::Protocol(
                        "the staged keys changed while the vault's funding confirmed: stage the \
                         keys the vault was funded for"
                            .into(),
                    ));
                }
                let op =
                    opening_record(&now, &plan_now, &vault, &outpoint, amount_sats, collateral_bps);
                opening_conforms(&now, &op, height).map_err(Error::Protocol)?;
                // what a key checks of it on its own chain, before any is asked
                one_vault::check_first_vault(
                    &*self.chain(),
                    &op,
                    deposits_core::quorum_policy::default_quorum_begin_confs(self.wallet.network()),
                )
                .map_err(Error::Protocol)?;
                Ok(op)
            })
            .await;
        committed?;
        forget_opening(&self.data_dir, ledger_id);

        let quorum_expiry = (self.handler.ledgers.lock().unwrap().get(ledger_id))
            .and_then(|a| a.read().unwrap().state.quorum_expiry)
            .unwrap_or(plan.quorum_expiry);
        let mut shown = outpoint.txid;
        shown.reverse();
        tracing::info!(
            "Committed the first QuorumBegin of ledger {short}: vault {} at {}:{}, {} members and {} standbys",
            vault.reserves_id,
            hex::encode(shown),
            outpoint.vout,
            plan.members.len(),
            plan.standbys.len()
        );
        Ok(super::RotateReservesResult {
            txid: hex::encode(shown),
            new_address: vault.reserves_id.clone(),
            amount_sats,
            quorum_member_count: plan.members.len() + plan.standbys.len(),
            quorum_expiry,
            ledger_hash: vault.ledger_hash,
        })
    }
}
