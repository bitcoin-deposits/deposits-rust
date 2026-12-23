//! DEP-03 §Arm manifests, "When builder and voter hold different arms": a `confiscation_sign`
//! request names the arms it was built from, and attaches those a voter said it lacks; a refusal
//! says which arms the voter lacks, or attaches one that was left out. Only an arm that stands is
//! insisted on ([`stands`]): one whose author can still make it drop out of the cut would give it a
//! veto over every proposal. Mirrors cl-deposits' `arms-answer`; vector `arms_exchange.json`.

use std::collections::{HashMap, HashSet};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bitcoin::secp256k1::PublicKey;
use deposits_core::manifest_scope::{arm_chain, named_arm, NamedArm};
use deposits_core::vault_spend::op_is;
use deposits_core::{SignedLedgerUpdate, TlvDecode, TlvEncode};

use super::armers::{manifest_json, outpoint_at_snapshot, parse_manifest, Armer};
use super::Node;

/// The most one message attaches: bytes of updates, before base64.
pub const MOST_ATTACHED: usize = 40_000;
/// By so many blocks two honest tips may differ when a voter asks whether the window is over.
pub const TIPS_DIFFER: u32 = 2;
/// What we keep of one member's chains that came attached, per ledger.
const CHAINS_OF_ONE: usize = 4;
/// And of how many members.
const SIGNERS_KEPT: usize = 32;
/// How often a refusal has us propose again at once, per ledger and two minutes.
const AT_ONCE: usize = 12;

/// An arm the voter holds. `taken`: our cut takes it (grounds, not accused, a coin large enough at
/// the snapshot). `coin`: the block its pledge confirmed in, and whether it is spent by now.
/// `bytes`: the size of its chain from its entry; `None` when we do not hold that whole.
#[derive(Clone, Debug)]
pub struct HeldArm<K> {
    pub arm: NamedArm<K>,
    pub height: u32,
    pub taken: bool,
    pub coin: Option<(u32, bool)>,
    pub bytes: Option<usize>,
}

/// What a voter answers to a proposed set of arms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer<K> {
    Sign,
    /// Ask again: the window is not over by our chain, or a named arm is above our tip.
    NotYet(&'static str),
    /// Named, and not held.
    Lacks(Vec<NamedArm<K>>),
    /// Held, standing, and left out.
    Attach(NamedArm<K>),
    /// Named, held, and not one our cut takes.
    Refuse(NamedArm<K>),
}

/// Whether every builder that holds `h` has it in its cut, whatever else it holds and whatever its
/// author does: the coin confirmed by the arm's own height (the snapshot is no lower), and unspent.
pub fn stands<K>(h: &HeldArm<K>, tip: u32) -> bool {
    h.taken
        && h.height <= tip
        && h.coin.is_some_and(|(at, spent)| at <= h.height && !spent)
        && h.bytes.is_some_and(|b| b <= MOST_ATTACHED)
}

pub fn answer<K: Ord + Clone>(
    held: &[HeldArm<K>],
    named: &[NamedArm<K>],
    tip: u32,
    closes: Option<u32>,
) -> Answer<K> {
    if closes.is_some_and(|c| tip.saturating_add(TIPS_DIFFER) < c) {
        return Answer::NotYet("window");
    }
    let ours = |n: &NamedArm<K>| {
        held.iter()
            .find(|h| h.arm.0 == n.0 && h.arm.1 == n.1 && (n.2.is_none() || h.arm.2 == n.2))
    };
    let lacks: Vec<NamedArm<K>> = named.iter().filter(|n| ours(n).is_none()).cloned().collect();
    if !lacks.is_empty() {
        return Answer::Lacks(lacks);
    }
    if named.iter().filter_map(ours).any(|h| h.height > tip) {
        return Answer::NotYet("height");
    }
    if let Some(h) = named.iter().filter_map(ours).find(|h| !h.taken) {
        return Answer::Refuse(h.arm.clone());
    }
    held.iter()
        .filter(|h| stands(h, tip) && !named.iter().any(|n| n.0 == h.arm.0))
        .min_by(|a, b| (&a.arm.0, b.arm.1).cmp(&(&b.arm.0, a.arm.1)))
        .map_or(Answer::Sign, |h| Answer::Attach(h.arm.clone()))
}

/// Of a set's `chains` (an arm and its chain's size), those `asked` for that fit in one message.
pub fn attaches<K: PartialEq + Clone>(
    chains: &[(NamedArm<K>, usize)],
    asked: &[NamedArm<K>],
) -> Vec<NamedArm<K>> {
    let mut left = MOST_ATTACHED;
    chains
        .iter()
        .filter(|(a, _)| asked.contains(a))
        .filter(|(_, n)| {
            let fits = *n <= left;
            left -= if fits { *n } else { 0 };
            fits
        })
        .map(|(a, _)| a.clone())
        .collect()
}

/// Why a voter does not sign, and what the proposer can do about it: the refusal's `result`.
#[derive(Debug)]
pub struct Refusal {
    pub why: String,
    pub says: Option<serde_json::Value>,
}

impl From<String> for Refusal {
    fn from(why: String) -> Self {
        Refusal { why, says: None }
    }
}

impl From<&str> for Refusal {
    fn from(why: &str) -> Self {
        why.to_string().into()
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

/// Whether `by`, who signed `response`, is `member`, or one it names (DEP-04 §Delegated responders).
pub(crate) fn answers_for(
    by: &nostr_sdk::PublicKey,
    member: &nostr_sdk::PublicKey,
    response: &crate::nostr::LedgerResponse,
    ledger_id: &str,
) -> bool {
    by == member
        || (response.delegation.as_ref())
            .is_some_and(|d| deposits_nostr::delegation_names(d, member, ledger_id, by))
}

fn encode(chain: &[&SignedLedgerUpdate]) -> Vec<String> {
    chain.iter().map(|u| BASE64.encode(u.tlv_encode())).collect()
}

fn size(chain: &[&SignedLedgerUpdate]) -> usize {
    chain.iter().map(|u| u.tlv_encode().len()).sum()
}

/// `arm`'s chain, from its author's entry on.
fn chain_of<'a>(
    updates: &'a [SignedLedgerUpdate],
    arm: &NamedArm,
) -> Option<Vec<&'a SignedLedgerUpdate>> {
    let arm = named_arm(updates, arm)?;
    arm_chain(updates, arm).ok().map(|(_, c)| c)
}

/// The updates an `attached` list holds, once it is known to be small enough: each of `ledger_id`
/// and signed by the key it names.
pub fn read_attached(v: &serde_json::Value, ledger_id: &str) -> Vec<SignedLedgerUpdate> {
    let list: Vec<&str> = v
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let total: usize = list.iter().map(|s| s.len()).sum();
    // base64 of the most, and a few bytes of padding for each
    if list.len() > 128 || total > MOST_ATTACHED.div_ceil(3) * 4 + 4 * list.len() {
        return Vec::new();
    }
    list.iter()
        .filter_map(|s| SignedLedgerUpdate::tlv_decode(&BASE64.decode(s).ok()?).ok())
        .filter(|u| hex::encode(u.ledger_id) == ledger_id && u.verify_authentic().is_ok())
        .collect()
}

/// `updates` without the arms of `whose` that are not held with their whole chain: a member that
/// publishes more than we read keeps what we did read, and a chain with a hole in it is no arm.
pub fn without_loose_arms(
    updates: Vec<SignedLedgerUpdate>,
    whose: &HashSet<[u8; 32]>,
) -> Vec<SignedLedgerUpdate> {
    if whose.is_empty() {
        return updates;
    }
    let key = |u: &SignedLedgerUpdate| u.operator_id.x_only_public_key().0.serialize();
    let mut theirs: Vec<&SignedLedgerUpdate> =
        updates.iter().filter(|u| whose.contains(&key(u))).collect();
    theirs.sort_by_key(|u| u.sequence_number);
    let mut whole: HashSet<(PublicKey, [u8; 32])> = HashSet::new();
    for u in theirs {
        if op_is(&u.message, 54) || whole.contains(&(u.operator_id, u.previous_hash)) {
            whole.insert((u.operator_id, u.chain_hash()));
        }
    }
    updates
        .into_iter()
        .filter(|u| {
            !op_is(&u.message, 57)
                || !whose.contains(&key(u))
                || whole.contains(&(u.operator_id, u.chain_hash()))
        })
        .collect()
}

/// What came attached and was kept, per ledger and signer: each chain by its last update.
type Kept = HashMap<String, HashMap<PublicKey, Vec<Vec<SignedLedgerUpdate>>>>;

/// What the exchange remembers.
#[derive(Default)]
pub(crate) struct Exchange {
    kept: Kept,
    /// What the voters of a ledger's last proposal lacked.
    asked: HashMap<String, Vec<NamedArm>>,
    /// Arms a voter lacks and no message holds: our next sets go without.
    too_long: HashMap<String, HashSet<[u8; 32]>>,
    /// When we proposed again at once.
    again: HashMap<String, Vec<std::time::Instant>>,
    /// Who published more of a dispute than we read.
    pub(crate) flooders: HashMap<String, HashSet<[u8; 32]>>,
    /// The updates of others we have published (in this process; the relays say what they hold).
    pub(crate) published: HashSet<[u8; 32]>,
    /// Test only: chain hashes the relays keep from us.
    #[cfg(test)]
    pub(crate) hidden: HashSet<[u8; 32]>,
    /// Test only: a build from before the exchange. It sends and answers as that did.
    #[cfg(test)]
    pub(crate) before: bool,
}

impl Node {
    /// `all` (what the relays gave of `ledger_id`) with what came attached.
    pub(crate) fn with_attached(
        &self,
        ledger_id: &str,
        mut all: Vec<SignedLedgerUpdate>,
    ) -> Vec<SignedLedgerUpdate> {
        let ex = self.arms_exchange.lock().unwrap();
        #[cfg(test)]
        all.retain(|u| !ex.hidden.contains(&u.chain_hash()));
        if let Some(kept) = ex.kept.get(ledger_id) {
            let have: HashSet<(PublicKey, [u8; 32])> =
                all.iter().map(|u| (u.operator_id, u.chain_hash())).collect();
            let mut seen = have;
            for u in kept.values().flatten().flatten() {
                if seen.insert((u.operator_id, u.chain_hash())) {
                    all.push(u.clone());
                }
            }
        }
        all
    }

    /// Keep `attached`, one signer's chain each, of which `wanted` says what it is for.
    pub(crate) fn keep_attached(&self, ledger_id: &str, attached: Vec<SignedLedgerUpdate>) {
        let mut by: HashMap<PublicKey, Vec<SignedLedgerUpdate>> = HashMap::new();
        for u in attached {
            by.entry(u.operator_id).or_default().push(u);
        }
        let mut ex = self.arms_exchange.lock().unwrap();
        let kept = ex.kept.entry(ledger_id.to_string()).or_default();
        for (k, mut chain) in by {
            chain.sort_by_key(|u| u.sequence_number);
            if !kept.contains_key(&k) && kept.len() >= SIGNERS_KEPT {
                continue;
            }
            let chains = kept.entry(k).or_default();
            let last = chain.last().map(|u| u.chain_hash());
            if chains.iter().any(|c| c.last().map(|u| u.chain_hash()) == last) {
                continue;
            }
            chains.push(chain);
            if chains.len() > CHAINS_OF_ONE {
                chains.remove(0);
            }
        }
    }

    /// A request's attachments, kept where they bring an arm or an entry the request names.
    pub(crate) fn take_request_attachments(&self, request: &crate::nostr::LedgerRequest) {
        #[cfg(test)]
        if self.arms_exchange.lock().unwrap().before {
            return;
        }
        let Some(v) = request.params.get("attached") else {
            return;
        };
        let mut named: HashSet<[u8; 32]> = HashSet::new();
        for list in ["arms", "entries"] {
            let names = request.params.get(list).and_then(parse_manifest);
            named.extend(names.unwrap_or_default().iter().filter_map(|n| n.2));
        }
        let got = read_attached(v, &request.ledger_id);
        let signers: HashSet<PublicKey> = got
            .iter()
            .filter(|u| named.contains(&u.operator_digest()))
            .map(|u| u.operator_id)
            .collect();
        let got = got.into_iter().filter(|u| signers.contains(&u.operator_id));
        self.keep_attached(&request.ledger_id, got.collect());
    }

    /// The facts of `arms` (taken: as `taken` says) for [`answer`].
    fn held_arms(
        &self,
        updates: &[SignedLedgerUpdate],
        arms: &[Armer],
        taken: bool,
        tip: u32,
    ) -> Result<Vec<HeldArm<PublicKey>>, String> {
        use bitcoin::hashes::Hash as _;
        let chain = self.wallet.chain_backend();
        arms.iter()
            .map(|a| {
                let arm: NamedArm = (a.key, a.arm_seq, Some(a.digest));
                let coin = match &a.collateral {
                    None => None,
                    Some(rc) => {
                        let txid = bitcoin::Txid::from_byte_array(rc.txid);
                        let at = chain
                            .get_tx_block_height(&txid)
                            .map_err(|e| format!("{}{e}", super::armers::UNREAD))?;
                        let now = outpoint_at_snapshot(&*chain, txid, rc.vout, tip)?;
                        at.map(|h| (h, now.is_none()))
                    }
                };
                Ok(HeldArm {
                    height: a.arm_height,
                    taken,
                    coin,
                    bytes: chain_of(updates, &arm).map(|c| size(&c)),
                    arm,
                })
            })
            .collect()
    }

    /// What we say to a proposal that names `manifest`, of which our cut takes `taken`, where our
    /// own takes `ours`: `Ok` to go on, or the refusal.
    pub(crate) fn weigh_proposed_arms(
        &self,
        updates: &[SignedLedgerUpdate],
        manifest: &[NamedArm],
        cuts: Option<(&[Armer], &[Armer])>,
        closes: Option<u32>,
    ) -> Result<(), Refusal> {
        let tip = self.tip().ok_or("the chain's height was not read")?;
        let mut held: Vec<HeldArm<PublicKey>> = Vec::new();
        for n in manifest {
            let Some(u) = named_arm(updates, n) else {
                continue;
            };
            let digest = u.operator_digest();
            held.push(HeldArm {
                arm: (n.0, n.1, Some(digest)),
                height: u.block_height,
                // before the cuts are known, only whether we hold them is asked
                taken: cuts.is_none_or(|(t, _)| t.iter().any(|a| a.digest == digest)),
                coin: None,
                bytes: None,
            });
        }
        if let Some((_, ours)) = cuts {
            let out: Vec<Armer> = ours
                .iter()
                .filter(|a| !manifest.iter().any(|n| n.0 == a.key))
                .cloned()
                .collect();
            held.extend(self.held_arms(updates, &out, true, tip)?);
        }
        let say = |a: &NamedArm| format!("{}/{}", &a.0.to_string()[..16], a.1);
        match answer(&held, manifest, tip, closes) {
            Answer::Sign => Ok(()),
            Answer::NotYet("window") => Err(format!(
                "not yet: the arm window closes at {}, we are at {tip}",
                closes.unwrap_or_default()
            )
            .into()),
            Answer::NotYet(_) => {
                Err(format!("not yet: the proposal names an arm above our tip {tip}").into())
            }
            Answer::Lacks(l) => Err(Refusal {
                why: format!(
                    "the proposal's arm manifest names an arm we do not hold: {}",
                    l.iter().map(say).collect::<Vec<_>>().join(" ")
                ),
                says: Some(serde_json::json!({ "lacks": manifest_json(&l) })),
            }),
            Answer::Refuse(a) => Err(format!(
                "the proposal names {} arms; {} is no participant",
                manifest.len(),
                say(&a)
            )
            .into()),
            Answer::Attach(a) => Err(Refusal {
                why: format!("the proposal leaves out the armer {}", say(&a)),
                says: chain_of(updates, &a)
                    .map(|c| serde_json::json!({ "attached": encode(&c) })),
            }),
        }
    }

    /// Our rebuild is not the spend proposed, over arms we agree on: which entries one of us counts
    /// and the other does not. `updates`: all we hold.
    pub(crate) fn differing_entries(
        &self,
        updates: &[SignedLedgerUpdate],
        theirs: Option<&serde_json::Value>,
    ) -> Option<serde_json::Value> {
        let theirs = theirs.and_then(parse_manifest)?;
        let held: HashSet<[u8; 32]> = updates
            .iter()
            .filter(|u| op_is(&u.message, 54))
            .map(|u| u.operator_digest())
            .collect();
        let lacks: Vec<NamedArm> = theirs
            .iter()
            .filter(|n| n.2.is_some_and(|d| !held.contains(&d)))
            .copied()
            .collect();
        if !lacks.is_empty() {
            return Some(serde_json::json!({ "lacks": manifest_json(&lacks) }));
        }
        let u = entries_of(updates, self.tip())
            .into_iter()
            .filter(|n| !theirs.iter().any(|t| t.2 == n.2))
            .filter_map(|n| {
                let is = |u: &&SignedLedgerUpdate| Some(u.operator_digest()) == n.2;
                updates.iter().filter(|u| op_is(&u.message, 54)).find(is)
            })
            .find(|u| size(&[u]) <= MOST_ATTACHED)?;
        Some(serde_json::json!({ "attached": encode(&[u]) }))
    }

    /// The set we propose, without what a voter lacks and no message holds.
    pub(crate) fn fits_or_unasked(&self, ledger_id: &str, armers: &mut Vec<Armer>) {
        let ex = self.arms_exchange.lock().unwrap();
        if let Some(long) = ex.too_long.get(ledger_id) {
            armers.retain(|a| !long.contains(&a.digest));
        }
    }

    /// For a request over `manifest` and the `entries` counted: what its voters lacked last time,
    /// the attachment and the arms and entries in it.
    pub(crate) fn attach_asked(
        &self,
        ledger_id: &str,
        updates: &[SignedLedgerUpdate],
        manifest: &[NamedArm],
        entries: &[NamedArm],
    ) -> (Vec<String>, Vec<NamedArm>) {
        let asked = {
            let mut ex = self.arms_exchange.lock().unwrap();
            ex.asked.remove(ledger_id).unwrap_or_default()
        };
        if asked.is_empty() {
            return Default::default();
        }
        let entry = |n: &NamedArm| {
            updates
                .iter()
                .find(|u| op_is(&u.message, 54) && Some(u.operator_digest()) == n.2)
                .map(|u| vec![u])
        };
        let chains: Vec<(NamedArm, Vec<&SignedLedgerUpdate>)> = manifest
            .iter()
            .filter_map(|n| Some((*n, chain_of(updates, n)?)))
            .chain(entries.iter().filter_map(|n| Some((*n, entry(n)?))))
            .collect();
        let sizes: Vec<(NamedArm, usize)> = chains.iter().map(|(n, c)| (*n, size(c))).collect();
        {
            let mut ex = self.arms_exchange.lock().unwrap();
            let long = ex.too_long.entry(ledger_id.to_string()).or_default();
            for (n, b) in &sizes {
                if *b > MOST_ATTACHED && asked.contains(n) {
                    long.extend(n.2);
                }
            }
        }
        let out = attaches(&sizes, &asked);
        let updates = chains
            .iter()
            .filter(|(n, _)| out.contains(n))
            .flat_map(|(_, c)| encode(c))
            .collect();
        (updates, out)
    }

    /// Publish, once, the chains of `manifest`'s arms that a judge may not find under their
    /// author's key: those that came attached or are `sent` to a voter, and a flooder's. Once is
    /// what the relays hold of ours: an update each of them holds under our key is not sent again,
    /// so neither a restart nor a voter that asks again and again makes more of them.
    pub(crate) async fn publish_named_chains(
        &self,
        ledger_id: &str,
        updates: &[SignedLedgerUpdate],
        manifest: &[NamedArm],
        sent: &[NamedArm],
    ) {
        let due: Vec<SignedLedgerUpdate> = {
            let mut ex = self.arms_exchange.lock().unwrap();
            let theirs = |n: &NamedArm| {
                let k = n.0.x_only_public_key().0.serialize();
                ex.flooders.get(ledger_id).is_some_and(|f| f.contains(&k))
                    || ex.kept.get(ledger_id).is_some_and(|m| m.contains_key(&n.0))
            };
            let chains: Vec<SignedLedgerUpdate> = manifest
                .iter()
                .filter(|n| n.0 != self.node_id && (theirs(n) || sent.contains(n)))
                .filter_map(|n| chain_of(updates, n))
                .flatten()
                .cloned()
                .collect();
            if ex.published.len() > 4096 {
                ex.published.clear();
            }
            chains
                .into_iter()
                .filter(|u| ex.published.insert(u.chain_hash()))
                .collect()
        };
        let held = self.held_of_ours(ledger_id, &due).await;
        for u in due.into_iter().filter(|u| !held.contains(&u.chain_hash())) {
            if let Err(e) = self.nostr.broadcast_update_of_another(&u).await {
                let mut ex = self.arms_exchange.lock().unwrap();
                ex.published.remove(&u.chain_hash());
                tracing::warn!("an arm of {}: {e}", &ledger_id[..8.min(ledger_id.len())]);
            }
        }
    }

    /// The chain hashes of `updates` that every relay our updates go to holds under our keys. A relay
    /// that does not answer holds nothing.
    async fn held_of_ours(&self, ledger_id: &str, updates: &[SignedLedgerUpdate]) -> HashSet<[u8; 32]> {
        let mut seqs: Vec<u64> = updates.iter().map(|u| u.sequence_number).collect();
        seqs.sort();
        seqs.dedup();
        let urls = self.nostr.update_relays().await;
        if seqs.is_empty() || urls.is_empty() {
            return HashSet::new();
        }
        let mut on_all: Option<HashSet<[u8; 32]>> = None;
        for url in urls {
            let mut here = HashSet::new();
            for part in seqs.chunks(64) {
                let got = self.nostr.updates_held_by(&url, ledger_id, part, true).await.unwrap_or_default();
                here.extend(got.iter().filter_map(|b| SignedLedgerUpdate::decode_authentic(b).ok()).map(|u| u.chain_hash()));
            }
            on_all = Some(match on_all {
                Some(all) => all.intersection(&here).copied().collect(),
                None => here,
            });
        }
        on_all.unwrap_or_default()
    }

    /// A voter's refusal of our proposal over `manifest`, to which we had attached `sent`: what it
    /// lacks is attached next time, what it attached is kept. Whether to propose again at once.
    pub(crate) fn heed_refusal(
        &self,
        ledger_id: &str,
        said: &serde_json::Value,
        manifest: &[NamedArm],
        sent: &[NamedArm],
    ) -> bool {
        #[cfg(test)]
        if self.arms_exchange.lock().unwrap().before {
            return false;
        }
        let lacks: Vec<NamedArm> = said
            .get("lacks")
            .and_then(parse_manifest)
            .unwrap_or_default()
            .into_iter()
            .take(64)
            .filter(|n| !sent.contains(n))
            .collect();
        let got = said
            .get("attached")
            .map(|v| read_attached(v, ledger_id))
            .unwrap_or_default();
        // one signer's, and one that the set leaves out or an entry we may not count
        let one = got.first().map(|u| u.operator_id);
        let news = one.is_some_and(|k| {
            got.iter().all(|u| u.operator_id == k)
                && (!manifest.iter().any(|n| n.0 == k)
                    || got.last().is_some_and(|u| op_is(&u.message, 54)))
        });
        if lacks.is_empty() && !news {
            return false;
        }
        if news {
            self.keep_attached(ledger_id, got);
        }
        let mut ex = self.arms_exchange.lock().unwrap();
        let asked = ex.asked.entry(ledger_id.to_string()).or_default();
        for n in lacks {
            if !asked.contains(&n) {
                asked.push(n);
            }
        }
        let again = ex.again.entry(ledger_id.to_string()).or_default();
        again.retain(|t| t.elapsed() < std::time::Duration::from_secs(120));
        if again.len() >= AT_ONCE {
            return false;
        }
        again.push(std::time::Instant::now());
        true
    }
}

/// The entries of `updates` (all we hold) whose proofs count in the dispute, as a request names them.
pub(crate) fn entries_of(updates: &[SignedLedgerUpdate], tip: Option<u32>) -> Vec<NamedArm> {
    use deposits_core::rotation_order::{dispute_scope, without_enters_above};
    let mut out: Vec<NamedArm> = dispute_scope(&without_enters_above(updates, tip))
        .iter()
        .filter(|u| op_is(&u.message, 54))
        .map(|u| (u.operator_id, u.sequence_number, Some(u.operator_digest())))
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod vector {
    use super::*;

    type N = NamedArm<String>;

    fn name(v: &serde_json::Value) -> N {
        let mut d = [0u8; 32];
        let s = v[2].as_str().unwrap().as_bytes();
        d[..s.len()].copy_from_slice(s);
        (v[0].as_str().unwrap().into(), v[1].as_u64().unwrap(), Some(d))
    }

    fn names(v: &serde_json::Value) -> Vec<N> {
        v.as_array().unwrap().iter().map(name).collect()
    }

    /// `arms_exchange.json`, shared with cl-deposits and the spec.
    #[test]
    fn what_a_voter_answers_and_a_builder_attaches() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/arms_exchange.json")).unwrap();
        assert_eq!(v["most_bytes"].as_u64().unwrap() as usize, MOST_ATTACHED);
        for c in v["answers"].as_array().unwrap() {
            let held: Vec<HeldArm<String>> = c["held"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| HeldArm {
                    arm: name(&h["arm"]),
                    height: h["height"].as_u64().unwrap() as u32,
                    taken: h["taken"].as_bool().unwrap(),
                    coin: h["coin"]
                        .as_array()
                        .map(|x| (x[0].as_u64().unwrap() as u32, x[1].as_bool().unwrap())),
                    bytes: h["bytes"].as_u64().map(|b| b as usize),
                })
                .collect();
            let a = &c["answer"];
            let want = if a["sign"] == true {
                Answer::Sign
            } else if let Some(w) = a["not_yet"].as_str() {
                Answer::NotYet(if w == "window" { "window" } else { "height" })
            } else if a["lacks"].is_array() {
                Answer::Lacks(names(&a["lacks"]))
            } else if a["attach"].is_array() {
                Answer::Attach(name(&a["attach"]))
            } else {
                Answer::Refuse(name(&a["refuse"]))
            };
            let tip = c["tip"].as_u64().unwrap() as u32;
            let closes = c["closes"].as_u64().map(|x| x as u32);
            let got = answer(&held, &names(&c["named"]), tip, closes);
            assert_eq!(got, want, "{}", c["name"]);
        }
        for c in v["attaches"].as_array().unwrap() {
            let chains: Vec<(N, usize)> = c["chains"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| (name(&x[0]), x[1].as_u64().unwrap() as usize))
                .collect();
            let got = attaches(&chains, &names(&c["asked"]));
            assert_eq!(got, names(&c["attached"]), "{}", c["name"]);
        }
    }
}
