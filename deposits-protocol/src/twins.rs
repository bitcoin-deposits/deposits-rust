//! Every verifier, every call, again with parity copies (review 2026-12-23, condition 92; the
//! twin of cl-deposits' `inspect/twin-verifiers.lisp`). Compiled only with the feature `twins`,
//! which no production build has.
//!
//! DEP-02 "Keys are compared by x": a copy of an update with a header key's parity byte flipped
//! is that update. So a verifier handed copies in place of updates gives the verdict it gives of
//! the updates, and so it does of a proof whose maker flipped the keys of the updates it carries.
//! With the feature on, each wrapped verifier makes every outermost call again with
//!   handed   every update its slices and its `LedgerProvider` hand it replaced by its copy,
//!   carried  every update the proof carries (a hex field that decodes to an authentic update),
//!   both,
//! in each mode of copying: the operator's key (`op`), the first cosigner's whose copy verifies
//! and keeps the chain hash (`cos`), about half by a seed (`mix1`, `mix2`), and every key that
//! still verifies (`all`). A copy that does not verify is never handed over. When the process
//! ends, the table goes to stderr (and to the file `DEPOSITS_TWINS_OUT` names, appended):
//!   TWINS <verifier> calls N differing K
//!   TWINDIFF <verifier> <handed|carried|both> <mode> <a -> b> xCOUNT first in: <test>
//! and a run with any difference exits 101, unless `DEPOSITS_TWINS_FAIL=0`.
use crate::fraud::{FraudProof, LedgerProvider, Unproven};
use crate::types::SignedLedgerUpdate as U;
use crate::{TlvDecode, TlvEncode};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{Mutex, Once, OnceLock};

pub const MODES: [&str; 5] = ["op", "cos", "mix1", "mix2", "all"];

thread_local! {
    static INSIDE: Cell<bool> = const { Cell::new(false) };
    /// Why the last call judged on this thread refused, for the table.
    static WHY: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Held by the outermost call of a wrapped verifier on this thread.
pub struct Outermost(());
impl Drop for Outermost {
    fn drop(&mut self) {
        INSIDE.with(|i| i.set(false));
    }
}
/// `Some` for the outermost call of a wrapped verifier on this thread: calls made while it is
/// held are the verifier's own and are not made again.
pub fn enter() -> Option<Outermost> {
    INSIDE.with(|i| {
        if i.get() {
            None
        } else {
            i.set(true);
            Some(Outermost(()))
        }
    })
}

type Calls = BTreeMap<&'static str, u64>;
type Diffs = BTreeMap<(&'static str, &'static str, &'static str, String), (u64, String)>;
fn stats() -> &'static Mutex<(Calls, Diffs)> {
    static S: OnceLock<Mutex<(Calls, Diffs)>> = OnceLock::new();
    S.get_or_init(Default::default)
}

extern "C" {
    fn atexit(cb: extern "C" fn()) -> i32;
    fn _exit(code: i32) -> !;
}

extern "C" fn table() {
    use std::io::Write;
    let s = match stats().lock() {
        Ok(s) => s,
        Err(e) => e.into_inner(),
    };
    let mut out = String::new();
    for (name, n) in &s.0 {
        let k = s.1.keys().filter(|k| k.0 == *name && k.1 != "accused").count();
        out.push_str(&format!("TWINS {name} calls {n} differing {k}\n"));
        for ((v, what, mode, dir), (count, first)) in &s.1 {
            if v == name {
                out.push_str(&format!("TWINDIFF {v} {what} {mode} {dir} x{count} first in: {first}\n"));
            }
        }
    }
    let _ = std::io::stderr().write_all(out.as_bytes());
    if let Ok(path) = std::env::var("DEPOSITS_TWINS_OUT") {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let exe = std::env::current_exe().ok();
            let exe = exe.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned());
            let _ = f.write_all(format!("BINARY {}\n{out}", exe.unwrap_or_default()).as_bytes());
        }
    }
    if s.1.keys().any(|k| k.1 != "accused") && std::env::var("DEPOSITS_TWINS_FAIL").as_deref() != Ok("0") {
        unsafe { _exit(101) }
    }
}

fn count(name: &'static str) {
    static REG: Once = Once::new();
    REG.call_once(|| unsafe {
        atexit(table);
    });
    *stats().lock().unwrap().0.entry(name).or_default() += 1;
}

fn note(name: &'static str, what: &'static str, mode: &'static str, base: &str, got: &str) {
    let why: String = WHY.with(|w| w.borrow().chars().take(160).collect());
    let first = format!("{} ({why})", std::thread::current().name().unwrap_or("?"));
    let mut s = stats().lock().unwrap();
    let e = s.1.entry((name, what, mode, format!("{base} -> {got}"))).or_insert((0, first));
    e.0 += 1;
}

fn verifies(u: &U) -> Option<U> {
    let c = U::tlv_decode(&u.tlv_encode()).ok()?;
    c.verify_authentic().ok()?;
    Some(c)
}
fn flipped(k: &bitcoin::secp256k1::PublicKey) -> bitcoin::secp256k1::PublicKey {
    let mut b = k.serialize();
    b[0] ^= 1;
    bitcoin::secp256k1::PublicKey::from_slice(&b).expect("the other point of an x")
}
fn op(u: &U) -> Option<U> {
    let mut c = u.clone();
    c.operator_id = flipped(&c.operator_id);
    verifies(&c)
}
/// `u` with the first cosigner key flipped whose copy verifies and keeps the chain hash (`every`:
/// each that does, one after another).
fn cos(u: &U, every: bool) -> Option<U> {
    let (mut cur, mut hit) = (u.clone(), false);
    for i in 0..u.cosignatures.len() {
        let mut c = cur.clone();
        c.cosignatures[i].cosigner_pubkey = flipped(&c.cosignatures[i].cosigner_pubkey);
        if let Some(c) = verifies(&c) {
            if c.chain_hash() == u.chain_hash() {
                cur = c;
                hit = true;
                if !every {
                    break;
                }
            }
        }
    }
    hit.then_some(cur)
}

/// `u`'s copy under `mode`, or `u` where it has none: never an update that does not verify.
pub fn update(u: &U, mode: &str) -> U {
    if u.verify_authentic().is_err() {
        return u.clone();
    }
    let c = match mode {
        "op" => op(u),
        "cos" => cos(u, false),
        "mix1" | "mix2" => {
            let mut h = Sha256::new();
            h.update(mode.as_bytes());
            h.update(u.chain_hash());
            (h.finalize()[0] & 1 == 1).then(|| op(u)).flatten()
        }
        _ => {
            let c = op(u).unwrap_or_else(|| u.clone());
            Some(cos(&c, true).unwrap_or(c))
        }
    };
    c.unwrap_or_else(|| u.clone())
}

/// `us`, each as its copy under `mode` (`None`: as they are).
pub fn updates(us: &[U], mode: Option<&str>) -> Vec<U> {
    match mode {
        Some(m) => us.iter().map(|u| update(u, m)).collect(),
        None => us.to_vec(),
    }
}

fn walk(v: &mut serde_json::Value, mode: &str) {
    match v {
        serde_json::Value::String(s) => {
            if s.len() > 200 && s.len() % 2 == 0 {
                if let Some(u) = hex::decode(&*s).ok().and_then(|b| U::tlv_decode(&b).ok()) {
                    if u.verify_authentic().is_ok() {
                        *s = hex::encode(update(&u, mode).tlv_encode());
                    }
                }
            }
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(|x| walk(x, mode)),
        serde_json::Value::Object(o) => o.values_mut().for_each(|x| walk(x, mode)),
        _ => {}
    }
}

/// `proof` with every update it carries replaced by its copy under `mode`.
pub fn proof(p: &FraudProof, mode: &str) -> FraudProof {
    let Ok(mut v) = serde_json::to_value(p) else {
        return p.clone();
    };
    walk(&mut v, mode);
    serde_json::from_value(v).unwrap_or_else(|_| p.clone())
}

/// A provider that hands over copies of what `inner` hands over.
pub struct Copies<'a> {
    pub inner: &'a dyn LedgerProvider,
    pub mode: Option<&'static str>,
}
impl LedgerProvider for Copies<'_> {
    fn ledger_history(&self, id: &str) -> Option<Vec<U>> {
        self.inner.ledger_history(id).map(|h| updates(&h, self.mode))
    }
    fn ledger_forks(&self, id: &str) -> Vec<U> {
        updates(&self.inner.ledger_forks(id), self.mode)
    }
    fn claimed_members(&self, acquire: &U) -> Result<Vec<(bitcoin::XOnlyPublicKey, [u8; 20])>, String> {
        self.inner.claimed_members(acquire)
    }
    fn ledger_checkpoint(&self, id: &str) -> Option<crate::types::LedgerState> {
        self.inner.ledger_checkpoint(id)
    }
    fn source_chains(&self, id: &[u8; 32], carried: &[U]) -> Vec<Vec<U>> {
        self.inner.source_chains(id, carried).iter().map(|c| updates(c, self.mode)).collect()
    }
    fn answers_through(&self) -> u64 {
        self.inner.answers_through()
    }
    fn vault_script(&self, qb: &U) -> Result<Vec<u8>, Unproven> {
        self.inner.vault_script(qb)
    }
}

/// What a `Result` says, as far as a verdict goes. "No verdict" errors are refusals here too: a
/// judge that could say something of the updates must be able to say it of their copies.
pub fn verdict<T, E: std::fmt::Debug>(r: &Result<T, E>) -> String {
    match r {
        Ok(_) => "accepts".into(),
        Err(e) => {
            WHY.with(|w| *w.borrow_mut() = format!("{e:?}"));
            "refuses".into()
        }
    }
}

/// Make the call `f` again in every variant and note where it says something else than `base`.
/// `f(proof, handed)`: the proof to judge (`None`: the caller's own) and the mode its handed
/// updates are to be copied in (`None`: as they are).
pub fn again(
    name: &'static str,
    p: Option<&FraudProof>,
    handed: bool,
    base: &str,
    f: &dyn Fn(Option<&FraudProof>, Option<&'static str>) -> String,
) {
    count(name);
    // the proof's own `accused` in its other form: under proof_hash, so only its maker writes it.
    // Reported (what = accused), never counted as a difference that fails the run.
    if let Some(p) = p {
        let mut q = p.clone();
        let flip = match q.accused.get(..2) {
            Some("02") => Some("03"),
            Some("03") => Some("02"),
            _ => None,
        };
        if let Some(form) = flip {
            q.accused.replace_range(..2, form);
            let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(Some(&q), None)))
                .unwrap_or_else(|_| "panics".into());
            if got != base {
                note(name, "accused", "flip", base, &got);
            }
        }
    }
    for mode in MODES {
        let carried = p.map(|p| proof(p, mode));
        if handed {
            let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(None, Some(mode))))
                .unwrap_or_else(|_| "panics".into());
            if got != base {
                note(name, "handed", mode, base, &got);
            }
        }
        if let Some(c) = &carried {
            let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(Some(c), None)))
                .unwrap_or_else(|_| "panics".into());
            if got != base {
                note(name, "carried", mode, base, &got);
            }
            if handed {
                let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(Some(c), Some(mode))))
                    .unwrap_or_else(|_| "panics".into());
                if got != base {
                    note(name, "both", mode, base, &got);
                }
            }
        }
    }
}
