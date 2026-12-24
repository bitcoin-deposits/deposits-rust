//! What the operator last said about each ledger's advertisement, kept on disk (`adverts.json` in
//! the data directory): the terms it last published, and whether it retracted the advert.
//!
//! Without it (review of 98b1fa7, 2026-12-23) the node's own ten-minute republish put a retracted
//! advert back: finding no advert for an active ledger it "published a first ad with default
//! terms", and nothing said the operator had taken it down. And after a restart, a relay that had
//! lost an advert got those default terms published over the fees the operator had set. The
//! republish now publishes the terms held here, never defaults over them, and leaves a retracted
//! ledger alone until the operator advertises or refreshes it.

use crate::nostr::LedgerAdvertisement;
use std::collections::HashMap;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct HeldAdvert {
    /// The operator retracted the advert and has not advertised since.
    #[serde(default)]
    pub retracted: bool,
    /// The terms last published at the operator's word, or by the first automatic advert.
    #[serde(default)]
    pub ad: Option<LedgerAdvertisement>,
    /// The republish took the advert down, on every relay, because the ledger's quorum is not
    /// active: nothing to take down again. Ends when an advert is published.
    #[serde(default)]
    pub withdrawn: bool,
    /// Counts the operator's words on this advert (advertise, retract): a republish that began
    /// before the last of them does not go against it.
    #[serde(default)]
    pub word: u64,
}

impl super::Node {
    fn adverts_file(&self) -> std::path::PathBuf {
        self.handler.data_dir.join("adverts.json")
    }

    /// Every ledger's held advert. A file that cannot be read is an error, not "nothing held":
    /// read as nothing, a retracted advert would go out again.
    pub fn held_adverts(&self) -> std::io::Result<HashMap<String, HeldAdvert>> {
        match std::fs::read(self.adverts_file()) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(std::io::Error::from),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
            Err(e) => Err(e),
        }
    }

    fn change_held_advert(&self, ledger_id: &str, change: impl FnOnce(&mut HeldAdvert)) -> std::io::Result<()> {
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _one = ONE.lock().unwrap();
        let mut all = self.held_adverts()?;
        change(all.entry(ledger_id.to_string()).or_default());
        let file = self.adverts_file();
        let part = file.with_extension("json.part");
        std::fs::write(&part, serde_json::to_vec_pretty(&all).map_err(std::io::Error::from)?)?;
        std::fs::rename(&part, &file)?;
        self.nostr.set_advert_retracted(ledger_id, all[ledger_id].retracted);
        Ok(())
    }

    /// The operator advertised `ad` (or the node published a ledger's first advert): these are the
    /// terms held, and the ledger is no longer retracted.
    pub fn note_advertised(&self, ad: &LedgerAdvertisement) -> std::io::Result<()> {
        self.change_held_advert(&ad.ledger_id, |h| {
            h.retracted = false;
            h.withdrawn = false;
            h.word += 1;
            h.ad = Some(ad.clone());
        })
    }

    /// The terms of a republish begun at the operator's word `word`: kept, unless the operator has
    /// spoken since. Nothing is said about a retraction.
    pub fn note_republished(&self, ad: &LedgerAdvertisement, word: u64) -> std::io::Result<()> {
        self.change_held_advert(&ad.ledger_id, |h| {
            h.withdrawn = false;
            if h.word == word {
                h.ad = Some(ad.clone());
            }
        })
    }

    /// The advert of a ledger whose quorum is not active is gone from every relay.
    pub fn note_withdrawn(&self, ledger_id: &str) -> std::io::Result<()> {
        self.change_held_advert(ledger_id, |h| h.withdrawn = true)
    }

    /// The operator retracted `ledger_id`'s advert: nothing of ours publishes it again until the
    /// operator advertises or refreshes it. Kept before the deletion is sent, so that a node
    /// stopped between the two does not put the advert back.
    pub fn note_retracted(&self, ledger_id: &str) -> std::io::Result<()> {
        self.change_held_advert(ledger_id, |h| {
            h.retracted = true;
            h.word += 1;
        })
    }

    /// Tell the transport, at start, which adverts are retracted: its mirror to the durable relay
    /// leaves them out.
    pub fn load_retracted_adverts(&self) -> std::io::Result<usize> {
        let all = self.held_adverts()?;
        let mut n = 0;
        for (id, h) in &all {
            if h.retracted {
                self.nostr.set_advert_retracted(id, true);
                n += 1;
            }
        }
        Ok(n)
    }
}
