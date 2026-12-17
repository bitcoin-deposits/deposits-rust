//! The audit over `ledger_a7bd842ab0d815c0.json`, the first chain of cl-deposits'
//! `verified_chain.json` as a relay serves it, and over what a stranger adds to it.
//! (`ledger_57f60e1dbef339e2.json`, captured live, was signed under hashes that are no longer the
//! protocol's: only the explorer's decoder is tested on it.)

use deposits_audit::audit_base64;

const LEDGER: &str = "a7bd842ab0d815c0d3c27b4914771650f35e8ea032ba270819db7a92a4ae3e9c";

fn load_fixture() -> Vec<String> {
    serde_json::from_str(include_str!("fixtures/ledger_a7bd842ab0d815c0.json")).unwrap()
}

#[test]
fn the_audit_and_its_rows_agree() {
    let blobs = load_fixture();
    let r = audit_base64(LEDGER, &blobs);
    assert!(r.verified, "{:?}", r.unverified_because);
    assert_eq!((r.reserves_msats, r.collateral_msats), (20_000_000, 30_000_000));
    assert_eq!((r.obligations_msats, r.locked_msats, r.deposits), (1_000_000, 0, 2));
    assert_eq!((r.solvent, r.ignored, r.disputers.len()), (Some(true), 0, 0));
    assert_eq!(r.op_counts.values().sum::<u32>() as usize, blobs.len());

    let rows = deposits_audit::deposit_rows_base64(LEDGER, &blobs).unwrap();
    assert_eq!(rows.len(), r.deposits);
    assert_eq!(rows.iter().map(|d| d.balance_msats).sum::<u64>(), r.obligations_msats);
    assert!(rows.windows(2).all(|w| w[0].balance_msats >= w[1].balance_msats));
    for d in &rows {
        assert_eq!(d.available_msats, d.balance_msats - d.locked_msats);
        assert!(!d.descriptor.is_empty());
    }
}

/// `stranger_far_ahead.json`: a stranger's `LedgerOpen` under this ledger's id, at seq 1,000,000. The
/// audit took the highest sequence for the tip, and one such event read as SOLVENT, owing nothing.
#[test]
fn nothing_is_solvent_that_is_not_verified_to_its_end() {
    let blobs = load_fixture();
    let stranger: Vec<String> =
        serde_json::from_str(include_str!("fixtures/stranger_far_ahead.json")).unwrap();
    let with = audit_base64(LEDGER, &[blobs.clone(), stranger.clone()].concat());
    assert_eq!((with.obligations_msats, with.solvent), (1_000_000, Some(true)));
    assert_eq!(with.ignored, audit_base64(LEDGER, &blobs).ignored + 1);

    let alone = audit_base64(LEDGER, &stranger);
    assert_eq!((alone.verified, alone.solvent), (false, None));
    assert!(deposits_audit::deposit_rows_base64(LEDGER, &stranger).is_err());
    assert_eq!(audit_base64(LEDGER, &[]).solvent, None);

    // The middle of the chain missing: what its operator signed past the gap says so.
    let mut gap = blobs;
    let at = |b: &String| {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use deposits_core::TlvDecode;
        let u = STANDARD.decode(b).unwrap();
        deposits_core::SignedLedgerUpdate::tlv_decode(&u).unwrap().sequence_number
    };
    gap.retain(|b| at(b) != 4);
    let cut = audit_base64(LEDGER, &gap);
    assert_eq!((cut.verified, cut.solvent), (false, None));
    assert!(cut.unverified_because.is_some());
}
