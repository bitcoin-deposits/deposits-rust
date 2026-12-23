//! RUN for decision 60 (seat-consent): one party seated twice, 02x and 03x. Rust builds the same vault
//! script as cl for that quorum, the party's x-only key in two CHECKSIGADD slots, so cl-consensus's
//! verdict on spending it (cl inspect/seat-spend-run.lisp: its one key alone meets the 2-of-6 tier at
//! expiry+720) is a verdict on Rust's vault too.
use bitcoin::secp256k1::PublicKey;
use deposits_core::{ruleset, TapscriptReservesBuilder, VoterSet};
use std::str::FromStr;

fn spk(members: &[&str]) -> String {
    let op =
        PublicKey::from_str("023fe9394f191de33463f6df8552a227140add922fb8bfe6632543f82d56cfb09f")
            .unwrap();
    let members: Vec<PublicKey> = members
        .iter()
        .map(|k| PublicKey::from_str(k).unwrap())
        .collect();
    let voters = VoterSet::new(op, members);
    let config = (ruleset::lookup("cltv-offset-v2")
        .unwrap()
        .tier_config_factory)(voters.total_count(), 5000);
    let mut lh = [0u8; 32];
    lh.copy_from_slice(
        &hex::decode("bceef655b5a034911f1c3718ce056531b45ef03b4c7b1f15629e867294011a7d").unwrap(),
    );
    let out = TapscriptReservesBuilder::new(voters, config, bitcoin::Network::Signet, lh)
        .build()
        .unwrap();
    hex::encode(out.script_pubkey().as_bytes())
}

const HONEST: [&str; 4] = [
    "039ef834aaf2226ac2e6104ad6a9279e8016f76704af5969bb0c1a061f7afe641f",
    "039b9db604c2dd8655285938d8f0c215bf355a6136a2b47a5a8e8991c451eb4566",
    "03ebe845bbcff07111817567fba62ddb840900b33b6e9afabe52eef51ff4b96a02",
    "02ac43b6a358a677861681075d7bf4685254fb5ae68e6aaf4a046561444fb392f9",
];

#[test]
fn a_doubled_seat_makes_the_same_vault_as_cl() {
    let mut doubled = HONEST.to_vec();
    doubled.push("029ef834aaf2226ac2e6104ad6a9279e8016f76704af5969bb0c1a061f7afe641f");
    assert_eq!(
        spk(&doubled),
        "51209802d3c486ba03a097afa6426b18e4340e8e42375c56109f74dd5530d98a1675"
    );
    assert_eq!(
        spk(&HONEST),
        "512082e035dafe5ee1ac52b7d92b2f19b5b9bdbb99026a95915da85bf0f4adf052b9"
    );
}
