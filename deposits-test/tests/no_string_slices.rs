//! The workspace's lint against `&text[..n]` (Cargo.toml), run where the tests are: what a stranger
//! wrote is cut with `short`, which cannot panic. `bin/cut-text.py` rewrites new ones.

use std::process::Command;

#[test]
fn no_string_is_cut_where_it_can_panic() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let target = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| format!("{root}/target"));
    let out = Command::new(env!("CARGO"))
        .args([
            "clippy",
            "--locked",
            "--workspace",
            "--lib",
            "--bins",
            "--no-deps",
            "--",
            "-A",
        ])
        .args([
            "clippy::all",
            "-A",
            "warnings",
            "-D",
            "clippy::string_slice",
        ])
        .current_dir(root)
        // its own folder: the tests' is locked while `cargo test` builds
        .env("CARGO_TARGET_DIR", format!("{target}/no-string-slices"))
        .output()
        .expect("cargo clippy runs: rustup component add clippy");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
            .split("\n\n")
            .filter(|p| p.contains("error"))
            .collect::<Vec<_>>()
            .join("\n\n")
    );
}
