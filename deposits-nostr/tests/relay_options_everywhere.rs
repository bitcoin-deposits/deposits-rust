//! Every client the workspace builds adds its relays with `relay_options()`: the library's default tries a
//! relay that went away ever more rarely, up to every ten minutes, and the bridge and the HTLC agent move
//! money on a deadline (2026-12-22).

fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if p.is_dir() {
            if !["target", "node_modules", ".git", "tests", "vendor"].contains(&name.as_str()) {
                sources(&p, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") && name != "test_net.rs" {
            out.push(p);
        }
    }
}

#[test]
fn every_client_adds_its_relays_with_the_fixed_retry() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    sources(root, &mut files);
    let mut bare = Vec::new();
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        // what a file's tests do is theirs
        // (a test item ends at the next closing brace in the first column; what follows it is the program again)
        let mut parts = text.split("\n#[cfg(test)]\n");
        let mut kept = parts.next().unwrap().to_string();
        for p in parts {
            let ends = ["\n}\n", ";\n"].iter().filter_map(|e| p.find(e)).min();
            kept.push_str(if p.trim_start().starts_with("mod ") && p.lines().next().unwrap().ends_with('{') {
                p.split_once("\n}\n").map_or("", |x| x.1)
            } else {
                ends.map_or("", |at| &p[at..])
            });
        }
        let text = kept.split("    #[cfg(test)]").next().unwrap().to_string();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.starts_with("//") || !line.contains(".add_relay(") {
                continue;
            }
            // NostrTransport::add_relay adds it with relay_options()
            let ok = line.contains("relay_options()")
                || line.contains("transport.add_relay(")
                || line.contains("relay_opts.clone()")
                || line.contains("history_opts.clone()");
            if !ok {
                bare.push(format!("{}:{}: {line}", f.strip_prefix(root).unwrap().display(), n + 1));
            }
        }
    }
    assert!(files.len() > 50, "the workspace's sources: {}", files.len());
    assert!(bare.is_empty(), "relays added with the library's default:\n{}", bare.join("\n"));
}
