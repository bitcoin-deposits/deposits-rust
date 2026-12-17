#!/usr/bin/env python3
"""cut-text.py: rewrite every `&text[..16]` of a string into `short(&text, 16)`, which cannot panic.

Run it from the root after a merge that brought new ones (`cargo clippy` names them, and the test
deposits-test/tests/no_string_slices.rs fails on them). It prints those it leaves to a person."""
import collections, json, os, re, subprocess, sys

HELPER = collections.defaultdict(lambda: "deposits_core", {
    "deposits-protocol": "crate", "deposits-nostr": "deposits_protocol", "deposits-hub": "deposits_protocol",
})
out = subprocess.run(
    "cargo clippy --locked --message-format=json --workspace --lib --bins --no-deps -- "
    "-A clippy::all -W clippy::string_slice".split(), stdout=subprocess.PIPE).stdout
spans = collections.defaultdict(set)
for line in out.splitlines():
    try:
        m = json.loads(line)["message"]
    except (ValueError, KeyError):
        continue
    if (m.get("code") or {}).get("code") == "clippy::string_slice":
        s = m["spans"][0]
        spans[s["file_name"]].add((s["byte_start"], s["byte_end"]))
BARE = {"deposits-ringsig", "deposits-attestation", "deposits-signer"}  # none of ours to depend on
done = left = 0
for path, at in spans.items():
    crate = path.split("/")[0]
    helper = HELPER[crate]
    if crate == "deposits-core" and "/src/bin/" not in path and "/tests/" not in path:
        helper = "crate"
    with open(path, "rb") as f:
        text = f.read()
    for a, z in sorted(at, reverse=True):
        src = text[a:z].decode()
        # the index is the last bracket pair
        depth, i = 0, -1
        for j in range(len(src) - 1, -1, -1):
            depth += (src[j] == "]") - (src[j] == "[")
            if depth == 0:
                i = j
                break
        base, idx = src[:i].rstrip(), re.sub(r"\s+", "", src[i + 1:-1])
        flat = re.sub(r"\s+", "", base)
        N = r"(?P<n>\d+|[A-Z_]+)"
        m = re.fullmatch(rf"\.\.{N}|\.\.{N}\.min\((?P<s>.+)\.len\(\)\)".replace("(?P<n>", "(?P<n1>", 1), idx) \
            or re.fullmatch(rf"\.\.(?P<s>.+)\.len\(\)\.min\({N}\)", idx)
        if m and m.groupdict().get("s") not in (None, flat):
            m = None  # cut by another's length
        n = m and (m.groupdict().get("n1") or m["n"])
        t = re.fullmatch(r"(.+)\.len\(\)(?:-(\d+)|\.saturating_sub\((\d+)\))\.\.", idx)
        if base and m and crate in BARE:
            new = f"{base}.get(..{n}).unwrap_or_default()"
        elif base and m:
            new = f"{helper}::short(&{base}, {n})"
        elif base and t and t[1] == flat:
            new = f"{helper}::tail(&{base}, {t[2] or t[3]})"
        else:
            left += 1
            print(f"{path}:{text[:a].count(10) + 1}: {re.sub(chr(10) + ' *', '', src)[:110]}")
            continue
        k = len(text[:a].rstrip())
        a = k - 1 if text[k - 1:k] == b"&" and text[k - 2:k] != b"&&" else a
        if base.endswith(")") and re.search(rb"let \w+ =\s*$", text[:a]) and text[z:z + 1] == b";":
            new = f"&{new}.to_string()"  # of a value that lives no longer than the line
        text = text[:a] + new.encode() + text[z:]
        done += 1
    with open(path, "wb") as f:
        f.write(text)
print(f"{done} rewritten, {left} left")
sys.exit(1 if left else 0)
