#!/usr/bin/env bash
# devnet/onevault-interop.sh — a deposits-node (this repository) as a vault key of a ledger that
# a cl-deposits node operates, on cl-deposits' one-vault (DEP-23) devnet.
#
# The devnet is cl-deposits' `devnet/onevault.sh up --esplora` (bitcoind, a NIP-01 relay,
# seven cl nodes: op, m1 m2 m3, s1 s2, n1); it must be up.  This script starts one deposits-node
# beside it ("rust1"), has `op` seat it as a standby in the place of s2, and carries the ledger
# through a first QuorumBegin, a rotation whose rung 0 no block takes (rung 1 replaces it six
# blocks on and makes the vault: DEP-03, fee ladder) and the removal of an equivocating operator
# from that vault (recorded by whichever of m1, m2 and the Rust key has the turn first).  Two of the
# cl keys (m3, s1) are muted for the run, so every record and every move needs the signature of
# the Rust key: 3 of {m1, m2, m3, s1, rust1} with m3 and s1 silent.
#
#   CLD_SRC          the cl-deposits checkout (its devnet/onevault-env.sh is sourced)   required
#   CLD_ROOT, RELAY_PORT, OV_PORT_BASE, BITCOIN_RPC_PORT, ESPLORA_PORT, DEPS             as the devnet was started
#   DEPOSITS_NODE    the deposits-node binary (default: $CARGO_TARGET_DIR or target, debug)
#   RUST_ADMIN_PORT  rust1's admin port (default 8997)        KEEP=1 leaves rust1 running
#   MUTE="m3 s1"     the cl keys silenced for the run (MUTE="" for none)
#   CHECK_ERR=FILE   what a failed check wrote to its standard error is appended to FILE
#   OV_NET, OV_BLOCK_EVERY   as the devnet was started (cl-deposits' devnet/onevault-env.sh):
#                    regtest or a private signet, and whether a ticker mines.  With a ticker this
#                    script mines nothing: every `mine N` below waits for N blocks to arrive, and
#                    what is read after a broadcast is read in the mempool or in a block.
#   ACT=1            the Rust key acts on its own: it is seated as a member (m3 a standby), and
#                    after the rotation devnet/onevault-interop-act.sh runs in place of step d:
#                    the Rust key records the removal, and takes the seat when it is drawn.  Nodes
#                    are killed and restarted on the way (RESTARTS=0: none are), and then
#                    devnet/onevault-interop-splice.sh runs on a second ledger (SPLICE=0: not):
#                    a rotation and two removals that take a splice-in
#   SILENT=1         after the rotation the operator records another, sends no rung of it and
#                    stops: devnet/onevault-interop-silent.sh, in the place of the steps below
#   OPEN=rust        the Rust node opens the ledger and funds its first vault, every key of it a cl
#                    node: devnet/onevault-interop-open.sh, in the place of the steps below
#   THEFT=1          with OPEN=rust: the vault is then taken by three of its keys, and the operator and
#                    the honest members stop (devnet/onevault-interop-theft.sh)
#   ONLY=splice      with ACT=1: the second ledger's steps alone
#
# Every step is read back from the cl nodes' control sockets, from bitcoind, or from the relay's
# store.  Ends "N checks, M failures".
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
[ -n "${CLD_SRC:-}" ] && [ -f "$CLD_SRC/devnet/onevault-env.sh" ] || { echo "set CLD_SRC to a cl-deposits checkout" >&2; exit 2; }
source "$CLD_SRC/devnet/onevault-env.sh"
BIN="${DEPOSITS_NODE:-${CARGO_TARGET_DIR:-$HERE/target}/debug/deposits-node}"
[ -x "$BIN" ] || { echo "no deposits-node at $BIN: cargo build -p deposits-node, or set DEPOSITS_NODE" >&2; exit 2; }
RDIR="$CLD_ROOT/rust1"; RPORT="${RUST_ADMIN_PORT:-8997}"; RUN=$(date +%s)
NET=$CLD_CHAIN; EVERY=${OV_BLOCK_EVERY:-0}
# final_depth (DEP-23 §1) and the depth of a credit (DEP-03): 1 on regtest, 3 on a test network
DEPTH=3; [ "$NET" = regtest ] && DEPTH=1
# blocks N: the seconds N blocks are given to arrive (three times their interval, and a minute)
blocks() { echo $(( $1 * EVERY * 3 + 60 )); }
MUTE="${MUTE-m3 s1}"
CL_KEYS=(m1 m2 m3 s1); CHECKS=0; FAILS=0; ACT="${ACT:-0}"
# the seat each key is staged in: 0 a member, 1 a standby
role()  { case "$ACT:$1" in 0:m[123]|1:m[12]|1:rust1) echo 0;; *) echo 1;; esac; }
word()  { [ "$(role "$1")" = 0 ] && echo member || echo standby; }
step()  { printf '\n== %s\n' "$*"; }
check() { CHECKS=$((CHECKS+1)); local d=$1; shift; if "$@" >/dev/null 2>>"${CHECK_ERR:-/dev/null}"; then echo "ok    $d"; else FAILS=$((FAILS+1)); echo "FAIL  $d"; fi; }
eq()    { [ "$1" = "$2" ]; }
mute() { local n; for n in $MUTE; do cld_ctl "$n" "(:adversary :set :mute t)" >/dev/null 2>&1; done; }
unmute() { local n; for n in $MUTE; do cld_ctl "$n" "(:adversary :set :mute nil)" >/dev/null 2>&1; done; }
stop_rust() { local p; p=$(cat "$RDIR/rust.pid" 2>/dev/null) && [ -n "$p" ] && kill "$p" 2>/dev/null; rm -f "$RDIR/rust.pid"; }
# crash_rust, crash_cld NAME: the process is killed where it stands (SIGKILL), and is gone
gone() { local i; for i in $(seq 1 100); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done; return 1; }
crash_rust() { local p; p=$(cat "$RDIR/rust.pid" 2>/dev/null) && [ -n "$p" ] && kill -9 "$p" 2>/dev/null && gone "$p"; rm -f "$RDIR/rust.pid"; }
crash_cld() { local p; p=$(cld_pid "$1") && [ -n "$p" ] && kill -9 "$p" 2>/dev/null && gone "$p"; rm -f "$(cld_dir "$1")/cld.pid"; }
RESTARTS="${RESTARTS:-1}"
# withhold NAME...: the cl keys named sign no move of ledger L's vault (they still cosign its records); release ends it
withhold() { local n; for n in "$@"; do cld_ctl "$n" "(:adversary :set :withhold-rungs \"${L:0:16}\")" >/dev/null; done; }
release()  { local n; for n in "$@"; do cld_ctl "$n" "(:adversary :set :withhold-rungs nil)" >/dev/null; done; }
withholds() { cld_ctl "$1" "(:adversary)" | grep -q ":WITHHOLD-RUNGS \"${L:0:16}\""; }
finish() { [ "$EVERY" -gt 0 ] && start_ticker; unmute; for n in $MUTE m1 m2 m3 s1; do cld_ctl "$n" "(:adversary :set :hold-removals nil :withhold-rungs nil :mute nil)" >/dev/null 2>&1; done; [ "${KEEP:-0}" = 1 ] || stop_rust; echo; echo "$CHECKS checks, $FAILS failures"; [ "$FAILS" -eq 0 ]; exit; }
trap '[ "${KEEP:-0}" = 1 ] || stop_rust' EXIT   # however the run ends
need()  { [ -n "$1" ] || { echo "FAIL  $2: cannot go on"; FAILS=$((FAILS+1)); CHECKS=$((CHECKS+1)); finish; }; }
okp()   { case "$1" in *":STATUS :OK"*) return 0;; *) echo "      $1" >&2; return 1;; esac; }
wait_for() { local secs=$1 t0=$SECONDS; shift; until "$@" >/dev/null 2>&1; do [ $((SECONDS-t0)) -ge "$secs" ] && return 1; sleep 1; done; }
lf()    { cld_ctl "$1" "(:info)" | grep -o "(:ID \"$L\"[^)]*)" | grep -oE "$2 (\"[^\"]*\"|[^ )]+)" | head -1 | sed -E "s/^$2 //; s/\"//g"; }
tip()   { sx "$(cld_ctl "$1" "(:tip :ledger \"$L\")")" ":TIP"; }
txj()   { bcli getrawtransaction "$1" true; }
jq_()   { python3 -c "import json,sys; t=json.load(sys.stdin); $1"; }
vout_of() { txj "$1" | jq_ "print([o['n'] for o in t['vout'] if o['scriptPubKey'].get('address')=='$2'][0])"; }
# spender TXID VOUT: the transaction that spends it, in the mempool or (a block may have come
# since the broadcast) in the chain, as the Esplora shim indexed it
spender() { local t; for t in $(bcli getrawmempool | jq_ "print(' '.join(t))"); do
              txj "$t" | jq_ "sys.exit(0 if any(i.get('txid')=='$1' and i['vout']==$2 for i in t['vin']) else 1)" && { echo "$t"; return 0; }; done
            t=$(curl -sf "$ESPLORA_URL/tx/$1/outspend/$2" | jq_ "print(t.get('txid') or '')") && [ -n "$t" ] && echo "$t"; }
# in_block TXID: it has a confirmation
in_block() { [ "$(txj "$1" | jq_ "print(t.get('confirmations', 0) >= 1)")" = True ]; }
# confirm TXID: mine its block, or with a ticker wait for the block that takes it
confirm() { if [ "$EVERY" -gt 0 ]; then wait_for "$(blocks 2)" in_block "$1"; else mine 1; fi; }
# the ledger a node opened for itself, not one whose seat a succession drew it into (it operates those too)
own_ledger() { local l; l=$(cld_ctl "$1" "(:info)" | grep -oE '\(:ID "[0-9a-f]{64}" :OWNED T[^)]*:RESERVES-ID "genesis:'"$1"'"' | head -1 | grep -oE '[0-9a-f]{64}' | head -1)
               [ -n "$l" ] || l=$(sx "$(cld_ctl "$1" "(:open-ledger :reserves-id \"genesis:$1\")")" ":LEDGER"); echo "$l"; }
stage() { okp "$(CLD_CTL_TIMEOUT=120 cld_ctl op "(:add-member :ledger \"$L\" :member \"$1\" :member-ledger \"$2\" :role $3 :succession-max-msat 100000000000)")"; }
W="$CLD_SRC/devnet/cld-wallet.sh"
pay_in() {   # pay_in WALLET DEPOSIT SATS — a funding offer, an on-chain payment, DEPTH blocks, the credit
  local o a id tx v
  o=$("$W" "$1" "$L" offer $(( $3 * 2 ))); a=$(sx "$o" ":FUNDING-ADDRESS"); id=$(printf '%s' "$o" | grep -oE 'offer_id\\":\\"[0-9a-f]{64}' | grep -oE '[0-9a-f]{64}')
  [ -n "$a" ] && [ -n "$id" ] || { echo "      no offer: $o" >&2; return 1; }
  tx=$(wcli sendtoaddress "$a" "$(python3 -c "print('%.8f' % ($3/1e8))")") && mine "$DEPTH" && v=$(vout_of "$tx" "$a") || return 1
  # the operator may not have seen the block yet ("not yet: ... 0 of 1 confirmations"): ask again
  local r i; for i in $(seq 1 30); do r=$("$W" "$1" "$L" complete-offer "$id" "$tx" "$v"); case "$r" in *"not yet"*) sleep 2;; *) break;; esac; done
  okp "$r"
}

# --- the Rust node ------------------------------------------------------------------------------
RENV=(LIGHTNING_BACKEND=none CHAIN_BACKEND=bitcoind "BITCOIND_RPC_URL=http://127.0.0.1:$BITCOIN_RPC_PORT" "BITCOIND_COOKIE_FILE=$BITCOIN_DATADIR/$NET/.cookie")
rust_cli() { env "${RENV[@]}" RUST_LOG=error "$BIN" "$@" --network "$NET" --esplora "$ESPLORA_URL" --relay "$RELAY_URL" --data-dir "$RDIR" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'; }
# the Rust node's replica of ledger L is a file, one update a line: it holds sequence N
rust_follows() { [ "$(grep -c '^{"type":"Update"' "$RDIR/wallet/ledgers/$L.jsonl" 2>/dev/null || echo 0)" -gt "$1" ]; }
# the Rust replica's tip: its sequence and who recorded it
rust_tip() { grep '^{"type":"Update"' "$RDIR/wallet/ledgers/$L.jsonl" | tail -1 | jq_ "u=t.get('update', t); print(u.get('sequence_number'), bytes(u.get('operator_id')).hex())"; }
rust_log() { sed 's/\x1b\[[0-9;]*m//g' "$RDIR/node.log"; }
rust_logged() { rust_log | grep -q "$1"; }
rust_running() { local p; p=$(cat "$RDIR/rust.pid" 2>/dev/null) && [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }
start_rust() {
  rust_running && return 0
  (echo >/dev/tcp/127.0.0.1/$RPORT) 2>/dev/null && { echo "rust1's admin port $RPORT is taken" >&2; return 1; }
  mkdir -p "$RDIR"; [ -f "$RDIR/seed.hex" ] || head -c 32 /dev/urandom | xxd -p -c 64 >"$RDIR/seed.hex"
  ( cd "$RDIR" && env "${RENV[@]}" ${RUST_EXTRA_ENV:-} setsid -f bash -c 'echo $$ >"$0"; exec "$@"' "$RDIR/rust.pid" "$BIN" run --network "$NET" \
      --relay "$RELAY_URL" --esplora "$ESPLORA_URL" --data-dir "$RDIR" --seed-file "$RDIR/seed.hex" --name rust1 --admin-bind "127.0.0.1:$RPORT" >>"$RDIR/node.log" 2>&1 </dev/null )
  local i; for i in $(seq 1 120); do (echo >/dev/tcp/127.0.0.1/$RPORT) 2>/dev/null && return 0; sleep 1; done; return 1
}
# The relay's store (devnet/relay.py: one JSON event a line): the update of ledger L at sequence N.
# relay_update N [TYPE]: the latest such update, of operation type TYPE when given.
relay_update() { python3 - "$RELAY_STORE" "${L:0:16}" "$1" "${2:-}" <<'PY'
import sys, json
store, d, n, kind = sys.argv[1:5]
best = None
for line in open(store):
    try: e = json.loads(line)
    except Exception: continue
    if e.get('kind') != 9100: continue
    tags = {t[0]: t[1] for t in e.get('tags', []) if len(t) > 1}
    if tags.get('d') == d and tags.get('n') == n and kind in ('', tags.get('t')): best = e
if best: print(best['content'])
PY
}
# cosigners B64UPDATE — the 33-byte keys of the update's cosignatures (DEP-02 tag 22:
# u16 length || key33 || signature64 || member_ledger_hash32 each), one a line
cosigners() { python3 - "$1" <<'PY'
import sys, base64
raw = base64.b64decode(sys.argv[1])
def big(b, p):
    x = b[p]
    if x < 0xfd: return x, p + 1
    n = {0xfd: 2, 0xfe: 4, 0xff: 8}[x]
    return int.from_bytes(b[p + 1:p + 1 + n], 'big'), p + 1 + n
p = 0
while p < len(raw):
    t, p = big(raw, p); l, p = big(raw, p); v = raw[p:p + l]; p += l
    if t == 22:
        i = 0
        while i + 2 <= len(v):   # each: u16 length, then the record
            n = int.from_bytes(v[i:i + 2], 'big'); print(v[i + 2:i + 35].hex()); i += 2 + n
PY
}
cosigned_by() { cosigners "$1" | grep -qx "$2"; }   # cosigned_by B64UPDATE KEY33HEX

# bumped_removal_checks: the removal's move MOVE spent the vault rung 1 made (BUMPED_SATS on chain,
# less than the books said), and every node folded the same amounts for the vault it made
bumped_removal_checks() {
  local paid fee
  paid=$(txj "$MOVE" | jq_ "print(sum(round(o['value']*1e8) for o in t['vout']))"); fee=$((BUMPED_SATS - paid))
  echo "   the removal's move spends $BUMPED_SATS sats (the books said $((BOOKS / 1000))), pays $paid and a fee of $fee"
  local vs; vs=$(txj "$MOVE" | jq_ "print(46 + 30*5 + sum(9 + len(o['scriptPubKey']['hex'])//2 for o in t['vout']))")
  check "the removal's move is built on what the vault holds on chain: what it leaves unpaid is a rung's fee, $RATE sat/vB over its $vs vB or a doubling" \
    eval '[ "$fee" = "$((RATE * vs))" ] || [ "$fee" = "$((2 * RATE * vs))" ] || [ "$fee" = "$((4 * RATE * vs))" ] || [ "$fee" = "$((8 * RATE * vs))" ]'
  # every cl key of the vault folds it, the two that sign nothing in this run as well
  removal_books() { local r c; r=$(lf "$1" :RESERVES); c=$(lf "$1" :COLLATERAL); [ -n "$r" ] && [ "$((r + ${c:-0}))" = "$(txj "$MOVE" | jq_ "print(round(t['vout'][0]['value']*1e8)*1000)")" ]; }
  for n in m1 m2 m3 s1; do check "$n's books after the removal are the next vault's value: reserves of what is owed, no collateral" wait_for 90 removal_books "$n"; done
  check "the four agree on the removal's amounts" eq "$(for n in m1 m2 m3 s1; do echo "$(lf $n :RESERVES) $(lf $n :COLLATERAL)"; done | sort -u | wc -l)" 1
}

step "0  the devnet, and a deposits-node beside it"
for n in op "${CL_KEYS[@]}"; do cld_running "$n" || { echo "$n is not running: devnet/onevault.sh up --esplora"; exit 1; }; done
esplora_running || { echo "the Esplora shim is not up: devnet/onevault.sh up --esplora"; exit 1; }
check "deposits-node starts against the devnet's relay and bitcoind" start_rust
rust_running || { echo "      see $RDIR/node.log"; finish; }
RPK=$(rust_cli quorum show-identity | sed -nE 's/^Operator pubkey: *([0-9a-f]{66}).*/\1/p' | head -1); need "$RPK" "the Rust node's key"
RL=$(rust_cli quorum show-identity | grep -oE '^  [0-9a-f]{64}$' | head -1 | tr -d ' ')
[ -n "$RL" ] || RL=$(rust_cli ledger open --collateral-ratio 0.5 | sed -nE 's/.*Ledger ID: ([0-9a-f]{64}).*/\1/p')
check "it has a ledger of its own (the one its seat declares)" [ -n "$RL" ]; need "$RL" "the Rust node's ledger"
declare -A PK OWN
for n in op "${CL_KEYS[@]}"; do PK[$n]=$(cld_pubkey "$n"); echo "   $n ${PK[$n]}"; done
echo "   rust1 $RPK   ledger ${RL:0:16}   height $(bcli getblockcount), relay $RELAY_URL"
check "its ledger is on the relay (a taker of its cosignatures fetches it by #d)" [ -n "$(L=$RL relay_update 0)" ]
RX=$(python3 -c "import sys; print(bytes.fromhex('$RPK')[1:].hex())")
# the witness of a vault spend: a signature or an empty item per key, k_{N-1} down to k_0, then script and control block
witness_signers() { txj "$1" | jq_ "
import re
w=t['vin'][0]['txinwitness']; keys=re.findall('20([0-9a-f]{64})(?:ac|ba)', w[-2])   # <k> OP_CHECKSIG / OP_CHECKSIGADD
print(' '.join(k for k, s in zip(reversed(keys), w[:-2]) if s))"; }

[ "$ACT" = 1 ] && [ "${ONLY:-}" = splice ] && { source "$HERE/devnet/onevault-interop-splice.sh"; finish; }
# OPEN=rust: the Rust node opens a ledger of its own on a vault of cl keys, in the place of steps a on
[ "${OPEN:-}" = rust ] && { source "$HERE/devnet/onevault-interop-open.sh"; finish; }

step "a  op seats 3 members and 2 standbys, one of them the Rust key, on a funded vault"
for n in "${CL_KEYS[@]}"; do OWN[$n]=$(own_ledger "$n"); done
L=$(sx "$(cld_ctl op "(:open-ledger :reserves-id \"genesis:interop:$RUN\" :reserves-msat 20000000000 :collateral-msat 30000000000)")" ":LEDGER")
need "$L" "op opens the ledger"; echo "   ledger $L"
for n in "${CL_KEYS[@]}"; do check "op stages $n as a $(word "$n")" stage "${PK[$n]}" "${OWN[$n]}" "$(role "$n")"; done
check "op stages the Rust key as a $(word rust1): it answered consent_request" stage "$RPK" "$RL" "$(role rust1)"
check "the Rust node recorded a QuorumJoin (type 46) on its own ledger" bash -c "$(declare -f rust_log); RDIR='$RDIR'; rust_log | grep -q 'Consent granted: recorded QuorumJoin for operator ${PK[op]:0:16}'"
PREP=$(cld_ctl op "(:prepare-quorum :ledger \"$L\")"); VAULT=$(sx "$PREP" ":ADDRESS"); need "$VAULT" "the vault's address: $PREP"
FTX=$(wcli sendtoaddress "$VAULT" 0.5); mine "$(( DEPTH > 3 ? DEPTH : 3 ))"; FV=$(vout_of "$FTX" "$VAULT"); need "$FV" "the funding output"
echo "   vault $VAULT funded by $FTX:$FV"
for n in $MUTE; do check "$n is muted for the run (it answers no request)" okp "$(cld_ctl "$n" "(:adversary :set :mute t)")"; done
QB=$(CLD_CTL_TIMEOUT=180 cld_ctl op "(:begin-quorum :ledger \"$L\" :txid \"$FTX\" :vout $FV :sats 20000000 :collateral-sats 30000000)")
check "op records the first QuorumBegin" okp "$QB"
QSEQ=$(sx "$QB" ":SEQ"); U=$(relay_update "$QSEQ")
echo "   QuorumBegin at seq $QSEQ cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "by three keys, the muted two not among them" eq "$(cosigners "$U" | wc -l) $(cosigners "$U" | grep -cE "^(${PK[m3]}|${PK[s1]})$")" "3 0"
check "the QuorumBegin on the relay carries the Rust key's cosignature" cosigned_by "$U" "$RPK"
check "the vault is unspent on chain" eq "$(bcli gettxout "$FTX" "$FV" | jq_ "print(t['scriptPubKey']['address'])")" "$VAULT"
check "on op the quorum is active with 3 members and 2 standbys" eq "$(lf op :QUORUM) $(lf op :MEMBERS) $(lf op :STANDBYS)" ":ACTIVE 3 2"

step "b  a deposit is credited and an exit requested (ordinary updates: the members' business)"
D1=$(sx "$("$W" "w1-$RUN" "$L" open)" ":DEPOSIT"); D2=$(sx "$("$W" "w2-$RUN" "$L" open)" ":DEPOSIT")
check "two wallets open deposits" [ -n "$D1" -a -n "$D2" ]
check "w1 pays 500000 sats to a funding offer's address and is credited" pay_in "w1-$RUN" "$D1" 500000
T=$("$W" "w1-$RUN" "$L" transfer "$D1" "$D2" 200000000 "$(bcli getblockcount)")
check "w1 moves 200000000 msat to w2" okp "$("$W" "w1-$RUN" "$L" complete "$(sx "$T" ":TRANSFER")" "$(sx "$T" ":PREIMAGE")")"
EXIT_ADDR=$(wcli getnewaddress)
check "w2 asks to exit 50000 sats on chain" [ -n "$(sx "$("$W" "w2-$RUN" "$L" exit "$D2" 50000000 "$EXIT_ADDR" "$(bcli getblockcount)")" ":EXIT-REQUEST")" ]
SEQB=$(lf op :SEQ)
check "the Rust node follows the ledger from the relay to op's sequence $SEQB" wait_for 60 rust_follows "$SEQB"

step "c  a rotation: the vault's keys sign the rungs, the Rust key among them"
unmute   # a muted key answers no consent_request either
for n in "${CL_KEYS[@]}"; do stage "${PK[$n]}" "${OWN[$n]}" "$(role "$n")" || true; done
mute
check "op stages the Rust key again (a second consent)" stage "$RPK" "$RL" "$(role rust1)"
check "op has five staged" eq "$(lf op :STAGED)" 5
PLAN=$(cld_ctl op "(:rotate-vault :ledger \"$L\")"); P0=$(sx "$PLAN" ":TXID")
check "op plans the rotation" okp "$PLAN"
# The miner will not take this rotation's rung 0 (step c2).  It can be told so only once the move
# is in its mempool, so with a ticker no block is mined from here until it has been told.
[ "$EVERY" -gt 0 ] && stop_ticker
QB=$(CLD_CTL_TIMEOUT=240 cld_ctl op "(:begin-quorum :ledger \"$L\")"); R0=$(sx "$QB" ":TXID"); QSEQ=$(sx "$QB" ":SEQ")
check "op records its QuorumBegin and the rungs are signed" [ -n "$R0" -a "$R0" != NIL ]
need "$([ "$R0" != NIL ] && echo "$R0")" "rung 0: $QB"
U=$(relay_update "$QSEQ")
check "the rotating QuorumBegin carries the Rust key's cosignature" cosigned_by "$U" "$RPK"
check "rung 0 is broadcast: it spends the funded vault, in the mempool or a block" eq "$(spender "$FTX" "$FV")" "$R0"
echo "   rung 0 signed by: $(witness_signers "$R0" | tr ' ' '\n' | cut -c1-8 | xargs)"
check "rung 0's witness holds the Rust key's signature (bitcoind accepted it)" bash -c "echo '$(witness_signers "$R0")' | grep -q '$RX'"
step "c2 no block takes rung 0: six blocks on rung 1 replaces it, and the vault is the one rung 1 made"
# The miner leaves rung 0 out of its blocks: its fee counts for nothing there (bitcoind's
# prioritisetransaction).  The move stays in the mempool, and a rung that pays more replaces it
# as it would any other.
check "the miner is told to leave rung 0 out of its blocks" bcli prioritisetransaction "$R0" 0 -100000000
[ "$EVERY" -gt 0 ] && start_ticker
check "rung 0 is the move op planned, and no block has taken it" eval '[ "$R0" = "$P0" ] && ! in_block "$R0"'
# what rung 0 pays, read while the mempool has it
RUNG0=$(txj "$R0" | jq_ "print(' '.join(str(round(o['value']*1e8)) for o in t['vout']))"); IN0=$(txj "$FTX" | jq_ "print(round(t['vout'][$FV]['value']*1e8))")
FEE0=$(( IN0 - ($(echo $RUNG0 | tr ' ' '+')) )); OUT0=${RUNG0%% *}
# DEP-03 rotation_vsize over its outputs, and the height its mempool entry was made at
VS0=$(txj "$R0" | jq_ "print(46 + 30*5 + sum(9 + len(o['scriptPubKey']['hex'])//2 for o in t['vout']))"); H_IN=$(bcli getmempoolentry "$R0" | jq_ "print(t['height'])")
check "rung 0 pays the ledger's feerate over rotation_vsize ($VS0 vB): $FEE0 sats" [ "$FEE0" -gt 0 -a "$((FEE0 % VS0))" = 0 ]
RATE=$((FEE0 / VS0))
BOOKS=$(( $(lf op :RESERVES) + $(lf op :COLLATERAL) ))
check "the record's amounts are rung 0's: its vault output is the books' reserves and collateral" eq "$((OUT0 * 1000))" "$BOOKS"
# a block at a time until another move spends the vault; H1 is the height its mempool entry was
# made at (the height it is first seen at, had a block taken it before it was read)
replaced() { local t; t=$(spender "$FTX" "$FV") && [ -n "$t" ] && [ "$t" != "$R0" ]; }
[ "$EVERY" -gt 0 ] || mine 5
check "five blocks after it was broadcast (at height $H_IN) rung 0 waits in the mempool still, in no block" eval '[ "$EVERY" -gt 0 ] || { [ "$(spender "$FTX" "$FV")" = "$R0" ] && ! in_block "$R0"; }'
for i in $(seq 1 12); do wait_for $(( EVERY > 0 ? 3 * EVERY : 20 )) replaced && break; mine 1; done
RUNG1=$(spender "$FTX" "$FV"); H1=$(bcli getmempoolentry "$RUNG1" 2>/dev/null | jq_ "print(t['height'])" 2>/dev/null) || H1=$(bcli getblockcount)
check "a higher rung replaces rung 0 in the mempool, with no hand" replaced
need "$([ -n "$RUNG1" ] && [ "$RUNG1" != "$R0" ] && echo y)" "the rung that replaced rung 0"
# six blocks by the count of the node that sent it, whose view may trail bitcoind's by a block when it broadcasts
check "not before rung 0 had been out six blocks (in the mempool from height $H_IN, replaced at $H1)" [ "$H1" -ge "$((H_IN + 5 + (EVERY > 0 ? 0 : 1)))" ]
echo "   rung 0 $R0 paid $FEE0 sats; $RUNG1 replaced it at height $H1"
check "it is rung 1: twice rung 0's fee, taken from the vault's output, every other output the same" eq "$(txj "$RUNG1" | jq_ "print(' '.join(str(round(o['value']*1e8)) for o in t['vout']))")" "$(echo "$((OUT0 - FEE0)) ${RUNG0#* }")"
check "rung 1's witness holds the Rust key's signature" bash -c "echo '$(witness_signers "$RUNG1")' | grep -q '$RX'"
confirm "$RUNG1"
check "rung 1 confirms, spending the funded vault" eq "$(txj "$RUNG1" | jq_ "print(t.get('confirmations', 0) >= 1, t['vin'][0]['txid'], t['vin'][0]['vout'])")" "True $FTX $FV"
check "rung 0 is in no block and no mempool" eval '! txj "$R0"'
bcli prioritisetransaction "$R0" 0 100000000 >/dev/null
check "it pays w2's exit" [ "$(txj "$RUNG1" | jq_ "print(sum(round(o['value']*1e8) for o in t['vout'] if o['scriptPubKey'].get('address')=='$EXIT_ADDR'))")" -gt 49000 ]
VAULT2=$(txj "$RUNG1" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
check "op names the vault by its address, the same on every rung" eq "$(lf op :RESERVES-ID)" "$VAULT2"
bumped_books() { [ "$(( $(lf "$1" :RESERVES) + $(lf "$1" :COLLATERAL) ))" = "$BOOKS" ]; }
for n in op m1 m2; do check "$n's books are rung 0's still: the vault on chain holds $FEE0 sats less" wait_for 60 bumped_books "$n"; done
check "the vault holds the books less rung 1's extra fee" eq "$(bcli gettxout "$RUNG1" 0 | jq_ "print(round(t['value']*1e8))")" "$((BOOKS / 1000 - FEE0))"
# the vault the steps below remove the operator from is the one rung 1 made
BUMPED_SATS=$((BOOKS / 1000 - FEE0)); R0=$RUNG1

[ "${SILENT:-0}" = 1 ] && { source "$HERE/devnet/onevault-interop-silent.sh"; finish; }
[ "$ACT" = 1 ] && { source "$HERE/devnet/onevault-interop-act.sh"; [ "${SPLICE:-1}" = 1 ] && source "$HERE/devnet/onevault-interop-splice.sh"; finish; }

step "d  the operator equivocates: the vault's keys remove it, the Rust key among them"
# m3 and s1 neither record nor sign a removal: three of the five keys are left, the Rust key one
for n in $MUTE; do check "$n will neither record nor sign a removal" okp "$(cld_ctl "$n" "(:adversary :set :hold-removals t)")"; done
check "w1 is credited 100000 sats more (the update op will sign a twin of)" pay_in "w1-$RUN" "$D1" 100000
SEQ0=$(lf op :SEQ); TIP0=$(tip m1)
check "the Rust node holds that credit (sequence $SEQ0)" wait_for 60 rust_follows "$SEQ0"
check "op publishes a conflicting update at its tip sequence" okp "$(cld_ctl op "(:equivocate :ledger \"$L\")")"
# One recorder at a time, in the order of SHA256(tip || key), two blocks a place: a block at a
# time until the turn comes of a key that records (m1, m2 or the Rust key; the two held keys
# record none).
recorded() { [ "$(lf m1 :VACANT)" = T ] && [ "$(lf m2 :VACANT)" = T ]; }
for i in $(seq 1 12); do wait_for 25 recorded && break; mine 1; done
check "a key of the vault records the removal: the ledger is vacant on m1 and m2" recorded
REC=""; for n in m1 m2; do grep -aq "removal recorded on ${L:0:8} at seq" "$(cld_dir "$n")/node.log" && REC="$REC $n"; done
rust_log | grep -q "removal recorded on ${L:0:16}… at seq $SEQ0" && REC="$REC rust1"; PK[rust1]=$RPK
check "one of m1, m2 and the Rust key recorded it:$REC" [ "$(echo $REC | wc -w)" -eq 1 ]
need "$([ "$(echo $REC | wc -w)" -eq 1 ] && echo y)" "one recorder"
check "it took the place of the update op signed twice: sequence $SEQ0 again, another tip" [ "$(lf m1 :SEQ)" = "$SEQ0" -a "$(tip m1)" != "$TIP0" ]
U=$(relay_update "$SEQ0" 120); need "$U" "the QuorumRemoval (type 120) at seq $SEQ0 on the relay"
echo "   QuorumRemoval at seq $SEQ0 cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "the QuorumRemoval on the relay carries the Rust key's cosignature" cosigned_by "$U" "$RPK"
check "and none of m3's or s1's" eq "$(cosigners "$U" | grep -cE "^(${PK[m3]}|${PK[s1]})$")" 0
if [ "${REC# }" = rust1 ]; then
  check "the Rust node recorded it by its own key, on the proof it held" bash -c "$(declare -f rust_log); RDIR='$RDIR'; rust_log | grep -q 'removal recorded on ${L:0:16}… at seq $SEQ0'"
  check "and gathered the signatures of its move and broadcast it" wait_for 90 bash -c "$(declare -f rust_log); RDIR='$RDIR'; rust_log | grep -q 'removal on ${L:0:16}… (seq $SEQ0): its move is signed by 3 keys and broadcast'"
else
  check "the Rust node judged the proof and the move before it cosigned" bash -c "$(declare -f rust_log); RDIR='$RDIR'; rust_log | grep -q 'Cosigning .* at seq $SEQ0 of ${L:0:16}'"
  check "and signed the move's rungs when asked (rotation_sign of a QuorumRemoval)" bash -c "$(declare -f rust_log); RDIR='$RDIR'; rust_log | grep -q 'signed the [0-9]* rungs of the removal on ${L:0:16} (seq $SEQ0)'"
fi
MOVE=$(wait_for 60 spender "$R0" 0 && spender "$R0" 0); need "$MOVE" "the removal's move in the mempool"
echo "   move $MOVE signed by: $(witness_signers "$MOVE" | tr ' ' '\n' | cut -c1-8 | xargs)"
check "the move's witness holds the Rust key's signature (bitcoind accepted it)" bash -c "echo '$(witness_signers "$MOVE")' | grep -q '$RX'"
check "three keys signed it, m3 and s1 not among them" eq "$(witness_signers "$MOVE" | wc -w) $(witness_signers "$MOVE" | tr ' ' '\n' | grep -cE "^(${PK[m3]:2}|${PK[s1]:2})$")" "3 0"
confirm "$MOVE"
check "the move confirms, spending the rotated vault" eq "$(txj "$MOVE" | jq_ "print(t.get('confirmations', 0) >= 1, t['vin'][0]['txid'], t['vin'][0]['vout'])")" "True $R0 0"
check "it pays the next vault, five stakes and the anchor" eq "$(txj "$MOVE" | jq_ "print(len(t['vout']), t['vout'][-1]['scriptPubKey']['type'])")" "7 nulldata"
VAULT3=$(txj "$MOVE" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
check "m1 and m2 name the move's first output as the vault" eq "$(lf m1 :RESERVES-ID) $(lf m2 :RESERVES-ID)" "$VAULT3 $VAULT3"
bumped_removal_checks
check "the Rust node held the proof as grounds for a removal, and forked no dispute" bash -c "$(declare -f rust_log); RDIR='$RDIR'; rust_log | grep -q 'Grounds for a removal on ${L:0:16}' && ! rust_log | grep -q 'Created dispute fork: ${L:0:16}'"
check "the Rust node takes the removal into its replica in place of op's update at sequence $SEQ0" wait_for 60 bash -c "$(declare -f rust_log); RDIR='$RDIR'; rust_log | grep -q '${L:0:16}…\] took the vault.s record at seq $SEQ0'"
check "its replica's tip is sequence $SEQ0, recorded by ${REC# } (a key of the vault), not by op" eq "$(rust_tip)" "$SEQ0 ${PK[${REC# }]}"
# A restart: the replica is read back from its file, the vault's record at its tip
DROPPED=$(rust_log | grep -c "Ledger $L seq $SEQ0: dropping" || true)
stop_rust; sleep 1
check "the Rust node restarts" start_rust
check "and reads its replica back with the removal at its tip" eq "$(rust_tip) $(rust_log | grep -c "Ledger $L seq $SEQ0: dropping" || true)" "$SEQ0 ${PK[${REC# }]} $DROPPED"
finish
