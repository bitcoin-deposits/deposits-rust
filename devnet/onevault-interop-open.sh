# devnet/onevault-interop-open.sh — sourced by onevault-interop.sh with OPEN=rust, in the place of
# its steps a to d: the deposits-node OPENS a ledger, and every key of its vault is a cl-deposits
# node (m1 m2 m3 members, s1 s2 standbys).  The Rust node funds the DEP-23 vault of those five from
# the ledger's own wallet and records the first QuorumBegin; the cl keys rebuild the vault from
# the record, find it on their chain and sign.  Then the ledger lives: a credit, a transfer, an
# exit, and a rotation that the vault's keys sign and that pays the exit.
#
#   o  the Rust node opens a ledger, stages the five cl keys in their roles, and is refused a
#      QuorumBegin while they are no shape of DEP-23 (nothing is spent); then it funds the vault
#      and records the first QuorumBegin.  With RESTARTS=1 it is killed once its funding is in
#      the mempool and before its record: restarted, it goes on from the same vault.
#   p  a deposit is credited from an on-chain payment, moved, and an exit requested
#   q  the Rust node rotates the vault: the cl keys sign the record and its rungs, rung 0 confirms
#      and pays the exit
#   r  (EXPIRE=1, the default without a ticker) the quorum that rotation seated runs out with no
#      rotation after it: a cl key records the operator's removal as expired, the others sign, and
#      its move confirms.  The ledger is vacant on every key.
#
#   THEFT=1        in the place of step r, three of the keys take the vault:
#                  devnet/onevault-interop-theft.sh
#   OPEN_SATS      what the ledger's wallet is paid (default 50010000)
#   OPEN_RATIO     the share of the vault that is collateral (default 0.6)

OPEN_SATS=${OPEN_SATS:-50010000}; OPEN_RATIO=${OPEN_RATIO:-0.6}
VKEYS_N=(m1 m2 m3 s1 s2)
orole() { case "$1" in m[123]) echo member;; *) echo standby;; esac; }
for n in "${VKEYS_N[@]}"; do cld_ctl "$n" "(:adversary :set :mute nil :hold-removals nil :withhold-rungs nil)" >/dev/null 2>&1; done
cld_running s2 || { echo "s2 is not running: devnet/onevault.sh up --esplora"; finish; }
PK[s2]=$(cld_pubkey s2); PK[rust1]=$RPK
for n in "${VKEYS_N[@]}"; do OWN[$n]=$(own_ledger "$n"); done
rstage() { local o; o=$(rust_cli quorum add "$L" "$1" "$2" --role "$3" --succession-max-msats 100000000000); case "$o" in *"Quorum member added"*) return 0;; *) echo "      $o" >&2; return 1;; esac; }
# what the Rust node holds of ledger L: its newest update's sequence, and how many it holds
rust_seq() { grep '^{"type":"Update"' "$RDIR/wallet/ledgers/$L.jsonl" 2>/dev/null | tail -1 | jq_ "u=t.get('update', t); print(u.get('sequence_number'))"; }
# begin ARGS...: `quorum begin` on L; what it printed is in $QB
begin() { QB=$(rust_cli quorum begin "$L" "$@"); }
began() { case "$QB" in *"Quorum activated"*) return 0;; *) echo "      $QB" >&2; return 1;; esac; }
all_keys() { local k=$1 v=$2 n; for n in "${VKEYS_N[@]}"; do [ "$(lf "$n" "$k")" = "$v" ] || return 1; done; }
agree_all() { local t n; t=$(tip m1); [ -n "$t" ] || return 1; for n in "${VKEYS_N[@]}"; do [ "$(tip "$n")" = "$t" ] || return 1; done; }
VK="${PK[m1]}|${PK[m2]}|${PK[m3]}|${PK[s1]}|${PK[s2]}"

step "o  the Rust node opens a ledger and seats five cl keys on the vault it funds"
L=$(rust_cli ledger open | sed -nE 's/.*Ledger ID: ([0-9a-f]{64}).*/\1/p' | head -1)
need "$L" "the Rust node opens a ledger"; echo "   ledger $L   operator rust1 $RPK"
check "it is a new ledger, not the one the Rust node's own seats declare" [ "$L" != "$RL" ]
ADDR=$(rust_cli ledger address "$L" | grep -oE '\b(bcrt1|tb1)[0-9a-z]{20,}\b' | tail -1); need "$ADDR" "the address of the ledger's own wallet"
PAY=$(wcli sendtoaddress "$ADDR" "$(python3 -c "print('%.8f' % ($OPEN_SATS/1e8))")"); mine "$DEPTH"; PV=$(vout_of "$PAY" "$ADDR"); need "$PV" "the payment to the ledger's wallet"
echo "   the ledger's wallet $ADDR holds $OPEN_SATS sats ($PAY:$PV)"
for n in m1 m2 m3 s1; do check "the Rust node stages $n as a $(orole "$n"): the cl key answered its consent_request" rstage "${PK[$n]}" "${OWN[$n]}" "$(orole "$n")"; done
# three members and one standby are no shape of DEP-23 §2
begin --collateral-ratio "$OPEN_RATIO"
check "with four keys staged it is refused a QuorumBegin: 3 + 1 is no shape of DEP-23" bash -c 'case "$1" in *quorum_size_invalid*"3 members and 1 standbys"*) exit 0;; *) echo "      $1" >&2; exit 1;; esac' _ "$QB"
check "and nothing was spent: the wallet's coin is unspent, in no mempool transaction" eval '[ -n "$(bcli gettxout "$PAY" "$PV")" ] && ! spender "$PAY" "$PV"'
check "the Rust node stages s2 as a standby" rstage "${PK[s2]}" "${OWN[s2]}" standby
STAGED=$(rust_seq); echo "   five keys staged at sequence $STAGED"
# The QuorumBegin waits in the daemon for its funding's depth: the command is left to run, and
# the funding is found in the mempool and mined (or, with a ticker, a block takes it).
funded() { VTX=$(spender "$PAY" "$PV") && [ -n "$VTX" ]; }
if [ "$RESTARTS" = 1 ]; then
  # no block comes between the broadcast and the kill: the record is not written yet
  [ "$EVERY" -gt 0 ] && stop_ticker
  ( begin --collateral-ratio "$OPEN_RATIO"; printf '%s' "$QB" >"$RDIR/open-begin-1.out" ) &
  BG=$!
  check "the Rust node funds the vault from the ledger's wallet" wait_for 60 funded
  need "${VTX:-}" "the vault's funding in the mempool"
  check "it kept the vault it funded before it sent the funding" grep -q "\"$L\"" "$RDIR/vault_openings.json"
  crash_rust; wait "$BG" 2>/dev/null
  check "killed between its funding and its QuorumBegin, the ledger has no quorum: its tip is the staging still" eq "$(rust_seq)" "$STAGED"
  check "the Rust node restarts" start_rust
  [ "$EVERY" -gt 0 ] && start_ticker
  ( begin --collateral-ratio "$OPEN_RATIO"; printf '%s' "$QB" >"$RDIR/open-begin.out" ) &
  BG=$!
  sleep 3
  check "asked again it funds nothing more: the same transaction spends the wallet's coin" eq "$(spender "$PAY" "$PV")" "$VTX"
else
  ( begin --collateral-ratio "$OPEN_RATIO"; printf '%s' "$QB" >"$RDIR/open-begin.out" ) &
  BG=$!
  check "the Rust node funds the vault from the ledger's wallet" wait_for 60 funded
  need "${VTX:-}" "the vault's funding in the mempool"
fi
mine "$DEPTH"; wait "$BG" 2>/dev/null; QB=$(cat "$RDIR/open-begin.out" 2>/dev/null)
QSEQ=$((STAGED + 1))
opened() { [ "$(rust_seq)" = "$QSEQ" ]; }
check "the Rust node records the first QuorumBegin at sequence $QSEQ" wait_for "$(blocks "$DEPTH")" opened
case "$QB" in *"Quorum activated"*) echo "   quorum begin answered: $(printf '%s' "$QB" | grep -E 'TXID|New Address|Amount|Quorum Members' | xargs)";;
              *) echo "   quorum begin's command had no answer in its 30 s (the daemon went on): ${QB##*$'\n'}";; esac
U=$(relay_update "$QSEQ" 12); need "$U" "the QuorumBegin (type 12) at seq $QSEQ on the relay"
echo "   QuorumBegin at seq $QSEQ cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "T = 3 or more of the five keys it seats signed it, and nobody else" [ "$(cosigners "$U" | grep -cE "^($VK)$")" -ge 3 -a "$(cosigners "$U" | grep -cvE "^($VK)$")" -eq 0 ]
VAULT=$(lf m1 :RESERVES-ID); need "$VAULT" "the vault's address on m1"
VV=$(vout_of "$VTX" "$VAULT"); need "$VV" "the vault's output in the funding $VTX"
check "the funding spends the ledger wallet's coin and nothing else" eq "$(txj "$VTX" | jq_ "print(len(t['vin']), t['vin'][0]['txid'], t['vin'][0]['vout'])")" "1 $PAY $PV"
check "every cl key folded the record: the quorum is active" wait_for 60 all_keys :QUORUM :ACTIVE
check "with three members" all_keys :MEMBERS 3
check "two standbys" all_keys :STANDBYS 2
check "the Rust key as operator" all_keys :OPERATOR "$RPK"
check "and the vault each rebuilt from the record's keys and ledger_hash" all_keys :RESERVES-ID "$VAULT"
VSATS=$(bcli gettxout "$VTX" "$VV" | jq_ "print(round(t['value']*1e8))")
check "the vault is unspent on chain, at that address" eq "$(bcli gettxout "$VTX" "$VV" | jq_ "print(t['scriptPubKey']['address'])")" "$VAULT"
check "it holds everything the wallet held less a fee: $VSATS sats" [ "$VSATS" -lt "$OPEN_SATS" -a "$VSATS" -gt "$((OPEN_SATS - 5000))" ]
check "the books are the vault's value: reserves and collateral sum to it" eq "$(( $(lf m1 :RESERVES) + $(lf m1 :COLLATERAL) ))" "$((VSATS * 1000))"
check "collateral is the share asked ($OPEN_RATIO)" eq "$(lf m1 :COLLATERAL)" "$(python3 -c "print($VSATS * 1000 * round($OPEN_RATIO * 10000) // 10000)")"
check "the five cl keys agree on the tip" wait_for 30 agree_all
check "the opening is no longer in flight on the Rust node" eval '! grep -q "\"$L\"" "$RDIR/vault_openings.json"'
check "one transaction ever spent the wallet's coin" eq "$(spender "$PAY" "$PV")" "$VTX"

step "p  the ledger in service: a credit from an on-chain payment, a transfer, an exit request"
D1=$(sx "$("$W" "w1-$RUN" "$L" open)" ":DEPOSIT"); D2=$(sx "$("$W" "w2-$RUN" "$L" open)" ":DEPOSIT")
check "two wallets open deposits on the Rust operator's ledger" [ -n "$D1" -a -n "$D2" ]
check "w1 pays 500000 sats to a funding offer of the Rust operator's and is credited at depth $DEPTH" pay_in "w1-$RUN" "$D1" 500000
owes() { [ "$(lf m1 :OBLIGATIONS)" = "$1" ]; }
check "m1 holds the credit: the ledger owes 500000000 msat" wait_for 60 owes 500000000
# DEP-07: the fee a lock declares; the Rust operator asks its schedule's (2 msat + 20 bps)
T=$("$W" "w1-$RUN" "$L" transfer "$D1" "$D2" 200000000 "$(bcli getblockcount)" 400002)
check "w1 moves 200000000 msat to w2, paying the fee of 400002 msat" okp "$("$W" "w1-$RUN" "$L" complete "$(sx "$T" ":TRANSFER")" "$(sx "$T" ":PREIMAGE")")"
EXIT_ADDR=$(wcli getnewaddress)
check "w2 asks to exit 50000 sats on chain" [ -n "$(sx "$("$W" "w2-$RUN" "$L" exit "$D2" 50000000 "$EXIT_ADDR" "$(bcli getblockcount)")" ":EXIT-REQUEST")" ]
SEQP=$(rust_seq); U=$(relay_update "$SEQP"); need "$U" "the update at seq $SEQP on the relay"
MK="${PK[m1]}|${PK[m2]}|${PK[m3]}"
echo "   the update at seq $SEQP cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "an ordinary update is the members' business: a majority of the three cosigned it, no standby" [ "$(cosigners "$U" | grep -cE "^($MK)$")" -ge 2 -a "$(cosigners "$U" | grep -cvE "^($MK)$")" -eq 0 ]
at_seq() { local n; for n in "${VKEYS_N[@]}"; do [ "$(lf "$n" :SEQ)" = "$1" ] || return 1; done; }
check "the five cl keys hold the ledger at sequence $SEQP" wait_for 60 at_seq "$SEQP"
OBL1=$(lf m1 :OBLIGATIONS); RES1=$(lf m1 :RESERVES); COL1=$(lf m1 :COLLATERAL)

step "q  the Rust node rotates the vault it opened: the cl keys sign the record and its rungs"
for n in "${VKEYS_N[@]}"; do check "the Rust node stages $n as a $(orole "$n") again" rstage "${PK[$n]}" "${OWN[$n]}" "$(orole "$n")"; done
STAGED=$((SEQP + 5))
check "the five cl keys hold the ledger at sequence $STAGED" wait_for 90 at_seq "$STAGED"
check "the Rust node logged the first QuorumBegin it committed" rust_logged "Committed the first QuorumBegin of ledger ${L:0:8}"
# EXPIRE=1: the quorum this rotation seats lasts EXPIRY_BLOCKS, for step r
[ "${THEFT:-0}" = 1 ] && EXPIRE=0
EXPIRE=${EXPIRE:-$([ "$EVERY" -gt 0 ] && echo 0 || echo 1)}; EXPIRY_BLOCKS=${EXPIRY_BLOCKS:-30}
if [ "$EXPIRE" = 1 ]; then begin --quorum-expiry-blocks "$EXPIRY_BLOCKS"; else begin; fi
QSEQ=$((STAGED + 1)); H_ROT=$(bcli getblockcount)
check "the Rust node records the rotation" began
R0=$(printf '%s\n' "$QB" | sed -nE 's/^ *TXID: ([0-9a-f]{64}).*/\1/p'); need "$R0" "rung 0 of the rotation: $QB"
U=$(relay_update "$QSEQ" 12); need "$U" "the QuorumBegin (type 12) at seq $QSEQ on the relay"
echo "   QuorumBegin at seq $QSEQ cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "T = 3 keys of the vault signed the record, which seats no new key" [ "$(cosigners "$U" | grep -cE "^($VK)$")" -ge 3 -a "$(cosigners "$U" | grep -cvE "^($VK)$")" -eq 0 ]
check "rung 0 is broadcast, spending the vault the Rust node opened" eq "$(wait_for 60 spender "$VTX" "$VV" && spender "$VTX" "$VV")" "$R0"
echo "   rung 0 $R0 signed by: $(witness_signers "$R0" | tr ' ' '\n' | cut -c1-8 | xargs)"
check "T = 3 keys signed the rungs the Rust node built (bitcoind accepted the vault's script and its control block)" eq "$(witness_signers "$R0" | wc -w)" 3
confirm "$R0"
check "rung 0 confirms, its one input the opened vault" eq "$(txj "$R0" | jq_ "print(t.get('confirmations', 0) >= 1, len(t['vin']), t['vin'][0]['txid'], t['vin'][0]['vout'])")" "True 1 $VTX $VV"
PAID=$(txj "$R0" | jq_ "print(sum(round(o['value']*1e8) for o in t['vout'] if o['scriptPubKey'].get('address')=='$EXIT_ADDR'))")
check "it pays w2's exit: 50000 sats less that output's own cost ($PAID)" [ "$PAID" -gt 49000 -a "$PAID" -le 50000 ]
VAULT2=$(txj "$R0" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
rotated_on() { [ "$(lf "$1" :SEQ) $(lf "$1" :RESERVES-ID) $(lf "$1" :MEMBERS) $(lf "$1" :STANDBYS) $(lf "$1" :OPERATOR)" = "$QSEQ $VAULT2 3 2 $RPK" ]; }
for n in "${VKEYS_N[@]}"; do check "$n took the rotation: rung 0's first output is the vault, the Rust key its operator" wait_for 90 rotated_on "$n"; done
check "what the ledger owes fell by the exit" eq "$(lf m1 :OBLIGATIONS)" "$((OBL1 - 50000000))"
check "reserves fell by the exit and no more (§11.2)" eq "$(lf m1 :RESERVES)" "$((RES1 - 50000000))"
COL2=$(lf m1 :COLLATERAL)
check "collateral paid the move's fee" [ "$COL2" -lt "$COL1" -a "$COL2" -gt "$((COL1 - 10000000))" ]
check "the vault holds reserves and collateral" eq "$(txj "$R0" | jq_ "print(round(t['vout'][0]['value']*1e8)*1000)")" "$(( $(lf m1 :RESERVES) + COL2 ))"
check "w1 is credited 100000 sats more under the rotated vault" pay_in "w1-$RUN" "$D1" 100000
check "m1 holds it: the ledger owes $((OBL1 - 50000000 + 100000000)) msat" wait_for 60 owes "$((OBL1 - 50000000 + 100000000))"
check "the five cl keys agree on the tip" wait_for 60 agree_all

[ "${THEFT:-0}" = 1 ] && source "$HERE/devnet/onevault-interop-theft.sh"
if [ "$EXPIRE" = 1 ]; then
step "r  the quorum runs out with no rotation after it: the vault's keys remove the operator as expired"
EXP=$(lf m1 :EXPIRY); [ -n "$EXP" ] || EXP=$((H_ROT + EXPIRY_BLOCKS))
echo "   quorum_expiry $EXP, height $(bcli getblockcount)"
check "the rotation's quorum expires within $EXPIRY_BLOCKS blocks of it" [ "$EXP" -le "$((H_ROT + EXPIRY_BLOCKS + 1))" -a "$EXP" -gt "$(bcli getblockcount)" ]
SEQ0=$(lf m1 :SEQ)
# the Rust operator is stopped: it rotates nothing, and a removal is the keys' to record
stop_rust
TOGO=$(( EXP - $(bcli getblockcount) )); [ "$TOGO" -gt 0 ] && mine "$TOGO"
vacant_all() { local n; for n in "${VKEYS_N[@]}"; do [ "$(lf "$n" :VACANT)" = T ] || return 1; done; }
for i in $(seq 1 16); do wait_for 25 vacant_all && break; mine 1; done
check "a key of the vault records the removal: the ledger is vacant on all five" vacant_all
REMSEQ=$(lf m1 :SEQ); U=$(relay_update "$REMSEQ" 120); need "$U" "the QuorumRemoval (type 120) at seq $REMSEQ on the relay"
echo "   QuorumRemoval at seq $REMSEQ (after $SEQ0) cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "T = 3 keys of the vault the Rust node's rotation made signed it" [ "$(cosigners "$U" | grep -cE "^($VK)$")" -ge 3 -a "$(cosigners "$U" | grep -cvE "^($VK)$")" -eq 0 ]
MOVE=$(wait_for 90 spender "$R0" 0 && spender "$R0" 0); need "$MOVE" "the removal's move in the mempool"
echo "   move $MOVE signed by: $(witness_signers "$MOVE" | tr ' ' '\n' | cut -c1-8 | xargs)"
check "three keys signed the move, which spends the vault the Rust node's rotation made" eq "$(witness_signers "$MOVE" | wc -w)" 3
confirm "$MOVE"
check "the move confirms" eq "$(txj "$MOVE" | jq_ "print(t.get('confirmations', 0) >= 1, t['vin'][0]['txid'], t['vin'][0]['vout'])")" "True $R0 0"
VAULT3=$(txj "$MOVE" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
check "every key names the move's first output as the vault, and no operator" eval 'all_keys :RESERVES-ID "$VAULT3" && all_keys :OPERATOR NIL'
check "what the ledger owes is what it owed" eq "$(lf m1 :OBLIGATIONS)" "$((OBL1 - 50000000 + 100000000))"
check "the Rust node restarts" start_rust
rust_removed() { [ "$(rust_tip | cut -d' ' -f1)" = "$REMSEQ" ]; }
check "and takes the removal of itself into its replica: its tip is sequence $REMSEQ, a vault key's record" wait_for 120 rust_removed
fi
