# devnet/onevault-interop-theft.sh — sourced by onevault-interop-open.sh with THEFT=1, in the place
# of its step r: T of the vault's keys (m3, s1 and s2, told to) take the vault of the Rust operator's
# ledger with a transaction no record authorises.  The Rust operator and the two honest cl members
# each find it on their own chain and stop.
#
#   t  before the theft the ledger is in service; the theft confirms and is buried three blocks
#   u  the Rust operator records nothing more and its clients are told why; m1 and m2 have stopped
#      too, and prove the theft against each thief; a restart of the Rust node changes nothing

THIEVES=(m3 s1 s2)
REASON="the vault was spent by a transaction no record authorises"
says_why() { case "$1" in *"$REASON"*) return 0;; *) echo "      $1" >&2; return 1;; esac; }
stopped_on() { cld_ctl "$1" "(:vault-watch)" | grep -qE ":STOPPED \(.*\"${L:0:16}\""; }

step "t  three of the five keys take the vault"
SEQT=$(rust_seq)
for n in "${THIEVES[@]}"; do check "$n is told to sign a theft" okp "$(cld_ctl "$n" "(:adversary :set :theft-sign t)")"; done
THEFT=$(CLD_CTL_TIMEOUT=180 cld_ctl m3 "(:vault-spend :ledger \"$L\" :address \"$(wcli getnewaddress)\")"); TTX=$(sx "$THEFT" ":TXID"); need "$TTX" "the theft: $THEFT"
check "the theft spends the vault the rotation made, and bitcoind takes it" eq "$(wait_for 30 spender "$R0" 0 && spender "$R0" 0)" "$TTX"
echo "   the theft $TTX signed by: $(witness_signers "$TTX" | tr ' ' '\n' | cut -c1-8 | xargs)"
confirm "$TTX"
check "it confirms" in_block "$TTX"
mine 3

step "u  the operator and the honest members stop, and say why"
check "the Rust operator finds its vault taken" wait_for 240 rust_logged "VAULT TAKEN: $REASON: $TTX"
for n in m1 m2; do check "$n has stopped cosigning on the ledger" wait_for 120 stopped_on "$n"; done
OFFER=$("$W" "w1-$RUN" "$L" offer 200000 2>&1)
check "the Rust operator gives no funding offer, and says why" says_why "$OFFER"
T1=$("$W" "w1-$RUN" "$L" transfer "$D1" "$D2" 10000000 "$(bcli getblockcount)" 20002 2>&1)
check "it locks no transfer" says_why "$T1"
check "it stages no key for another quorum" bash -c 'case "$1" in *"$2"*) exit 0;; *) echo "      $1" >&2; exit 1;; esac' _ "$(rust_cli quorum add "$L" "${PK[m1]}" "${OWN[m1]}" --role member)" "$REASON"
check "nothing was recorded since the theft: the tip is sequence $SEQT" eq "$(rust_seq) $(lf m1 :SEQ) $(lf m2 :SEQ)" "$SEQT $SEQT $SEQT"
# A proof names the thief's own ledger; nothing is removed here, since a vault that is gone moves no more.
proved() { [ "$(grep -ac "signed it; unanchored proof against its ledger" "$(cld_dir "$1")/node.log")" = 3 ]; }
for n in m1 m2; do check "$n published a proof of the theft against each of the three" wait_for 180 proved "$n"; done
check "the Rust node heard them" eval '[ "$(rust_log | grep -c "Received fraud proof: type=UnauthorizedVaultSpend")" -ge 3 ]'
crash_rust
check "the Rust node, killed, restarts" start_rust
OFFER=$("$W" "w1-$RUN" "$L" offer 200000 2>&1)
check "and knows its vault was taken: no offer" says_why "$OFFER"
check "the tip is sequence $SEQT still" eq "$(rust_seq)" "$SEQT"
for n in "${THIEVES[@]}"; do cld_ctl "$n" "(:adversary :set :theft-sign nil)" >/dev/null; done
