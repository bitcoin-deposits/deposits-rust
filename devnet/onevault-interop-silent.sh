# devnet/onevault-interop-silent.sh — the steps of onevault-interop.sh with SILENT=1, sourced by it
# after the rotation in the place of steps d on: an operator records a rotation, no rung of which
# is ever sent, and goes silent (DEP-23 §4, §5).  The vault that rotation names never comes to be;
# the keys of the vault on chain, the Rust key and two cl keys, record the operator's removal from
# before it, and its move spends the vault on chain.  One of the three records, by the draw of the
# turns; the two others judge the record and sign it, each on its own chain.

INACTIVITY=144
step "d  op records a rotation whose rungs are never sent, and stops"
unmute   # a muted key answers no consent_request
for n in "${CL_KEYS[@]}"; do stage "${PK[$n]}" "${OWN[$n]}" "$(role "$n")" || true; done
mute
for n in $MUTE; do check "$n will neither record nor sign a removal" okp "$(cld_ctl "$n" "(:adversary :set :hold-removals t)")"; done
check "op stages the Rust key again" stage "$RPK" "$RL" "$(role rust1)"
check "op has five staged" eq "$(lf op :STAGED)" 5
BASE=$(lf op :SEQ); TIPB=$(tip op); QSEQ=$((BASE + 1))
# three of the five signatures a rung needs are withheld, so op holds none whole
withhold "${CL_KEYS[@]}"
check "op plans the rotation" okp "$(cld_ctl op "(:rotate-vault :ledger \"$L\")")"
CLD_CTL_TIMEOUT=240 cld_ctl op "(:begin-quorum :ledger \"$L\")" >/dev/null 2>&1
recorded_qb() { [ -n "$(relay_update "$QSEQ" 12)" ]; }
check "its QuorumBegin is final, at sequence $QSEQ" wait_for 60 recorded_qb
need "$(relay_update "$QSEQ" 12)" "the QuorumBegin"
on_it() { [ "$(lf m1 :SEQ) $(lf m2 :SEQ)" = "$QSEQ $QSEQ" ] && rust_follows "$QSEQ"; }
check "m1, m2 and the Rust node hold it at their tip" wait_for 60 on_it
crash_cld op
release "${CL_KEYS[@]}"
check "no rung of it was sent: the vault before it is unspent" eval '! spender "$R0" 0'

step "e  the keys of the vault on chain remove the silent operator"
removed() { [ "$(lf m1 :VACANT) $(lf m2 :VACANT)" = "T T" ]; }
mine $((INACTIVITY - 10)); sleep 5
check "nobody removes it before it has been silent for the period" eval '! removed'
mine 10
for i in $(seq 1 16); do wait_for 25 removed && break; mine 1; done
check "the ledger is vacant on m1 and m2" removed
U=$(relay_update "$QSEQ" 120); need "$U" "the QuorumRemoval (type 120) at seq $QSEQ on the relay"
check "it stands in the place of the rotation, at sequence $QSEQ" eq "$(lf m1 :SEQ) $(tip m1)" "$QSEQ $(tip m2)"
REC=""; for n in m1 m2; do grep -aq "removal recorded on ${L:0:8} at seq" "$(cld_dir "$n")/node.log" && REC="$REC $n"; done
rust_logged "removal recorded on ${L:0:16}… at seq $QSEQ" && REC="$REC rust1"; PK[rust1]=$RPK; REC=$(echo $REC)
check "one of m1, m2 and the Rust key recorded it: $REC" eq "$(echo $REC | wc -w)" 1
echo "   QuorumRemoval at seq $QSEQ cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "it is cosigned by the Rust key, m1 and m2" eq "$(cosigners "$U" | sort | xargs)" "$(printf '%s\n' "$RPK" "${PK[m1]}" "${PK[m2]}" | sort | xargs)"
rust_on_it() { [ "$(rust_tip)" = "$QSEQ ${PK[$REC]}" ]; }
check "the Rust replica's tip is the removal, below the rotation it held" wait_for 60 rust_on_it
MOVE=$(wait_for 120 spender "$R0" 0 && spender "$R0" 0); need "$MOVE" "the removal's move in the mempool"
echo "   move $MOVE signed by: $(witness_signers "$MOVE" | tr ' ' '\n' | cut -c1-8 | xargs)"
check "its move spends the vault on chain, signed by three keys, the Rust key among them" eq "$(witness_signers "$MOVE" | wc -w) $(witness_signers "$MOVE" | tr ' ' '\n' | grep -c "^$RX$")" "3 1"
confirm "$MOVE"
check "it confirms" eq "$(txj "$MOVE" | jq_ "print(t.get('confirmations', 0) >= 1, t['vin'][0]['txid'], t['vin'][0]['vout'])")" "True $R0 0"
check "it pays the next vault, the operator's stake and the anchor" eq "$(txj "$MOVE" | jq_ "print(len(t['vout']), t['vout'][-1]['scriptPubKey']['type'])")" "3 nulldata"

step "f  the succession goes on"
seated() { [ "$(lf m1 :SEQ) $(lf m1 :VACANT)" = "$((QSEQ + 1)) NIL" ] && rust_follows "$((QSEQ + 1))"; }
if [ "$ACT" = 1 ]; then
  for i in $(seq 1 $((2 * DEPTH + 4))); do wait_for 20 seated && break; mine 1; done
  check "the key the first round draws takes the seat, on m1 and on the Rust node" seated
fi
# the rotation is still on the relay: a node that starts again does not go back to it
T1=$(rust_tip); stop_rust; sleep 1
check "the Rust node restarts" start_rust
sleep 20
check "and its replica stays where it was" eq "$(rust_tip)" "$T1"
