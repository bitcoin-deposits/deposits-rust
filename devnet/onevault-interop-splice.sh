# devnet/onevault-interop-splice.sh — sourced by onevault-interop.sh with ACT=1, after the acting
# steps (or alone, with ONLY=splice): a second ledger, on which every splice-in DEP-20 §4 and DEP-23
# §6 know crosses between the two implementations.  Each side verifies the other's witness for the
# input it adds: a cl key signs a BIP-86 key-path output, the Rust key a P2WPKH output, and the
# request to cosign the record carries the witnesses (splice_witnesses).
#
#   j  s2, a cl node, operates the ledger: m1, m3 and the Rust key are members, m2 and s1 standbys.
#      Only m1 and m3 name a succession_max, so only they can be drawn.
#   k  s2 rotates the vault with a splice-in at its own key, and the Rust key cosigns the
#      QuorumBegin (m2 and s1 are muted for it: three keys are left, the Rust key one).  With
#      RESTARTS=1 s2 is killed between its QuorumBegin and the broadcast of rung 0.
#   l  s2 signs two updates at one sequence and is removed; the stake is split, and the ledger is
#      vacant with no collateral.
#   m  the key drawn (m1 or m3) takes the seat, stages a key and signs twice.  Its removal has no
#      stake to pay a fee from: it is recorded once a key is named an outpoint of its own.  The
#      Rust key is named one and records; the cl keys verify its P2WPKH witness and cosign.
#   n  the other candidate is drawn, takes the seat and signs twice.  m2 is named an outpoint
#      (and with RESTARTS=1 is killed and restarted before it records); the Rust key verifies its
#      BIP-86 witness and cosigns.

L1=${L:-}
SPLICE_SATS=${SPLICE_SATS:-1000}   # a removal's splice-in: more than its fee, less than two
for n in m1 m2 m3 s1; do cld_ctl "$n" "(:adversary :set :mute nil :hold-removals nil :withhold-rungs nil)" >/dev/null 2>&1; done
cld_running s2 || { echo "s2 is not running: devnet/onevault.sh up --esplora"; finish; }
PK[s2]=$(cld_pubkey s2); PK[rust1]=$RPK
for n in m1 m2 m3 s1; do [ -n "${OWN[$n]:-}" ] || OWN[$n]=$(own_ledger "$n"); done
addr_of() { sx "$(cld_ctl "$1" "(:address)")" ":ADDRESS"; }   # a cl node's own key: P2TR, key path (BIP-86)
RADDR=$(bcli deriveaddresses "$(bcli getdescriptorinfo "wpkh($RPK)" | jq_ "print(t['descriptor'])")" | jq_ "print(t[0])"); need "$RADDR" "the Rust key's own address"
stage2() { okp "$(CLD_CTL_TIMEOUT=120 cld_ctl "$1" "(:add-member :ledger \"$L\" :member \"$2\" :member-ledger \"$3\" :role $4${5:+ :succession-max-msat $5})")"; }
vin_of() { txj "$1" | jq_ "print(len(t['vin']), ' '.join('%s:%d' % (i['txid'], i['vout']) for i in t['vin']))"; }
wit1() { txj "$1" | jq_ "w=t['vin'][1]['txinwitness']; print(len(w), ' '.join(str(len(x)//2) for x in w))"; }   # input 1's witness: items, and their sizes
node_logged() { grep -aq "$2" "$(cld_dir "$1")/node.log"; }
# by_blocks N COND...: COND comes true within N blocks, each given its time (mined here when no ticker mines)
by_blocks() { local n=$1 i; shift; for i in $(seq 1 "$n"); do wait_for 25 "$@" && return 0; mine 1; done; wait_for 25 "$@"; }
vacant_on() { local n; for n in "$@"; do [ "$(lf "$n" :VACANT)" = T ] || return 1; done; }

step "j  a second ledger: s2 operates it, the Rust key a member; only m1 and m3 can be drawn to succeed it"
L=$(sx "$(cld_ctl s2 "(:open-ledger :reserves-id \"genesis:splice:$RUN\" :reserves-msat 20000000000 :collateral-msat 30000000000)")" ":LEDGER")
need "$L" "s2 opens the ledger"; echo "   ledger $L   operator s2 ${PK[s2]}"
seat_all() {   # the five seats: m1 m3 rust1 members, m2 s1 standbys
  stage2 s2 "${PK[m1]}" "${OWN[m1]}" 0 100000000000 && stage2 s2 "${PK[m3]}" "${OWN[m3]}" 0 100000000000 \
    && stage2 s2 "$RPK" "$RL" 0 && stage2 s2 "${PK[m2]}" "${OWN[m2]}" 1 && stage2 s2 "${PK[s1]}" "${OWN[s1]}" 1; }
check "s2 stages m1, m3 and the Rust key as members, m2 and s1 as standbys" seat_all
PREP=$(cld_ctl s2 "(:prepare-quorum :ledger \"$L\")"); VAULT=$(sx "$PREP" ":ADDRESS"); need "$VAULT" "the vault's address: $PREP"
FTX=$(wcli sendtoaddress "$VAULT" 0.5)
# the outpoints the steps below splice in, each at its owner's own key, confirmed with the vault
S2ADDR=$(addr_of s2); M2ADDR=$(addr_of m2); need "$S2ADDR" "s2's address"; need "$M2ADDR" "m2's address"
KTX=$(wcli sendtoaddress "$S2ADDR" 0.01); RTX=$(wcli sendtoaddress "$RADDR" "$(python3 -c "print('%.8f' % ($SPLICE_SATS/1e8))")"); MTX=$(wcli sendtoaddress "$M2ADDR" "$(python3 -c "print('%.8f' % ($SPLICE_SATS/1e8))")")
mine "$(( DEPTH > 3 ? DEPTH : 3 ))"
FV=$(vout_of "$FTX" "$VAULT"); need "$FV" "the funding output"
KV=$(vout_of "$KTX" "$S2ADDR"); RV=$(vout_of "$RTX" "$RADDR"); MV=$(vout_of "$MTX" "$M2ADDR"); need "$KV$RV$MV" "the splice-in outputs"
echo "   vault $VAULT funded by $FTX:$FV"
echo "   splice-ins: s2 $KTX:$KV (P2TR $S2ADDR)   rust1 $RTX:$RV (P2WPKH $RADDR)   m2 $MTX:$MV (P2TR $M2ADDR)"
for n in m2 s1; do check "$n is muted (every record and move then needs the Rust key)" okp "$(cld_ctl "$n" "(:adversary :set :mute t)")"; done
QB=$(CLD_CTL_TIMEOUT=180 cld_ctl s2 "(:begin-quorum :ledger \"$L\" :txid \"$FTX\" :vout $FV :sats 20000000 :collateral-sats 30000000)")
check "s2 records the first QuorumBegin" okp "$QB"
begun2() { [ "$(lf m1 :QUORUM) $(lf m1 :MEMBERS) $(lf m1 :STANDBYS) $(lf m1 :OPERATOR)" = ":ACTIVE 3 2 ${PK[s2]}" ]; }
check "on m1 the quorum is active with 3 members and 2 standbys, s2 its operator" wait_for 60 begun2

step "k  s2 rotates the vault with a splice-in at its own key: the Rust key verifies s2's witness and cosigns"
for n in m2 s1; do cld_ctl "$n" "(:adversary :set :mute nil)" >/dev/null; done   # a muted key answers no consent_request
check "s2 stages the same five again" seat_all
for n in m2 s1; do cld_ctl "$n" "(:adversary :set :mute t)" >/dev/null; done
COL0=$(lf m1 :COLLATERAL)
check "s2 plans the rotation with its outpoint as a second input" okp "$(cld_ctl s2 "(:rotate-vault :ledger \"$L\" :splice \"$KTX:$KV\")")"
[ "$RESTARTS" = 1 ] && { pace slow; withhold m1 m3; }    # the rungs then have the Rust key's signature alone
QB=$(CLD_CTL_TIMEOUT=240 cld_ctl s2 "(:begin-quorum :ledger \"$L\")"); QSEQ=$(sx "$QB" ":SEQ")
check "s2 records its QuorumBegin" [ -n "$QSEQ" ]; need "$QSEQ" "the rotating QuorumBegin: $QB"
U=$(relay_update "$QSEQ" 12); need "$U" "the QuorumBegin (type 12) at seq $QSEQ on the relay"
echo "   QuorumBegin at seq $QSEQ cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "the rotating QuorumBegin with a splice-in is cosigned by m1, m3 and the Rust key" eq "$(cosigners "$U" | sort | xargs)" "$(printf '%s\n' "$RPK" "${PK[m1]}" "${PK[m3]}" | sort | xargs)"
check "the Rust node judged the record, splice-in and all, before it cosigned" rust_logged "\[cosign\] QuorumBegin at seq $QSEQ of ${L:0:16}: its vault is the declared quorum's on our chain"
if [ "$RESTARTS" = 1 ]; then
  # (c) the cl operator dies between its QuorumBegin and the broadcast of rung 0
  check "the rungs wait for signatures: s2 answered with no rung 0" eq "$(sx "$QB" ":TXID")" NIL
  check "nothing spends the vault yet" eval '! spender "$FTX" "$FV"'
  crash_cld s2; release m1 m3
  check "s2, killed between its QuorumBegin and rung 0, restarts" start_cld s2
fi
K0=$(wait_for 240 spender "$FTX" "$FV" && spender "$FTX" "$FV"); need "$K0" "a rung of s2's rotation, broadcast with no hand"
pace; for n in m2 s1; do cld_ctl "$n" "(:adversary :set :mute nil)" >/dev/null; done
check "the move broadcast is rung 0: the vault holds reserves and collateral" eq "$(txj "$K0" | jq_ "print(round(t['vout'][0]['value']*1e8)*1000)")" "$(( $(lf s2 :RESERVES) + $(lf s2 :COLLATERAL) ))"
echo "   rung 0 $K0 signed by: $(witness_signers "$K0" | tr ' ' '\n' | cut -c1-8 | xargs)"
check "its inputs are the vault and s2's outpoint" eq "$(vin_of "$K0")" "2 $FTX:$FV $KTX:$KV"
check "input 1 is spent by the key path: one signature" eq "$(wit1 "$K0")" "1 64"
check "the Rust key signed the rungs" bash -c "echo '$(witness_signers "$K0")' | grep -q '$RX'"
confirm "$K0"
check "rung 0 confirms" in_block "$K0"
VAULTK=$(txj "$K0" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
rotated2() { [ "$(lf "$1" :SEQ) $(lf "$1" :RESERVES-ID)" = "$QSEQ $VAULTK" ]; }
for n in m1 m3; do check "$n names rung 0's first output as the vault" wait_for 90 rotated2 "$n"; done
check "the splice-in went to collateral, less the move's fee" [ "$(lf m1 :COLLATERAL)" -gt "$((COL0 + 990000000))" ]
check "the vault holds reserves and collateral on m1's books too" eq "$(txj "$K0" | jq_ "print(round(t['vout'][0]['value']*1e8)*1000)")" "$(( $(lf m1 :RESERVES) + $(lf m1 :COLLATERAL) ))"

step "l  s2 signs twice and is removed: the ledger is vacant, and its vault holds only what is owed"
D3=$(sx "$("$W" "w3-$RUN" "$L" open)" ":DEPOSIT"); check "a wallet opens a deposit" [ -n "$D3" ]
check "it pays 100000 sats to a funding offer's address and is credited" pay_in "w3-$RUN" "$D3" 100000
SEQ0=$(lf s2 :SEQ)
check "the Rust node holds that credit (sequence $SEQ0)" wait_for 60 rust_follows "$SEQ0"
check "s2 publishes a conflicting update at its tip sequence" okp "$(cld_ctl s2 "(:equivocate :ledger \"$L\")")"
check "the ledger is vacant on m1, m2, m3 and s1" by_blocks 12 vacant_on m1 m2 m3 s1
U=$(relay_update "$SEQ0" 120); need "$U" "the QuorumRemoval (type 120) at seq $SEQ0 on the relay"
echo "   QuorumRemoval at seq $SEQ0 cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
MOVE=$(wait_for 240 spender "$K0" 0 && spender "$K0" 0); need "$MOVE" "the removal's move"
check "the move has one input: the stake pays its fee" eq "$(vin_of "$MOVE")" "1 $K0:0"
confirm "$MOVE"
check "the move confirms" in_block "$MOVE"
check "the books hold no collateral: nothing is left to pay a fee" eq "$(lf m1 :COLLATERAL)" 0

# seated WHO SEATSEQ: the key drawn among m1 and m3 records its OperatorSeat at SEATSEQ
drawn_at() { local n; WHO=""; [ -n "$(relay_update "$1" 121)" ] || return 1
             for n in m1 m3; do [ "$(lf m2 :OPERATOR)" = "${PK[$n]}" ] && WHO=$n; done; [ -n "$WHO" ]; }
# twice WHO: the seated key stages n1 (an update of its own at its tip) and signs a second update there
twice() {
  [ -n "${OWN[n1]:-}" ] || { PK[n1]=$(cld_pubkey n1); OWN[n1]=$(own_ledger n1); }
  stage2 "$1" "${PK[n1]}" "${OWN[n1]}" 0 || return 1
  okp "$(cld_ctl "$1" "(:equivocate :ledger \"$L\")")"; }
# removal_at SEQ: a QuorumRemoval is on the relay at SEQ
removal_at() { [ -n "$(relay_update "$1" 120)" ]; }
rust_removed() { rust_logged "removal recorded on ${L:0:16}… at seq $1"; }

step "m  the drawn key takes the seat and signs twice: its removal takes a splice-in, which the Rust key brings"
SEAT=$((SEQ0 + 1))
check "final_depth blocks past the move, a candidate is drawn and takes the seat (sequence $SEAT)" by_blocks "$((2 * DEPTH + 4))" drawn_at "$SEAT"
need "$WHO" "the seated key"; W1=$WHO; echo "   round 1 draws $W1"
check "the Rust node took the seat into its replica" wait_for 60 rust_follows "$SEAT"
check "$W1, seated, stages a key and then signs a second update at that sequence" twice "$W1"
BAD=$((SEAT + 1))
# nobody was named an outpoint: the key whose turn it is says so, and records nothing
no_outpoint() { rust_logged "removal on ${L:0:16}… not recorded: .*it needs a splice-in, and we were named no outpoint" \
                || node_logged m2 "removal on ${L:0:8} not recorded: .*it needs a splice-in, and we were named no outpoint" \
                || node_logged s1 "removal on ${L:0:8} not recorded: .*it needs a splice-in, and we were named no outpoint"; }
check "the vault cannot pay the removal's fee, and a key whose turn came recorded nothing for want of a splice-in" by_blocks 12 no_outpoint
check "no removal is recorded" eval '! removal_at "$BAD"'
NAMED=$(rust_cli quorum removal-splice "$L" --splice "$RTX:$RV")
check "the Rust key is named an outpoint of its own ($SPLICE_SATS sats, P2WPKH)" bash -c 'case "$1" in *"Splice-in named for a removal"*) exit 0;; *) echo "      $1" >&2; exit 1;; esac' _ "$NAMED"
if [ "$RESTARTS" = 1 ]; then
  crash_rust
  check "the Rust node, killed with its outpoint named and the removal not yet recorded, restarts" start_rust
fi
check "the Rust key records the removal of $W1 (sequence $BAD)" by_blocks 14 rust_removed "$BAD"
U=$(relay_update "$BAD" 120); need "$U" "the QuorumRemoval (type 120) at seq $BAD on the relay"
echo "   QuorumRemoval at seq $BAD cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "the Rust node says it took the splice-in named for it" rust_logged "removal on ${L:0:16}… takes the splice-in of $SPLICE_SATS sats named for it"
check "the vault's keys signed the record to its threshold: the Rust key and at least two cl keys, which verified its witness; $W1 not" [ "$(cosigners "$U" | wc -l)" -ge 3 -a "$(cosigners "$U" | grep -c "^$RPK$")" = 1 -a "$(cosigners "$U" | grep -c "^${PK[$W1]}$")" = 0 ]
MOVE2=$(wait_for 240 spender "$MOVE" 0 && spender "$MOVE" 0); need "$MOVE2" "the removal's move"
echo "   move $MOVE2 signed by: $(witness_signers "$MOVE2" | tr ' ' '\n' | cut -c1-8 | xargs)"
check "its inputs are the vault and the Rust key's outpoint" eq "$(vin_of "$MOVE2")" "2 $MOVE:0 $RTX:$RV"
check "input 1 is a P2WPKH spend: a signature and the Rust key" eq "$(txj "$MOVE2" | jq_ "w=t['vin'][1]['txinwitness']; print(len(w), w[1])")" "2 $RPK"
confirm "$MOVE2"
check "the move confirms" in_block "$MOVE2"
FEE2=$(( $(txj "$MOVE" | jq_ "print(round(t['vout'][0]['value']*1e8))") + SPLICE_SATS - $(txj "$MOVE2" | jq_ "print(sum(round(o['value']*1e8) for o in t['vout']))") ))
echo "   the move's fee: $FEE2 sats (the splice-in brought $SPLICE_SATS)"
check "the splice-in paid the fee, and less than a second fee was left over" [ "$FEE2" -gt 0 -a "$FEE2" -le "$SPLICE_SATS" -a "$((SPLICE_SATS - FEE2))" -lt "$FEE2" ]
gone_from_vault() { [ "$(lf m2 :SEQ) $(lf m2 :VACANT) $(lf m2 :OPERATOR)" = "$BAD T NIL" ] && [ "$(( $(lf m2 :MEMBERS) + $(lf m2 :STANDBYS) ))" = 4 ]; }
check "m2 took the removal: the ledger is vacant again, and four keys hold its vault" wait_for 90 gone_from_vault
check "the Rust replica's tip is its own removal" wait_for 60 eval '[ "$(rust_tip)" = "$BAD $RPK" ]'

step "n  the other candidate takes the seat and signs twice: m2 brings the splice-in, and the Rust key verifies its witness"
SEAT=$((BAD + 1))
check "the next round draws the candidate left and it takes the seat (sequence $SEAT)" by_blocks "$((2 * DEPTH + 4))" drawn_at "$SEAT"
need "$WHO" "the seated key"; W2=$WHO; echo "   the next round draws $W2"
check "it is not the key just removed" [ "$W2" != "$W1" ]
check "the Rust node took the seat into its replica" wait_for 60 rust_follows "$SEAT"
check "$W2, seated, stages a key and then signs a second update at that sequence" twice "$W2"
BAD=$((SEAT + 1))
withhold "$W2"   # the key being removed signs no move: m2, s1 and the Rust key are the three the move needs
check "m2 is named an outpoint of its own ($SPLICE_SATS sats, P2TR)" okp "$(cld_ctl m2 "(:removal-splice :ledger \"$L\" :splice \"$MTX:$MV\")")"
if [ "$RESTARTS" = 1 ]; then
  crash_cld m2
  check "m2, killed with its outpoint named and the removal not yet recorded, restarts" start_cld m2
fi
m2_removed() { node_logged m2 "removal recorded on ${L:0:8} at seq $BAD"; }
check "m2 records the removal of $W2 (sequence $BAD)" by_blocks 14 m2_removed
U=$(relay_update "$BAD" 120); need "$U" "the QuorumRemoval (type 120) at seq $BAD on the relay"
echo "   QuorumRemoval at seq $BAD cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "the three keys left signed the record: m2, s1 and the Rust key, which verified m2's witness" eq "$(cosigners "$U" | sort | xargs)" "$(printf '%s\n' "$RPK" "${PK[m2]}" "${PK[s1]}" | sort | xargs)"
check "the Rust node judged the proof, the move and the splice-in's witnesses before it cosigned" rust_logged "Cosigning .* at seq $BAD of ${L:0:16}"
MOVE3=$(wait_for 240 spender "$MOVE2" 0 && spender "$MOVE2" 0); need "$MOVE3" "the removal's move"
echo "   move $MOVE3 signed by: $(witness_signers "$MOVE3" | tr ' ' '\n' | cut -c1-8 | xargs)"
check "its inputs are the vault and m2's outpoint" eq "$(vin_of "$MOVE3")" "2 $MOVE2:0 $MTX:$MV"
check "input 1 is spent by the key path: one signature" eq "$(wit1 "$MOVE3")" "1 64"
check "the Rust key signed the move's rungs: it verified m2's witness for them too" bash -c "echo '$(witness_signers "$MOVE3")' | grep -q '$RX'"
confirm "$MOVE3"
check "the move confirms" in_block "$MOVE3"
three_left() { [ "$(lf s1 :SEQ) $(lf s1 :VACANT)" = "$BAD T" ] && [ "$(( $(lf s1 :MEMBERS) + $(lf s1 :STANDBYS) ))" = 3 ]; }
check "s1 took the removal: three keys hold the vault" wait_for 90 three_left
check "the Rust replica's tip is m2's removal" wait_for 60 eval '[ "$(rust_tip)" = "$BAD ${PK[m2]}" ]'
check "the vault holds what the ledger owes and what the splice-ins left" eq "$(txj "$MOVE3" | jq_ "print(round(t['vout'][0]['value']*1e8)*1000)")" "$(lf s1 :RESERVES)"
