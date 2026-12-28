# devnet/onevault-interop-act.sh — the steps of onevault-interop.sh with ACT=1, sourced by it after
# the rotation: the Rust key, a member of the vault, acts on its own (DEP-23 §5, §8).  It records
# the removal of the operator that signed twice when the first turn is its own (the ledger is
# credited until it is; should the draw never give it, the cl key drawn records and the Rust key
# signs), the cl keys m1 and m2 cosign it and sign its move;
# then the succession's rounds are read off the chain until the Rust key is drawn and takes the
# seat, m1 and m2 cosigning.  A cl key drawn first takes the seat (the Rust key cosigns), stages
# nothing and is passed over SUCCESSION blocks later.  Seated, the Rust key stages a quorum of
# 3 + 2 without its own key (the cl keys consent and cosign), names the outpoint that brings its
# collateral, rotates the vault once the new key's notice has run (§8.5), and then serves the
# ledger: a credit and a transfer, the cl members cosigning.  Last a wallet asks to leave: the
# Rust key stages the vault's own keys again and rotates, and the rotation it built, signed by cl
# keys alone, pays the exit on chain (DEP-20 §3, DEP-23 §4, §11.2).
#
# With RESTARTS=1 (the default) nodes are killed (SIGKILL) and started again on the way, and the
# flow must go on with no hand: the removal's recorder between its record and the move's broadcast,
# with m1, which cosigned the record and had signed no rung (step d); the Rust node with its
# staging half done (step f), during the notice with its splice-in named, and between its first
# rotation's QuorumBegin and the broadcast of rung 0 (step g).  A cl key told to sign no move of
# this vault (:withhold-rungs; onevault-interop.sh's withhold and release) holds a move back for
# as long as the kill needs.

SUCCESSION=144
# One recorder at a time, in the order of SHA256(base || key) over the vault's five keys, two
# blocks a place, where base is the update a removal extends: here the one before op's tip.
# turn_order SEQ prints the keys in that order, read off the Rust replica once its tip is SEQ.
turn_order() { grep '^{"type":"Update"' "$RDIR/wallet/ledgers/$L.jsonl" | tail -1 | jq_ "
import hashlib
u=t.get('update', t); base=bytes(u['previous_hash'])
if u['sequence_number']!=$1: sys.exit(1)
keys={'rust1':'$RPK','m1':'${PK[m1]}','m2':'${PK[m2]}','m3':'${PK[m3]}','s1':'${PK[s1]}'}
print(' '.join(sorted(keys, key=lambda n: hashlib.sha256(base+bytes.fromhex(keys[n])).digest())))"; }
# the key whose turn comes first among those that record (the held keys record nothing)
first_recorder() { local n; for n in $(turn_order "$1"); do case " $MUTE " in *" $n "*) ;; *) echo "$n"; return 0;; esac; done; return 1; }
rust_first() { [ "$(first_recorder "$1")" = rust1 ]; }

step "d  the operator equivocates: the key whose turn is first records its removal, the others sign"
for n in $MUTE; do check "$n will neither record nor sign a removal" okp "$(cld_ctl "$n" "(:adversary :set :hold-removals t)")"; done
# The order is a draw on the update a removal extends, and every credit draws again: w1 is
# credited until the Rust key's turn comes before m1's and m2's (one draw in three does), for at
# most TRIES draws.  Whatever was drawn, the key whose turn is first must record, and no other.
TRIES=${STEER_TRIES:-20}; EXPECT=""
for i in $(seq 1 "$TRIES"); do
  pay_in "w1-$RUN" "$D1" 100000 >/dev/null 2>&1; SEQ0=$(lf op :SEQ)
  wait_for 60 rust_follows "$SEQ0" && wait_for 10 turn_order "$SEQ0" || continue
  EXPECT=$(first_recorder "$SEQ0"); [ "$EXPECT" = rust1 ] && break
done
check "the Rust node holds op's tip (sequence $SEQ0), and the turn order on the update before it is read" turn_order "$SEQ0"
EXPECT=$(first_recorder "$SEQ0"); need "$EXPECT" "the key whose turn to record is first"
echo "   the order of turns on the update before sequence $SEQ0: $(turn_order "$SEQ0" | xargs)   ($i credits; first to record: $EXPECT)"
TIP0=$(tip m1); PK[rust1]=$RPK
# m1 and m2 cosign the removal and sign none of its rungs: its move waits, whoever records it
[ "$RESTARTS" = 1 ] && { pace slow; withhold m1 m2; check "m1 and m2 are told to sign no move of this vault (they still cosign its records)" eval 'withholds m1 && withholds m2'; }
check "op publishes a conflicting update at its tip sequence" okp "$(cld_ctl op "(:equivocate :ledger \"$L\")")"
# a block at a time, each given its time, until the removal is recorded: a key waits two blocks
# for each place before its own, and the keys before $EXPECT are held
recorded() { [ "$(lf m1 :VACANT)" = T ] && [ "$(lf m2 :VACANT)" = T ]; }
for i in $(seq 1 12); do wait_for 25 recorded && break; mine 1; done
check "the ledger is vacant on m1 and m2" recorded
rust_recorded() { rust_logged "removal recorded on ${L:0:16}… at seq $SEQ0"; }
REC=""; rust_recorded && REC="rust1"
for n in "${CL_KEYS[@]}"; do grep -aq "removal recorded on ${L:0:8} at seq" "$(cld_dir "$n")/node.log" && REC="$REC $n"; done
REC=$(echo $REC)
check "the key whose turn came first ($EXPECT) recorded the removal, and no other key did (recorded by: ${REC:-none})" eq "$REC" "$EXPECT"
need "$([ "$(echo $REC | wc -w)" -eq 1 ] && echo y)" "one recorder"
check "it took the place of the update op signed twice: sequence $SEQ0 again, another tip" [ "$(lf m1 :SEQ)" = "$SEQ0" -a "$(tip m1)" != "$TIP0" ]
U=$(relay_update "$SEQ0" 120); need "$U" "the QuorumRemoval (type 120) at seq $SEQ0 on the relay"
echo "   QuorumRemoval at seq $SEQ0 cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "the QuorumRemoval on the relay is cosigned by the Rust key, m1 and m2" eq "$(cosigners "$U" | sort | xargs)" "$(printf '%s\n' "$RPK" "${PK[m1]}" "${PK[m2]}" | sort | xargs)"
rust_at_removal() { [ "$(rust_tip)" = "$SEQ0 ${PK[$REC]}" ]; }
check "the Rust replica's tip is sequence $SEQ0, recorded by $REC" wait_for 60 rust_at_removal
if [ "$RESTARTS" = 1 ]; then
  if [ "$REC" = rust1 ]; then
    check "the Rust node's record is made and its move waits for signatures" wait_for 60 rust_logged "removal on ${L:0:16}… recorded at seq $SEQ0; its move awaits signatures"
  else
    check "$REC's record is made and its move waits for signatures" wait_for 60 grep -aq "removal on ${L:0:8} recorded at seq $SEQ0; its move awaits signatures" "$(cld_dir "$REC")/node.log"
  fi
  check "nothing spends the vault yet" eval '! spender "$R0" 0'
  # (a) the recorder dies between its record and the move's broadcast
  if [ "$REC" = rust1 ]; then crash_rust; else crash_cld "$REC"; fi
  # (b) a cl key that cosigned the record and has signed no rung dies too
  OTHER=m1; [ "$REC" = m1 ] && OTHER=m2
  crash_cld "$OTHER"
  check "$OTHER, which cosigned the record and signed no rung, restarts" start_cld "$OTHER"
  check "$OTHER holds the removal at its tip, and what it was told to withhold died with the process" eval '[ "$(lf "$OTHER" :SEQ) $(lf "$OTHER" :VACANT)" = "$SEQ0 T" ] && ! withholds "$OTHER"'
  release m1 m2
  if [ "$REC" = rust1 ]; then check "the Rust node, killed between its record and its move, restarts" start_rust
  else check "$REC, killed between its record and its move, restarts" start_cld "$REC"; fi
fi
MOVE=$(wait_for 240 spender "$R0" 0 && spender "$R0" 0); need "$MOVE" "the removal's move in the mempool"
pace
echo "   move $MOVE signed by: $(witness_signers "$MOVE" | tr ' ' '\n' | cut -c1-8 | xargs)"
if [ "$REC" = rust1 ]; then
  check "the Rust node recorded it on the proof it held, in its turn" rust_logged "Grounds for a removal on ${L:0:16}"
  check "the Rust node gathered the move's signatures and broadcast it" wait_for 60 rust_logged "removal on ${L:0:16}… (seq $SEQ0): its move is signed by 3 keys and broadcast"
else
  # the draw gave a cl key the first turn: the Rust key, whose signature the record and the move
  # need, judges and signs both, and records nothing itself
  check "the Rust node judged the proof and the move before it cosigned $REC's record" rust_logged "Cosigning .* at seq $SEQ0 of ${L:0:16}"
  check "the Rust node signed the move's rungs when $REC asked" wait_for 30 rust_logged "signed the [0-9]* rungs of the removal on ${L:0:16} (seq $SEQ0)"
  check "the Rust node took $REC's record into its replica in place of op's update" wait_for 60 rust_logged "${L:0:16}…\] took the vault.s record at seq $SEQ0"
fi
check "three keys signed it, the Rust key among them, m3 and s1 not" eq "$(witness_signers "$MOVE" | wc -w) $(witness_signers "$MOVE" | tr ' ' '\n' | grep -c "^$RX$") $(witness_signers "$MOVE" | tr ' ' '\n' | grep -cE "^(${PK[m3]:2}|${PK[s1]:2})$")" "3 1 0"
confirm "$MOVE"
check "the move confirms, spending the rotated vault" eq "$(txj "$MOVE" | jq_ "print(t.get('confirmations', 0) >= 1, t['vin'][0]['txid'], t['vin'][0]['vout'])")" "True $R0 0"
check "it pays the next vault, five stakes and the anchor" eq "$(txj "$MOVE" | jq_ "print(len(t['vout']), t['vout'][-1]['scriptPubKey']['type'])")" "7 nulldata"
VAULT3=$(txj "$MOVE" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
check "m1 and m2 name the move's first output as the vault" eq "$(lf m1 :RESERVES-ID) $(lf m2 :RESERVES-ID)" "$VAULT3 $VAULT3"

step "e  the succession: the key each round's block draws takes the seat, until it is the Rust key"
# D_1 is the move's height + final_depth ($DEPTH on $NET), read when it is final_depth deep.  The
# candidates are the members that named a succession_max: m1, m2 and the Rust key.
SEAT=$((SEQ0 + 1)); ROUND=1; WHO=""
seat_on_relay() { [ -n "$(relay_update "$SEAT" 121)" ]; }
for ROUND in 1 2 3 4; do
  for i in $(seq 1 $((2 * DEPTH + 2))); do wait_for 20 seat_on_relay && break; mine 1; done
  seat_on_relay || break
  U=$(relay_update "$SEAT" 121)
  if rust_logged "we took the seat of ${L:0:16}… in round $ROUND .*at seq $SEAT"; then WHO=rust1; break; fi
  WHO=""; for n in m1 m2; do grep -aq "we took the seat of ${L:0:8} in round $ROUND " "$(cld_dir "$n")/node.log" && WHO=$n; done
  echo "   round $ROUND draws $WHO: OperatorSeat at seq $SEAT cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
  check "round $ROUND: a cl key ($WHO) is drawn and its OperatorSeat carries the Rust key's cosignature" cosigned_by "$U" "$RPK"
  check "round $ROUND: the Rust node took the seat into its replica" wait_for 60 rust_follows "$SEAT"
  # it stages nothing: passed over at D + s
  mine $((SUCCESSION + 1)); SEAT=$((SEAT + 1)); WHO=""
done
check "the Rust key is drawn (round $ROUND) and records its OperatorSeat at sequence $SEAT" eq "$WHO" rust1
need "$([ "$WHO" = rust1 ] && echo y)" "the Rust key's seat"
echo "   round $ROUND: OperatorSeat at seq $SEAT cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "its OperatorSeat on the relay is cosigned by the Rust key, m1 and m2" eq "$(cosigners "$U" | sort | xargs)" "$(printf '%s\n' "$RPK" "${PK[m1]}" "${PK[m2]}" | sort | xargs)"
seated() { [ "$(lf m1 :SEQ) $(lf m2 :SEQ)" = "$SEAT $SEAT" ] && [ "$(lf m1 :VACANT) $(lf m2 :VACANT)" = "NIL NIL" ]; }
check "m1 and m2 took the seat: the ledger is vacant no more" wait_for 60 seated
check "m1 and m2 name the Rust key as the operator" eq "$(lf m1 :OPERATOR) $(lf m2 :OPERATOR)" "$RPK $RPK"
check "the Rust replica's tip is its own seat" eq "$(rust_tip)" "$SEAT $RPK"
# A restart: the replica is read back from its file, the removal and the seat folded by the keys
# that recorded them
stop_rust; sleep 1
check "the Rust node restarts" start_rust
check "and replays its log whole: no update is refused, and its tip is its own seat" eq "$(rust_tip) $(rust_log | grep -c 'failed to replay state change')" "$SEAT $RPK 0"

step "f  the seated Rust key stages a quorum of 3 + 2 without its own key"
# every cl key answers from here: a consent is asked of each, and the rotation needs T + 1 = 4
unmute
PK[n1]=$(cld_pubkey n1); OWN[n1]=$(own_ledger n1); echo "   n1 ${PK[n1]}   (a key new to the vault)"
rstage() { local o; o=$(rust_cli quorum add "$L" "$1" "$2" --role "$3" --succession-max-msats 100000000000); case "$o" in *"Quorum member added"*) return 0;; *) echo "      $o" >&2; return 1;; esac; }
for n in m1 m2; do check "the Rust key stages $n as a member: $n consents and the members cosign" rstage "${PK[$n]}" "${OWN[$n]}" member; done
if [ "$RESTARTS" = 1 ]; then
  # (d) the seated winner dies with its staging half done
  half() { [ "$(lf m1 :SEQ) $(lf m1 :STAGED)" = "$((SEAT + 2)) 2" ]; }
  check "two of the five are staged" wait_for 60 half
  crash_rust
  check "the Rust node, killed with its staging half done, restarts" start_rust
  check "its replica holds the two it staged, at its own tip" eq "$(rust_tip)" "$((SEAT + 2)) $RPK"
fi
check "the Rust key stages n1 as a member: n1 consents and the members cosign" rstage "${PK[n1]}" "${OWN[n1]}" member
check "the Rust key stages m3 as a standby" rstage "${PK[m3]}" "${OWN[m3]}" standby
check "the Rust key stages s1 as a standby: the staging is complete" rstage "${PK[s1]}" "${OWN[s1]}" standby
STAGED=$((SEAT + 5)); U=$(relay_update "$STAGED" 43); need "$U" "the QuorumAddMember (type 43) at seq $STAGED on the relay"
echo "   the completing QuorumAddMember at seq $STAGED cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "the update that completes the staging carries T = 3 signatures of the vault's keys, the Rust key's own among them" eq "$(cosigners "$U" | wc -l) $(cosigners "$U" | grep -c "^$RPK$")" "3 1"
staged_on() { [ "$(lf "$1" :SEQ) $(lf "$1" :STAGED)" = "$STAGED 5" ]; }
for n in m1 m2 n1; do check "$n holds the ledger at sequence $STAGED with five staged" wait_for 90 staged_on "$n"; done

step "g  the first rotation: the Rust key splices in its collateral and rotates the vault away from its own key"
RADDR=$(bcli deriveaddresses "$(bcli getdescriptorinfo "wpkh($RPK)" | jq_ "print(t['descriptor'])")" | jq_ "print(t[0])"); need "$RADDR" "the Rust key's own address"
STX=$(wcli sendtoaddress "$RADDR" 0.05); mine "$DEPTH"; SV=$(vout_of "$STX" "$RADDR"); need "$SV" "the splice-in output"
echo "   splice-in $STX:$SV (5000000 sats at $RADDR), 2000000 of it collateral"
FR=$(rust_cli quorum first-rotation "$L" --splice "$STX:$SV" --collateral-sats 2000000)
check "the splice-in is named; the rotation is not due before the new key's notice has run" bash -c "echo '$FR' | grep -q 'Due now: false'"
sleep 20
check "nor does the Rust node record one yet" eq "$(lf m1 :SEQ)" "$STAGED"
if [ "$RESTARTS" = 1 ]; then
  # the winner dies during the notice, its splice-in named: nobody names it again
  crash_rust
  check "the Rust node, killed during the notice, restarts" start_rust
  # and m1, m2 and m3 will sign none of the rotation's rungs: s1 and the Rust key are two of the three it needs
  withhold m1 m2 m3
fi
# key_notice_blocks is 144 too; with a ticker and a restart ahead, its last blocks come slowly
if [ "$RESTARTS" = 1 ] && [ "$EVERY0" -gt 0 ]; then mine "$((SUCCESSION - 6))"; pace slow; else mine "$SUCCESSION"; fi
QSEQ=$((STAGED + 1))
rotated() { [ -n "$(relay_update "$QSEQ" 12)" ]; }
check "once the notice has run the Rust node records its QuorumBegin (sequence $QSEQ)" wait_for "$(( $(blocks 12) + 240 ))" rotated
U=$(relay_update "$QSEQ" 12); need "$U" "the QuorumBegin (type 12) at seq $QSEQ on the relay"
echo "   QuorumBegin at seq $QSEQ cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
OLD="${PK[m1]}|${PK[m2]}|${PK[m3]}|${PK[s1]}|$RPK"
check "T + 1 = 4 keys of the old vault signed it (it seats a new key), the Rust key's own among them" eq "$(cosigners "$U" | grep -cE "^($OLD)$") $(cosigners "$U" | grep -c "^$RPK$")" "4 1"
check "the Rust node recorded it as its first rotation" wait_for 60 rust_logged "first rotation of ${L:0:16}… recorded at seq $QSEQ"
if [ "$RESTARTS" = 1 ]; then
  # (a) again: the Rust node dies between its first rotation's QuorumBegin and the broadcast of rung 0
  sleep 10
  check "its rungs wait for signatures: nothing spends the vault" eval '! spender "$MOVE" 0'
  crash_rust; release m1 m2 m3
  check "the Rust node, killed between its QuorumBegin and rung 0, restarts" start_rust
fi
R1=$(wait_for 240 spender "$MOVE" 0 && spender "$MOVE" 0); need "$R1" "the rotation's rung 0 in the mempool"
pace
echo "   rung 0 $R1 signed by: $(witness_signers "$R1" | tr ' ' '\n' | cut -c1-8 | xargs)"
check "the Rust node gathered the rungs' signatures and broadcast rung 0" wait_for 60 rust_logged "rotation on ${L:0:16}… (seq $QSEQ): its move is signed by [3-5] keys and broadcast"
check "T = 3 keys of the old vault signed rung 0 (bitcoind accepted it)" eq "$(witness_signers "$R1" | wc -w)" 3
check "its second input is the splice-in, signed by the Rust key" eq "$(txj "$R1" | jq_ "print(len(t['vin']), t['vin'][1]['txid'], t['vin'][1]['vout'], len(t['vin'][1]['txinwitness']))")" "2 $STX $SV 2"
confirm "$R1"
check "rung 0 confirms, spending the vault the removal made" eq "$(txj "$R1" | jq_ "print(t.get('confirmations', 0) >= 1, t['vin'][0]['txid'], t['vin'][0]['vout'])")" "True $MOVE 0"
VAULT4=$(txj "$R1" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
rotated_on() { [ "$(lf "$1" :SEQ) $(lf "$1" :RESERVES-ID) $(lf "$1" :MEMBERS) $(lf "$1" :STANDBYS) $(lf "$1" :OPERATOR)" = "$QSEQ $VAULT4 3 2 $RPK" ]; }
for n in m1 m2 n1; do check "$n took the rotation: rung 0's first output is the vault of 3 members and 2 standbys, the Rust key its operator" wait_for 90 rotated_on "$n"; done
check "the collateral the Rust key brought is on the books, and reserves cover what is owed with room to credit" [ "$(lf m1 :COLLATERAL)" -gt 1900000000 -a "$(lf m1 :RESERVES)" -gt "$(lf m1 :OBLIGATIONS)" ]
check "the vault holds reserves and collateral" eq "$(txj "$R1" | jq_ "print(round(t['vout'][0]['value']*1e8)*1000)")" "$(( $(lf m1 :RESERVES) + $(lf m1 :COLLATERAL) ))"

step "h  the Rust key operates the ledger: a credit and a transfer, the cl members cosigning"
BAL0=$(lf m1 :OBLIGATIONS)
check "w1 pays 100000 sats to a funding offer of the Rust operator's and is credited" pay_in "w1-$RUN" "$D1" 100000
credited() { [ "$(lf m1 :OBLIGATIONS)" = "$((BAL0 + 100000000))" ]; }
check "m1 holds the credit: the ledger owes 100000000 msat more" wait_for 60 credited
# DEP-07: the fee a lock declares is the most the transfer may cost its sender, and the Rust
# operator refuses one below the deposit's schedule (DEP-07's default here, 2 msat + 20 bps)
T0=$("$W" "w1-$RUN" "$L" transfer "$D1" "$D2" 50000000 "$(bcli getblockcount)" 0 --again 7)
check "the Rust operator refuses a transfer that declares no fee" bash -c 'case "$1" in *"Fee mismatch"*) exit 0;; *) echo "      $1" >&2; exit 1;; esac' _ "$T0"
T=$("$W" "w1-$RUN" "$L" transfer "$D1" "$D2" 50000000 "$(bcli getblockcount)" 100002)
check "w1 moves 50000000 msat to w2, paying the fee of 100002 msat" okp "$("$W" "w1-$RUN" "$L" complete "$(sx "$T" ":TRANSFER")" "$(sx "$T" ":PREIMAGE")")"
SEQH=$(lf m1 :SEQ)
check "the ledger moved on under the Rust operator" [ "$SEQH" -gt "$QSEQ" ]
U=$(relay_update "$SEQH"); need "$U" "the update at seq $SEQH on the relay"
NEW="${PK[m1]}|${PK[m2]}|${PK[n1]}"
echo "   the update at seq $SEQH cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
check "its tip is cosigned by a majority of the members the Rust key seated, and by no other key" [ "$(cosigners "$U" | grep -cE "^($NEW)$")" -ge 2 -a "$(cosigners "$U" | grep -cvE "^($NEW)$")" -eq 0 ]
rust_at() { [ "$(rust_tip)" = "$SEQH $RPK" ]; }
check "the Rust replica's tip is its own update at sequence $SEQH" wait_for 30 rust_at
agree() { local t; t=$(tip m1); [ -n "$t" ] && [ "$(tip m2) $(tip n1)" = "$t $t" ]; }
check "m1, m2 and n1 agree on the tip" wait_for 60 agree

step "i  an exit under the Rust operator: w2 asks to leave, and the Rust key's next rotation pays it"
OBL1=$(lf m1 :OBLIGATIONS); RES1=$(lf m1 :RESERVES); COL1=$(lf m1 :COLLATERAL)
EXIT2=$(wcli getnewaddress)
check "w2 asks the Rust operator to exit 30000 sats on chain" [ -n "$(sx "$("$W" "w2-$RUN" "$L" exit "$D2" 30000000 "$EXIT2" "$(bcli getblockcount)")" ":EXIT-REQUEST")" ]
SEQX=$((SEQH + 1)); U=$(relay_update "$SEQX" 100); need "$U" "the ExitRequest (type 100) at seq $SEQX on the relay"
check "the request is an ordinary update: a majority of the members cosigns it, and no other key" [ "$(cosigners "$U" | grep -cE "^($NEW)$")" -ge 2 -a "$(cosigners "$U" | grep -cvE "^($NEW)$")" -eq 0 ]
# the vault's own keys, each in its seat: none is new to the vault, so no notice runs (§4)
for n in m1 m2 n1; do check "the Rust key stages $n as a member again" rstage "${PK[$n]}" "${OWN[$n]}" member; done
for n in m3 s1; do check "the Rust key stages $n as a standby again" rstage "${PK[$n]}" "${OWN[$n]}" standby; done
STAGED=$((SEQX + 5))
for n in m1 m2 n1; do check "$n holds the ledger at sequence $STAGED with five staged" wait_for 90 staged_on "$n"; done
QB=$(rust_cli quorum begin "$L"); QSEQ=$((STAGED + 1))
check "the Rust key rotates the vault again" bash -c 'case "$1" in *"Quorum activated"*) exit 0;; *) echo "      $1" >&2; exit 1;; esac' _ "$QB"
R2=$(printf '%s\n' "$QB" | sed -nE 's/^ *TXID: ([0-9a-f]{64}).*/\1/p'); need "$R2" "rung 0 of the second rotation: $QB"
U=$(relay_update "$QSEQ" 12); need "$U" "the QuorumBegin (type 12) at seq $QSEQ on the relay"
echo "   QuorumBegin at seq $QSEQ cosigned by: $(cosigners "$U" | cut -c1-8 | xargs)"
VKEYS="${PK[m1]}|${PK[m2]}|${PK[n1]}|${PK[m3]}|${PK[s1]}"
check "T = 3 keys of the vault signed the record, which seats no new key; the Rust key holds none and signed as operator only" [ "$(cosigners "$U" | grep -cE "^($VKEYS)$")" -ge 3 -a "$(cosigners "$U" | grep -cvE "^($VKEYS)$")" -eq 0 ]
check "rung 0 is broadcast, spending the vault of the first rotation" eq "$(spender "$R1" 0)" "$R2"
echo "   rung 0 $R2 signed by: $(witness_signers "$R2" | tr ' ' '\n' | cut -c1-8 | xargs)"
check "T = 3 keys signed the rungs the Rust key built, the Rust key not among them" eq "$(witness_signers "$R2" | wc -w) $(witness_signers "$R2" | tr ' ' '\n' | grep -c "^$RX$")" "3 0"
confirm "$R2"
check "rung 0 confirms, its one input the vault" eq "$(txj "$R2" | jq_ "print(t.get('confirmations', 0) >= 1, len(t['vin']), t['vin'][0]['txid'], t['vin'][0]['vout'])")" "True 1 $R1 0"
PAID=$(txj "$R2" | jq_ "print(round(t['vout'][1]['value']*1e8) if t['vout'][1]['scriptPubKey'].get('address')=='$EXIT2' else 0)")
echo "   output 1 pays $PAID sats to $EXIT2"
check "its second output pays w2's exit: 30000 sats less that output's own cost" [ "$PAID" -gt 29000 -a "$PAID" -lt 30000 ]
VAULT5=$(txj "$R2" | jq_ "print(t['vout'][0]['scriptPubKey']['address'])")
paid_on() { [ "$(lf "$1" :SEQ) $(lf "$1" :RESERVES-ID) $(lf "$1" :MEMBERS) $(lf "$1" :STANDBYS) $(lf "$1" :OPERATOR)" = "$QSEQ $VAULT5 3 2 $RPK" ]; }
for n in m1 m2 n1; do check "$n took the rotation: rung 0's first output is the vault, the Rust key still its operator" wait_for 90 paid_on "$n"; done
check "what the ledger owes fell by the exit" eq "$(lf m1 :OBLIGATIONS)" "$((OBL1 - 30000000))"
check "reserves fell by the exit and no more (§11.2)" eq "$(lf m1 :RESERVES)" "$((RES1 - 30000000))"
COL2=$(lf m1 :COLLATERAL)
check "collateral paid the move's fee" [ "$COL2" -lt "$COL1" -a "$COL2" -gt "$((COL1 - 10000000))" ]
check "the vault holds reserves and collateral" eq "$(txj "$R2" | jq_ "print(round(t['vout'][0]['value']*1e8)*1000)")" "$(( $(lf m1 :RESERVES) + COL2 ))"
SEQH=$QSEQ
check "the Rust replica's tip is its own QuorumBegin at sequence $QSEQ" wait_for 30 rust_at
check "m1, m2 and n1 agree on the tip" wait_for 60 agree
