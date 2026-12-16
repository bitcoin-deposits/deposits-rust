# A replica refuses a cosigned update that breaks a rule

Status: BUILT on this branch (2026-12-16), for the next release; see "What was built" at the
end. The sections before it are the design as approved, kept for the reasoning.
Spec text: DEP-02 §Co-signing, "An update that breaks a rule" (proposed on the spec's
`rust-refuse-apply` branch).

## What changes

Today a replica that receives an update its operator signed and its quorum cosigned, and that is
non-conforming, applies it and follows the chain past it. It remembers the sequence
(`DepositsHandler::note_non_conforming`) so that a dispute forks before it and so that it cosigns
nothing built on it. cl-deposits refuses the update and stays at the sequence before it, so the two
hold different states for one ledger (`node/rule_break_tests.rs`; cl `inspect/node-test.lisp`,
"a cosigned update that breaks a rule").

After the change the replica does not apply it. Its state, history and tip stay at N-1. The update
is kept as evidence, outside the history. Nothing built on it chains to the tip, so nothing built on
it is applied or cosigned. The dispute forks at the tip.

Only violations that the signed evidence proves count (`fraud::proves_non_conformance`), plus
`fraud::header_violation`: the same set that arms a dispute today. A violation outside that set is
grounds to refuse a cosignature and nothing more; such an update is applied as now.

## The change itself

`Ledger::apply_and_check_at` (deposits-core/src/ledger.rs:1930) builds the new state by value
(`apply_with_verifier` returns `(new_state, violations)`) and then replaces `self.state`. Refusing
is a matter of not replacing it: a variant that returns the violations and leaves `self` untouched
when one of them proves non-conformance. No copy is needed and an `Err` already leaves the state
unchanged, so there is no partial apply to undo (cl-deposits needed `apply-update-atomically`).

## Every place that assumes the replica follows the chain

Found by reading each caller of `apply_and_check_at`, `first_non_conforming`, `dispute_base`,
`find_non_conforming_update` and `repair_replica`, and the paths that feed updates to a ledger. It
is a reading, not a proof that the list is complete; the last section says how to find what it
misses.

1. `node/ledger_actor.rs:325-396`, inbound apply. Applies, logs "Conformance violations on inbound
   apply", calls `note_non_conforming`, pushes the update onto `history`, advances `sequence` and
   `chain_tip_hash`. To change: refuse; keep the update as evidence; do not push.
2. `node/inbound.rs:885-1020`, non-conforming-cosignature detection. Runs `check_speculative_at`
   on the update at `next_sequence()` BEFORE the actor applies it, takes `last_valid =
   sequence - 1`, verifies the proof from the relay's history, publishes it, enters and arms, then
   broadcasts contagion. Already judges from the state before the update; it must keep working when
   the actor then refuses the same update (today the actor applies it a moment later). The fault
   update it passes to `broadcast_contagion` comes from the inbound event, not from `history`.
3. `handler.rs:3543`, `apply_updates_to_ledger` (import, reimport, catch-up batches). Applies with
   violations logged, never flagged. To change: stop at the first proven violation, as for an
   update that does not apply.
4. `handler.rs:3707`, `commit_self_authored_update`. Our own update; a violation here is our own
   fault and is only logged. Decide: refuse to commit (an operator must not sign what its own
   verifier rejects), which is a separate rule from a replica's.
5. `handler.rs:1209`, `load_ledger_log`. Replays the JSONL without judging. A log written before
   the change holds the fault and what followed. To change: on load, stop at the first proven
   violation and keep the rest as a tail that is not history (or leave old logs as they are and
   rely on the flag; see Migration).
6. `handler.rs:2726-2790`, `first_non_conforming` (the in-memory flag, the `.rulebreak` file, and
   the one-time `find_non_conforming_update` scan of `history`). Exists only because the tip can be
   past a fault. After the change a new fault never enters `history`; the scan and the flag remain
   for logs written before it.
7. `node/dispute.rs:5613`, `dispute_base`, and its callers `dispute.rs:1116`, `1223`, `6679`
   (`entered_own_fork`). Pull a requested fork point back to before the first fault. After the
   change the tip is the fork point and these are identities, except for old logs.
8. `node/dispute.rs:3931-4025`, `fetch_non_conforming_cosig_inline_evidence` and the fault-type
   detection: find the fault in the relay's updates (`Custody::of`, `find_non_conforming_update`).
   Reads the relay, not the replica; unaffected, but it is the only source of the fault once the
   replica no longer holds it, so the evidence kept in (1) should be offered to it too.
9. `node/request_handlers/cosign.rs`: continuity is checked against the tip. The refusal added on
   `rule-break` (`flagged_non_conforming`, "breaks a rule; not co-signing on it") becomes
   redundant for new faults: the next update does not chain to a tip at N-1.
10. `node/request_handlers/health.rs:10`, `process_resync_request`, and `previous_updates` in our
    own cosign requests: serve `history`. Today they hand the fault to peers as part of the chain.
    After the change they serve the chain to N-1; whether to serve the evidence as well is open.
11. `node/main_loop.rs:754` `reimport_joined_ledger`, `main_loop.rs:1332`
    `catch_up_ledger_from_event_store`, `cosign.rs:131` `cosign_catch_up_from_relay`, and the
    stale-ledger marking in `deliver_update` (`inbound.rs:~675`): each treats "the relay holds a
    higher sequence than we do" as "we are behind" and fetches again. A replica that refused N is
    permanently below the relay's tip; these must not loop (cl logs the refusal once and catch-up
    does not retry an update the rules rejected). This is the largest risk of the change.
12. `node/inbound.rs:558`, `repair_replica` (`repair_from_checkpoint`, `recompute_state`): rebuilds
    the state by replaying `history`, fault included, when a local verdict is not borne out by the
    relay's history. After the change `history` holds no fault, so a replay cannot reintroduce one.
13. Checkpoints (`handler.rs:1606-1700`, `Ledger::verify_checkpoint`): a `.ckpt.json` written past
    a fault holds the fault's effect. See Migration.
14. Everything that answers from `state`: `process_balance_query_request`
    (`request_handlers/deposits.rs:920`), the `member_ledger_hash` we put in cosignatures and offer
    cosignatures, `armers::confiscation_obligations` when called on a replica's state
    (`request_handlers/custody.rs:1338`), advertisements. They become right by construction.
15. Equivocation detection (`deposits_core::acceptance`, `report-conflict` paths): compares an
    arriving update with the one held at its sequence. With N refused, a second update at N signed
    by the operator must still be seen as a conflict with the kept evidence, not as the first
    update at N.
16. The wallet side (`deposits-node/src/wallet.rs:512`, `ledger_wallet.rs:265`) applies with
    `apply_update`; it reads its own ledgers and is out of scope here. The reader in
    `deposits_core::chain` already refuses a rule break.

## Migration

Recorded ledgers that hold a rule break in their log (`recorded_rule_breaks`, read-only scan of
2026-12-16): signet 8 logs, all in ref6, each a 10-update attack ledger breaking at sequence 9;
regtest 121 logs. None of signet A–L. One signet fork log could not be judged (ref6,
`5effb9e8…_296850_0364ffe1`: its parent log no longer holds the fork point).

Two ways to treat a log written before the change: (a) truncate on load at the first proven
violation, moving the tail to an evidence file, and discard any checkpoint past it; or (b) leave it,
and let the flag and `dispute_base` go on covering it. (a) makes every replica's state right; (b)
changes nothing for ledgers that are all dead attack ledgers. Recommended: (b) for this network's
recorded ledgers, with the truncation written and tested but applied only when a flag file exists.

## Tests the change needs

- `rule_break_tests::a_replica_applies_a_cosigned_update_that_breaks_a_rule` inverted: sequence
  stays, the deposit is absent, the next update is not applied, the state equals a replay to N-1.
- The cl gate's vector case (`verified_chain.json`, "a cosigned update that breaks a rule, and one
  built on it") run through a Rust replica, with the resulting state hash compared with cl's.
- `a_member_disputes_arms_and_proves_a_rule_break_off_the_relay` unchanged and still passing.
- No refetch loop: a replica at N-1 with the relay at N+k makes a bounded number of fetches.
- An operator's second update at N is an equivocation against the kept evidence.
- Restart with the evidence kept and with an old log that holds the fault.
- `recorded_rule_breaks` and `loaded_histories` on the recorded signet and regtest ledgers, before
  and after, listing every ledger whose loaded state differs.

## How to find what this list misses

Make `Ledger::history` refuse a push of an update whose application returned a proven violation
(a debug assertion), run the workspace tests and the regtest soak, and read every panic.

## What was built

- `Ledger::apply_unless_rule_break_at` (deposits-core): the state is not replaced when a violation
  proves non-conformance. The actor's inbound apply and `apply_updates_to_ledger` use it, and both
  refuse on `header_violation` too.
- The refused update is evidence, not history: `DepositsHandler::note_refused`, `refused_at`,
  `stopped_before`, on disk as `ledgers/<id>.refused` (one hex TLV a line), read back at start.
- Stopped is not behind. `stopped_before(ledger)` is the next sequence when what stands there, on
  our tip, is an update we refused. A cosign request above it is refused at once with the reason
  and no catch-up; `cosign_catch_up_from_relay` stops at that sequence when the relay holds
  nothing else there; `reimport_joined_ledger` asks the relay for that one sequence, at most once
  in `STOPPED_RECHECK_SECS` (30), and walks the history only if something else stands there.
- A second copy of a refused update is not a second fault (`rule_breaks_acted_on`, and the actor
  drops what is already in the evidence).
- Equivocation: `conflict_with` also looks in the evidence, so the operator's other update at a
  refused sequence is an equivocation after a restart too (item 15, confirmed by test: without
  the lookup the restarted case fails).
- Custody: unchanged code. A replica stopped at N-1 follows the custodian whose fork leaves from
  N-1 through the existing "relay carries a DisputeAcquire" reimport, and holds it across a restart.
- `deposits_core::chain::conforming_chain_from_genesis`: the chain an import from genesis takes
  steps around a rule break. The reader's replay (`conforming_until`) now judges
  `header_violation` as a replica does.
- Old logs are left: a ledger with a `.rulebreak` flag keeps the old chain reading and the old
  cosign refusal.

### What looking for missed places found

Done by listing every site that pushes onto a history or folds a state (`history.push`,
`apply_update_in_place`, `apply_state_changes`, `from_export`, `recompute_state`), not by the
debug assertion proposed above.

- MISSED by the list: the import from genesis (`main_loop.rs`, both `valid_chain_from_genesis`
  calls) chose its chain without judging conformance, so a replica that held nothing, or that
  rebuilt after a chain break, imported the operator's chain with the fault in it. Fixed; test
  `an_import_from_genesis_ends_before_a_rule_break` fails without the fix.
- MISSED by the list: with the replica staying at N-1, the non-conforming-cosignature detection in
  `handle_ledger_update` fires again for every copy of the fault the relay hands over. Fixed
  (`rule_breaks_acted_on`).
- Not changed: `commit_self_authored_update` (our own update; item 4 of the list, a separate
  rule), `load_ledger_log` (old logs, by decision), and the scratch replays in
  `acquire_rotation.rs`, `rung_recovery.rs`, `request_handlers/custody.rs`, `inbound.rs` (they
  replay histories, which no longer receive a refused update).

- Test fixtures that themselves broke a rule and so stopped applying: `tests/actor_paths.rs` and
  `tests/owned_ledger_catchup.rs` (updates at height 0 after a LedgerOpen at 800000, naming no
  block), and `acquisition_tests::World` (a DepositOpen and an OnchainCredit without balance
  commitments, where the import from genesis now ends). Fixed in the fixtures.

### Known limits

- A log that holds a rule break but has no `.rulebreak` file (written before the `rule-break`
  release) is not recognised as an old log: an import from genesis would shorten it to before the
  fault. The eight recorded signet ledgers of this kind are dead attack ledgers.
- Items 10 (what `resync` and `previous_updates` serve) and 13 (checkpoints) needed no change and
  have no test of their own: a history no longer holds a refused update.
- The conformance replay in `conforming_chain_from_genesis` is a second pass over the chain; on a
  long ledger an import from genesis does the fold twice. Its cost has not been measured.
- An operator that catches its own ledger up from the relay (`apply_updates_to_ledger` on an owned
  ledger) refuses its own update that breaks a rule, as a replica would. Nothing tests this on
  purpose; it follows from the shared function.

### Tests (`deposits-node/src/node/rule_break_tests.rs`)

`a_replica_refuses_a_cosigned_update_that_breaks_a_rule`,
`a_member_cosigns_nothing_built_on_a_rule_break` (with a whole-node restart),
`a_member_disputes_arms_and_proves_a_rule_break_off_the_relay`,
`a_second_update_at_a_refused_sequence_is_an_equivocation` (live and restarted),
`a_stopped_replica_does_not_chase_the_chain_built_on_a_rule_break` (60 updates built on the fault),
`a_stopped_replica_follows_the_custodian_that_forks_before_the_rule_break` (with a restart),
`an_import_from_genesis_ends_before_a_rule_break`,
`an_old_log_that_holds_a_rule_break_is_left_and_flagged`,
`replica_state_vector` (`tests/vectors/replica_state.json`, shared with cl-deposits).
