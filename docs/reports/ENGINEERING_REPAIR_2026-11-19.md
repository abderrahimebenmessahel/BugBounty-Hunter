# Engineering repair report — 2026-11-19

Companion to `docs/reports/ENGINEERING_AUDIT_2026-11-19.md`. Every entry
follows the required form: **finding → root cause → previous behavior → new
behavior → files → tests → result**. Nothing below was declared fixed without
a passing test or a recorded verification.

No frozen Phase 31 artifact was touched; `tools/check_phase31_frozen_fingerprints.py`
still reports **6/6 match** after every change (re-run in the verification
report). No live request was issued; no campaign state was edited.

---

## 1. A-1 (CRITICAL) — the composer crash that killed every chain pass

- **Root cause.** `_composed_chains` serialized its inputs with
  `dict(edge)`; the edges are `CandidateEdge`/`EdgeValidation` dataclasses,
  so every call raised `TypeError: 'CandidateEdge' object is not iterable`,
  which the pass's own `except` swallowed and recorded as a Guardian
  activity. Proven live: two `chain composition refused: TypeError` records
  in `data/orchestration/events/camp-comprehensive-e02551cca4b5.jsonl`.
- **Previous behavior.** `compose_chains` never executed; `composed` was
  always `[]`; `_candidate_findings_for` never ran; zero candidate findings
  existed in 325,622 events.
- **New behavior.** The pass serializes with each record's own `to_dict()`
  — the same conversion the state store already used — and composition
  actually runs.
- **Files.** `agent/campaign_scheduler.py` (`_composed_chains`).
- **Tests.** `tests/test_engineering_audit_repairs_2026_11_19.py::`
  `test_a_demonstrated_differential_composes_a_chain_and_a_candidate`
  (end-to-end through `_analyze_chains` with real dataclasses), plus the
  composer unit test.
- **Result.** Composition produces chains; the first candidate finding the
  platform has ever derived from its own evidence exists in the test's
  campaign state.

## 2. A-2 (HIGH) — the edge vocabulary could never be satisfied

- **Root cause.** Three disagreeing halves: the generator emits
  `reads`/`enables`/`principal_differential`; the validator grants
  `supported` only to `depends_on` onto an observation; and
  `principal_differential` was not a member of `EdgeType` at all, so every
  such edge was rejected at the vocabulary check.
- **Previous behavior.** 0 of 29,802 live edges supported; the
  distinct-principal rule (written specifically to fix the zero-supported
  census) was dead on arrival.
- **New behavior.** `EdgeType.PRINCIPAL_DIFFERENTIAL` exists and is
  permitted on hypothesis nodes; `validate_candidate_edge` marks a
  `principal_differential` edge `supported` only when BOTH endpoints are
  executed observations naming DISTINCT authorizations — proven inside the
  validator, not taken from the generator. `reads`/`enables` semantics are
  unchanged (a `reads` edge from a hypothesis node is still refused).
- **Files.** `agent/vuln_chain.py`, `agent/chain_discovery.py`.
- **Tests.** `test_a_shared_authorization_is_not_a_differential` (same
  authorization ⇒ not supported, no candidate), `test_a_non_observation_
  target_is_never_demonstrated`; the existing chain suites
  (`test_chain_discovery.py`, `test_chain_composer.py`, `test_chain_
  builder.py`) all pass unchanged.
- **Result.** The live campaign's actual strongest evidence shape — 47
  executed principal differentials — can now be chained and supported.

## 3. A-3 (MEDIUM) — candidate findings did not survive persistence

- **Root cause.** `SchedulerState.to_dict` omitted `candidate_findings`
  while `from_dict` reads it — an asymmetric serializer that would have
  dropped every derived candidate at the next persist/reload.
- **New behavior.** `to_dict` emits `candidate_findings`; the roundtrip is
  symmetric.
- **Tests.** `test_the_candidate_findings_survive_persistence`.

## 4. Two further latent defects in the same path (found by the repair's own tests)

These were not in the audit report (they were unreachable while A-1 held)
and were discovered because the new end-to-end test drove the path for the
first time:

1. **`_knowledge_records` dropped the authorization.** `KnowledgeRecord`
   has a `detail` field whose stated purpose is "above all the
   authorization it ran under", but the scheduler's record builder never
   passed it — every record was anonymous, so `_authorization_of` always
   returned "" and the distinct-principal rule could never fire even with
   the other fixes in place. Fixed: `detail=detail` is now passed, with a
   comment. Test: the end-to-end differential test above.
2. **`self.bots.exploit_result` does not exist.** The first pass that ever
   derived a candidate would have crashed on this AttributeError AFTER
   deriving it (the recorder, not the derivation, was broken). Fixed:
   the completed-result record is `exploit_done`. Test: same end-to-end
   test — before the fix it failed with exactly this AttributeError.

## 5. Composer double-walk

- **Root cause.** `_walk` contained the identical recursive call twice:
  every multi-hop path was explored twice, doubling work and consuming the
  bounded exploration budget twice.
- **New behavior.** One recursion; `compose_chains` output is deduplicated
  by `chain_id` as before.
- **Files.** `agent/chain_composer.py`.
- **Tests.** `test_the_composer_yields_one_chain_for_a_two_edge_path`;
  `tests/test_chain_composer.py` (12 tests) unchanged and green.

## 6. B-1 — evidence-driven selection and the truthful reason

- **Root cause (design).** `_next_action` returned the first in-order
  action of the first asset with work; the `action_selected` event wrote a
  hardcoded plan-order sentence for every selection, including the
  evidence-derived ones. Derived follow-ups only ever entered at the end of
  an asset's list, so an evidence-anchored validation waited behind every
  unrelated first-pass action.
- **New behavior.** Within an asset, an action whose `selection_factors`
  carries a derivation key (`behavioral_follow_up`, `differential_pair`,
  `reflection_context`) is selected before the asset's remaining
  first-pass actions; the reason string is built by the new
  `CampaignScheduler._selection_reason`, which cites the evidence
  (`"evidence-derived: <why_selected>"`) for derived actions and keeps the
  plan-order sentence for everything else. Asset order is unchanged plan
  order — the boundary is deliberate: a hot asset must not starve the
  plan's coverage.
- **Files.** `agent/campaign_scheduler.py`.
- **Tests.** `test_the_evidence_derived_action_outranks_its_asset_
  neighbors`, `test_plan_order_still_decides_between_assets`,
  `test_the_selection_reason_cites_the_evidence`.
- **Result.** Selection is evidence-driven where evidence exists, the
  record says which case held, and coverage-first ordering is preserved.

## 7. C-1 — the trust gate was fail-open when it could not inspect

- **Root cause.** `inspect_bridge_dir` returns `available=False,
  operator_scoped=True` when it cannot read a descriptor; the daemon's gate
  (`report.available and not report.operator_scoped`) treated exactly that
  case as clean and started the session anyway, contradicting its own
  "fail closed" comment.
- **New behavior.** `PermsReport` gains `checked` (True only when an
  inspection actually ran). The daemon refuses on BOTH: a foreign writer
  the inspection saw, and an inspection that could not run on Windows. A
  non-Windows host (no ACL model to inspect) still runs; the two refusals
  say which one happened, and the established "not scoped" message text is
  preserved for the foreign-writer case (the existing
  `test_bridge_security_audit.py` assertion still pins it).
- **Files.** `bugbounty/hermes_bridge/perms.py`, `daemon.py`.
- **Tests.** `test_an_unavailable_inspection_is_not_a_clean_report`; the
  untracked suite's `test_daemon_refuses_to_start_on_an_unscoped_bridge`
  passes unchanged after the message split.

## 8. C-2 — GENERIC_WRITE was invisible to the mask set

- **New behavior.** `_WRITE_MASKS` admits `0x40000000` and `GW`.
- **Tests.** `test_a_generic_write_ace_is_a_writer`.

## 9. C-3 — DENY ACEs were counted as writers

- **Root cause.** `_parse_aces` read the mask but never the ACE type; a
  `D;…` (deny) ACE with a write mask reported a foreign writer the
  directory does not have.
- **New behavior.** Only allow (`A`) ACEs are counted.
- **Tests.** `test_a_deny_ace_is_not_a_writer`.

## 10. C-4 — the input-queue redaction race (data loss) and its false log

- **Root cause.** `redact_consumed_inputs` read the whole queue, wrote a
  fixed-name temp, and `os.replace`d the whole file with no cross-process
  lock, while the GUI appends from another process: an input landing in
  that window was silently destroyed; a failed replace was swallowed and
  the would-be count returned, so the daemon logged "masked N … at rest"
  when nothing was masked.
- **New behavior.** `redact_consumed_inputs`, `append_input`, and
  `reset_input_queue` share a cross-process advisory lock (`msvcrt.locking`
  on Windows, `flock` elsewhere; graceful no-op where neither exists, with
  the atomic replace still preventing a torn queue). The temp name uses the
  module's `_TMP_COUNTER` discipline. The return value is the count
  actually masked AND persisted — zero when the replace fails.
- **Files.** `bugbounty/hermes_bridge/state.py`.
- **Tests.** `test_an_append_during_redaction_is_not_lost` (a real
  concurrent appender across six rewrite passes), `test_a_failed_replace_
  masks_nothing_and_says_so`, `test_no_redaction_temp_file_survives_a_
  rewrite`. The untracked `test_operator_input_redaction.py` suite passes
  unchanged.

## 11. C-5 — a refusing preflight left a claimable start request

- **Root cause.** `_run_start` wrote the durable start request BEFORE the
  preflight and never removed it on refusal: "preflight_blocking" reported
  a refusal the supervisor would ignore because the request file was
  already claimable.
- **New behavior.** The preflight runs first; a refusing result returns
  `requested: False` with NO durable request; a passing result writes it.
- **Files.** `bugbounty/gui/api.py`.
- **Tests.** `test_a_refusing_preflight_writes_no_claimable_request`,
  `test_a_passing_preflight_writes_exactly_one_request`.

## 12. C-6 — the research-run route had no slug traversal guard

- **New behavior.** The same malformed-slug refusal the studio routes
  apply.
- **Tests.** `test_a_traversal_slug_is_refused`.

## 13. C-7 — launch-approve idempotence was fail-open

- **Root cause.** `except (OSError, ValueError): already_issued = True` —
  an unreadable or missing envelope recorded the approval as already
  issued against nothing.
- **New behavior.** Fail closed: `already_issued = False`, which re-runs
  the issuance seam that exists for exactly that.
- **Tests.** `test_an_unreadable_envelope_is_not_an_issued_campaign`
  (source pin: the fail-open line no longer exists in the file).

## 14. C-8 — provider-key handling in the console bridge

- **Root cause.** The injected `HERMES_NOUS_AGENT_KEY/_ACCESS_TOKEN/_
  BASE_URL` env names have no consumer in the installed agent (verified by
  reading its provider/auth modules: the nous key resolves from its own
  auth pool, and only base-URL overrides have documented env names) — they
  only spread the secret into every grandchild's environment. The key on
  `--api-key` argv remains necessary (it is the REPL's documented launch
  override; there is no env handoff for this provider), and the config
  screen's displayed fragments (`key[:8]...key[-4:]`) reached
  `output.log` unredacted.
- **New behavior.** The env trio is removed; `_nous_api_key` carries an
  honest exposure comment; the daemon adds the displayed fragments to a
  dedicated `_secret_fragments` set that `_redact` strips from the
  persisted log.
- **Tests.** `test_the_daemon_redacts_the_displayed_key_fragments`,
  `test_the_env_credential_trio_is_gone`.

## 15. C-9 — a failed config read crashed the research route

- **New behavior.** A `None` settings object is treated as an empty
  research section.
- **Tests.** `test_a_missing_settings_object_does_not_crash_the_route`.

## 16. C-10 — AuthorizationMissing escaped the studio route as a 500

- **New behavior.** `_execute_studio` surfaces it as a refused outcome
  with the missing-authority shape the studio views already render
  (`CREDENTIAL_REFERENCE` remediation). The exception is imported at
  module level (`agent.campaign_scheduler.AuthorizationMissing`) — verified
  free of network-client imports so the GUI's static security proof is
  untouched.
- **Tests.** `test_authorization_missing_surfaces_as_a_refusal` (import +
  source pin).

## 17. D-1 — the live ingestion path still read wildcards as literals

- **Root cause.** The 2026-11-18 fix made `merge_scope_into_program`
  ACCEPT a semantics version, but the platform's own adapter caller
  (`ingestion/hackerone_adapter.py`) still stated none — fresh ingests
  loaded as legacy v1, where `*.host` authorizes nothing. Worse, the merge
  method's own version-check referenced `SCOPE_SEMANTICS_WILDCARD_V2`
  without importing it: the first caller to state a version would have hit
  a NameError. Both verified during this repair (the module-level name
  did not resolve).
- **New behavior.** The adapter imports the constant and its merge call
  states `SCOPE_SEMANTICS_WILDCARD_V2` for the platform's structured
  HackerOne reads; the latent NameError is gone. Fresh ingests through the
  platform's own path can no longer silently downgrade a published
  wildcard.
- **Files.** `ingestion/hackerone_adapter.py`.
- **Tests.** `test_the_adapter_merge_stamps_the_stated_semantics` (drives
  the previously-NameErroring branch),
  `test_the_live_ingestion_call_states_the_semantics_version`.
- **Deliberately NOT changed.** `tools/reingest_program_scope.py` still
  states no version: that tool's own documented invariant is that the
  fingerprint may change ONLY by the `last_validated` timestamp, and
  stamping a version would change the record's semantics. Its contract
  stands. The 138 historical v1 program records are untouched (operator
  decision, audit §12).

## 18. D-2 — the stale census comment

`scope_validator.py`'s "54 of the 81" sentence now carries the 2026-11-19
census (138 explicit-v1 of 221 files, 9 key-less, 7 at v2) with the dates,
so the argument is no longer anchored to outdated numbers. Comment only;
no behavior change.

## 19. Not repaired, on purpose (unchanged from audit §12)

1. No autonomous program-exhaustion transition (policy change; operator
   decision).
2. No autonomous live re-execution for independent verification (needs new
   authorization envelopes; this task issues none). The candidate path is
   repaired to the point where the campaign can state a candidate finding
   with a reproduction recipe; the escalation design is documented in the
   capability registry.
3. No batch migration of v1 program records.
4. No Phase 31 re-pin (no frozen artifact touched).
5. No git hygiene operations; the four previously-modified tracked files
   remain uncommitted user work, now repaired in place.
6. The GUI's `network_requests_made_by_this_view: 0` on loopback-only
   paths (audit E-3) is left as-is this pass — the field's contract is
   "target requests", and widening it is a view-contract change for the
   operator to sanction; recorded in the registry's known-limitations.

## 20. Deviations from the original repair plan

- The plan's "A-4-lite" (candidate findings surface in the report) was
  already implemented in the current tree — the report writer emits
  `candidate_findings` (`campaign_scheduler.py:5066` region) — so the
  repair added only the persistence symmetry it needed. No new report
  code was required.
- Two defects beyond the audit list (the `detail` drop and
  `exploit_result`) were repaired as part of A-1's blast radius; both are
  pinned by the same end-to-end test that failed on them.
- C-1's implementation split into two distinct refusal messages after the
  existing security-audit suite pinned the original "not scoped" wording;
  the split preserves that contract while adding the unverifiable case.

## 21. Independent-review findings and their resolution

The first independent reviewer returned **SHIP-WITH-NOTES**, correctly
identifying that a green initial suite was not sufficient evidence for every
claim above. All substantive findings were repaired before final verification:

1. **`PermsReport.checked` was never set on success.** It is now `True` only
   on the successful inspection return; a test drives that return with a
   readable owner-scoped SDDL fixture.
2. **Fresh live observations use `auth_id`, not `authorization_id`.**
   `_authorization_of` now accepts both names for the same recorded authority.
   The end-to-end differential test runs once for each spelling.
3. **Composed chains were still transient on production callers.** They are
   now appended to `_analyze_chains`' local return list. The strengthened test
   performs `state.chains = scheduler._analyze_chains(state)`, the exact
   production assignment. That test exposed one more defect:
   `_chains_from_dicts` reset every chain to `status="hypothesis"`; status is
   now preserved through deduplication. Candidate and demonstrated-chain
   assertions remain strict.
4. **The GUI would toast a refused start as recorded.**
   `autonomous-run.js` branches on `result.requested === false`, reports
   “Start refused. No request was written.” plus blockers, and only reports
   success in the other branch. `node --check` passes.
5. **Windows lock contention could reopen the rewrite race.** The lock yields
   whether it was acquired; redaction returns zero without rewriting when it
   was not. A test forces the no-lock result.
6. **A torn queue tail could advance the cursor.** Pending-input reads use the
   same advisory lock and advance only across complete dict records; a test
   completes the tail and proves nothing after it was swallowed.
7. **Three weak tests were strengthened.** The non-observation case now uses
   real KnowledgeRecords; the duplicate-walk test calls `_walk` directly so
   downstream chain-id deduplication cannot mask the defect; the settings test
   invokes the exact `_research_settings` helper with None.
8. **Two derivation provenance keys were omitted.** They are now included;
   all five keys and an empty-summary truthful fallback have tests.
9. **Selection/composer documentation drifted.** `_next_action` and composer
   docs now describe within-asset preference and observation-started one-hop
   chains; an evidence-derived action with no summary is not relabeled as
   plan order.
10. **The candidate journal kwargs were noisy.** `exploit_done` now receives
    finding/chain ids and an outcome string, not a lambda or title-as-asset.
11. **The D-1 negative test was missing.** Explicit v1 now has a ValueError
    regression test; it is refused, not silently honored.
12. **Two full-suite contracts needed explicit updates.** The phase-23
    scope_validator pin has a dated comment-only rationale; the runtime
    preflight test now asserts that a refusing start writes no claimable
    request. These are intentional behavior-contract updates, not weakened
    assertions.

The regression file grew from 24 to **32 tests**. Post-review focused
integration: **363 passed**. Offline end-to-end layer: **68 passed**.
Security/boundary layer: **79 passed**. Final full regression:
**7951 passed / 5 skipped / 0 failed**, exit 0. A fresh focused reviewer was
then asked to verify each resolution; its final verdict is recorded in
`ENGINEERING_VERIFICATION_2026-11-19.md`.

## 22. Final re-review blockers and their resolution

The fresh reviewer returned **DO-NOT-SHIP** on four deeper production seams.
They were valid despite the green suite above, and were repaired as follows:

1. **One-hop composition could promote unexecuted evidence.** The exception
   had been inferred from an id prefix and only the target's demonstration
   status. `compose_chains` now receives `observation_records` separately from
   `demonstrated_records`: a one-hop path requires actual observations on both
   sides, and a demonstrated one-hop path requires both endpoints to be
   retained, cost-bearing observations. The scheduler passes those sets from
   `Observation.kind` and `request_cost`. A production-seam test proves a
   hypothesis→observation dependency cannot become a one-hop demonstrated
   chain or candidate.
2. **A second analysis pass erased existing candidates.** The helper returns
   only new findings; its result is now appended to the existing tuple. Two
   consecutive production analysis passes leave the original finding exactly
   once.
3. **Candidate recipes were blank on the production snapshot.** Scheduler
   observations keep execution facts under `detail` and derived response
   facts under `response_observation`; the candidate module expects flat
   fields. `_observation_snapshot` now normalizes authorization
   (`authorization_id` or `auth_id`), target URL, method, credential
   reference, response status, body digest and body length, without carrying
   raw detail/body previews. Both parametrized end-to-end variants assert the
   actual nonempty evidence and recipe values.
4. **Append/reset still ignored lock failure.** Both now raise
   `QueueLockUnavailable` instead of mutating. The GUI returns a retryable
   503 refusal and the daemon records a session-start error. Tests cover both
   direct failures and a real child process refused while the parent holds
   the Windows lock, then accepted after release.

The older composer documentation/test names were corrected as well. The
regression file now has **37 passing tests**. Final focused integration is
**368 passed**; offline end-to-end is **73 passed**; security/boundary remains
**79 passed**. The post-fix full-regression result and fresh reviewer verdict
are recorded in the verification report rather than inferred here.

## 23. Multi-hop evidence and real-producer metadata closure

A further review found two issues beyond the one-hop and fixture seams:

1. **Hypothesis-backed evidence could be promoted through a second hop.**
   Composition now distinguishes `asset_records` from `observation_records`.
   Starts are limited to actual assets or observations (the scheduler passes
   no asset records), and EVERY demonstrated transition requires source
   evidence, with only actual assets exempt. The production negative covers
   H→A→B and asserts no demonstrated chain or candidate includes H while a
   valid A↔B candidate may still exist. As defense in depth,
   `derive_candidate_finding` rejects any cited record that is not a
   cost-bearing observation or lacks its required target, method,
   authorization, status, or digest. AUTHORIZED_INPUT_ONLY additionally
   requires an opaque credential-reference NAME; credential-free capabilities
   are not forced to invent one.
2. **Real producers omitted facts the fixture had supplied manually.** The
   launch collaborator now persists the top-level response observation (with
   discovery as fallback) and the opaque execution-context credential
   reference, and uses `discovery_detail.update` so parameter discovery cannot
   reset resolved inputs or canonical response facts. Recovery retains
   body_digest and the prepared dossier's non-secret credential-reference
   name. New tests drive `execute_target_facing` with and without discovery
   and the recovery helper, then assert the normalized snapshot values.
   Direct candidate fixtures now state kind and request cost explicitly;
   incomplete/unexecuted evidence has direct negative tests.

The queue-lock docstring was corrected to match the enforced mutation rule.
The repair regression file now has **40 passing tests**; the expanded
chain/candidate/producer set has 93 passing tests. Focused integration is
**372 passed** and offline end-to-end is **76 passed**. The final full-suite
and reviewer outcomes are recorded in the verification report.

## 24. Credential opacity and production authorization binding

The next review identified two remaining provenance defects:

1. **Nonempty was being treated as opaque.** Every nonempty credential
   reference is now passed through
   `agent.credential_boundary.validate_opaque_credential_reference`.
   `CredentialBoundaryError` refuses the candidate without logging the value,
   for credentialed AND credential-free capabilities. Direct negatives cover
   Bearer, token=, Basic, malformed identifiers, and a credential-free
   capability carrying a secret-shaped value.
2. **Production approvals lacked auth_id.** `_candidate_findings_for` now
   derives each approved authorization from its operation root's durable
   `issued_context.json` through `_root_auth_id`. Candidate derivation refuses
   when the approved set is empty or any supporting observation's
   authorization is outside it. The end-to-end fixture now uses real
   production-shaped approvals with no auth_id plus issued-context records;
   a production foreign-authorization negative and a direct negative were
   added. The older test that allowed foreign evidence while merely filtering
   authorizations_used was updated to assert refusal.

The repair regression file now has **41 passing tests**; the expanded
authorization/evidence set has 96 passing tests. Focused integration is
**375 passed** and offline end-to-end is **77 passed**. Final full regression:
**7963 passed / 5 skipped / 0 failed**, 32 subtests passed, exit 0, 902.85s.
The final independent reviewer returned **“No unresolved findings. Verdict:
SHIP.”**
