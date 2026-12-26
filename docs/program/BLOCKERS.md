# BLOCKERS

Single authoritative list. A blocker states: what blocks, the exact evidence,
what was tried, and the smallest unblock. Nothing is omitted; nothing is
downgraded to "a note".

Severity: **P0** blocks the program · **P1** blocks a workstream · **P2**
constrains a method · **P3** cosmetic/administrative.

---

## B-1 · P0 · 4,989 source files have no version-control safety net

**What blocks.** The program's charter requires preserving all user work. The
canonical implementation is **untracked**: `git ls-files` reports 112 tracked
files, of which 104 are data. `agent/` (206 modules, including the 7,788-line
`campaign_scheduler.py`), `ingestion/`, `models/`, `state/`, and `config/`
contain **zero** tracked files. 4,989 files are untracked.

**Consequence.** There is no `git` rollback, no diff, and no attribution for
almost the entire system. An accidental overwrite of an untracked file is
unrecoverable. A "merge" cannot be proven distinct from an overwrite.

**Tried.** Confirmed by `git ls-files <dir> | wc -l` = 0 for each of `agent/`,
`ingestion/`, `models/`, `state/`, `config/`; total tracked = 112.

**Smallest unblock.** The operator commits the working tree (or at minimum
`agent/`, `ingestion/`, `models/`, `state/`, `config/`) on a branch. Until
then, every participant must (a) prefer new files over edits, (b) keep a
timestamped backup before editing an untracked file, (c) never bulk-reformat.

**This is not a reason to create worktrees** — a worktree from HEAD contains
none of this code (`OWNERSHIP.md` §0).

---

## B-2 · RESOLVED 2026-11-29 · No test-state readiness module existed

**Was.** The program must gate execution on test-state readiness (C8). No such
module existed; `agent/` held only `differential_execution_readiness.py`, a
narrower authorization-differential concern (`dfp-v1`).

**Resolution.** `agent/test_state_readiness.py` implements the
`bbh-test-state-v1` contract: tri-state preconditions, an evaluator that is the
only producer of a ready verdict, operation binding to the same fingerprint the
approval binds, expiry, tamper refusal, and a secret-shape guard. 22 tests pass.
Model 2 is concurrently adding the *contract types and a pure evaluator* in
`agent/semantic_contracts.py`, leaving this execution-path module with Model 1
(`OWNERSHIP.md` §6 A-1).

**Residual (now B-9).** The module is not yet wired as an execution gate.

---

## B-3 · P2 · `pytest-timeout` is not installed

**What blocks.** `python -m pytest --timeout=N` exits **before running any
test** with `error: unrecognized arguments: --timeout`. Exit code can still be
0 if the command is chained, so a log check is mandatory.

**Tried.** Observed on the first baseline attempt: the suite never ran.

**Unblock / workaround.** Do not pass `--timeout`. Accept long wall-clock runs.
Do not install the plugin mid-program (changes the test environment for
everyone).

---

## B-4 · P2 · `hypothesis` native module blocked by Windows Smart App Control

**What blocks.** `import hypothesis` fails at startup because Smart App Control
blocks its `_native` `.pyd`. Every test run fails at collection without the
workaround.

**Workaround (mandatory, universal).** `PYTEST_ADDOPTS="-p no:hypothesispytest"`.
No test may be modified to accommodate this.

**Unblock.** Operator-only: change the Smart App Control policy. Not a
participant decision.

---

## B-5 · P1 · Candidate → independently confirmed is not wired

**What blocks.** Program-level stop point. `agent/candidate_finding.py` emits
only `status="candidate"` and `independently_validated=False`;
no production producer upgrades this. `agent/independent_reproduction.py`
supports `principal_differential_v1` but remains `BLOCKED` for unsupported
candidate shapes and for any real campaign lacking a **fresh second
authorization context**.

**Evidence.** `docs/engineering/PRODUCTION_ARCHITECTURE_MAP.md` §7 (candidate
states) and §10 (verification stop point).

**Unblock.** A durable, supported second pass under a distinct authority. This
is a genuine capability gap, not a bug; do not paper over it. The program must
report candidate-stage outcomes honestly as candidates.

---

## B-6 · P1 · No live second authorization context for independent verification

**What blocks.** Independent verification requires two distinct authorities.
The current repository state offers no *fresh* second authorization (existing
authorizations are expired or historically bound). Self-issuance is
mechanically impossible by design.

**Unblock.** Operator grants a second, distinct authority for the same exact
operation fingerprint. Until then, independent verification is `BLOCKED` and
must be reported as such — never simulated.

---

## B-7 · P1 · Live campaign execution requires exact operator approval that does not yet exist

**What blocks.** The final deliverable (one bounded operator-approved
authenticated campaign) can be **prepared** but not executed without an exact,
fingerprint-bound operator approval and valid test state.

**Status.** Expected, by design. Not a defect. Recorded so the program's
completion criteria are not silently redefined as "executed".

---

## Resolved during Stage 1

| ID | Was | Resolution |
|---|---|---|
| B-0 | Worktree isolation unsafe/incomplete | **Resolved by decision.** Worktrees prohibited; serialized ownership protocol adopted (`OWNERSHIP.md` §0, §4). |

---

## B-8 · P1 · W4 acquisition handoff is incomplete (5 of 6 test files absent)

**What blocks.** Model 4's W4 handoff claims six test files. Only
`tests/test_acquisition_contracts.py` exists (19 passed). Absent:
`test_browser_workflow.py`, `test_openapi_acquisition.py`,
`test_graphql_acquisition.py`, `test_schemathesis_planning.py`,
`test_acquisition_restart.py`.

The five modules themselves are present and substantial
(`acquisition_contracts` 968, `browser_workflow` 1740, `openapi_acquisition`
803, `graphql_acquisition` 752, `schemathesis_planning` 326 lines).

**Consequence.** The charter's rule is "handoff = interface plus tests", so W4
cannot be integrated. It is also ordered after W2, which has not landed.
`agent/schemathesis_planning.py` has **zero importers** — it is currently dead
code.

**Unblock.** Model 4 supplies the five test files; W2 lands first.

---

## B-9 · P1 · C6 readiness is implemented but not yet an execution gate

**What blocks.** `agent/test_state_readiness.py` exists and is tested, but the
execution path does not consult it (acceptance criterion C8).

**Why not wired.** Readiness is bound to a `principal_ref`. Studio has no
principal reference surface, so a gate demanding one would refuse every
existing prepared campaign — breaking working flows rather than adding safety.

**Unblock.** C1 (Model 2's `PrincipalSessionReference`) lands, then the gate is
wired against a real principal and C8 becomes checkable.

---

## B-10 · P1 · The staged campaign cannot be executed without three operator inputs

**What is parked.** `camp-c775ef653886d683` — one bounded authenticated
operation, prepared and verified (`OPERATOR_CAMPAIGN_PACKET.md`), 0 requests,
no envelope, no live authorization.

**Missing, and only the operator can supply them.**

1. a credential reference in the sanctioned grammar
   `credential-ref-<alnum>[-…]`;
2. an approval reference;
3. a distinct authorization reference.

**Why this is a blocker and not a defect.** Supplying them would be fabricating
authority, which the charter forbids. The prepared state is the correct end
point of this program.

**Unblock.** The operator performs `issue_operation` → `approve_operation` →
`execute` in the Campaign Studio, with those three values.

---

## Resolved during the program

| ID | Was | Resolution |
|---|---|---|
| B-0 | Worktree isolation unsafe/incomplete | Worktrees prohibited; serialized ownership protocol adopted (`OWNERSHIP.md` §0, §4) |
| B-2 | No test-state readiness module | `agent/test_state_readiness.py` + 22 tests (`bbh-test-state-v1`) |
| D-1 | Initial launch ignored its tick bound | `launch_from_plan` passes `tick` to `launch`; regression test fails without it |
| D-2 | Operator pause refused for want of an executor | pause/resume use a bare scheduler; regression test reproduces the old 403 |
| D-3 | Authenticated path unreachable from Studio | `credential_reference` passed on prepare **and** issue; three-case proof |
| GAP-B | `bbh campaign list`/`show` blind to autonomous campaigns | both stores reported, `show` resolves what `list` prints |


---

## Reported by W6 independent acceptance (2026-11-29)

### B-8 · P0 · Studio execution refuses on the project's own scope evidence

**What blocks.** The Studio execution route revalidates current scope before the
shared driver and requires `evidence.coverage == "all"`
(`agent/autonomous_launch.py:232`, `validate_root_current_scope`). The
authoritative scope record the project caches for program 13291 — the shape its
own reader produces and its own fixture uses — is `coverage="url_assets"`.
Even with a real envelope and the operator's exact final approval,
`gui/api.py::_execute_studio` therefore refuses before
`campaign_preparation.execute_authorized_operation`.

**Evidence.** `tests/test_program_acceptance.py::test_a4_studio_execution_with_url_only_scope_is_refused_before_the_driver`
raises `AuthorizationMissing` and asserts the driver was not called. The wiring
itself passes with an explicitly synthetic full-coverage record
(`::test_a4_the_gui_wiring_reaches_the_driver_with_full_coverage_evidence`), so
the defect is the evidence-shape precondition, not a missing call. G-1 in
`docs/reports/W6_FINAL_ACCEPTANCE_2026-11-29.md`.

**Smallest unblock.** Persist full-coverage evidence at preparation (from the
authority read preparation already performs), or let the gate accept a declared
scope-coverage basis while keeping the exact asset-digest comparison
(`_scope_assets_digest`) mandatory. Do not weaken the digest check.

### B-9 · P0 · The scope refusal escapes unshaped

**What blocks.** `_execute_studio` wraps `execute_authorized_operation` in
`try/except` for `IssuanceRefusal` and `AuthorizationMissing`, but the
`validate_root_current_scope` call at `bugbounty/gui/api.py:4710` is outside that
handling. A scope refusal propagates out of `perform_action` as an exception
instead of the `missing_authority` projection the other refusals use.

**Evidence.** The A4 refusal test: `pytest.raises(AuthorizationMissing)` from
`api.perform_action`.

**Smallest unblock.** Catch the authorization refusal at the call site and
return the existing `_project_execution_outcome` shape with
`stop_reason="authorization_missing"` (or a scope-specific category).
