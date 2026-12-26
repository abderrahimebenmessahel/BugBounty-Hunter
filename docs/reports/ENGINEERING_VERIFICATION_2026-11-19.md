# Engineering verification report — 2026-11-19

Final verification of the audit and repair pass documented in
`ENGINEERING_AUDIT_2026-11-19.md` and `ENGINEERING_REPAIR_2026-11-19.md`.
All commands ran offline from the repository root. No new live HackerOne
request was issued; no authorization envelope was created, renewed, or reused.

**Outcome accounting:** **38 genuine defects** were identified across the
initial audit, implementation, and independent reviews; **37 were repaired
and verified offline**. The remaining blocked item is real independent
verification (A-4), which requires an operator-approved second authorization
context and must not be simulated. Additional weak-test and documentation
drift was corrected but is not counted as new production defects. Two separate
policy/design gaps remain deliberately unchanged: autonomous program
exhaustion/switching and any new live authorization.

## 1. Baseline and final repository state

| Item | Baseline | Final |
|---|---|---|
| Branch | `master` | `master` |
| HEAD | `0903a528a395312990507ec71b986ff75156c165` | `0903a528a395312990507ec71b986ff75156c165` |
| Full regression | **7919 passed / 5 skipped / 0 failed**, 32 subtests passed, 35 warnings, 963.13s | **7963 passed / 5 skipped / 0 failed**, 32 subtests passed, 35 warnings, 902.85s |
| Frozen Phase 31 | **6/6 match** | **6/6 match** |
| Memory integrity | **0 errors / 0 warnings** | **0 errors / 0 warnings** |

No commit or history rewrite was performed. The final increase is 44 tests:
41 in the new repair regression file plus three direct candidate negatives
for incomplete/unexecuted evidence, secret-shaped references, and foreign
authorization. The five skips and 35 warnings are
unchanged from baseline; warnings are existing pytest collection warnings,
not new repair failures. The pre-existing four modified tracked files and
untracked source tree were preserved.

`PYTEST_ADDOPTS="-p no:hypothesispytest"` was used for all pytest commands:
Windows Smart App Control blocks hypothesis's native extension on this host.
This is an environment workaround, not a modification or skip of project tests.

## 2. Layer 1 — focused defect tests

Command:

```bash
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest \
  tests/test_engineering_audit_repairs_2026_11_19.py -q
```

Result: **41 passed**, exit 0, 15.19s. Log:
`.focused_41_final_2026-11-19.log`.

Coverage includes: dataclass-safe composition; both live authority field
spellings; production chain assignment and demonstrated-status preservation;
one-hop evidence-kind/cost negatives; repeated-pass candidate idempotence;
nonempty evidence/reproduction metadata; single-walk behavior; evidence
preference and truthful reasons; ACL DENY/GENERIC_WRITE/checked behavior;
concurrent append, failed replace, unavailable append/reset locks, real
cross-process contention, and torn queue tails; run-start refusal and GUI
rendering; slug/settings/envelope/authorization surfaces; credential-fragment
redaction; ingestion v2 and explicit-v1 refusal.

## 3. Layer 2 — integration tests

Command:

```bash
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest \
  tests/test_engineering_audit_repairs_2026_11_19.py \
  tests/test_operator_runtime_end_to_end.py \
  tests/test_phase23_graphql.py::TestArchitectureRegression::test_fingerprints_unchanged \
  tests/test_chain_discovery.py tests/test_chain_composer.py \
  tests/test_chain_builder.py tests/test_candidate_finding.py \
  tests/test_hermes_bridge_gui.py tests/test_bridge_security_audit.py \
  tests/test_operator_input_redaction.py tests/test_campaign_studio_workflow.py \
  tests/test_guardian_reaches_every_execution_path.py \
  tests/test_evidence_follow_up_derivation.py \
  tests/test_reachable_follow_up_derivation.py \
  tests/test_operator_pause_vs_rate_window.py tests/test_ingestion.py \
  tests/test_scope_path_shapes.py -q --tb=short
```

Result: **375 passed**, exit 0, 53.85s. Log:
`.focused_authorization_closure_2026-11-19.log`.

This layer includes the actual scheduler/chain return path, supervisor and
studio workflows, Guardian execution paths, bridge ACL and queue protocols,
ingestion/scope behavior, and pause/rate-window recovery.

## 4. Layer 3 — offline end-to-end verification

Command:

```bash
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest \
  tests/test_engineering_audit_repairs_2026_11_19.py \
  tests/test_integrated_authentication.py \
  tests/test_differential_cycle_no_stubs.py \
  tests/test_supervisor_launch_integration.py \
  tests/test_operator_runtime_end_to_end.py -q --tb=short
```

Result: **77 passed**, exit 0, 57.59s. Log:
`.offline_e2e_authorization_closure_2026-11-19.log`.

The candidate chain runs from two retained distinct-principal observations to
a supported edge, a composed demonstrated chain, a durable candidate finding
with evidence and a reproduction recipe, and a persist/reload round trip. This
uses safe offline fixtures; it is not evidence of a target vulnerability.
Integrated authentication and supervisor lifecycle paths run through their
real loopback/durable components.

Additional GUI check: `node --check bugbounty/gui/static/js/views/autonomous-run.js`
returned exit 0 with no output.

## 5. Layer 4 — full regression

Command:

```bash
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest tests -q --tb=short
```

Result: **7963 passed, 5 skipped, 0 failed, 0 errors**, 32 subtests passed,
35 warnings, exit 0, 902.85s. Log:
`.final_verification_regression_authorization_closure_2026-11-19.log`.

The earlier repair run found two failures (the phase-23 scope pin and the old
run-start preflight contract). Both were resolved deliberately: the pin has a
dated comment-only update rationale, and the runtime test now asserts the
repaired refusal behavior. The final run above includes those corrections and
all independent-review fixes.

## 6. Layer 5 — integrity and boundary validation

### Security, budget, Guardian, and recovery boundaries

```bash
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest \
  tests/test_secret_canary_containment.py \
  tests/test_credential_transport_matrix.py \
  tests/test_guardian_reaches_every_execution_path.py \
  tests/test_operator_pause_vs_rate_window.py \
  tests/test_campaign_authorization_envelope.py -q --tb=short
```

Result: **79 passed**, exit 0, 17.70s. Log:
`.security_boundary_authorization_closure_2026-11-19.log`.

This verifies the credential transport/redaction matrix, secret canaries,
Guardian-before-debit behavior, pause/rate-window recovery, and envelope
bounds. No credential value was read into a report or intentionally printed;
the frozen adapter's prior 45,554-artifact leak-scan claim was not rerun as a
new full-tree scan and is not represented as one here.

### Frozen Phase 31

```bash
python tools/check_phase31_frozen_fingerprints.py
```

Output: `PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest`.
No frozen artifact was modified and no re-pin occurred.

### Canonical memory

```bash
python tools/memory_integrity_validator.py
```

Output: `Files checked: 3 ... Total issues: 0 (Errors: 0, Warnings: 0, Info: 0)`.
This validator covers structure/consistency of the three canonical Markdown
files, not every source file's integrity or every historical claim's truth.

## 7. Layer 6 — independent review

The first independent reviewer returned **SHIP-WITH-NOTES** and identified 12
findings. The four P1 findings were material: `checked` was not set on success;
fresh live authority used `auth_id`; composed chains were discarded by the
production return assignment; and the GUI would report a refused start as
recorded. All were repaired. The review also prompted stronger tests, safe
lock-contention behavior, torn-tail handling, complete derivation provenance,
documentation corrections, and the missing ingestion negative test.

The strengthened production-assignment test exposed one additional defect:
`_chains_from_dicts` reset `demonstrated` to `hypothesis`; that is now fixed
and regression-covered. Section 21 of the repair report records every
resolution.

**Final focused re-review:** after the multi-hop admission, real-producer
metadata, credential-opacity, and production authorization-binding fixes, the
reviewer returned: **“No unresolved findings. Verdict: SHIP.”**

## 8. Live verification and authorization blockers

- No new live HackerOne requests were authorized or made by this task.
- The Booking.com campaign `camp-comprehensive-e02551cca4b5` remains parked on
  an envelope that expired 2026-11-09. It was not edited or resumed.
- A fresh operator-approved envelope is required for live validation of the
  repaired chain and for any candidate reproduction.
- Independent verification needs a distinct second authorization context or a
  documented equivalent that preserves independence. The existing controlled
  verification executor is a simulation and was not used to claim confirmation.

## 9. Capability conclusions

| Capability | IMPLEMENTED | INTEGRATED | TESTED | LIVE_VERIFIED | INDEPENDENTLY_VERIFIED |
|---|---|---|---|---|---|
| Chain composition and supported principal differentials | Yes | Yes, current production return path | Yes, offline | **No** — repaired path has not run live | Code reviewed; not a verified finding |
| Durable candidate findings with reproduction recipe | Yes | Yes, state/report path | Yes, offline | **No** | **No** |
| Evidence-derived within-asset action selection | Yes | Yes | Yes, including boundaries | Historical derivations are live; new preference is not live-verified | Code reviewed only |
| Bridge ACL and queue safety | Yes | Yes | Yes, including negative/concurrency cases | No new console session launched | Code reviewed only |
| Run-start/studio refusal behavior | Yes | Yes, API and view | Yes, offline integration | No new operator run launched | Code reviewed only |
| Explicit v2 HackerOne ingestion | Yes | Yes, live adapter caller | Yes, including v1 refusal | Existing refreshed 1078 evidence predates this caller completion | Code reviewed only |
| Guardian, budget, credential transport, frozen runner | Yes | Yes | 79 boundary tests plus full suite | Prior durable live evidence exists | Not re-verified independently here |
| Real independent reproduction | **Partial** | **No** | Isolated simulator tests only | **Blocked** | **No** |
| Autonomous program-exhaustion transition | **No** | **No** | Run-level demotion only | **No** | **No** |

Full multidimensional statuses for the other platform capabilities are in
`docs/engineering/PROJECT_CAPABILITY_REGISTRY.md`.

## 10. Were the original audit findings resolved?

- **A-1/A-2/A-3:** resolved offline, including the production return/persist
  seams and both authority field spellings.
- **A-4:** the dead candidate path is repaired; real independent execution is
  deliberately not claimed and remains the principal integration gap.
- **B-1:** resolved within the documented asset/execution-class boundary; no
  autonomous program-switch policy was introduced.
- **C-1 through C-10:** resolved with focused and integration tests, including
  the front-end refusal and lock-contention cases.
- **D-1/D-2:** resolved; explicit v2 live ingestion and the missing import are
  covered, and the dated comment/pin is consistent.
- **E-1/E-2:** durable engineering documents now exist and canonical memory is
  updated/validated. The old repository map is explicitly labeled historical.
- **E-3:** deliberately unchanged: the GUI field means target requests, not
  loopback provider probes; changing its contract needs operator sanction.
- **E-4:** recorded limitations remain: the frozen manifest is the separate
  code-integrity boundary and memory validation is not a complete provenance
  system. No unsupported integrity claim was added.

## 11. Remaining failures, warnings, and unproven claims

- **Failures/errors:** zero in final focused, integration, end-to-end,
  boundary, and full-regression runs.
- **Skips/warnings:** 5 skipped and 35 collection warnings in the full suite,
  identical in kind/count to baseline; no new failure was hidden as a skip.
- **Unproven:** repaired chain/candidate behavior against a live target; real
  independent candidate reproduction; autonomous program exhaustion/switching;
  a new console session under the repaired bridge; and any real vulnerability.
- **Pre-existing environmental limit:** hypothesis's native extension is
  blocked by Smart App Control, so the documented pytest addopt remains needed.

## 12. Exact recommended next engineering action

**Specify and obtain operator approval for an independent-reproduction
authorization context, then implement a real second execution pass for a
candidate's reproduction recipe.** The pass must persist supported, refuted,
inconclusive, and blocked outcomes independently; only that evidence may drive
`CONFIRMED_FINDING`. Do not wire the existing simulator as a substitute. The
Booking.com campaign must receive a fresh envelope before any live step.

Durable next-agent entry point: `docs/engineering/CURRENT_PROJECT_STATE.md`.
