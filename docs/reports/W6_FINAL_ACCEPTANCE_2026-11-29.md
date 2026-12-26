# W6 FINAL INDEPENDENT ACCEPTANCE — 2026-11-29

Independent acceptance of the authenticated-research integration program
(`docs/program/PROGRAM_PLAN.md`). This report is written by the acceptance
owner (W6), not by the workstreams being accepted. It reports what ran, what
passed, what failed, and what could not be tested — in that order.

**Entry gate.** `docs/program/FOUNDATION_READY.md` exists and declares Stage 1
complete. The canonical checkout is
`<project-root>`. No worktree was used for any
work in this report; the session's starting worktree was read-only evidence and
was not edited.

**What this report is not.** It is not a vulnerability report, and it does not
claim a finding. The benchmark it describes measures the system's *analysis*
behaviour on synthetic loopback applications; no live target was contacted. The
one campaign deliverable in `PROGRAM_PLAN.md §6` is **not prepared** — section 9
states the exact prerequisites.

---

## 1. Deliverables (all in the canonical checkout)

| Path | Purpose | Tests |
|---|---|---|
| `tools/benchmark_fixtures.py` | Six deterministic loopback fixture applications + WSTG-tagged ground truth (37 cases) | `tests/test_acceptance_benchmark.py` |
| `tools/acceptance_benchmark.py` | Benchmark harness: drives the real analyzer/oracle modules, computes the required metrics, runs two passes for reproduction | `tests/test_acceptance_benchmark.py` (12) |
| `tools/semgrep_rules/w6-source-hypotheses.yml` | Six local Semgrep rules (taint + structure) that generate hypotheses only | exercised by `tests/test_source_analysis_integration.py` |
| `tools/verify_source_analysis.py` | Local/offline Semgrep + CodeQL integration; SARIF → runtime evidence requirements; AST route/parameter linking; containment enforcement | `tests/test_source_analysis_integration.py` (18 pass, 1 live-tool test skipped by default) |
| `tools/verify_program_acceptance.py` | The A1–F9 acceptance matrix: runs the evidence, never softens a blocker | `tests/test_program_acceptance.py` |
| `tests/test_program_acceptance.py` | A4 Studio→driver proofs (refusal + wiring) and gate-tool invariants | 9 |

Focused run, exact output:

```
$ PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q \
    tests/test_acceptance_benchmark.py \
    tests/test_source_analysis_integration.py \
    tests/test_program_acceptance.py
... (see section 6 for the matrix run)
```

The individual runs during development were `12 passed`, `18 passed, 1 skipped`
and `9 passed` respectively.

---

## 2. Full chain trace (E3)

Every hop below is a real symbol at the named line in the current tree. Call
chain A is the durable scheduler path; Call chain B is the Studio
single-operation path. Both converge on the same shared driver.

### Call chain A — supervisor → scheduler → driver → evidence

| # | Hop | Location |
|---|---|---|
| 1 | launch request is written durably | `bugbounty/run_supervisor/state.py:195` `write_launch_request` |
| 2 | supervisor pass starts launched campaigns | `bugbounty/run_supervisor/daemon.py:567` `_start_launched_campaigns` |
| 3 | plan is built from program/scope evidence | `agent/autonomous_launch.py:1041` `prepare_launch_plan` |
| 4 | plan becomes a bounded scheduler run | `agent/autonomous_launch.py:1076` `launch_from_plan` |
| 5 | scheduler claims, launches, runs | `agent/campaign_scheduler.py:677` `CampaignScheduler`; `:731` `claim_campaign`; `:1302` `launch`; `:1416` `run` |
| 6 | production collaborators are the only outside seam | `agent/autonomous_launch.py:268` `ProductionCollaborators`; `:578` `execute_target_facing` |
| 7 | the one shared driver | `agent/campaign_preparation.py:2509` `execute_authorized_operation` |
| 8 | Guardian registers the envelope and authorizes | `agent/guardian.py:134` `register_envelope`; `:216` `check_authorization` |
| 9 | sixteen gates evaluate | `agent/campaign_manager.py:1572` `execute` |
| 10 | bounded lifecycle wraps the run | `agent/campaign_lifecycle.py:425` `BoundedCampaignCoordinator` |
| 11 | the frozen runner issues the request | `agent/live_validation.py:143` `LiveValidationRunner` |
| 12 | retained evidence, redacted | `agent/live_evidence_retention.py:116` `LiveEvidenceRetention` |
| 13 | the scheduler absorbs the outcome | `agent/campaign_scheduler.py:4137` `_absorb` |

Contracts on that path: `agent/campaign_authorization_envelope.py:132`
`EnvelopeIssuanceAuthority`, `:179` `CampaignAuthorizationEnvelope`, `:537`
`EnvelopeOperationRequest`, `:552` `validate_campaign_envelope`; the approved
operation identity is `agent/campaign_scheduler.py:582` `operation_fingerprint`
(domain tag `bbh-scheduled-operation-v1`).

### Call chain B — Studio → driver

| # | Hop | Location |
|---|---|---|
| 1 | HTTP action dispatch | `bugbounty/gui/api.py:3581` `perform_action`; route table `:3615` |
| 2 | `execute` with a studio `slug` | `bugbounty/gui/api.py:4652` `_execute` → `:4675` `_execute_studio` |
| 3 | prepared campaign reload | `bugbounty/gui/api.py:4679` `load_prepared` |
| 4 | exact final approval check | `bugbounty/gui/api.py:4686` `execution_approval_valid` |
| 5 | current-scope revalidation | `bugbounty/gui/api.py:4710` `validate_root_current_scope` |
| 6 | runner resolution from the persisted authorization | `bugbounty/gui/api.py:4718` `resolve_live_runner` |
| 7 | the same shared driver | `bugbounty/gui/api.py:4745` → `campaign_preparation.execute_authorized_operation` → hops 8–13 above |

### What the trace established, and the one broken hop

* The chain exists and is exercised offline: `tests/test_supervisor_launch_integration.py`
  (11 tests), `tests/test_phase31_local_end_to_end.py` (6 tests),
  `tests/test_multi_class_end_to_end.py::test_real_phase31_cross_family_chain_restart_and_guardian`,
  and `tests/test_no_private_broker.py` (5 structural tests) all pass in the
  full-suite run.
* **Hop B5 is blocked with the project's own scope evidence.** The cached
  authoritative scope for program 13291 is `coverage="url_assets"` (the
  project's own fixture and reader produce that shape), while
  `validate_root_current_scope` (`agent/autonomous_launch.py:232`) requires
  `coverage == "all"`. The Studio execution therefore raises
  `AuthorizationMissing` before `execute_authorized_operation`, and the handler
  does not catch it (no `try` around line 4710), so the refusal escapes as an
  exception rather than the structured `missing_authority` shape the rest of
  the handler uses. Both behaviours are pinned by
  `tests/test_program_acceptance.py`:
  * `test_a4_studio_execution_with_url_only_scope_is_refused_before_the_driver`
    (the truthful refusal),
  * `test_a4_the_gui_wiring_reaches_the_driver_with_full_coverage_evidence`
    (the wiring proof, with an explicitly synthetic full-coverage read).
  The wiring is complete; the deployable path needs a real full-coverage
  authority read (section 9, prerequisite P-2).

---

## 3. Deterministic application-security benchmark

Harness: `tools/acceptance_benchmark.py` + `tools/benchmark_fixtures.py`.
Final run:

```
$ python tools/acceptance_benchmark.py \
      --output artifacts/acceptance_w6_final --passes 2
W6 BENCHMARK bbh-w6-acceptance-benchmark-v1
cases: 37  apps: 6  wstg: 15
observation precision: 0.857143  recall: 1.0  fp_rate: 0.153846
signals emitted: 14  security-relevant: 9  candidate promotions: 0
reproduction: 1.0 (30/30 outcomes)
deterministic: True
report: artifacts/acceptance_w6_final/benchmark-report.json
```

### Corpus

| App | Shape | Intended |
|---|---|---|
| `spa-vulnerable` | SPA shell + ES module; the client writes an HTML fragment with `innerHTML`; REST object read | raw reflection; cross-tenant object allowed |
| `spa-fixed` | same surface | HTML-encoded output; cross-tenant object denied (404) |
| `rest-vulnerable` | multi-tenant JSON API, two synthetic tenants, populated resources, pagination, redirect, errors, export, session token, OpenAPI | SQL error signature; bcrypt credential field; alg:none token; external redirect; traceback; admin path in schema |
| `rest-fixed` | same surface | generic responses; one-path schema; pinned redirect |
| `negative` | correct authorization/encoding throughout | no intended signal |
| `misleading` | differences that are not security findings | JSON reflection, wording-only error delta, internal login redirect, `ACAO:*` without credentials, timing jitter, HTML where a schema is expected, `Access denied` on a 200 |

37 cases: **23 family-indicator**, **7 oracle** (object scoping, duplicate
binding), **7 declared coverage**. WSTG classes exercised: `WSTG-ATHZ-04`,
`WSTG-CLNT-04`, `WSTG-ERRH-01`, `WSTG-INFO-05`, `WSTG-INPV-01`, `WSTG-INPV-04`,
`WSTG-INPV-05`, `WSTG-SESS-01`.

### Metrics (declared vocabulary is in the harness docstring)

| Metric | Value | Basis |
|---|---|---|
| Observation precision | **0.857** (12 TP / 2 FP) | family + oracle agreed with ground truth |
| Observation recall | **1.000** (12/12) | no missed positive |
| False-positive rate | **0.154** (2/13 signal-class negatives) | emitted signal where the truth is no signal; the three duplicate-binding cases are scored by exact outcome, not in this denominator |
| Security-signal precision | **0.643** (9/14) | emitted signals that are security-relevant, including the deliberately misleading ones |
| Oracle exact match | **7/7** | object scoping + duplicate binding |
| Violation precision | **1.000** (2 TP / 0 FP) | object-access oracle only |
| Independent reproduction | **1.000** (30/30 outcomes; 30/30 observations `SAME`) | second pass, fresh state and client |
| Determinism | **True** | metric fields identical across passes |
| Requests | **46 executed / 46 planned** (1.00) | declared probe plan |
| State growth | **32 files / 35,207 bytes per pass** | real `capture_response_observation` writes |
| Capability utilization | **6/6 applicable**, **6/16 registered** (0.375) | mapped capability ids only |
| Operator interventions | **0** per campaign | unattended corpus |
| Time to first supported security signal | SPA-vulnerable **1 request**; REST-vulnerable **1**; misleading **3**; SPA-fixed / REST-fixed / negative **None** | first ground-truth-agreeing, security-relevant signal |

### The two false positives are real and are not excused

The harness leaves them in the report, itemizes them in
`metrics.signals.non_security`, and a test (`test_false_positives_stay_visible`)
fails if a future change quietly reclassifies them:

1. **`misleading-reflect-json`** — a JSON API echoes the marker; the reflection
   analyzer reports `indicator_observed` with `context="unknown"`,
   `encoding="none"`, `confidence=0.45`. There is no HTML/JS sink context, so a
   security-relevant XSS indicator is not supported. The analyzer entry does not
   gate on content type; the upstream dispatch is the only content-type gate.
2. **`misleading-sqli-access-denied`** — a generic `Access denied` message on a
   200 response matches the SQL analyzer's MySQL `permission_error` signature
   (`agent/sqli_error_based_profile.py:59`). No database error exists.

Three further misleading cases emit the indicator their contract promises while
being non-security: a wording-only error delta, an internal login redirect, and
a schema on the fixed app. They lower `security-signal precision` and are
reported, not hidden.

### Instrument corrections made during validation (disclosed)

* The first reflected-XSS marker was purely alphanumeric, so HTML encoding did
  not change its bytes; the "encoded" fixture was reported as raw reflection.
  That was an instrument defect. The marker now carries `<x>`, and the encoded
  fixture no longer contains it. The system-level lesson: a marker without
  sink-significant characters cannot establish encoding behaviour.
* The capture path retains only an **absolute** `Location`; a relative
  `/home` baseline produced no `redirect_target`, making the pair
  `INDETERMINATE`. The fixture now emits absolute Locations (the form real
  deployments commonly use), and the relative-Location limitation is recorded
  here as a system limitation, not removed from the record.
* The open-redirect analyzer refuses a bare `verdict` string: the differential
  record must carry the compared destinations (`_redirect_delta`). The harness
  now passes the real observation records.

### Limitations

* This measures the **analysis layer** the campaign path uses
  (`analyze_family_evidence`, the differential oracles,
  `capture_response_observation`). It does not measure the envelope/guardian/
  approval machinery; that is the acceptance matrix's job (section 6).
* The harness does not run the candidate chain; `candidate_promotions` is 0 by
  construction. An indicator or verdict is an observation, not a candidate
  finding (`agent/candidate_finding.py` sets `independently_validated=False`).
* Fixture principals are synthetic bearer labels scoped to `127.0.0.1`; they are
  never resolved through the operator store. No finding, authority or approval
  is created.
* Timing is recorded but not used for scoring; determinism is asserted on
  statuses, facts and observations, not wall clock.

---

## 4. Source-assisted research (local and offline)

Integration: `tools/verify_source_analysis.py`; rules:
`tools/semgrep_rules/w6-source-hypotheses.yml`.

**Semgrep evaluation — performed, with a hard performance limit.**

* Installed into an **isolated** venv (`%TEMP%\bbh-semgrep-venv`), version
  **1.187.0**; the project environment was not modified.
* Runs with `--metrics off --disable-version-check` and a local ruleset; no
  registry config, no source upload.
* On a 19-line Flask corpus the six rules produced exactly the three intended
  findings: XSS (line 7), CWE-639 object lookup (line 12), CWE-601 redirect
  (line 17). SARIF parsed; all three were AST-linked to their real routes and
  parameters:

```
xss_reflection   cap=controlled_reflection_context_observation route=/search param=q
access_control   cap=controlled_principal_differential_observation route=/item param=id
open_redirect    cap=controlled_evidence_parameter_observation route=/go param=next
```

* Every requirement carries `verdict="unverified_hypothesis"`;
  `RuntimeEvidenceRequirement.__post_init__` refuses any other value, and a test
  asserts no serialized requirement contains a confirmation.
* **Performance limitation, measured:** one warm scan of that 19-line file took
  **333 seconds** on this host (large native core + real-time scanning). A
  repository-scale Semgrep run was therefore **not performed** and is not
  claimed. The integration imposes a timeout and reports
  `timed_out`/`tool_unavailable` rather than an empty result.

**CodeQL — integration implemented, tool absent.**

* `codeql` is not installed. The module implements database creation and
  analysis, and **refuses** a query spec that is not a local path unless the
  operator explicitly authorizes a network fetch (`--allow-network-fetch`).
  No CodeQL evaluation was performed; the exact unblock is in section 9.

**SAFETY properties proven by tests:** out-of-root SARIF locations are refused
and recorded (never read); an unlinkable finding is `unlinked` with the reason,
never guessed; families with no production capability (`cors_misconfiguration`,
`path_traversal`, `hardcoded_secret`) are `blocked` with the code's own reason;
a missing analyzer is `tool_unavailable` with an unblock.

---

## 5. Independent acceptance matrix

Run: `python tools/verify_program_acceptance.py --output artifacts/acceptance_w6_matrix.json
--full-suite-log .baseline_2026-11-29_w6_full.log --secret-scan <paths>`.

| ID | Status | Owner | Evidence |
|---|---|---|---|
| A1 | **PASS** | W6 | passed=8481 skipped=7 failed=0 errors=0 |
| A2 | **PASS** | W6 | PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest |
| A3 | **PASS** | W6 | ================================================================================ |
| A4 | **BLOCKED** | W1 | full-coverage current scope evidence (or a live authority read): the project's cached s... |
| A5 | **PASS** | W6 | 2 passed in 8.53s |
| A6 | **PASS** | W6 | 2 passed in 4.25s |
| A7 | **PASS** | W6 | 5 passed in 1.70s |
| A8 | **PASS** | W6 | 75 files scanned; 0 with credential-shaped text |
| A9 | **BLOCKED** | W6 | --changed-paths plus a version-controlled tree; the working tree is untracked (B-1), so... |
| A10 | **MANUAL** | W6 | STATUS.md and BLOCKERS.md are read by a human; the gate cannot decide whether a sentenc... |
| B1 | **PASS** | W1 | 1 passed in 4.02s |
| B2 | **PASS** | W1 | 1 passed in 4.05s |
| B3 | **PASS** | W1 | 2 passed in 1.79s |
| B4 | **PASS** | W1 | 5 passed in 2.74s |
| B5 | **PASS** | W1 | 159 passed in 47.01s |
| B6 | **PASS** | W1 | 23 passed in 3.45s |
| B7 | **PASS** | W1 | 3 passed in 28.89s |
| C1 | **PASS** | W2 | 1 passed in 1.17s |
| C2 | **PASS** | W2 | 1 passed in 0.92s |
| C3 | **PASS** | W1 | 2 passed in 4.73s |
| C4 | **PASS** | W1 | 1 passed in 1.19s |
| C5 | **PASS** | W1 | 1 passed in 3.61s |
| C6 | **PASS** | W1 | 1 passed in 19.02s |
| C7 | **PASS** | W1 | 2 passed in 4.87s |
| C8 | **PASS** | W1 | 38 passed in 1.25s |
| D1 | **PASS** | W5 | 8 passed in 3.41s |
| D2 | **BLOCKED** | W5 | an integrity-critical diff against a known baseline; the tree is untracked (B-1) |
| D3 | **PASS** | W5 | PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest |
| D4 | **PASS** | W5 | 17 passed in 36.77s |
| E1 | **BLOCKED** | W6 | dependencies: {'A1': 'PASS', 'A2': 'PASS', 'A3': 'PASS', 'A4': 'BLOCKED', 'A5': 'PASS',... |
| E2 | **PASS** | W6 | baseline 8180 passed / 6 skipped / 0 failed; delta: passed +301, skipped +1 |
| E3 | **PASS** | W6 | ok |
| F1 | **PASS** | W1 | 1 passed in 2.25s |
| F2 | **PASS** | W1 | 1 passed in 1.17s |
| F3 | **PASS** | W2 | 1 passed in 1.01s |
| F4 | **PASS** | W1 | 1 passed in 1.08s |
| F5 | **PASS** | W1 | 1 passed in 3.60s |
| F6 | **PASS** | W1 | 1 passed in 1.64s |
| F7 | **PASS** | W1 | 22 passed in 1.06s |
| F8 | **PASS** | W1 | 1 passed in 1.54s |
| F9 | **PASS** | W1 | 1 passed in 1.67s |

**Counts: {"BLOCKED": 4, "MANUAL": 1, "PASS": 36}.** Accepted: 36 of 41.

### Reading the matrix

* **A1** — the full suite reported `8481 passed, 7 skipped, 0 failed, 0 errors`.
  The delta from the 8180/6/0 baseline is itemized under E2: +301 passing
  tests and +1 skip. W6 contributes 39 passing tests and 1 conditional
  skip; the other +262 passing tests belong to workstreams integrated at
  the same tree state.
* **A3** — the validator printed `Total issues: 0`; the matrix detail line
  shows its trailing separator, not the result, so the raw output is cited
  in section 1 / `.baseline_2026-11-29_w6_full.log`.
* **A4 and E1 are blocked, not failed.** The wiring is proven with a
  synthetic full-coverage scope record; the deployable route refuses with
  the project's own `url_assets` evidence (B-8/B-9). E1 correctly refuses
  to call a re-run complete while one dependency is blocked.
* **A9 and D2 are blocked by B-1.** No mechanical changed-path list or
  integrity-critical diff can be derived from an untracked tree.
* **A10 is manual.** A gate cannot decide whether prose is honest, and
  this report does not pretend otherwise.
* **F1–F9 pass as offline properties**, not as the §6 deliverable. No
  operator-approved campaign exists; the matrix prints that as
  `campaign deliverable: NOT PREPARED` and no cell contradicts it.

### Per-criterion notes that matter for acceptance

* **B5 (159 passed)** exercises refusing cases for the gate families; it does
  not assert a one-to-one map of all sixteen gates to sixteen tests. Counted
  as the best available evidence, not as gate-by-gate completeness.
* **C8 (38 passed)** covers the readiness module and its contract; the
  execution-path consumption is itemized under F7, not independently
  re-derived here.
* **D1 (8 passed)** covers Guardian participation and the execution-path
  invariant. D2 remains the diff review, and it is blocked.

### Campaign deliverable status

One bounded, operator-approved authenticated campaign prepared through Campaign Studio (PROGRAM_PLAN.md section 6). Not prepared at this tree state: it requires a program-declared in-scope asset, two distinct isolated principals, an exact operation fingerprint, a budget, rate limits, stop conditions, and a pending fingerprint-bound approval. No live target may be contacted during preparation.


---

## 6. Real offline reproduction evidence

1. **Benchmark reproduction:** two full passes, fresh state roots and clients;
   30/30 outcomes identical and 30/30 retained observations `SAME` under the
   real `compare_response_observations`. `deterministic: true`.
2. **Phase 31 local end-to-end:** `tests/test_phase31_local_end_to_end.py`
   completes a real request→gates→budget→runner→retention cycle against local
   HTTPS on `127.0.0.1:443` with a suite-generated certificate (6 tests, run in
   the full suite). No external destination is contacted; the suite's own
   socket guard records every connection.
3. **Studio wiring (A4):** `tests/test_program_acceptance.py` drives
   `prepare → issue → approve → execute` through `GuiApi.perform_action` and
   proves `_execute_studio` reaches `execute_authorized_operation` with a real
   envelope and a runner whose network call is the only replacement. The same
   file pins the truthful refusal when scope coverage is not full.
4. **No broker:** `tests/test_no_private_broker.py` proves no chain module
   imports a broker/queue/database client, the state half owns no transport,
   and there is exactly one transport seam with an injectable opener.

---

## 7. Operator-approved real-campaign results

**None available.** No operator-approved authenticated campaign was prepared or
executed during this acceptance, and none is simulated. `PROGRAM_PLAN.md §6`
requires a program-declared in-scope asset, distinct isolated principals, an
exact operation fingerprint, a budget, rate limits, stop conditions, and a
pending fingerprint-bound approval. Section 9 lists the exact prerequisites.
A green offline matrix must not be read as a campaign result.

---

## 8. Unresolved gaps

### P0 — blocks the program's stated objective

* **G-1 Studio execution is blocked by the scope-coverage precondition.** The
  cached authoritative scope for the prepared program is `url_assets`; the
  execution gate requires `all`. Consequence: the GUI path cannot execute a
  prepared operation even with a valid envelope and approval. Fix options:
  persist full-coverage evidence at preparation, or make the gate accept a
  declared scope-coverage basis without weakening the asset comparison
  (`agent/autonomous_launch.py:232`). Reported to W1 via the queue.
* **G-2 The scope refusal escapes unshaped.** `_execute_studio` raises
  `AuthorizationMissing` out of `perform_action`; the handler's other refusals
  return a `missing_authority` projection. A refusal that looks like a crash is
  not a truthful operator state. Fix: catch it at
  `bugbounty/gui/api.py:4710` and project it.
* **G-3 No prepared operator-approved campaign exists** (the §6 deliverable).
  This is expected at the current integration stage and is not disguised as
  done.

### P1 — blocks a workstream or a claim

* **G-4 Independent candidate verification remains unwired** (`BLOCKERS.md`
  B-5/B-6): `candidate_finding` never sets `independently_validated`, and no
  fresh second authority exists. The benchmark therefore reports zero
  candidate promotions and the program must continue to call its outputs
  candidates.
* **G-5 Two measured analyzer-layer false positives** (JSON reflection;
  `Access denied` matching a SQL error signature). Both are precision defects
  in modules W6 does not own. A candidate path that treats an indicator as
  coverage will surface them.
* **G-6 CORS and path traversal have no production capability** — the
  analyzer returns `unsupported` because no capability attests the exact Origin
  or an authorized traversal payload. They are declared applicable-but-untested
  (WSTG-CLNT-11, WSTG-ATHZ-01), not passed.
* **G-7 Source analysis is not proven at repository scale** (Semgrep 333 s for
  19 lines; CodeQL absent). The mapping and containment are tested; the
  end-to-end repository evaluation is not.

### P2 — constrains a method

* **G-8 Relative `Location` values are not retained**, so a relative-baseline
  redirect pair is `INDETERMINATE`. Real, measured, and left in the record.
* **G-9 `A9` (ownership) and `D2` (gate diff review) are blocked by B-1**: the
  working tree is untracked, so a mechanical changed-path list and an
  integrity-critical diff cannot be derived. Ownership claims exist and are
  append-only; that is not the same as a proven diff.
* **G-10 Semgrep's rule ids are prefixed with the config path**
  (`tools.semgrep_rules.w6-…`); the mapper handles it, but rule-id stability
  depends on how the ruleset is invoked. Recorded for future automation.
* **G-11 The `pytest-timeout` and Smart App Control constraints remain**
  (`BLOCKERS.md` B-3/B-4). The full suite is run without `--timeout`, and
  `PYTEST_ADDOPTS="-p no:hypothesispytest"` is mandatory. (Smart App Control is
  currently `Off` on this host; Semgrep's core runs. The earlier `hypothesis`
  blocker was not re-tested because no test requires it.)

---

## 9. Exact external prerequisites

| # | Prerequisite | Unblocks |
|---|---|---|
| P-1 | Operator commits the working tree (at least `agent/`, `ingestion/`, `models/`, `state/`, `config/`, `tools/`, `tests/`) on a branch | A9, D2; a mechanical diff and rollback (B-1) |
| P-2 | A **full-coverage** current-scope authority read for the target program, persisted as the studio cache (or a live read at execution) | A4 and the GUI execution route (G-1) |
| P-3 | The operator's exact, fingerprint-bound approval for one bounded authenticated operation, with two distinct isolated principals and a valid test state | The §6 campaign deliverable; C2/C6/F* in deployment |
| P-4 | CodeQL CLI on PATH plus a **local** query pack (or explicit authorization for a network fetch) | The CodeQL half of the source-analysis evaluation (G-7) |
| P-5 | Exclude the Semgrep venv/core from real-time AV scanning, or run it on Linux/WSL | Repository-scale taint analysis (G-7) |
| P-6 | A fix by the owning workstreams for G-1/G-2 and the two analyzer precision defects (G-5) | A4, and a candidate surface that does not carry known false positives |

---

## 10. Readiness verdict

**NOT PRODUCTION-READY for authenticated research.** The acceptance matrix
records **36 PASS, 4 BLOCKED (A4, A9, D2, E1), 1 MANUAL (A10), 0 FAIL**. The
offline foundation is real and largely proven: the canonical chain exists at the
cited lines, the sixteen-gate manager and Guardian ordering are exercised, the
Phase 31 cycle completes locally, there is no private broker, test-state
readiness and the semantic contracts have landed with tests, and the benchmark,
source-analysis integration and acceptance matrix are deterministic and
reproducible.

It is not ready because the objective is *authenticated research from Studio*,
and at this tree state:

1. the Studio execution route cannot execute a prepared operation with the
   project's own scope evidence (G-1), and its refusal escapes as an exception
   (G-2);
2. no operator-approved campaign has been prepared (G-3);
3. independent candidate verification is still unwired (G-4);
4. the analyzer layer has two measured false positives (G-5) and two WSTG
   classes with no production capability (G-6);
5. source-assisted research is integrated and safe but not evaluated at
   repository scale (G-7).

Approving production readiness on the strength of the green offline tests would
repeat the exact error this program was created to prevent. The correct next
step is small and concrete: fix G-1/G-2, obtain P-2, then prepare the §6
campaign and mark it `awaiting_approval`, not executed.

---

## 11. Commands used (reproduction)

```
python tools/check_phase31_frozen_fingerprints.py
python tools/memory_integrity_validator.py
python tools/acceptance_benchmark.py --output artifacts/acceptance_w6_final --passes 2
python tools/verify_source_analysis.py \
    --root artifacts/w6_src_probe --sarif artifacts/w6_src_probe/out.sarif \
    --no-run --output artifacts/source_analysis_probe
python tools/verify_program_acceptance.py --output <path> --full-suite-log <log>
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q
```

Artifacts: `artifacts/acceptance_w6_final/benchmark-report.json`,
`artifacts/source_analysis_probe/source-analysis-report.json`,
`.baseline_2026-11-29_w6_full.log`.

---

## 12. End-to-end acceptance element map

The program's own A–F criteria do not enumerate every element the mission
requested, so each requested element is mapped here to its evidence and its
truthful status. "Suite" means the full-suite run in section 5; it is a pass,
not an independent re-derivation.

| Requested element | Evidence | Status |
|---|---|---|
| Anonymous campaign launch | 30 result-bearing benchmark probes are unauthenticated loopback GETs; no live anonymous campaign was launched | **PARTIAL — fixture level only** |
| Authenticated campaign launch | A4 wiring test with fixture bearer identities; deployable Studio route | **BLOCKED (G-1, G-2)** |
| Populated test-state readiness | `tests/test_test_state_readiness.py` (22) and `tests/test_test_state_readiness_contract.py` (14) | **PASS (offline)** |
| Browser discovery | `tests/test_browser_discovery.py` skips without an optional browser backend; no browser was driven | **NOT VERIFIED** |
| API discovery | Benchmark `api_schema` probe: OpenAPI document detected, path count extracted (2 vs 1); HTML at the schema path is `inconclusive` | **PASS (analyzer layer)** |
| Adaptive follow-ups | `tests/test_behavioral_follow_up.py`, `test_evidence_follow_up_derivation.py`, `test_reachable_follow_up_derivation.py` | **PASS (suite)** |
| Semantic comparisons and chains | `tests/test_multi_class_end_to_end.py`, `test_semantic_contracts.py`, `test_chain_*.py`; benchmark 30/30 comparisons reproduced | **PASS (suite + benchmark)** |
| Candidate verification | `tests/test_independent_reproduction.py` mechanics pass; confirmation needs a fresh second authority (`BLOCKERS.md` B-5/B-6); benchmark `candidate_promotions=0` | **BLOCKED** |
| Stop / restart / recovery | A5, C7 and D4 evidence | **PASS (suite)** unless the matrix says otherwise |
| No duplicate requests | A6 evidence; benchmark 46 executed / 46 planned | **PASS** |
| Secret containment | A8 scan; credential-boundary and redaction tests in the suite; no fixture token appears in the benchmark report (asserted) | **PASS (scan)** |
| Truthful GUI status | B7 evidence and `tests/test_gui_execute_refusal.py`; the scope refusal is the exception | **PARTIAL (G-2)** |
