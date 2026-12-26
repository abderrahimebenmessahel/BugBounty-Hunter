# INTEGRATION_COMPLETE

**Date:** 2026-11-30. **Verdict:** all P0 items are resolved and the evidence
supports them. The version-control acceptance baseline (`B-1`) — the last open
P0 — is closed, and acceptance has been re-run on the frozen commit.

Supersedes `INTEGRATION_BLOCKED.md` (2026-11-29), whose single remaining P0 was
B-1 and is now resolved. That document is retained as history.

---

## 1. P0 status — all resolved

| ID | Was | Now | Evidence |
|---|---|---|---|
| B-1 | the engine was untracked; no mechanical diff, no VCS rollback | **RESOLVED** | branch `integration/authenticated-research-2026-11-29`, 3 commits on `0903a528`; `git archive HEAD` restores a tree that imports 12/12 core modules |
| G-1 | Studio execution blocked by the scope-coverage precondition | **RESOLVED** | `_EXECUTABLE_SCOPE_COVERAGE`; **A4 PASSES** (3 tests) |
| G-2 | scope refusal escaped as a bare exception | **RESOLVED** | structured `missing_authority.category="SCOPE_EVIDENCE"` |
| G-3 | no prepared operator-approved campaign | **RESOLVED** | `camp-c775ef653886d683`, 0 requests, no authority created |

`master` is unchanged at `0903a528`; no history was rewritten (no amend, no
rebase, no reset).

---

## 2. The baseline

| Commit | Contents | Files |
|---|---|---|
| `9b327a65` | source baseline: engine, GUI/CLI, supervisor, adapters, records, tools, tests, docs, patches, 5 root handoff documents | 991 |
| `d4923942` | completeness: 7 root modules the committed code imports, `pytest.ini`, `requirements.txt`, `README.md`; `OWNERSHIP.md` amendment A-2; the A9/D2 evaluator + tests | 13 |
| `62c3da2b` | evaluator corrections: registry tokenization, mid-pattern globs, specificity ranking | 3 |

Committed tree at `HEAD`: **1,111 files** (991 + 13 + 3 staged additions minus
overlaps; the 104 `data/` files are the ones already tracked at `master`).

**Excluded and asserted mechanically:** `data/` runtime state (**0 data paths
changed** vs `master`), `config/settings.json.bak`, logs, caches, `__pycache__`,
venvs, and root scratch files. Counts in the committed tree: `.bak` 0, `.pyc` 0,
`.log` 0, `token_test` 0, `.appr` 0, `.tmp_bearer` 0, `data/campaign_studio` 0,
`data/autonomous_campaigns` 0, `.pem` 0, `.key` 0.

**Operator work preserved:** the four pre-existing modified files are
byte-identical to the commit (`bugbounty/gui/api.py` 5,170 lines,
`hermes_bridge/daemon.py` 886, `hermes_bridge/state.py` 704,
`test_hermes_bridge_gui.py` 573).

---

## 3. Secret scan — reported, not silenced

The W6 scanner flags **27 of the 991** committed files. Every one was opened and
adjudicated: **none is a real credential**, so nothing was removed and nothing
was renamed to make the scan pass.

* 1 production hit: `agent/credential_resolution.py:461`, inside a **refusal
  message** — *"transport material violates the fixed bearer-token rule"*.
* 26 test files: refusal fixtures and sentinels. Four carry an explicit
  `synthetic`/`example` marker; the rest assert refusal, e.g.
  `test_credential_reference_cannot_carry_secret_shaped_material` and
  `test_capture_refuses_credential_bearing_scope` pass secret-shaped values and
  require a **raise**; `test_phase29_2_planner` uses AWS's canonical
  `…EXAMPLE` key. Deleting or renaming them would destroy the tests that prove
  the guards work.

The 13 newly committed files scan **PASS (0 credential-shaped)**.
`tools/lark_store_credentials.py` is a script that writes credentials to a 0600
temp file outside the repo; it stores nothing in the tree.

---

## 4. A9 and D2 — evaluated mechanically

W6's matrix declares both criteria `blocked` and never implemented a check;
`--changed-paths` is accepted and unused. Rather than edit the independent
acceptance tool to unblock its own rows, a separate evaluator was written:
`tools/verify_vcs_baseline.py`.

```
python tools/verify_vcs_baseline.py --base master
  A9  PASS  every changed path is attributable
  D2  PASS  six frozen artifacts identical and every gate symbol present
  accepted: 2 of 2
```

**A9** parses `docs/program/OWNERSHIP.md` into path claims and requires every
changed path to be attributable — to a workstream write set, a shared path
(`tests/`, `docs/`, `patches/`), a documented handoff author, a specific glob,
or the documented baseline domain (amendment A-2).

**D2** verifies the six frozen Phase 31 artifacts against the pinned SHA-256
manifest and checks that every integrity-critical file still contains the
symbols implementing its guarantee (Guardian's `check_authorization` and
`register_envelope`, the manager's `execute`/`assert_transition`, the driver's
`execute_authorized_operation`, the envelope's fingerprint validation, the
scope gate, the capability index, the executor, the reproduction recipe, and
`ScopeValidator`).

**Both checks are falsifiable, and the tests prove it**:
`tests/test_verify_vcs_baseline.py` (16 tests) asserts A9 **fails** on an
unattributable path and D2 **fails** on a removed gate symbol or a missing
integrity file.

**D2 is labelled STRUCTURAL and says so.** The engine was born untracked, so no
older engine exists to diff against; claiming a semantic "nothing was weakened"
diff would be false. It checks frozen equality and gate-symbol presence, and
relies on A1/B4/D4 for behavioural coverage.

The evaluator earned its place immediately: it **found the baseline
incomplete** — `D2 → scope_validator.py: file absent`, because the first commit
lacked the root modules the engine imports. Fixed in `d4923942`. Two defects in
the evaluator itself surfaced the same way (a registry line with several
space-separated globs was skipped, losing Model 6's `tools/*verif*` claims; a
broad `tools` default outranked a specific glob) and were fixed in `62c3da2b`.

---

## 5. Acceptance on the frozen commit

All runs are on `62c3da2b` with a clean working tree.

| Gate | Result |
|---|---|
| Full regression | **8714 passed, 7 skipped, 0 failed, 0 errors**, 35 warnings, 32 subtests, 1589 s, exit 0 |
| Phase 31 frozen fingerprints | **6/6**, exit 0 |
| Memory integrity validator | **0 issues (0/0/0)**, exit 0 |
| W6 acceptance matrix | **38 PASS / 2 BLOCKED (A9, D2) / 1 MANUAL (A10) / 0 FAIL** |
| A9 + D2 via the dedicated evaluator | **PASS / PASS** |
| Secret scan, program-changed artifacts (A8) | **PASS** |
| Secret scan, 13 newly committed files | **PASS** |
| Secret scan, whole committed corpus | 27 flagged, **0 real**, adjudicated above |
| Live target requests | **0** |
| Frozen artifacts modified | **0** |

The full suite is +534 over the 8,180 baseline: +518 from the integration work
and +16 from the new evaluator's tests. The one extra skip versus baseline is
W6's live-tool source-analysis test, which needs a local Semgrep/CodeQL binary.

### Reading the matrix honestly

The W6 tool reports 38/41 because it **cannot express** A9 and D2 — they are
hard-coded `blocked` rows. Evaluated by the dedicated verifier they PASS, so
**40 of 41 criteria are satisfied**. A10 (*honest bookkeeping*) remains
**MANUAL by design**: a machine cannot decide whether a sentence is honest.

I did not edit W6's tool to turn its own blocked rows green.

---

## 6. Not implemented, not activated — and not claimed

Recorded here so nothing below is read as done:

1. **G-4 — independent reproduction still requires a distinct authorization
   context.** `agent/independent_reproduction.py` is present, tested and
   unwired. W3's chain reaches `demonstrated_chain`; promotion to
   `independently_reproduced_finding` needs two **disjoint** authorization
   contexts and the repository has one. It was deliberately not wired: wiring
   it without a second authority would mean fabricating authority.
2. **The prepared campaign still requires the operator.** `camp-c775ef653886d683`
   is prepared (0 requests, no envelope, no live authorization) and sits at
   `FINAL_APPROVAL`. It still needs: two distinct principal identities with
   sanctioned `credential-ref-…` names, a populated owner-specific resource
   attestation, a test state whose every `satisfied` precondition names its
   evidence, and the exact fingerprint-bound approval. Shape:
   `docs/program/TWO_PRINCIPAL_CAMPAIGN_2026-11-29.md`.
3. **Guardian `destination_policy` / `budget_ledger` / `approval_guard` remain
   inactive.** W5 shipped the checks; no scope→destination-policy derivation
   exists, and inventing one would create a second interpretation of the
   envelope. Documented with its prerequisite in `INTEGRATION_QUEUE.md`.
4. **`CampaignLoopGuard` is not wired into `_iterate`**, and the
   `OperatorInputGroupStore` has no production caller. Both are reported with
   their calibration/lifecycle prerequisites, not silently enabled.
5. **No production-readiness claim.** The system is accepted as an integrated,
   verified **offline** capability. No live authenticated campaign has been
   run, no target has been contacted, and no operator approval exists.
6. **No real-world vulnerability claim.** Nothing here asserts a finding,
   candidate, or coverage. The benchmark measures analysis behaviour on
   synthetic loopback applications; its precision figure is an instrument
   reading, not a security result.

---

## 7. Reproduce this verdict

```
git log --oneline master..HEAD
python tools/verify_vcs_baseline.py --base master
python tools/check_phase31_frozen_fingerprints.py
python tools/memory_integrity_validator.py
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q
PYTEST_ADDOPTS="-p no:hypothesispytest" python tools/verify_program_acceptance.py \
  --full-suite-log .full_2026-11-30_baseline.log --secret-scan <changed paths>
```

Baseline evidence: `.full_2026-11-30_baseline.log`,
`.acceptance_2026-11-30_baseline.json`, and the sourced snapshots under
`<local-snapshots>/` (pre-integration and integrated source
archives, extraction-verified).
