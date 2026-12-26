# Engineering verification report — 2026-11-20

Verification of the end-to-end integration described in
`ENGINEERING_AUDIT_2026-11-20.md` and `ENGINEERING_REPAIR_2026-11-20.md`.
All tests were offline. No live HackerOne request, authorization, approval,
credential or second context was invented.

## 1. Baseline and final repository state

- Branch `master`, HEAD `0903a528a395312990507ec71b986ff75156c165`, unchanged.
- Baseline before this task: **7963 passed / 5 skipped / 0 failed**, 32
  subtests passed, 35 warnings, exit 0, 1029.54s.
- Final full regression: **7988 passed / 5 skipped / 0 failed**, 32 subtests
  passed, 35 warnings, exit 0, 915.10s.
- Frozen Phase 31: **6/6 match**, with no artifact changed and no re-pin.
- Memory integrity: **0 errors / 0 warnings**.
- Existing user changes were preserved. No commit or history rewrite occurred.

## 2. Real independent-reproduction evidence

`tests/test_independent_reproduction.py`: **25 passed**, real HTTPS loopback
execution, not a simulator or mocked transport.

| Case | Evidence |
|---|---|
| Supported | Two original authenticated observations produce a candidate; GUI approval creates intent only; supervisor executes two fresh second-pass roots through the real driver, merges `SUPPORTED`, one confirmation and report/export/console records. |
| Refuted | The second application returns identical normalized records for both principals; two real requests produce `REFUTED`, with no confirmation. |
| Inconclusive | A real 401 on one reproduction side yields `INCONCLUSIVE`, not refutation or confirmation. |
| Blocked | Original authorization reuse, missing final approval and missing comparator each stop before any reproduction request. |
| Restart/idempotence | A durable interrupted outcome merges without another request and without duplicate confirmation. |
| Conflict/monotonicity | A later blocked attempt does not downgrade confirmation; unrelated later observations preserve it. |
| Readiness | Cached scope is used without network; missing cache is a blocker, not an implicit fetch. |
| Export/console | Candidate bundle is allowlisted; console reads the same launched state. |
| Boundaries | All destinations are loopback and synthetic password material is absent from durable/public records. |

## 3. Focused compatibility and integration set

The exact final command covers the new reproduction suite plus the 2026-11-19
repairs, candidates, chains, scheduler/campaigns, GUI contracts, integrated
authentication, principal differentials, Phase 31 local execution, Guardian,
credential transport, secret canaries and scope shapes.

Result: **459 passed**, exit 0, 304.84s. Log:
`.focused_all_2026-11-20.log`.

The API contract changes were deliberate: one new verification action and two
new read routes. The catalogue and route-count tests were updated, and missing
candidate IDs return 404.

## 4. Full regression

Command:

```bash
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest tests -q --tb=short
```

Result: **7988 passed, 5 skipped, 0 failed, 0 errors**, 32 subtests passed,
35 warnings, exit 0, 915.10s. Log:
`.final_verification_all_2026-11-20.log`.

## 5. Independent engineering review

The first reviewer returned **DO-NOT-SHIP** on nine integration defects:
supervisor wake-up, derivation timing, recovery evidence validation, reference
independence, normalization, intent-only GUI scope behavior, retries, conflict
handling, and export sanitization. All were repaired with production-path
regressions. The reproduction file now has **25 passing tests** and the focused
compatibility set has **459 passing tests**.

**Final re-review:** after the reconciliation, exact-binding, GUI retry and
original-provenance fixes, the reviewer returned **“No unresolved critical
defects… SHIP.”**

## 6. Authorization and integrity boundaries

- The frozen six artifacts are unchanged and match the manifest **6/6**.
- The second pass requires distinct operator-supplied approval, authorization
  and final-approval references; original references and authorization IDs are
  refused.
- Every reproduction step uses a fresh root, a one-request budget, explicit
  final-approval validation, the existing shared driver and frozen runner.
- Supported/refuted merge requires real request counts, distinct roots,
  non-original authorization and retained observation digests. A simulator
  cannot satisfy that schema.
- Only `SUPPORTED` can create `CONFIRMED_FINDING`, and it means the candidate's
  normalized observation was independently reproduced. It is not automatically
  a bounty-grade vulnerability verdict.
- Credential references are opaque identifiers only; no credential value is
  accepted or exported. Export is allowlisted, not a relabeled full report.

## 7. Answers to the mission questions

### Can the user operate the entire platform through Operator Console?

**Yes, through the integrated Operator Console → Campaign Studio launch path.**
Console cards link to `#/studio/campaign/<id>`, which is the same durable
scheduler/supervisor controller. Run-store and CampaignManager workflows remain
separate and are not misrepresented as interchangeable.

### Does one action launch the actual end-to-end campaign?

**Yes.** `launch_campaign` writes one durable launch request; the supervisor
executes the real planner/scheduler/evidence/chain/candidate lifecycle in bounded
ticks. Independent reproduction is a separate explicit authorization decision,
not silently bundled into that authority.

### Which existing capabilities are genuinely used?

Program/scope ingestion, planner, supervisor, scheduler, Guardian, preparation,
issuance, final approval, credential leases, frozen runner, response retention,
behavioral/differential analysis, chain discovery/composition, candidate
finding, reporting, pause/resume/stop, GUI and console aggregation. The new
second pass consumes the candidate recipe and executes it through those same
services. `controlled_verification.py`'s simulator is deliberately unused.

### Is independent reproduction implemented and operational?

**Implemented and operational offline for `principal_differential_v1`.** It is
not merely simulated: the tests execute real authenticated loopback requests
through the production driver and persist all four outcomes. Other candidate
shapes without deterministic comparators or exact inputs are honestly
`BLOCKED`.

### Which real-program prerequisites remain?

A real persisted candidate and complete recipe; fresh exact-target scope and
unexpired envelope; valid final approval; a distinct second authorization
context; resolvable authorized credential references and account-owner consent;
and an actual second-pass durable outcome. Booking.com currently has no real
candidate to reproduce, all original envelopes are expired, and no current
second context/final approval exists.

### What exact steps must the operator perform to launch the first authorized real campaign?

Follow `docs/OPERATOR_RUNBOOK.md`: verify scope and prerequisites, open
`python -m bugbounty gui`, inspect **Check readiness**, start through Campaign
Studio, monitor and answer genuine inputs, provide all three issuance/final
approval references when required, then start independent reproduction with
fresh distinct second-pass references and inspect/export its durable outcome.

### Has a real vulnerability actually been independently reproduced?

**No.** Only a synthetic loopback differential has been independently
reproduced. That proves implementation and integration, not a real-program
vulnerability, `LIVE_VERIFIED`, or real-program `INDEPENDENTLY_VERIFIED`.

## 8. Remaining limitations and exact next action

- Real-program validation remains blocked until the operator supplies the
  prerequisites above and a real candidate exists. Do not reuse expired
  envelopes or promote earlier indistinguishable responses.
- Other candidate shapes need their own deterministic comparators; until then
  they remain blocked, never promoted.
- **Final result:** 25 independent-reproduction tests, 459 focused tests and
  **7988 full-regression tests pass**; the independent reviewer reports
  **“No unresolved critical defects… SHIP.”** Real-program independent
  verification remains unproven and operator-gated.

The exact operator procedure and readiness checklist are in
`docs/OPERATOR_RUNBOOK.md`.

## 9. Live-acceptance verification addendum — 2026-11-21

The subsequent operator-approved Booking.com acceptance issued **two** real,
authorized GETs through the production path. It retained distinct-principal
observations under separate prepared roots, manager campaigns, and
authorizations. Their raw digests differed, but CSP-nonce normalization made
the bounded previews identical. No candidate was produced and no independent
reproduction was applicable or attempted. This is not a vulnerability finding
or a clean bill of safety. Full evidence: `LIVE_ACCEPTANCE_2026-11-21.md`.

### Final results after all acceptance/review repairs

| Gate | Result |
|---|---|
| Real independent-reproduction integration | **29 passed**, including normalized-identical originals, exact request-snapshot validation, and actual Guardian ALLOW/REFUSED journal forwarding. |
| Comprehensive focused integration | **715 passed / 0 failed**, 364.04s; `.focused_live_acceptance_final_2026-11-21.log`. |
| Full regression | **8003 passed / 5 skipped / 0 failed**, 32 subtests passed, 35 warnings, exit 0, 926.88s; `.final_verification_live_acceptance_2026-11-21.log`. |
| Frozen Phase 31 | **6/6 match**, no artifact changed and no re-pin. |
| Memory integrity | **0 errors / 0 warnings**. |
| Independent read-only review | **SHIP** after the final capability-contract and rate-deferral repairs. |

The first full run in this addendum found **7999 passed / 5 skipped / 2 failed**:
the automatic-issuance fixture still used the former root key, and principal
planning had labeled an unresolved required-input operation class 3. The fixture
was keyed by operation fingerprint, and both principal operations now begin at
class-2 preparation until the existing operator-input path resolves them. Those
modules and the expanded focused set pass before the final full result above.

Review rounds also repaired demonstrated-chain starvation, disconnected reverse
walks, comparatorless principal candidates, unsupported capability contracts,
missing normalized support checks, stale request-snapshot approval, missing
Guardian/Solver journal forwarding, and stale/permanent rate-deferral identity.
The final reviewer found no remaining critical/major defect and returned SHIP.
No result here promotes the normalized-identical live pair to a candidate or an
independently reproduced vulnerability.
