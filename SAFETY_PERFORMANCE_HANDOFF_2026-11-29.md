# Safety and Performance Handoff — 2026-11-29

**Scope delivered:** operational SolverBot runbooks, Guardian execution safety,
non-destructive state-size work, and durable operator-input grouping.

**Foundation gate:** `FOUNDATION_READY` was not present in the worktree or the
main repository at the start of this work. The engine at commit `0903a52`
(`agent/`, `bugbounty/`, 8,180 passing tests at baseline) was treated as the
foundation; this is recorded as a handoff fact, not silently assumed.

**No live target requests, no OAST deployment, no production-code editing.**
Every test in this delivery is offline. The canonical scheduler
(`agent/campaign_scheduler.py`) and the frozen Phase 31 artifacts were not
edited; two reviewable patches are provided under `patches/`.

---

## 1. Deliverables

| Area | Module / document | Tests |
|---|---|---|
| Runbooks | `agent/solver_runbooks.py` | `tests/test_solver_runbooks.py` |
| Fenced lease | `agent/worker_lease.py` | `tests/test_worker_lease.py` |
| Scheduler-level proof | `tests/test_scheduler_runbook_recovery.py` | 3 scenarios |
| Execution safety | `agent/execution_safety.py` | `tests/test_execution_safety.py` |
| State hygiene | `agent/state_hygiene.py` | `tests/test_state_hygiene.py` |
| No-progress guard | `agent/campaign_loop_guard.py` | `tests/test_campaign_loop_guard.py` |
| Operator groups | `agent/operator_input_groups.py` | `tests/test_operator_input_groups_and_hardening.py` |
| OAST design | `OAST_SECURITY_DESIGN.md` | design only |
| Integration patches | `patches/0001-*`, `patches/0002-*`, `patches/README.md` | validated by apply/revert |
| Measurement | `reports/state_hygiene_measurement_2026-11-29.json`, `tools/state_hygiene_measure.py` | real journal |

**141 new tests** across the seven new test files. Existing-module repairs are
listed in §6.

---

## 2. Operational SolverBot autonomy

### 2.1 Runbooks

`agent/solver_runbooks.py` provides one executable runbook per required family:

1. rate window and `Retry-After`;
2. transient transport;
3. expired session/credential;
4. envelope refresh;
5. stale roots / lost approvals;
6. worker lease and crash recovery;
7. ledger/state mismatch;
8. evidence corruption/quarantine;
9. duplicate execution / circuit breaker;
10. policy refusal (the catch-all that is never retried);
11. unknown (never retried).

Each definition contains all six sections the standard requires: `detection`,
`diagnosis`, `permitted_repairs`, `validation`, `escalation`,
`stop_conditions`, plus `auto_applicable`, a hard `max_attempts` and a
cooldown. `validate_runbook_contract()` mechanically checks that a prohibited
repair (`issue_authorization_envelope`, `record_approval`, `widen_scope`,
`raise_budget_without_authorization`, `delete_evidence`, `fabricate_evidence`,
`steal_live_lease`, `retry_policy_refusal`, `edit_production_code`) never
appears as permitted, and that policy families never carry a retry action.

**Hard rule proven by tests:** a policy word wins over a retryable word in the
same message. `"429 too many requests, and the authorization is missing"`
resolves to `POLICY_REFUSAL / STOP`, not a rate wait. Authorization, scope,
approval, envelope and budget failures are never classified as transient.

### 2.2 Scheduler-level failure repaired and resumed (no ZCode)

`tests/test_scheduler_runbook_recovery.py` drives a real `CampaignScheduler`
on a temporary data directory:

* a real campaign is launched and parked on exact approvals;
* a crashed writer leaves a torn `worker.json` (the scheduler's own reader
  would decode it as `{}` and hand the campaign to the next worker);
* the runbook returns `WORKER_LEASE_CRASH / QUARANTINE_LEASE_RECORD` with
  `stop=True, auto_applicable=False`;
* `WorkerLease.quarantine_corrupt()` copies the bytes aside, verifies the
  copy's SHA-256, and only then removes the original;
* a recovery worker claims token 1; `scheduler.adopt_worker_lease(...)` (when
  the patch is applied) verifies the generation; `scheduler.claim_campaign`
  succeeds; the patch also validates the worker's own token at the start of
  every pass, so a released or replaced generation stops before mutating the
  campaign;
* the real campaign resumes, and an approved operation executes through the
  scripted collaborator — **one execution, zero requests**.

Two further scenarios prove a dead holder is taken over with token+1 and a
live holder is never displaced.

### 2.3 Fault-injection matrix

| Injected fault | Runbook decision | Auto? | Validation asserted |
|---|---|---|---|
| torn `worker.json` | quarantine lease record, stop | no | copy digest = source; original removed; new claim token 1 |
| dead lease holder | reclaim stale lease | yes | token strictly greater; old token invalid |
| live lease holder | stop | no | refusal; holder unchanged |
| expired envelope | request envelope refresh | no (operator) | no self-issue; no auto-apply |
| expired session | request reauthentication | no | rejected value never retried |
| rate window, bounded | wait for durable deadline | yes | deferral present; attempts bounded |
| `Retry-After` absent/absurd | stop | no | no unbounded wait |
| transient transport, before send | retry bounded | yes | attempt counter bounded |
| transient after possible send, non-idempotent | stop | no | no duplicate side effect |
| stale root, marker present | rebuild from durable markers | yes | marker fingerprint matches |
| stale root, no marker | stop | no | no invented approval |
| ledger names retention | reconcile ledger state | yes | correction is idempotent |
| ledger names no retention | stop | no | no fabricated evidence |
| corrupt evidence | quarantine evidence | yes | verified copy; no deletion |
| duplicate identity | refuse duplicate | yes | second execution refused |
| repeated failures ≥ threshold | trip breaker, stop | yes | breaker state recorded |
| unchanged state × N | stop spin (loop guard) | operator review | no evidence removed |

### 2.4 Review-driven hardening

An independent code review of the new modules found defects that the first
test pass did not. All were fixed before the final regression:

* Windows `os.kill(pid, 0)` is not a liveness probe and can terminate the
  holder; the lease now uses `OpenProcess(SYNCHRONIZE)` on Windows and treats
  POSIX `PermissionError` as alive.
* The runbook classified stale-root before policy; a scope/authorization
  refusal that mentioned "lost approval" could auto-rebuild. Policy now wins.
* `contains_secret_assignment` was disabled by any redaction marker or a `$`
  substring; it now skips only an already-masked body and recognizes whole
  placeholders (`${VAR}`, `$VAR`, `env:`, `<...>`), so
  `⟨redacted⟩ password=hunter2` is still refused.
* `redact_secrets` had a length floor that let `password=hunter2` survive;
  every non-placeholder credential assignment is now masked.
* The Guardian validated an approval without consuming it and skipped the gate
  when no approval was supplied. It now consumes at the check and refuses a
  missing approval when the guard is configured.
* The lease read-modify-write was unlocked, tokens restarted at 1 after
  release, and an unknown pid permitted a tokenless same-id takeover. It now
  holds an exclusive lock, keeps a monotonic high-water fence across release
  and quarantine, and refuses unknown-owner tokenless claims.
* Group answers ignored the group deadline, joined answered/cancelled groups,
  fanned out a new value after the canonical was answered, and reported
  partial success as answered. It now expires at the answer, allocates a
  successor group, fans out the canonical value, and reports `PARTIAL`.
* Origin comparisons omitted the port, letting a redirect or subresource move
  to another service port. Origins are now scheme+host+effective-port.
* Unidentified substantive journal events were deduped by content hash;
  they now have no dedupe key and are always kept.
* The loop guard omitted `waiting_on`, `failure_class`, `last_outcome` and
  `note` from its coverage digest, so a changed blocker could look unchanged.

A second review round found residual defects, also fixed and re-tested:

* the Windows probe now loads `kernel32` with `use_last_error=True` and a
  pointer-sized `HANDLE` restype, so an access-denied handle is read as ALIVE
  and a 64-bit handle cannot be truncated into a false "dead";
* the lease lock carries a random owner token and a pid; it is reclaimed only
  when the recorded pid is dead (or the record is empty and ancient), and the
  finally-block deletes only its own token, so a paused holder cannot delete
  its successor's lock;
* the scheduler patch catches `LeaseError` from lock contention and returns a
  refusal instead of crashing launch/resume; release is a safe no-op on a
  lock failure;
* group successors are walked with a counter until a non-final generation
  (or refused after eight), and a member already answered with a different
  value makes the group `PARTIAL` instead of a false `ANSWERED`;
* a configured Guardian budget ledger now refuses an empty principal rather
  than skipping both budget checks;
* only an exact redaction marker is treated as already masked;
  `password=⟨redacted⟩hunter2` is still refused;
* an empty port allow-list permits no port, a malformed authorized-origin
  port normalizes to no match, group sensitivity comes from the coerced
  request, and the loop guard includes pending-approval identity in its
  digest.

The remaining lease compatibility point is explicit: `release_by_worker`
still releases by worker id for the supervisor's finished-worker path. The
patched scheduler fences that worker on its next pass, so a released worker
stops before mutating campaign state.

---

## 3. Guardian and execution safety

### 3.1 Review findings (reported, not all repaired)

The execution-contract review found:

* **Guardian budget is dead in production.** `consume_budget` and
  `acquire_concurrency` have no production caller; the driver builds a fresh
  Guardian per operation from the original envelope, whose
  `requests_consumed` is not advanced. Real budget enforcement lives in the
  manager gates and coordinator.
* **Mutation adapter scope was hostname-only**, losing the authorized path,
  and called a non-existent `rate_limiter.wait(...)`.
* **Primary GET/mutation destinations had no private-address check.** The only
  robust denylist was for the server-side-fetch capability.
* **Browser redirects were recorded but not scope-validated**;
  `final_url` was taken from `Page.frameNavigated` without validation; CDP
  accepts any `ws://` host.
* **Approvals had no expiry or one-shot nonce**; envelope refresh can re-mint
  from the same recorded approval/authorization references; final-approval
  enforcement is caller-dependent.
* **Prompt-injection scans are not applied on every model path**
  (`evidence_reasoning_analyst`, `chain_discovery` send campaign-recorded
  text without the research pipeline's audit).

### 3.2 Implemented safety module

`agent/execution_safety.py` adds, without weakening any gate:

* **Destination classification** for public/private/loopback/link-local/
  metadata/multicast/reserved/unspecified, decimal/octal/hex/shortened IP
  forms, IPv4-mapped IPv6, userinfo, non-http(s), invalid FQDN and bad ports.
  Tests cover `127.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`, `[::1]`,
  `[::ffff:127.0.0.1]`, `169.254.169.254`, `metadata.google.internal`,
  `user:pass@`, and an over-range port.
* **DNS validation with an injected resolver**: empty answers, non-public
  answers, resolver failure and public/private mixtures are refused; the
  returned addresses are the ones to pin. String classification alone is not
  claimed as DNS safety.
* **Redirect chain validation**: `refuse` permits no hop;
  `same_host_only` requires same host, same scheme, exact authorized target
  when a target set is supplied, and a bounded hop count. Private redirect
  destinations are refused.
* **Subresource policy**: same-origin passes; third-party is refused unless
  explicitly allowlisted *and* a static-asset extension.
* **Per-principal and global budgets**: both limits are checked before either
  counter moves; unknown/missing principals are refused; a sent request cannot
  be refunded.
* **Approval expiry/scope/replay guard**: fingerprint and scope digest must
  match, the approval must be unexpired, and a file created with `O_EXCL`
  makes consumption one-shot across processes.
* **Untrusted content boundary**: control characters removed, secret-shaped
  tokens masked, size bounded, instruction patterns reported as signals and
  retained as data — never executed.
* **Secret-exfiltration guard**: outbound text carrying a registered secret or
  a secret-shaped value is refused; the refusal names the handle, never the
  value.

### 3.3 Guardian integration

`Guardian` now accepts optional `destination_policy`, `budget_ledger` and
`approval_guard` collaborators. When supplied, `check_authorization` adds
`UNSAFE_DESTINATION`, `PRINCIPAL_NOT_AUTHORIZED`,
`PRINCIPAL_BUDGET_EXHAUSTED` and `APPROVAL_STALE_OR_REPLAYED` refusals on top
of the envelope. When absent, behaviour is byte-for-byte the historical one
(verified by the existing Guardian and campaign tests). `consume_scoped_budget`
checks campaign budget and principal/global budget before either moves.

### 3.4 OAST

`OAST_SECURITY_DESIGN.md` is design-only: operator-owned/self-hosted service,
128-bit opaque per-probe correlation IDs, no programme data in labels,
header/body/query minimization, explicit scope registration for the callback
host, kill switch, and “no callback ≠ absence”. It explicitly does not
authorize deploying Interactsh or contacting a target.

---

## 4. State size, performance and no-progress loops

### 4.1 Real measurement

Input: `data/campaign_manager/camp-comprehensive-e02551cca4b5/events.jsonl`
(the largest live journal).

| Metric | Before | Projection |
|---|---:|---:|
| File bytes | 221,212,804 | unchanged (source not rewritten) |
| Records | 370,078 | — |
| Spin records | 366,410 (99.0%) | collapsed to 2,972 block summaries |
| Substantive records | 3,668 | 3,668 preserved |
| Operator rows | 370,078 | **6,640 (98.21% fewer)** |
| 40-row page peak memory | — | 195,824 bytes |
| 20k-record full parse peak | 5,613,016 bytes | — |
| 20k-record projection bytes | 8,975,928 | 1,844,814 (79.5% fewer) |

The source file is byte-identical after every read; nothing is deleted. The
projection collapses a *block* of consecutive no-progress events (of any spin
type) to one counted summary, so interleaved `iteration` /
`rate_limited_approved` / `resumable_park_pending` rows become one row.

### 4.2 Modules

* `JournalProjection.page(offset, limit)` — byte-cursor, O(page) memory.
* `JournalProjection.totals()` — one streaming pass, O(distinct types).
* `compress_spin_events` / `count_projected_records` — non-destructive
  projection and whole-file count in O(1) memory.
* `route_template` / `route_fingerprint` — semantic identity for dedup only;
  explicitly **not** an authorization key.
* `dedupe_by_fingerprint` — keeps first, counts duplicates, never merges an
  empty fingerprint or a protected record.
* `IncrementalFingerprintIndex` — durable, bounded set of processed evidence
  fingerprints for incremental correlation; eviction re-offers rather than
  silently loses an anchor.
* `NoProgressDetector` — O(1) memory; trips only when status, coverage,
  evidence count, pending inputs/approvals, requests spent and plan digest are
  all unchanged.
* `CampaignLoopGuard` — builds the snapshot from a real scheduler state and
  parks a stuck campaign as `blocked`/`paused_by="no_progress"` without
  removing any evidence.

---

## 5. Operator-input reliability

### 5.1 Repaired production defects

`agent/operator_input_requests.py`:

* `answer()` now enforces each request's own `expires_epoch` even if no sweep
  ran; a late answer is refused and the record is corrected to `expired`.
* `expire_due_requests()` is the per-request deadline sweep.
* A lapsed deterministic request can be re-issued under a derived successor
  id; the expired record remains as audit and the stale id cannot be revived.
* `list_pending()` excludes lapsed rows, so an inbox cannot show an
  unanswerable request as actionable.
* Question, reason and metadata are secret-redacted before persistence.
* A normal-sensitivity answer that contains a credential assignment
  (`password=hunter2`) is refused, not stored; the same rule catches an
  embedded secret-shaped token. The refusal never echoes the value.
* Re-created requests merge metadata instead of dropping it.

`agent/secret_redaction.py` adds `contains_secret_assignment`, which
recognizes `password=`, `api_key:`, `token=` etc. with a non-placeholder value
and does not misread `target_path=/api/v2/openapi.json`. Its self-check covers
both directions.

### 5.2 Durable groups

`agent/operator_input_groups.py`:

* one group per `(run, key)`, where the key is an explicit `group_key`, a
  credential/config name, an approval fingerprint, a path, or a normalized
  question;
* every member remains its own exact request (correlation unchanged);
* one validated answer fans out to every member; a bad answer is recorded on
  the canonical request and every member stays pending;
* the group file stores only an answer **digest** and a redacted flag — no
  answer value, so a group artifact cannot leak a credential;
* a lapsed group expires as a unit and a successor group is created rather
  than reviving the stale deadline;
* a lost group index is rebuilt from the requests' own `metadata.group_id` /
  `group_key`;
* `resume_plan()` returns the run, campaigns, distinct resume stages and
  exact member ids — routing only, `authorization_implied=False`.

The test that creates 40 components asking for the same credential reference
collapses them to one group with a consolidation ratio of 40.0, answers all 40
with one validation, and proves no group file contains the reference value.

---

## 6. Existing-module changes (no scheduler edit)

| File | Change |
|---|---|
| `agent/operator_input_requests.py` | deadline enforcement, re-issue, secret-assignment refusal, redaction, lapsed exclusion |
| `agent/secret_redaction.py` | `contains_secret_assignment` + self-check |
| `agent/guardian.py` | optional destination/budget/approval collaborators; `consume_scoped_budget` |
| `agent/scheduler_bots.py` | runbook family/action/stop added to solver journal records; `retry_after` input |
| `agent/worker_lease.py` | new fenced lease, legacy upgrade, quarantine |
| `agent/campaign_loop_guard.py` | new no-progress collaborator |
| `agent/state_hygiene.py` | new projection/dedup/breaker |
| `agent/execution_safety.py` | new destination/redirect/budget/approval/content checks |
| `agent/operator_input_groups.py` | new durable grouping layer |
| `agent/solver_runbooks.py` | new runbook registry/engine |

---

## 7. Verification

### 7.1 New tests

```
141 tests collected
tests/test_solver_runbooks.py
tests/test_worker_lease.py
tests/test_scheduler_runbook_recovery.py
tests/test_execution_safety.py
tests/test_state_hygiene.py
tests/test_campaign_loop_guard.py
tests/test_operator_input_groups_and_hardening.py
```

Run:

```bash
PYTEST_ADDOPTS="-p no:hypothesispytest" pytest -q \
  tests/test_solver_runbooks.py tests/test_worker_lease.py \
  tests/test_scheduler_runbook_recovery.py tests/test_execution_safety.py \
  tests/test_state_hygiene.py tests/test_campaign_loop_guard.py \
  tests/test_operator_input_groups_and_hardening.py
```

Duplicate-execution prevention is additionally covered by the existing
`tests/test_mission_execution_ledger.py` (one-shot claim) and
`tests/test_supervisor_launch_integration.py::test_restart_recovers_without_duplicating`;
the new tests add approval replay, duplicate-identity refusal and lease
fencing on top.

### 7.2 Broad regression batch (touched subsystems)

```
266 passed
supervisor recovery, operator pause vs rate window, supervisor launch
integration, autonomous run integration, operator runtime end-to-end,
operator input redaction, operator GUI, GUI launch, autonomous launch GUI,
durable campaign journal
```

### 7.3 Patch validation

| Patch | Apply check | Tests under the patch |
|---|---|---|
| `0001-worker-lease-fencing.patch` | `git apply --check` clean | 30 passed (worker lease, scheduler recovery, supervisor launch integration) |
| `0002-mutation-destination-safety.patch` | `git apply --check` clean | 123 passed (mutation adapter, execution safety, SSRF) |

Each validation ran with an exact restore and SHA-256 check of the original
file afterwards. The canonical scheduler remains unmodified in the worktree.

### 7.4 Full regression

Final full suite on the frozen, reviewed tree (no patches applied):

```
8641 passed, 7 skipped, 35 warnings, 32 subtests passed in 1140.34s (19:00)
PYTEST_EXIT=0
```

Log: `.regression_state_hygiene_final6.log`. Earlier runs during the review
rounds produced two transient failures, both investigated rather than waved
through: one was a test file edited while the run was in progress (the
traceback named a different function than the failing test id; the current
file passes 12/12), and one was the wall-clock scaling assertion in
`test_v11_performance_scale_baseline`, which passes isolated and is
load-sensitive. The final run above was clean, on the tree that includes both
review rounds' fixes.

---

## 8. Remaining autonomy limitations (honest list)

1. **`FOUNDATION_READY` is absent.** This work proceeded against the existing
   engine; the intended marker/gate is still missing.
2. **The patches are not applied.** They are Runtime Lead deliverables.
   `0001` changes the scheduler's lease internals; `0002` touches a non-frozen
   adapter. Apply and re-run the named tests.
3. **The GET adapter is frozen.** Its destination check must be wired at the
   caller or the frozen artifact must be re-frozen by the operator. The frozen
   6/6 check must stay green.
4. **DNS rebinding is only addressed when the caller uses
   `resolve_and_validate` and pins the returned address.** String
   classification alone is not DNS safety.
5. **Browser and CDP destinations are not covered by the new classifier.**
   Browser seed URLs can still be private; `final_url` is not validated; CDP
   accepts any `ws://` host.
6. **Prompt-injection sanitization is not wired into every model path.**
   `evidence_reasoning_analyst` and `chain_discovery` still embed
   campaign-recorded text without the research pipeline's scan.
7. **Guardian's principal budget and approval guard are opt-in, and the
   `BudgetLedger` is per-process.** Production drivers must pass the
   collaborators; cross-process global accounting still relies on the envelope
   and coordinator.
8. **Approval refresh can still replay the same recorded references.** The
   guard protects a supplied approval; the envelope-refresh path that re-mints
   from old references is a separate integration.
9. **Transport `Retry-After` is not parsed automatically into the scheduler.**
   The runbook supports a supplied/durable `retry_after`; the live HTTP path
   must feed it in.
10. **The journal remains unbounded on disk.** The projection makes reads
    cheap and the loop guard prevents future spin growth, but no rotation or
    compaction was added because the journal is the hash-chained audit trail.
11. **Operator groups are not wired into the GUI/supervisor.** The module and
    store hardening are done; the call-site change is documented in
    `patches/README.md`.
12. **The no-progress guard is not in the canonical loop.** It must be called
    by the Runtime Lead after each pass; it is not a scheduler edit.
13. **OAST is design only.** No server, domain, capability or deployment
    exists.
14. **`OrchestrationJournal.append` still reads the whole file to check for a
    duplicate event id** (O(n) per append, O(n²) per campaign), and its
    `result` payload is not redacted by the journal itself. Not changed here;
    it is a measured performance and secret-hygiene risk.
15. **The report/state writer remains whole-file** (a 57 MB report is
    rewritten atomically). Projection reduces what an operator reads, not what
    the writer serializes.
16. **A member that joins an already-answered group is not auto-answered.**
    The group file deliberately stores only an answer digest, so the value is
    not available to fan out to a later requester; the caller must supply the
    answer again or use the group's resume plan. This is a deliberate
    data-minimization trade-off, not an oversight.
17. **The canonical scheduler still writes a legacy-shaped `worker.json` until
    patch 0001 is applied.** The lease module upgrades a legacy record safely
    on read, but the write path changes only with the patch.
18. **`release_by_worker` and the pid-0 upgrade remain compatibility paths.** A same-id caller can release a lease, and a pid-0 lease can be upgraded by a caller with a real pid. The patched scheduler validates its own generation before every pass, so the stale worker stops before mutating campaign state; a worker already inside a pass can finish that pass.
19. **The lease lock is an O_EXCL lock file, not a kernel lock.** It is reclaimed when the recorded pid is dead, or when an empty lock file is older than 30 seconds; a live pid is never reclaimed by age. The finally-block deletes only its own random owner token. A suspended live holder can still delay others until timeout, but cannot have its lock deleted by age.
20. **Secret detection is structural.** It catches known credential prefixes,
    credential assignments and exact registered values; an encoded, split or
    transformed secret is not detected. The guard is a last line, not a DLP
    system.
21. **A wired ApprovalGuard consumes at the check, so a transient retry
    needs a fresh approval.** This is deliberate single-attempt semantics:
    replaying one approval for a second attempt is exactly what the guard
    refuses. A caller that wants retry-with-same-approval must model the
    retry as part of the same attempt, not as a second check.

---

## 9. How to continue

1. Runtime Lead: apply `0001`, then `0002`; run the named tests.
2. Wire `OperatorInputGroupStore` and `expire_due()` at the input call sites.
3. Wire `CampaignLoopGuard` after each supervisor pass.
4. Wire `DestinationPolicy` into the production driver before the frozen GET
   adapter (caller-side) and set it on the mutation adapter.
5. Wire `BudgetLedger` and `ApprovalGuard` into the execution driver's
   Guardian construction; consume with `consume_scoped_budget`.
6. Wire `sanitize_untrusted` into the two model paths that still lack it.
7. Run the frozen 6/6 check and the full regression; do not claim completion
   if either is not green.
8. OAST remains design-only until a separate deployment review and explicit
   operator authorization.
