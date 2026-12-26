# Runtime Lead Integration Patches

These patches are **proposals**. The canonical scheduler and the frozen Phase 31
artifacts were not edited in the worktree that produced them. Each patch is a
normal unified diff with `a/`/`b/` headers and applies with:

```bash
git apply --check patches/<name>.patch
git apply patches/<name>.patch
```

Regenerate them from the current sources with:

```bash
python -I tools/make_integration_patches.py
```

The generator fails rather than emit a partial patch if a source marker moved.

---

## 0001 — fenced worker lease (`agent/campaign_scheduler.py`)

Replaces the plain `write_text` lease with `agent.worker_lease.WorkerLease`:

* atomic temp-file + fsync + replace;
* a monotonic fencing token and generation;
* a torn/unreadable lease is refused, not decoded as `{}`; the operator must
  quarantine it (the module provides `quarantine_corrupt()` with a verified
  copy and SHA-256);
* a live holder is never displaced;
* a dead or lapsed holder — including one with the same worker id after a
  restart — is taken over with token+1;
* renewal requires the token that was granted; release enforces it when the
  instance holds one, and the finished-worker path may release by id (the
  patched scheduler fences that worker on its next pass);
* the worker validates its own generation at the start of every pass, so a
  released or replaced lease stops it **before** it mutates campaign state.

**Companion change (recommended, not required by the patch):** give the
supervisor a per-process worker id (`run-supervisor-<pid>`). The same-id path
already recovers a dead holder, but a per-process id makes the audit clearer.

**After applying, run:**

```bash
pytest -q tests/test_worker_lease.py \
         tests/test_scheduler_runbook_recovery.py \
         tests/test_supervisor_launch_integration.py \
         tests/test_operator_pause_vs_rate_window.py \
         tests/test_restart_safe_rate_time.py
```

Expected: all pass; a second worker is refused while the holder is live; a
dead holder is taken over with a strictly greater token; a torn file yields a
quarantine refusal.

---

## 0002 — destination safety in the mutation adapter

`agent/http_mutation_evidence_adapter.py` currently scope-checks only the
hostname (losing the authorized path), does no destination classification, and
calls `self.rate_limiter.wait(...)` — an API `PerDomainRateLimiter` does not
have. The patch:

* checks the full URL with `ScopeValidator.validate_url`;
* refuses private, loopback, link-local, metadata, mixed-radix and
  alternative-IP destinations with `agent.execution_safety`;
* uses `try_acquire(host)` for the per-domain bucket.

**After applying, run:**

```bash
pytest -q tests/test_execution_safety.py tests/test_phase25_1_ssrf.py
```

### The GET adapter is frozen

`agent/http_get_evidence_adapter.py` is one of the six frozen Phase 31
artifacts (SHA-256 manifest). It is **not** patched here. Integrate the
destination check at the caller, before invoking the adapter:

```python
from agent.execution_safety import DestinationPolicy, classify_destination

destination = classify_destination(
    url, **getattr(adapter, "destination_policy", DestinationPolicy()).as_kwargs())
if not destination.allowed:
    return blocked("destination refused (%s): %s"
                   % (destination.destination_class.value, destination.reason))
```

Changing the frozen adapter itself requires the operator's explicit re-freeze
and a new manifest; the frozen 6/6 check must remain green either way.

---

## Operator input groups (no patch; call-site change)

`agent/operator_input_groups.py` wraps the existing store. Replace a direct
`OperatorInputStore.create(...)` at a call site with:

```python
from agent.operator_input_groups import OperatorInputGroupStore

groups = OperatorInputGroupStore(store)
group, request = groups.request(
    run_id=run_id, component=component, stage=stage,
    question=question, reason=reason, input_type=input_type,
    sensitivity=sensitivity, campaign_id=campaign_id,
    resume_stage=resume_stage, metadata=metadata, ttl_seconds=ttl)
```

Replace a direct `store.answer(request_id, value)` with the group answer when
the request names a `group_id`:

```python
outcome = groups.answer(group.group_id, value, run_id=run_id)
```

The GUI and supervisor should also call `groups.expire_due()` (or
`store.expire_due_requests()`) once per sweep. The store now enforces each
request's own `expires_epoch` at `answer()` even if no sweep ran, and a
lapsed request can be re-issued without an id collision.

Expected tests after wiring:

```bash
pytest -q tests/test_operator_input_groups_and_hardening.py \
         tests/test_operator_input_expiry.py \
         tests/test_operator_console.py tests/test_operator_gui.py
```

---

## No-progress guard (no patch; call-site change)

After each scheduler pass, feed the mutable state to the guard:

```python
from agent.campaign_loop_guard import CampaignLoopGuard

guard = CampaignLoopGuard(max_identical=12)
verdict = guard.observe(state)
if verdict.stuck:
    summary = guard.park(state, verdict)   # status=blocked, paused_by=no_progress
    scheduler._persist(state)              # caller persists; no evidence is removed
```

A state with a new observation, a new park, a new approval, a new input
request, a changed coverage state, a changed plan or a growing budget resets
the count. Only a genuinely unchanged durable state trips it. `park(...,
terminal=False)` is available for a caller that will resume the campaign
itself.

Expected tests:

```bash
pytest -q tests/test_campaign_loop_guard.py tests/test_state_hygiene.py
```

---

## Order and scope

1. Apply 0001 and 0002 (independent).
2. Wire the group store and the expiry sweep at the input call sites.
3. Wire the loop guard after each pass.
4. Keep the frozen 6/6 check green. If the loop guard or destination policy
   needs a frozen artifact changed, stop and ask the operator for a re-freeze.

No patch in this directory issues a request, records an approval, issues an
envelope, widens a scope, deletes evidence or edits production code at
runtime.
