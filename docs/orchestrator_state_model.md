# Orchestrator State Model Design

## Design Principles

1. **Compose, don't duplicate.** The orchestrator wraps `CampaignManager`, `BoundedCampaignCoordinator`, `CampaignAuthorizationEnvelope`, and the request ledger. It never re-implements their checks.
2. **Fail closed.** Any ambiguity defaults to refusal, never to permissive action.
3. **Derived state is authoritative.** The orchestrator's state is always derived from persisted facts (session + ledger + record), never from in-memory mutable state.
4. **Idempotent operations.** Every operation is safe to retry; a crash mid-operation leaves a consistent state that can be resumed.
5. **Stop is immediate and total.** A stop signal prevents new work and safely cancels or drains active operations.

---

## 1. Valid Campaign States and Legal Transitions

### 1.1 State Hierarchy

The orchestrator introduces a **two-layer state model**:

**Layer 1: Campaign State (existing, reused unchanged)**

The existing `CampaignState` enum from `campaign_manager.py` is the authoritative per-campaign state. The orchestrator does not add, remove, or modify any campaign states. It reads them via `derive_state()` and respects the existing `_TRANSITIONS` table.

**Layer 2: Orchestrator State (new)**

The orchestrator adds a thin operational layer that tracks the *orchestrator's* relationship to each campaign:

```
ORCHESTRATOR_STATES:
  REGISTERED     — campaign exists in registry, no orchestrator action taken
  MONITORING     — orchestrator is observing campaign state (read-only)
  SCHEDULED      — campaign is queued for execution
  EXECUTING      — an operation is actively running
  DRAINING       — stop signal received, waiting for active ops to finish
  STOPPED        — stop signal acknowledged, no new work accepted
  RECOVERING     — crash recovery in progress
  TERMINAL       — campaign reached a terminal outcome (see §9)
```

### 1.2 Legal Orchestrator Transitions

```
REGISTERED  → MONITORING, SCHEDULED, RECOVERING, TERMINAL
MONITORING  → SCHEDULED, STOPPED, RECOVERING, TERMINAL
SCHEDULED   → EXECUTING, STOPPED, RECOVERING, TERMINAL
EXECUTING   → DRAINING, MONITORING, RECOVERING, TERMINAL
DRAINING    → STOPPED, RECOVERING, TERMINAL
STOPPED      → RECOVERING, TERMINAL
RECOVERING  → MONITORING, SCHEDULED, STOPPED, TERMINAL
TERMINAL    → (no outgoing transitions)
```

### 1.3 Transition Guards

Every transition is guarded by:

1. **Campaign state compatibility.** The orchestrator never transitions a campaign to `EXECUTING` unless `derive_state()` returns `READY_TO_EXECUTE` or `EVIDENCE_RETAINED`.
2. **Envelope validity.** The orchestrator never transitions to `EXECUTING` unless the envelope is present, unexpired, and has remaining budget.
3. **Stop signal.** If a stop signal is active, no transition to `SCHEDULED` or `EXECUTING` is permitted.
4. **Circuit breaker state.** If the circuit breaker is open, no transition to `EXECUTING` is permitted (see §4).

---

## 2. Idempotent Start Behavior

### 2.1 Start Semantics

`start_campaign(campaign_id)` is idempotent. The orchestrator implements it as:

```
def start_campaign(campaign_id):
    # 1. Load and verify all persisted state (record, session, ledger chain).
    record = registry.load(campaign_id)
    session = coordinator.resume_campaign(campaign_id)
    events = ledger(campaign_id).replay()
    derived = derive_state(record, session, events, now())

    # 2. If already in a valid active state, return current state (no-op).
    if derived.state in ACTIVE_STATES:
        return IdempotentResult(already_started=True, state=derived.state)

    # 3. If terminal, refuse.
    if is_terminal(derived.state):
        raise CampaignStateError(derived.state, derived.state, "terminal")

    # 4. If blocked, surface the blocker.
    if derived.state == BLOCKED:
        return IdempotentResult(already_started=False, state=derived.state,
                                blocker=derived.blocker)

    # 5. Otherwise, begin research (delegates to existing manager).
    return manager.start_campaign(campaign_id)
```

### 2.2 Idempotency Mechanism

- **Deterministic campaign ID.** The campaign ID is derived from `(program_id, capability_id, scope_fingerprint)`, so a retry with the same parameters resolves to the same campaign.
- **Ledger deduplication.** The `CampaignLedger` is append-only and hash-chained. A duplicate `started` event is detectable by replaying the chain and checking for an existing `started` event with the same `campaign_fingerprint`.
- **Session replay token.** The `CampaignSession.replay_token` is a content digest. If the session material hasn't changed since the last start, the token matches and the start is a no-op.
- **No double-budget.** The envelope's `requests_consumed` is persisted before any request is issued. A restart cannot refund consumed budget because the session is rewritten atomically before any request.

### 2.3 Crash During Start

If a crash occurs between `registry.save()` and `ledger.append()`:
- The registry has the record but the ledger has no `created` event.
- On recovery, `derive_state()` returns `FAILED_CLOSED` (no session).
- The orchestrator detects this and re-runs `create_campaign()`, which is idempotent because the deterministic campaign ID collides and the existing record is loaded.

---

## 3. Global Stop and Graceful Shutdown Semantics

### 3.1 Stop Signal

The orchestrator exposes a `stop()` method that sets a process-wide stop flag:

```
class Orchestrator:
    def __init__(self):
        self._stop_event = threading.Event()
        self._active_operations: Dict[str, OperationContext] = {}
        self._lock = threading.RLock()

    def stop(self, reason: str = "operator stop") -> None:
        """Signal stop. Returns immediately; use wait_for_drain() to block."""
        self._stop_event.set()
        with self._lock:
            for campaign_id, ctx in self._active_operations.items():
                ctx.request_cancel(reason)
```

### 3.2 Stop Semantics

A stop signal has two effects:

1. **Prevent new work.** No new operation is started. Any call to `execute()` or `schedule()` after the stop signal returns a `StopRefused` result immediately.
2. **Cancel or drain active operations.** Each active operation is given a grace period to finish. If it doesn't finish within the grace period, it is cancelled.

### 3.3 Graceful Drain

```
def wait_for_drain(self, timeout_seconds: float = 30.0) -> DrainReport:
    """Wait for all active operations to finish or be cancelled."""
    deadline = time.monotonic() + timeout_seconds
    with self._lock:
        pending = dict(self._active_operations)

    for campaign_id, ctx in pending.items():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        ctx.join(timeout=remaining)
        if ctx.is_alive():
            ctx.cancel()
            ctx.join(timeout=5.0)  # hard cancel after grace

    with self._lock:
        still_active = {cid: ctx for cid, ctx in self._active_operations.items()
                        if ctx.is_alive()}

    return DrainReport(
        drained=len(pending) - len(still_active),
        cancelled=len(still_active),
        details={cid: ctx.status for cid, ctx in still_active.items()},
    )
```

### 3.4 Operation Cancellation

Each operation context supports cooperative cancellation:

```
@dataclass
class OperationContext:
    campaign_id: str
    operation_id: str
    cancel_event: threading.Event
    status: str  # "running" | "cancelling" | "cancelled" | "completed" | "failed"
    result: Optional[Mapping[str, object]]

    def request_cancel(self, reason: str) -> None:
        self.cancel_event.set()
        self.status = "cancelling"

    def is_cancelled(self) -> bool:
        return self.cancel_event.is_set()
```

The operation loop checks `is_cancelled()` between every non-atomic step. If cancelled:
- The operation stops before issuing any new request.
- The current request (if any) is allowed to complete (it's already authorized and budget is already debited).
- The operation records a `cancelled` outcome in the ledger.
- The campaign state is re-derived and persisted.

### 3.5 Stop vs. Pause

- **Orchestrator stop** is process-wide and temporary. It prevents new work but doesn't modify campaign state. Campaigns can be resumed after the orchestrator restarts.
- **Campaign pause** (`CampaignManager.pause()`) is per-campaign and persistent. It sets `record.paused = true` and is recorded in the ledger. It survives orchestrator restarts.

---

## 4. Per-Operation and Per-Campaign Circuit Breakers

### 4.1 Circuit Breaker Design

The orchestrator implements two levels of circuit breaker:

**Per-Operation Circuit Breaker**

Tracks failures for a single operation (one `execute()` call):

```
@dataclass
class OperationCircuitBreaker:
    operation_id: str
    campaign_id: str
    failure_threshold: int = 3
    recovery_timeout_seconds: float = 60.0
    state: str = "closed"  # "closed" | "open" | "half_open"
    failure_count: int = 0
    last_failure_epoch: float = 0.0
    last_failure_reason: str = ""

    def record_failure(self, reason: str, is_transient: bool) -> None:
        if not is_transient:
            # Authorization denials and safety conflicts are NOT transient.
            # They don't count toward the circuit breaker.
            return
        self.failure_count += 1
        self.last_failure_epoch = time.monotonic()
        self.last_failure_reason = reason
        if self.failure_count >= self.failure_threshold:
            self.state = "open"

    def record_success(self) -> None:
        self.failure_count = 0
        self.state = "closed"

    def allow_request(self) -> bool:
        if self.state == "closed":
            return True
        if self.state == "open":
            if time.monotonic() - self.last_failure_epoch >= self.recovery_timeout_seconds:
                self.state = "half_open"
                return True
            return False
        # half_open: allow one trial request
        return True
```

**Per-Campaign Circuit Breaker**

Tracks failures across all operations for a single campaign:

```
@dataclass
class CampaignCircuitBreaker:
    campaign_id: str
    failure_threshold: int = 5
    recovery_timeout_seconds: float = 300.0
    state: str = "closed"
    failure_count: int = 0
    last_failure_epoch: float = 0.0
    consecutive_successes: int = 0

    def record_failure(self, reason: str, is_transient: bool) -> None:
        if not is_transient:
            return
        self.failure_count += 1
        self.consecutive_successes = 0
        self.last_failure_epoch = time.monotonic()
        if self.failure_count >= self.failure_threshold:
            self.state = "open"

    def record_success(self) -> None:
        self.consecutive_successes += 1
        if self.consecutive_successes >= 3:
            self.failure_count = 0
            self.state = "closed"

    def allow_request(self) -> bool:
        # Same logic as OperationCircuitBreaker
        ...
```

### 4.2 Transient vs. Authorization Failure Distinction

This is the critical distinction the circuit breaker must make:

**Transient technical failures** (count toward circuit breaker):
- Network timeouts (`socket.timeout`, `requests.Timeout`)
- Connection errors (`ConnectionError`, `ConnectionResetError`)
- HTTP 5xx responses (server errors)
- HTTP 429 responses (rate limiting)
- DNS resolution failures
- TLS handshake failures
- Temporary resource exhaustion (file descriptors, memory)

**Authorization denials** (do NOT count toward circuit breaker):
- `EnvelopeRefusal.NOT_ISSUED` — no envelope
- `EnvelopeRefusal.TAMPERED` — envelope fingerprint mismatch
- `EnvelopeRefusal.EXPIRED` — envelope expired
- `EnvelopeRefusal.PROGRAM_MISMATCH` — wrong program
- `EnvelopeRefusal.SCOPE_MISMATCH` — wrong scope
- `EnvelopeRefusal.TARGET_OUTSIDE` — target not authorized
- `EnvelopeRefusal.CAPABILITY_OUTSIDE` — capability not in envelope
- `EnvelopeRefusal.METHOD_OUTSIDE` — method not allowed
- `EnvelopeRefusal.BUDGET_EXHAUSTED` — no budget remaining
- `EnvelopeRefusal.BUDGET_INSUFFICIENT` — not enough budget
- `EnvelopeRefusal.PER_OPERATION_EXCEEDED` — per-operation limit
- `EnvelopeRefusal.CREDENTIAL_MISMATCH` — wrong credential policy
- `EnvelopeRefusal.REDIRECT_MISMATCH` — wrong redirect policy
- `EnvelopeRefusal.SAFETY_CONFLICT` — safety restriction violation
- `EnvelopeRefusal.PROVENANCE_MISSING` — no authorization provenance
- `EnvelopeRefusal.APPROVAL_MISSING` — no approval binding
- `AutonomyViolation` — action not permitted at autonomy level
- `CampaignIsolationError` — cross-program/campaign reference
- `CampaignStateError` — invalid state transition

**Classification function:**

```
def is_transient_failure(exception: BaseException) -> bool:
    """Classify an exception as transient (retryable) or permanent."""
    # Authorization and safety failures are NEVER transient.
    if isinstance(exception, (
        EnvelopeError, AutonomyViolation, CampaignIsolationError,
        CampaignStateError, LedgerError, EvidenceRetentionError,
    )):
        return False
    # Network and server errors ARE transient.
    if isinstance(exception, (
        TimeoutError, ConnectionError, ConnectionResetError,
        ConnectionRefusedError, ConnectionAbortedError,
        socket.gaierror, ssl.SSLError,
    )):
        return True
    # HTTP 5xx and 429 are transient.
    if hasattr(exception, "status_code"):
        return exception.status_code >= 500 or exception.status_code == 429
    # Unknown exceptions are treated as transient (conservative:
    # better to retry and fail again than to permanently block).
    return True
```

### 4.3 Circuit Breaker Persistence

Circuit breaker state is persisted in the campaign session so it survives crashes:

```
# Added to CampaignSession (or a separate orchestrator state file):
@dataclass(frozen=True)
class CircuitBreakerState:
    operation_state: str
    operation_failure_count: int
    operation_last_failure_epoch: float
    campaign_state: str
    campaign_failure_count: int
    campaign_last_failure_epoch: float
    campaign_consecutive_successes: int
```

On recovery, the circuit breaker is restored from persisted state. If the recovery timeout has elapsed, the breaker transitions to `half_open`.

---

## 5. Durable Event Logging and Checkpoint Consistency

### 5.1 Event Log

The orchestrator uses the existing `CampaignLedger` (hash-chained append-only JSONL) as its primary event log. It does not create a parallel log.

**Orchestrator-specific event kinds** (added to `LEDGER_KINDS`):

```
ORCHESTRATOR_LEDGER_KINDS = frozenset({
    "orchestrator_started",
    "orchestrator_stopped",
    "orchestrator_recovered",
    "operation_started",
    "operation_completed",
    "operation_cancelled",
    "operation_failed",
    "circuit_breaker_opened",
    "circuit_breaker_closed",
    "circuit_breaker_half_open",
    "checkpoint_created",
    "budget_checkpoint",
    "stop_signal_received",
    "drain_started",
    "drain_completed",
})
```

### 5.2 Checkpoint Consistency

A checkpoint is a consistent snapshot of all orchestrator state at a point in time:

```
@dataclass(frozen=True)
class OrchestratorCheckpoint:
    checkpoint_id: str
    created_epoch: int
    campaign_states: Mapping[str, CampaignState]  # derived state per campaign
    active_operations: Mapping[str, OperationContext]
    circuit_breakers: Mapping[str, CircuitBreakerState]
    stop_signal_active: bool
    total_requests_consumed: int
    total_budget_remaining: int
```

**Checkpoint creation:**

```
def create_checkpoint(self) -> OrchestratorCheckpoint:
    """Create a consistent checkpoint of all orchestrator state."""
    checkpoint_id = "ckpt-" + sha256(
        json.dumps({
            "epoch": self._now_int(),
            "campaign_count": len(self._registry.list_ids()),
            "active_ops": len(self._active_operations),
        }, sort_keys=True).encode()
    ).hexdigest()[:16]

    # 1. Pause all active operations (cooperative).
    with self._lock:
        for ctx in self._active_operations.values():
            ctx.pause()

    # 2. Derive state for every campaign (read-only, consistent).
    campaign_states = {}
    for campaign_id in self._registry.list_ids():
        try:
            record = self._require_record(campaign_id)
            session = self._coordinator.resume_campaign(campaign_id)
            events = self._ledger(campaign_id).replay()
            derived = derive_state(record, session, events, self._now_int())
            campaign_states[campaign_id] = derived.state
        except Exception as exc:
            campaign_states[campaign_id] = CampaignState.FAILED_CLOSED

    # 3. Persist checkpoint atomically.
    checkpoint = OrchestratorCheckpoint(
        checkpoint_id=checkpoint_id,
        created_epoch=self._now_int(),
        campaign_states=dict(campaign_states),
        active_operations=dict(self._active_operations),
        circuit_breakers=self._load_circuit_breaker_states(),
        stop_signal_active=self._stop_event.is_set(),
        total_requests_consumed=self._total_requests_consumed(),
        total_budget_remaining=self._total_budget_remaining(),
    )
    self._checkpoint_store.save(checkpoint)

    # 4. Resume paused operations.
    with self._lock:
        for ctx in self._active_operations.values():
            ctx.resume()

    # 5. Record checkpoint in ledger.
    for campaign_id in campaign_states:
        self._ledger(campaign_id).append(
            kind="checkpoint_created",
            recorded_epoch=self._now_int(),
            detail={"checkpoint_id": checkpoint_id})

    return checkpoint
```

### 5.3 Checkpoint Consistency Guarantees

1. **Atomic write.** Checkpoints are written via temp file + fsync + atomic replace (same pattern as `CampaignSessionStore` and `CampaignRegistry`).
2. **Hash chain.** Each checkpoint includes a hash of the previous checkpoint, forming a secondary chain.
3. **Verification.** On load, the checkpoint chain is verified. A broken chain is a hard failure.
4. **Consistency with campaign ledger.** The checkpoint's `campaign_states` are derived from the same persisted facts (record + session + ledger) that `derive_state()` uses, so they are always consistent.

---

## 6. Request, Time, and Cost Budgets

### 6.1 Budget Hierarchy

The orchestrator respects three levels of budget:

**Level 1: Envelope Budget (existing, reused)**

The `CampaignAuthorizationEnvelope` carries:
- `max_total_requests` (1-10, default 10)
- `per_operation_max_requests` (1-4, default 4)
- `expiration_epoch`

The orchestrator reads these from the envelope and never modifies them. Budget is consumed via `envelope.with_consumed()` which returns a new envelope with advanced `requests_consumed`.

**Level 2: Campaign Budget (existing, reused)**

The `CampaignSession` carries:
- `max_total_requests` (operator-set ceiling)
- `requests_consumed` (running total)

The orchestrator reads these from the session and never modifies them directly. They are advanced by `execute_authorized_campaign()`.

**Level 3: Orchestrator Budget (new)**

The orchestrator adds a global budget across all campaigns:

```
@dataclass(frozen=True)
class OrchestratorBudget:
    max_total_requests: int = 300       # operator budget ceiling
    max_concurrent_operations: int = 3   # concurrency limit
    max_campaign_duration_seconds: float = 3600.0  # 1 hour
    max_total_cost_usd: float = 0.0      # cost ceiling (if applicable)
    deadline_epoch: Optional[int] = None  # absolute deadline
```

### 6.2 Budget Enforcement

```
def check_budget(self, campaign_id: str, requested_requests: int) -> BudgetCheck:
    """Check all three budget levels before allowing an operation."""
    session = self._coordinator.resume_campaign(campaign_id)
    envelope = _envelope_of(session)

    # Level 1: Envelope budget.
    if envelope is None:
        return BudgetCheck(allowed=False, reason="no_envelope")
    if envelope.remaining_budget() < requested_requests:
        return BudgetCheck(allowed=False,
                           reason="envelope_budget_insufficient",
                           remaining=envelope.remaining_budget())
    if requested_requests > envelope.per_operation_max_requests:
        return BudgetCheck(allowed=False,
                           reason="per_operation_exceeded",
                           per_operation_max=envelope.per_operation_max_requests)

    # Level 2: Campaign budget.
    if session.requests_consumed + requested_requests > session.max_total_requests:
        return BudgetCheck(allowed=False,
                           reason="campaign_budget_exhausted",
                           remaining=session.max_total_requests - session.requests_consumed)

    # Level 3: Orchestrator budget.
    total_consumed = self._total_requests_consumed()
    if total_consumed + requested_requests > self._budget.max_total_requests:
        return BudgetCheck(allowed=False,
                           reason="orchestrator_budget_exhausted",
                           remaining=self._budget.max_total_requests - total_consumed)

    # Time budget.
    if self._budget.deadline_epoch and self._now_int() >= self._budget.deadline_epoch:
        return BudgetCheck(allowed=False, reason="deadline_exceeded")

    return BudgetCheck(allowed=True)
```

### 6.3 Budget Reconciliation

The orchestrator periodically reconciles its budget accounting with the request ledger:

```
def reconcile_budgets(self, campaign_id: str) -> BudgetReconciliation:
    """Reconcile orchestrator budget with the request ledger."""
    # 1. Derive true count from artifacts (existing reconcile_campaign_ledger).
    root = Path(self._registry.root) / campaign_id
    billable, skipped, duplicates, identities, problems = collect(root)
    mission_total, mission_problems = collect_missions(root)

    # 2. Compare with session's accounting.
    session = self._coordinator.resume_campaign(campaign_id)
    session_claimed = session.requests_consumed

    # 3. Compare with envelope's accounting.
    envelope = _envelope_of(session)
    envelope_claimed = envelope.requests_consumed if envelope else 0

    # 4. All three must agree.
    if not (billable == session_claimed == envelope_claimed):
        return BudgetReconciliation(
            consistent=False,
            artifact_count=billable,
            session_count=session_claimed,
            envelope_count=envelope_claimed,
            discrepancy=max(billable, session_claimed, envelope_claimed) -
                        min(billable, session_claimed, envelope_claimed),
        )

    return BudgetReconciliation(consistent=True, total=billable)
```

---

## 7. Concurrency Limits

### 7.1 Concurrency Model

The orchestrator uses a semaphore-based concurrency model:

```
class Orchestrator:
    def __init__(self, max_concurrent: int = 3):
        self._semaphore = threading.Semaphore(max_concurrent)
        self._active_operations: Dict[str, OperationContext] = {}
        self._operation_lock = threading.RLock()

    def execute(self, campaign_id: str, *, target_url: str,
                method: str = "GET", request_count: int = 1,
                live_runner: Any) -> Mapping[str, object]:
        # 1. Check stop signal.
        if self._stop_event.is_set():
            return {"executed": False, "reason": "stop_signal_active"}

        # 2. Check circuit breaker.
        cb = self._campaign_breakers.get(campaign_id)
        if cb and not cb.allow_request():
            return {"executed": False, "reason": "circuit_breaker_open"}

        # 3. Check budget.
        budget = self.check_budget(campaign_id, request_count)
        if not budget.allowed:
            return {"executed": False, "reason": budget.reason}

        # 4. Acquire concurrency slot.
        if not self._semaphore.acquire(timeout=0):
            return {"executed": False, "reason": "concurrency_limit_reached"}

        try:
            # 5. Register active operation.
            ctx = OperationContext(
                campaign_id=campaign_id,
                operation_id="op-" + sha256(...).hexdigest()[:16],
                cancel_event=threading.Event(),
                status="running",
            )
            with self._operation_lock:
                self._active_operations[ctx.operation_id] = ctx

            # 6. Record operation start in ledger.
            self._ledger(campaign_id).append(
                kind="operation_started",
                recorded_epoch=self._now_int(),
                detail={"operation_id": ctx.operation_id,
                        "target_url": target_url,
                        "method": method,
                        "request_count": request_count})

            # 7. Execute (delegates to existing manager).
            result = self._manager.execute(
                campaign_id, target_url=target_url, method=method,
                request_count=request_count, live_runner=live_runner)

            # 8. Record outcome.
            if result.get("executed"):
                ctx.status = "completed"
                self._ledger(campaign_id).append(
                    kind="operation_completed",
                    recorded_epoch=self._now_int(),
                    detail={"operation_id": ctx.operation_id,
                            "result": result})
            else:
                ctx.status = "failed"
                self._ledger(campaign_id).append(
                    kind="operation_failed",
                    recorded_epoch=self._now_int(),
                    detail={"operation_id": ctx.operation_id,
                            "reason": result.get("stop_reason", "unknown")})

            return result

        except Exception as exc:
            ctx.status = "failed"
            is_transient = is_transient_failure(exc)
            self._record_failure(campaign_id, str(exc), is_transient)
            self._ledger(campaign_id).append(
                kind="operation_failed",
                recorded_epoch=self._now_int(),
                detail={"operation_id": ctx.operation_id,
                        "error": str(exc),
                        "is_transient": is_transient})
            raise

        finally:
            # 9. Unregister and release slot.
            with self._operation_lock:
                self._active_operations.pop(ctx.operation_id, None)
            self._semaphore.release()
```

### 7.2 Concurrency Guarantees

1. **No deadlock.** The semaphore is always released in a `finally` block.
2. **No starvation.** Operations are served in FIFO order (semaphore fairness).
3. **No overshoot.** The semaphore count is never exceeded, even under race conditions.
4. **Graceful under load.** When the concurrency limit is reached, new operations return immediately with `concurrency_limit_reached` rather than blocking.

---

## 8. Recovery Behavior After Crashes

### 8.1 Recovery Procedure

```
def recover(self) -> RecoveryReport:
    """Recover from a crash. Idempotent and safe to call on every start."""
    report = RecoveryReport()

    # 1. Verify all persisted state.
    for campaign_id in self._registry.list_ids():
        try:
            record = self._require_record(campaign_id)
            session = self._coordinator.resume_campaign(campaign_id)
            events = self._ledger(campaign_id).replay()
            derived = derive_state(record, session, events, self._now_int())
            report.campaigns_verified += 1
        except Exception as exc:
            report.campaigns_failed += 1
            report.failures.append({"campaign_id": campaign_id, "error": str(exc)})

    # 2. Restore circuit breaker states.
    self._restore_circuit_breakers()

    # 3. Detect and resolve interrupted operations.
    for campaign_id in self._registry.list_ids():
        events = self._ledger(campaign_id).replay()
        last_operation = None
        for event in reversed(events):
            if event.kind in ("operation_started", "operation_completed",
                              "operation_cancelled", "operation_failed"):
                last_operation = event
                break

        if last_operation and last_operation.kind == "operation_started":
            # An operation was started but never completed. This is a crash.
            # The operation's budget was already debited (persisted before
            # the request was issued), so we just record the interruption.
            self._ledger(campaign_id).append(
                kind="operation_failed",
                recorded_epoch=self._now_int(),
                detail={"operation_id": last_operation.detail.get("operation_id"),
                        "reason": "interrupted_by_crash",
                        "recovered": True})
            report.operations_recovered += 1

    # 4. Reconcile budgets.
    for campaign_id in self._registry.list_ids():
        reconciliation = self.reconcile_budgets(campaign_id)
        if not reconciliation.consistent:
            report.budget_discrepancies.append({
                "campaign_id": campaign_id,
                "details": reconciliation,
            })

    # 5. Record recovery in ledger.
    for campaign_id in self._registry.list_ids():
        self._ledger(campaign_id).append(
            kind="orchestrator_recovered",
            recorded_epoch=self._now_int(),
            detail={"campaigns_verified": report.campaigns_verified,
                    "campaigns_failed": report.campaigns_failed,
                    "operations_recovered": report.operations_recovered})

    return report
```

### 8.2 Recovery Guarantees

1. **No double-execution.** The one-shot execution ledger prevents a restart from repeating a consumed operation. The `operation_started` event is recorded before the request is issued; if a crash occurs after the request but before `operation_completed`, the recovery detects the interruption and does not re-execute.
2. **No budget refund.** Consumed budget is persisted before the request is issued. A crash cannot silently refund budget.
3. **No state corruption.** The hash-chained ledger and session replay token detect any tampering. Corrupt state is surfaced as `FAILED_CLOSED`, never silently repaired.
4. **Idempotent.** Recovery can be called multiple times safely.

### 8.3 Crash Scenarios

| Crash Point | State After Crash | Recovery Action |
|---|---|---|
| Before `operation_started` event | No operation recorded | Nothing to recover |
| After `operation_started`, before request | Operation recorded, budget not debited | Record `operation_failed` (interrupted) |
| After request, before `operation_completed` | Operation recorded, budget debited | Record `operation_failed` (interrupted); budget stays debited |
| After `operation_completed` | Operation recorded, budget debited | Nothing to recover (already complete) |
| After `operation_failed` | Operation recorded as failed | Nothing to recover (already failed) |

---

## 9. Terminal Outcomes

### 9.1 Outcome Classification

The orchestrator classifies every campaign into exactly one terminal outcome:

```
class TerminalOutcome(str, Enum):
    CONFIRMED_FINDING = "confirmed_finding"
    CANDIDATE = "candidate"
    BLOCKER = "blocker"
    INCOMPLETE_COVERAGE = "incomplete_coverage"
    ERROR = "error"
    BUDGET_EXHAUSTED = "budget_exhausted"
```

### 9.2 Outcome Definitions

**CONFIRMED_FINDING**

A confirmed security finding with retained evidence.

Criteria:
- `derive_state()` returns `EVIDENCE_RETAINED` or `ASSESSED`
- At least one evidence reference is retained (`len(session.evidence) > 0`)
- The evidence has been assessed and confirmed by the operator
- The campaign is closed with reason `confirmed_finding`

```
def is_confirmed_finding(campaign_id: str) -> bool:
    session = self._coordinator.resume_campaign(campaign_id)
    if not session.evidence:
        return False
    events = self._ledger(campaign_id).replay()
    for event in events:
        if event.kind == "closed" and \
                "confirmed_finding" in str(event.detail.get("stop_reason", "")):
            return True
    return False
```

**CANDIDATE**

A potential finding that requires further investigation.

Criteria:
- `derive_state()` returns `EVIDENCE_RETAINED` or `ASSESSED`
- At least one evidence reference is retained
- The evidence has not been confirmed as a finding
- The campaign is closed with reason `candidate`

```
def is_candidate(campaign_id: str) -> bool:
    session = self._coordinator.resume_campaign(campaign_id)
    if not session.evidence:
        return False
    events = self._ledger(campaign_id).replay()
    for event in events:
        if event.kind == "closed" and \
                "candidate" in str(event.detail.get("stop_reason", "")):
            return True
    return False
```

**BLOCKER**

The campaign cannot proceed due to a blocking condition.

Criteria:
- `derive_state()` returns `BLOCKED`
- The blocker is recorded in the derived state
- The campaign is not terminal in the campaign state machine sense (it can be unblocked)

```
def is_blocker(campaign_id: str) -> Optional[str]:
    record = self._require_record(campaign_id)
    session = self._coordinator.resume_campaign(campaign_id)
    events = self._ledger(campaign_id).replay()
    derived = derive_state(record, session, events, self._now_int())
    if derived.state == CampaignState.BLOCKED:
        return derived.blocker
    return None
```

**INCOMPLETE_COVERAGE**

The campaign did not cover all authorized targets.

Criteria:
- The envelope authorized multiple targets
- Not all authorized targets were executed
- The campaign is closed with reason `incomplete_coverage`

```
def is_incomplete_coverage(campaign_id: str) -> bool:
    session = self._coordinator.resume_campaign(campaign_id)
    envelope = _envelope_of(session)
    if not envelope:
        return False
    authorized = set(envelope.authorized_targets)
    executed = set()
    events = self._ledger(campaign_id).replay()
    for event in events:
        if event.kind == "executing":
            executed.add(str(event.detail.get("target_url", "")))
    return bool(authorized - executed)
```

**ERROR**

The campaign encountered an unrecoverable error.

Criteria:
- `derive_state()` returns `FAILED_CLOSED`
- The ledger chain is broken or the session is corrupt
- The campaign cannot be recovered

```
def is_error(campaign_id: str) -> bool:
    try:
        record = self._require_record(campaign_id)
        session = self._coordinator.resume_campaign(campaign_id)
        events = self._ledger(campaign_id).replay()
        derived = derive_state(record, session, events, self._now_int())
        return derived.state == CampaignState.FAILED_CLOSED
    except Exception:
        return True
```

**BUDGET_EXHAUSTED**

The campaign consumed all available budget.

Criteria:
- `derive_state()` returns `BUDGET_EXHAUSTED`
- The envelope's `remaining_budget() == 0`
- The campaign is closed with reason `budget_exhausted`

```
def is_budget_exhausted(campaign_id: str) -> bool:
    session = self._coordinator.resume_campaign(campaign_id)
    envelope = _envelope_of(session)
    if not envelope:
        return False
    return envelope.remaining_budget() <= 0
```

### 9.3 Outcome Resolution

```
def resolve_outcome(self, campaign_id: str) -> TerminalOutcome:
    """Resolve a campaign's terminal outcome. Pure function."""
    if is_error(campaign_id):
        return TerminalOutcome.ERROR
    if is_budget_exhausted(campaign_id):
        return TerminalOutcome.BUDGET_EXHAUSTED
    if is_confirmed_finding(campaign_id):
        return TerminalOutcome.CONFIRMED_FINDING
    if is_candidate(campaign_id):
        return TerminalOutcome.CANDIDATE
    blocker = is_blocker(campaign_id)
    if blocker:
        return TerminalOutcome.BLOCKER
    if is_incomplete_coverage(campaign_id):
        return TerminalOutcome.INCOMPLETE_COVERAGE
    # Not yet terminal.
    return TerminalOutcome.INCOMPLETE_COVERAGE
```

### 9.4 Outcome Persistence

The terminal outcome is recorded in the ledger:

```
def record_outcome(self, campaign_id: str, outcome: TerminalOutcome) -> None:
    """Record a terminal outcome in the campaign ledger."""
    self._ledger(campaign_id).append(
        kind="closed",
        recorded_epoch=self._now_int(),
        detail={"outcome": outcome.value,
                "stop_reason": outcome.value})
```

---

## 10. Interaction with Existing Components

### 10.1 Authorization Envelope

The orchestrator **never**:
- Creates an envelope (`issue_campaign_authorization_envelope` is never called)
- Modifies an envelope's budget, scope, or targets
- Widens an envelope's boundaries
- Caches an envelope validation result (every operation re-validates)

The orchestrator **always**:
- Receives envelopes via `CampaignManager.receive_envelope()`
- Validates envelopes via `CampaignManager.validate_envelope()` (which delegates to `BoundedCampaignCoordinator.validate_campaign_envelope()`)
- Reads budget from the envelope via `envelope.remaining_budget()`
- Advances budget via `envelope.with_consumed()` (which returns a new envelope)

### 10.2 Request Ledger

The orchestrator **never**:
- Writes to the request ledger directly
- Modifies the reconciled count
- Bypasses the reconciliation check

The orchestrator **always**:
- Reads the request ledger via `reconcile_campaign_ledger.collect()` and `collect_missions()`
- Compares the ledger's claim with the session's `requests_consumed` and the envelope's `requests_consumed`
- Refuses to proceed if the three sources disagree
- Records budget checkpoints in the campaign ledger (not the request ledger)

### 10.3 Campaign State Machine

The orchestrator **never**:
- Modifies the `CampaignState` enum
- Modifies the `_TRANSITIONS` table
- Calls `assert_transition()` directly (it uses `derive_state()` which respects the table)
- Stores campaign state as mutable state

The orchestrator **always**:
- Reads campaign state via `derive_state()`
- Respects terminal states (`CLOSED`, `FAILED_CLOSED`)
- Records state transitions in the ledger

### 10.4 Campaign Session

The orchestrator **never**:
- Modifies the `CampaignSession` directly
- Bypasses the `CampaignSessionStore` atomic persistence
- Ignores the replay token

The orchestrator **always**:
- Reads sessions via `CampaignSessionStore.load()`
- Writes sessions via `CampaignSessionStore.save()` (through the coordinator)
- Verifies the replay token on every load

---

## 11. Summary of New Types

```
# Orchestrator state
class OrchestratorState(str, Enum): ...

# Circuit breakers
@dataclass
class OperationCircuitBreaker: ...
@dataclass
class CampaignCircuitBreaker: ...

# Operation context
@dataclass
class OperationContext: ...

# Budget
@dataclass(frozen=True)
class OrchestratorBudget: ...
@dataclass
class BudgetCheck: ...
@dataclass
class BudgetReconciliation: ...

# Checkpoint
@dataclass(frozen=True)
class OrchestratorCheckpoint: ...

# Recovery
@dataclass
class RecoveryReport: ...

# Terminal outcomes
class TerminalOutcome(str, Enum): ...

# Idempotent result
@dataclass
class IdempotentResult: ...

# Drain report
@dataclass
class DrainReport: ...
```

---

## 12. What the Orchestrator Does NOT Do

1. **Does not execute requests.** Execution is delegated to `CampaignManager.execute()` which delegates to `BoundedCampaignCoordinator.execute_authorized_campaign()` which delegates to the Phase 31 `LiveValidationRunner`.
2. **Does not validate scope.** Scope validation is delegated to `ScopeValidator` via the coordinator.
3. **Does not issue envelopes.** Envelope issuance requires `EnvelopeIssuanceAuthority` which requires recorded human authorization and approval.
4. **Does not decide approvals.** Approval is a human act recorded out-of-band.
5. **Does not reconcile the request ledger.** Reconciliation is done by `reconcile_campaign_ledger.py`.
6. **Does not modify campaign state transitions.** The state machine is fixed and derived.
7. **Does not import network primitives.** The orchestrator has no HTTP client, no crawler, no subprocess.
