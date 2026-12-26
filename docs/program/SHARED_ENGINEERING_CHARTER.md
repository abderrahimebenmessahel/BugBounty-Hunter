# SHARED ENGINEERING CHARTER

Binding on every participant in the parallel engineering program for
BugBounty-Hunter. Adopted 2026-11-29. Supersedes any conflicting local
convenience.

---

## 1. Preserve all user work

The operator's uncommitted edits, untracked sources, runtime state, and
credentials are not ours to tidy.

- Never `git checkout --`, `git reset --hard`, `git clean`, `git stash`, or
  force-push.
- Never delete, move, or reformat a file you do not own to make your change
  easier.
- Never "fix" an operator file incidentally.
- The single canonical checkout is
  `<project-root>`. Worktrees are prohibited
  (`OWNERSHIP.md` §0).
- If work in progress blocks you, report it in `BLOCKERS.md` and route around
  it.

## 2. Offline-first implementation

- Every feature lands with an **offline** test that proves it without network
  access, using `tmp_path` and loopback fixtures.
- The default test posture is offline. `tests/conftest.py` guards against
  ambient network use; do not weaken it.
- Live contact is a separate, explicitly authorized act — never a test
  requirement, never a side effect of a test run.
- A design that can only be demonstrated against a live target is not
  demonstrated.

## 3. No fabricated evidence, inputs, principals, credentials, approvals, or findings

This is the program's central invariant. Specifically, it is forbidden to:

- synthesize an observation, response body, status code, or header that no
  transport produced;
- invent a principal, session, handle, or credential;
- mint, simulate, or "stub" an authorization envelope or approval and present
  it as real;
- record a finding, candidate, or confirmed vulnerability that no executed
  evidence supports;
- mark a state `verified_live`, `CONFIRMED`, or `demonstrated` on the strength
  of a fake, a plan, or an inference;
- reuse another program's or another campaign's authority for this one.

Negative and inconclusive results must be preserved as what they are. "No
finding" is a valid, reportable outcome; a manufactured finding is not.

Where a value genuinely cannot be obtained, the honest representation is an
explicit `None` / `BLOCKED` / `UNKNOWN` with the reason — never a placeholder
that reads as real.

## 4. No raw credentials or sensitive values in artifacts

- Credential values live only in the operator's external store
  (`~/.bbh/credentials/`) and are referenced by **reference**, never inlined.
- No token, cookie, password, API key, session id, or personal data in: source,
  tests, fixtures, logs, journals, `state.json`, `events.jsonl`, reports,
  memory files, documentation, commit messages, or console output.
- Redaction is the writer's duty. A record that would carry a raw secret is
  written with the reference and the redaction marker, or not written.
- If a secret is discovered in an artifact, do not copy it; report the path in
  `BLOCKERS.md` and redact in place if you own the file.

## 5. No autonomous production-code edits during live campaigns

- While a campaign is executing, no participant edits production code.
- Work on code resumes only when no campaign holds a live lease, or the edit is
  confined to an offline test.
- "Live campaign" means any campaign in a non-terminal state with a valid
  worker lease, a pending approval, or an unconsumed authorization.
- This protects the executor from a mid-flight code change and protects the
  audit trail from ambiguity about which code produced an observation.

## 6. No parallel campaign engine

- There is exactly **one** deterministic campaign engine: `agent/`, driven by
  `CampaignScheduler` with `ProductionCollaborators`.
- No second orchestrator, scheduler, request runner, envelope minter, gate
  stack, or state store may be introduced.
- New capability is added by **extending the canonical path**
  (`docs/engineering/PRODUCTION_ARCHITECTURE_MAP.md` §3 Call chain A, §4 Call
  chain B), or by supplying a collaborator that the canonical scheduler calls.
- A helper that performs a target-facing request outside
  `campaign_preparation.execute_authorized_operation` is a parallel engine,
  regardless of size.
- The GUI is a presentation and operator layer. It may not grow an engine.
  (`bugbounty/cli/commands/gui.py`: "No separate frontend server, no database,
  no broker.")

## 7. Exact approvals, scope, budgets, restart safety, duplicate prevention

- **Exact approvals.** An approval binds a specific operation fingerprint:
  method, resolved URL, parameter set, principal, authority, expiry. A change
  to any bound field invalidates the approval; the operation must be
  re-approved. No wildcard, prefix, or "same shape" approval.
- **Exact scope.** Only program-declared assets, under the program's declared
  scope semantics. A wildcard is not a licence to invent hosts.
- **Exact budgets.** Request budgets are enforced on the approval path. An
  individual operator approval is not a budget override. Consumption is
  persisted **before** issuance so a crash cannot refund and cannot double
  debit.
- **Restart safety.** All state that matters is durable and re-readable:
  `state.json` (atomic), `events.jsonl` (hash-chained), leases, ledgers.
  A restart must re-derive, never re-execute, an already-consumed operation.
  Operation identity is the duplicate-prevention key.
- **Duplicate prevention.** No operation executes twice. Re-arming approved
  work re-arms the *next* unexecuted operation; it never replays a consumed
  one. The ledger is authoritative.

## 8. Implementation and tests required — not plans alone

- A deliverable is code plus the tests that prove it, run and reported with
  real output.
- A design document, a stub, a TODO, or a type annotation is not a
  deliverable.
- Prose claims about behaviour must cite the test that demonstrates it, or be
  labelled as unverified.
- Interfaces are versioned and their tests live with them.

## 9. All unresolved blockers reported honestly

- `BLOCKERS.md` is the single list. A blocker is reported with: what blocks,
  the exact error or absent precondition, what was already tried, and the
  smallest thing that would unblock it.
- Do not silently skip. Do not mark done what is blocked. Do not downgrade a
  blocker to a note.
- **Baseline failures are never reported as new regressions**, and never
  hidden. Pre-existing failures are recorded in `BASELINE_TEST_RESULTS.md` and
  distinguished from anything you introduce.
- If verification could not be performed, say so plainly and say why.

---

## 10. Standing prohibitions

- No live target contact without an exact, operator-granted authorization and a
  campaign in an authorized state.
- No edits to the frozen Phase 31 artifacts.
- No weakening, bypassing, or reordering any gate in
  `agent/campaign_manager.py`, `agent/guardian.py`, or
  `agent/campaign_preparation.py`.
- No autonomous program-exhaustion transition, no self-issued authority.
- No emulator, VM, or container substitution for a real environment where the
  program requires one.
