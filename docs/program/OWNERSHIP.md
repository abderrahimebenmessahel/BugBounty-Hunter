# OWNERSHIP — file ownership and serialized integration

Established 2026-11-29. Binding for the parallel engineering program.

---

## 0. Decision: worktrees are NOT used in this repository

This is a **prohibition**, not a preference. Evidence collected 2026-11-29:

| Fact | Measured value |
|---|---|
| Tracked files at HEAD `0903a52` | **112** |
| Tracked files under `agent/` | **0** |
| Tracked files under `ingestion/`, `models/`, `state/`, `config/` | **0, 0, 0, 0** |
| Modified tracked files (uncommitted operator work) | **4** files, **+2,834 / −61** lines |
| Untracked files (the working implementation) | **4,989** |
| `bugbounty/` tracked vs present | 4 tracked, ~60 present |
| `tests/` tracked vs present | 2 tracked, 368 present |
| `tools/` tracked vs present | 1 tracked, ~189 present |

Composition of the 112 tracked files: 104 under `data/`, 4 under `bugbounty/`,
2 under `tests/`, 1 under `tools/`, 1 `.gitignore`.

**Conclusion.** `git worktree add` materializes a checkout of a commit, and a
commit of HEAD contains no `agent/` tree, no `ingestion/`, no `models/`, no
`state/`, no `config/`, and 2 of 368 test files. A worktree of this repository
would contain **no scheduler, no engine, and effectively no tests**. It would
also omit the 2,834 lines of uncommitted edits in:

- `bugbounty/gui/api.py` (+2,473)
- `bugbounty/hermes_bridge/daemon.py` (+/−)
- `bugbounty/hermes_bridge/state.py` (+/−)
- `tests/test_hermes_bridge_gui.py` (+/−)

Both omission classes are disqualifying: the missing engine makes a worktree
non-functional, and the missing uncommitted edits would destroy work in
progress. Therefore:

> **No participant may create, use, or migrate to a `git worktree` for this
> program.** All work occurs in the single canonical checkout:
> `<project-root>`.
> (A second, stale worktree exists at
> `<local-worktree>`; it holds only the 112
> tracked files. It is **read-only evidence** and must not be edited.)

Because physical isolation is unavailable, isolation is enforced by
**ownership plus serialization** (sections 1–4).

---

## 1. Preserved state — do not disturb

The following are operator-owned and outside every model's write set:

- The 4 uncommitted modified files, *except* additions by their owner below.
- `.claude/`, `.env.example`, `token_test.txt`, `secret*`, any `~/.bbh/`
  credential store.
- `data/` runtime state. Tests must use `tmp_path`; no test may write to
  `data/`.
- `tools/phase31_frozen_fingerprints.json` and the six frozen artifacts it
  pins.

Any change that would delete, revert, reformat, or `git checkout` a preserved
path is a protocol violation and must be reported, not performed.

---

## 2. Write-set ownership

Each path has exactly one owner. A non-owner may **read** any path, may
**write tests that exercise** any path, but may not modify it.

### Model 1 — Scheduler & Studio integration (program owner)

```
agent/campaign_scheduler.py              # sole owner
agent/autonomous_launch.py               # ProductionCollaborators wiring
agent/scheduler_bots.py
bugbounty/gui/api.py                     # additive only — see §5 hazard
bugbounty/gui/server.py
bugbounty/gui/runtime.py
bugbounty/run_supervisor/daemon.py
bugbounty/run_supervisor/state.py
bugbounty/cli/commands/campaign.py
bugbounty/cli/commands/research.py
bugbounty/cli/commands/gui.py
docs/program/*
```

### Model 2 — Semantic evidence & test-state

```
agent/controlled_evidence.py
agent/external_controlled_evidence_admission.py
agent/provenance_aware_evidence_admission.py
agent/trusted_evidence_ingestion.py
agent/evidence_correlation.py
agent/evidence_input_correlation.py
agent/evidence_intelligence.py
agent/evidence_reasoning_analyst.py
agent/evidence_acquisition_planner.py
agent/evidence_body_extractor.py
agent/live_evidence_retention.py
agent/passive_evidence_requirements.py
agent/passive_evidence_satisfaction.py
agent/passive_observation_inventory.py
agent/response_observation.py
agent/post_transport_response_interpretation.py
agent/provenance_identity.py
agent/semantic_evidence_binding.py
agent/semantic_capability_decision.py
agent/semantic_vocabulary_contract.py
agent/trusted_capability_semantics.py
agent/trusted_semantic_producers.py
agent/trusted_semantic_sources.py
agent/operator_semantic_declaration.py
agent/test_state_readiness.py            # NEW — Model 2 creates
```

### Model 3 — Hypothesis / comparison / chaining

```
agent/hypothesis_verification.py
agent/hypothesis_provenance_verification.py
agent/vulnerability_hypothesis.py
agent/comparison_registry.py
agent/chain_artifacts.py
agent/chain_builder.py
agent/chain_composer.py
agent/chain_discovery.py
agent/chain_hypothesis.py
agent/chain_pipeline.py
agent/vuln_chain.py
agent/candidate_finding.py
agent/finding_class_policy.py
agent/finding_normalizer.py
agent/differential_assessment.py
agent/differential_execution_readiness.py
agent/differential_follow_up.py
agent/differential_integration.py
agent/differential_orchestration.py
agent/differential_target_authorization.py
agent/principal_differential.py
agent/auth_differential.py
agent/link_quality.py
```

### Model 4 — Browser / API acquisition

```
agent/cdp_client.py
agent/browser_discovery.py
agent/authenticated_browser_session.py
agent/authenticated_execution_context.py
agent/dynamic_discovery.py
agent/live_dynamic_discovery.py
agent/http_get_evidence_adapter.py
agent/http_head_adapter.py
agent/http_mutation_evidence_adapter.py
agent/graphql_introspection.py
agent/graphql_mutation_engine.py
agent/parameter_artifact.py
agent/parameter_discovery_adapter.py
agent/parameter_pollution_engine.py
agent/duplicate_parameter_differential.py
agent/mass_assignment_engine.py
agent/blind_ssrf_engine.py
agent/race_condition_engine.py
agent/privilege_differential_engine.py
agent/reflection_context_follow_up.py
agent/xss_reflection_analyzer.py
agent/xss_reflection_profile.py
agent/sqli_error_based_profile.py
agent/ssrf_profile.py
agent/cors_profile.py
agent/path_traversal_profile.py
agent/excessive_data_exposure_profile.py
agent/jwt_session_profile.py
agent/exposure_marker_declaration.py
agent/live_validation.py
agent/live_differential_dispatch.py
ingestion/*
```

### Model 5 — Safety / recovery / performance

```
agent/guardian.py                        # integrity-critical; see §3
agent/approval_gate.py
agent/approval_packet.py
agent/trust_gate.py
agent/disclosure_gate.py
agent/secret_redaction.py
agent/credential_boundary.py
agent/credential_reference_store.py
agent/credential_resolution.py
agent/credential_source_production.py
agent/credential_validation.py
agent/operator_trust_provider.py
agent/recovery_policy.py
agent/self_repair.py
agent/run_lifecycle.py
agent/campaign_lifecycle.py
agent/missing_authority_record.py
```

### Model 6 — Benchmarks, source analysis, acceptance, verification reports

```
agent/model_benchmark.py
agent/model_gateway.py
agent/model_providers.py
agent/bot_model_adapters.py
tools/check_phase31_frozen_fingerprints.py
tools/memory_integrity_validator.py
tools/*verif*  tools/*accept*  tools/*baseline*
docs/reports/*
```

### Shared, append-only (no one edits in place)

```
docs/program/STATUS.md
docs/program/BLOCKERS.md
docs/program/INTEGRATION_QUEUE.md
```
Append a dated entry. Never rewrite another participant's entry.

### Unowned-by-explicit-omission

Everything else in `agent/` (planning, research roles, mission control,
reporting, `campaign_planner.py`, `campaign_manager.py`,
`campaign_preparation.py`, `campaign_target_selection.py`, `orchestrator.py`,
`task_scheduler.py`, …) is **frozen to Model 1** unless this document is
amended in writing. A model that needs a change there requests it through
`INTEGRATION_QUEUE.md`; it does not edit.

---

## 3. Integrity-critical files

These carry authorization guarantees. A diff touching them requires, in the
same change: an offline test proving the guarantee still holds, and an explicit
statement in `INTEGRATION_QUEUE.md`.

```
agent/guardian.py
agent/campaign_manager.py              # sixteen gates
agent/campaign_preparation.py          # Guardian-before-execute ordering
agent/campaign_authorization_envelope.py
agent/live_authorization.py
agent/live_scope_gate.py
agent/authorized_operation_capabilities.py
agent/controlled_execution.py
agent/independent_reproduction.py
scope_validator.py
```

**Frozen Phase 31 artifacts** (six, pinned by SHA-256 — never edit; enforced
mechanically by `tools/check_phase31_frozen_fingerprints.py`):

Run `python tools/check_phase31_frozen_fingerprints.py` before claiming any
milestone. A mismatch is a hard stop.

---

## 4. Serialization protocol (replaces physical isolation)

1. **One writer per path at a time.** Before editing, append an intent record
   to `INTEGRATION_QUEUE.md` naming the paths and the change.
2. **No concurrent edits to one path.** If a path is claimed and your work
   needs it, queue and do other work.
3. **Integrate serially.** Exactly one participant integrates at a time. The
   integrator: focused tests first, then merge, then re-run focused, then
   record the outcome in `INTEGRATION_QUEUE.md`.
4. **Handoff = interface + tests.** A change is not "ready to integrate" until
   it ships both the contract it implements and the tests that prove it. Code
   without tests is not a handoff.
5. **Integration order is fixed** (see `INTEGRATION_QUEUE.md` §order).
6. **Every merge re-runs** the focused suite plus the Phase 31 fingerprint
   check. No exceptions.
7. **Conflicts are resolved by the owner of the path**, not by the integrator,
   except for trivial mechanical conflicts (imports, adjacent appends).

---

## 5. Hazards specific to this repository

- **`bugbounty/gui/api.py` has 2,473 uncommitted added lines** and is 4,888
  lines long. Owner: Model 1. Changes there must be **additive** — append new
  handlers and route-table entries; do not reformat, reorder, or reimplement
  existing handlers. Verify by diffing line counts before/after.
- **`agent/campaign_scheduler.py` is 7,788 lines** and is the program's central
  contract. Extract-only changes are preferred over rewrites.
- **Background test runs leave `.log` files at the repo root.** They are
  untracked noise; name them `.baseline_<date>_*.log` and never delete
  another participant's log.
- **`pytest-timeout` is not installed** — `--timeout` is rejected and pytest
  exits before running anything. Do not add it; do not pass it.
- **`hypothesis`'s native module is blocked by Windows Smart App Control.**
  Every run must set `PYTEST_ADDOPTS="-p no:hypothesispytest"`. Do not modify
  tests to work around this.
- **`find` over the repo root is unusably slow** (thousands of loose files).
  Use targeted `ls`/`git ls-files`/Glob.

---

## 6. Amendments

Amendments are written here before or with the change they authorize. Silence
is not permission.

### A-1 · 2026-11-29 · C6 test-state readiness: Model 2 → Model 1

`agent/test_state_readiness.py` was assigned to Model 2 as part of C6. No W2
handoff has arrived, and C6 gates execution on the canonical path Model 1 owns,
so it is reassigned to Model 1 for this program run.

- Write set addition for Model 1: `agent/test_state_readiness.py`,
  `agent/test_state_readiness_*` (none planned).
- Model 2 retains C1/C3/C4 and may supersede the implementation provided it
  keeps the `bbh-test-state-v1` contract in `INTERFACE_CONTRACTS.md` §C6 and
  carries its tests across.
- Recorded in `INTEGRATION_QUEUE.md`.

### A-2 · 2026-11-30 · Baseline domain: the paths the write-set tables never enumerated

Creating the version-control baseline (closing B-1) required staging the whole
reproducible system, and that surfaced paths this document never assigned:
`models/`, `state/`, `config/`, the seven root-level modules the engine and
tests import, and the build/config files. They are not a new claim — they are
the pre-existing domain records and entry modules the program has been building
on since before the workstreams were carved.

Effective ownership is now explicit, so A9 has something to evaluate against:

```
# Baseline domain — Model 1 (program owner), pre-existing system paths
models/
state/
config/
tools/
filters.py
logging_.py
recommendation.py
scoring.py
scope_validator.py
prepare_eternal_workflow.py
run_validation_213.py
pytest.ini
requirements.txt
README.md
```

The omission clause in §2 still applies to `agent/`: any `agent/` path not
listed in a workstream block is Model 1's. Model 6's explicit `tools/` entries
(`tools/check_phase31_frozen_fingerprints.py`,
`tools/memory_integrity_validator.py`, `tools/*verif*`, `tools/*accept*`,
`tools/*baseline*`) still win over the `tools/` domain default, because an
explicit entry is checked first; the rest of `tools/` is Model 1's pre-existing
operational tooling. The domain defaults are unchanged
from §2: `bugbounty/` is Model 1's, `ingestion/` is Model 4's.

**Excluded from the baseline on purpose** (so the registry does not imply
ownership of them): `data/` (runtime state), `config/settings.json.bak` (a
backup), logs and caches, and root scratch files (`.appr*.json`,
`.approvals.log`, `token_test.txt`, `.tmp_bearer/`, `.bak_*.py`, `_tmp*`,
`tmp_*`).

### A-3 · 2026-12-01 · Sanitized-baseline remediation write set

The W6 frozen-baseline review rejected the artifact because the committed
`data/` tree carried raw cookie values and the suite could not restore from
the commit.  The remediation replaces that real evidence tree with a small set
of **synthetic fixtures** and the three project-memory documents, and makes
A8 cookie-aware.  This amendment assigns exactly those paths, so A9 has a
documented owner rather than an omission:

```
# Sanitized-baseline remediation — operator-directed (2026-12-01)
PROJECT_MEMORY.md
PROJECT_ARCHITECTURE.md
PROJECT_RUNTIME_PATHS.md
.scope_evidence/
data/fixtures/
data/programs/13291.json
data/programs/264.json
data/programs/44045.json
data/programs/1078.json
data/campaign_manager/
data/campaigns/
data/reconstruction/
data/spec4/
data/campaign_vercel/
data/campaign_bykea/
data/campaign_appstore/
data/campaign_privy/
data/campaign/
data/missions/
data/operator_declarations/
data/admission/
data/experiment-functional-page/
data/live_event_ledger.json
BASELINE_REMEDIATED.md
```

`data/` remains excluded as *runtime state* in general; only the explicit
fixture paths above are part of this remediation's write set.  Every fixture
under them is synthetic and carries a `SYNTHETIC FIXTURE` label in its notes
or a sibling README.  The real evidence tree is not distributed and is not
part of this repository or any of its refs.

### A-4 · 2026-12-01 · Root launchers, guides, prompt modules and fixture roots

The clean-room baseline restores the operator-facing launchers and guides that
the test surface reads, and a few fixture roots not enumerated in A-3.  They
are synthetic/source material, never evidence:

```
# Clean-room root and fixture paths — operator-directed remediation
.gitignore
RESTORE.md
CONTROLLED_REAL_CAMPAIGN_REPORT.md
CONTROLLED_REAL_CAMPAIGN_RESULT.md
artifacts/
gui.ps1
gui.cmd
GUI_LAUNCH_GUIDE.md
CLI_GUIDE.md
PROJECT_OPERATOR_RUNBOOK.md
operator_prompt.md
prompts/
_phase64_campaign.py
_phase82b_recovery_offline.py
data/README_SYNTHETIC_FIXTURES.md
data/programs/2943.json
data/programs/48043.json
data/programs/59176.json
data/programs/73506.json
data/validation-p21/
data/campaign_insightly/
```

### A-5 · 2026-12-26 · Public-release files

The open-source release adds standard repository files that did not exist in
the engineering baseline. They are owned by the public-release workstream and
are listed here so the A9 attribution check covers every path in the release
tree:

```
# Public-release files — operator-directed (2026-12-26)
LICENSE*
ETHICS.md
SECURITY.md
CONTRIBUTING.md
CODE_OF_CONDUCT.md
CHANGELOG.md
.github/*
.gitattributes
```
