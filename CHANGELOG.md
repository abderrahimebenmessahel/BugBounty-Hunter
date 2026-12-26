# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-12-26 — Initial public research preview

This is the first public release of BugBounty-Hunter, published as a clean-room
repository with fresh Git history. It is a **research preview**: not production
ready, and no real-world vulnerability discovery is claimed.

### Included

- Scope-driven, authorization-gated research platform:
  - fail-closed scope validation (`scope_validator.py`, `models/scope.py`);
  - sixteen-gate execution authorization and campaign lifecycle
    (`agent/campaign_manager.py`, `agent/campaign_lifecycle.py`);
  - approval gate and fingerprint-bound approvals (`agent/approval_gate.py`,
    `agent/approval_packet.py`);
  - authorization envelopes with capability-bound method/request ceilings
    (`agent/campaign_authorization_envelope.py`,
    `agent/authorized_operation_capabilities.py`);
  - bounded controlled execution and the frozen Phase 31 runner
    (`agent/controlled_execution.py`, `agent/live_validation.py`,
    `agent/live_scope_gate.py`, `agent/live_authorization.py`,
    `agent/mission_control.py`, `agent/http_get_evidence_adapter.py`);
  - rate limiting, no redirect following, and credential-policy enforcement;
  - evidence retention/admission and semantic contracts
    (`agent/controlled_evidence.py`, `agent/provenance_aware_evidence_admission.py`,
    `agent/semantic_contracts.py`);
  - differential, multi-class and adaptive research modules.
- Interfaces: CLI (`python -m bugbounty`), loopback-only Operator Console /
  Campaign Studio GUI (`bugbounty/gui/`), run supervisor and Hermes bridge.
- Ingestion adapters for HackerOne and Bugcrowd (`ingestion/`).
- Acceptance and verification tooling: `tools/verify_program_acceptance.py`,
  `tools/verify_vcs_baseline.py`, `tools/memory_integrity_validator.py`,
  `tools/check_phase31_frozen_fingerprints.py`, `tools/scan_secret_leaks.py`,
  deterministic benchmark fixtures, and the offline test suite.
- Documentation: [README.md](README.md), [ETHICS.md](ETHICS.md),
  [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md),
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [LICENSE](LICENSE),
  [RESTORE.md](RESTORE.md), [CLI_GUIDE.md](CLI_GUIDE.md),
  [PROJECT_OPERATOR_RUNBOOK.md](PROJECT_OPERATOR_RUNBOOK.md),
  [GUI_LAUNCH_GUIDE.md](GUI_LAUNCH_GUIDE.md), project memory/architecture docs,
  and the retained engineering reports.
- Synthetic fixtures only: `data/` and `.scope_evidence/` contain no live
  campaign evidence, cookies, sessions, or credentials.

### Test baseline

Observed on the release tree (full suite, offline):

- `python -m pytest -q` — **8443 passed, 284 skipped, 0 failed, 0 errors**
  (32 subtests passed; ~21 minutes on the verification host, CPython 3.14.7 /
  Windows). Skips are documented: synthetic evidence contract / live /
  optional dependencies / git-check on a plain archive.
- `tools/check_phase31_frozen_fingerprints.py` — 6/6.
- `tools/memory_integrity_validator.py` — 0 errors / 0 warnings / 0 info.
- `tools/verify_program_acceptance.py --only A8 --secret-scan .` — 0 raw
  credential findings.

### License

Apache License, Version 2.0 — see [LICENSE](LICENSE).
Copyright 2026 BugBounty-Hunter contributors.

### Explicit limitations

- **Research preview — not production ready.** The platform is a local
  engineering and research instrument; it is not a deployed service.
- **No real-world vulnerability discovery is claimed.** The distributed tree
  contains no real finding, candidate, or live target evidence.
- **Historical evidence is not distributed.** Tests that depend on historical
  operator-local artifacts skip with an explicit reason from
  `tests/fixtures/operator_evidence_contract.json`; a synthetic substitute is
  never fabricated.
- **A9/D2 ownership and gate-integrity evaluation is structural**, not a
  semantic diff against an older engine.
- **No authorization to test any target.** Use of the software remains subject
  to [ETHICS.md](ETHICS.md) and the target program's policy.
