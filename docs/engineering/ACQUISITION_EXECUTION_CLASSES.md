# W4 — Browser / API acquisition: supported and blocked execution classes

Model 4 handoff. Written 2026-11-29 against the canonical checkout
`<project-root>` (no worktree was used).

This is the report of **what the acquisition layer can and cannot do**, the
**stable interface** Models 1/2/3 consume, and the **exact blockers** that keep
a write from happening. Every claim below cites a module or a test.

---

## 1. What was built

| Path | Role |
|---|---|
| `agent/acquisition_contracts.py` | The shared vocabulary: `ExecutionClass`, `ExecutionContract`, `ApprovalScope`, `AcquisitionCandidate`, `AcquisitionBundle`, provenance, route normalisation, `DiscoveryCheckpoint`, semantic publication |
| `agent/browser_workflow.py` | Declared browser workflows: five action classes, isolated anonymous/authenticated contexts, chunk/route waiting, XHR/fetch/GraphQL shape capture, attested per-program origin allowlists, the approval-gated canonical entry |
| `agent/openapi_acquisition.py` | Offline OpenAPI 2/3 and YAML/JSON parsing into typed operations, parameters, request-body fields, security declarations, links and resources |
| `agent/graphql_acquisition.py` | Offline schema-artifact and operation-document classification with the query/mutation/subscription distinction; the only GraphQL shape extractor |
| `agent/schemathesis_planning.py` | Recorded Schemathesis adoption verdict, value-free read-only case generator, real-Guardian gate |
| `agent/browser_discovery.py` | **Additive only**: `execute_authorized_browser_acquisition()` dispatches to the workflow entry when `workflow_plan.json` exists; the existing journey is unchanged |
| `tests/test_acquisition_contracts.py` | 19 tests — contract semantics, dedupe, provenance, checkpoint |
| `tests/test_openapi_acquisition.py` | 11 tests — typed candidates, write refusals, external refs, YAML, Swagger 2 |
| `tests/test_graphql_acquisition.py` | 14 tests — classification, read-only enforcement, shapes |
| `tests/test_schemathesis_planning.py` | 9 tests — verdict, case generator, Guardian gate |
| `tests/test_browser_workflow.py` | 18 tests — 7 real Chrome runs against a local SPA fixture |
| `tests/test_acquisition_restart.py` | 4 tests — restart, route normalisation, foreign checkpoint |

No new runtime dependency was added: Playwright is not installed on this
host, so the adapter extends the existing stdlib CDP client
(`agent/cdp_client.py`) rather than introducing a second browser stack.
Static assets are excluded and duplicate/locale routes collapse, so a planner
sees functional application paths rather than static or duplicate content;
final path ranking stays with the scheduler's existing
`best_link_endpoint`/`best_get_parameter` heuristics.

**No file outside Model 4's write set was edited.** In particular
`agent/guardian.py`, `agent/campaign_manager.py`,
`agent/campaign_preparation.py`, `agent/campaign_scheduler.py`,
`agent/authorized_operation_capabilities.py` and the six frozen Phase 31
artifacts are untouched (`tools/check_phase31_frozen_fingerprints.py` → 6/6).

---

## 2. Execution classes

The vocabulary is deliberately small and every class has exactly one meaning.

| Class | Meaning | Permitted when | Refusal code |
|---|---|---|---|
| `read_only_navigation` | Load one URL inside the attested asset/static-origin set | a read-only approval is in force | `read_only_approval_missing` |
| `observation_only` | No transport action; read DOM/JSON shape at a checkpoint | a read-only approval is in force | `read_only_approval_missing` |
| `fill_without_submit` | Set declared input values; never submit | a read-only approval is in force | `read_only_approval_missing` |
| `read_only_query` | A `GET`/`HEAD` operation, or a GraphQL **query** operation | a read-only approval is in force | `read_only_approval_missing` |
| `schema_read` | Read a schema/document already in hand | a read-only approval is in force | `read_only_approval_missing` |
| `test_data_submission` | Write declared test data to exactly one declared form | **separate** approval naming that action's exact fingerprint **and** a capability that allows it | `test_data_submission_requires_separate_approval` |
| `state_changing` | Any state-changing action | **never** — no action object may declare it | `state_changing_blocked_by_default` |
| `write_operation` | A documented non-read method (`POST`/`PUT`/`PATCH`/`DELETE`/…) | **separate** approval naming the exact operation | `schema_advertises_write_operation` |
| `mutation` | A GraphQL mutation | **separate** approval naming the exact operation fingerprint | `graphql_mutation_requires_separate_approval` |
| `subscription` | A GraphQL subscription | **separate** approval naming the exact operation fingerprint | `graphql_subscription_requires_separate_approval` |

Rules enforced structurally by `execution_contract()`:

- An `ApprovalScope` permits the read classes only when `read_only` is true.
- A write class is permitted **only** when the candidate's exact fingerprint is
  in `write_action_fingerprints`. There is no wildcard: `"*"` and short
  placeholders are rejected at construction
  (`tests/test_acquisition_contracts.py::test_a_write_approval_cannot_be_a_wildcard`).
- `approval=None` denies every class, including reads. Discovery can describe
  structure without an approval; nothing is planner-ready until one exists.
- `require_permitted()` raises **before** any transport call.

---

## 3. Supported, blocked, unsupported

### Supported (implemented and proven offline)

| Capability | Proof |
|---|---|
| One isolated browser workflow (anonymous or authenticated) with explicit action classes | `test_browser_workflow.py` (6 Chrome runs) |
| JavaScript-only evidence: the seed HTML names nothing; the workflow observes the XHR parameter | `test_the_seed_html_names_no_security_relevant_evidence` + `test_a_spa_exposes_evidence_only_after_javascript_execution` |
| Dynamic chunk completion (`performance` resource-count stabilisation) and declared SPA route waiting | `chunk_settle_reached` assertion, `test_a_declared_route_is_awaited_after_navigation` |
| XHR/fetch/GraphQL shape capture of **blocked** writes (operation type, name, field names, variable names only) | `journey["graphql"]`, `capture_graphql_shape` tests |
| Per-program attested origin allowlist; a tampered fingerprint or missing attestation refuses | `test_an_allowlist_without_attestation_refuses`, `test_a_tampered_allowlist_fingerprint_refuses` |
| Same-origin-only application traffic; a different port on the same host is a different origin | `test_a_spa_exposes_evidence_only_after_javascript_execution` (`origin_not_attested`) |
| OpenAPI 2.0 / 3.0 / 3.1, JSON and YAML, local `$ref` resolution only | `test_openapi_acquisition.py` |
| OpenAPI reads become typed, provenance-bearing planner candidates | `test_a_get_operation_becomes_a_typed_planner_candidate_with_provenance` |
| Documented writes, GraphQL mutations/subscriptions and write forms are refused with a precise blocker | `test_a_documented_write_is_refused_with_a_precise_contract`, `test_a_mutation_cannot_execute_under_a_read_only_query_approval` |
| Documented links become sequences (never crawls) | `test_a_documented_link_becomes_a_sequence_not_a_crawl` |
| Locale/trailing-slash/`{param}`/numeric-id normalisation collapses duplicates | contracts + OpenAPI + restart tests |
| Restart does not repeat completed discovery | `test_a_restart_does_not_repeat_completed_discovery`, `test_an_approved_workflow_persists_and_does_not_repeat` |
| Every durable record is value-free and credential-free | asserted over every persisted JSON in both restart tests |
| No arbitrary click path exists | `test_the_adapter_has_no_arbitrary_click_or_submit_path` (source assertion: no `.click(`, no `MouseEvent`; `requestSubmit` only inside the declared submission branch) |
| Uninterceptable egress channels are refused before page script | `WebSocket`/`EventSource` replaced by a throwing constructor via `Page.addScriptToEvaluateOnNewDocument`; `Network.setBypassServiceWorker(bypass=True)`. Proven by `WS-REFUSED` in the fixture's DOM (`test_a_spa_exposes_evidence_only_after_javascript_execution`) |

### Blocked (expressible, refused, with the reason)

| Blocked thing | Where it is refused | Code |
|---|---|---|
| Form submission through the canonical entry | `execute_authorized_browser_workflow` checks the registered capability's allowed classes | `workflow_capability_forbids_action` |
| Any non-read HTTP method reaching the network | `Fetch.requestPaused` fails the request after capturing its shape | `non_read_method:<M>` |
| Third-party / non-attested origin | `Fetch.requestPaused` | `origin_not_attested` |
| Image/Font/Media subresources | `Fetch.requestPaused` | `static_media_resource` |
| WebSocket / EventSource | page-boundary constructor override (Fetch cannot intercept them) | `blocked-by-acquisition-policy` |
| Service-worker-served requests | `Network.setBypassServiceWorker(bypass=True)` before navigation; a protocol refusal is recorded as a limitation | — |
| Navigation outside the attested asset set | `plan_workflow` and `_execute_one` | `out_of_scope_asset` |
| Seed outside the program's allowlist | canonical entry, before a browser starts | `workflow_seed_out_of_scope` |
| Unattested or tampered allowlist | `ProgramOriginAllowlist.from_record` / `verify` | `workflow_allowlist_unattested` |
| External `$ref` | OpenAPI adapter; recorded, never fetched | `external_reference_not_fetched` |
| A plan with no Guardian clearance | `guardian_gate` | `guardian_unavailable` / `guardian_refused` |
| A second discovery pass over a completed scope | `DiscoveryCheckpoint` before transport | `already_completed` (0 requests) |

### Unsupported / out of scope (honest gaps)

1. **No new capability is registered.** The canonical browser entry uses
   `controlled_browser_discovery`, whose contract allows `GET`-only navigation
   and forbids form submission. `test_data_submission` and `state_changing` are
   fully modelled and unit-tested, but no production path can execute them
   until an integrity-critical capability is registered by its owner and an
   operator approves the exact action. This was a deliberate non-edit.
2. **No cookie-jar persistence.** An authenticated context is either a
   runtime-only credential header injected into same-origin requests, or the
   existing operator-login isolated profile. No profile, cookie or credential
   is persisted by this adapter.
3. **No external reference resolution and no remote document fetch.** A
   document must already be in hand.
4. **YAML needs PyYAML.** Absent, a non-JSON document is refused with an
   explicit message; JSON always works.
5. **No GraphQL execution of any kind.** `graphql_introspection` remains the
   only schema transport; this adapter classifies its artifact and documented
   operation files offline. `plan_single_operation` reports
   `transport: none` and `executable: false`.
6. **No scheduler/planner edits.** Consumption is a documented handoff
   (§5), not a merge.
7. **A page-initiated `GET` form submission is a read navigation.** The
   adapter itself never submits a form; a page that auto-submits a `GET` form
   sends a same-origin read whose query values are stripped from every durable
   artifact. A page-initiated `POST` form is blocked by method.
8. **Service-worker bypass depends on the protocol method.** If
   `Network.setBypassServiceWorker` is rejected, the limitation is recorded in
   the journey and the bundle rather than silently ignored.

---

## 4. Schemathesis: recorded verdict

`evaluate_schemathesis()` returns `adopted=False`,
`verdict="NOT_ADOPTED_AS_DISPATCHER"` with four reasons, the first three of
which stand whether or not the package is installed:

1. **single_boundary_conflict** — every request must pass one interception
   point before transport and be cleared by Guardian before a budget is
   debited; Schemathesis' runner owns its own HTTP client.
2. **write_by_default** — it generates cases for every advertised method; this
   project refuses writes without an exact operator-approved fingerprint.
3. **values_are_not_provenance** — its cases embed concrete generated values;
   durable artifacts here carry parameter names and provenance only.
4. **no_incremental_value** — its offline generation reproduces a bounded walk
   `openapi_acquisition` already performs.

The safe idea is implemented instead: `generate_read_only_cases()` produces one
value-free `GET`/`HEAD` description per planner-ready read operation, and
`guardian_gate()` routes every plan through the **real**
`Guardian.check_authorization`. With no envelope, the real Guardian refuses
(`test_the_real_guardian_refuses_without_an_envelope`); a cleared plan is still
`executable: false`.

---

## 5. The stable acquisition interface (Models 1, 2, 3)

### 5.1 Producer contract

Every adapter returns one `AcquisitionBundle`
(`schema_version = "bbh-acquisition-v1"`) with:

```
program_id, asset, source_kind, source_reference, requests_made
candidates : tuple[AcquisitionCandidate]     # deduplicated, deterministic order
blocked    : tuple[{code, detail, ...}]      # every refusal, with its reason
limitations: tuple[str]                      # what the adapter could not see
digest     : sha256 over candidates+blocked
```

An `AcquisitionCandidate` carries `kind` (`endpoint|parameter|workflow|resource|
graphql_operation`), `method`, `route_template`, `name`, `location`,
`resource_reference`, `validated`, `provenance` and `execution`.

`provenance` is a superset of the existing `ExtractionProvenance` fields and
carries the `bbh-evidence-prov-v1` fields (`evidence_id`,
`operation_fingerprint`, `principal_handle`, `observed_epoch`, `transport`,
`retention_kind`, `redaction`, `source_reference`) plus
`source_evidence/extraction_method/confidence/eligibility_reason`,
`authorization_id`, `capability_id`, `principal_context`, `in_scope`.

### 5.2 Model 1 — scheduler / Studio

- `bundle.to_surface_record()` returns a `bbh-application-surface-v1` record
  whose endpoints are absolute and accepted by
  `agent.application_surface._canonical_endpoint`; persist it at
  `<root>/campaign_studio/<campaign>/application_surfaces/<digest>.json` and
  the existing `load_application_surfaces` / `_derive_surface_follow_ups`
  path consumes it with no change
  (`test_the_surface_record_is_accepted_by_the_existing_reader`).
- `agent.browser_discovery.execute_authorized_browser_acquisition(root)` is the
  dispatch point: a `workflow_plan.json` in the prepared root selects the
  workflow entry; otherwise the existing journey runs byte-for-byte.
- `DiscoveryCheckpoint(root, program_id, asset)` must be consulted before a
  pass and marked after it; the key is
  `completion_key(kind, program_id, asset, scope)`.

### 5.3 Model 2 — evidence and semantics

- Every candidate's provenance is already in the C3 shape, including the
  critical `retention_kind` distinction (`observed_structure` for a journey,
  `documented_specification` for a document) and `redaction`
  (`suppressed` / `unauthenticated`).
- `semantic_publication(semantic_type, provenance, established)` reads Model
  2's `VOCABULARY_INDEX` by reference and returns the contract's own
  `derivation_rule`, `derivation_rule_version`, `provenance_requirements` and
  `blockers`. It marks a type `claimable` only when the provenance carries an
  authorization reference; otherwise `evidence_required`. No new vocabulary was
  introduced.
- The adapter never claims `graphql_mutation`: that type requires an authorized
  mutation observation with a proven write effect, which acquisition cannot
  produce.

### 5.4 Model 3 — hypothesis / comparison

- `candidate_id` and `dedupe_key` are deterministic; `execution.action_fingerprint`
  is `wfap-…` (workflow action) or `gqop-…` (GraphQL operation), so a
  comparison can bind an observation to the exact action that produced it.
- `bundle.refused_candidates()` gives the comparison layer the refusals with
  their codes, so "not tested" is distinguishable from "tested and same".
- `Plan`/`GuardianGate` records never assert execution: `executable` is always
  `false` at this layer.

---

## 6. Required tests → proof

| Required proof | Test |
|---|---|
| A SPA exposes security-relevant evidence only after JS/workflow execution | `tests/test_browser_workflow.py::test_a_spa_exposes_evidence_only_after_javascript_execution` (and the premise test above it) |
| OpenAPI operations become typed research candidates with provenance | `tests/test_openapi_acquisition.py::test_a_get_operation_becomes_a_typed_planner_candidate_with_provenance` |
| A GraphQL mutation cannot execute under a read-only query approval | `tests/test_graphql_acquisition.py::test_a_mutation_cannot_execute_under_a_read_only_query_approval` |
| Third-party/static-origin restrictions and secret redaction remain enforced | `test_a_spa_exposes_evidence_only_after_javascript_execution`, `test_an_authenticated_context_attaches_only_to_the_asset`, `test_a_blocked_graphql_request_yields_only_names_and_types` |
| No arbitrary click, form submission, or out-of-scope request occurs | `test_the_adapter_has_no_arbitrary_click_or_submit_path`, `test_a_navigation_outside_the_declared_assets_is_refused`, `test_the_capability_forbids_a_write_action_even_with_a_plan`, `counter.posts == []` in every browser test |
| Restart does not repeat completed discovery | `tests/test_acquisition_restart.py::test_a_restart_does_not_repeat_completed_discovery`, `tests/test_browser_workflow.py::test_an_approved_workflow_persists_and_does_not_repeat` |
| Route normalisation prevents duplicate operations | `tests/test_acquisition_contracts.py::test_locale_and_identifier_variants_collapse_to_one_candidate`, `tests/test_acquisition_restart.py::test_route_normalisation_produces_no_duplicate_operation` |

Commands (all with the mandatory hypothesis workaround):

```
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q \
  tests/test_acquisition_contracts.py tests/test_openapi_acquisition.py \
  tests/test_graphql_acquisition.py tests/test_schemathesis_planning.py \
  tests/test_acquisition_restart.py tests/test_browser_workflow.py
→ 77 passed

PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q \
  tests/test_browser_discovery.py tests/test_authenticated_browser_session.py \
  tests/test_application_surface_provenance.py tests/test_phase23_graphql.py \
  tests/test_graphql_artifact_size_bound.py
→ 63 passed

python tools/check_phase31_frozen_fingerprints.py       → PASSED 6/6, exit 0
python tools/memory_integrity_validator.py              → 0 issues, exit 0
```

Full suite (background run, `.baseline_2026-11-29_model4_full.log`):

```
1 failed, 8465 passed, 7 skipped, 35 warnings, 32 subtests passed
in 1642.16s (0:27:22)   PYTEST_EXIT=1
```

Baseline was 8180 passed / 0 failed. The +285 tests are the new acquisition
tests plus other workstreams' work. The single failure is
`tests/test_worker_lease.py::test_an_unexpired_lease_is_refused_even_to_a_dead_pid`,
which is **outside W4** (`bugbounty/run_supervisor/` is Model 1's write set,
concurrently modified). It **passes in isolation** on the same tree
(`9 passed in 6.84s`), so it is an order/timing-dependent flake, not a W4
regression. Final focused re-run after the last edits:

```
77 passed  (six acquisition files)
212 passed (six acquisition files + three integration files:
            test_autonomous_run_integration, test_supervisor_launch_integration,
            test_phase19_3_workflow_integration)
```

---

## 7. Integration request (not performed here)

1. **Model 1**: add `workflow_plan.json` support to the preparation surface so
   a workflow script is prepared through Campaign Studio (the adapter already
   reads it), and consult/extend the checkpoint before a browser pass.
2. **Model 1 / integrity owner**: if `test_data_submission` is ever to be
   executable, register a new capability with `methods` including the declared
   submission method and a `forbidden` list that still excludes state changes.
   Until then the canonical entry refuses it — by design.
3. **Model 2**: bind the published `bbh-evidence-prov-v1` records into
   `semantic_evidence_binding`; the adapter deliberately stops at the
   vocabulary contract.
4. **Model 3**: consume `candidate_id` / `action_fingerprint` for comparison
   references; acquisition provides the identity, not the verdict.
