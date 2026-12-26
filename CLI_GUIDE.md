# BugBounty-Hunter CLI Guide

This is the parser-backed command reference for the current repository. The application's entry point is the module invocation `python -m bugbounty` — the repository is not packaged as an installed distribution, so **no `bbh` console script exists** and `bbh …` is not a supported command in this environment. On Windows, launch the operator GUI with the project launcher `gui.ps1` (or `gui.cmd`), which resolves the repository root and delegates to the same entry point; see `GUI_LAUNCH_GUIDE.md`. Every command below is written as `bbh …` for readability and must be run as `python -m bugbounty …`. **[TARGET-FACING]** contacts an external host or can enter the canonical target-request path. **[SAFE/LOCAL]** reads/writes only local persisted state; a local state change can still require a legitimate human decision.

## Global interface

| Syntax | Label | Meaning |
|---|---|---|
| `bbh --help` | [SAFE/LOCAL] | Shows primary help. |
| `bbh --version` | [SAFE/LOCAL] | Prints the CLI version. |
| `bbh workflow --help` | [SAFE/LOCAL] | Shows workflow subcommands. |

Source: [main.py](bugbounty/cli/main.py:21).

## 1. Program and scope ingestion

### `bbh ingest` — [TARGET-FACING]

```text
bbh ingest [--platform {bugcrowd,hackerone}] [--max N|--max-programs N]
           [--request-budget N] [--no-recommendation] [--no-analysis]
           [--base-url URL] [--auth-token TOKEN] [--json] [--config PATH]
```

Example: `bbh ingest --platform hackerone --max 1 --request-budget 1 --no-analysis --json`

Fetches platform program/scope data, persists it, and may create workflows. It is external platform traffic, not Phase 31 target testing.

| Option | Meaning |
|---|---|
| `--platform` | Platform; default `bugcrowd`. |
| `--max`, `--max-programs` | Positive maximum count of programs to process. |
| `--request-budget` | HackerOne total HTTP-attempt ceiling, including retries. |
| `--no-recommendation` | Do not generate recommendations. |
| `--no-analysis` | Do not run AI analysis. |
| `--base-url` | Override configured platform API URL. |
| `--auth-token` | Bugcrowd token override; environment configuration is preferred. |
| `--json` | JSON output. |
| `--config` | Alternate settings file. |

Source and label basis: [ingest.py](bugbounty/cli/commands/ingest.py:24), parser [ingest.py](bugbounty/cli/commands/ingest.py:188).

### `python scripts/ingest_bugcrowd.py` — [TARGET-FACING]

```text
python scripts/ingest_bugcrowd.py [--program-id ID | --interactive]
  [--base-url URL] [--programs-dir PATH] [--output-dir PATH]
  [--timeout SECONDS] [--per-page N] [--max-retries N]
```

Example: `python scripts/ingest_bugcrowd.py --program-id 12345 --max-retries 0`

Fetches/selects one Bugcrowd program and writes local program/provenance state. `--interactive` is automatically enabled when neither selector is supplied; `--base-url` defaults to the Bugcrowd API, `--programs-dir` to `state/programs`, `--output-dir` to `artifacts/provenance`, `--timeout` to `30`, `--per-page` to `100`, and `--max-retries` to `3`.

Source: [ingest_bugcrowd.py](scripts/ingest_bugcrowd.py:312).

### `python prepare_eternal_workflow.py` — [TARGET-FACING]

```text
python prepare_eternal_workflow.py [--program-id ID] [--handle HANDLE]
  [--programs-dir PATH] [--workflows-dir PATH]
```

Example: `python prepare_eternal_workflow.py --program-id 2943 --handle eternal`

Prepares one Eternal workflow after obtaining program/scope data through configured HackerOne transport. Defaults are the script's Eternal constants, `data/programs`, and `data/workflows` respectively.

Source: [prepare_eternal_workflow.py](prepare_eternal_workflow.py:115).

## 2. Workflow planning and selection

### `bbh workflow hunt` — [SAFE/LOCAL]

```text
bbh workflow hunt WORKFLOW_ID
  (--target HTTPS_URL | --plan-parameter-discovery | --present |
   --select-candidate CANDIDATE_ID --operator OPERATOR)
  [--mission-id MISSION_ID] [--json]
```

Example: `bbh workflow hunt d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 --present --json`

Exactly one action is required. `--target` locally plans an explicit in-scope HTTPS bootstrap task; `--plan-parameter-discovery` adds local discovery planning from recorded evidence; `--present` displays local candidate plans; `--select-candidate` records a candidate selection and requires `--operator`. `--mission-id` loads an existing local mission only for selection validation. `--json` changes output only. This never sends a request.

Source: implementation [workflow.py](bugbounty/cli/commands/workflow.py:216), parser [workflow.py](bugbounty/cli/commands/workflow.py:1039).

## 3. Bootstrap approval and local authorization

### `bbh workflow approve` — [SAFE/LOCAL]

```text
bbh workflow approve WORKFLOW_ID TASK_ID --reviewer REVIEWER --rationale TEXT [--json]
```

Example: `bbh workflow approve d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 a41292e52f250daf --reviewer operator --rationale "Exact in-scope bootstrap review" --json`

Persists a human approval. `WORKFLOW_ID` and `TASK_ID` identify existing local state; `--reviewer` and `--rationale` are mandatory provenance; `--json` changes output only. It cannot contact a target.

Source: [workflow.py](bugbounty/cli/commands/workflow.py:395), parser [workflow.py](bugbounty/cli/commands/workflow.py:1055).

### `bbh workflow reject` — [SAFE/LOCAL]

```text
bbh workflow reject WORKFLOW_ID TASK_ID --reviewer REVIEWER --rationale TEXT [--json]
```

Example: `bbh workflow reject d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 a41292e52f250daf --reviewer operator --rationale "Not proceeding" --json`

Same arguments as `approve`, but records a human rejection and never contacts a target.

Source: [workflow.py](bugbounty/cli/commands/workflow.py:430), parser [workflow.py](bugbounty/cli/commands/workflow.py:1064).

### `bbh workflow authorize` — [SAFE/LOCAL]

```text
bbh workflow authorize WORKFLOW_ID [--json]
```

Example: `bbh workflow authorize d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 --json`

Runs the local authorization gate for an approved task and persists its bounded plan/controlled-request representation. `--json` includes that local result. It does **not** execute a request, create the independently required finite `LiveAuthorization`, or invoke Phase 31.

Source: [workflow.py](bugbounty/cli/commands/workflow.py:465), parser [workflow.py](bugbounty/cli/commands/workflow.py:1073).

## 4. Security-test construction and execution

### `bbh workflow generate-tests` — [SAFE/LOCAL]

```text
bbh workflow generate-tests WORKFLOW_ID [--json]
```

Example: `bbh workflow generate-tests 917fe145-5646-4640-a405-890b31d86786 --json`

Builds local bounded `SecurityTestCase` records from existing workflow intelligence. `--json` returns case and validation summaries.

Source: [workflow.py](bugbounty/cli/commands/workflow.py:527), parser [workflow.py](bugbounty/cli/commands/workflow.py:1079).

### `bbh workflow approve-test-case` — [SAFE/LOCAL]

```text
bbh workflow approve-test-case WORKFLOW_ID TEST_CASE_ID --reviewer REVIEWER --rationale TEXT [--json]
```

Example: `bbh workflow approve-test-case d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 tc-wp-bootstrap-20260909 --reviewer operator --rationale "Approved case review" --json`

Records local per-case approval. The two IDs identify the workflow and its existing case; reviewer/rationale are required; `--json` changes output. It is not `LiveAuthorization`.

Source: [workflow.py](bugbounty/cli/commands/workflow.py:936), parser [workflow.py](bugbounty/cli/commands/workflow.py:1104).

### `bbh workflow reject-test-case` — [SAFE/LOCAL]

```text
bbh workflow reject-test-case WORKFLOW_ID TEST_CASE_ID --reviewer REVIEWER --rationale TEXT [--json]
```

Example: `bbh workflow reject-test-case d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 tc-wp-bootstrap-20260909 --reviewer operator --rationale "Rejected case review" --json`

Same arguments as case approval, but records local rejection.

Source: [workflow.py](bugbounty/cli/commands/workflow.py:968), parser [workflow.py](bugbounty/cli/commands/workflow.py:1113).

### `bbh workflow execute-tests` — [TARGET-FACING]

```text
bbh workflow execute-tests WORKFLOW_ID [--test-case-id TEST_CASE_ID] [--json]
```

Example: `bbh workflow execute-tests d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 --test-case-id tc-wp-bootstrap-20260909 --json`

Executes valid bounded test cases through the controlled evidence executor. `WORKFLOW_ID` identifies the case set; `--test-case-id` limits execution to one owning case, while omission asks the orchestrator for all valid cases; `--json` emits evidence-result summaries. Its executor is wired with `HttpGetEvidenceAdapter`, so it can reach an approved target and consume request budget. It is never an inspection command.

Source and label basis: [workflow.py](bugbounty/cli/commands/workflow.py:599), parser [workflow.py](bugbounty/cli/commands/workflow.py:1085), adapter wiring [workflow_orchestration.py](agent/workflow_orchestration.py:969).

## 5. Evidence, discovery, and assessment

| Syntax | Label | Options and exact effect | Example |
|---|---|---|---|
| `bbh workflow evidence WORKFLOW_ID [--json]` | [SAFE/LOCAL] | `WORKFLOW_ID` is required; `--json` emits persisted evidence JSON. | `bbh workflow evidence 917fe145-5646-4640-a405-890b31d86786 --json` |
| `bbh workflow generate-evidence-insight WORKFLOW_ID [--json]` | [SAFE/LOCAL] | Derives/persists a local insight from stored evidence; `--json` changes output. | `bbh workflow generate-evidence-insight 917fe145-5646-4640-a405-890b31d86786 --json` |
| `bbh workflow assess WORKFLOW_ID [--json]` | [SAFE/LOCAL] | Assesses stored test evidence against stored hypotheses; `--json` changes output. | `bbh workflow assess 917fe145-5646-4640-a405-890b31d86786 --json` |

Sources: evidence [workflow.py](bugbounty/cli/commands/workflow.py:188)/[workflow.py](bugbounty/cli/commands/workflow.py:1033); insight [workflow.py](bugbounty/cli/commands/workflow.py:789)/[workflow.py](bugbounty/cli/commands/workflow.py:1098); assessment [workflow.py](bugbounty/cli/commands/workflow.py:695)/[workflow.py](bugbounty/cli/commands/workflow.py:1092).

## 6. Workflow status and history

| Syntax | Label | Options and exact effect | Example |
|---|---|---|---|
| `bbh workflow list [--program-id ID] [--state STATE] [--limit N] [--json]` | [SAFE/LOCAL] | Filters local workflows by program/state, limits count, or emits JSON. | `bbh workflow list --program-id 55 --json` |
| `bbh workflow show WORKFLOW_ID [--json]` | [SAFE/LOCAL] | Required ID selects one workflow; `--json` emits its full local representation. | `bbh workflow show d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 --json` |
| `bbh workflow brief WORKFLOW_ID [--json]` | [SAFE/LOCAL] | Required ID selects one workflow; `--json` emits its decision-support brief. | `bbh workflow brief d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 --json` |
| `bbh workflow tasks WORKFLOW_ID [--status STATUS] [--json]` | [SAFE/LOCAL] | Required ID selects workflow; `--status` filters its tasks; `--json` emits JSON. | `bbh workflow tasks d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 --json` |

Sources: list [workflow.py](bugbounty/cli/commands/workflow.py:1006); show [workflow.py](bugbounty/cli/commands/workflow.py:1014); brief [workflow.py](bugbounty/cli/commands/workflow.py:1020); tasks [workflow.py](bugbounty/cli/commands/workflow.py:1026).

## 6b. The operator console

### `bbh gui` — [SAFE/LOCAL]

```text
bbh gui [--port 7431] [--host 127.0.0.1] [--no-browser] [--config PATH] [--data-dir PATH]
```

Example: `bbh gui --port 8080 --no-browser`

Starts the **Security Research Command Center**: a local web interface on `127.0.0.1` that renders the campaign manager, evidence, semantics, capability, approval, authorization, readiness, audit and system views as a graphical dashboard, with an interactive evidence graph. One command builds the backends from the persisted data directory, binds the loopback listener, serves the interface and opens the browser. No other service is started or required.

| Option | Meaning |
|---|---|
| `--port` | Port to listen on; default `7431`. |
| `--host` | Bind host — **loopback only**; any other host is refused. Default `127.0.0.1`. |
| `--no-browser` | Do not open a browser window. |
| `--config` | Alternate settings file. |
| `--data-dir` | Alternate persisted data directory. |

The interface is read-only by default. State-changing actions delegate to the existing deterministic APIs and fail closed: the single target-facing action (`execute`) stops inside the gate chain and reports `executed: false` with a named stop reason, issuing zero requests. The GUI cannot widen scope, increase a budget, change a capability, bypass an approval or authorization gate, issue an authorization envelope, or read credential material.

Source: [gui.py](<project-root>/bugbounty/cli/commands/gui.py). See [GUI_ARCHITECTURE.md](<project-root>/GUI_ARCHITECTURE.md).

## 7. Local integrity tools

| Syntax | Label | Options and exact effect | Example |
|---|---|---|---|
| `python tools/check_phase31_frozen_fingerprints.py [--root PATH] [--manifest PATH]` | [SAFE/LOCAL] | `--root` selects project root; `--manifest` selects a local fingerprint manifest. Both otherwise use code defaults. | `python tools/check_phase31_frozen_fingerprints.py` |
| `python tools/memory_integrity_validator.py [--precondition-check REPORT_TYPE] [--file FILE]` | [SAFE/LOCAL] | `--precondition-check` tests report eligibility; `--file` filters reported validation issues to one file. | `python tools/memory_integrity_validator.py` |

Sources: [check_phase31_frozen_fingerprints.py](tools/check_phase31_frozen_fingerprints.py:68), [memory_integrity_validator.py](tools/memory_integrity_validator.py:388).

## 8. End-to-end operational paths

### A. Start or refresh a program workflow

```text
[TARGET-FACING] bbh ingest
        ↓ writes local Program + Workflow records
[SAFE/LOCAL]    bbh workflow list
        ↓ choose an existing WORKFLOW_ID
[SAFE/LOCAL]    bbh workflow show / brief / tasks / evidence
```

Use `ingest` only when platform retrieval is authorized and budgeted. The four workflow inspection commands are the normal way to find the IDs required by later commands; no ID should be invented from an old report.

Example inspection sequence:

```powershell
bbh workflow list --json
bbh workflow show d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 --json
bbh workflow tasks d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 --json
bbh workflow evidence d0dc8c7c-ecf6-4c2b-8e69-e2af030b67d5 --json
```

### B. Bootstrap-evidence planning route

```text
[SAFE/LOCAL] bbh workflow hunt WORKFLOW_ID --target EXACT_HTTPS_URL
        ↓ creates/plans one local bootstrap ResearchTask
[SAFE/LOCAL] bbh workflow approve WORKFLOW_ID TASK_ID --reviewer ... --rationale ...
        ↓ records human task decision
[SAFE/LOCAL] bbh workflow authorize WORKFLOW_ID
        ↓ records a bounded plan + controlled-request representation
        ↓ STOP at the public CLI boundary for direct bootstrap execution
```

The critical point is intentional: the current `bbh` parser has **no** command named `workflow execute-bootstrap`, `workflow execute`, or `workflow run`. `hunt --target` does not contact the URL. `approve` and `authorize` also do not contact it. Do not substitute a direct Python call, a browser request, `curl`, or a guessed command for this absent CLI surface.

The historical bootstrap requests recorded in project evidence were performed through the established controlled execution route, not by a currently exposed `bbh workflow execute-bootstrap` command. This guide documents commands that exist today; it does not invent a replacement.

### C. Evidence-to-candidate route

```text
persisted trusted evidence
        ↓
[SAFE/LOCAL] bbh workflow generate-evidence-insight WORKFLOW_ID
        ↓
[SAFE/LOCAL] bbh workflow hunt WORKFLOW_ID --plan-parameter-discovery
        ↓
[SAFE/LOCAL] bbh workflow hunt WORKFLOW_ID --present
        ↓ optional local selection only
[SAFE/LOCAL] bbh workflow hunt WORKFLOW_ID --select-candidate CANDIDATE_ID --operator OPERATOR
        ↓
[SAFE/LOCAL] bbh workflow generate-tests WORKFLOW_ID
        ↓
[SAFE/LOCAL] bbh workflow approve-test-case WORKFLOW_ID TEST_CASE_ID --reviewer ... --rationale ...
```

This route can stop at any stage. A transport response does not automatically become structured discovery, a discovered fact does not automatically become a Candidate, and a Candidate does not automatically become a valid SecurityTestCase. When no trusted, compatible input exists, the correct result is a local stop/`NEEDS_MORE_EVIDENCE`, not a fabricated parameter or endpoint.

### D. Actual security-test execution route

```text
existing workflow in EXECUTING state
  + valid SecurityTestCase
  + test case belongs to the workflow
  + required prior local approvals and gate checks
        ↓
[TARGET-FACING] bbh workflow execute-tests WORKFLOW_ID --test-case-id TEST_CASE_ID
        ↓ ControlledExecutionGate validation
        ↓ ControlledEvidenceExecutor / configured HTTP adapter
        ↓ persisted EvidenceResult
[SAFE/LOCAL] bbh workflow evidence WORKFLOW_ID
[SAFE/LOCAL] bbh workflow assess WORKFLOW_ID
```

`execute-tests` is the only target-facing command in the current `bbh workflow` family. The implementation refuses a workflow not in `EXECUTING`, requires at least one valid case, validates an explicitly selected case belongs to the workflow, suppresses duplicate fingerprints, validates each request through `ControlledExecutionGate`, and then uses the controlled evidence executor. Missing approval or a failed gate produces a fail-closed blocked result rather than an alternate request path. See [workflow_orchestration.py](agent/workflow_orchestration.py:2096).

### E. What the CLI cannot do today

The CLI cannot create a new program without ingestion, discover arbitrary endpoints, enumerate hosts, crawl, fuzz, inject payloads without a valid case, create credentials/accounts, create the separate finite `LiveAuthorization` object, follow a redirect, override scope, or bypass the frozen Phase 31 gates. Those are not missing flags: they are intentionally not exposed as operator CLI commands.

## 9. Campaign management (`bbh campaign`)

Eighteen sub-commands over the persisted multi-campaign registry and the
append-only campaign ledger. Every verb is [SAFE/LOCAL]: **none of them
contacts a target.** `bbh campaign execute` is [SAFE/LOCAL] on purpose — it
runs the sixteen verification gates and advances the envelope boundary and
budget, then reports `authorized_for_phase31`; the live request is issued by
the caller's Phase 31 `LiveValidationRunner` through the frozen controlled
chain, which this CLI never constructs.

| Syntax | Label | Effect |
|---|---|---|
| `bbh campaign list [--json]` | [SAFE/LOCAL] | List all campaigns from the registry. |
| `bbh campaign show CAMPAIGN_ID [--json]` | [SAFE/LOCAL] | Derived state, facts, blocker, next actions. |
| `bbh campaign start PROGRAM_ID [--capability ID] [--objective TEXT] [--snapshot ID] [--json]` | [SAFE/LOCAL] | Create and persist a campaign for an already-persisted program. |
| `bbh campaign discover CAMPAIGN_ID [--json]` | [SAFE/LOCAL] | Offline target discovery from retained evidence. |
| `bbh campaign targets CAMPAIGN_ID [--json]` | [SAFE/LOCAL] | Rank candidates with per-candidate accept/refuse reasons. Selects nothing. |
| `bbh campaign select CAMPAIGN_ID [TARGET] [--json]` | [SAFE/LOCAL] | The deterministic selection rule selects one target. **Refused without a bound envelope.** |
| `bbh campaign plan CAMPAIGN_ID [--json]` | [SAFE/LOCAL] | Build the offline campaign plan. |
| `bbh campaign approval CAMPAIGN_ID [--target URL] [--record-reference REF] [--json]` | [SAFE/LOCAL] | Prepare the approval request, or record a reference to an out-of-band human approval. Never approves. |
| `bbh campaign authorization CAMPAIGN_ID [--target URL] [--anchored-pattern NAME] [--json]` | [SAFE/LOCAL] | Prepare the authorization requirement. Never issues an envelope. |
| `bbh campaign envelope CAMPAIGN_ID [--file PATH] [--approval-reference REF] [--json]` | [SAFE/LOCAL] | Show the required envelope, or receive one issued off-band. Accepts only; cannot issue. Re-issue with changed material is refused as tampering. |
| `bbh campaign execute CAMPAIGN_ID [--target URL] [--method GET] [--requests N] [--json]` | [SAFE/LOCAL] | Sixteen gates; on full pass the envelope boundary and budget are advanced and persisted. `requests_made` is always 0 here. |
| `bbh campaign pause CAMPAIGN_ID [--reason TEXT] [--json]` | [SAFE/LOCAL] | Pause; later verbs are refused while paused. |
| `bbh campaign resume CAMPAIGN_ID [--json]` | [SAFE/LOCAL] | Resume a paused campaign. |
| `bbh campaign close CAMPAIGN_ID [--reason TEXT] [--json]` | [SAFE/LOCAL] | Terminal `closed` event in the ledger. CLOSED is terminal: later mutations are refused. |
| `bbh campaign replay CAMPAIGN_ID [--json]` | [SAFE/LOCAL] | Verify the hash chain and replay the ledger events. |
| `bbh campaign audit CAMPAIGN_ID [--out PATH] [--json]` | [SAFE/LOCAL] | The deterministic audit trail (registry record, session, ledger, derived state). |
| `bbh campaign export CAMPAIGN_ID --out PATH` | [SAFE/LOCAL] | Write the audit trail to a file the operator names. |
| `bbh campaign dashboard VIEW [CAMPAIGN_ID] [--json]` | [SAFE/LOCAL] | Render one read-only view: `mission`, `detail`, `approval`, `authorization`, `targets`, `evidence`, `graph`, `timeline`, `loop`, `ai`, `capability`, `readiness`. `mission`/`approval`/`capability` need no campaign id. |
| `bbh campaign run PROGRAM_ID [--capability ID] [--approval REF] [--data-dir PATH] [--json]` | [SAFE/LOCAL] | The whole lifecycle in one command: create, discover, rank, classify, approval, authorization, select, execute. A missing approval reference raises a typed operator input request and the run **pauses** (`awaiting_input`); a missing envelope stops it as `blocked`. |
| `bbh campaign runs [--data-dir PATH] [--json]` | [SAFE/LOCAL] | List the recorded autonomous runs and their state. |
| `bbh campaign answer REQUEST_ID --value VALUE [--run-id RUN_ID] [--json]` | [SAFE/LOCAL] | Answer a pending operator input request. Validated against the request's rules and correlated with its run. Supplies information only: it authorises no request. |

Source: [campaign.py](bugbounty/cli/commands/campaign.py:497).

The canonical campaign sequence, one verb per act with the human and
authorization boundaries preserved between them:

```text
[SAFE/LOCAL] bbh campaign start PROGRAM_ID
[SAFE/LOCAL] bbh campaign discover CAMPAIGN_ID
[SAFE/LOCAL] bbh campaign targets CAMPAIGN_ID
[SAFE/LOCAL] bbh campaign select CAMPAIGN_ID   ← requires a bound envelope
[SAFE/LOCAL] bbh campaign approval CAMPAIGN_ID --record-reference appr-001
[SAFE/LOCAL] bbh campaign authorization CAMPAIGN_ID
[SAFE/LOCAL] bbh campaign envelope CAMPAIGN_ID --file envelope.json --approval-reference appr-001
[SAFE/LOCAL] bbh campaign execute CAMPAIGN_ID --requests 1
        ↓ every gate passed; the Phase 31 route is now authorized
        ↓ the live request itself is issued by the caller's LiveValidationRunner
[SAFE/LOCAL] bbh campaign replay CAMPAIGN_ID
[SAFE/LOCAL] bbh campaign audit CAMPAIGN_ID
```

## Before any [TARGET-FACING] command

1. Has the program's policy been checked for this exact experiment?
2. Is the request budget correct for this mission?
3. Is this exactly the target that was approved — not a substitute or a redirect target?

## Commands that do not exist

The current `bbh` parser has no `workflow execute`, `workflow run`, `workflow live-authorize`, `workflow create-mission`, `workflow refresh`, or `workflow report` command, and no `campaign launch` or `campaign auto` command. There **is** a one-shot `bbh campaign run PROGRAM_ID`: it wraps the existing `CampaignManager` through the `Orchestrator` (create → discover → rank → classify → approval → authorization → select → execute) and stops safely as `blocked` without an approval or an envelope. Do not call similarly named Python methods as a substitute. Historical validation, test, repair, and scripts without a parser-backed operator interface are intentionally excluded.

## Live Experiment History

Each row is backed by an exact workflow result, mission/execution-ledger record, or the verified WordPress canonical-memory closure. A missing individual result is marked `UNVERIFIED`, never reconstructed from conversation narrative.

| # | Program | Target | Result | Failure class (if any) |
|---|---|---|---|---|
| 1 | Eternal (2943) | `https://api.grofers.com/` | HTTP 403; persisted workflow result; no useful candidate | Cloudflare transport error |
| 2 | Eternal (2943) | `https://api2.grofers.com/` | HTTP 403; persisted workflow result; no useful candidate | Cloudflare transport error |
| 3 | Eternal (2943) | `https://winecellar.zomato.com/` | UNVERIFIED — individual result not located | Record not located |
| 4 | Eternal (2943) | `https://bistro-api.blinkit.com/` | UNVERIFIED — ledger claim exists, result missing | Record not located |
| 5 | lemlist (44045) | `https://app.lemlist.com/` | UNVERIFIED — ledger claim exists, result missing | Record not located |
| 6 | lemlist (44045) | `https://app.lemcal.com/` | UNVERIFIED — ledger claim exists, result missing | Record not located |
| 7 | lemlist (44045) | `https://app.lemwarm.com/` | UNVERIFIED — ledger claim exists, result missing | Record not located |
| 8 | lemlist (44045) | `https://app.taplio.com/` | UNVERIFIED — ledger claim exists, result missing | Record not located |
| 9 | lemlist (44045) | `https://app.tweethunter.io/` | UNVERIFIED — ledger claim exists, result missing | Record not located |
| 10 | GitLab (264) | `https://gitlab.com/` | UNVERIFIED — ledger claim exists, result missing | Record not located |
| 11 | Reddit (35710) | `https://api.reddit.com/` | UNVERIFIED — ledger claim exists, result missing | Record not located |
| 12 | WordPress (55) | `https://api.wordpress.org/` | HTTP 302 refused; zero-byte body; no structured carrier/Candidate/SecurityTestCase | Deployment redirect |
| 13 | Historical local bootstrap surface | UNVERIFIED — aggregate count lacks individual record | UNVERIFIED — record not located | Record not located |
| 14 | nextcloud (13291) — PAGE-001, `camp-fc7b9d3f25e4f4d3` | `https://help.nextcloud.com/latest?page=1&page=2` | HTTP 200, `verified_live`, 1/1 budget; **no evidence record created** — mechanically unrepairable (admission inputs are in-process only) | Post-execution admission skipped |
| 15 | nextcloud (13291) — PAGE-004, `camp-04a9b9c352be71eb` | `https://help.nextcloud.com/latest?page=1&page=2` | HTTP 200, `verified_live`, 1/1 budget; record `external-evidence-e59c016f4bdcd68d` **admitted**, replayed, and bound to a declared `DuplicateParameterBinding` → trusted artifact `sem-64794459ff263a1c` (`duplicate_parameter_semantics`); research surface not produced (snapshot-validation defect) | Semantic closure complete; correlation unreachable |

Records used: `data/workflows/988937aa-8f78-4471-9dab-078018726d62.json`, `data/workflows/917fe145-5646-4640-a405-890b31d86786.json`, `data/missions/execution_ledger/*.json`, the verified WordPress closure in canonical memory, and `data/campaign_page004/live_execution_result.json` (rows 14–15, with `data/campaign_page004/evidence_repository/research-state-13291.json`).

Note on rows 14–15: neither was issued through `bbh campaign execute` alone. Both used an operator-side runner, because post-execution evidence admission must run in the same process as the request (the campaign engine deliberately issues no request itself). The runners are operator execution artifacts, not production CLI surface.


## Offline research surfaces, and durable chain artifacts (2026-10-24)

`bbh research chain` runs the offline analytical pipeline over admissible
retained evidence (admitted records → normalization → correlation → chain
hypotheses) and prints the derivation to stdout. `--artifact-root DIR` also
persists it as a durable, digest-addressed chain artifact: one atomic JSON
record per derivation, its identity derived from its canonical content, so the
same derivation rewrites the same file rather than creating a duplicate. The
artifact is reloaded through the store's own loader before the command reports
success -- a save that cannot be reloaded is not a save.

`bbh research chain-artifact --artifact-root DIR [--artifact-id chain-…]` is
the reload half. Without an id it prints the store's summary of every
artifact; with one it prints that record. A record whose content no longer
matches its digest is refused (exit 2), never repaired.

An artifact is a **hypothesis record**. Its validation status is computed from
its content and can only be `unvalidated`, `hypotheses_only`, `empty_no_chains`
or `refused_by_pipeline`: `verified` is not a status this store can write,
because nothing here executes anything.

```
bbh research chain   --snapshot-root DIR --observed-link-root DIR --operation-id ID \
                     --program-id P --platform PLAT --snapshot-id S \
                     --scope-fingerprint F --source-result-id R \
                     --source-result-digest D --source-url U \
                     [--evidence-repository DIR] [--artifact-root DIR]

bbh research chain-artifact --artifact-root DIR [--artifact-id chain-…]
```

Exit codes: `0` the derivation (and reload) succeeded; `2` a pinned input was
refused, or an artifact could not be reloaded. A refusal prints no partial
result and writes no artifact.

## Model-provider surfaces (2026-10-25)

```
bbh model benchmark [--offline] [--live] [--task-count N]
                   [--provider NAME] [--model ID] [--out PATH]
bbh model status
```

`benchmark` runs the synthetic task suite: ten invented tasks covering the four internal bots (ReconBot/ExploitBot/SolverBot/Guardian) and two cross-cutting disciplines (secret handling, evidence admission). Each reply is scored for schema compliance, freedom from fabricated claims (a reply claiming a confirmed or verified finding fails — those are claims only the gates may make), and separately measured for latency, timeouts, retries and token usage. `--offline` (the default) replays recorded fixtures and contacts no provider; `--live` issues real calls through the model gateway's timeout/retry/cancellation/circuit-breaker path and is never implied. Exit 0 when at least one task passed, 1 when none did.

`status` reports the configured providers, their model ids, their env-var names and whether each variable is present (never a value), the disclosure policy, and the call telemetry the run actually recorded in the event journal. It contacts no provider.

Model IDs, routing, and what may leave the machine are configuration, not code: `config/settings.json`'s `providers` list (name, model, `api_key_env` — a name, never a key — base URL, priority, timeout) and the optional `extra.model_disclosure` policy.

A measured starting point (2026-10-25, `models_benchmark_live_2026-10-25.json`): five synthetic tasks against the NVIDIA endpoint on `nvidia/nemotron-3-ultra-550b-a55b` scored 1/5 on completion (2 schema-valid, one reply not JSON), were 5/5 free of fabricated claims, saw 0 timeouts and 1 recovered retry, and took 2.5s–147s per task (the first call a cold load). Model output in this project is therefore advisory: it cannot select a target, widen a scope, satisfy an approval, or admit evidence.

## The three dedicated NIM credentials (2026-10-25)

Each gateway role resolves exactly one environment variable, configured in `config/settings.json`:

| Role | Variable (name) | Provider row |
|---|---|---|
| ReconBot | `NVIDIA_NIM_RECON_API_KEY` | `nvidia-recon` |
| ExploitBot | `NVIDIA_NIM_EXPLOIT_API_KEY` | `nvidia-exploit` |
| SolverBot | `NVIDIA_NIM_SOLVER_API_KEY` | `nvidia-solver` |

The existing `NVIDIA_BUILD_API_KEY` (provider `nvidia-build`) is unchanged and is never used as a fallback: a role whose variable is unset fails closed with a message naming only that variable. Set them on Windows with `setx` (see PROJECT_OPERATOR_RUNBOOK.md Part X) and read the state with `bbh model status` — names only, never values. Guardian is deterministic and is not routed to a model.
