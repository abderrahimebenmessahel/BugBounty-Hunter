# Synthetic fixtures

Every file under `data/` (and `.scope_evidence/`) in this sanitized baseline is
a **synthetic fixture**. No live campaign evidence, response body, cookie,
session value or credential is present.

| Path | Why it exists | Provenance |
|---|---|---|
| `data/programs/13291.json` | The Nextcloud program record used by the scope, campaign and Studio tests. | Constructed from the **public** HackerOne program scope declarations. Its identity fields are preserved so the published scope fingerprint (`7b883551…`) and the deterministic campaign id (`camp-b55…`) still derive; `notes` is explicitly labelled synthetic. |
| `data/programs/264.json` | GitLab-shaped scope for target discovery. | Synthetic: one concrete host plus one wildcard, to exercise wildcard refusal. |
| `data/programs/2943.json` | 34 in-scope / 15 out-of-scope hosts for the offline readiness chain. | Synthetic shape, not the operator's live Zomato scope. |
| `data/programs/44045.json` | Lemlist exact-host scope precedence. | Synthetic: the three public hostnames the test names. |
| `data/programs/48043.json` | Insightly API host for the differential rehearsal. | Synthetic. |
| `data/programs/59176.json` | Vercel API host for the differential rehearsal. | Synthetic. |
| `data/programs/73506.json` | Privy API/dashboard hosts for the endpoint rehearsal. | Synthetic. |
| `data/validation-p21/programs/1894.json` | GitHub API host for the Phase 21 validation harness. | Synthetic. |
| `data/campaigns/*.json`, `data/campaign_manager/*` | Closed historical campaign (`camp-fc7b…`) and the deterministic campaign (`camp-b55…`) used by the identity/Studio tests. | Synthetic sessions and records built with the production `CampaignSession`/`CampaignRecord` classes; no envelope, no approval, no request. |
| `data/campaign_vercel/documented_endpoint_inventory.json` | Documented GET templates for the Vercel driver rehearsal. | Synthetic inventory: template strings only. |
| `data/campaign_insightly/documented_endpoint_inventory.json` | Documented GET templates and server bases for the Insightly rehearsal. | Synthetic inventory: template strings only. |
| `data/live_event_ledger.json` | Preserves the historical 15C.8.4 **status** for the safety test. | Synthetic: the entry is `CLAIMED — NOT INDEPENDENTLY VERIFIED`, Class D; it grants nothing. |
| `.scope_evidence/nextcloud.json` | The public HackerOne GraphQL scope response the app-store dossier compares against. | Public scope response, labelled `_fixture`; scans clean for cookies/sessions. |

Absent on purpose (operator-local evidence, **not** replaced by fake
data): the pinned historical reconstruction sources, retained Phase 64
execution records, page-004 observed links, the spec4 surface snapshots, the
Bykea probe corpus, and the closed duplicate-parameter campaign operations.
Tests that need them skip through
`tests/fixtures/operator_evidence_contract.json`, which names the exact missing
path and the reason it cannot be synthesized.
