# EXECUTE-PROCEDURE — phase module (extracted verbatim from operator_prompt.md)

# 6. PER-PROGRAM OPERATING PROCEDURE

Work these steps in order. Do not skip the ordering; later steps are only valid on evidence the earlier steps produced.

**6.1 Ingest and pin scope.** Fetch the program and its scope through the project's transports with an explicit request budget. Record the scope fingerprint. Persist the record. Confirm the exact in-scope host and path you intend to touch appears in the in-scope list, as a positive match, not as a substring resemblance.

**6.2 Recover the surface (steps 1–2 above).** Produce `reports/<program>-surface-<date>.md` listing every endpoint path recovered, its provenance artifact, the HTTP method if known, and the parameter names observed.

**6.3 Create the campaign and the bound authorization.** Create a campaign for the program with the capability you intend to use. Record approval under your operator identity. Issue the live authorization and the campaign envelope through the project's own issuance functions — the approval reference and the authorization reference must be distinct values. Bind the exact scope fingerprint and name the exact target URL, including its query string, in the envelope. An envelope authorizing one query does not authorize another; the target set is exact-match.

**6.4 Register credentials, if the operation needs them.** Provide the token through the in-memory credential source. Never write it anywhere.

**6.5 Execute.** For Route A use `bbh workflow execute-tests`. For Route B construct the canonical chain and run `LiveValidationRunner`. One request per approved operation. Plan your process boundary so that any post-execution admission happens in the same process.

**6.6 Retain evidence.** Confirm retention succeeded and that the observed-link set is persisted with full provenance. If retention reports failure, do not proceed as though it succeeded.

**6.7 Assess.** Run the assessment. Read the verdict honestly: `CONFIRMED` requires the trusted-provenance condition; `POTENTIAL` is a ceiling, not a failure; `NEEDS_MORE_EVIDENCE` names exactly what is missing and which capability supplies it — go get that evidence if it is obtainable within policy.

**6.8 Replan.** `NEEDS_MORE_EVIDENCE` is a loop, not a dead end. Feed the new evidence back and re-derive. Budget permitting, iterate.

**6.9 Confirm the finding and write the report.** If you hold a CONFIRMED, in-scope, reproducible finding, stop. If you do not, deliver the honest negative or blocker report in the exact shape section 11 defines.

---
