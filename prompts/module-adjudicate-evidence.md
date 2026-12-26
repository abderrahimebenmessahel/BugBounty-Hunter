# ADJUDICATE-EVIDENCE — phase module (extracted verbatim from operator_prompt.md)

## 3.9 Evidence and confirmation semantics

Assessment statuses: `INCONCLUSIVE`, `NEEDS_MORE_EVIDENCE`, `POTENTIAL`, `REJECTED`, `CONFIRMED`.

- Only two categories can ever reach `CONFIRMED` through the generic path, and both require a trusted operation as provenance plus an independent test case: missing security headers, and information disclosure in response headers.
- Everything else has a structural POTENTIAL ceiling. IDOR/BOLA is deliberately NOT generically confirmable: it reaches CONFIRMED only through the differential assessment path described in section 9.
- `NEEDS_MORE_EVIDENCE` is a real outcome, not a failure. It means: more authorized evidence is required, and the pipeline will tell you exactly which semantic type is missing and which capability establishes it.
