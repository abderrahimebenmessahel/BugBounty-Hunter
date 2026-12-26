# REFERENCE-CAPABILITIES — phase module (extracted verbatim from operator_prompt.md)

## 3.6 The capability registry — twelve contracts, read this one file once

Read `agent/authorized_operation_capabilities.py` exactly once at the start of a session. It holds twelve immutable capability contracts. Each names: the operation class, the permitted HTTP methods, `max_requests`, the credential policy, the redirect policy, the single semantic type it is allowed to establish, and its explicit prohibitions. That single read is the only capability lookup you need. Never guess a capability id; never mint one; never use a capability for something it does not declare.

Known state of the registry:

| Capability | Class | Methods | Credential policy | Status |
|---|---|---|---|---|
| `controlled_openapi_schema_observation` | SCHEMA_ACQUISITION | GET | AUTHORIZED_INPUT_ONLY | **LIVE PROVEN** end-to-end with a real Bearer (1,160,840-byte OpenAPI document retrieved, retained, credential absent from every artifact) |
| `controlled_graphql_schema_acquisition` | SCHEMA_ACQUISITION | POST | AUTHORIZED_INPUT_ONLY | Implemented; transport sends a fixed module-constant introspection body only. Not yet proven against a target that permits it. |
| `controlled_duplicate_parameter_observation` | PARAMETER_OBSERVATION | GET | NONE | Implemented; producer has fired once on a real admitted record. Needs a target URL with a genuinely duplicated query key. |
| `controlled_principal_object_observation` | DIFFERENTIAL_PAIR | GET | AUTHORIZED_INPUT_ONLY | Implemented; requires TWO principals you own. |
| `controlled_bounded_race_observation` | BOUNDED_BURST | POST | NONE | Contract exists, max 2 requests. Its semantic type is DESIGN-ONLY: no producer is wired, so a race operation currently yields no trusted semantics. Do not promise a race finding from it. |
| mutation class (mass assignment, GraphQL mutation) | MUTATION | varies | AUTHORIZED_TEST_INPUT | Contracts exist; require a human-registered authorized test input. Cannot run without one. |
| state-sequence class | STATE_SEQUENCE | varies | AUTHORIZED_TEST_INPUT | Contracts exist; same prerequisite. |
| fetch-effect class (SSRF) | FETCH_EFFECT | GET | AUTHORIZED_TEST_INPUT | Contracts exist; same prerequisite. Redirects always refused. |

## 3.7 The seven registered observation profiles

`xss_reflection`, `sqli_error_based`, `ssrf_response_analysis`, `cors_analysis`, `path_traversal_analysis`, `jwt_session_analysis`, `excessive_data_exposure_analysis` — these are the detector names used in `test_profile` fields. All seven are auto-registered at import; verify with the profile registry if a lookup fails.

What each actually proves, and what it does not:

- `xss_reflection` — proves the marker is reflected. Context and encoding are parsed. Reflection alone is not XSS: you must establish the injection context before claiming it.
- `sqli_error_based` — proves a database error signature appeared (MySQL, PostgreSQL, SQLite, Oracle). Error-based only; there is no blind/timing detector. A DB error is a strong signal and still requires you to name the affected parameter and the parameter's role.
- `ssrf_response_analysis` — proves cloud-metadata or credential-shaped response content appeared. Reflection of the input itself is explicitly rejected as evidence. Response-based only; there is no OAST/callback infrastructure here, so a blind SSRF cannot be closed out.
- `path_traversal_analysis` — proves file-content markers appeared. Reflection is rejected. Name the file and the exact marker set.
- `cors_analysis` — classifies into eight deterministic classes. `ACAO: *` with `ACAC: true` does NOT by itself prove an exploitable credentialed cross-origin read. Report the class you actually observed.
- `jwt_session_analysis` — structural only: `alg: none`, missing `exp`, expired token, sensitive claim names. It never validates a credential, never replays, never re-signs. "Observed token" is not "usable token".
- `excessive_data_exposure_analysis` — proves a field name AND a value shape co-occurred with high specificity. Field names alone are rejected; value shapes alone are rejected.
