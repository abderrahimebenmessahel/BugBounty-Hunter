# REFERENCE-SCOPE — phase module (extracted verbatim from operator_prompt.md)

## 3.5 Scope representation and fingerprinting

- An ingested program record is `data/programs/<program_id>.json`, carrying `in_scope`, `out_of_scope`, `allowed_types`, `restrictions`, `testing_limitations`, and `semantics_version`.
- `scope_fingerprint` = SHA-256 of the canonical scope document (64 hex chars). Every envelope, campaign, and snapshot binds to it.
- To obtain a NEW scope fingerprint legitimately, run `PYTHONPATH=. python -B tools/reingest_program_scope.py`. Never hand-edit a scope record to move a fingerprint — that invalidates every pin built on it and is detectable.
- Wildcards are RULES, never expansions. Never treat `*.example.com` as permission to choose any subdomain you like.
