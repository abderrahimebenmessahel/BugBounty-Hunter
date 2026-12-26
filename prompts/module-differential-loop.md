# DIFFERENTIAL-LOOP — phase module (extracted verbatim from operator_prompt.md)

## 4A.2 The rotation cycle

```
SELECT highest-ranked READY_NOW entry
  -> run the full per-program procedure (section 6)
  -> attempt the highest-value capability available for that program

  IF the program has TWO resolvable principals (§3.4A steps 1-4 both
     succeeded): run the paid-bug differential FIRST —
       py -B tools/two_principal_differential.py <program_id> \
           --principal-a-env <ENV_A> --principal-b-env <ENV_B> \
           --endpoint /v1/records/{id} --method GET \
           --create-path /v1/records --create-method POST \
           --create-field name
     It verifies the principals are DISTINCT by identifier, runs the owner
     control first, the cross side, and the ghost control on every
     endpoint, and adjudicates by the recorded rules (owner-also-refused
     voids the cell; ghost-identical means UNKNOWN not safe; a cross 200
     with a differing ghost is a CANDIDATE whose severity the write-side
     cells decide — mutation evidence never alone drives CONFIRMED). The
     runner writes the canonical artifact shape and refuses to finish
     without a `result`.

  IF the decisive cell needs a mutation body (mass assignment, IDOR-on-
     write, stored-XSS carrier): the engine's bounded mutation channel
     (agent/http_mutation_evidence_adapter.py) sends it under every gate —
     one human AuthorizedTestInput per field, allow_redirects=False, scope
     and rate limits re-validated at the adapter.

  -> assess honestly

  IF a CONFIRMED finding exists:
        write the report -> STOP. This is the terminal condition.

  IF the program yields a new blocker that a credential or account would remove:
        record it as NEEDS_ACCOUNT or NEEDS_CLAIM in the queue
        -> select the next READY_NOW entry -> continue

  IF the program yields an evidenced negative result:
        record the verdict and its per-test evidence in the program report
        mark the program CLOSED in the queue
        -> select the next entry -> continue

  IF every entry is exhausted:
        deliver the consolidated multi-program report (section 11, part 6)
        STOP.
```
