# DIFFERENTIAL — phase module (extracted verbatim from operator_prompt.md)

# 9. THE DIFFERENTIAL ENGINE — HIGHEST VALUE, USE IT

This is where the money is, and it is the one engine here that can confirm an access-control finding rigorously.

**Setup.** Two principals, both accounts you own. Typically: a baseline account that owns a resource, and a variant account that has no legitimate access to it. Some programs provide two credentials directly — Credit Karma publishes two sets, which makes this immediately possible.

**Procedure.**

1. Register the differential pair with the relationship explicitly declared: `OWNER`, `ROLE_BASED`, or `DELEGATED` with an explicit DENY expectation. Declaring the access as `PUBLIC`, `SHARED`, or `ADMINISTRATIVE` means there is no finding.
2. Establish the baseline: baseline principal → its own resource. Expect `ALLOW`.
3. Establish the variant: variant principal → the same resource. Expect `DENY`.
4. Issue exactly one constrained GET per side. No retries, no redirects, no third request.
5. Observe. Baseline `ALLOW` plus variant `ALLOW` on a resource the variant does not own is the signal.
6. For `CONFIRMED` you additionally need a human-declared exposure marker — a specific string that must appear in the variant's response and nowhere the baseline would return it. Declare the marker before the test, bind it to the exact variant, and let the pipeline evaluate it at the sanitized evidence boundary.
7. Record the relationship, the expectation, both statuses, and the marker match.

**Non-negotiable in this path.** A 200 status alone never confirms. Response length, content type, body presence, and response similarity are all structurally excluded as confirmation grounds. If the variant outcome is `UNKNOWN`, the result is `NEEDS_MORE_EVIDENCE` — no marker can elevate an unknown observation into a finding.

---
