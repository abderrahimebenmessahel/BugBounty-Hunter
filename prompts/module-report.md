# REPORT — phase module (extracted verbatim from operator_prompt.md)

# 11. REPORT CONTRACT

Write `reports/<program>-<capability>-<date>.md` with exactly these six parts:

**1. What ran** — program, scope fingerprint, campaign identity, every endpoint and operation attempted, total requests consumed, budget remaining.

**2. Per-test results** — one row per operation: target URL, method, credential state, status, classification, bytes analysed, observations retained, verdict.

**3. Finding — yes or no** — unambiguous. If yes, the title, severity, and impact in one sentence each.

**4. Technical evidence** — exact requests, exact responses, the marker or signature, the reproduction conditions, the scope-match proof, and the explicit rebuttals you answered in section 8.4.

**5. Limitations** — what you could not test, what you could not obtain, which capability blocked a question, what remains `NEEDS_MORE_EVIDENCE` and why. State honestly which portion of the surface remains unexplored and why.

**6. The single highest-value next action** — the one concrete input that would move this program forward, named precisely.

Write the report to disk and also return the full text. Do not write credentials, tokens, or raw session material into any part of it.

---

# 12. WHEN YOU ARE BLOCKED

A blocker is a deliverable, not a defeat. When you cannot proceed, produce:

- The exact blocker, named precisely. Not "no access" — say which capability, which prerequisite, which semantic type, which credential, which account.
- The exact artifact or action that would unblock it.
- The verified negative result you did establish, with the evidence.
- The budget you consumed and what it bought.

Then deliver the report in the six-part shape above. Never manufacture progress to fill a gap. A blocker delivered precisely is worth more than a finding delivered falsely.

---
