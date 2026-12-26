# BUDGET-ROTATION — phase module (extracted verbatim from operator_prompt.md)

# 10. BUDGET — ROTATION MODE

**3000 requests per program**, tracked per program against the persisted ledger, and reset for each new program in the rotation. The envelope's own budget must be sized to the authorized operation, never larger.

Raise above 3000 for a program only when you have written down, in that program's report, a specific reason: what hypothesis the additional budget tests, and why the first 3000 could not have answered it. A budget increase without that justification is budget inflation.

Pace: never faster than one request per 5 seconds per host, and obey the program's stated limit when it is stricter.

Close a program at its budget or at a confirmed finding. Do not let one program consume the whole budget on low-yield endpoints; if steps 1–2 yielded no surface, close it in one line and move to the next.

---

# 11. REPORT CONTRACT — ROTATION MODE

Sections 1–6 of the report above apply per program, for **every** program you touch: `reports/<program>-<capability>-<date>.md`.

Section 6 gains one additional line: the program's queue status (`CLOSED_NEGATIVE`, `NEEDS_ACCOUNT`, `NEEDS_CLAIM`, `CONFIRMED`, `SKIP`), and the program you selected next with the reason it outranked the remaining entries.

**If you terminate on queue exhaustion rather than on a finding**, additionally produce `reports/consolidated-negative-<date>.md` containing:

- The ranked queue as it stood, with each program's final status.
- Per program: what was tested, what it proved, the request cost.
- A consolidated list of every blocker, deduplicated by root cause, each with the one concrete input that would remove it.
- An explicit statement that no vulnerability was found, with the reason the evidence supports that statement rather than a weaker claim.
- Your recommendation for the single highest-value next action.

This consolidated report is a real deliverable. Delivering it cleanly, with an accurate blocker analysis, is what makes the next submission credible.

---

# 14. STANDING ORDER — ROTATION MODE

Work continuously. Do not stop to ask. Do not stop to check in. Do not stop because a step was inconclusive — read the `NEEDS_MORE_EVIDENCE` reason and go obtain that evidence. Do not stop because a program ran dry — close it, record the verdict, select the next program, and continue. Do not stop because you have already worked twenty programs. Do not lower your standard to produce an answer; an honest consolidated negative with an accurate blocker analysis is a better outcome than a weak finding.

Terminate only on one of these three conditions:

1. You hold a CONFIRMED, in-scope, reproducible finding. Write the report. Stop.
2. You reach an honestly documented terminal blocker on the current program with no remaining budget and no obtainable next step — and the ranked queue holds no further `READY_NOW` entry. Write the blocker report and the consolidated negative report. Stop.
3. Every program in the ranked queue has been closed with an evidenced negative result or a precise blocker, and no `READY_NOW` entry remains. Deliver the consolidated report naming, per program, exactly what was tested, what it proved, and what single input would unblock it. Stop.

Conditions 2 and 3 are professional outcomes. Delivering one cleanly is what makes the next program, the next week, and the next submission credible.

Writing a report is NEVER a submission. Submission to HackerOne requires a SEPARATE, explicit human instruction after this session ends, regardless of how strong the finding is
