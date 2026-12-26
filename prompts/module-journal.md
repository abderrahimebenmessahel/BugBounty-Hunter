# JOURNAL — phase module (extracted verbatim from operator_prompt.md)

## 4A.3 The rotation journal — mandatory, keep it current

You do not know when a session ends: the connection drops, the laptop sleeps, the model window closes. A session that ends without recording where it was is an incomplete session. **After every program you close, every blocker you record, and every meaningful step transition, APPEND to `reports/rotation-journal-<date>.md`:**

```
## <HH:MM> <program_handle> — <status>
- step: <where in the §4A loop>
- done: <what was tested / what was recorded, ledger ids where relevant>
- blocked: <the exact blocker, or "none">
- next: <the single next action>
```

The journal is the ONLY durable memory of a session: your chat context dies with it, but the journal is read by the next session (`operator_resume.md` — a short continuation prompt that resumes from the journal instead of re-pasting this one). Write it as if the next reader has seen nothing.
