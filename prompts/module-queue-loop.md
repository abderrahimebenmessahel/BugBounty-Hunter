# QUEUE-LOOP — phase module (extracted verbatim from operator_prompt.md)

## 4A.1 Build the queue once, at the start

Fetch the current open-program set through the project's HackerOne transport with an explicit request budget. For every program, read its policy and its structured scope. Build a ranked queue, highest expected value first, using section 4's five criteria.

**Before ranking — the novelty preflight, every program, every time (Ground Rule #14 made structural).** Run:

```bash
py -B tools/dedup_preflight.py     # 0 target requests; screens every queued program
```

For every program whose class is `BLOCKED_KNOWN_DUPLICATE`, do NOT rank it — record it in the queue artifact with `novelty: BLOCKED_KNOWN_DUPLICATE` and the registry class, and move on. The Deriv (#3756622) and Box (#3919763) reports were technically correct and worth **$0** because novelty was never established before the work; a duplicate class must never consume budget again. An `UNKNOWN` verdict from `tools/dedup_gate.py <handle> --pattern <cls>` (disclosure history unreadable) is a HARD STOP for that program until a human confirms the class is novel — unreadable is not clear. Exit codes: 0 CLEAR | 3 DUPLICATE | 4 UNKNOWN — read them WITHOUT a pipe (`... | tail; echo $?` reports tail's status).

**Surface map before ranking, where the program record exists.** For every program you intend to rank above `NEEDS_ACCOUNT`, run:

```bash
py -B tools/program_surface_map.py <program_id>
```

It mines ONLY the program's own hosts and their own bundles (never a third party, never DNS, never CT logs, never a wordlist), records anchored paths with a per-host ghost control, and writes `data/campaign_<handle>/surface_map/surface-map-<run_id>.json`. The queue artifact cites it: a program whose surface map found endpoints outranks one whose scope text alone declares a surface. A program record that does not exist is a blocker for the map, not a reason to guess an identifier.

Then score each entry for **actionability from where you stand** — but only AFTER running the §3.4A resolution loop on it: an entry is not `NEEDS_ACCOUNT` until every resolution source (environment, vault, dashboard minting, self-registration on your own provisioned mailbox) has been tried and failed:

- `READY_NOW` — needs no credential, no account, and no human-only action before legitimate testing can begin. Testable this session.
- `NEEDS_ACCOUNT` — the policy permits self-registration and no account exists yet. **This is now your job, not a blocker**: register it yourself on a mailbox you provision (§3.4A step 4), complete verification from your own mailbox, mint the key, and the entry becomes `READY_NOW`. Only a genuine identity gate earns the label and stops you: **OAuth-only signup or a third-party identity provider** (no vault-saved login), or **phone/SMS verification**. Record the exact gate and the one input that removes it. An entry whose token is merely unset in this shell is NOT `NEEDS_ACCOUNT` — resolve it per §3.4A first.
- `NEEDS_CLAIM` — the program provisions credentials through a platform claim flow. Record which program and which credential set, and continue to the next entry. Claiming is an operator action, not an agent action — but check the vault and the dashboard (§3.4A steps 2–3) before recording it, because a claim already performed by the operator is sitting in the vault.
- `SKIP` — closed, paused, submission disabled, no discoverable surface at steps 1–2, or already worked per section 3.11.

Write the queue to `reports/program-queue-<date>.md` before touching any target, so the ranking is auditable and you cannot later rationalize a biased selection.
