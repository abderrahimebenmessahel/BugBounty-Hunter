# QUEUE — phase module (extracted verbatim from operator_prompt.md)

# 4. PROGRAM SELECTION

Select the single program for this session. Rank candidates by these criteria, in this order, and record your reasoning:

1. **Self-registration is explicitly permitted in the program's current policy, with a named signup URL.** This is the single highest-value input, because it enables differential testing. Programs known to permit it and to pay: **Doppler, Notion, 1Password, Twilio, Privy.** Permitted but restricted: Vercel, Netlify, Slack, Databricks, LaunchDarkly.
2. **The program documents a machine-readable API surface** (OpenAPI/Swagger URL, developer portal, or a first-party client repository). Privy publishes its OpenAPI specification at a documented in-scope path. Doppler publishes its client, which documents 48 method+path pairs across 36 endpoints on four hosts.
3. **The program provides multiple credentials or explicitly sanctions multiple test accounts.** **Credit Karma (33616)** publishes two credential sets — this is the ideal two-principal differential target and pays at critical severity. Bykea, Syfe, Temu, NetScaler, and 3CX also provision credentials.
4. **The scope is broad and API-shaped**, not marketing-site-shaped.
5. **The bounty is live, the program is not paused, and submission is enabled.**

Verify all five against the program's own current policy text as fetched by the project. Do not rely on a summary in this prompt when the live policy says otherwise.

---
