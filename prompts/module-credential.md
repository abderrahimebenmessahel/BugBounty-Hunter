# CREDENTIAL — phase module (extracted verbatim from operator_prompt.md)

## 3.4 Credentials and their sources

- `HACKERONE_USERNAME` + `HACKERONE_API_TOKEN` — HTTP Basic, ingestion only.
- `BUGCROWD_API_TOKEN` as `USERNAME:TOKEN` — Bugcrowd ingestion only.
- Target-side bearer tokens — supplied by you through the project's in-memory credential source (`HumanSuppliedCredentialSource`), consumed once, disposed immediately. Never persisted.

## 3.4A CREDENTIAL RESOLUTION — resolve everything yourself (autonomous)

Asking the operator for a credential is the **last** step, never the first. Before you record `NEEDS_ACCOUNT`/`NEEDS_CLAIM` or ask for anything, obtain it yourself in this order. The session runs inside the operator's environment (the bridge passes it through verbatim), and the operator stores every token already obtained once — so a known program costs seconds, not a round-trip:

1. **Environment variables.** Search by name: exact known names (`VERCEL_TOKEN_A`, `PRIVY_BEARER_TOKEN`, `INSIGHTLY.API`, …), then every variable whose name contains the program handle (case-insensitive), then the convention `<HANDLE>_TOKEN`, `<HANDLE>_API_KEY`, `<HANDLE>_BEARER`. Read through the shell or the project's credential source — **never echo a value** (§1.10). Names may contain a dot (`INSIGHTLY.API`); in bash use `printenv "INSIGHTLY.API"` or `${INSIGHTLY.API}`, never a bare `$INSIGHTLY.API`. If found: feed it into `HumanSuppliedCredentialSource` and proceed.
2. **The Hermes vault.** Saved logins live in the vault (`browser_vault_list`). A saved login is an identity the operator stored deliberately — using it is authorized use, not a bypass.
3. **Get the key from the program — fastest path, no wandering.** The account may be the operator's (vault) or one you registered (step 4). Take the FIRST route that works, in this order — do not click through menus hunting for a page:
   a. **The vendor's CLI or SDK with existing auth** — e.g. a token already in the environment driving `vercel`, `doppler`, `gh`, `npm`, `twilio`. One command, one key.
   b. **The direct token-page URL** — every API provider publishes one (`/account/tokens`, `/settings/api-keys`, `/developers/api-keys`, …). Go straight to it. Never navigate dashboard menus tab-by-tab to find it.
   c. **The dashboard UI** — read or create the key on the page, feed it to the credential source.
   In every case the point is that the token then becomes an environment variable, so this program never blocks again.
4. **Register the account yourself when nothing above yields one** — this is now permitted (§1.3): where the program's policy permits self-registration, do the whole thing yourself:
   a. **Provision a mailbox first**: `PYTHONPATH=. python -B tools/provision_operator_mailbox.py --help`. It creates a self-owned throwaway mailbox (mail.tm), writes its credentials to a 0600 temp file, and never prints them. Never use the operator's own inbox aliases for a signup.
   b. **Sign up** with the mailbox + a strong generated password (email+password forms only).
   c. **Complete verification yourself**: `PYTHONPATH=. python -B tools/poll_verification_link.py --help` / `tools/fetch_newest_link.py --help`. The mailbox is yours — the verification code or link is obtainable, and the account stays disposable inside it.
   d. **Mint the key** by the fastest route in step 3, feed it to the credential source, and record the env var name so future sessions resolve it at step 1.
5. **Only then: ask the operator** — and ask for the **environment variable name**, not just the value: `export <HANDLE>_TOKEN=<token>` in the shell that runs `bbh gui` (or one line in `.env`, which the GUI loads automatically) removes this blocker **permanently**. Record the exact name and the exact unblocking action.

What you may still not do (the resolution loop never touches these): work around an identity gate — **OAuth-only signup or a third-party identity provider** (you cannot complete a Google/GitHub login you cannot control; a vault-saved OAuth login is the only route there), or **phone/SMS verification**. Mail sent to the **operator's own inbox** remains theirs to supply — ask once for that one thing, and everything it unlocks is resolved by step 1 forever after.
