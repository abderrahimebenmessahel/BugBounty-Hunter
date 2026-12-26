# Ethics and Responsible Use

> **تخيل أنك صاحب الشركة التي ستدمرها، هناك عائلات ستتضرر وليس فقط الشركة**
>
> *Imagine you are the owner of the company you would destroy; there are families that will be harmed, not just the company.*

This is the principle the project is built around, and every rule below exists
to make it operational.

Behind every target is a company — and behind every company are people, and
often families, whose livelihoods depend on it. A careless request, an
unauthorized test, an aggressive scan, or a disclosed exploit can cause real
harm that reaches far beyond the company itself: downtime for customers,
lost income for employees, damaged trust, and consequences the tester never
sees. The fact that a technical weakness *could* be found does not make it
acceptable to look for it without permission, or to use it in a way that harms
people.

This document is project policy, not a license condition. It applies to every
person who uses, modifies, or distributes this software.

## Rules

1. **Authorized use only.** Use this software only on systems you own or have
   explicit, documented authorization to test: a bug bounty program's published
   scope and policy, a written engagement contract, or written permission from
   the asset owner. Follow the program's policy, scope exclusions, rate limits,
   and testing rules. If you are unsure whether something is permitted, stop and
   do not proceed.
2. **Never test out of scope or third-party assets.** Never use the tool to
   attack, harass, extort, or harm any person or organization. Do not pivot
   from an authorized asset to anything outside the authorized scope.
3. **No destructive or abusive testing.** Do not perform denial-of-service,
   destructive actions, data destruction, malware deployment, mass exploitation,
   account-takeover attempts, or exfiltration of other people's data. Do not
   exploit a vulnerability beyond the minimum proof needed to report it
   responsibly.
4. **No bypassing of controls.** Do not bypass CAPTCHA, anti-bot controls, rate
   limits, bans, authentication, or paywalls. Do not create accounts or rotate
   IP addresses to evade controls unless the program explicitly authorizes that
   exact mechanism.
5. **Respect privacy and minimize data.** Collect only what is necessary.
   Do not retain or publish personal data or secrets. Redact evidence, and
   never commit credentials, cookies, tokens, or session material.
6. **Responsible disclosure.** Report vulnerabilities in accordance with the
   program's disclosure policy. Do not publish exploit details without
   coordination with the affected party.
7. **Legal and contractual compliance.** Comply with applicable laws (including
   the U.S. Computer Fraud and Abuse Act and equivalents in other
   jurisdictions) and with your contractual obligations. Authorization from a
   third party does not excuse a violation of law.
8. **The safety gates are non-negotiable.** The built-in safety controls — the
   fail-closed scope validator, the sixteen-gate execution authorization, the
   approval gate, authorization envelopes with capability-bound method and
   request ceilings, budget and rate limits, evidence-admission gates, and the
   frozen Phase 31 invariants — are safety features, not obstacles. Do not
   disable, bypass, weaken, or remove them, and do not contribute changes that
   do. Contributions that weaken them will be rejected.
9. **Human responsibility.** The operator who runs the software remains fully
   accountable for its use. The maintainers provide the tool as-is and accept
   no liability for misuse.

Violating this policy is misuse of the project. It is not endorsed or
supported by the project's maintainers.
