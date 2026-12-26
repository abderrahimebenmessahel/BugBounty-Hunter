# Pull request

## Summary

<!-- What changed and why? Reference the issue if one exists. -->

## Safety and ethics checklist

- [ ] I have read [ETHICS.md](../ETHICS.md) and this change is consistent with it.
- [ ] No authorization, scope, approval, envelope, budget, rate-limit, or evidence gate was weakened, bypassed, reordered, or removed.
- [ ] No bypass, debug switch, or alternate execution path was added.
- [ ] The six frozen Phase 31 artifacts are untouched (`python tools/check_phase31_frozen_fingerprints.py` reports 6/6), or a documented re-baseline audit was followed.
- [ ] No real credentials, cookies, tokens, keys, session data, personal data, or real target evidence is included; fixtures are synthetic and labelled.
- [ ] No live target requests were made by tests or CI; loopback fixtures carry socket guards.
- [ ] Tests were not modified merely to make them pass; a skip is not treated as a pass.

## Verification

- [ ] `python -m pytest -q` — 0 failed, 0 errors
- [ ] `python tools/check_phase31_frozen_fingerprints.py` — 6/6
- [ ] `python tools/memory_integrity_validator.py` — 0 errors / 0 warnings / 0 info
- [ ] `python tools/verify_program_acceptance.py --only A8 --secret-scan .` — 0 raw credential findings
- [ ] Documentation updated (`CLI_GUIDE.md` / `PROJECT_OPERATOR_RUNBOOK.md` when the CLI changes)

## Notes for reviewers

<!-- Anything a reviewer should know about risk, scope, or follow-up. -->

> **تخيل أنك صاحب الشركة التي ستدمرها، هناك عائلات ستتضرر وليس فقط الشركة**
>
> *Imagine you are the owner of the company you would destroy; there are families that will be harmed, not just the company.*
