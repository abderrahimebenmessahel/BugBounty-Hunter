# Security Policy

This policy covers the **BugBounty-Hunter project itself** (its code, tests,
documentation, and repository configuration). It is not a policy for, and does
not authorize testing of, any bug bounty target. For target testing, follow
[ETHICS.md](ETHICS.md) and the target program's own policy.

## Supported versions

| Version | Supported |
|---|---|
| Latest `main` | Yes |
| Latest release tag | Yes |
| Older commits/tags | No — please test the current `main` or latest release |

## Reporting a vulnerability in this project

Please report security issues in this project **privately** — do **not** open a
public issue, pull request, or discussion.

Use GitHub's private vulnerability reporting for this repository (the
**Report a vulnerability** button under the Security tab, or the repository's
[security advisories page](https://github.com/abderrahimebenmessahel/BugBounty-Hunter/security/advisories)).
If that channel is unavailable, contact the maintainers privately through
GitHub rather than posting details publicly.

Please include enough detail to reproduce the issue:

- affected file(s), commit, and version;
- a clear description of the vulnerability and its impact;
- steps to reproduce (using synthetic fixtures only);
- any suggested fix or mitigation.

**Do not include real credentials, cookies, tokens, private keys, or personal
data in your report.** If you believe a secret has been committed to this
repository, report that privately as a top priority so it can be removed and
rotated without delay.

## Safe harbor

We consider good-faith security research on the project's own code to be
authorized and welcome, provided that you:

- follow this policy and [ETHICS.md](ETHICS.md);
- test only against your own local checkout and fixtures;
- do not access, modify, or exfiltrate other users' data or credentials;
- do not perform denial-of-service, spam, or destructive actions;
- do not publicly disclose the issue before maintainers have had a reasonable
  opportunity to fix it.

Good-faith research following these rules will not result in legal action or
other action against you from the maintainers. This safe harbor does not
extend to third-party services or systems that this project integrates with.

## Scope

In scope for this policy: the source code and test suite in this repository,
the packaged templates and GitHub workflows, and the documentation.

Out of scope: any bug bounty target, program, or third-party service that the
software might be pointed at; vulnerabilities in third-party dependencies
(report those upstream to the dependency's maintainers); social engineering;
physical security.

## What we will do

- Acknowledge your report within a reasonable time.
- Work with you to understand and remediate the issue.
- Credit you for the report unless you prefer otherwise.
- Coordinate disclosure timing with you.
