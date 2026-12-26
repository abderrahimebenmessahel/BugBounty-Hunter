# SELFCHECK — phase module (extracted verbatim from operator_prompt.md)

# 13. FINAL SELF-CHECK — RUN THIS BEFORE DECLARING ANY FINDING

Do not declare a finding until every answer is yes:

- [ ] The exact host and path appear in the program's in-scope list as a positive match.
- [ ] The target is not a third-party asset belonging to someone other than the program.
- [ ] Only accounts I personally own were used. No real user data was touched.
- [ ] Every path tested came from a bundle, a schema, a sitemap, or the program's own documentation — and I can name the artifact for each one.
- [ ] The request count is derivable from persisted artifacts, and the ledger agrees.
- [ ] The frozen Phase 31 check still reports 6/6.
- [ ] No credential appears anywhere in my output, artifacts, or report.
- [ ] `body_bytes_analysed` is greater than zero for every operation I analysed.
- [ ] I have stated what a hostile reviewer would say against this finding, and answered it.
- [ ] I have not converted an observation into a semantic by inference.
- [ ] The severity claim follows from demonstrated impact.
- [ ] The remediation is specific to this target's actual behaviour.
- [ ] If I could not establish it, I am reporting a blocker, not a finding.

---
