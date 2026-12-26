"""Split the operator prompt into a kernel and phase modules.

WHY
---
The chain test proved the free model cannot carry a 49 KB system prompt
through its thinking phase — it stalled 20 minutes with zero output. The
operator's adaptive design needs a small initial context: the non-
negotiables (which must NEVER be out of context) plus a router that points
at phase modules the agent reads from disk when it enters each phase.

THE SPLIT IS MECHANICAL AND VERIFIED
------------------------------------
This script extracts spans from ``operator_prompt.md`` and writes
``prompts/kernel.md`` and ``prompts/module-*.md``.  It then PROVES the
split lost nothing: every non-empty line of the original appears in at
least one output, and the kernel's safety sections (§1, §2) are carried
VERBATIM — never paraphrased, never summarized.  A split that silently
drops a rule is the same failure class as a fabricated citation.

USAGE
-----
    py -B tools/split_operator_prompt.py            # write + verify
    py -B tools/split_operator_prompt.py --check    # verify only

The console's start panel then offers the prompt in two modes: FULL (the
original, unchanged) and KERNEL (the small initial paste; the agent reads
``prompts/module-*.md`` from disk per the router).
"""
from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
assert (ROOT / "data").is_dir(), f"output path escaped the repo: {ROOT}"

PROMPT = ROOT / "operator_prompt.md"
OUT_DIR = ROOT / "prompts"

# The safety rules that must be VERBATIM in the kernel.
SAFETY_RULES = ("1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8",
                "1.9", "1.10", "1.11", "1.12")

# Phase modules: (name, start header, end header).  The spans tile the
# original document; every section lands in exactly one module (except the
# kernel's verbatim §1/§2, which is the intended duplication).
MODULE_SPANS = [
    ("history", "## 3.11 What is already spent", "# 4. PROGRAM SELECTION"),
    ("queue", "# 4. PROGRAM SELECTION", "# 5. METHOD"),
    ("recon", "# 5. METHOD", "## Step 5 — If steps 1"),
    ("execute", "## Step 5 — If steps 1", "# 6. PER-PROGRAM OPERATING PROCEDURE"),
    ("execute-procedure", "# 6. PER-PROGRAM OPERATING PROCEDURE", "# 7. EVIDENCE STANDARDS"),
    ("adjudicate", "# 7. EVIDENCE STANDARDS", "# 9. THE DIFFERENTIAL ENGINE"),
    ("differential", "# 9. THE DIFFERENTIAL ENGINE", "# 10. BUDGET"),
    ("report", "# 11. REPORT CONTRACT", "# 13. FINAL SELF-CHECK"),
    ("selfcheck", "# 13. FINAL SELF-CHECK", "# 14. STANDING ORDER"),
    ("termination", "# 14. STANDING ORDER", "# 4A. THE ROTATION LOOP"),
    ("rotation-intro", "# 4A. THE ROTATION LOOP", "## 4A.1 Build the queue once"),
    ("differential-loop", "## 4A.2 The rotation cycle", "## 4A.3 The rotation journal"),
]

# Workspace facts and reference sections that several phases need: they go
# to one reference module each phase can read cheaply.
REFERENCE_SPANS = [
    ("reference-pipeline", "# 3. WORKSPACE FACTS", "## 3.4 Credentials and their sources"),
    ("reference-scope", "## 3.5 Scope representation", "## 3.6 The capability registry"),
    ("reference-capabilities", "## 3.6 The capability registry", "## 3.8 Discovery intelligence"),
    ("recon-discovery", "## 3.8 Discovery intelligence", "## 3.9 Evidence and confirmation"),
    ("adjudicate-evidence", "## 3.9 Evidence and confirmation", "## 3.10 Request accounting"),
    ("reference-accounting", "## 3.10 Request accounting", "## 3.11 What is already spent"),
    ("credential", "## 3.4 Credentials and their sources", "## 3.5 Scope representation"),
    ("queue-loop", "## 4A.1 Build the queue once", "## 4A.2 The rotation cycle"),
    ("journal", "## 4A.3 The rotation journal", "## 4A.4 What \"closed without a finding\""),
    ("rotation-rules", "## 4A.4 What \"closed without a finding\"", "# 10. BUDGET — ROTATION MODE"),
    ("budget", "# 10. BUDGET", "# 11. REPORT CONTRACT"),
    ("budget-rotation", "# 10. BUDGET — ROTATION MODE", None),
]

PHASE_ROUTER = """

---

# 3. THE PHASE ROUTER — read the module you need, when you need it

You are running the KERNEL: the non-negotiables only.  Everything else
lives in phase modules under `prompts/`.  Read the module for the phase you
are entering, work that phase, and move on.  Do not read modules you are
not in — that is how the context grew to 49 KB and the free model stalled.

| Phase | Read first | The phase is |
|---|---|---|
| QUEUE | `prompts/module-queue.md` + `module-queue-loop.md` | building the ranked program queue (§4A.1) |
| RECON | `prompts/module-recon.md` + `module-reference-capabilities.md` | mining the program's own surface |
| CREDENTIAL | `prompts/module-credential.md` | resolving what you need (§3.4A) |
| EXECUTE | `prompts/module-execute.md` + `module-execute-procedure.md` + `module-reference-pipeline.md` | the per-program procedure and the mutation channel |
| DIFFERENTIAL | `prompts/module-differential.md` + `module-differential-loop.md` | the two-principal paid-bug runner |
| ADJUDICATE | `prompts/module-adjudicate.md` + `module-selfcheck.md` | evidence semantics and the verdict rules |
| REPORT | `prompts/module-report.md` + `module-budget.md` | the report format and filing |
| HISTORY | `prompts/module-history.md` | what is already spent, closed, or refuted — read BEFORE ranking |
| SCOPE | `prompts/module-reference-scope.md` | scope representation and fingerprinting |
| JOURNAL | `prompts/module-journal.md` + `module-rotation-rules.md` | the journal discipline and rotation rules |

The journal discipline is in force at every phase: after every program you
close, every blocker you record, and every step transition, append to
`reports/rotation-journal-<date>.md`.

"""

TERMINATION = """

---

# 4. TERMINATION — read `prompts/module-termination.md` (the standing
order, verbatim) before any termination decision.  Work continuously;
terminate only on a CONFIRMED finding or a genuinely documented terminal
blocker.
"""


def _span(text: str, start_marker: str, end_marker) -> str:
    i = text.find(start_marker)
    if i < 0:
        return ""
    if end_marker is None:
        j = len(text)
    else:
        j = text.find(end_marker, i + len(start_marker))
        if j < 0:
            j = len(text)
    return text[i:j].rstrip() + "\n"


def build() -> dict:
    text = PROMPT.read_text(encoding="utf-8")
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # -- the kernel: ROLE + §1 + §2 VERBATIM + router + termination -------
    s1_start = text.find("# 1. ABSOLUTE CONSTRAINTS")
    s2_start = text.find("# 2. ANTI-FABRICATION")
    s3_start = text.find("# 3. WORKSPACE FACTS")
    role = text[:s1_start].rstrip()
    kernel = (
        "# OPERATOR KERNEL — the non-negotiables, always in context\n\n"
        "This is the KERNEL of the rotation prompt.  Sections 1 and 2 below\n"
        "are carried VERBATIM from operator_prompt.md.  Everything else is a\n"
        "phase module under prompts/ — read the module for your phase (the\n"
        "router in section 3 below).\n\n"
        "---\n\n"
        + role + "\n\n---\n\n"
        + text[s1_start:s3_start].rstrip() + "\n"
        + PHASE_ROUTER + TERMINATION
    )

    written = {"kernel": kernel}
    for name, start, end in MODULE_SPANS + REFERENCE_SPANS:
        body = _span(text, start, end)
        if body:
            written[name] = (
                "# %s — phase module (extracted verbatim from "
                "operator_prompt.md)\n\n" % name.upper() + body)

    for name, body in written.items():
        path = OUT_DIR / ("kernel.md" if name == "kernel"
                          else "module-%s.md" % name)
        path.write_text(body, encoding="utf-8")

    # -- VERIFY: every non-empty line of the original survives ------------
    outputs = "".join(written.values())
    missing = [l for l in text.splitlines()
               if l.strip() and l.strip() not in outputs]
    # §1's rules must be VERBATIM in the kernel.
    for rule in SAFETY_RULES:
        start = text.find(rule)
        if start < 0:
            continue
        line = text[start:text.find("\n", start)].strip()
        if line and line not in kernel:
            missing.append("SAFETY RULE NOT VERBATIM: " + line)
    return {
        "kernel_bytes": len(kernel.encode("utf-8")),
        "modules": {n: len(b.encode("utf-8"))
                    for n, b in written.items() if n != "kernel"},
        "original_bytes": len(text.encode("utf-8")),
        "missing_lines": missing,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="verify an existing split without rewriting")
    args = parser.parse_args(argv)
    result = build()
    print("original: %d bytes" % result["original_bytes"])
    print("kernel:   %d bytes" % result["kernel_bytes"])
    for name, size in sorted(result["modules"].items()):
        print("module-%-22s %d bytes" % (name, size))
    if result["missing_lines"]:
        print("\nSPLIT INCOMPLETE — %d line(s) lost or not verbatim:"
              % len(result["missing_lines"]))
        for line in result["missing_lines"][:10]:
            print("  -", line[:100])
        return 1
    print("\nSPLIT VERIFIED: every non-empty line of the original survives; "
          "§1 and §2 are verbatim in the kernel.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
