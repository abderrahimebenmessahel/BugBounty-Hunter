# REFERENCE-ACCOUNTING — phase module (extracted verbatim from operator_prompt.md)

## 3.10 Request accounting

Every billable request is accounted from persisted artifacts, never asserted. The ledger is derived by `tools/reconcile_campaign_ledger.py`, which refuses to write when a mission records a request with no surviving evidence artifact. Use that tool, not a hand-edited count. A ledger that understates real traffic is a defect, not a convenience.
