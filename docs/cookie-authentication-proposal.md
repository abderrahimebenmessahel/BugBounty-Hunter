# Cookie authentication on the frozen Phase 31 adapter: analysis and proposal

Date: 2026-11-15
Scope: tasks 1, 2 and 3 of the operator's seven-point instruction.

---

## 1. Analysis: the boundary, and exactly where the problem is

The credential's journey from the operator's secure configuration to the wire is
six links. Five of them support a session cookie **today**, and the sixth refuses
it. Measured, not inferred — `tools/probe_credential_transport_matrix.py` and
`tests/test_credential_transport_matrix.py` produce this table on the real chain:

| Shape | Store scheme | Header built | Frozen adapter | Reaches the wire |
|---|---|---|---|---|
| bearer | `bearer` | `Authorization: Bearer …` | accepted | **yes** |
| basic (single ref) | `basic` | `Authorization: Basic base64(user:pass)` | accepted | **yes** |
| basic (key as username) | `bearer` material | `Authorization: Basic base64(key:)` | accepted | **yes** |
| basic (app-id + secret) | `bearer` ×2 | `Authorization: Basic base64(id:secret)` | accepted | **yes** |
| **session cookie** | **`cookie`** | **`Cookie: <value>`** | **refused** | **no** |

Link by link:

1. **`agent/credential_reference_store.py`** — `DECLARED_SCHEMES` is
   `("basic", "bearer", "cookie")` (line 61). A cookie must be *declared*, never
   inferred, because "a session cookie and an API token have the same shape"
   (line 200-202). `bindings()` returns the whole value for a cookie exactly as
   it does for a token (line 103-108).
2. **`agent/credential_source_production.py`** — `HumanSuppliedCredentialSource`
   resolves that value through the one-take source; nothing is scheme-specific.
3. **`agent/authenticated_execution_context.py`** — the lease has five transport
   shapes and builds a `CredentialMaterialHandle` for each; the cookie branch is
   `COOKIE_SESSION` (lines 183-192). `basic_payload` and `cookie_session` are
   mutually exclusive (lines 100-111), so a lease is one shape, never two.
4. **`agent/credential_resolution.py`** — `build_transport_material` **implements
   the cookie rule** (lines 550-558): `header_name="Cookie"`, `header_value=raw`,
   with the same over-redaction as Basic. Its docstring already claims three
   rules (Bearer, Basic, Cookie).
5. **`agent/controlled_evidence.py`** — `collect_authenticated_evidence` checks
   only that the permit is the sanctioned type and forwards it. No header-name
   constraint.
6. **`agent/http_get_evidence_adapter.py` — FROZEN.** Two lines refuse it:
   - line 619-621: `if header_name != "Authorization": blocked("authenticated
     credential material must use the fixed Authorization header")`;
   - lines 622-643: the redaction branch is keyed on the value prefix, so a
     cookie value would fall to the `else` and be refused again with "violates
     fixed Bearer/Basic form".

So the defect is **one check in one frozen file**, and the two changes needed
are narrow and additive.

### Why this is a real problem, not a stylistic one

Of the six live program credentials in `~/.bbh/credentials/`, **four use
`scheme: cookie`** (Booking.com 1078, Logitech 32972, Marriott 30994, Ubiquiti
800). On the live Booking.com tree, 12 approved-but-unexecuted operations are
credential-gated on a cookie credential and every one is refused before the
network with that message. The refusal *is* fail-closed and *does* name its
reason — but the outcome is that four of six programs' authenticated surfaces
cannot be tested at all, which is precisely the "capability exists but cannot be
used" class the operator's assessment flagged.

### What the frozen rule was protecting

The adapter's comment is explicit: "Authenticated execution has exactly one
sanctioned shape: the existing typed, one-take Bearer material. No
caller-controlled header map, cookie, or alternate credential representation is
accepted here." The property it defends is: **a caller cannot attach an arbitrary
header name/value to a request.** That property is real and must be kept.

The adapter already attaches non-`Authorization` headers — `Origin` (CORS,
line 564), `X-HackerOne-Research` (line 583), `privy-app-id` (line 603) — under
the same discipline: *fixed name, operator-declared value, shape-validated, not a
free-form channel*. A `Cookie` header produced by `build_transport_material`'s
`COOKIE_SESSION` rule fits that pattern exactly: the name is fixed by the
transport-material layer, the value comes only from the one-take permit, and the
whole value is over-redacted. Extending the fixed set from `{Authorization}` to
`{Authorization, Cookie}` preserves the invariant and closes the gap.

---

## 2. Proposal: re-pin, with the alternative compared

### Option A — re-pin the frozen adapter (recommended)

Two additive changes inside `HttpGetEvidenceAdapter._collect_evidence`:

```python
# Accept the two fixed header names the transport-material layer produces.
if header_name not in ("Authorization", "Cookie"):
    return self._blocked_result(
        request, "authenticated credential material must use a fixed "
                 "Authorization or Cookie header")

if header_value.startswith("Bearer "):
    authenticated_redactions = (header_value, header_value[len("Bearer "):])
elif header_value.startswith("Basic "):
    ...                                        # unchanged
elif header_name == "Cookie":
    # A session cookie IS the secret: the whole value is the session identity.
    # Redact it in full -- an over-redacted preview costs nothing, a leaked one
    # does not.
    authenticated_redactions = (header_value,)
else:
    return self._blocked_result(
        request, "authenticated credential material violates the fixed form")
```

**What changes:** `agent/http_get_evidence_adapter.py` only — one condition and
one redaction branch. No other frozen file, no gate, no scope rule, no
capability contract.

**Tooling:** `tools/repin_phase31_artifact.py --artifact
agent/http_get_evidence_adapter.py --reason "…" --scope "cookie transport" --approval
"<operator>" --date 2026-11-15`. The tool refuses if the artifact is unchanged
(so it cannot launder an unrelated edit) and appends a full audit entry with the
old and new fingerprints.

**Risk.** The frozen pins exist so an operator can trust that the code which
produced evidence is the code that was pinned. After a re-pin, evidence retained
by the *old* adapter was produced by different bytes. Mitigations: the manifest
records the change verbosely; `tools/check_phase31_frozen_fingerprints.py` still
passes; and the change is additive — a Bearer/Basic request behaves identically,
so no previously-retained evidence's *content* changes. The residual risk is
provenance drift, not behavioural drift.

**Cost:** one re-pin, one audit entry, and the tests that assert the refusal
(`tests/test_credential_transport_matrix.py::test_the_cookie_shape_is_refused_by_
one_named_adapter_line`, and any test asserting the "fixed Authorization header"
message) must be updated to assert the new accepted shape. That is a deliberate,
visible change — not a silent one.

### Option B — reject cookie credentials as out of transport scope (no change)

Position: the frozen rule stays; a session cookie is a *browser* transport and
the project's read-only GET transport deliberately does not model browser
sessions.

**Risk:** near zero today, but four of six live programs keep an unusable
authenticated surface, and the 12 pending Booking.com operations stay blocked
forever. It also makes `build_transport_material`'s already-implemented cookie
rule and `AuthenticatedExecutionContext.cookie_session` dead code, which is the
opposite of the operator's goal ("prove every existing capability is actually
used").

### Option C — a second adapter for cookie operations (rejected)

`ControlledEvidenceExecutor` takes an `adapters=` list, so a non-frozen caller
could hand it a different adapter for cookie-gated operations.

**Risk:** high, and rejected on the operator's own discipline. It builds a
parallel execution path that bypasses the frozen evidence adapter entirely — the
thing the frozen boundary exists to prevent — and it forks the retention and
redaction logic. This is strictly worse than an audited re-pin.

### Option D — send the cookie as a Bearer/Basic credential (rejected)

Factually wrong: a session cookie's value is not a bearer token, so
`Bearer <cookie>` does not authenticate. It would produce a 401 and look like a
finding.

---

## Recommendation

**Option A.** The gap is one condition; the invariant it defended is preserved
by the fixed-name discipline the adapter already uses for three other headers;
the alternative leaves the platform's existing cookie support as dead code; and
the re-pin tool makes the change auditable rather than silent. The operator's
decision is the approval string the tool records.

~~**What I have NOT done:** modified the frozen adapter. Task 6 (the live test) is
therefore deferred for the cookie shape and is executed for the four shapes the
current frozen boundary already carries.~~

---

## UPDATE 2026-11-16 — IMPLEMENTED (the operator chose Option A)

The operator selected Option A. The change was made and recorded:

* **`agent/http_get_evidence_adapter.py`** — two additive lines in
  `_collect_evidence`: the accepted set became `{Authorization, Cookie}`
  (with a comment naming why the fixed set is not a free-form channel), and the
  redaction branch gained a `Cookie` arm that redacts the whole value in full.
  The module docstring's stale "No credentials, cookies, or auth headers" line,
  which predated Bearer support, was corrected in the same edit.
* **`tools/phase31_frozen_fingerprints.json`** — re-pinned with
  `tools/repin_phase31_artifact.py`, old `E81FB6D5…` to new
  `CCE388E1…`, with the reason, scope, date, and the approval string
  "operator Option A 2026-11-15". `tools/check_phase31_frozen_fingerprints.py`
  passes with 6/6 artifacts matching.
* **`agent/credential_resolution.py`** — a separate minor defect found while
  testing the new set: an unrecognised transport type raised `AttributeError`
  inside its own message instead of the fixed-format `CredentialResolutionError`
  this layer promises. Fixed with `!r`.

Defence in depth was verified rather than assumed: `CredentialTransportMaterial`
refuses a foreign header name **at construction**, so the adapter's widened set
could not have opened a general header channel.

Also fixed: `tests/fixtures/multi_scheme_auth_app.py` read a module global while
the tests set a class attribute, leaving the credential table empty and every
request anonymous — a silent-fixture bug that produced a passing "reached the
wire" assertion for the wrong reason. The tables are now class attributes read
through `self`.