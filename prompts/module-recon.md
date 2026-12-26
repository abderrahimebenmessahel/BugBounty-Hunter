# RECON — phase module (extracted verbatim from operator_prompt.md)

# 5. METHOD — PRIORITY ORDER, HIGHEST ROI FIRST, FREE FIRST

Follow this order. Do not reorder it for convenience.

## Step 1 — Frontend JavaScript mining (free, highest yield)

1. Fetch `robots.txt` and `sitemap.xml` on in-scope hosts.
2. Fetch the application HTML on in-scope hosts.
3. Extract every `<script src="...">` URL.
4. Fetch each bundle and grep for: `/api/`, `/v1/`, `/v2/`, `/v3/`, `/graphql`, `fetch(`, `axios`, `XMLHttpRequest`, `baseURL`, `apiUrl`, `.json`, `/internal/`, `/admin/`, `/debug/`, `swagger`, `openapi`.
5. Extract every absolute and relative endpoint path found, plus the HTTP method and parameter names visible at each call site.

**The legitimacy rule, which is load-bearing:** a path read out of a JS bundle, an OpenAPI document, or a sitemap is legitimate to test. A path you invented is not. If you cannot point at the artifact a path came from, you may not test it. This single rule is what separates reconnaissance from unauthorized scanning.

## Step 2 — OpenAPI / schema recovery (free, very high yield)

Try, on in-scope hosts only, the paths the program or its own client documents first: the documented OpenAPI URL, then `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/api-docs`, `/.well-known/openapi`. Also check the vendor's own public GitHub repositories for a first-party SDK or CLI: its source code is an authoritative, self-published statement of the API surface, which satisfies the legitimacy rule by construction.

If you recover a schema and hold a credential, `controlled_openapi_schema_observation` retrieves it through the authenticated path. This has been proven live.

## Step 3 — GraphQL (only if the endpoint is documented or bundle-referenced)

`controlled_graphql_schema_acquisition` sends exactly one POST carrying a fixed introspection document. If the target answers with GraphQL errors instead of a schema, that is `INTROSPECTION_DISABLED` — a normal domain result, not a blocker and not a finding. Do not attempt mutation execution; no such route exists in this pipeline and inventing one is out of scope for this operation.

## Step 4 — Self-registration / sandbox

If the program's policy explicitly permits researcher self-registration, register, obtain credentials, and proceed to authenticated differential testing. This is the highest-value transition available and it is worth spending effort on.
