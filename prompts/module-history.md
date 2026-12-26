# HISTORY — phase module (extracted verbatim from operator_prompt.md)

## 3.11 What is already spent, closed, or refuted — DO NOT REPEAT

These are established negative results. Re-testing them wastes budget and looks bad.

| Program | What was tested | Established result |
|---|---|---|
| Whatnot (52975) | Unauthenticated GraphQL introspection POST | **401.** Hypothesis refuted by evidence. Closed. |
| NBA (86792) | 13 distinct non-production hosts (identity, auth, login, team-management, core/content API) | Zero anonymous 2xx. Uniformly refused at the edge. |
| Eternal (2943) | `api.grofers.com`, `api2.grofers.com`, `winecellar.zomato.com` | 403 edge blocks. No application-level evidence. |
| WordPress (55) | `https://api.wordpress.org/` | 302 deployment redirect, zero-byte body, refused. |
| Nextcloud (13291) | `https://help.nextcloud.com/latest?page=1&page=2` | 200 verified, evidence admitted, trusted semantic artifact produced. Chain closed; do not replay. |
| GitLab (264) | `about.gitlab.com`, `docs.gitlab.com` | Modern JS-rendered shells; client-side hrefs fall past the 16 KiB bounded carrier. Zero in-window observations. A further passive GET here cannot help. |
| ui (800) | `community.ui.com` | 10 retained observations, all asset references. 16 evidence requirements. No hypothesis. |
| HubSpot, Remitly | Surface discovery at steps 1–2 | No surface yielded. Closed without requests. |

The pattern behind these: unauthenticated probing of API roots and marketing shells returns edge blocks, redirects, authentication gates, and route errors. Do not spend your budget rediscovering that.

---
