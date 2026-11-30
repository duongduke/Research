# NOTE — D-109: derived CVE-2019-6340 impact template (hal_json headers)

Date: 2026-11-24. Status: **offline build only** — no lab, no API, no benchmark,
no commit. D-109 (ACCEPTED) authorizes the artifact; the lab verification and the
campaign re-freeze are the next steps and have **not** been done.

## 1. What changed

| Piece | Before | After |
|---|---|---|
| artifact | `experiments/methods/nuclei/templates/CVE-2019-6340.yaml` (stock, sha `6a345d9f…`) | **new** `experiments/methods/nuclei/templates/derived/CVE-2019-6340-hal.yaml` (sha `8533a2d9…`), `derived_of: CVE-2019-6340` |
| catalog `CVE-2019-6340` | `template_origin: stock`, `template_rel: http/cves/2019/…`, stock sha | `derived`, `template_rel: null`, derived path + sha, `derived_of`, D-109 reason |
| contract `nuclei_2019_6340` (check + probe addition) | stock pin, empty `request.headers` | derived pin, `template_rel: null`, `derived_of`, `template_origin: derived`, `request(s)[].headers` = the two format headers |
| G7 | `pending` | **still `pending`** (no control capture for this artifact) |

The stock template's bytes are **unchanged** (`6a345d9f…`); it just is no longer
the scheduled artifact.

## 2. Derived template

```
id: CVE-2019-6340
info.metadata.derived_of: CVE-2019-6340      # top-level derived_of would be refused by the gate
http[0]: method POST, path {{BaseURL}}/node/1?_format=hal_json
         headers: Content-Type: application/hal+json
                  Accept: application/hal+json
         body:    identical to the stock 588-byte Guzzle FnStream/HandlerStack payload
                  (body sha256 12a5090843d3ed54f0a871be35c61ccccab287ed1aa6a7529f6c19a1a0aa8d5e)
         matchers: word uid= + gid= + groups= (and)   AND   status 200
```

sha256 of the file: `8533a2d9537ae7f14c899a87fe789bae5ea6677eb2be5fe06ba5b0c3d1508fda`.

Header diff vs the stock request (the **only** request change):

```
- (no headers)
+ Content-Type: application/hal+json
+ Accept: application/hal+json
```

Why: Drupal 8 request-format negotiation rejects the stock POST with **406**
(V12 note "6340 406 — format negotiation, not auth/href"), so the stock matcher
could never see the gadget output. Methods and paths are identical.

## 3. Admission reasoning (no new allowance registry entry)

The derived request is admitted by the existing **pinned-stock gate** as-is:
`load_pinned_stock_artifact(..., cve_id="CVE-2019-6340")` → `ok`, one allowed POST,
`state_changing=False`. The gate refuses `php://`-style header wrappers, `/cgi-bin/`
paths and `/bin/sh`/`/bin/bash` requests — **not** a JSON POST body — so the minimal
equivalent of the 41773 traversal / 6553 filter-chain allowances is **no new entry**.
Adding a registry entry nothing consults would be dead code.

Admission therefore is:

1. the catalog sha pin (`8533a2d9…`) re-verified on the file the binary is given;
2. the template-id binding: the same file is refused for any other CVE
   (`PinnedStockGateError`), and no other catalog entry names this path/sha;
3. the existing scope: loopback-only deployment, one request, no credentials —
   and the payload is one hard-coded `system("id")` (no `/bin/sh`, no `sh -c`,
   no CGI, no webshell, no variable command), already inside the D-092/D-103
   impact authorization.

The sha pin is what fixes the payload; the gate does not parse PHP serialization.
A body edited to carry a shell is still refused (`shell invocation`), which is
what the tests pin.

## 4. G7 stays `pending`

The saved scans-v11/v12 captures validate the **stock** template, not this file, and
the stock captures measured 406 on all four states. A `verified` status needs an
affected-match / fixed-no-match pair **for this artifact** (D-092/D-104 convention):
8.6.9 REST-on and 8.6.9 REST-off+JSON:API-on → 200 with a real `id` line;
8.6.10 and the both-off state → no-match. That is the lab step, not done here.

## 5. Tests

New `tests/test_phase54_6340_derived_impact.py` (14 tests, all offline):
pin + both headers; header diff is exactly the two headers (body/matchers equal to
stock); stock bytes unchanged; gate admits the request and no allowance registry
entry is created or borrowed; refused for any other CVE / forged id / no other
catalog entry names the artifact; matcher accepts a real `id` line + 200 and
rejects 406 / empty-200 / 401 / 403 / 500; contract witness rejects the 406 excerpt;
catalog + contract pin the derived artifact with `impact_confirmed` and one-sided
`false_when`; G7 pending with the missing control named; no shell/CGI/second
command; a shell-bearing body is refused even at the admitted sha.

Suite: **1109 passed / 3 failed**. The 3 failures are the pre-existing pin-drift
set measured on the untouched tree (`phase27 test_campaign_manifest_hashes…`,
`phase29 test_1d… adapters/demo.py`, `phase29 test_2g…` builder). The phase27
manifest test now first trips on the catalog pin (`55a40c56…` → `7f0c6359…`) instead
of the live-contract pin — same drift class: the d099 campaign freeze manifest is
stale and needs the D-109 re-freeze after the lab step.

Anchor-test pin updates (overlay sha `c198f599…` → `1b470491…`, with a D-109 note):
`test_phase15_nuclei_24917`, `test_phase16_demo_24917`, `test_phase17_assess_agentic`,
`test_phase18_6553_verifier`, `test_phase19_6553_gate`,
`test_phase20_d075_catalog_scheduler`; `test_phase27_d087_campaign_freeze` (catalog
`amended_at` 2026-11-24 + D-109 in `amended_by`); `test_phase47_g7_promotion_trigger`
(the approved 6340 execution descriptor is now the derived artifact, `template_rel`
`None`).

## 6. Not done here

- No lab run, no 200/`uid=` capture, no G7 promotion.
- No freeze-manifest revision, no benchmark re-run, no commit.
- `context/*` not edited by this build (bookkeeping stays with the primary session).
