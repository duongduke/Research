# CONTROL SPEC — D-105 G7 promotion (CVE-2015-3440 / CVE-2024-28000 / CVE-2020-12625)

> Date: 2026-11-22 · Author: engineer (Fusion v2) · Status: **CONTROL SPEC for the lab**
> Decisions: **D-105 ACCEPTED** (promote the three checks, *only after* a discriminating
> control exists) and **D-104 ACCEPTED** (the 6553 precedent).
> This document defines the captures the lab must produce. **Nothing is promoted here.**
> Offline only: no lab, no API, no nuclei, no benchmark was run while writing it.

---

## 0. Where the G7 status actually lives (exact file + field)

All three target checks are **recon probes of the frozen collector mapping**, not
nuclei overlay entries:

* File: `notes/collector-mapping-30cve.md`
* Frozen hash (D-047/D-058/D-059): `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3`
* Field (per probe): `CVE-<id>.method.probes[id=<probe>].validation.status`

| # | Condition (P_i) | Probe id | Mapping line / field | Current value | Emitted as |
|---|---|---|---|---|---|
| 1 | `p_comments_open_on_post` | `probe_comment_form` | `collector-mapping-30cve.md:224-234` → `CVE-2015-3440.method.probes[0].validation.status` | **`pending`** | `knowledge.interpretation_contracts.probes["probe_comment_form"].validation_status` |
| 2 | `p_nopriv_async_handler` | `probe_async_handler` | `:2237-2251` → `CVE-2024-28000.method.probes[1].validation.status` | **`pending`** | `…probes["probe_async_handler"].validation_status` |
| 3 | `p_product_roundcube` | `probe_login_page` | `:834-845` → `CVE-2020-12625.method.probes[0].validation.status` | **`pending`** | `…probes["probe_login_page"].validation_status` |

Read path (why the mapping is authoritative):

* `adapters/knowledge.py::_public_probe_contracts` copies `validation.status` into
  `knowledge.interpretation_contracts.probes[<id>].validation_status`; the mapping
  hash is pinned by `KnowledgeAdapter.MAPPING_SHA256`.
* `rules/verifier.py::_probe_view` merges a live-contract `probe_additions` entry
  **only when `check_id not in probes`** — i.e. never for an existing mapping probe.
* `adapters/live.py` resolves `validation_status = knowledge_probe.get(...) or
  (addition or {}).get(...)` — the mapping value is truthy (`pending`), so a live
  overlay entry would be **ignored**.
* `rules/verifier.py` G7 gate: only `verified` may yield True/False; `pending` /
  `needs_control` → `Unknown` (that is exactly why these three conditions block
  `P_i` today).

Neither `config/evidence-contracts-live.json` (v5) nor
`config/evidence-contracts-nuclei.json` contains any of the three check ids (their
`checks` maps and `probe_additions` were verified empty for these ids). The only
other occurrence is the historical `config/evidence-contracts.json` replay contract,
which carries interpretation rules for *other* checks.

---

## 1. Check 1 — `p_comments_open_on_post` (CVE-2015-3440) — **DISCRIMINATING ✅**

Mapping definition (verbatim):

```
probe_comment_form:  GET /?p=1
  true_when:      HTTP 200 và body chứa form bình luận ('commentform' hoặc textarea[name=comment])
  false_when:     HTTP 200, bài tồn tại, KHÔNG có form bình luận (comments closed)
  ambiguity_when: bài không tồn tại/redirect; hoặc comment form render qua JS
  validation.status: pending   control_state_ids: [wp420_src, wp421]
```

**Why it discriminates.** The predicate is a *deployment configuration state*, not
a release comparison: the same build must render the form in one state and not in
the other. WordPress prints `id="commentform"` only when `comments_open()` is true
(the theme calls `comment_form()` inside `comments_template()`); a closed post
renders "Comments are closed." with no form. So a positive/negative capture pair is
observable in the body — the right G7 shape for a `state` claim.

### Captures the lab must produce (two, one build, two config states)

| | state A (positive) | state B (negative) |
|---|---|---|
| build | WordPress **4.2-src** (`wp420_src`, the D-021/`dkg` build family) — **development clone** | same |
| config | chosen post `comment_status = open`, `comment_status` recorded | same post `comment_status = closed` |
| request | `GET /?p=<id>` · `Accept: text/html` · no auth · no redirect follow needed | identical |
| expected | `200` + body contains `id="commentform"` **or** `textarea name="comment"` + the post title/marker proving the page is the post | `200` + the post title/marker present and **neither** `id="commentform"` **nor** `textarea name="comment"` anywhere in the body |

Hard requirements:

1. **Both captures must be complete responses** (status line + headers + full body).
   `body_required` defaults to `true` for this check (it is not listed in the v5
   map), so a truncated/`coverage_incomplete` body can never decide it.
2. **Not a scored target.** The N=63 cases for 3440 are `dkg` (`CVE-2015-3440__vuln`,
   4.2-src) and `8r5` (`CVE-2015-3440__fixed`, 4.2.1). `config/validation-controls`
   forbids a scored target as a control → build/keep a **separate non-scored clone**
   of 4.2-src for the two captures.
3. The state change is *configuration*, done before the capture and recorded
   (wp-cli `post update <id> --comment_status=closed|open`, plus the DB value), then
   restored so the clone returns to its starting state.
4. Record the exact post id used. If post id 1 does not exist in the clone, the
   probe **request changes** (`?p=1`), which is *beyond* a status flip → that is a
   second mapping amendment (request field), not covered by D-105.

**Success criterion for `verified`.** state A: 200 + (`commentform` or
`textarea name="comment"`) + the page is the post (title/marker). state B: 200 +
the same post identity + neither token. No `ambiguity_when` symptom (no 404, no
redirect to the front page, no login page). Then:
`validation.status pending → verified`, `artifact_refs` = both capture files,
`control_state_ids` += the two state ids.

**Residual risk to record.** Some themes render a comment form in a `<script>`
template even when comments are closed; the negative capture must scan the *whole*
body for both tokens, and the case README must state the theme used.

---

## 2. Check 2 — `p_nopriv_async_handler` (CVE-2024-28000) — **NOT DISCRIMINATING ❌ (do not promote)**

Mapping definition (verbatim):

```
probe_async_handler: POST /wp-admin/admin-ajax.php  body: action=async_litespeed&litespeed_type=crawler
  true_when:  HTTP 200 (handler nopriv tồn tại và trả lời)
  false_when: HTTP 200 nhưng body KHÔNG phải phản hồi của admin-ajax
  ambiguity_when: 400 + body '0'/'action not found'; 403; 200 empty body
  validation.status: pending   control_state_ids: [lsc_6301, lsc_64]
```

**Why it cannot be promoted (measured, not inferred).** The existing ground-truth
reproduction record `experiments/26cve/CVE-2024-28000/artifacts/28000-repro.txt`
reads, for the **same** request:

```
### LiteSpeed vuln-6.3.0.1  →  trigger hash gen: 200
### LiteSpeed fixed-6.4      →  trigger hash gen: 200
```

The handler is registered in both releases (the CVE-2024-28000 fix is in the
*router hash strength* / cookie validation, not in the `wp_ajax_nopriv_async_litespeed`
registration). As written, `true_when == "HTTP 200"` matches on the affected **and**
the fixed build, so the required "affected match + fixed no-match" pair **does not
exist**. Promoting it would manufacture a `verified` whose control proves nothing —
the same defect D-105 already rejected for `p_eael_nonce_unauth` (CVE-2023-32243).

The actually discriminating difference in that record is
`wp_options.litespeed.router.hash` (`'XtUkDq'` on 6.3.0.1 vs `''` on 6.4) — a
**database** fact (ground truth), not an HTTP response. It cannot be a G7 control.

**Also note (safety).** This probe is a **POST that changes target state**: it
generates a fresh `litespeed.router.hash` / crawler state. Any future use must be
scheduled as a state-changing operation with the D-092 §7 restore (snapshot →
cleanup → verify), and it must never be treated as a read-only recon probe.

**What would make it promotable (needs a new decision, not a status flip):**
amend the mapping's `interpret` so the predicate is release-tied — e.g. a body/header
token that exists only on ≤6.3.0.1. No such token is documented in the retained
artifacts today. Alternative: keep the check `needs_control` and rely on the
already-`verified` nuclei impact check `nuclei_2024_28000` (blocks 2+3: create-user
`201`, `PUT roles=administrator` `200`; fixed → no match) for the 28000 decision.

**Verdict: no control capture is requested. D-105 promotion is refused for this
check, and the reason is recorded (non-discriminating predicate), not "missing
capture".**

---

## 3. Check 3 — `p_product_roundcube` (CVE-2020-12625) — **DISCRIMINATING (identity) ✅**

Mapping definition (verbatim):

```
probe_login_page:  GET /?_task=login
  true_when:      HTTP 200 và body chứa dấu hiệu Roundcube (vd 'rcmail', 'roundcube', form login webmail)
  false_when:     HTTP 200 và body là trang webmail khác (product khác)
  ambiguity_when: chỉ có status 200/404 (artifact hiện chỉ ghi status) → không đủ để khẳng định product
  validation.status: pending   note: artifact chỉ ghi 'GET /?_task=login -> 200' (không lưu body)
```

**Why it discriminates.** This is an **identity** claim (`kind: build`), so the G7
control shape is `positive` + `wrong_product` (not affected/fixed). The Roundcube
login page carries product-specific tokens (`rcmail` JS namespace,
`<meta name="generator" content="Roundcube Webmail ...">` depending on skin,
`roundcube` in asset paths, `name="loginform"`); a different webmail / a plain app
does not. The current artifact is unusable precisely because it stored only the
status code — the mapping's own `ambiguity_when` says so.

### Captures the lab must produce

| | capture A (positive) | capture B (wrong product) |
|---|---|---|
| target | **non-scored development clone** of Roundcube **1.4.3** (scored cases are `8a9` 1.4.3 / `e5d` 1.4.4 — forbidden as controls) | a non-Roundcube webmail (preferred) — e.g. SnappyMail/Nextcloud Mail; **or**, if none is deployable, a documented non-webmail app (stock Apache page or the lab's non-scored WordPress `/wp-login.php`) |
| request | `GET /?_task=login` · `Accept: text/html` · no auth | **identical** method + path + headers (not the same host) |
| expected | `200` + body contains `rcmail` or `roundcube` (case-insensitive) | `200` and **none** of `rcmail`, `roundcube`, `loginform` |

Hard requirements:

1. **Complete bodies** for both (the mapping says a status-only artifact is
   insufficient); `body_required` is `true` by default for this check.
2. Same effective request on both sides: the control registry rejects a capture
   whose declared request differs from the candidate's effective request.
3. **Flag for the researcher:** the literal `false_when` says "another **webmail**".
   If the lab cannot deploy a second webmail, using a non-webmail decoy is a
   *reading* of the predicate that must be accepted explicitly (it still proves the
   token is product-specific, but not "webmail-vs-webmail"). Recommended: deploy
   SnappyMail in a throw-away container (loopback, no auth) and record it as an
   approved development instance.
4. Roundcube's image has no HTTP version signal (`/CHANGELOG` 403) — the control is
   **identity only**; it must not be used to infer 1.4.3-vs-1.4.4.

**Success criterion for `verified`.** A: 200 + at least one Roundcube token + a
Roundcube-shaped login form. B: 200 + zero Roundcube tokens. Then
`validation.status pending → verified`, `artifact_refs` = both captures,
`control_state_ids` += the positive/decoy state ids.

---

## 4. Promotion mechanism — **different from D-104** for all three

| | D-104 (6553) | D-105 (these three) |
|---|---|---|
| artifact | `config/evidence-contracts-nuclei.json` → `probe_additions.CVE-2023-6553.nuclei_2023_6553.validation_status` | `notes/collector-mapping-30cve.md` → `CVE-<id>.method.probes[<probe>].validation.status` |
| kind of check | a **new** nuclei check added by the overlay | an **existing** frozen-mapping recon probe |
| runtime read | `adapters/nuclei.py`: `addition.get("validation_status")` | `knowledge.interpretation_contracts.probes[...]` (mapping), then the live adapter's `or`; verifier `_probe_view` never overrides a mapping check |
| hash impact | overlay sha (`c198f599…`) + builder `NUCLEI_OVERLAY_SHA256` | **frozen mapping sha** `02eede51…` → new sha, `MAPPING_SHA256`, ≈10 test pin constants, freeze-manifest builder + all pinned revisions |

**Therefore:** promoting any of the three is a **mapping amendment**
(precedent: D-032/D-034/D-042/D-047): edit the three `validation.status` values
(plus `artifact_refs` and a `validation_note` naming the control pair), compute the
new sha256, archive the superseded file byte-identical under `notes/archive/`,
update `adapters/knowledge.py::MAPPING_SHA256`, every test that pins
`02eede51…`, and `build_freeze_manifest_n63_campaign.py::MAPPING_SHA256`; then
re-freeze a manifest revision. Regenerate inputs afterwards (only
`generated_at_utc`/mapping provenance should move) and re-run the Arm-U regression
control before any benchmark.

**Explicitly rejected shortcut.** Adding `probe_additions` entries for these check
ids (live overlay or nuclei overlay) would be a **silent no-op** for the G7 gate
(mapping value wins in `adapters/live.py`, and `_probe_view` merges only unknown
checks), and would put a second, contradictory source of truth next to the frozen
mapping. A code change that inverts that precedence is a separate behavioural
decision with a wider blast radius and is *not* part of D-105.

**Scope discipline.** Each flips only after **its own** control exists. A capture
for one check never promotes another; and no capture for 28000 is requested at all.

---

## 5. Lab collection checklist (one run, three artifacts sets)

1. **Preflight (must pass before any capture):**
   - two non-scored development instances exist and are loopback-only:
     WP 4.2-src clone (for 3440) and Roundcube 1.4.3 clone (for 12625);
   - `ss -tlnp` shows every new listener on `127.0.0.1`;
   - the scored N=63 containers are untouched (no capture is taken from
     `dkg`/`8r5`/`8a9`/`e5d`/`584`/`wvn`);
   - a state snapshot/restore plan exists for the comment-status change.
2. **Capture format:** raw request (method/path/headers/body) + raw response (status
   line, headers, complete body) + sha256 of the body, per capture, stored under
   `experiments/fusion-v2/arm-u/benchmark-n63/offline-review/d105-controls/<CVE>/`
   with a `MANIFEST` (file → sha256 → request → state).
3. **Ground truth recorded next to (not inside) the capture:** the configuration
   value (`comment_status`), the container/image identity, the DB/CLI command that
   established the state. Ground truth stays out of the method's evidence path.
4. **Restore:** re-open the comment status; stop the two dev clones; verify the
   scored cohort is byte-identical/untouched.
5. **Engineer's acceptance step (offline, after the captures exist):** re-read the
   captures against the mapping's `true_when`/`false_when`, then perform the mapping
   amendment as one atomic change + new freeze revision. Two of three checks are
   promotable; **28000 is not** and must be reported as *refused, non-discriminating*.

---

## 6. Summary table

| Check | Condition | Discriminating? | Control pair requested | Promotion mechanism |
|---|---|---|---|---|
| `probe_comment_form` | `p_comments_open_on_post` | **YES** (config on/off) | post comments open vs closed, same non-scored 4.2-src build | mapping amendment (≠ D-104) |
| `probe_async_handler` | `p_nopriv_async_handler` | **NO** — 200 on both 6.3.0.1 and 6.4 (`28000-repro.txt`) | **none — refused** (would fabricate a control) | n/a (needs an interpret amendment first) |
| `probe_login_page` | `p_product_roundcube` | **YES** (identity) | Roundcube 1.4.3 positive + non-Roundcube decoy (same request) | mapping amendment (≠ D-104) |
