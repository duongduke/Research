# Template diagnosis — why a pinned nuclei template no-matched, and what (if anything) to change

**Purpose.** After a nuclei `approved` template returns **no match**, decide whether the
target is safe/fixed, the **template is insufficient**, or the **environment** blocked the
request — and, only for `template-insufficient`, propose a concrete benign fix (request,
format header, matcher, or flow). This is the diagnosis knowledge distilled from the
workspace's measured cases (D-102/D-103/D-109/D-114, catalog `reason` fields, and the
NOTE/preflight records). It is not a general exploitation guide.

**Hard rule.** A no-match is an observation, never proof of absence. A failed template
means *Unknown*; it never means *Not Applicable*. Only a fixed/patched target that
positively rejects the vulnerability is "target safe".

---

## 1. What to look at first

Read, in this order:

1. **The raw request actually sent** (method, path, headers, body) from the `rr/http/*` dump.
2. **The raw response actually received** (status, headers, body length, first bytes).
3. **The template** (request + matcher + `flow`).
4. **The advisory** (what the vulnerability needs: endpoint, parameter, auth, format).
5. **How many exchanges are in the dump** (a `flow`/multi-block template that sent only
   one request did not reach its decisive block).

A 2xx with an empty body, a 404/406, a generic CMS error page, and a proxy error page are
four different failure modes. Do not collapse them.

---

## 2. Failure-mode taxonomy (choose exactly one)

| id | mode | recognition signs in the raw exchange | usual fix |
|---|---|---|---|
| `body_zero` | **0-byte body** | `200`/`2xx`, body empty; `Content-Length: 0` or `Transfer-Encoding: chunked` with 0 bytes; matcher expects words/regex in the body. The request reached the vulnerable code (a fixed sibling may answer a patch message). | The endpoint discards its output buffer: make the payload **flush and terminate** (`ob_end_flush(); <action>; die`) before the endpoint's own cleanup runs, then match the real output. A payload change is **not** a matcher tweak — it needs the existing impact authorization and is human-gated outside it. |
| `wrong_path` | **wrong route/path** | `404` (route absent) or `406` with "No route found for the specified format"; the path is a single object (`/node/1`) where the framework routes a collection (`/node`), or vice versa; advisory/PoC names a different route. | Change the path to the route the advisory/PoC uses (collection vs item, with/without `?_format=`), then re-check the status expectation. |
| `missing_header` | **format negotiation** | `406` / "No route found for the specified format"; the request has no `Content-Type`/`Accept`, or sends the wrong media type (`hal_json` vs `vnd.api+json`). | Add the exact `Content-Type` and `Accept` the route negotiates (e.g. `application/hal+json` or `application/vnd.api+json`). |
| `matcher_status` | **matcher expects the wrong status** | The decisive body token is present, but the matcher's `status` list excludes the observed status (common: effect rendered inside a `500`, template checks `200`). | Change the matcher status to the measured one; keep the effect words/regex. |
| `request_mismatch` | **wrong parameter/body** | The request reaches the right endpoint but the response is a **generic CMS error** (e.g. "There has been a critical error") or a normal page, not the vulnerability signature; the advisory/PoC uses a different parameter value (empty vs non-empty, a numeric id, a required field). | Fix the parameter/body value so the vulnerable code path is actually evaluated; keep the endpoint and matcher. |
| `flow_gate` | **flow/internal gate blocked a later block** | The dump contains only the prerequisite exchange (e.g. `GET /`), not the decisive one; the template has `flow: http(1) && http(2)` (or an `internal: true` matcher) and block 1 failed while block 2 is the LFI/RCE request. | Dispatch the decisive block **directly** (drop/replace the unnecessary flow gate), or fix the gate's condition if it is genuinely required. Do not weaken an unrelated gate. |
| `environment` | **environment / ingress** | A proxy/WAF/ingress answers before the app: e.g. `400 Bad Request` with `Server: nginx` and nginx's own error page, while the app is Apache; or the port/route is not exposed. The template's request is correct for a direct origin. | **Do not change the template.** Record the environment reason; a direct-origin measurement (or a different ingress) is a separate experiment. |

Not a failure mode: **`target_safe`**. If the target is a fixed/patched version and
positively rejects the vulnerability (patch message, fixed deserializer, no vulnerable
route), report `target_safe` with the evidence; do not invent a template fix.

---

## 3. D-092 conventions for the fix

- **`impact_confirmed` = the CVE-specific effect was observed**, not merely "a request
  reached something". For command execution the accepted witness is the `id` output:
  `uid=`, `gid=` **and** `groups=` (all three, `and`) **and** the status actually
  observed (e.g. 500 when Drupal renders the id inside its error page).
- **Reachability is weaker than impact.** A 200 + empty body, a readme/version token, or
  "the plugin is installed" is not an impact witness. If the template is a reachability
  template, do not "upgrade" its matcher without a measured effect.
- **One-sided.** `false_when` stays `null`; a no-match is `Unknown`, never `False`.
  A failed request does not prove the vulnerability absent.
- **Payload boundary.** The only authorised command effect in this project is the
  hard-coded read-only `system("id")` (D-092/D-103/D-109/D-114). Do not propose a shell,
  `sh -c`, CGI, webshell, file write, or a variable command. A fix that adds/changes a
  payload is human-gated; request/matcher/flow fixes are not.
- **Keep the template id** when the fix is to an existing approved template? Only if the
  gate requires it (the pinned-stock gate binds an artifact to its CVE). A derived file
  may keep the stock id and be distinguished by its own sha256 + check id.

---

## 4. Few-shot examples (measured in this workspace)

### 4.1 CVE-2023-6553 — `body_zero`

**Stock**: `flow: http(1) && http(2)`; block 1 reads `readme.txt` ("Backup Migration");
block 2 POSTs `/wp-content/plugins/backup-backup/includes/backup-heart.php` with a random
`Content-Dir` header. Its matcher is reachability-shaped: `len(body) == 0` and
`status_code == 200` and no "Incorrect parameters".

**Measured impact artifact**: POST reaches the endpoint, PHP runs the filter chain, but
the response is **`200` with a 0-byte body**. Root cause (read-only code inspection,
`backup-heart.php` 1.3.7): the endpoint opens `ob_start()` and later calls
`ob_end_clean(); exit;` — the buffer is discarded, so `system("id")` output never leaves
the server. The fixed 1.3.8 control answers `200` + `Incorrect parameters.` (21 B).

**Diagnosis**: `body_zero`. The request is right; the *output channel* is missing.

**Fix**: make the payload flush the buffer and terminate before the endpoint's cleanup,
e.g. `<?php ob_end_flush();system("id");die?>` (39 B), and match `uid=` + `gid=` +
`groups=` (and) on `200`. Measured rev.2: affected cases return the exact
`uid=33(www-data) gid=33(www-data) groups=33(www-data)` (54 B); fixed 1.3.8 stays
21 B/no-match. This is a **payload change** within the already-authorised 6553 impact;
outside that authorization it is human-gated.

### 4.2 CVE-2019-6340 — `wrong_path` + `missing_header` + `matcher_status`

**Stock**: `POST {{BaseURL}}/node/1?_format=hal_json`, no `Content-Type`/`Accept`, body
uses a `link` list with `_links.type.href`, matcher `uid=/gid=/groups=` and **status 200**.

**Measured**: every state answered `406` (format negotiation) or `403`; the request that
actually executes `system("id")` is:
`POST {{BaseURL}}/node?_format=hal_json` (the **collection**, not `/node/1`),
`Content-Type: application/hal+json`, `Accept: application/hal+json`, body
`field_link` with `_links.type.href = {{BaseURL}}/rest/type/node/article`, and the id is
rendered inside a **`500`** (8.6.9), not a 200. The fixed 8.6.10 answers a generic 500
without `uid=`; both-off answers 406. A second delivery path exists for a deployment with
REST off but contrib JSON:API on: `POST {{BaseURL}}/jsonapi/node/article`,
`Content-Type`/`Accept: application/vnd.api+json`, `field_link {uri, options}` (byte-fixed
body, no `_links.type.href`), same matcher (`uid=/gid=/groups=` AND 500).

**Diagnosis**: three modes at once — `wrong_path` (item → collection), `missing_header`
(HAL/JSON:API media type), `matcher_status` (200 → 500).

**Fix**: all three together (path, both format headers, status 500); keep the effect
words. If the deployment's REST resource is off, use the JSON:API path instead. Both
artifacts keep `id: CVE-2019-6340` and are sha-pinned separately.

### 4.3 CVE-2022-21661 — `request_mismatch`

**Stock**: `POST /wp-admin/admin-ajax.php` with
`action=ecsload&query={"tax_query":{"0":{"field":"term_taxonomy_id","terms":[""]}}}` and
matcher `200` + `contains(body, "WordPress database error:")` +
`contains(body, "error in your SQL syntax")`.

**Measured**: the request with `terms:[""]` reaches WordPress but produces a **generic
`500` "There has been a critical error on this website."** — the SQL path is not
exercised as the advisory/PoC expects. The advisory (WP_Query improper sanitization)
needs a non-empty term so the query is built and the database error is rendered. The
documented fix is `terms:["1"]` (a non-empty/numeric term) with the rest of the request
unchanged; the error signature then appears with the stock matcher's status/words.

**Diagnosis**: `request_mismatch` — right endpoint, wrong parameter value; the generic
500 is not the vulnerability signature.

**Fix**: `terms:["1"]` (or another non-empty term id). Do not change the endpoint or the
matcher just because the status is 500; confirm the actual DB-error signature first.

---

## 5. Output contract for a diagnosis

Return **one JSON object** (no prose outside it):

```json
{
  "mode": "body_zero|wrong_path|missing_header|matcher_status|request_mismatch|flow_gate|environment|target_safe",
  "diagnosis": "one or two sentences: what the raw exchange proves",
  "evidence": ["status/body/header/exchange-count facts you used"],
  "should_fix": true,
  "fix": {
    "request": {"method": "...", "path": "...", "headers": ["Name: value"], "body": "..."},
    "matcher": {"status": [200], "words": ["uid=", "gid=", "groups="], "condition": "and"},
    "flow": "optional: direct dispatch of block N / remove gate",
    "payload": "optional: only if authorized and necessary; state that it is a payload change"
  },
  "confidence": 0.0
}
```

Rules for the object:

- `mode` must be exactly one of the ids above. If several modes apply (e.g. 6340), use the
  **primary** one and list the others in `diagnosis`/`evidence`, or return the combined
  fix whose parts are each justified.
- `should_fix` is `false` for `environment` and `target_safe`; then `fix` is `{}` and the
  `diagnosis` must name the environmental/safe evidence.
- `fix` must be concrete (exact path/header/parameter/status), not "try variations".
- Never propose a payload escalation (shell/CGI/webshell/file write/variable command).
