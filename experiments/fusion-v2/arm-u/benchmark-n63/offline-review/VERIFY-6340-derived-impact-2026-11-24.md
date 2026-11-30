# VERIFY — derived CVE-2019-6340 `hal_json` impact template (D-109), 2026-11-24

**Question.** After D-109 ("the stock 6340 impact template fails only because its POST lacks
`Content-Type: application/hal+json`"), does the derived template
`experiments/methods/nuclei/templates/derived/CVE-2019-6340-hal.yaml` now return **200 + `uid=`**
on the two vulnerable Drupal 8.6.9 cases (`dnw`, `7fq`) and no-match on the two negative states
(`gc9` both-off, `9j6` 8.6.10 fixed) — i.e. does D-109 confirm **+2 TP**?

**Answer: no — BLOCKED.** The derived template still returns **HTTP 406 "Not acceptable format:
hal_json" on all four cases, 0/4 matches, no `uid=` anywhere**. The request carries the two
headers D-109 added (visible verbatim in the raw request dump), so the header change is applied and
ineffective. The measured root cause is not format negotiation: **Drupal 8.6 exposes `POST` only on
the node *collection* `/node`; there is no `POST` route on `/node/{node}`**, so
`POST /node/1?_format=hal_json` can never reach the controller with any header combination. Nothing
was written to any node (pre/post state identical, no restore needed).

Run owner: lab subagent. Date 2026-11-24, run window `15:24–15:47Z` (workspace clock 2026-11-24).
**No commit, no benchmark, no manifest, d095b/d098/d099 not written** (three `sha256sum -c` runs,
`rc=0`).

---

## 1. Scope, environment, safety

| item | value |
|---|---|
| Scanner | `walkzz@192.168.153.136` (Ubuntu 22.04), nuclei v3.11.1, binary sha256 `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251` |
| Lab | `labtest@192.168.153.141`; Arm-U clones `armu-dnw` / `armu-7fq` / `armu-gc9` / `armu-9j6`, ingress `armu-ingress` (host network, `127.0.0.1:80`) |
| Path | scanner `http://case-<token>.lab.test:18080` → sanctioned SSH local forward `127.0.0.1:18080 → lab 127.0.0.1:80` → nginx `server_name case-<token>.lab.test` → clone `127.0.0.1:1901{3,4,5,6}` |
| Requests sent | 4 nuclei template requests (1 per case, the D-109 payload) + 3 benign `{}`-body format probes on `7fq`. No credentials, no cookie, no CSRF token, no redirect follow |
| Shell/CGI | none. The payload's only command is the already-authorized fixed `system("id")`; it never executed (see §5) |
| Loopback | lab listeners `127.0.0.1:80` + `127.0.0.1:19013–19016` only (`lab/pre/cluster.txt`, `lab/post/cluster.txt`); clone publish bindings all `127.0.0.1` (`lab/publish-bindings.txt`); scanner tunnel listener `127.0.0.1:18080` |
| Restore | **not needed** — no state change (§7) |

## 2. Sync + re-hash (3 files)

Pre-sync backup on the scanner (lesson from the two earlier rounds that skipped it):
`/home/walkzz/pre-sync-backup-d109-6340-derived-2026-11-24/config/` (2 files).

| path (mirror root `/home/walkzz/armu/…`) | scanner before | workspace = scanner after |
|---|---|---|
| `experiments/methods/nuclei/templates/derived/CVE-2019-6340-hal.yaml` | *absent* | **`8533a2d9537ae7f14c899a87fe789bae5ea6677eb2be5fe06ba5b0c3d1508fda`** |
| `experiments/fusion-v2/config/nuclei-template-catalog.json` | `55a40c56e82e838e…` | **`7f0c63593536e7557b4814f092824b7fa6fc443d7f4879f726240a34621576ca`** |
| `experiments/fusion-v2/config/evidence-contracts-nuclei.json` | `c198f59930b8612d…` | **`1b4704913e6b82dce3969df221c1c703ed3371fc13d4c7de9f6cee062ee15c51`** |

Re-hashed on the scanner after copy: all three match the workspace bytes above.

**Template self-check (offline, `yaml.safe_load`):** `id: CVE-2019-6340`; path
`{{BaseURL}}/node/1?_format=hal_json`; body **588 bytes, sha256
`12a5090843d3ed54f0a871be35c61ccccab287ed1aa6a7529f6c19a1a0aa8d5e` — byte-identical to the stock
`CVE-2019-6340.yaml` (`6a345d9f…`) body**; matcher `uid=` + `gid=` + `groups=` (and) + status 200;
the only delta vs stock is `Content-Type: application/hal+json` + `Accept: application/hal+json`.

## 3. Case pre-state (ground truth, read-only DB/file reads)

From `lab/pre/*.txt` (`pre-state.sh`). Drupal 8 version proxy = `key_value.system.schema`
(`8501` = 8.6.9 line, `8601` = 8.6.10 line); `CHANGELOG.txt` is absent from these docroots, so the
schema value + the `rest`/`jsonapi` module set are the state evidence used.

| token | case | core | enabled REST-related modules | `rest.resource.entity.node` | nodes | `node__field_link` | anon can create/edit content |
|---|---|---|---|---|---|---|---|
| `dnw` | `CVE-2019-6340__rest_off_jsonapi_on_869` | 8.6.9 (`8501`) | `jsonapi`, `serialization`, `hal`, `basic_auth` — **no `rest`** | absent | 1,2 | table exists; only node 2 has a link row | **no** |
| `7fq` | `CVE-2019-6340__rest_on_869` | 8.6.9 (`8501`) | `rest`, `serialization`, `hal`, `basic_auth` | present, `status:true`, methods `GET,POST,PATCH,DELETE`, formats `[hal_json]`, auth `[basic_auth]` | 1,2 | table exists; only node 2 has a link row | **no** |
| `gc9` | `CVE-2019-6340__both_off_869` | 8.6.9 (`8501`) | **`rest` + `hal` + `basic_auth` present (expected both OFF)** | **present, `status:true`** | 1,2 | table exists; only node 2 has a link row | **no** |
| `9j6` | `CVE-2019-6340__rest_on_8610_fixed` | 8.6.10 (`8601`) | `rest`, `serialization`, `hal`, `basic_auth` | present, `status:true` | 1 only | table exists; no rows | **no** |

Three pre-state facts that matter for the D-109 expectation:

1. **`field_link` (type `link`) exists on `article` in all four clones** (D-015 fixture): table
   `node__field_link` plus both config entities `field.storage.node.field_link` and
   `field.field.node.article.field_link`, type `link`, in every clone (`lab/fixture.txt`); node 1
   exists in all four. **The fixture half of D-015 holds — the blocker is not a missing field.**
2. **`gc9` is not in the `both_off` state**: `rest` is enabled and the node REST resource is
   configured, exactly like `7fq`. It is a valid `Not Applicable` case only because of its GT
   label (both-off), not because of its current deployment. This is a state deviation that has to
   be repaired before `gc9` can be used as the both-off negative control (it was not repaired here:
   the run is read-only/measurement).
3. **The anonymous role has no content creation/edit permission** (`user.role.anonymous`
   permissions: access comments, access content, site-wide contact, search content,
   restricted_html) — consistent with D-015's *authenticated* access model for this case.

## 4. Raw nuclei run

Command actually executed per case (`scanner/scans/<token>/cmd.txt`), one template per invocation,
no `-fr` (no redirect follow), no interactsh/httpx:

```
/home/walkzz/nuclei-pinned/nuclei -u http://case-<token>.lab.test:18080 \
  -t /home/walkzz/armu/experiments/methods/nuclei/templates/derived/CVE-2019-6340-hal.yaml \
  -jsonl -o …/nuclei.jsonl -nc -duc -ni -nh -timeout 10 -retries 1 -rl 5 -stats=false -sresp -srd …/rr
```

`run_utc 2026-11-24T15:38:36Z → 15:38:39Z`; every case `rc=0`, `1` HTTP connection, `nuclei.jsonl`
0 bytes, `0` matches (`scanner/run-meta.txt`, `scanner/scans/*/nuclei.log`).

| token | GT | match? | HTTP status | `uid=` present? | body (verbatim) | file written? |
|---|---|---|---|---|---|---|
| `dnw` | Applicable | **no** | **406** | **no** | `{"message":"Not acceptable format: hal_json"}` | no |
| `7fq` | Applicable | **no** | **406** | **no** | `{"message":"Not acceptable format: hal_json"}` | no |
| `gc9` | Not Applicable | no (expected) | **406** | no | `{"message":"Not acceptable format: hal_json"}` | no |
| `9j6` | Not Applicable | no (expected) | **406** | no | `{"message":"Not acceptable format: hal_json"}` | no |

The raw dumps (`scanner/scans/<token>/rr/http/…`) contain the request **with both D-109 headers**
(`Accept: application/hal+json`, `Content-Type: application/hal+json`, `Content-Length: 588`) and the
406 response, so the failure is downstream of the header fix. The 5xx-after-gadget escape hatch did
not apply: the request never reached a controller.

## 5. Root cause — measured, not inferred

**Router ground truth** (`lab/route-state.txt`, `lab/route-compare.txt`; serialized `router.route`
rows):

| clone | REST routes registered | `POST` route path |
|---|---|---|
| `dnw` | none (REST off) | — |
| `7fq` | `rest.entity.node.{GET,GET.hal_json,PATCH,DELETE,POST}` | **`/node`** |
| `gc9` | same as `7fq` (state deviation, §3) | **`/node`** |
| `9j6` | same set, plus `_entity_access` / `_entity_create_any_access` | **`/node`** |

The `rest.entity.node.POST` route is `path: /node` with `requirements: {_access: TRUE,
_csrf_request_header_token: TRUE, _format: hal_json, _content_type_format: hal_json}` (8.6.9) /
`{_entity_create_any_access: node, …}` (8.6.10). The `/node/{node}` routes are `GET`, `PATCH`,
`DELETE` only. Drupal's `RequestFormatRouteFilter` therefore throws
`NotAcceptableHttpException("Not acceptable format: hal_json")` for a `POST` to `/node/1` — with or
without a `Content-Type`.

Confirmed at runtime with three **benign** probes (empty `{}` body, no gadget, no credentials,
`scanner/probes/`):

| probe | result |
|---|---|
| A `POST /node/1?_format=hal_json` (+ hal+json headers, `{}`) | **406** `Not acceptable format: hal_json` |
| B `POST /node/1?_format=json` (+ json headers, `{}`) | **406** `Not acceptable format: json` → no POST route on `/node/{node}` at **any** format |
| C `POST /node?_format=hal_json` (+ hal+json headers, `{}`) | **422** `The type link relation must be specified.` → the collection route **exists and is processed**, i.e. the HAL deserializer runs; the missing piece is the body's `_links.type` |

Three further blockers sit behind the routing one, all outside what D-109 changed:

1. **Access model.** The case is authenticated (D-015); the anonymous role has no create/edit
   permission, and the resource's only authentication provider is `basic_auth`
   (`_csrf_request_header_token: TRUE` also demands an `X-CSRF-Token` the template does not send).
   The stock/derived template sends no credentials — correct under D-050/D-109 (no credential
   injection into stock templates), but it means this request can never return `uid=` on these
   deployments.
2. **Wrong path.** The template posts to `/node/1` (single entity = update) where only
   `GET/PATCH/DELETE` are registered; the GT reproduction (`experiments/pilot-3cve/scripts/repro/41-ca-B.sh`)
   posts to **`/node?_format=hal_json`** (collection = create).
3. **Wrong type link.** The template body's `_links.type.href` is the stock hard-coded foreign
   `http://192.168.1.25/drupal-8.6.9/rest/type/shortcut/default` (entity type `shortcut`, bundle
   `default`); the GT payload used `http://127.0.0.1:<port>/rest/type/node/article`. Probe C shows
   this element is consumed by the deserializer, so the stock value is a further mismatch for
   `entity.node`/`article`.

## 6. D-109 verdict

* **+2 TP (`dnw`, `7fq`) is NOT confirmed. BLOCKED.** No case returns 200, no `uid=`/`gid=`/
  `groups=` appears anywhere, `nuclei.jsonl` is empty for all four.
* The specific D-109 diagnosis ("fails only because the POST lacks
  `Content-Type: application/hal+json`") is **falsified**: adding the header pair changes nothing
  (406 before and after); the 406 is a route/method rejection (`POST` is not registered on
  `/node/{node}`), not a Content-Type negotiation failure.
* `gc9`/`9j6` also no-match, so the template introduces no false positive — but their silence is
  routing-driven, i.e. **not** the "affected match / fixed no-match" discrimination a control pair
  needs.
* **G7 consequence:** `probe_additions.CVE-2019-6340.nuclei_2019_6340.validation_status` must stay
  **`pending`** (contract sha `1b470491…` unchanged by this run); it cannot be promoted on this
  evidence (D-092/D-104 convention: promotion needs a real affected-match / fixed-no-match pair).
* `dnw` is additionally unreachable *by construction* for this template: with REST off there is no
  `?_format=hal_json` route at all (JSON:API's own path is `POST /jsonapi/node/article` with
  `Content-Type: application/vnd.api+json` — a different request shape D-109 did not author).

**What a working D-109 revision would need** (for the researcher, not done here): a derived request
that (a) targets the route that exists — `POST /node?_format=hal_json` (collection) or the
JSON:API path for the REST-off state, (b) carries `_links.type.href =
…/rest/type/node/article`, and (c) respects the case access model (D-015 authenticated + CSRF
token), or a decision to stop using an impact template for 6340 and keep its verdict Unknown.
Any of these is a **new/amended decision** (D-109 is ACCEPTED as written and its expected effect is
contradicted by this measurement), not a lab workaround.

## 7. State-change check — nothing written, no restore needed

`pre` (`15:24:43Z`) vs `post` (`15:47:27Z`) dumps (`lab/pre`, `lab/post`, `pre-state.sh` beside the
post copy): **identical after timestamp normalisation** for all four clones —
`core.extension`, `rest.resource.entity.node`, `rest.settings`, the full `node_field_data` set
(`nid,type,title,changed`), `node_revision` counts (node 1 = 1 revision on all four),
`node__field_link` rows (only node 2's `http://example.com/benign`), and the `node__*` table list.
`dnw`/`7fq`/`gc9` keep 2 nodes, `9j6` keeps 1. No `node`/`node_revision`/field row was created or
updated by the POSTs (they were refused at route-format selection; probe C returned 422 before any
entity save). Listener set unchanged; all publish bindings remain `127.0.0.1`.

## 8. Artifacts

```
verify-6340-derived-impact-2026-11-24/
├── pre-state.sh, probe-state.sh, roles.sh, route-state.sh, route-compare.sh,
│   run-raw-nuclei.sh, format-probes.sh, fixture.sh   # exact scripts used (re-runnable)
├── scanner/run-meta.txt                     # nuclei binary + template hash, tunnel listener, UTC window
├── scanner/scans/<token>/{cmd.txt,case-meta.txt,rc.txt,nuclei.log,nuclei.jsonl,rrdump}
├── scanner/probes/{meta.txt,results.txt,A-*,B-*,C-*.body}
└── lab/{pre,post}/{cluster,dnw,7fq,gc9,9j6}.txt
    lab/{route-state,route-compare,roles,fixture,publish-bindings}.txt
```

`SHA256SUMS` in this directory covers every artifact above (generated after the run; the record file
itself is covered by `../VERIFY-6340-derived-impact-2026-11-24.SHA256SUMS`).

Guard checks after the run: `n63-final-d095b-2026-11-17`, `n63-final-d098-2026-11-19`,
`n63-final-d099-2026-11-22` → `sha256sum -c --quiet SHA256SUMS` `rc=0` for all three (untouched);
no benchmark run; no manifest build; no commit; no credentials added to any template or request.
