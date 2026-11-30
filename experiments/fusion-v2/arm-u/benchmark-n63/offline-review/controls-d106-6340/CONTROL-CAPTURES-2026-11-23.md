# D-106 — trusted-control captures for CVE-2019-6340 (`p_jsonapi_route_on`)

> Date: 2026-11-23 (workspace local) · Lab agent · captures taken on the lab VM
> `labtest@192.168.153.141` at **2026-11-23T04:58:03Z–04:58:08Z** (VM UTC clock).
> Scope: the missing `config/validation-controls/` input for the D-106 generation branch.
> **Nothing was promoted, amended, admitted, dispatched or benchmarked in this run.** No
> mapping/surface edit, no registry entry, no scoring, no commit. This directory is the
> evidence input for the engineer/researcher step that decides how the control is registered.
>
> Conditions: loopback only, **GET only**, no auth except one clearly-labelled supplementary
> capture, no CGI, no payload, read-only HTTP. The single state change allowed by the task —
> the `jsonapi` module toggle on a non-scored dev clone — was applied and **reverted**.

## 0. Result

| # | Request shape | Pair captured | Positive token evidence | Verdict |
|---|---|---|---|---|
| 1 | `GET /jsonapi/node/article` (`Accept: application/vnd.api+json`) — **the frozen mapping probe `probe_jsonapi_route`** | 200 vs 404, same clone, module on/off | 200: JSON `data`+`links`+`jsonapi`, `n_data=2`; 404: Drupal "Page not found", no JSON | **COLLECTED — DISCRIMINATING ✅** |
| 2 | `GET /jsonapi` (`Accept: application/vnd.api+json`) — **the D-106 surface path**, unauthenticated | 406 vs 404, same clone | 406: JSON:API **error** document (`errors[0].detail = "Not acceptable format: api_json"`), **no `data`** | **COLLECTED — but NOT a positive**: status-discriminating (406≠404), yet the "200 + `data`/`links`" the surface claims is not reachable unauthenticated on this deployment |
| 3 | `GET /jsonapi` with the lab pilot basic-auth account (supplementary) | 200 vs 404 | 200: JSON `data` (empty list) + `links` object — the surface's response shape, **with credentials** | COLLECTED as supplementary (access-model change, see §2) |

**Bottom line for D-106:** a discriminating trusted-control pair **now exists** for the
JSON:API-entry-point condition, but on the **`/jsonapi/node/article`** request (which is
exactly what the frozen mapping's `probe_jsonapi_route` already specifies), **not** on a bare
unauthenticated `GET /jsonapi`. The deployed 8.6.9 + contrib `jsonapi` 8.x-1.24 answers a bare
`/jsonapi` with **406** for an unauthenticated client regardless of `Accept`, and only returns
`200 + data/links` when authenticated. If the D-106 drafter emits `GET /jsonapi` unauth, the
positive control will **not** match the surface's `response_signal` (see §7 flag F1).

## 1. Dev clone (non-scored) — what was built and why

The scored N=63 cohort cases for 6340 are `dnw` (`rest_off_jsonapi_on_869`), `7fq`
(`rest_on_869`), `gc9` (`both_off_869`) and `9j6` (`rest_on_8610_fixed`). They were **not**
used, not contacted, and are byte-identical before/after (§5). A separate development clone
was built, copying the D-105 pattern.

| item | value |
|---|---|
| container | `d106-drupal869-dev` — loopback `127.0.0.1:19120 -> 80`, network `pilot-net` |
| docroot | `/home/labtest/d106-lab/drupal869-dev/html` — copy of the **non-scored pilot** source `/home/labtest/pilot-lab/drupal/vuln/html` |
| docroot identity | `core/` tree hash `fb6b4af65586f31dca997ea6bd09f7af32c6206af8da2943912225e7a92a4acd` and `modules/jsonapi/` tree hash `1a0b93636a93de70a884914fcc6a288eea3a3a7d389b91a65fc64679cef3e422` are **identical** to the source's at the end of the run (the source was only read from); only mutable cache/config paths under `sites/default/files` differ |
| core version | `const VERSION = '8.6.9'` (`core/lib/Drupal.php`) |
| JSON:API | contributed `drupal/jsonapi` **8.x-1.24** at `modules/jsonapi` (`version: '8.x-1.24'`, `core: '8.x'`) — matches D-014 (JSON:API is core only from 8.7) |
| base image | `drupal@sha256:d6073e2f6c662a9406cbe0b00215276ca206ded5e170268a29faa104bf2b97f0` (= `drupal:8.6.9-apache`, `DRUPAL_VERSION=8.6.9`, `PHP_VERSION=7.2.15`) |
| database | `d106_d869` on `pilot-db` (MariaDB 10.11) — `mariadb-dump --single-transaction --routines --triggers drupal_vuln` imported, 70 tables; `settings.php` differs from the source **only** in `'database' => 'd106_d869'` |
| site | title `Pilot Drupal 8.6.9`; 2 `article` nodes exist (the collection's `n_data=2`); lab pilot account `admin` (same hash as the pilot) |
| non-scored | yes — never an `armu-*` case, and no request was sent to `armu-dnw/7fq/gc9/9j6` |

Note on the control-preflight rule: `pilot-drupal-vuln` (the source) is also non-scored, but it
was used read-only and never as the capture target; the clone has its own docroot copy and DB,
so toggling the module cannot leak into the pilot state.

## 2. Why the mapping probe and the surface path differ (measured, not inferred)

`modules/jsonapi/src/StackMiddleware/FormatSetter.php` sets the `api_json` request format only
when the route is flagged **or** when *both* hold:
`strpos($request->getPathInfo(), "{base_path}/") !== FALSE` **and** an `Accept` type starts with
`application/vnd.api+json`.

* `/jsonapi` contains no `{base_path}/` prefix → format stays `html` → the entry-point route's
  format requirement fails → **406** `Not acceptable format: api_json`. This held for
  `Accept: application/vnd.api+json`, `Accept: */*` and **no** `Accept` header (all 406, 193 B).
* `/jsonapi?_format=api_json` and `/jsonapi/` satisfy the format requirement, and then the
  request is **401** unauthenticated (`No authentication credentials provided`) and **200**
  with the lab basic-auth account.
* `/jsonapi/node/article` satisfies the heuristic (base path + `/`), its resource route answers
  anonymously → **200 + `data`/`jsonapi`/`links`**.

Full matrix: `captures/CVE-2019-6340/variant-matrix.tsv` (10 rows, all read-only GETs). The
exact access-check chain behind 401-vs-200 was **not** traced further; only the observed
statuses are claimed.

## 3. Toggle method (the only state change) and its ledger

`drush` is not in the drupal image, and the site's docroot carries compiled container caches
from the pilot (`drush 9` failed with `Class '\Drush\Drupal\Commands\core\JsonapiCommands' not
found`). The working method — recorded verbatim — is **Drush 8.1.16 in a throw-away container**:

```
docker run --rm --network pilot-net -v <clone>:/var/www/html drush/drush:8 \
  --root=/var/www/html pm-enable   jsonapi -y      # state ON
docker run --rm --network pilot-net -v <clone>:/var/www/html drush/drush:8 \
  --root=/var/www/html pm-uninstall jsonapi -y     # state OFF / revert
```

Ledger (`provenance/module-toggle.txt`, all four rounds kept):

| step | `pm-info jsonapi` | `core.extension` row sha256 |
|---|---|---|
| before (source state) | `not installed` | `de34ee2790717615447cbc77968253cad1a5dc5af760a6b194606b2bc79e7f61` |
| after enable | `enabled` 8.x-1.24 | `f5e61eae5ae550c35720ae1a125c5b78ca53756baef2a4c5f5dff73683b11a4b` |
| after uninstall (revert) | `not installed` | `de34ee2790717615447cbc77968253cad1a5dc5af760a6b194606b2bc79e7f61` |

The identical `core.extension` hash before/after is the revert proof; `jsonapi` is absent from
the reverted blob (0 occurrences). No other module, config object or content was touched.

## 4. Captures

Every capture directory holds `request.txt` (exact request + reproducing command),
`response.head`, `response.body` (**complete**), `curl-trace.txt` (wire trace), `token-check.txt`,
`json-structure.txt`, `meta.json`, `verification.txt`, and `SHA256SUMS`.

### 4.1 The control pair (#1, recommended input)

Both: `Accept: application/vnd.api+json`, no auth, 0 redirects, `body_complete=true`.

| side | path (relative to this dir) | status | bytes | body sha256 | token evidence |
|---|---|---|---|---|---|
| enabled | `captures/CVE-2019-6340/control-pair/01-enabled-GET-jsonapi-node-article/` | **200** | 4832 | `3f6289f38521cde54200e5c9baa152c729b5f2190a093206161232e8df2a3fa6` | `"data"`×11, `"links"`×14, `top_keys=data,jsonapi,links`, `n_data=2`, `is_error_document=false` |
| disabled | `captures/CVE-2019-6340/control-pair/02-disabled-GET-jsonapi-node-article/` | **404** | 8236 | `9a3b6e0c37d18fc624ba794ed190da3c711427c4035f5bf4122b03f867337306` | `"data"`×0, `"links"`×0, `valid_json=no`, `"Page not found"`×2 |

Header/response hashes: enabled `response.head` `534a793afb5a1051e1446ebd23aadb31d382909277a5691c50b1d4e042836d16`;
disabled `response.head` `e162b90c3da27de17f94c1a40172b8ba1a0295572ad43668583958c0a404a150`.
The enabled response carries `Content-Type: application/vnd.api+json` and
`X-Generator: Drupal 8`; the disabled one is the ordinary Drupal 404 HTML page
(`Transfer-Encoding: chunked`, no JSON).

This pair is **discriminating**: same URL, same headers, same clone, only the module state
differs, and the token (`data`/`links` JSON) is present on one side and absent on the other.

### 4.2 The surface path as declared (#2, unauth `/jsonapi`)

| side | path | status | bytes | body sha256 | content |
|---|---|---|---|---|---|
| enabled | `captures/CVE-2019-6340/entry-point-as-declared/01-enabled-GET-jsonapi-unauth/` | **406** | 193 | `420a0d3490e03acf2034ad1bd8a6df40daebb1655c0532189f3ffc585dd4814e` | `{"errors":[{"title":"Not Acceptable","status":406,"detail":"Not acceptable format: api_json",…}]}` — `top_keys=errors`, no `data` |
| disabled | `captures/CVE-2019-6340/entry-point-as-declared/02-disabled-GET-jsonapi-unauth/` | **404** | 8236 | `9a3b6e0c37d18fc624ba794ed190da3c711427c4035f5bf4122b03f867337306` | Drupal 404 page, `"Page not found"`×2 |

Same `Accept`, no auth, 0 redirects. This is a status difference (406 vs 404) but the enabled
side is a **JSON:API error envelope**, not the surface's `response_signal`.

### 4.3 Supplementary: entry point with the lab pilot basic-auth account

| side | path | status | bytes | body sha256 |
|---|---|---|---|---|
| enabled | `captures/CVE-2019-6340/supplementary/entry-point-authenticated/01-enabled-GET-jsonapi-basic-auth/` | **200** (`Content-Type: application/json`) | 3359 | `c98bef858de6210640e6bf1259a7a206f7a7bcb91f39086a14ffb5ae2e358839` (`data` + `links`, `n_data=0`) |
| disabled | `captures/CVE-2019-6340/supplementary/entry-point-authenticated/02-disabled-GET-jsonapi-basic-auth/` | **404** | 17856 | `9d6bd2e02b25d30f7333598238486d04addec4abda368055fced2e3813982598` |

The larger disabled body is the same Drupal 404 page plus authenticated-user toolbar markup
(`"Page not found"`×2, `toolbar`×108, no JSON), not a different response class.

`request.txt`/`curl-trace.txt` for these two contain an `Authorization: Basic …` header for the
**lab-only pilot account** (`admin`, the same account/hash as `pilot-lab`, whose credential is
already recorded in the workspace at `experiments/pilot-lab/scripts/repro/41-ca-B.sh`). They are
supplementary and must **not** be used as an unauthenticated control.

Earlier rounds (Accept `application/json`, then a first canonical-Accept pass) are kept
unmodified under `captures/CVE-2019-6340/supplementary/previous-rounds/` — they reproduce the
same 200/406/404 values and show the 406 is not an `Accept` artefact.

## 5. Revert, isolation and integrity

* **Module reverted** to the source state (`not installed`; `core.extension` sha256 back to
  `de34ee27…`), clone **stopped** (`Exited (0)`), `127.0.0.1:19120` **closed**
  (`provenance/restore-and-integrity.txt`).
* **Scored N=63 cohort untouched**: all 70 `armu-*` containers (63 cases + shared db/ingress/
  imap + the 24917 pilot stack) hashed by name+image+`StartedAt`+restarts →
  `792641fe58ac6e2694198d9c7bd04551c93dd0ff7c9c096021260b865fdbcc6e` **identical** before and
  after. `armu-dnw/7fq/gc9/9j6` still running, `restarts=0`, same start times, no request sent.
* **Source instances unchanged**: `pilot-drupal-vuln`/`pilot-drupal-fixed` same start time,
  `restarts=0`; source `core/` hash and `sites/default/settings.php` hash unchanged
  (`c68e8110a42f31856959b652e70fc50a21facfffb27eacc2bd4789af38fc818e`), source DB line still
  `'database' => 'drupal_vuln'`.
* **Loopback only**: `preflight/ss-listeners-before.txt`, `provenance/listeners-during.txt`
  (dev listener `127.0.0.1:19120`; no container publishes off loopback), and the closed port
  after the run. The only non-loopback listener on the VM is its own sshd `0.0.0.0:22`
  (pre-existing host service, not a lab container).
* **Dev-only resources kept** for replay: stopped container `d106-drupal869-dev`, DB
  `d106_d869`, docroot under `~/d106-lab/`. No shared network/image/source container was
  created, modified or removed.

## 6. What the engineer can use for the registry (not done here)

If the D-106 draft's effective request is the frozen mapping probe
(`GET /jsonapi/node/article`, `Accept: application/vnd.api+json`, no auth), the pair is ready:

* claim kind `state`; controls `positive` / `negative`
* `positive` → `captures/CVE-2019-6340/control-pair/01-enabled-GET-jsonapi-node-article/`,
  sha256 `3f6289f38521cde54200e5c9baa152c729b5f2190a093206161232e8df2a3fa6`
* `negative` → `captures/CVE-2019-6340/control-pair/02-disabled-GET-jsonapi-node-article/`,
  sha256 `9a3b6e0c37d18fc624ba794ed190da3c711427c4035f5bf4122b03f867337306`
* request (both): `GET`, path `/jsonapi/node/article`, query `""`, headers
  `["Accept: application/vnd.api+json"]`, body `null`
* provenance: `d106-drupal869-dev` (non-scored clone of the pilot 8.6.9 source), module state
  established by drush 8.1.16 `pm-enable`/`pm-uninstall jsonapi`; expected values established
  without the candidate (module list is ground truth).
* completeness: status line, headers, complete body, not truncated (Content-Length 4832 on the
  positive; chunked/complete on the 404 — `meta.json` `body_complete=true`, basis recorded).

**What this pair does *not* change by itself (F5):** the frozen mapping's `probe_jsonapi_route`
puts `HTTP 404` under `ambiguity_when`, not under `false_when`. Promoting the probe
`pending → verified` removes the G7 gate, but the observed negative (404) would still be
interpreted as **Unknown**, so `p_jsonapi_route_on` would not become `False` on the "off"
state (the `gc9` both-off case would stay Unknown rather than Not Applicable). Turning the
captured 404 into a `False` needs an `interpret` amendment (the pair is exactly the evidence
that makes such an amendment safe: same request, same clone, 200 when the module is on, 404
when it is off). That is a separate decision, not something this capture performs.

`config/validation-controls/` was **not** written: that is the promotion/registration step, and
the registry's request-equality rule requires the *actual* candidate request. Consumers must
check the candidate draft's request against the pair above before pinning it.

## 7. Flags for the researcher (facts, not decisions)

1. **F1 — surface vs deployment mismatch.** `config/observation-surfaces/CVE-2019-6340.json`
   declares `drupal8_jsonapi_entry_point` as `path: /jsonapi`, `access_model: unauth`,
   `response_signal: "HTTP 200 JSON:API document with a 'data' array and a 'links' object …"`.
   Measured on 8.6.9 + `jsonapi` 8.x-1.24: unauth `GET /jsonapi` is **406** (any `Accept`), and
   200 + `data`/`links` requires authentication. The signal **is** reachable unauth at
   `/jsonapi/node/article`. Either the surface path/response or the access model needs a
   recorded correction before a `GET /jsonapi` draft can be positively controlled.
2. **F2 — the draft's request decides everything.** The D-106 trigger's surface path is
   `/jsonapi`; the frozen mapping probe is `/jsonapi/node/article`. A draft that writes
   `GET /jsonapi` unauth cannot be validated by pair #1 (request mismatch) and cannot be
   validated by pair #2 either (406 is not the declared positive). The best outcome from this
   run is admission **only** if the draft's effective request is
   `/jsonapi/node/article`-shaped.
3. **F3 — `Accept` is not the cause of the 406.** `application/vnd.api+json`, `*/*` and no
   `Accept` all return the same 406; adding `?_format=api_json` changes it to 401 (format
   satisfied, credentials missing). The cause is the `FormatSetter` path heuristic (base path +
   `/`), recorded in §2 with the source location.
4. **F4 — environment note, not a control.** This deployment also resolves `p_rest_module_on`
   via `/node/1?_format=hal_json` (pilot record), which was **not** captured here (out of
   scope; the task is the JSON:API condition and the REST vector is still declared-but-dropped
   in the surface).
5. **F5 — probe vs interpret.** The frozen `probe_jsonapi_route` classifies `HTTP 404` as
   `ambiguity_when` (Unknown), while `config/observation-surfaces/CVE-2019-6340.json` calls 404
   the "routes not enabled" signal. The pair proves the *probe* discriminates; it does not by
   itself make the negative a `False` (see §6). Promotion and an `interpret` amendment are two
   separate recorded actions.

## 8. Reproduce

VM scripts (kept under `scripts/`, run on `labtest@192.168.153.141`; the container is stopped
now, so `setup-drupal869-dev.sh` starts it again):

```
scripts/setup-drupal869-dev.sh     # build/start the non-scored 8.6.9 clone + DB (port 19120)
scripts/d106-preflight.sh          # listener/cohort snapshot before
scripts/d106-capture-final.sh      # enable -> capture A -> uninstall -> capture B (+ variant matrix)
scripts/d106-verify.sh             # offline verification of the stored bytes + INDEX
scripts/d106-provenance.sh         # container/image/docroot/DB provenance
scripts/d106-restore.sh            # confirm revert, stop clone, cohort integrity check
```

(`d106-capture.sh`, `d106-capture-v2.sh`, `d106-probe-variants.sh`, `d106-probe-auth.sh` are the
earlier-round scripts, kept so the `supplementary/previous-rounds/` evidence is reproducible.)

Package provenance: the workspace copy was extracted from `/tmp/d106-artifacts.tgz` on the
workstation, sha256 `142e64878e95dc5bc120b9ace57b2f82f3eb8131d55edb1086b26d7519575302`
(before extraction; 128 capture files + preflight/provenance/scripts). Per-file hashes are in
`SHA256SUMS` here and in each capture directory.
