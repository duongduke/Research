# GĐ4 — TARGETED RE-MEASURE TRÊN d103 — 2026-11-26

**Scope:** targeted re-measure of **5 already-benchmarked cases** to verify the two new
delivery paths (7602 D-113, 6340 JSON:API D-114) under the frozen **d103** revision.
**Not** a benchmark: no N=63 run, no re-score of the other cases, **no commit**, no
d095b/d098/d099/d100/d101/d102/d103 output written. d100 (`11 TP / 29`, recall `.3793`) stays
the reported unauth anchor; this record is the verification input for P5b.

- Manifest: **d103** `d030875a769bc151b51708615a2fbdfa8a513f39a8ecf1fcafe4bb130cadf763`
  (`rev-d103-2026-11-26`); verified on the scanner after sync.
- Pins used: mapping **`a6b75495…`**, catalog **`4fbfc8bc…`**, nucleus overlay **`70d157b7…`**
  (18 checks), derived JSON:API template **`7d758af7…`**, HAL template `520cca13…`,
  excerpt budgets **`9418c763…`**, live contract v7 `82f7f7e7…`, auth layer `94f134ed…`.
- Scanner `walkzz@192.168.153.136`, lab `labtest@192.168.153.141`; loopback only; one SSH
  local forward `127.0.0.1:18080 → lab 127.0.0.1:80` (closed at the end).
- Run window: **2026-11-26T10:07–10:12Z**. Artifact root:
  `experiments/fusion-v2/arm-u/benchmark-n63/targeted-d103-2026-11-26/`.

---

## 0. Headline

| token | case | GT | d100 (before) | **d103 (after)** | changed |
|---|---|---|---|---|---|
| `zm4` | CVE-2018-7602__vuln | Applicable | Unknown | **Applicable** | **+1 TP** |
| `8wr` | CVE-2018-7602__fixed | Not Applicable | Unknown | **Not Applicable** | **+1 TN** |
| `dnw` | CVE-2019-6340__rest_off_jsonapi_on_869 | Applicable | Unknown | **Applicable** | **+1 TP** |
| `7fq` | CVE-2019-6340__rest_on_869 | Applicable | Unknown | **Applicable** | re-confirm (d102 promote) |
| `qv8` | CVE-2021-29447__vuln | Applicable | Unknown | **Applicable** | re-confirm (P4) |

**5/5 verdicts correct**, 5/5 `restore_ok=true`, 0 errors/partials.
Relative to d100 this is **+4 TP and +1 TN on this case set**; the two *new* d103-specific
gains are **`zm4` (+1 TP)** and **`dnw` (+1 TP)** plus **`8wr` (+1 TN)**; `7fq`/`qv8` were
already enabled by d102/P4 and are re-confirmed unchanged. If the same cells hold in the full
cohort, that supports the §245 projection **15 TP / 29 = `.5172`** (vs `.3793`) — this run does
**not** itself recompute the full benchmark.

---

## 1. Sync d103 → scanner (manifest-driven, hash-verified)

`build_sync_list.py` extracts every path/sha the d103 manifest pins and **refuses to write the
list if the workspace differs** (workspace verified: 0 missing, 0 mismatch). The list covers
**156 files**: the 71 `code.files`, frozen method inputs, mapping + archives, live contracts,
catalog, overlay, budgets, auth layer, registry/env examples, validation controls, observation
surface, the 19 nuclei templates (incl. `CVE-2019-6340-jsonapi.yaml`), skills, restore tool,
the CVE-2019-6340 public snapshot, and the label-free cases file.

- **Label-free boundary:** the full GT `experiments/methods/data/cases.json` (`504ecf92…`) is
  deliberately **excluded** from the sync. The scanner keeps its label-free `cases.json`
  `d6fc1e13…` (verified after sync); `cases-label-free.json` (`d6fc1e13…`) is also present.
- Pre-sync backup: `/home/walkzz/pre-sync-backup-gd4-d103-2026-11-26/` (126 existing files
  tarred + before-hash table; 30 files were new).
- Sync verify: **156/156 byte-identical** to the manifest. No `HashMismatch`.
- Also copied the official d103 manifest to the scanner and re-hashed it (`d030875a…`).
- Post-sync offline checks: `MAPPING_SHA256 = a6b75495…`; `p_core_version_lt_759` carries
  `is_version_condition: true` + `version_condition_of: p_product_drupal7`; live v7 +
  3 auth bindings; budgets `9418c763…` (7602 session = **16000**); overlay has 18 checks
  including `nuclei_2019_6340_jsonapi`.

Files that changed on the scanner (21): the 10 moved code pins (knowledge, live, nuclei,
conclusion, auth_nuclei, auth_secrets, coordinator, nuclei_catalog, nuclei_runner, policy)
+ `template_draft.py`, `harness.py`, `build_inputs.py`, mapping, catalog, overlay, budgets,
`build_freeze_manifest`, `aggregate_generation_funnel`, `.env.example`. New (30): the JSON:API
template, the D113 mapping archive and older mapping archives, d102/d103 manifests, d095b
runner files, d097 tests. (The frozen method-data `cases.json` was not touched.)

---

## 2. Fresh credentials (lab → scanner store, outside the repo)

Values exist only under `~/gd4-d103-2026-11-26/creds` on the lab and in
`/home/walkzz/.fusion-v2-secrets-gd4-p4` on the scanner (0700/0600, outside the repo).
Nothing is printed; nothing entered the workspace.

| role | target | how | validity |
|---|---|---|---|
| `wp_author` (Cookie + `X-WP-Nonce`) | `qv8` (WP 5.7.0) | lab HTTP login of `author`; nonce from `admin-ajax.php?action=rest-nonce`; probe 200 + `upload_files:true` | cookie 2 d, nonce 12–24 h; minted ~09:58Z, used 10:09Z; logged out after |
| `wp_author` (2nd, not used) | `3mk` (WP 5.0.0) | same, nonce from `post-new.php`; probe 200 + `upload_files:true` | minted and logged out; 8942 is out of this round (D-112 Unknown) |
| `drupal_uid1_cookie` | `zm4` (D7 7.58) | Drupal `user_pass_rehash` one-time-login URL generated **inside the container**, visited once; `/user/1/cancel` 200 + `form_build_id` + `user_cancel_confirm_form` | pass A; session row deleted and `users.login/access` restored afterwards |
| `drupal_uid1_cookie` | `8wr` (D7 7.59) | same; session verified 200 + both form tokens | pushed for pass B (one role = one header-set); 8wr's session probe did not run because B=False |
| `drupal_admin_basic` | `dnw`/`7fq` | existing lab admin; `user.auth` verified uid 1 on both | static; no password change; expired flood rows purged |

`auth_probe_authorizes` resolves all three roles; the only 401/403-free path is used.
No `401` appeared in any assessed case (see §5).

---

## 3. Results and claims

| token | B | P_i | pred | decisive claims (d103) |
|---|---|---|---|---|
| `zm4` | **True** | **[True]** | **Applicable** | `p_product_drupal7=True` (X-Generator), `p_core_version_lt_759=True` (CHANGELOG `Drupal 7.58`), `p_authenticated_session=True` |
| `8wr` | **False** | [Unknown] | **Not Applicable** | `p_product_drupal7=True`, `p_core_version_lt_759=False` (CHANGELOG `Drupal 7.59`) ⇒ B=False; the session probe is not planned |
| `dnw` | Unknown | [U,U] | **Applicable** | `nuclei_2019_6340` (HAL) = Unknown (406); **`nuclei_2019_6340_jsonapi` = True** → `impact_confirmed` basis `confirmed` |
| `7fq` | Unknown | [U,U] | **Applicable** | **`nuclei_2019_6340` (HAL) = True**; `nuclei_2019_6340_jsonapi` = Unknown (404) → `impact_confirmed` |
| `qv8` | True | **[True]** | **Applicable** | `p_author_upload=True` (200 + `upload_files:true`) |

`dnw`/`7fq` remain `B=Unknown` by design: the verdict comes from the confirmed-impact path
(D-072 path b), not from a version range.

### 3.1 Raw evidence

**`zm4` / `observe_changelog_version`** (`raw/zm4/`):
```
GET /CHANGELOG.txt → 200
Drupal 7.58, 2018-03-28
```
excerpt 8 023 chars (default budget), contains the version token.

**`zm4` / `probe_authenticated_session`**: raw request `Cookie: <redacted:D110>`, response
`HTTP/1.1 200`, body contains
`<input … name="form_build_id" …>` and `<input … name="form_id" value="user_cancel_confirm_form">`.
**Excerpt 12 213 chars, `truncated=false`** — the 16 000-char budget (D-113) now keeps both
tokens (measured offsets 11 717 / 11 867); the claim is True.

**`8wr` / `observe_changelog_version`** (`raw/8wr/`):
```
GET /CHANGELOG.txt → 200
Drupal 7.59, 2018-04-25
```
→ boolean condition False → B=False → Not Applicable.

**`dnw` (JSON:API, `raw/dnw/nuclei-attempt-02-exchange.txt`)**:
```
POST /jsonapi/node/article
HTTP/1.1 500 Internal Server Error
… {"errors":[{"title":"Internal Server Error", … "detail":"Invalid values given. Values must be
represented as an associative array.", … Map->setValue(Object(GuzzleHttp\Psr7\FnStream)) … }]}uid=33(www-data) gid=33(www-data) groups=33(www-data)
```
**match** via `nuclei_2019_6340_jsonapi`; the HAL check on the same case returned
`HTTP/1.1 406` (`No route found for the specified format hal_json`) = no-match.
Template used: `7d758af7…` (creds injected at dispatch).

**`7fq` (HAL, `raw/7fq/nuclei-attempt-01-exchange.txt`)**:
```
POST /node?_format=hal_json
HTTP/1.1 500 500 Service unavailable (with message)
The website encountered an unexpected error. Please try again later.uid=33(www-data) gid=33(www-data) groups=33(www-data)
```
**match** via `nuclei_2019_6340`; JSON:API on 7fq returned **404** = no-match. Template `520cca13…`.

**`qv8`**: `Cookie: <redacted:D110>`, `X-WP-Nonce: <redacted:D110>`, `200` +
`"capabilities":{"upload_files":true,…}`.

Both 6340 checks were scheduled per case (`tool_sequence` includes `nuclei_2019_6340` and
`nuclei_2019_6340_jsonapi`), and the catalog alternate resolved to the correct artifact
(`7d758af7…` for JSON:API, `520cca13…` for HAL); the wrong-path check on each case returned
406/404 and never matched.

---

## 4. Leak check (the D-114 safety requirement) — **0 leak**

The JSON:API 500 echoes the whole request, including `Authorization` and `Php-Auth-Pw`.
d103's redaction fix was exercised by this run:

| check | result |
|---|---|
| scanner run dirs: hits for any of the 4 current store values | **0** |
| scanner run dirs: `Php-Auth-Pw:` lines / **unredacted** | 77 / **0** (all `Php-Auth-Pw: <redacted>`) |
| scanner run dirs: `Authorization:` lines / **unredacted Basic** | 98 / **0** |
| base64 `Basic <token>` pattern / `admin`+`lab123` literal | **0 / 0** |
| zm4 D7 cookie value (pass-A store value, no longer current) grep over the run root | **0** |
| ledger `artifact_occurrences_redacted` on the dnw JSON:API finding | **35** |
| `raw_sha256` vs the on-disk scrubbed exchange | equal (`730a3f07…` both sides) |
| workspace artifact: 4 store values / basic pattern / `Php-Auth-Pw` / admin literal | **0 / 0 / 0 / 0** |

The scrubbed rr file contains `Authorization: <redacted>` and `Php-Auth-Pw: <redacted>` while
**preserving the decisive `uid=33(www-data) gid=33(www-data) groups=33(www-data)` line** — the
matcher still fires and the credential does not enter the model-visible excerpt or the artifact.
`raw_sha256` is the hash of the **scrubbed** bytes (verified against the file), as designed.

---

## 5. Restore and safety end-state

| check | result |
|---|---|
| gate/assess/restore/cleanup rc | 0/0/0/0 for 5/5; `restore_ok=true` 5/5 |
| 6340 nodes `rq-gd4-*` | **0** on dnw/7fq; node counts back to 2/2 (`Pilot article`, `rq-benign` fixture) |
| marker `/tmp/rq-c1-poc-marker` | **ABSENT** |
| 6340 RCE | only `system("id")`, one POST per check; `uid=` observed once per matching case (dnw JSON:API, 7fq HAL); no node created |
| D7 `zm4`/`8wr` | `users.login/access` restored to `1791652245/1791652236`; `sessions` back to the original 2-session set (`verify-d7.sh` rc 0 both) |
| WP `qv8`/`3mk` | both logged out (`302`); `session_tokens` rows removed |
| published ports off loopback / CGI / temp `_gd4_*` | 0 / 0 / 0 |
| tunnel | closed (`ss -tln` no 18080) |

**Deviations (recorded, not hidden):**

1. **8wr's session probe did not run** — B=False stops the run after `observe_changelog_version`.
   Its fresh session was provisioned and verified but only used for the auth sanity check; the
   restore still removed it.
2. **Two passes for `drupal_uid1_cookie`** (zm4 then 8wr) because one role = one header-set
   (D-111 ruling 5). The store switch is timestamped in the ledger; the 8wr cookie replaced the
   zm4 cookie in pass B.
3. **Expired flood rows on dnw/7fq were purged** during auth provisioning (they had already
   expired; snapshots kept in `state/*-flood-before.tsv`). This is an auth-throttle table, not
   case state.
4. `3mk` was minted/verified but not measured (8942 is out of this round; D-112 keeps it Unknown).
5. **No 401** occurred. The only non-verdict statuses are the designed no-match responses
   (dnw HAL 406; 7fq JSONAPI 404).

---

## 6. What this establishes

1. **D-113 works end-to-end**: the boolean version condition is scheduled, the CHANGELOG token
   decides it (7.58 True / 7.59 False), `B = identity ∧ condition`, and the larger excerpt keeps
   the session confirm form → **zm4 Applicable** and **8wr Not Applicable**.
2. **D-114 works end-to-end**: the JSON:API alternate is scheduled and dispatched per check, its
   scrubbed 500+`uid=` matches, and `dnw → Applicable`; the HAL check on the same case is a clean
   406 no-match. **7fq** re-confirms the REST path under d103.
3. **The redaction fix holds**: the JSON:API request echo is redacted in the raw artifact,
   excerpt, and provenance; 0 credential-value hits; `raw_sha256 == sha256(scrubbed file)`.
4. **Yield**: +2 TP (`zm4`, `dnw`) +1 TN (`8wr`) on top of the d102-ready set; 7fq/qv8 unchanged.
   If held over the full cohort this is the §245 15/29 `.5172` projection — P5b (full run) is
   the next step and needs its own decision/record.

No promote, no re-freeze, no benchmark, no commit. The d103 manifest, mapping, contracts,
catalog, templates and GT were not modified by this run.

---

## 7. Artifact index

```
targeted-d103-2026-11-26/
├── REPORT.md (this file)
├── build_sync_list.py / sync-list.tsv / sync-paths.txt / sync-d103.sh
├── cases-targeted-d103-label-free.tsv
├── run-d103.sh / push-d103-creds.sh / pull-d103.sh / build_compare.py
├── compare-targeted.json
├── leak-check-d103.sh / leak-check-workspace.sh
├── logs/ (gate/assess/restore logs, 5 assess reports, provenance, tables, PROGRESS.md)
├── phase2-v2/v2-on/{results,runs}/ (pulled metadata)
├── baseline-d100/ (d100 reports for the 5 tokens)
├── raw/ (zm4, 8wr, qv8 live probes; dnw/7fq nuclei exchanges — scrubbed)
├── state/ (node lists before, D7 originals, flood snapshots)
├── lab/ (provisioning + restore helpers)
└── SHA256SUMS
```

The report's own sha256 is listed in the artifact `SHA256SUMS` (`REPORT.md`); that file
covers every file in the tree.
