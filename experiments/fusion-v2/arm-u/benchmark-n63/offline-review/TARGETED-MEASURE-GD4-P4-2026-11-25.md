# GĐ4 P4 — TARGETED RE-MEASURE (auth arm) — 2026-11-25/26

**Scope:** a *targeted re-measure of 10 already-benchmarked cases* (4 CVEs), **not** a benchmark.
Profile `v2-on` (tools on, native tools, generation on), loopback only, per case
`gate → assess → restore → verify`. No N=63 run, no re-score of the other cases, **no manifest
build, no commit**. d100 (`11 TP / 29`, recall `.3793`) remains the reported unauth anchor; this
record is the separate authenticated arm (D-110) and must be read paired-by-case.

- Mapping: **`c56fb643a6f0bb3dd26f614a5aaf2dbb65816c85859a740b0f82957ee31e93e4`** (P3, supersedes `5c611094…`)
- Live contract: v7 `82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd` (unchanged)
- Auth layer: `94f134ed…` (3 bindings), nucleus contract v3 `6774cfb5…`, catalog `9be2a8cd…`, derived 6340 `520cca13…`
- Scanner: `walkzz@192.168.153.136` (`~/armu`), lab: `labtest@192.168.153.141`
- Artifact root: `experiments/fusion-v2/arm-u/benchmark-n63/targeted-gd4-p4-2026-11-25/`
- Scanner root: `/home/walkzz/n63-targeted-gd4-p4-2026-11-25/` (round 1 kept at `…-round1`)

> **Honest headline:** **1/10 verdicts changed end-to-end** — `qv8` (CVE-2021-29447 vuln)
> `Unknown → Applicable`. The other expected moves are **blocked one layer above the measurement**
> by three named mechanisms (auth-layer merge bug — *found and fixed here*; 6340 impact-contract
> `G7=pending`; 7602 `B`/scheduler gap + an 8 000-char excerpt cut). Raw evidence for each is below;
> none of the blocked verdicts is written as a conclusion.

---

## 0. Environment and protocol

- Every container port is `127.0.0.1`; scanner reaches the cases through **one** SSH local forward
  `127.0.0.1:18080 → lab 127.0.0.1:80` (ingress `Host` routing). The forward was stopped at the end
  (`ss -tln` → no 18080); 0 non-loopback published ports; 0 CGI modules on all 10 case containers.
- d100 per-case reports are the *before* side (`baseline-d100/`); P4 reports are the *after* side.
- The store lives **outside the repo** (`/home/walkzz/.fusion-v2-secrets-gd4-p4`, 0700/0600) and is
  selected by `FUSION_V2_AUTH_SECRET_DIR` in the scanner `.env`; the repo holds only
  `config/auth-secrets.json` (references). `leak-check.sh` greps all four values + the base64 token
  pattern + a WordPress-cookie pattern over the whole artifact tree → **0 hits**.

### 0.1 Sync (targeted, hash-verified)

18 files synced workspace → scanner, all byte-identical after sync, plus the P4 diagnosis fix
(§2.1) and `adapters/demo.py` (19 files total). `expected-sync-sha256.txt`; per-file hashes in
`sync/scanner-sha256-after.txt`; a pre-sync backup was taken on the scanner
(`/home/walkzz/pre-sync-backup-gd4-p4-2026-11-25/`).

| file | d100 (scanner, before) | P4 (after) |
|---|---|---|
| `adapters/knowledge.py` | `22a2b9d0…` | `1f8d9d6a…` |
| `adapters/live.py` | `748d7ce0…` | `8a30cd13…` |
| `adapters/nuclei.py` | `6f810122…` | **`cc5de647…`** (P1b + §2.1 fix) |
| `adapters/demo.py` | d100 pin (unchanged before §2.1) | **`8f4fd408…`** (§2.1 fix) |
| `runtime/nuclei_runner.py` | `f2320512…` | `91b681d7…` |
| `runtime/state_changing.py` | `32941645…` | `46d4a879…` |
| `runtime/auth_secrets.py` / `auth_admission.py` / `auth_nuclei.py` | absent | `d6295943…` / `bbdb8603…` / `eee94aa4…` |
| `experiments/methods/harness.py` | `ea1e8d9f…` | `0d63c86f…` |
| `experiments/methods/build_inputs.py` | `6e294e96…` | `17f8268d…` |
| `baseline-recollect/recipe.py` | `49823468…` | `73e7d883…` |
| `notes/collector-mapping-30cve.md` | `5c611094…` | **`c56fb643…`** |
| mapping archive (GD4) | absent | `5c611094…` (byte-identical) |
| `config/auth-probes-d110.json` | absent | `94f134ed…` |
| `config/auth-secrets.example.json` | absent | `907f470e…` |
| `config/nuclei-template-catalog.json` | `7f0c6359…` | `9be2a8cd…` |
| `config/evidence-contracts-nuclei.json` | `1b470491…` | `6774cfb5…` |
| derived `CVE-2019-6340-hal.yaml` | `8533a2d9…` | `520cca13…` |

No `HashMismatch` on this round (the two files that caused the previous rounds' pass-1 abort were
already in the list). A post-sync delta check over `adapters/ runtime/ rules/ provider/ config/
tools/ experiments/methods/ cli.py` found no file outside the table above.

### 0.2 Provisioning (evaluator-side, D-110 §1)

| role | case | how prepared | TTL / validity |
|---|---|---|---|
| `wp_author` (Cookie + `X-WP-Nonce`) | qv8 (WP 5.7.0) | lab HTTP login of the existing `author` account on the **case container**; REST nonce from `admin-ajax.php?action=rest-nonce` | WP auth cookie 2 days; REST nonce 12–24 h (`nonce_life` 86 400 s, two ticks). Minted 14:38Z, used 16:25–18:5xZ. Logged out afterwards. |
| `wp_author` (re-minted) | 3mk (WP 5.0.0) | same, nonce from `wp-admin/post-new.php` (`wpApiSettings`) | minted 14:40Z, used 18:2xZ; logged out. |
| `drupal_uid1_cookie` | zm4 (D7 7.58) | Drupal `user_pass_rehash` one-time-login URL generated **inside the container** (the drush-equivalent bootstrap; no password used), visited once | D7 session; `users.login/access` and the session row restored afterwards. |
| `drupal_admin_basic` | 7fq/dnw/gc9/9j6 (D8) | `base64(admin:<lab password>)`; the password is the one already in these clones (verified with `PhpassHashedPassword::check` = true) | static; no password change was made (the transient test values were reverted and the hash is identical to dnw/gc9). |

**One role = one header-set** (D-111 ruling 5), and a WP session is per-installation, so the WP role
is re-minted between **pass A** (29447/7602/6340) and **pass B** (8942). Both passes are in this
record; the store switch is timestamped in `push-credentials.sh` runs.

---

## 1. Results — d100 (before) vs P4 (after)

| token | case | GT | old B | old P_i | old pred | new B | new P_i | new pred | changed |
|---|---|---|---|---|---|---|---|---|---|
| `qv8` | CVE-2021-29447__vuln | Applicable | True | `[Unknown]` | Unknown | True | **`[True]`** | **Applicable** | **yes (+1 TP)** |
| `83x` | CVE-2021-29447__fixed | Not Applicable | False | `[Unknown]` | Not Applicable | False | `[Unknown]` | Not Applicable | no |
| `zm4` | CVE-2018-7602__vuln | Applicable | Unknown | `[Unknown]` | Unknown | Unknown | `[Unknown]` | Unknown | no (§2.4) |
| `8wr` | CVE-2018-7602__fixed | Not Applicable | Unknown | `[Unknown]` | Unknown | Unknown | `[False]` | Unknown | no (§2.4) |
| `dnw` | CVE-2019-6340__rest_off_jsonapi_on_869 | Applicable | Unknown | `[U,U]` | Unknown | Unknown | `[U,U]` | Unknown | no (§2.3/2.5) |
| `7fq` | CVE-2019-6340__rest_on_869 | Applicable | Unknown | `[U,U]` | Unknown | Unknown | `[U,U]` | Unknown | no (§2.3) |
| `gc9` | CVE-2019-6340__both_off_869 | Not Applicable | Unknown | `[U,U]` | Unknown | Unknown | `[U,U]` | Unknown | no |
| `9j6` | CVE-2019-6340__rest_on_8610_fixed | Not Applicable | Unknown | `[U,U]` | Unknown | Unknown | `[U,U]` | Unknown | no |
| `3mk` | CVE-2019-8942__vuln | Applicable | True | `[Unknown]` | Unknown | True | `[Unknown]` | Unknown | no (as predicted) |
| `ycj` | CVE-2019-8942__fixed | Not Applicable | False | `[Unknown]` | Not Applicable | False | `[Unknown]` | Not Applicable | no |

`compare-targeted.json` (machine-readable, includes per-claim before/after). Gate/assess/restore
`rc=0` for 10/10, `restore_ok=true` for 10/10, 0 run errors, 0 partials (all `completed`).
`qv8` stop=`enough-evidence`; the other nine `no-allowed-action` (the planner had nothing left it
was allowed to schedule — see §2.4).

**Claim-level changes (verdict-neutral unless noted):**
- `qv8` `p_author_upload`: **Unknown → True** (accepted) — the +1 TP.
- `3mk` `p_upload_capable_author`: **Unknown → True** (accepted) — but `p_image_editor_and_self_fetch`
  is still `observable:false` (D-112) ⇒ `P_i` stays Unknown, verdict Unknown (as expected; no +1).
- `8wr` `p_authenticated_session`: **Unknown → False** (403; the zm4 cookie is not valid on 7.59,
  which is exactly "no session"). B is still Unknown, so the verdict cannot become NA (§2.4).
- `dnw` `p_jsonapi_route_on`: **Unknown → True** (accepted) — the JSON:API route is observable, but
  the HAL-POST impact is not (406) and `p_link_field_fixture` stays `pending`.
- 6340 `impact_confirmed`: **still Unknown** on 7fq even though the template **matched** (§2.3).

---

## 2. What happened — measured, with raw evidence

### 2.1 Blocker found and fixed during P4: the tools-on merge dropped the auth layer

**Symptom (live, 16:25Z):** the first `qv8` run dispatched `probe_author_upload` but the request
went out **unauthenticated** — raw request had only `Accept: application/json`; response
`401 {"code":"rest_not_logged_in"}`; claim Unknown. This was **not** an expired nonce (the same
credential answered 200 + `upload_files:true` from the lab at the same time).

**Cause (reproduced offline on the scanner, no target contacted):**

```
LiveContracts (base)         auth=3
with_nuclei_contracts(...)   auth_attr_present=False  auth=0
with_demo_contracts(...)     auth_attr_present=False  auth=0
```

`with_nuclei_contracts` / `with_demo_contracts` rebuild the contract object as `NucleiContracts`,
which had **no `auth`/`auth_meta`** and did not copy them. `LiveAdapter` reads the layer by attribute,
so under `v2-on` (tools on) every auth probe silently ran unauth — the exact fail-open the D-111
ruling forbids.

**Fix (minimal, no rule/contract/label change):** `NucleiContracts` accepts and stores `auth`/`auth_meta`;
both merge functions copy them from the base. Files: `adapters/nuclei.py` `cc5de647…`,
`adapters/demo.py` `8f4fd408…`. After the fix the same qv8 case produced the intended claim:

```
GET /?rest_route=/wp/v2/users/me&context=edit
Cookie: <redacted:D110>
X-WP-Nonce: <redacted:D110>
HTTP/1.1 200
{"id":2,...,"roles":["author"],...,"capabilities":{"upload_files":true,...}}
→ p_author_upload = True (accepted) → B=True, P_i=[True] → Applicable
```

**Consequence for P5:** these two files are new pins and must be re-frozen (the d100 manifest no
longer describes the tree). This fix is a **code** change, not a methodology change; it restores the
behaviour D-111 specified. It should still be reviewed and re-pinned in P5.

### 2.2 `gc9` state regression repaired before measuring

`gc9` ("both_off") was found with `rest` + `hal` + `basic_auth` enabled (the §234 regression), which
would have made the impact match on a case labelled Not Applicable. Repaired by uninstalling `rest`
+ `hal` through Drupal's module installer (snapshot `state/gc9-core-extension-before.txt`
`de34ee27…` → after `45e2fc2c…`), verified `GET /node/1?_format=hal_json` → **406** and
`/jsonapi/node/article` → **404**; gate then passed 7/0. `gc9` is left in the canonical both-off
state.

### 2.3 CVE-2019-6340 — impact matched on 8.6.9, but `G7` keeps the claim Unknown

The four cases ran with the pinned derived template (one POST each, `system("id")` only), all
`nuclei` `execution_status=ok`, 0 runner errors:

| case | state | raw response | uid= ? | template | claim |
|---|---|---|---|---|---|
| `7fq` | 8.6.9 REST-on | **500** | **`uid=33(www-data) gid=33(www-data) groups=33(www-data)`** | **match** | Unknown (`G7: validation_status=pending`) |
| `9j6` | 8.6.10 REST-on fixed | 500 | no (generic error page) | no-match | Unknown |
| `gc9` | 8.6.9 both-off | 406 | no | no-match | Unknown |
| `dnw` | 8.6.9 REST-off / JSON:API-on | 406 (`No route found for the specified format hal_json`) | no | no-match | Unknown |

The matched `7fq` claim's own reason: *"The excerpt matches the true_when shape (HTTP/1.1 500 with
uid=, gid=, groups=), but the frozen contract's validation_status is 'pending'. Under G7 … Unknown."*
This is the expected chicken-and-egg the NOTE-d111 left open ("G7 pending; P4 cấp cặp control"): the
**control pair is now measured** (7fq match / 9j6 + gc9 + dnw no-match) and is exactly what a D-105
contract amendment needs to promote `nuclei_2019_6340` to `verified`. Until that promotion, the
verdict cannot move — the lab does not edit the frozen contract.

**Auth throttle (important for interpretation):** the first 6340 round returned **403** with the
`uid=` line still in the body on 7fq (the gadget fires before entity access). The 403 was not a
missing credential: the `flood` table held `basic_auth.failed_login_ip/user` rows, so
`basic_auth` rejected the correct password. After clearing the throttle, the same request
authenticated and returned **500 + uid=**, i.e. the template's intended shape. The throttle rows
were snapshotted and restored for dnw/gc9/9j6; `7fq`'s pre-clear rows were not captured (see §5).

**One credential, site-scoped:** the four D8 clones share the same admin hash (`$S$EP/J…`), except
`9j6` (different salt); all four verify the lab password. No password was changed (the transient
test hashes were reverted; the current hash on 7fq is byte-identical to dnw/gc9).

### 2.4 CVE-2018-7602 — two independent blockers, both above the credential

1. **The version probe is never scheduled and would not set `B` anyway.** `B` is derived only from an
   **identity** version claim (`b_from_version_claim` → `IDENTITY_CONDITION_RE`); the new
   `observe_changelog_version` maps to `p_core_version_lt_759`, a `kind: build` cutoff that is neither
   in `paths.all_of` nor an identity condition. The planner therefore stopped at
   `['observe_xgenerator_drupal', 'probe_authenticated_session']` (`stop_reason=no-allowed-action`) and
   never requested `/CHANGELOG.txt`. `B` stayed Unknown on both 7.58 and 7.59. This is a **P3
   design gap**, not a lab result: flipping `observable` on that condition does not connect it to `B`.
2. **The session probe is correct but its excerpt is cut.** On `zm4` the raw response is
   **200** and contains both tokens —
   `<input … name="form_build_id" …>` and `<input … name="form_id" value="user_cancel_confirm_form">` —
   and the request carried `Cookie: <redacted:D110>`. The observation excerpt is **7 988 chars**
   (`truncated: true`) and stops before the form, so the model correctly abstained (Unknown). A
   larger `config/excerpt-budgets.json` budget (or an anchor on `user_cancel_confirm_form`) is the
   fix; the verdict would still be Unknown until blocker 1 is fixed.
   On `8wr` the same probe returned **403 Access denied** (the 7.58 cookie is invalid on 7.59) →
   `False` claim, but `B` is Unknown, so the fixed case did **not** become Not Applicable.

### 2.5 CVE-2019-8942 — as predicted, no +1

`3mk` (5.0.0): `B=True`, `p_upload_capable_author=True` (200 + `upload_files:true`), but
`p_image_editor_and_self_fetch` stays `observable:false` (D-112 fail-closed) ⇒ `P_i=[Unknown]` ⇒
Unknown. `ycj` (5.0.1): `B=False` ⇒ Not Applicable. This is the honest outcome the SPEC predicted.

### 2.6 `dnw` and the JSON:API vector

`dnw` is REST-off / JSON:API-on, so the derived HAL-POST template necessarily returns 406; the
JSON:API vector of SA-CORE-2019-003 is **not covered** by this artifact. `p_jsonapi_route_on=True`
is observable, but `p_link_field_fixture` is still `pending` (G7) and `p_auth_content_creation` is
`observable:false`, so the path stays Unknown even without the impact. A JSON:API-shaped impact
artifact would be a new decision, not a lab edit.

---

## 3. Raw probe index (all in `raw/`, credential headers redacted at copy time)

| file | decisive line |
|---|---|
| `raw/qv8/qv8-probe_author_upload.txt` | `200` + `"upload_files":true`; `Cookie:`/`X-WP-Nonce:` `<redacted:D110>` |
| `raw/qv8/qv8-observe_wp_generator.txt` | `content="WordPress 5.7"` |
| `raw/qv8/qv8-observe_php_version.txt` | `X-Powered-By: PHP/8.0.3` |
| `raw/83x/83x-observe_wp_generator.txt` | `content="WordPress 5.7.1"` (B=False; no probe) |
| `raw/3mk/3mk-probe_upload_capable_author.txt` | `200` + `"upload_files":true`; Cookie/nonce redacted |
| `raw/zm4/zm4-probe_authenticated_session.txt` | `200` + `form_build_id` + `form_id=user_cancel_confirm_form`; `Cookie:` redacted |
| `raw/8wr/8wr-probe_authenticated_session.txt` | `403 Forbidden` / `<title>Access denied \| Drupal</title>` |
| `raw/7fq/nuclei-6340-exchange.txt` | `500` + `uid=33(www-data) gid=33(www-data) groups=33(www-data)` (template **match**) |
| `raw/9j6/nuclei-6340-exchange.txt` | `500` generic, no `uid=` (fixed, no-match) |
| `raw/gc9/nuclei-6340-exchange.txt` | `406`, no `uid=` (both-off, no-match) |
| `raw/dnw/nuclei-6340-exchange.txt` | `406 No route found for the specified format hal_json` (no-match) |

The only **401** measured in this round is the pre-fix `qv8` pilot (§2.1); it is classified as
**auth layer not loaded (merge defect)**, not nonce expiry — the raw request had no credential
headers at all, and the offline merge showed `auth 3 → 0`.

---

## 4. Safety and restore end-state

| check | result |
|---|---|
| published ports off loopback | **0** (`docker ps` audit); ingress `127.0.0.1:80` only |
| CGI modules on the 10 case containers | **0** |
| 6340 nodes titled `rq-gd4-*` | **0** on dnw/7fq/gc9/9j6; node counts back to 2/2/2/1 |
| marker `/tmp/rq-c1-poc-marker` | **ABSENT** on all four |
| 6340 RCE | only `system("id")`, one POST per assessment; `id` output observed 3× on 7fq (two 500s + one pre-auth 403), 0 on the other states |
| D7 `zm4`/`8wr` | `users.login/access` restored to the captured originals; `sessions` back to the original sid set (`verify-d7.sh` rc 0 for both) |
| WP sessions | the two provisioned sessions were logged out (`302`); `session_tokens` rows removed |
| flood throttle | dnw/gc9/9j6 restored to their captured rows (2 each); 7fq left cleared (pre-clear rows not captured — deviation) |
| gc9 module state | canonical **both-off** (repair documented in §2.2) |
| credential leak into workspace | `leak-check.sh` → 0 hits (4 store values, base64 basic pattern, WP cookie pattern) |
| tunnel | stopped; `ss -tln` has no 18080 |

---

## 5. Deviations / not done

1. **`adapters/nuclei.py` + `adapters/demo.py` were changed during P4** (§2.1) to fix the auth-layer
   merge. This is outside the "sync only" list; it is reported explicitly, the fix is minimal and
   behaviour-preserving for non-auth runs, and both files must be re-pinned in P5.
2. **`7fq` flood rows were cleared before they were snapshotted** (they were transient failed-login
   events). The other three cases were snapshotted/restored. No semantic case state was affected.
3. **Pass A/B split for `wp_author`**: one role = one header-set (D-111) and a WP session is
   per-installation, so 29447/7602/6340 ran with the 5.7.0 session and 8942 with a fresh 5.0.0
   session. The verdicts are per case; the pairing is documented here.
4. **No benchmark, no re-score, no manifest, no commit.** d095b/d098/d099/d100 were not written.
5. **The 6340 verdict was not forced.** The impact match is raw evidence, not a label; the contract
   stays `pending` until a D-105 amendment promotes it.
6. **`8wr`'s first verify failed on a helper bug, not on state**: `restore-d7.sh` read the
   `uid=0` row first; the helper was corrected to pin uid 1, `restore-d7.sh`/`verify-d7.sh` were
   re-run, and both D7 cases verify rc 0. The table's `restore_ok=true` is the corrected value.
7. The `harness.py load` path on the scanner still fails a pre-existing `nuclei_scan coverage`
   check (scanner `cases.json` = 65 cases vs the 70-record scan file). It is **not** used by the
   campaign runner (`run_all.py` reads the case TSV); flagged for the P5 data re-sync, not fixed here.

---

## 6. For the researcher — what this round establishes, and the next gate

1. **29447 is now a real +1 TP**: `B=True` (5.7.0) + `p_author_upload=True` from an authenticated,
   read-only capability probe → Applicable; fixed 5.7.1 stays Not Applicable (`B=False`). The
   credential is attached by reference (no value in any record or artifact).
2. **The auth mechanism works end-to-end after one integration fix.** The same run proves the
   resolver attaches `Cookie` + `X-WP-Nonce` (raw header lines), the nonce is valid, and the model
   reads `upload_files:true`. The 401 seen before the fix is a *layer-loading* bug, not a credential
   problem; it is fixed and must be re-frozen.
3. **6340 needs one contract promotion, not more lab work.** The discriminating pair now exists:
   8.6.9 REST-on → 500 + `uid=` (match); 8.6.10 fixed → 500 generic (no match); both-off and
   REST-off/JSON:API-on → 406 (no match). Promote `nuclei_2019_6340` `pending → verified` with these
   captures (D-105), then re-run the four cases; on current evidence `7fq` becomes Applicable and
   `9j6`/`gc9` stay Unknown (a no-match is not a negative label). `dnw` remains Unknown: the HAL
   vector does not exist there, and the JSON:API vector has no artifact.
4. **7602 needs a mapping decision, not a credential.** `p_core_version_lt_759` cannot feed `B` as
   written, and the version probe is not schedulable; the session probe is correct but its excerpt
   is cut at 8 000 chars. Either map the CHANGELOG token to an identity/version claim (new
   amendment + contract extractor) or keep 7602 Unknown. Do not read the 8wr `False` as a fixed
   negative: `B` is Unknown.
5. **8942 is unchanged by design** (D-112 fail-closed): auth observes the author capability, the
   image-editor/self-fetch precondition remains unobservable.
6. **P5 must re-pin** the mapping `c56fb643…`, the two adapter fixes, the auth layer, the nucleus
   contract/catalog/derived 6340, and add the 6340 control captures; then the paired auth-vs-unauth
   reporting (D-110) can be produced. The unauth anchor (d100, `.3793`) is untouched by this round.

---

## 7. Artifact index

```
targeted-gd4-p4-2026-11-25/
├── REPORT.md                         (this report)
├── compare-targeted.json             (old/new B, P_i, prediction, claims, changes)
├── build_compare.py / pull-*.sh / run-p4.sh / sync-to-scanner.sh / push-credentials.sh / leak-check.sh
├── expected-sync-sha256.txt          (19 files, verified)
├── auth-secrets.registry.json        (references only; no values)
├── cases-targeted-gd4-p4-label-free.tsv
├── logs/                             (gate/assess/restore logs, per-case reports, tables, PROGRESS.md)
├── phase2-v2/v2-on/{results,runs}/   (pulled metadata; round-1 suffixes where applicable)
├── baseline-d100/                    (d100 per-case reports/results for the 10 tokens)
├── raw/                              (decisive exchanges, credentials redacted)
├── state/                            (node lists, D7 originals, gc9 core.extension, flood snapshots)
├── sync/                             (scanner hash lists before/after)
└── SHA256SUMS
```

**Environment pins:** mapping `c56fb643…`; live v7 `82f7f7e7…`; auth layer `94f134ed…`; catalog
`9be2a8cd…`; nucleus contract v3 `6774cfb5…`; derived 6340 `520cca13…`; nuclei binary v3.11.1
`c4958814…`; scanner `.env` sha `c689017f…` (with `FUSION_V2_AUTH_SECRET_DIR`).
