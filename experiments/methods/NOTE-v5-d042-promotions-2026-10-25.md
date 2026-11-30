# NOTE — V5 run: D-042 promotion of 3 probes (2026-10-25, engineer)

Raw record of the engineering round that applied **D-042** (ACCEPTED 2026-10-25,
`context/DECISIONS.md` §D-042) to the mapping + the observation extraction, regenerated the
derived inputs, gated them, and ran the benchmark **once** into `output/benchmark-v5/`.
Facts only — no interpretation, no tuning after the run, no label changed.

Inputs to the round: `experiments/methods/captures-v4/` + `MANIFEST-2026-10-25.md`
(capture evidence), `context/DECISIONS.md` D-042, `context/CURRENT_STATE.md` §67.

---

## 1. Mapping amendment (`notes/collector-mapping-30cve.md`)

| item | before | after |
|---|---|---|
| `CVE-2022-21661.probe_fixture_route` | `pending`, `artifact_refs: [<repro timing file>]` | `verified`, `artifact_refs` = the two `captures-v4/CVE-2022-21661-*` POST captures |
| `CVE-2021-24917.observe_plugin_readme_version` | `pending`, `artifact_refs: []` | `verified`, `artifact_refs` = the two `captures-v4/CVE-2021-24917-*-GET-readme.txt` |
| `CVE-2021-24917.probe_secret_login_redirect` | `pending`, `true_when` = "302 và Location …" | `verified`, `true_when` = "redirect 3xx (301/302) và Location …", `artifact_refs` = the two `*-GET-wp-login-no-referer.txt` |
| `CVE-2019-10692` (both probes) | `pending` | **unchanged / deferred** (readme says `Stable tag: trunk` on both builds) |

Also in the same file (documentation only): a D-042 line in the header amendment log, a
`captures-v4/` bullet in the "real HTTP evidence" list, the probe-status table recounted
(24917 `0/2` → `2/0`, 21661 `2/1` → `3/0`, TỔNG `25/31/4` → **`28/28/4`**), and open item B2
annotated so it no longer claims the 24917 login probe is still `pending`.

- **New mapping sha256:** `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb`
  (2,619 lines, 32 YAML blocks parse, 60 probes = 28 verified / 28 pending / 4 needs_control).
- Superseded hash: `c186250e…` (D-037). Synced in `build_inputs.py`, `harness.py`, `README.md`,
  `IMPLEMENTATION-NOTES.md`.

## 2. Extraction wired into `build_inputs.py`

New `ARTIFACTS` keys (`v4_21661_route_{vuln,fixed}`, `v4_24917_readme_{vuln,fixed}`,
`v4_24917_redirect_{vuln,fixed}`) and three `VERIFIED_EXTRACTORS` entries:

| probe | state keys | rule |
|---|---|---|
| `21661.probe_fixture_route` | `wp582`, `wp583` | kind `fixture_route_exists`: status **500** (fixture fatal; mapping `true_when` explicitly allows it) or **200** → True; **400** (`action not found` / admin-ajax blocked), **403/404** → Unknown (mapping has **no** safe `false_when`) |
| `24917.observe_plugin_readme_version` | `whl_19`, `whl_191` | kind `version` with the existing readme regex `Stable tag:\s*([0-9][0-9A-Za-z.\-]*)` (same extractor as 3460/6553), `product="wps-hide-login"` → `1.9` / `1.9.1` |
| `24917.probe_secret_login_redirect` | `whl_19`, `whl_191` | kind `redirect_off_login`: **301/302** with a `Location` whose path is not `/wp-login.php` → True; 301/302 to the login itself (or no `Location`) → Unknown (no `false_when` in the mapping); 200 form / 403 / 404 / other 3xx → Unknown |

No predicate was invented beyond the mapping's `true_when` / `ambiguity_when` / `otherwise`.
The Elementor fatal is **not** read from the container log (ground truth); the predicate uses only
the captured HTTP status.

## 3. Derived inputs (regenerated)

| file | sha256 (V5) | sha256 (V4) | semantic change |
|---|---|---|---|
| `data/cases.json` | `758324e7f4719af7e318bf29edab41f58b09f222f620fa87853f507a5c6bd50a` | `c7db22a7…` | **none** (content-identical with `generated_at_utc` + `sources.mapping` stripped: 32 CVE / 70 cases / 32-37-1) |
| `data/observations.json` | `a1cca6d316e7d2110db783340a70cf9a31304b37a7af33aae2e16c4034aadf60` | `b7c371f9…` | +6 accepted records (3 probes × 2 states), −6 G7 entries: 56→**62** requests, 59→**65** records, 3 shared-response extractions (unchanged), 78→**72** G7 |
| `data/advisory_ranges.json` | `4a8ecfc0eb943ffb1003a805e407dd3244c9cb427a17b9109e6313434bfbe271` | `d84ed5af…` | **none** (semantically identical) |

Note on build ordering: the mutation checks in §4 required re-generating the inputs with
deliberately broken extractors, so the inputs were regenerated a final time with the restored code.
The three documents were verified identical (modulo `generated_at_utc`) to the first clean build;
the hashes above are the final on-disk ones.

## 4. Gates

- `python3 build_inputs.py` — clean build, all advisory quotes still verified.
- `python3 harness.py fixture` → **204/204 pass** (was 193). 11 new checks (`h6`), plus the
  build-count check updated (56/59/3/77 → 62/65/3/72):
  1. `fixture_route_exists` units: 500→True, 200→True, 400→Unknown, bare 403→Unknown.
  2. `redirect_off_login` units: 301→True, 302→True (off-login `Location`), redirect to
     `/wp-login.php`→Unknown, 200 form→Unknown, unlisted 3xx (307)→Unknown.
  3. Mapping shape: the three probes `verified` with `captures-v4/` refs, 24917 `true_when` carries
     `3xx (301/302)`, 10692 still `pending`.
  4. Real observations 21661 (route True on both builds) — 2 checks.
  5. Real observations 24917 (readme `1.9`/`1.9.1` + redirect True with the `/-/-/…/-/` decoy) — 2 checks.
  6. End-to-end predictions for the 4 D-042 cases (fusion / level-1 trio / advisory-only) — 4 checks.
  Mutation checks (each reverted fix fails the corresponding checks): `500` no longer accepted →
  4 failures; redirect status check dropped → 1; `Location` check dropped → 1.
- `python3 harness.py load` → rc 0, mapping `fb1d78ea…` == expected, 32 blocks, both snapshot cohorts
  verified (92 + 7 artifacts, 0 mismatches).
- `python3 harness.py check` → rc 0, 350 records, `label_isolation_preserved: true`,
  `metrics_computed: false`, `benchmark_result_written: false`.
- Pre-existing observation (not caused here, not repaired): the **V4** fixture report was produced
  at 19:33:00 on 2026-10-25, 23 s *before* `data/observations.json` was written at 19:33:23, so the
  recorded V4 "193/193" ran against the previous (77-G7) observations file while the delivered data
  has 78 G7 entries. This round ran the gates **after** regeneration.

## 5. V5 benchmark (run once)

`python3 harness.py benchmark --run-benchmark --out output/benchmark-v5` → rc 0.
Mapping `fb1d78ea…`; unit = case; N = 69 (70 − 1 Unresolved, CVE-2019-6341).
`duplicate_prediction_vectors` = `[["cpe_only","http_version_only","nvd_only"]]` (unchanged).

| method | N | TP | FP | TN | FN_def | U_A | U_N | precision | recall | F1 | coverage | Unknown rate |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `cpe_only` | 69 | 14 | 3 | 12 | 0 | 18 | 22 | 0.8235 | 0.4375 | 0.5714 | 0.4203 | 0.5797 |
| `nvd_only` | 69 | 14 | 3 | 12 | 0 | 18 | 22 | 0.8235 | 0.4375 | 0.5714 | 0.4203 | 0.5797 |
| `advisory_only` | 69 | 0 | 0 | 11 | 0 | 32 | 26 | N/A | 0.0 | 0.0 | 0.1594 | 0.8406 |
| `http_version_only` | 69 | 14 | 3 | 12 | 0 | 18 | 22 | 0.8235 | 0.4375 | 0.5714 | 0.4203 | 0.5797 |
| `fusion` | 69 | **8** | **0** | **14** | 0 | 24 | 23 | **1.0** | **0.2500** | **0.4000** | 0.3188 | 0.6812 |

### V4 → V5 per-cell delta (exact, 10 of 350 cells; the other 340 are identical)

| case | method(s) | V4 | V5 | note |
|---|---|---|---|---|
| `CVE-2022-21661__vuln` | `fusion` | Unknown | **Applicable** | intended (probe promotion) — trio already TP |
| `CVE-2021-24917__vuln` | `cpe_only`, `nvd_only`, `http_version_only`, `fusion` | Unknown | **Applicable** | intended (readme → E5 1.9 ∈ range; redirect → precondition True) |
| `CVE-2021-24917__fixed` | `cpe_only`, `nvd_only`, `http_version_only`, `advisory_only`, `fusion` | Unknown | **Not Applicable** | consequence of the same promotion: E5 = 1.9.1, outside the affected range ⇒ branch a. **TN gain, not an FP**; D-042 states "both fixed sides (1.9.1, 5.8.3) remain NotApplicable-a via version" |
| `CVE-2022-21661__fixed` | — | Not Applicable | Not Applicable | unchanged |
| all other 66 cases × 5 methods | — | — | — | byte-identical |

Metric deltas: fusion TP 6→8, TN 13→14, U_A 26→24, U_N 24→23 (recall 0.1875→0.2500,
F1 0.3158→0.4000, coverage 0.2754→0.3188); trio TP 13→14, TN 11→12 (recall 0.4062→0.4375,
F1 0.5417→0.5714); `advisory_only` TN 10→11 only. **FP stays 0 for fusion and 3 for the trio —
no new false positive anywhere.** Both match the D-042 arithmetic projection (fusion 6→8,
trio 13→14).

## 6. Flags for the researcher (not fixed)

1. **`CVE-2021-24917__fixed` was `Unknown` in V4, not `Not Applicable`.** The parent task list
   said the fixed sides must stay NotApplicable; measured, the 24917 fixed side had to move
   Unknown→Not Applicable for all five methods because the version only became observable in this
   round. It is the D-042 sentence "both fixed sides … remain NotApplicable-a via version" being
   realised, and it is a TN gain (no FP). The 21661 fixed side did not move.
2. `advisory_only` still returns `Unknown` for both vulnerable states (advisory range known, but the
   impact path needs E6) — unchanged behaviour, not a regression.
3. `captures-v4/CVE-2019-10692-*` are kept in the directory but are **not** used for any `verified`
   decision; the mapping's open item remains (changelog-head version rule).
4. `p_version_observed` for 24917 now carries the plugin version (E5) — the case's only version
   signal; no core-version probe exists for that plugin case (unchanged).

## 7. Files touched in this round

`notes/collector-mapping-30cve.md` (amendment only), `experiments/methods/build_inputs.py`,
`experiments/methods/harness.py` (hash + docstring), `experiments/methods/fixture/run_fixture.py`
(h6 block + build-count check), `experiments/methods/data/{cases,observations,advisory_ranges}.json`
+ `build-report.md` (regenerated), `experiments/methods/README.md` + `IMPLEMENTATION-NOTES.md`
(hash/count sync), `output/benchmark-v5/` (new), this note.
Not touched: `context/`, `data/public-snapshot*`, `output/benchmark{,-v2,-v3,-v4}` (mtimes and
hashes re-checked), `experiments/26cve/`, `experiments/pilot-3cve/`, `experiments/topup-2026-10-17/`.
