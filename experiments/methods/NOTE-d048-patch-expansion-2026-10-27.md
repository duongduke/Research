# D-048 — patch coverage expansion via release-diff commit location (18 → 32 resolved)

> Recording date: **2026-10-27**. Engineer: DeepSeek V4.1 Flash.
> Decision: `context/DECISIONS.md` §D-048 (ACCEPTED 2026-10-27), extending D-044 step 2.
> Benchmark run: `experiments/methods/output/benchmark-v9/` (run **once**, no tuning after it).
>
> Scope note: §1–§4 record **data collection** (public provenance only). §5–§8 record the
> mechanical rebuild, the fixture result and the measured benchmark output. This note contains
> no interpretation of *why* the numbers are what they are beyond the arithmetic the harness
> itself prints.

---

## 1. What D-048 allowed (and what was still forbidden)

Before this pass, `patch_only` had a fix commit for **18/32** benchmark CVEs: the commit
identity came from the frozen advisory artifact or from an NVD `references[]` entry tagged
`Patch`. The other 14 had **no** such reference (`status = no_fix_commit`), even though the
advisory usually states the fixed release.

D-048 allows the fix commit to be located by two additional public routes:

1. **release diff** — `git log <prev>..<fixed>`, `git diff <prev> <fixed>`, or the SVN
   equivalent, in the product's **official public repository**; or
2. **patch file / changeset** — reading the advisory's published patch (or the release
   changeset) and mapping the changed hunk to a release.

Honest boundary of this pass (D-003, hard rule):

* **Used:** official public code history (`git.drupalcode.org`, `github.com/WordPress/wordpress-develop`,
  `github.com/nginx/nginx`, `github.com/joomla/joomla-cms`, `plugins.svn.wordpress.org`),
  the frozen advisory/NVD artifacts, and the advisory's published patch file.
* **Not used:** lab zips, `experiments/26cve/*` READMEs, PoC artifacts, reproduction
  outcomes, ground-truth labels, or any repository search for the CVE id that is not
  grounded in "which release is fixed".
* Nothing was guessed. A commit was accepted only when (a) it is inside the fixed release and
  absent from the previous release, **and** (b) its diff matches the advisory's description
  (changed files / functions). All 14 candidates passed both checks (see §2).

New provenance field on every entry of `experiments/patch/patch_traces.json`:

| `provenance_kind` | meaning | n |
|---|---|---:|
| `advisory_named` | commit identity came from the advisory artifact / a `Patch`-tagged NVD reference (unchanged D-044 step-2 entries) | 18 |
| `release_diff_located` | advisory/NVD names only the fixed release (or publishes a patch file); the commit was located by the release diff (D-048) | 14 |

The pre-existing 18 entries were **not** edited (field-by-field check of the old and new JSON:
every value of every previously-resolved entry is unchanged; only `provenance_kind` and an
explicit `fix_commits: null` were added).

---

## 2. Per-CVE result (all 14 located; 0 left as `no_fix_commit`)

`git` clones used `/tmp/opencode/patchtrace2/*.git` (`--bare --filter=blob:none`, blobs fetched
on demand); nothing was written into the workspace except the two JSON files.

| CVE | product | fix commit | first release containing it | range(s) recorded | what the diff proves |
|---|---|---|---|---|---|
| CVE-2014-3704 | Drupal core 7.x | `26a7752c34…` | 7.32 | line 7 `< 7.32` | `includes/database/database.inc` `expandArguments()`: `foreach ($data as $i => $value)` → `foreach (array_values($data) as $i => $value)` — crafted array keys can no longer become placeholder names (NVD: "array containing crafted keys") |
| CVE-2017-1001000 | WordPress core 4.7.x | `c9cd77ce11…` (svn r39957, branch 4.7) | 4.7.2 | line 4.7 `< 4.7.2` | `WP_REST_Posts_Controller::get_post()` ID validation + `create_item_permissions_check()` rejects a supplied `id` ("Cannot create existing post") — the integer-identifier requirement the advisory says was missing. Companion revert `4bc40bf97b…` (r39993) is in the same release |
| CVE-2019-8942 | WordPress core 5.0.x / 4.9.x | `3bc992caf3…` (5.0) + `fb09f6d175…` (4.9) | 5.0.1 / 4.9.9 | line 5.0 `< 5.0.1`, line 4.9 `< 4.9.9` | `_wp_get_allowed_postdata()` strips `meta_input` / `file` / `guid` before insert/update → `_wp_attached_file` can no longer be set by an author |
| CVE-2019-6340 | Drupal core 8.5/8.6/8.7 | `9b3e441c2c…` (8.6) + `3c6e7879b1…` (8.5) + `a12f2100f8…` (8.7) | 8.6.10 / 8.5.11 / 8.7.0 | lines 8.5, 8.6, 8.7 | SA-CORE-2019-003 commit: REST/HAL/`MapItem`/authentication surface — the non-form-source field sanitisation (arbitrary PHP code execution via REST / JSON:API) |
| CVE-2019-6341 | Drupal core 7/8.5/8.6/8.7 | `82307e02cf…` (8.6) + `18de5d6000…` (8.5) + `87942385ae…` (7) + `eae8a6c10d…` (8.7) | 8.6.13 / 8.5.14 / 7.65 / 8.7.0 | lines 7, 8.5, 8.6, 8.7 | SA-CORE-2019-004 commit: `core/includes/file.inc` + `core/modules/file/file.module` filename/extension validation (File-module stored XSS) |
| CVE-2020-13671 | Drupal core 7/8.8/8.9/9.0/9.1/9.2 | `7352bf1fa1…` (8.9) + `a4e9d62a9a…` (8.8) + `0263ea89cf…` (7) + `3da1bf499b…` (9.0) + `104250f4ea…` (9.1) + `1994ca5ccb…` (9.2) | 8.9.9 / 8.8.11 / 7.74 / 9.0.8 / 9.1.0 / 9.2.0 | lines 7, 8.8, 8.9, 9.0, 9.1, 9.2 | SA-CORE-2020-012 commit: filename validation/munging on every upload path (`file.inc`, `file.module`, `FileUploadResource`, `TemporaryJsonapiFileFieldUploader`) |
| CVE-2021-23017 | nginx | `7199ebc203…` (stable 1.20) + `9f1dcb0c04…` (mainline 1.21) | 1.20.1 / 1.21.0 | line 1.20 `< 1.20.1`, line 1.21 `< 1.21.0` | `ngx_resolver_copy()`: write the `.` before copying the label (`if (dst != name->data) *dst++ = '.'`) — the commit's hunk body (all 20 context/−/+ lines, `diff <(sed -n '/^@@/,$p' patch.2021.resolver.txt) <(git show 7199ebc2 \| sed -n '/^@@/,$p')` is empty) is identical to the advisory's published patch; only the diff header differs (the advisory patch carries no git index line) |
| CVE-2021-24917 | WPS Hide Login (SVN) | `r2623553` | 1.9.1 | `< 1.9.1` | adds `/wp-admin/options.php` guard for logged-out requests; commit message: *"Fix : by-pass security issue allowing an unauthenticated user to get login page by setting a random referer string via curl request."* |
| CVE-2021-29447 | WordPress core 5.7 | `c34e753c88…` (svn r50715) | 5.7.1 | line 5.7 `< 5.7.1` | `getid3_lib::XML2array()` calls `libxml_disable_entity_loader(true)` unconditionally again while parsing with `LIBXML_NOENT` → XXE closed on PHP 8 |
| CVE-2023-23752 | Joomla! 4.x | `5897df8ee3…` ("Joomla! 4.2.8 Stable") | 4.2.8 | line 4 `< 4.2.8` | only functional change between 4.2.7 and 4.2.8: `ApiRouter` drops the `public` query key before route matching (the access-check bypass) |
| CVE-2023-28121 | WooCommerce Payments (SVN) | `r2885357` | 4.8.2 / 4.9.1 / 5.0.4 / 5.1.3 / 5.2.2 / 5.3.1 / 5.4.1 / 5.5.2 / 5.6.2 | 9 line-scoped bounds | each line's new tag is a copy of the previous tag with `includes/platform-checkout/class-platform-checkout-session.php` **deleted** (the file that hooked `determine_current_user` for the platform-checkout cookie); changelog 5.6.2 = "Update - Security update." |
| CVE-2023-3460 | Ultimate Member (SVN) | `r2932894` ("Version 2.6.7") | 2.6.7 | `< 2.6.7` | `class-form.php`: "Validate and filter 'role' submitted data to avoid handling roles with admin privileges"; readme 2.6.7: "PATCHES SECURITY PRIVILEGE ESCALATION VULNERABILITY … create administrator-level WordPress users" |
| CVE-2023-5798 | Assistant (SVN) | `r2944304` ("1.4.4 trunk") | 1.4.4 | `< 1.4.4` | `ImageProxy.php`: `urldecode($_GET['url'])` + `wp_remote_get()` → `esc_url_raw()` + `wp_safe_remote_get()`; readme: "Fixed potential SSRF vulnerability with taking library item screenshots" |
| CVE-2024-28000 | LiteSpeed Cache (SVN) | `r3135111` ("Release v6.4") | 6.4 | `< 6.4` | `src/router.cls.php`: the static option-hash comparison becomes a `{hash, ts, uid}` record — `Str::rrand(32)` instead of `Str::rrand(6)`, expiry window, IP binding, single-use 120 s flash hash |

**Containment evidence.** For every git product the commit was checked to be an ancestor of
the fixed tag and **not** of the previous tag (`git merge-base --is-ancestor`, and
`git tag --contains` for the first containing stable tag). For SVN products the changed paths
of the fix revision were read with `svn log -v` and the hunk with `svn diff` / `svn diff -c`.

**Cases where the vendor publishes the security fix inside the release commit** (no separate
commit exists): Joomla 4.2.8, Ultimate Member 2.6.7, Assistant 1.4.4, LiteSpeed Cache 6.4, and
the WooCommerce Payments multi-line tag revision. In those five the recorded `fix_commit` is
that release revision and the `trace_evidence` says so explicitly instead of inventing a
finer-grained commit.

**Two tag deletions had to be worked around, not papered over:** LiteSpeed's `6.3.0.1` / `6.4`
tags are no longer in the public SVN (the pre-fix state is read at the release commit's parent
`r3135110`), and nginx's canonical Mercurial host `hg.nginx.org` is decommissioned and points
to `github.com/nginx/nginx`, which is the repository used (and what the nginx site itself
directs to).

**One reference deliberately not used:** the frozen NVD record for CVE-2017-1001000 carries an
**untagged** link to a `github.com/WordPress/WordPress` mirror commit. It is not a `Patch`-tagged
reference, and it is a different repository from the authoritative SVN history; the trace uses
the `develop.svn.wordpress.org` branch commit instead (`c9cd77ce11…`, r39957).

---

## 3. Coverage before → after

| | before (D-044 step 2) | after (D-048) |
|---|---:|---:|
| CVEs with `status = resolved` | 18 / 32 | **32 / 32** |
| `no_fix_commit` | 14 | **0** |
| `untraced` | 0 | 0 |
| `provenance_kind = advisory_named` | 18 | 18 |
| `provenance_kind = release_diff_located` | 0 | **14** |
| cases with a decidable `patch_only` verdict | 17 / 70 | **28 / 70** |

The 11 newly decidable cases are listed in §7. The other 42 of the 70 `patch_only`
predictions stay `Unknown`, and every one of them is accounted for: **41 scored abstentions**
(32 × target product not identified from accepted HTTP evidence, 8 × version not observed,
1 × multi-line range union undecidable — `CVE-2019-8942__fixed`) plus the `Unresolved` case
(`CVE-2019-6341`). None is `Unknown` because patch data is missing any more.

---

## 4. Code / data changes

| file | change |
|---|---|
| `experiments/patch/patch_traces.json` | the 14 `no_fix_commit` entries replaced by `release_diff_located` traces; `provenance_kind` added to all 32; `policy.provenance_kind` paragraph added; two repository keys added (`nginx-git`, `joomla-cms-git`). Pre-existing 18 entries otherwise untouched. sha256 `f787227dd48d5c4a8a0b949b431126240d14094638b00a0f1383acc386a884f1` |
| `experiments/patch/build_patch_ranges.py` | emits `provenance_kind`; validates it (resolved ⇒ one of the two kinds; `release_diff_located` ⇒ `trace_method` present); adds `coverage.by_provenance`. Still offline/deterministic, still upper-bound-only (no lower bound, no `eq`), `--check` re-derivable |
| `experiments/methods/data/patch_ranges.json` | rebuilt. sha256 **`195c172042802444ca54239f394b7bf3ec0f7b948adeded43d1e0cf75c642454`** (66,906 bytes, 32 entries) |
| `experiments/methods/harness.py` | `PATCH_RANGES_SHA256` re-pinned to `195c1720…` (+ comment recording D-048). The frozen mapping hash `fb1d78ea…` is **unchanged** |
| `experiments/methods/methods.py` | `Context.patch_ranges_for()` and the `patch_only` / `fusion` provenance blocks carry `provenance_kind` (traceability only — **no rule, no precedence, no verdict change**); docstring notes D-048 |
| `experiments/methods/fixture/fixture_patch_ranges.json` | synthetic entries gain `provenance_kind: advisory_named` (schema mirror) |
| `experiments/methods/fixture/run_fixture.py` | new block `(h7)` with **6 additional checks** (see §5) |

Untouched, as required: the frozen mapping `notes/collector-mapping-30cve.md`
(`fb1d78ea…`), the snapshot cohorts, `data/cases.json`, `data/observations.json`,
`data/advisory_ranges.json` (labels/advisory ranges), and the fusion precedence
`advisory > patch > cpe`.

---

## 5. Verification

```
python3 experiments/patch/build_patch_ranges.py --check
  OK — experiments/methods/data/patch_ranges.json matches experiments/patch/patch_traces.json
       (sha256 195c172042802444ca54239f394b7bf3ec0f7b948adeded43d1e0cf75c642454)

python3 experiments/methods/harness.py load      # rc = 0
  mapping  fb1d78ea… (32 blocks) ; snapshot manifests verified (92 + 7 artifacts, 0 mismatches)
  counts   n_unique_cves 32 / n_cases 70 / labels A32 NA37 U1

python3 experiments/methods/harness.py check     # rc = 0
  350 records, all_predictions_in_allowed_set true, label_isolation_preserved true,
  benchmark_result_written false, metrics_computed false

python3 experiments/methods/fixture/run_fixture.py
  fixture checks: 266/266 pass, 0 fail        (was 260/260 before this pass)
```

The 6 new fixture checks (nothing loosened, no existing assertion edited):

1. `D-048 coverage` — patch input resolves 32/32 with `{advisory_named: 18, release_diff_located: 14}`, `no_fix_commit == 0`.
2. `D-048 provenance` — each of the 14 carries `fix_commit`, an `https` `fix_commit_source`, `trace_method` and ranges; every pre-existing entry still has `provenance_kind == "advisory_named"`.
3. `D-048 predictions` — `patch_only` produces exactly the 11 new decided cells and leaves every unobservable case (and `8942__fixed`) at `Unknown` (no cell forced).
4. `D-048 patch_only provenance carries provenance_kind`.
5. `D-048: fusion / advisory_observed do not move` on the 12 observable cells.
6. `D-048 fusion channel` — `CVE-2019-8942__vuln` now takes `B` from the **patch** channel (`chosen="patch"`, `B=True`) but still abstains on the unobserved preconditions → `Unknown`.

---

## 6. Benchmark v9 — metric table (5 methods, N = 69; 1 Unresolved case excluded)

`python3 harness.py benchmark --run-benchmark --out output/benchmark-v9` — executed **once**.
Artifacts: `experiments/methods/output/benchmark-v9/{metrics,predictions,run-metadata}.json`.

| method | TP | FP | TN | FN_def | U_A | U_N | N | determined | abstained | precision | recall | F1 | coverage | Unknown rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `cpe_only` | 14 | 3 | 12 | 0 | 18 | 22 | 69 | 29 | 40 | 0.8235 | 0.4375 | 0.5714 | 0.4203 | 0.5797 |
| `advisory_only` | 13 | 2 | 12 | 0 | 19 | 23 | 69 | 27 | 42 | 0.8667 | 0.4062 | 0.5532 | 0.3913 | 0.6087 |
| `patch_only` | **14** | **2** | **12** | **0** | **18** | **23** | 69 | **28** | **41** | **0.8750** | **0.4375** | **0.5833** | **0.4058** | **0.5942** |
| `advisory_observed` | 8 | 0 | 13 | 0 | 24 | 24 | 69 | 21 | 48 | 1.0000 | 0.2500 | 0.4000 | 0.3043 | 0.6957 |
| `fusion` | 8 | 0 | 14 | 0 | 24 | 23 | 69 | 22 | 47 | 1.0000 | 0.2500 | 0.4000 | 0.3188 | 0.6812 |

`duplicate_prediction_vectors: []` — `patch_only` is still a distinct vector (it shares
TP/TN counts with `cpe_only` on 12 cells but differs on `CVE-2017-1001000__fixed`, where CPE
says Applicable and the patch trace says Not Applicable).

Only `patch_only` moved; the other four rows are byte-identical to V8.

### `patch_only` before → after (arithmetic of the 11 new cells)

| | V8 | V9 |
|---|---:|---:|
| TP | 8 | 14 |
| FP | 2 | 2 |
| TN | 7 | 12 |
| FN_def | 0 | 0 |
| U_A | 24 | 18 |
| U_N | 28 | 23 |
| determined | 17 | 28 |
| precision | 0.8000 | 0.8750 |
| recall | 0.2500 | 0.4375 |
| F1 | 0.3810 | 0.5833 |
| coverage | 0.2464 | 0.4058 |
| Unknown rate | 0.7536 | 0.5942 |

---

## 7. Exact V8 → V9 cell diff (11 cells, all `patch_only`)

| case | method | V8 | V9 | GT | cell |
|---|---|---|---|---:|---|
| `CVE-2017-1001000__vuln` | patch_only | Unknown | Applicable | Applicable | TP |
| `CVE-2017-1001000__fixed` | patch_only | Unknown | Not Applicable | Not Applicable | TN |
| `CVE-2019-8942__vuln` | patch_only | Unknown | Applicable | Applicable | TP |
| `CVE-2021-24917__vuln` | patch_only | Unknown | Applicable | Applicable | TP |
| `CVE-2021-24917__fixed` | patch_only | Unknown | Not Applicable | Not Applicable | TN |
| `CVE-2021-29447__vuln` | patch_only | Unknown | Applicable | Applicable | TP |
| `CVE-2021-29447__fixed` | patch_only | Unknown | Not Applicable | Not Applicable | TN |
| `CVE-2023-3460__vuln` | patch_only | Unknown | Applicable | Applicable | TP |
| `CVE-2023-3460__fixed` | patch_only | Unknown | Not Applicable | Not Applicable | TN |
| `CVE-2023-23752__4_2_7_default` | patch_only | Unknown | Applicable | Applicable | TP |
| `CVE-2023-23752__4_2_8_default_fixed` | patch_only | Unknown | Not Applicable | Not Applicable | TN |

**Zero** cell changes for `cpe_only`, `advisory_only`, `advisory_observed`, `fusion` — the
diff was computed by comparing every `(method, case)` prediction of V8 and V9 (350 cells), not
by inspecting the metric totals. In particular:

* `CVE-2019-8942__fixed` — fusion stays **Not Applicable** (patch channel is `None` for that
  observation, so tier 2 falls through to CPE, `chosen="cpe"`), `advisory_observed` stays
  **Unknown** (advisory range is null).
* `CVE-2019-8942__vuln` — fusion's *provenance* changed (`chosen` `cpe` → `patch`), its
  *prediction* did not: `B=True` but `P_i=Unknown` (`p_upload_capable_author`,
  `p_image_editor_and_self_fetch` have no accepted capture) → **Unknown**.
* `CVE-2021-29447__vuln` — fusion/advisory_observed stay **Unknown** (level-2 preconditions
  unobserved), although `patch_only` now decides the level-1 cell.

---

## 8. Deviations / things worth knowing before quoting these numbers

1. **`CVE-2019-8942__fixed` stays `Unknown` in `patch_only` although the fix release is
   known.** The trace records **two** release lines (4.9.9 and 5.0.1, both named by the NVD
   record). `versioncmp.match_ranges` treats a line-scoped union with
   `out_of_scope: "unknown"` conservatively: a 5.0.1 observation is "outside line 4.9", which
   makes the union undecidable, so the answer is `Unknown`. This is the **pre-existing,
   documented** behaviour of every multi-line patch entry (same shape as
   `CVE-2020-12625__1_4_4_fixed`, which is `Unknown` in V8), not a new rule, and it was
   deliberately **not** changed: dropping the 4.9 line to make one cell decide would have been
   data-shaping, and relaxing the union rule would be a method change requiring its own
   decision. Reported as measured.
2. **`patch_only` still says `Not Applicable` for nothing it cannot see.** The 16 unobservable
   cases of these 14 CVEs (`2014-3704`, `2019-6340`, `2020-13671`, `2023-28121`, `2023-5798`,
   `2024-28000`, and `2021-23017`) stay `Unknown`; the nginx case is `Unknown` *because* the
   distro build `1.18.0-6ubuntu14.21` is outside both upstream lines — the R2 limitation, still
   the honest answer.
3. **`CVE-2019-6341` produces no scored cell** (its single benchmark case is `Unresolved` and
   excluded from the denominator). Its trace is recorded because the patch channel is a data
   source, not a label.
4. **Upper-bound-only limitation unchanged.** Every range is `version < fixed_release`
   (line-scoped where the product ships per line). A version below the advisory's *introduced*
   release therefore also falls "inside" the patch range — e.g. a WordPress 4.6 would be
   `Applicable` for CVE-2017-1001000. This was already the documented property of the channel
   (and is pinned by the fixture's `f_below` case); D-048 did not change it.
5. **Five of the 14 traces point at a squashed release commit** (Joomla 4.2.8, Ultimate Member
   2.6.7, Assistant 1.4.4, LiteSpeed 6.4, WooCommerce Payments r2885357). The commit is real
   and the fix hunk inside it was verified, but the trace does not isolate a minimal fix
   commit — the public history does not contain one.
6. **`provenance_kind` does not imply equal evidence strength.** `advisory_named` means "the
   vendor itself pointed at the code"; `release_diff_located` means "we located the code from
   the vendor's fixed release". Both are D-003-clean, but any claim that compares their
   reliability would need its own analysis; none is made here.
7. **Nothing was tuned.** The benchmark was executed once, after the fixture was green, into a
   fresh directory. V8 was not re-run and no input was edited after the run.

---

## 9. Reproducing

```bash
# 1. frozen input is exactly what the traces produce (offline, no network)
python3 experiments/patch/build_patch_ranges.py --check

# 2. frozen-input integrity (mapping fb1d78ea…, snapshot manifests, patch hash 195c1720…)
python3 experiments/methods/harness.py load
python3 experiments/methods/harness.py check

# 3. fixture (synthetic + real-data cells, 266 checks)
python3 experiments/methods/fixture/run_fixture.py

# 4. the single benchmark run that produced benchmark-v9
cd experiments/methods && python3 harness.py benchmark --run-benchmark --out output/benchmark-v9

# 5. re-trace one CVE (public repos, no credentials)
git clone --bare --filter=blob:none https://git.drupalcode.org/project/drupal.git /tmp/d.git
git -C /tmp/d.git log --oneline 7.31..7.32
git -C /tmp/d.git tag --contains 26a7752c34321fd9cb889308f507ca6bdb777f08   # 7.32 …
svn log -v -r 2623553 https://plugins.svn.wordpress.org/wps-hide-login           # CVE-2021-24917
curl -sS http://nginx.org/download/patch.2021.resolver.txt                        # ← compare with 7199ebc203…/9f1dcb0c04…
```
