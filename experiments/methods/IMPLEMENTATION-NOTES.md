# `experiments/methods/` — evaluation methods + harness (RQ-C1)

> Engineer deliverable for **step 3** of the method freeze (see
> `notes/method-implementation-spec-2026-10-15.md`).  Operates **only** on frozen
> inputs: `notes/collector-mapping-30cve.md` (D-030, amended by D-032/D-033/D-034 and by
> the 2026-10-17 top-up = 32 CVE blocks), `data/public-snapshot/` (D-026) +
> `data/public-snapshot-2026-10-17/` (D-035 top-up cohort), the frozen `advisory.*`
> bytes, and two engineer-produced inputs described below.
> **No frozen artifact was edited.**  The V1 comparison run (**step 4**) was
> performed **once** on 2026-10-15 (`output/benchmark/`, kept intact for comparison)
> and the V2 run **once** on 2026-10-16 (`output/benchmark-v2/`); see
> `NOTE-d032-2745-step4-2026-10-15.md` and
> `NOTE-v2-captures-benchmark-2026-10-16.md` for the raw result tables.
>
> **Fix round 2026-10-15 (engineer):** five implementation findings from
> `reviews/Review_buoc3_implementation_2026-10-15.md` §1 were fixed (status200
> predicate, fusion empty-range, fusion E4 independence, the two advisory
> encodings, `mode_check` no longer computing metrics) and the derived inputs were
> regenerated.  Details, new hashes and the fixture additions are in
> **`NOTE-fix-round-2026-10-15.md`**.
>
> **D-032 round + step 4, 2026-10-15 (engineer):** the accepted mapping amendment
> **D-032** (`CVE-2017-1001000.probe_rest_root` validation verified → pending) is
> synced into the loaders, `versioncmp.match_range` gained the `out_of_scope:
> "unknown"` key and the CVE-2023-2745 advisory range now uses it, the derived
> inputs were regenerated, the fixture grew to **161/161** checks, and **step 4
> (the real comparison run) was executed once**.  Details, hashes, the raw metric
> table and the flagged observations are in
> **`NOTE-d032-2745-step4-2026-10-15.md`**.
>
> **V2 round, 2026-10-16 (engineer):** the accepted mapping amendments **D-033**
> (two probe request paths corrected) and **D-034** (4 V2 captures → probes
> `verified`) are synced (`MAPPING_SHA256 = 9a43a0f2…`), the four V2 probes are
> wired into the observation extraction from `experiments/methods/captures-v2/`,
> the CVE-2024-10924 collector now emits **both** `p_2fa_enabled` and
> `p_skip_onboarding_route` from the **single** `probe_two_fa_route` response
> (R4: 2 extractions = 1 request), the derived inputs were regenerated (fixture
> **174/174**), and the **V2 benchmark** was run **once** into the separate
> `output/benchmark-v2/` directory (V1 `output/benchmark/` untouched).  Details,
> hashes, the raw metric table and the V1→V2 per-case delta are in
> **`NOTE-v2-captures-benchmark-2026-10-16.md`**.
>
> **Final hash sync, 2026-10-16 (engineer):** the two researcher edits to the mapping were
> **documentation-only** (`probe_um_register_form` `artifact_refs` realigned to the superseding
> `captures-v2/CVE-2023-3460/8831-um267-GET-page_id6-AS-SPECIFIED.txt` capture; a D-034 line
> added to the mapping header), so only the mapping sha256 changed.  `MAPPING_SHA256` in
> `build_inputs.py` + `harness.py` was synced to **`e8debc35…`**.  No condition/path/probe/
> `interpret`/`validation` semantics changed, so the three derived inputs were **not**
> regenerated and remain `cases.json 98dd5f6a…`, `observations.json ba72d807…`,
> `advisory_ranges.json 32a51c8a…`; the V2 benchmark was re-run once into
> `output/benchmark-v2/` and `metrics.json` / `predictions.json` are **byte-identical** to the
> previous V2 run (fusion TP 3 / FP 0 / TN 11, recall 0.1071, F1 0.1935).  Only
> `run-metadata.json`'s timestamp + mapping sha256 changed.  V1 `output/benchmark/` untouched.
>
> **Top-up round, 2026-10-17 (engineer):** the 2 top-up CVE blocks (CVE-2023-23752, CVE-2023-6553) were
> merged into the mapping per `reviews/Review_mapping_topup_phanquyet_2026-10-17.md` (paths reduced to the
> single accepted precondition each; 4 probes `verified` from the 2026-10-17 captures), the loaders accept
> the **second snapshot cohort** `data/public-snapshot-2026-10-17/` (both manifests verified on load) and a
> **JSON advisory branch** (CVE.org CNA `lessThanOrEqual` for CVE-2023-6553, fixed 1.3.8 recorded with
> changelog provenance), and the derived inputs were regenerated **once** (32 CVE / 69 cases; fixture
> **193/193**).  `MAPPING_SHA256` = **`c186250e…`**; **the benchmark was NOT run** — the 32-CVE freeze
> (D-037) is the next researcher step.
>
> **D-042 round (mapping amendment, V5), 2026-10-25 (engineer):** the accepted mapping amendment
> **D-042** is synced.  Three probes are promoted `pending` → `verified` from
> `experiments/methods/captures-v4/` — `CVE-2022-21661.probe_fixture_route` (HTTP 500 on both builds =
> the fixture route is registered), `CVE-2021-24917.observe_plugin_readme_version`
> (`Stable tag: 1.9` / `1.9.1`) and `CVE-2021-24917.probe_secret_login_redirect` (whose `true_when`
> literal `302` was widened to `redirect 3xx (301/302)`).  `CVE-2019-10692` stays deferred (its readme
> says `Stable tag: trunk` on both builds).  Two extractor kinds were added —
> `fixture_route_exists` (200/500 → True; 400 `action not found` / bare 403-404 → Unknown) and
> `redirect_off_login` (301/302 with a `Location` that is not `/wp-login.php` → True; everything else →
> Unknown, because the mapping still defines no safe `false_when`).  `MAPPING_SHA256 = fb1d78ea…`
> (28 verified / 28 pending / 4 needs_control), the derived inputs were regenerated
> (`cases.json 758324e7…`, `observations.json a1cca6d3…`, `advisory_ranges.json 4a8ecfc0…`; the first
> and last are semantically unchanged), the fixture grew to **204/204**, and the **V5 benchmark** was run
> **once** into `output/benchmark-v5/`.  Details + delta are in
> **`NOTE-v5-d042-promotions-2026-10-25.md`**.
>
> **D-044 step 1 round, 2026-10-27 (engineer):** the accepted method-set revision
> **D-044** operationalised by **D-045** is implemented.  `http_version_only` and
> `nvd_only` are **removed** (`METHODS` is now `("cpe_only", "advisory_only",
> "fusion")`); the NVD CNA `affected[]` is **folded into `advisory_only`** (DD-1:
> advisory normalised range primary, `affected[]` fallback only when the advisory is
> null/empty; `n/a`/free-text/non-numeric bounds ignored and recorded, `changes[]`
> provenance only); and fusion tier-2 now uses **folded advisory + cpe**
> (precedence folded-advisory > cpe) instead of the old `nvd` `configurations`
> channel, whose "nvd≠cpe same-tier conflict → Unknown" branch is removed.
> **Why the removed columns were duplicates:** in V5 `http_version_only` called the
> same `_level1(source="cpe")` as `cpe_only`, and `nvd_only` read the NVD
> `configurations` tree, whose vulnerable `cpeMatch` literal set is identical to
> `cpe.json` on **32/32** CVE (and gives the same verdict on all **29** cases with an
> E5 version — see `BLAST-RADIUS-D044-step1.md` §5).  The old "trio" was therefore
> **one** vector, now reported honestly as **`cpe_only`** alone.
> No input changed (`cases.json 758324e7…`, `observations.json a1cca6d3…`,
> `advisory_ranges.json 4a8ecfc0…`; mapping `fb1d78ea…`; snapshot manifests
> unchanged) — the fold reads the frozen `nvd.json` at runtime, so `build_inputs.py`
> was **not** touched.  Fixture **200/200**; **V6 benchmark run once** into
> `output/benchmark-v6/` (3 methods, N = 69).  Details + the exact V5→V6 cell diff
> are in **`NOTE-d044-step1-2026-10-27.md`** and the pre-code enumeration in
> **`BLAST-RADIUS-D044-step1.md`**.
>
> **D-046 step 1b round, 2026-10-27 (engineer):** the accepted decision **D-046**
> (final 6-method set) is implemented for the advisory split.  `METHODS` is now
> `("cpe_only", "advisory_only", "advisory_observed", "fusion")`:
>
> * **`advisory_only` is now LEVEL 1** — pure range matching on the folded range
>   (advisory primary, NVD CNA `affected[]` fallback), *symmetric with `cpe_only`*.
>   Removed: the "names a precondition ⇒ abstain (no E6)" branch **and** the E4-first
>   patch tier.  Guards: product identity → range present → version present → match;
>   `Unknown` for every missing input.  It now shares one helper (`_level1`) with
>   `cpe_only`, so the two differ only in the range list they pass.
> * **`advisory_observed` is NEW (LEVEL 2)** = `advisory + E6` = **fusion minus CPE
>   minus patch**: `B` from the folded-advisory range only (no `cpe.json` channel, no
>   E4 target↔patched-build tier — E4 is patch evidence), `P_i` + the canonical
>   conclusion **identical** to `fusion`.  To make that identity structural rather
>   than a copy-paste promise, fusion's tier-4 + branch-a/b block was extracted into
>   `_conclude_level2()` and both methods call it (the only difference left is how
>   `B` is derived).  This is a refactor of the *shared tail* only: `fusion`'s own
>   tier-1/2/3 logic is untouched, and the V6→V7 diff confirms **0** changed
>   `fusion` cells.
>
> No input changed (`cases.json 758324e7…`, `observations.json a1cca6d3…`,
> `advisory_ranges.json 4a8ecfc0…`; mapping `fb1d78ea…`; both snapshot manifests
> unchanged) — `build_inputs.py` was **not** touched.  Fixture **232/232**; **V7
> benchmark run once** into `output/benchmark-v7/` (4 methods, N = 69).  Details, the
> metric table, the exact V6→V7 cell diff and the blast radius are in
> **`NOTE-d046-step1b-2026-10-27.md`**.
>
> **D-044 step 2 round, 2026-10-27 (engineer):** the accepted decision **D-044**
> (step 2 = `patch_only`) is implemented.  `METHODS` is now
> `("cpe_only", "advisory_only", "patch_only", "advisory_observed", "fusion")`.
>
> * **New frozen input** `data/patch_ranges.json` (M4, sha256 `853e73d1…`, 44,886 bytes,
>   32 CVE entries): the **fix-commit → release** mapping.  It is built **offline and
>   deterministically** by `experiments/patch/build_patch_ranges.py` from
>   `experiments/patch/patch_traces.json` (the hand-recorded traces: source URL, exact
>   git/SVN command, observed result).  The method **never** runs git/SVN at evaluation
>   time — it reads the frozen file, exactly like `advisory_ranges.json`.
>   `harness.py` **hash-pins** it (`PATCH_RANGES_SHA256`) and records it in
>   `run-metadata.json`; a mismatch is a hard `HashMismatch`.
> * **Provenance discipline (D-003 clean):** the commit hash comes only from the frozen
>   advisory artifact or an NVD `references[]` entry tagged `Patch`; the *release
>   mapping* is then traced in the product's official public code history
>   (plugins.svn.wordpress.org / develop.svn.wordpress.org / svn.apache.org /
>   github.com/roundcube / git.drupalcode.org).  No lab zip, no reproduction outcome, no
>   case README/PoC artifact and no label is an input.  Result: **18/32 resolved**,
>   **14 `no_fix_commit`**, 0 `untraced` (per-CVE table + commands:
>   `NOTE-patch-traces-2026-10-27.md`).
> * **`patch_only` is LEVEL 1** and shares `_level1` with `cpe_only`/`advisory_only`:
>   same guard order (identity → range present → version present → match), same
>   missing-data semantics, same reason shapes; only the range list differs.  Its range
>   is **upper bound only** (`version < fixed_release`), optionally `line`-scoped where
>   the fix shipped per release line; no lower bound is ever pinned.  `status !=
>   "resolved"` **or** an empty range list ⇒ **Unknown** (`Context.patch_ranges_for`
>   empties the list, so the missing-data guard is structural, not a special case).
> * **`fusion` gains a third tier-2 range channel**, precedence **advisory > patch >
>   cpe** (D-044 step 2).  The patch verdict/provenance is recorded on every case
>   (`tier2_source_verdicts.patch` / `patch_status` / `patch_fixed_release` /
>   `patch_range_artifact`, `provenance.sources.e1_patch`), and an advisory↔patch
>   disagreement is recorded twice: the generic `disagreement` flag plus the specific
>   `advisory_patch_disagreement`.  `advisory_observed` stays "fusion minus CPE minus
>   patch" and does **not** read the patch file (fixture-asserted).
>
> No existing input changed (`cases.json 758324e7…`, `observations.json a1cca6d3…`,
> `advisory_ranges.json 4a8ecfc0…`, mapping `fb1d78ea…`, both snapshot manifests) —
> `build_inputs.py` was **not** touched.  Fixture **260/260** (2 mutation checks: dropping
> the patch channel from fusion's precedence fails 2 checks; ignoring the
> `status != resolved` guard fails 1).  **V8 benchmark run once** into
> `output/benchmark-v8/` (5 methods, N = 69): `cpe_only` / `advisory_only` /
> `advisory_observed` / `fusion` **0 cells changed** (70/70 each), `patch_only` is the new
> column.  Details in **`NOTE-d046-step2-2026-10-27.md`**.
>
> **D-048 round, 2026-10-27 (engineer):** the accepted decision **D-048** (expand patch
> coverage via release-diff commit location) is applied to the **data**, not to the rule.
> The 14 `no_fix_commit` CVEs were re-traced in the products' official public repositories
> by diffing the fixed release against the immediately-prior release (`git log
> <prev>..<fixed>`, `svn diff`, or mapping the advisory's patch file), and each candidate
> commit was verified against the advisory's description before being accepted:
> **32/32 resolved** (18 `advisory_named` + 14 `release_diff_located`), 0 `no_fix_commit`.
> `data/patch_ranges.json` is re-frozen at sha256 **`195c1720…`** (`harness.py`
> `PATCH_RANGES_SHA256` re-pinned) and gains the `provenance_kind` field, which
> `methods.py` now carries through the `patch_only` / `fusion` provenance blocks.  No
> rule, range shape, precedence (`advisory > patch > cpe`) or input changed: `cases.json`,
> `observations.json`, `advisory_ranges.json`, mapping `fb1d78ea…` and both snapshot
> manifests are untouched.  Fixture **266/266** (6 new checks, none loosened).  **V9
> benchmark run once** into `output/benchmark-v9/` (5 methods, N = 69): `patch_only`
> gains exactly **11** decided cells (6 TP / 5 TN, 0 new FP), `cpe_only` /
> `advisory_only` / `advisory_observed` / `fusion` **0 cells changed**.  Details in
> **`NOTE-d048-patch-expansion-2026-10-27.md`**.

> **D-044 step 3, 2026-10-27 (engineer): `nuclei_only` added.**  The real-scanner
> baseline: one public ProjectDiscovery **detection** template per benchmark case,
> run **once** on the lab VM against the case's container on VM loopback
> (`http://127.0.0.1:<port>`), with nuclei **v3.11.1** (binary sha256 `c4958814…`)
> and the templates snapshot **commit `ecfecad2…`** (tarball sha256 `155ba263…`).
> New frozen input `data/nuclei_scan.json` (sha256 `ced9f8f1…`, 70/70 case records,
> rebuilt by `nuclei/build_nuclei_scan.py --check`), new loader
> `harness.load_nuclei_scan()` + coverage gate `check_nuclei_coverage()` in
> `load`/`check`/`benchmark`, `METHODS` = 6, fixture **281/281** (was 266/266; +15
> checks, nothing loosened), benchmark run **once** into `output/benchmark-v10/`
> (5 existing methods 0/350 cells changed).  Coverage: 19/32 CVEs have a template,
> **0** version-matchers, **12** exploit-shaped (therefore not run), 7 runnable;
> 1 match in the whole run.  Details, the safety classification and the honest
> reading of the result: **`NOTE-d046-step3-2026-10-27.md`** and
> **`NOTE-nuclei-coverage-2026-10-27.md`**.

## Layout

```
experiments/methods/
├── build_inputs.py        # Phase A: builds the three method inputs from frozen artifacts
├── versioncmp.py          # version parsing + CPE/advisory/patch range matching (pure)
├── methods.py             # the method set of methods.METHODS (6 since D-044 step 3; pure functions)
├── metrics.py             # D-026/D-027 R5 metric formulas (per case)
├── harness.py             # loader with hash checks, runner, scoring, run metadata
├── data/                  # Phase A outputs (inputs to the methods)
│   ├── cases.json             # M2 — case list + ground-truth labels (labels used only when scoring)
│   ├── observations.json      # M1 — accepted E5/E6 observations per case (verified probes only)
│   ├── advisory_ranges.json   # M3 — normalised advisory ranges (null where not machine-readable)
│   ├── patch_ranges.json      # M4 — fix-commit → release traces (D-044 step 2, hash-pinned)
│   ├── nuclei_scan.json       # M5 — real-scanner results per case (D-044 step 3, hash-pinned)
│   └── build-report.md        # Phase A report: counts, per-CVE case table, quote checks
├── fixture/               # Phase C: synthetic dataset + runner (same code path)
│   ├── fixture_mapping.md     # 13 fake CVEs, D-030 schema
│   ├── fixture_cases.json     # cases + expectations + a metric fixture
│   ├── fixture_observations.json
│   ├── fixture_advisory_ranges.json
│   ├── fixture_patch_ranges.json
│   ├── fixture_nuclei_scan.json  # synthetic scanner input (matched / silent / withheld / no template / no record)
│   ├── fixture_snapshot.json
│   ├── run_fixture.py         # 281 checks; exit 0 only if everything passes
│   └── output/                # fixture predictions/metrics/run metadata + fixture-report.json
├── nuclei/                # D-044 step 3: scanner pins, frozen templates, raw scans, builders
└── output/                # load/check evidence (no benchmark result)
    ├── run-metadata.json      # `harness.py load`: mapping sha256 + snapshot manifest sha256 + counts
    ├── check/check-report.json# `harness.py check`: structural gate on the real inputs
    ├── benchmark/             # V1 benchmark (2026-10-15) — kept for comparison, do not overwrite
    └── benchmark-v2/ … -v10/  # V2 … V10 benchmark runs (one directory per run, never overwritten)
```

## How to run

```bash
cd <repo>
python3 experiments/methods/build_inputs.py            # Phase A (rewrites data/*.json; --check verifies only)
python3 experiments/patch/build_patch_ranges.py --check # patch input == deterministic rebuild of patch_traces.json
python3 experiments/methods/nuclei/build_template_coverage.py --check  # frozen templates still match their sha256
python3 experiments/methods/nuclei/build_nuclei_scan.py            # rebuild data/nuclei_scan.json (--check: verify only)
python3 experiments/methods/fixture/run_fixture.py     # Phase C (must print 281/281 pass)
python3 experiments/methods/harness.py load            # hash checks + enumeration (safe)
python3 experiments/methods/harness.py check           # structural gate on the real inputs (no result emitted)
# each benchmark run goes to its own directory; never overwrite a previous run
python3 experiments/methods/harness.py benchmark --run-benchmark --out experiments/methods/output/benchmark-v2
```

`load` verifies: mapping sha256 = `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb`
(D-030 as amended by D-032/D-033/D-034, by the 2026-10-17 top-up and by **D-042** — 3 probes promoted from
`captures-v4/`, 24917 redirect literal 302 -> "3xx (301/302)"; 32 CVE blocks; 28 verified / 28 pending /
4 needs_control) and **both** snapshot cohorts against their own `manifest.json`
(`data/public-snapshot` 92 hashed artifacts + `data/public-snapshot-2026-10-17` 7 hashed artifacts) —
a mismatch raises `HashMismatch` and nothing is produced.  Every cohort hash is recorded in
`run-metadata.json` under `snapshot.cohorts`.

## Method → rule mapping

| method | evidence used | rule source |
|---|---|---|
| `cpe_only` | `E1` from `cpe.json` (product-filtered) + `E5` | fusion-design §3.1 |
| `advisory_only` | **level 1** — `E1` (**folded** range: advisory normalised range primary → NVD CNA `affected[]` fallback, D-044/D-045 DD-1) + `E5`; pure range matching, no E6/precondition reasoning, no E4 patch tier (shares `_level1` with `cpe_only`) | fusion-design §3.1 + D-046 |
| `patch_only` | **level 1** — `E1` from the **fix-commit → release** traces (`data/patch_ranges.json`, D-044 step 2) + `E5`; pure range matching (upper bound only, line-scoped when needed), no E6, no E4 tier; shares `_level1` with `cpe_only`/`advisory_only`; `status != resolved` ⇒ `Unknown` | D-044 step 2 |
| `advisory_observed` | **level 2** — the same folded range for `B` (that channel only) + `E3` + `E5` + `E6` for `P_i`; canonical conclusion via the shared `_conclude_level2` | D-046 (= fusion − CPE − patch) |
| `fusion` | `E1`–`E6`, tiered; tier-2 range channels = folded advisory + **patch** + cpe (precedence advisory > patch > cpe, D-044 step 2) (+ E4 tier 3); canonical `B` / `P_i` conclusion via the shared `_conclude_level2` | fusion-design §4, §4.1, §4.2, §4.5 (+ D-027 R1/R2, D-045 §2) |
| `nuclei_only` | **real scanner, not a B/P_i method** — reads `data/nuclei_scan.json` only (no mapping / snapshot / advisory / observation): one public nuclei detection template per CVE, run on the case's loopback target. `matched` → `Applicable`; no template / template withheld as exploit-shaped / no match / wrong-state scan → `Unknown`. Can never emit `Not Applicable` | D-044 step 3 + D-046 |

Hard invariants implemented:

* **G7 runtime gate** — a probe produces True/False (or an E5 value) **only** when
  `validation.status == "verified"`; `pending`/`needs_control` → `Unknown`, whatever
  the capture says.  The fixture proves this with deliberately bogus values on a
  `pending` and a `needs_control` probe.
* **Source isolation** — each method reads only its own sources; `cpe_only` never
  reads the advisory, the CNA `affected[]` or the patch traces; `patch_only` never
  reads the advisory/CPE/NVD ranges; `advisory_only`/`advisory_observed`
  never borrow a CPE range (their fallback is the *NVD CNA statement*, not the
  `configurations` CPE tree that `cpe_only`/`fusion` own).
* **Level-1 symmetry (D-046)** — `cpe_only`, `advisory_only` and `patch_only` call one matching
  helper (`_level1`): identical guard order, identical missing-data semantics,
  identical reason shapes; only the range list differs.
* **Level-2 identity (D-046)** — `advisory_observed` and `fusion` call one tier-4 +
  conclusion helper (`_conclude_level2`); they can differ only in `B` (which range
  channels are read) — the fixture asserts the equivalence on every case where the
  folded advisory range decides `B`.
* **Product scoping (B9)** — CPE/NVD ranges are filtered to the case product
  (`vendor:product`), and only `vulnerable != false` entries are used; product
  identity must itself come from accepted HTTP evidence, otherwise the level-1
  methods return `Unknown`.
* **B / P_i separation** — `B` = product identity + `version ∈ range` (precedence
  advisory > cpe for the same assertion+scope) + `E4` patch linkage (`fusion` only);
  `P_i` = all-of the `kind: precondition` conditions of impact path `i`.
  Branch **b** (config-blocked) requires a determined path scope and every path
  `P_i = False` — it does **not** require `B = True`; branch **a** is `B = False`.
  `kind: build` conditions never enter `P_i` (G1).
* **Missing data / conflict is never a negative** — undecidable bounds, a missing
  range record, an unidentified product or a missing folded-advisory range all yield
  `Unknown`; an advisory↔`affected[]` disagreement resolves to the advisory and is
  recorded, never silently dropped.
* **Label isolation** — methods receive a label-free, build-free, config-free case
  view (`harness.case_view` allowlist: `case_id`, `cve_id`, `product_key`,
  `cpe_vendor_product`, `identity_tokens`, `identity_family`); `methods._assert_label_free`
  raises if a label key ever leaks in.  Labels are joined only in `metrics.evaluate`.
* **No fallback to ground truth** anywhere.

## Decisions taken in this implementation (documented, not silent)

1. **Version comparison** (`versioncmp.py`): `release` mode = numeric dotted release
   (`5.0 == 5.0.0`, `1.10 > 1.9`); pre-release suffixes (`-rc1`, `-src`, …) sort
   below the plain release; packaging/distro revisions (`-6ubuntu9`) sort above it
   but a bare upstream version and a revisioned version are **not comparable**
   (`scope_mismatch`) — range matching returns `None`, i.e. the method abstains
   (mechanical R2).  `lex` mode exists for sources that declare lexicographic order.
   CPE `update`/`edition` components are ignored for level-1 matching (the observed
   HTTP token is a plain release token); the CPE `version` component is matched
   exactly (`strict_exact`).
2. **Advisory range normalisation** — each CVE gets a normalised list of range dicts
   plus verbatim quotes that are **verified against the frozen artifact bytes** at
   build time (`extraction_kind`: `affected_versions_block`, `body_sentence`,
   `title_fixed_in`, `fixed_release_statement`, `fixed_version_list`,
   `fixed_version_table`, or `none`).  `null` for the five CVEs the spec names.
   `CVE-2017-1001000` is **not** null: the post has no "Affected versions" block, but
   its body sentence names `4.7` and `4.7.1` explicitly, so the range is the union of
   those two exact releases (quote recorded).  ⚠ the researcher should confirm this
   input decision — see `REPORT-step3.md` "decisions to confirm".
3. **Product identity** — the case carries the CPE `vendor:product` keys for its
   product (collector identity metadata, from `registry.md` product names + the
   snapshot's CPE tokens).  A level-1 conclusion additionally requires an accepted
   (verified) identity observation whose text matches the case's `identity_tokens`
   (plus `identity_family` for Drupal 7 vs 8).
4. **`observations.json`** records one entry per (case, probe) — plus one extra entry
   per *additional condition* a single response carries (the CVE-2024-10924 route
   probe decides both `p_2fa_enabled` and `p_skip_onboarding_route`; R4: 2 extractions
   = 1 request, no second probe).  Verified probes carry the observed value + the
   exact artifact line + extraction rule; `pending`/`needs_control` probes carry
   `observed: null`.  Captures come from the probe artifacts and (since D-034) from
   `experiments/methods/captures-v2/`.  Nothing is extracted from PoC
   logs, DB dumps, attacker listeners, `dpkg -l`, image digests or archive hashes.
   The 5798 "negative observability" probe is recorded as `negative_observability`
   (`predicate_value: null`) so `E5` stays unknown.
5. **Fusion precedence** — folded advisory > cpe for the same assertion + scope
   (D-019 §4.1 + D-045 §2); a disagreement is **reported** in
   `evidence.tier2_source_verdicts` (`disagreement`, `fold_disagreement`) rather than
   hidden.  The old NVD/CPE same-tier conflict branch was removed with `nvd_only`
   (D-044): the `configurations` tree carries the same literals as `cpe.json`, so the
   branch was unreachable in this benchmark (verified on 29/29 version-bearing cases).
6. **`E4` patch linkage** is evaluated **first** and independently of the version/range
   tiers **in `fusion`**: a verified patch condition that is True sets `B = False`
   (branch a) even when the version is hidden or no source has a range scoped to the
   product; a distro fix that is not linked to the observed target is **not** patch
   evidence.  D-046 removed this tier from `advisory_only` (level 1) and never gave it
   to `advisory_observed` (= fusion minus CPE minus patch).
   Conversely, a **missing** range (e.g. the product filter removed every entry) is
   missing data, never "outside the range" → `B = Unknown`.
7. **Metric policy** — see `metrics.py`: `Unresolved` cases are excluded from `N` and
   reported separately; `N/A` on a zero denominator; `F1 = 0` when `TP = 0` and the
   denominator is positive; `U_A` stays in the recall/F1 denominators.
8. **Benchmark gate** — `harness.py benchmark` refuses to run without
   `--run-benchmark`; `harness.py check` executes the methods on the real inputs but
   asserts invariants only, calls **no** metric code and emits no predictions/metrics
   (`metrics_computed: false`).
9. **NVD `affected[]` normalisation (D-045 DD-1)** — mirrors the
   `build_inputs.cna_affected_from_json` precedent: `status == "affected"` only;
   `lessThanOrEqual` → inclusive upper bound, `lessThan` → exclusive; the `version`
   field is the inclusive lower bound and the CVE-5.x `"0"` convention is kept
   verbatim.  An entry whose bound token carries **no digit** (`"unspecified"`,
   `"n/a"`, free-text sentences) is **ignored and recorded**, never coerced into a
   range — this is why CVE-2018-7602's `{"version": "unspecified", "lessThan":
   "7.59"}` contributes nothing (its advisory is non-null, so nothing depends on it).
   `changes[]` is recorded as fixed-version provenance only.

## What this directory deliberately does not do

* No live network access, no re-fetching of CVE data, no lab/VM activity.
* No tuning of cutoffs, ranges, mapping or thresholds after seeing any prediction:
  the fixture is the only place where predictions were inspected in aggregate.
  (The 2026-10-15 fix round compared per-case *predictions* between the pre-fix and
  post-fix states in a scratch directory to confirm the intended effect — no metric
  was computed and no case was re-labelled; see `NOTE-fix-round-2026-10-15.md` §6.)
* No edit of `notes/` (mapping/spec/decisions), `data/public-snapshot/`,
  `experiments/26cve/` (registry/selection-log/case READMEs) or the pilot artifacts.
