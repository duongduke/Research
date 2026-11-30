# NOTE — D-047 minimal mapping amendment + Arm U regression (V13), 2026-10-29

> Scope of this note: **facts of one execution round only** (mapping amendment → re-freeze →
> Arm U regression). No interpretation of method quality, no Arm S work, no label change.
> Authority: **D-047** (ACCEPTED boundary L1) + **D-058 §4** (`reviews/Chot_hai_ke_hoach_Arm_S_va_thu_tu_trien_khai_2026-10-29.md`,
> sequencing item 1). Predicate list: `notes/d047-minimal-diff-2026-10-29.md` §1.

## 1. Mapping amendment (only `paths[].all_of`)

Removed **exactly six** predicates from `paths[].all_of` (nothing else):

| CVE | removed from `paths.all_of` | path (after) | case-weighted facts |
|---|---|---|---|
| CVE-2020-12625 | `p_browser_executes` | `[p_message_view_auth]` | 2 |
| CVE-2019-6341 | `p_browser_executes_stored_file` | `[p_open_registration_user_picture]` | 1 |
| CVE-2023-5631 | `p_browser_renders_use_data_uri` | `[p_message_view_auth]` | 2 |
| CVE-2024-37383 | `p_victim_click` | `[p_message_view_auth]` | 2 |
| CVE-2020-12640 | `p_attacker_writes_local_php` | `[p_installer_public]` | 3 |
| CVE-2021-29447 | `p_oob_attacker_reachable` | `[p_php8_runtime, p_author_upload]` | 2 |

- Condition **definitions kept** (documentation) with an added note
  `D-047 (2026-10-29): removed from paths.all_of …`; no other key of those conditions changed.
- Machine checks on the edited file: 32 YAML blocks; **33 paths (unchanged)**;
  **(CVE, condition) path pairs 54 → 48** (6 removed, 0 added — computed set difference);
  135 condition definitions (unchanged); 60 probes with status `28 verified / 28 pending / 4 needs_control`
  (unchanged); `observable: false` count 70 (unchanged); `kind: build` still absent from every `paths.all_of`;
  `ranges_by_source` and `method.probes` objects identical to the pre-amendment file for all 32 blocks.
- Header amendment log: new entry `Amendment 2026-10-29 (D-047, thực thi D-058 §4 — CHỈ paths.all_of)` with the
  superseded hash `fb1d78ea…`.

### Hash history (old version preserved)

| Artifact | sha256 |
|---|---|
| `notes/collector-mapping-30cve.md` **before** (D-042) | `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb` |
| byte-identical copy of the old version | `notes/archive/collector-mapping-30cve-D042-fb1d78ea-superseded-2026-10-29.md` (same sha256, `cmp` clean) |
| `notes/collector-mapping-30cve.md` **after** (D-047) | `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` |

`git show HEAD:notes/collector-mapping-30cve.md` = `c186250e…` (D-037), i.e. **git did not hold the
`fb1d78ea…` version**; the archive copy is therefore the record of the pre-amendment file.

## 2. Re-freeze: loaders and derived inputs

- `MAPPING_SHA256` updated in `build_inputs.py` and `harness.py` (docstrings/comments + provenance text;
  no other live code pinned the old hash — grep over `*.py`/`*.sh`/`*.json` found only historical
  `output/benchmark-v5…v12` metadata and regenerated artifacts).
- `build_inputs.py`: `PREVIOUS_BUILD_SHA256` now records the actual preceding (V5/D-042-state) hashes;
  `sources.mapping.decision` (provenance string inside `cases.json`) now names the D-047/D-058 §4 amendment;
  build-report narrative updated to describe **this** build.
- `experiments/methods/README.md` §6 pinned-hash line updated.

### Derived inputs (one rebuild)

| artifact | before (V5/D-042 state) | after (this build) | content |
|---|---|---|---|
| `data/cases.json` | `758324e7…` | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` | differs only in `generated_at_utc` + `sources.mapping` (hash + decision string) |
| `data/observations.json` | `a1cca6d3…` | `f5946923dc1a2c0444e47fed006ede1594961f7497d04abe5187770b01b424d7` | differs only in `generated_at_utc` |
| `data/advisory_ranges.json` | `4a8ecfc0…` | `73426ca1c20fd3dd87953a7edac31f8635ebb6942948b5e0cf8de7b285f75562` | differs only in `generated_at_utc` |

Mechanical proof (not asserted by eye): restoring the previous `generated_at_utc` (and, for `cases.json`,
the previous `sources.mapping` block) into the new documents reproduces the **old files byte-exactly**
(`758324e7…`, `a1cca6d3…`, `4a8ecfc0…`). Counts unchanged: 32 CVE IDs / 70 cases
(32 Applicable, 37 Not Applicable, 1 Unresolved) / 65 accepted observation records from 62 verified-probe
requests / 72 G7 entries / 39 of 70 cases with ≥1 accepted observation / 27 non-null advisory ranges + 5 null.

## 3. Gates before the run

- `python3 harness.py load` → rc 0; mapping `02eede51…` == expected; both snapshot manifests OK (92 + 7
  artifacts, 0 mismatches).
- `python3 harness.py check` → rc 0; `metrics_computed: false`, `benchmark_result_written: false`, 420 records,
  label isolation preserved.
- `python3 harness.py fixture` → **295/295 pass, 0 fail** (no fixture check depended on the removed paths).
- A fixture/real-data assertion that could have moved was checked explicitly: the six predicates are
  `observable: false` / probe `pending`/`needs_control` on every affected case, so `P_i` stays `Unknown`;
  fixed builds stay `B=False` ⇒ branch-a `Not Applicable` (e.g. `CVE-2021-29447__fixed` assertion unchanged).

## 4. Arm U regression run (V13, executed once)

`python3 harness.py benchmark --run-benchmark --out output/benchmark-v13 --scan-version v12`
(scan version pinned to the D-051 baseline so the **only** variable is the mapping).
Output `experiments/methods/output/benchmark-v13/`; V12 directory untouched
(`benchmark-v12/metrics.json 6f306f58…`, `predictions.json 572efe64…`, `run-metadata.json 616137f5…`,
mtimes still 2026-10-28 17:56). Unit = case, N = 69 (70 cases − 1 Unresolved).

### 4.1 Per-cell diff vs V12 — verdict level

- Cells compared: **420 = 6 methods × 70 cases** (V12 minus V13, same case set).
- **Verdict changes: 0.** No `Unknown → Applicable`, no `Applicable → Not Applicable`, nothing.
- Per-method verdict vectors identical for all six methods (`cpe_only`, `advisory_only`, `patch_only`,
  `advisory_observed`, `fusion`, `nuclei_only`).

### 4.2 Per-cell diff vs V12 — evidence level (documented, not a verdict change)

- Records differing in **any** field: **24 = 12 cases × 2 methods** (`advisory_observed` 12, `fusion` 12).
  The four methods that do not consume `paths` (`cpe_only`, `advisory_only`, `patch_only`, `nuclei_only`)
  are byte-identical.
- The 12 cases are exactly the six amended CVEs' cases: `12625__1_4_3`, `12625__1_4_4_fixed`,
  `6341__unresolved`, `5631__vuln`, `5631__fixed`, `37383__vuln`, `37383__fixed`,
  `12640__config_off`, `12640__config_on_vuln`, `12640__config_on_fixed`, `29447__vuln`, `29447__fixed`.
- Machine-checked content of the delta (all 24 records): same paths, same `P_i` value; each path's condition
  list equals the old list **minus the one removed predicate**; all remaining entries identical
  (`value`, `why`, `kind`); `undecided_conditions` = old minus that predicate; every other evidence key
  identical; `reasons` identical after deleting the predicate name. Predicted verdict unchanged in all 24.
- Reason this is expected from the code: `methods.Context.paths()` feeds `paths[].all_of` straight into
  tier-4 `P_i`; each removed predicate was `Unknown` on every case (no probe by design), so `P_i` remains
  `Unknown` before and after. Removal shrinks the *set of undecided conditions*, it cannot flip `P_i`.

### 4.3 Metric block

`metrics.json` is **byte-identical** to V12 (`6f306f588e575660a84974b658409d4757c5eead83ed63a5aee8bce0db685daf`
in both directories). V13 metric block (N = 69):

| method | TP | FP | TN | FN_def | U_A | U_N | precision | recall | F1 | coverage | Unknown |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `cpe_only` | 14 | 3 | 12 | 0 | 18 | 22 | 0.8235 | 0.4375 | 0.5714 | 0.4203 | 0.5797 |
| `advisory_only` | 13 | 2 | 12 | 0 | 19 | 23 | 0.8667 | 0.4062 | 0.5532 | 0.3913 | 0.6087 |
| `patch_only` | 14 | 2 | 12 | 0 | 18 | 23 | 0.8750 | 0.4375 | 0.5833 | 0.4058 | 0.5942 |
| `advisory_observed` | 8 | 0 | 13 | 0 | 24 | 24 | 1.0 | 0.25 | 0.4000 | 0.3043 | 0.6957 |
| `fusion` | 8 | 0 | 14 | 0 | 24 | 23 | 1.0 | 0.25 | 0.4000 | 0.3188 | 0.6812 |
| `nuclei_only` | 11 | 0 | 0 | 0 | 21 | 37 | 1.0 | 0.3438 | 0.5116 | 0.1594 | 0.8406 |

`duplicate_prediction_vectors` = `[]` (unchanged).

### 4.4 Post-run input re-verification

| input | sha256 after the run |
|---|---|
| mapping | `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` |
| `cases.json` | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` |
| `observations.json` | `f5946923dc1a2c0444e47fed006ede1594961f7497d04abe5187770b01b424d7` |
| `advisory_ranges.json` | `73426ca1c20fd3dd87953a7edac31f8635ebb6942948b5e0cf8de7b285f75562` |
| `patch_ranges.json` | `195c172042802444ca54239f394b7bf3ec0f7b948adeded43d1e0cf75c642454` |
| `nuclei_scan_v12.json` | `3d14edfd538cb5e5601d81c1009fa3da3becbf9cb478262f45d1c0f32ee0bbd4` |

`harness.py load` after the run: rc 0, both snapshot manifests OK.

## 5. Conclusion (evidence-bounded)

On Arm U with the identical case set, labels, observations, advisory ranges, patch ranges and Nuclei V12
scan, the six-predicate D-047 amendment is **prediction-neutral at the verdict and metric level**
(0/420 verdict cells, metric block byte-identical) and **evidence-visible** in exactly 24 record-level
fields (12 cases × the two path-consuming methods), where the only change is the disappearance of the
removed predicate from `tier4_paths`/`undecided_conditions`/`reasons`.

Not claimed here: neutrality at a **different** access model (Arm S), neutrality for the removed predicates
themselves as facts, or any statement about method quality. Those belong to the Arm S step.

## 6. What this round did NOT do

- No label / `cases.json` case identity / snapshot / observations value / advisory range / patch range /
  Nuclei input / template / fixture-check change; no rule or `methods.py` change. No fixture check loosened
  (295/295 unchanged from the previous round).
- No second benchmark run; V1–V12 outputs untouched (V12 re-hashed and mtime-checked).
- No Arm S collection, no lab/SSH/Docker activity, no spec (D-055) change.
