# BLAST RADIUS — D-044 step 1 (drop `http_version_only` + `nvd_only`, fold NVD `affected[]` into `advisory_only`)

> **Type:** read-only enumeration, produced **before** any code change (plan
> `plan/PLAN-2026-10-27.md` Mục 1, D-045 prerequisite).
> **Date:** 2026-10-27. **Author:** engineer (implementation subagent).
> **Sources (read only, none edited):** `data/public-snapshot/CVE-*/{cpe,nvd}.json`,
> `data/public-snapshot-2026-10-17/CVE-*/{cpe,nvd}.json`,
> `experiments/methods/data/{advisory_ranges,cases,observations}.json`,
> `notes/collector-mapping-30cve.md` (sha256 `fb1d78ea…`, untouched).
> **Method:** `harness.load_snapshot()` (both manifests verified) + `versioncmp`
> normalisation; per-case observed versions come from the accepted
> `observations.json` and the E5 rule (`Context.e5`). Scratch scripts lived outside
> the repo (`/tmp/opencode/blast_radius*.py`); this file is the reproducible summary.

**Tóm tắt (VI).** `cpe.json` **trùng khít** cây `configurations` của NVD ở **32/32**
CVE (cùng tập literal) và cho **cùng verdict** ở **29/29** ca có version → kênh
`nvd` cũ đúng là bản sao của `cpe`. `affected[]` **có cấu trúc** (parse được thành
dải) ở **14/32** CVE, **free-text** ở **8/32**, **`n/a`** ở **10/32**
(con số "22/32" trong plan/D-045 đếm "không phải `n/a`", không phải "parse được").
Trong **5 CVE có advisory null**, chỉ **CVE-2024-10924** có `affected[]` cấu trúc →
fold chỉ đổi được dự đoán ở **1 ô** (`9.1.2` fixed: `Unknown → Not Applicable`).
Ngoài ra fold làm lộ **3 chỗ `configurations` ≠ `affected[]`**: 32243 (off-by-one
5.7.1), 5631 (NVD ghi `1.4.0 < 1.5.14` — sai dòng, đúng ra `< 1.4.15`), 24917
(`affected[]` = `1.9.1 < 1.9.1`, dải rỗng), cộng 28000 (`< 6.4` vs `≤ 6.3.0.1`) và
10924 (`< 9.1.2` vs `≤ 9.1.1.1`) là khác biên nhưng tương đương trên version quan sát.

---

## 1. Headline measurements

| Measurement | Result |
|---|---|
| CVEs / cases | 32 / 70 |
| `cpe.json` literal set == NVD `configurations` vulnerable `cpeMatch` literal set | **32 / 32** |
| cases with an E5 version where `cpe.json` verdict == `configurations` verdict | **29 / 29** (0 differences; 41 cases have no E5 version) |
| `affected[]` **structured** (a `versionType` + `lessThan`/`lessThanOrEqual`/structured `version`, parseable) | **14 / 32** |
| `affected[]` **free-text only** (a `version` string with no `versionType`/`lessThan*`, or a non-numeric bound) | **8 / 32** |
| `affected[]` **`n/a`** (`{"version": "n/a", "status": "affected"}`) | **10 / 32** |
| advisory range **null** | **5 / 32** (10692, 8942, 25213, 44026, 10924) |
| advisory null **and** `affected[]` structured (fold can decide a new cell) | **1 / 32** (10924) |
| CVEs where `configurations` and `affected[]` differ **structurally** | 7 (see §4) |
| CVEs where they differ **on an observed case version** | **1** (24917, `1.9`) |

### 1.1 Correction to the "22/32 structured" figure in the plan / D-045

The plan §4 and D-045 `Evidence` say "`affected[]` has structure in **22/32** CVE,
**10** are `n/a`". Measured against the frozen snapshot:

- **10** CVEs have literally `{"version": "n/a", "status": "affected"}`
  (3704, 3440, 1001000, 10692, 8942, 12625, 12640, 12641, 25213, 44026) — this matches.
- **22** CVEs have a *non-`n/a`* `version` string — this is where the 22 comes from.
- But only **14** of those 22 are **parseable** CVE-5.x-style entries
  (7602, 6340, 6341, 24917, 23752, 2745, 32243, 3460, 5631, 5798, 6553, 10924,
  28000, 37383). The other **8** are **free-text** version strings that the frozen
  DD-1 rule must **ignore** (7600, 13671, 23017, 29447, 41773, 42013, 21661, 28121).

This does not change the decision or the fold's effect (free-text and `n/a` are both
ignored), but the D-045 evidence sentence overstates machine-readability. Recorded
here rather than silently corrected in `DECISIONS.md` (researcher's call).

---

## 2. Per-CVE table

`configurations` is scoped to the case product (`vendor:product` of the case's
`cpe_vendor_product`) — the exact filter `Context.cpe_ranges()` applies. Ranges are
shown as `>=a <b` (exclusive end) / `>=a <=b` (inclusive end) / `= v` (exact).

| CVE | case | `configurations` (CPE, case product) | `affected[]` | `affected[]` ranges | advisory range |
|---|---:|---|---|---|---|
| `CVE-2014-3704` | 2 | drupal:drupal >=7.0 <7.32 | n/a | — | line 7 < 7.32 |
| `CVE-2015-3440` | 2 | wordpress:wordpress <=4.2 | n/a | — | <4.2.1 |
| `CVE-2017-1001000` | 2 | wordpress:wordpress = 4.7; = 4.7.1; = 4.7.2 | n/a | — | = 4.7; = 4.7.1 |
| `CVE-2018-7600` | 2 | drupal:drupal <=7.57; >=8.0.0 <8.3.9; … (+2 more) | free-text | — | line 7 < 7.58; >=8.0.0 <8.3.9; … (+2 more) |
| `CVE-2018-7602` | 2 | drupal:drupal >=7.0 <7.59; >=8.4.0 <8.4.8; >=8.5.0 <8.5.3 | free-text¹ | — | line 7 < 7.59; >=8.0.0 <8.4.8; >=8.5.0 <8.5.3 |
| `CVE-2019-10692` | 2 | codecabin:wp_go_maps <7.11.18 | n/a | — | **null** |
| `CVE-2019-6340` | 4 | drupal:drupal >=8.5.0 <8.5.11; >=8.6.0 <8.6.10 | structured | >=8.5 <8.5.11; >=8.6 <8.6.10 | >=8.0.0 <8.5.11; >=8.6.0 <8.6.10 |
| `CVE-2019-6341` | 1 | drupal:drupal >=7.0 <7.65; >=8.5.0 <8.5.14; >=8.6.0 <8.6.13 | structured² | >=Drupal 7 <7.65; >=Drupal 8.6 <8.6.13; >=Drupal 8.5 <8.5.14 | line 7 < 7.65; >=8.0.0 <8.5.14; >=8.6.0 <8.6.13 |
| `CVE-2019-8942` | 2 | wordpress:wordpress <4.9.9; = 5.0 (×9) | n/a | — | **null** |
| `CVE-2020-12625` | 2 | roundcube:webmail <1.4.4 | n/a | — | line 1.4 < 1.4.4; line 1.3 < 1.3.11; line 1.2 < 1.2.10 |
| `CVE-2020-12640` | 3 | roundcube:webmail >=1.2.0 <1.2.10; >=1.3.0 <1.3.11; >=1.4.0 <1.4.4 | n/a | — | line 1.4 < 1.4.4; line 1.3 < 1.3.11; line 1.2 < 1.2.10 |
| `CVE-2020-12641` | 3 | roundcube:webmail >=1.2.0 <1.2.10; >=1.3.0 <1.3.11; >=1.4.0 <1.4.4 | n/a | — | line 1.4 < 1.4.4; line 1.3 < 1.3.11; line 1.2 < 1.2.10 |
| `CVE-2020-13671` | 3 | drupal:drupal >=7.0 <7.74; >=8.8.0 <8.8.11; … (+2 more) | free-text | — | line 7 < 7.74; >=8.0.0 <8.8.11; … (+2 more) |
| `CVE-2020-25213` | 2 | filemanagerpro:file_manager <6.9 | n/a | — | **null** |
| `CVE-2021-23017` | 1 | f5:nginx >=0.6.18 <1.20.1 | free-text | — | lt 1.18.0-6ubuntu9 |
| `CVE-2021-24917` | 2 | wpserveur:wps_hide_login <1.9.1 | structured³ | >=1.9.1 <1.9.1 | <1.9.1 |
| `CVE-2021-29447` | 2 | wordpress:wordpress >=5.6.0 <5.7.1 | free-text | — | >=5.6 <5.7.1 |
| `CVE-2021-41773` | 3 | apache:http_server = 2.4.49 | free-text | — | = 2.4.49 |
| `CVE-2021-42013` | 2 | apache:http_server = 2.4.49; = 2.4.50 | free-text | — | = 2.4.49; = 2.4.50 |
| `CVE-2021-44026` | 2 | roundcube:webmail <1.3.17; >=1.4.0 <1.4.12 | n/a | — | **null** |
| `CVE-2022-21661` | 2 | wordpress:wordpress >=3.7 <3.7.37; >=3.8 <3.8.37; … (+20 more) | free-text | — | >=3.7 <5.8.3 |
| `CVE-2023-23752` | 2 | joomla:joomla\! >=4.0.0 <4.2.8 | mixed⁴ | >=4.0.0 <=4.2.7 | >=4.0.0 <=4.2.7 |
| `CVE-2023-2745` | 2 | wordpress:wordpress <4.1.38; = 6.2; … (+20 more) | structured | >=0 <4.1.38; >=4.2 <4.2.35; … (+20 more) | line 6.2 < 6.2.1 (out-of-line=Unknown) |
| `CVE-2023-28121` | 2 | automattic:* >=4.8.0 <4.8.2; >=5.0.0 <5.0.4; … (+7 more) | free-text | — | >=4.8.0 <4.8.2; >=4.9.0 <4.9.1; … (+7 more) |
| `CVE-2023-32243` | 2 | wpdeveloper:essential_addons_for_elementor >=5.4.0 <5.7.1 | structured | >=5.4.0 <=5.7.1 | >=5.4.0 <=5.7.1 |
| `CVE-2023-3460` | 2 | ultimatemember:ultimate_member <2.6.7 | structured | >=0 <2.6.7 | <2.6.7 |
| `CVE-2023-5631` | 2 | roundcube:webmail <1.4.15; >=1.5.0 <1.5.5; >=1.6.0 <1.6.4 | structured⁵ | >=1.6.0 <1.6.3; >=1.5.0 <1.5.4; >=1.4.0 <1.5.14 | >=1.6.0 <1.6.4 |
| `CVE-2023-5798` | 2 | fastlinemedia:assistant <1.4.4 | structured | >=0 <1.4.4 | <1.4.4 |
| `CVE-2023-6553` | 3 | backupbliss:backup_migration <=1.3.7 | structured | >=0 <=1.3.7 | >=0 <=1.3.7 |
| `CVE-2024-10924` | 3 | really-simple-plugins:really_simple_security >=9.0.0 <9.1.2 | structured⁶ | >=9.0.0 <=9.1.1.1 (×4 identical) | **null** |
| `CVE-2024-28000` | 2 | litespeedtech:litespeed_cache >=1.9 <6.4 | structured⁷ | >=0 <=6.3.0.1; >=1.9 <=6.3.0.1 | <=6.3.0.1 |
| `CVE-2024-37383` | 2 | roundcube:webmail <1.5.7; >=1.6.0 <1.6.7 | mixed⁸ | >=0 <1.5.7; >=1.6.0 <1.6.7 (×2 entries) | line 1.5 < 1.5.7 |

Footnotes (all measured in the snapshot):

1. `7602` has `versionType: custom` **but every lower bound is the literal
   `"unspecified"`** (`{"version": "unspecified", "lessThan": "7.59"}` …). A bound with
   no digit is **not machine-readable** → the fold ignores the entry (never guesses a
   lower bound). Advisory is non-null, so no decision depends on it.
2. `6341` lower bounds are `"Drupal 7"`, `"Drupal 8.6"`, `"Drupal 8.5"` (contain a
   digit, parse as 7 / 8.6 / 8.5). Advisory non-null → provenance only.
3. `24917` `affected[]` = `{version: "1.9.1", lessThan: "1.9.1"}` → **empty interval**
   (`1.9.1 ≤ v < 1.9.1`). Structurally parseable, semantically degenerate.
4. `23752` has two `affected` blocks: a free-text `"4.0.0-4.2.7"` (ignored) and a
   structured `4.0.0 ≤ v ≤ 4.2.7` (same as the advisory and the CPE range).
5. `5631` `affected[]` says `1.4.0 < 1.5.14` (the `1.4.15` fixed release is not the
   bound NVD wrote), plus `1.5.0 < 1.5.4` and `1.6.0 < 1.6.3`, with `1.5.5`, `1.5.15`,
   `1.6.4` as explicit `status: unaffected`. See §4.
6. `10924` has **4 `affectedData` entries** (WordPress.org plugin + 3 commercial
   product names) — all the **same** `9.0.0 ≤ v ≤ 9.1.1.1` range; union is unambiguous.
7. `28000` has two entries (`≥0 ≤6.3.0.1`, `≥1.9 ≤6.3.0.1`) and `changes: [{at: 6.4}]`.
8. `37383` has an `n/a` block (ignored) and two structured blocks (identical ranges).

---

## 3. The five null-range advisories (D-045's measured claim)

| CVE | cases | `affected[]` | folded range (DD-1) | cases with E5 version | effect of the fold |
|---|---:|---|---|---|---|
| `CVE-2019-10692` | 2 | **n/a** | — (no fallback) | 0 (`no_capture`) | none — `Unknown` either way |
| `CVE-2019-8942` | 2 | **n/a** | — (no fallback) | 2 (5.0 / 5.0.1) | none — `Unknown` stays `Unknown` |
| `CVE-2020-25213` | 2 | **n/a** | — (no fallback) | 0 (`no_capture`) | none |
| `CVE-2021-44026` | 2 | **n/a** | — (no fallback) | 0 (`no_capture`) | none |
| `CVE-2024-10924` | 3 | **structured** `9.0.0 ≤ v ≤ 9.1.1.1` | `9.0.0 ≤ v ≤ 9.1.1.1` | 3 (9.1.1.1 / 9.1.1.1 / 9.1.2) | **1 cell**: `9_1_2_2fa_on_fixed` `Unknown → Not Applicable (a)` |

So the plan's claim holds: **only 10924 gains an `affected[]` fallback**. The other
four stay `Unknown` because `affected[]` is `n/a` and missing data is never a
negative. (`8942` is the interesting near-miss: it *does* have observed versions
5.0 / 5.0.1, but its `affected[]` is `n/a`, so the fold has nothing to add.)

For 10924 the fallback agrees with the CPE verdict on every observed version
(9.1.1.1 → in range both; 9.1.2 → out of range both), so the fold changes
`advisory_only` (which had no range at all) but **not** `fusion` (which already
decided from CPE/configurations).

---

## 4. Where `configurations` ≠ `affected[]`

### 4.1 Behavioural difference on an observed case version

| CVE | case | version | CPE/configurations verdict | `affected[]` verdict | notes |
|---|---|---|---|---|---|
| `CVE-2021-24917` | `__vuln` | 1.9 | **True** (`< 1.9.1`) | **False** (empty range `1.9.1 ≤ v < 1.9.1`) | advisory is **non-null** (`< 1.9.1`) → advisory wins, so no prediction changes. Recorded as a genuine advisory↔`affected[]` disagreement in the fold evidence. |

No other CVE disagrees on a version that a case actually observes (29 cases carry an
E5 version; 0 further disagreements).

### 4.2 Structural difference (no observed case on the differing version)

| CVE | `configurations` | `affected[]` | nature |
|---|---|---|---|
| `CVE-2023-32243` | `5.4.0 ≤ v < 5.7.1` | `5.4.0 ≤ v ≤ 5.7.1` | **off-by-one confirmed**: CPE excludes 5.7.1, NVD `affected[]`/advisory include it, fixed = 5.7.2 (`changes[0].at`) |
| `CVE-2023-5631` | `<1.4.15`; `1.5.0≤v<1.5.5`; `1.6.0≤v<1.6.4` | `1.4.0 ≤ v < 1.5.14`; `1.5.0 ≤ v < 1.5.4`; `1.6.0 ≤ v < 1.6.3` | **NVD internal inconsistency**: `1.4.0 < 1.5.14` spans the whole 1.5.0–1.5.13 line; also `1.5.4`/`1.6.3` instead of `1.5.5`/`1.6.4`. Advisory is 6-line only (non-null) → advisory wins where it applies |
| `CVE-2024-28000` | `1.9 ≤ v < 6.4` | `0 ≤ v ≤ 6.3.0.1` (and `1.9 ≤ v ≤ 6.3.0.1`) | different boundary representation (`< 6.4` vs `≤ 6.3.0.1`); `changes[0].at = 6.4` |
| `CVE-2024-10924` | `9.0.0 ≤ v < 9.1.2` | `9.0.0 ≤ v ≤ 9.1.1.1` | different boundary (`< 9.1.2` vs `≤ 9.1.1.1`); no observed version between them |
| `CVE-2023-23752` | `4.0.0 ≤ v < 4.2.8` | `4.0.0 ≤ v ≤ 4.2.7` | equivalent |
| `CVE-2023-6553` | `v ≤ 1.3.7` | `0 ≤ v ≤ 1.3.7` | equivalent |
| `CVE-2019-6340` | `8.5.0 ≤ v < 8.5.11`; `8.6.0 ≤ v < 8.6.10` | `8.5 ≤ v < 8.5.11`; `8.6 ≤ v < 8.6.10` | equivalent (bare-line lower bound) |

---

## 5. `cpe.json` vs the NVD `configurations` tree — the tier-2 redundancy check

This is the evidence for D-045 §2's expectation that replacing the old `nvd`
channel with the folded advisory is **behaviour-preserving**:

- For all **32** CVEs the set of vulnerable `cpeMatch` literals in
  `nvd.json → configurations` is **identical** to the `cpe.json` `cpe_match`
  literal set (`cpe.json` is a derived extraction of the same tree). Normalised
  range sets (`versioncmp.normalise_cpe_entry`) are identical too.
- For the **29** cases that have an E5 version (the only cases that can reach
  tier 2), `match_ranges(version, cpe_ranges)` and
  `match_ranges(version, nvd_configurations_ranges)` agree in **29/29** cases.
  Therefore the old `nvd_verdict != cpe_verdict` conflict branch was **unreachable**
  in this benchmark, and its removal cannot change a prediction.
- New tier-2 sources = folded advisory (advisory primary, `affected[]` fallback) +
  CPE. Folded advisory ≠ old advisory only when the advisory range is `None`/empty
  and `affected[]` is structured, i.e. **only CVE-2024-10924**, where the fallback
  verdict equals the CPE verdict on all three observed versions. → **expected fusion
  diff = 0 cells** (to be verified by the V5→V6 diff, not assumed).

---

## 6. Expected prediction effects of step 1 (pre-run arithmetic, to be measured)

| method | expected V5→V6 change | reason |
|---|---|---|
| `http_version_only` | column **removed** | was `_level1(source="cpe")` — byte-identical vector to `cpe_only` (V5 `duplicate_prediction_vectors` = `[cpe_only, nvd_only, http_version_only]`) |
| `nvd_only` | column **removed** | read `configurations` CPE = the same tree as `cpe.json` (§5) |
| `cpe_only` | **0 cells** | code path unchanged |
| `advisory_only` | **1 cell**: `CVE-2024-10924__9_1_2_2fa_on_fixed` `Unknown → Not Applicable` | advisory null → `affected[]` fallback `9.0.0 ≤ v ≤ 9.1.1.1`; observed 9.1.2 is out of range |
| `fusion` | **0 cells** (to verify) | see §5 |

No other CVE has an advisory-null-with-structured-`affected[]` combination, and no
`affected[]` fallback contradicts CPE on an observed version, so no further cell can
move without a code defect.

---

## Appendix A — multi-branch ranges (full lists)

**CVE-2023-2745** (`affected[]`, 22 spans, union):
`≥0 <4.1.38`; `≥4.2 <4.2.35`; `≥4.3 <4.3.31`; `≥4.4 <4.4.30`; `≥4.5 <4.5.29`;
`≥4.6 <4.6.26`; `≥4.7 <4.7.26`; `≥4.8 <4.8.22`; `≥4.9 <4.9.23`; `≥5.0 <5.0.19`;
`≥5.1 <5.1.16`; `≥5.2 <5.2.18`; `≥5.3 <5.3.15`; `≥5.4 <5.4.13`; `≥5.5 <5.5.12`;
`≥5.6 <5.6.11`; `≥5.7 <5.7.9`; `≥5.8 <5.8.7`; `≥5.9 <5.9.6`; `≥6.0 <6.0.4`;
`≥6.1 <6.1.2`; `≥6.2 <6.2.1`.
CPE `configurations` carries the same 22 lines, except the 6.2 line is the exact match
`= 6.2` (equivalent to `≥6.2 <6.2.1` for released versions).
Advisory = `line 6.2 < 6.2.1` (+`out_of_scope: unknown`), i.e. **narrower** than
`affected[]`; advisory is non-null → advisory wins, `affected[]` is provenance.

**CVE-2022-21661** (`configurations`, 22 WP branches + fedora/debian):
`≥3.7 <3.7.37`; `≥3.8 <3.8.37`; `≥3.9 <3.9.35`; `≥4.0 <4.0.34`; `≥4.1 <4.1.34`;
`≥4.2 <4.2.31`; `≥4.3 <4.3.27`; `≥4.4 <4.4.26`; `≥4.5 <4.5.25`; `≥4.6 <4.6.22`;
`≥4.7 <4.7.22`; `≥4.8 <4.8.18`; `≥4.9 <4.9.19`; `≥5.0 <5.0.15`; `≥5.1 <5.1.12`;
`≥5.2 <5.2.14`; `≥5.3 <5.3.11`; `≥5.4 <5.4.9`; `≥5.5 <5.5.8`; `≥5.6 <5.6.7`;
`≥5.7 <5.7.5`; `≥5.8 <5.8.3`. `affected[]` = free-text `"< 5.8.3"` → ignored.

**CVE-2023-28121** (advisory, 9 branches): `≥4.8.0 <4.8.2`; `≥4.9.0 <4.9.1`;
`≥5.0.0 <5.0.4`; `≥5.1.0 <5.1.3`; `≥5.2.0 <5.2.2`; `≥5.3.0 <5.3.1`;
`≥5.4.0 <5.4.1`; `≥5.5.0 <5.5.2`; `≥5.6.0 <5.6.2`. `affected[]` = free-text
`"Fixed version 5.6.2"` → ignored.

## Appendix B — `changes[]` (fixed-version provenance, never a range)

Only two `versions[]` entries carry `changes[]`:

| CVE | entry | `changes` | used as |
|---|---|---|---|
| `CVE-2023-32243` | `5.4.0 ≤ v ≤ 5.7.1` | `[{at: 5.7.2, status: unaffected}]` | provenance only (fixed 5.7.2); the range comes from `lessThanOrEqual 5.7.1` |
| `CVE-2024-28000` | `0 ≤ v ≤ 6.3.0.1` | `[{at: 6.4, status: unaffected}]` | provenance only (fixed 6.4); the range comes from `lessThanOrEqual 6.3.0.1` |

Ignored `affected[]` entries (non-`affected` status) exist only in `CVE-2023-5631`
(`1.5.5`, `1.5.15`, `1.6.4` as `unaffected`) — they are never turned into a range.
