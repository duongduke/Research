# Step 3 / Phase A — build report (cases, observations, advisory ranges)

Generated: 2026-10-29T14:54:51Z by `experiments/methods/build_inputs.py`.

## Case enumeration

- `n_unique_cves` = **32** (31 resolved + 1 Unresolved: CVE-2019-6341)
- `n_cases` = **70**
  - Applicable: 32
  - Not Applicable: 37
  - Unresolved: 1
- cases excluded from the metric denominator (Unresolved): 1

## Cases per CVE

| CVE | n_cases | labels |
|---|---|---|
| CVE-2021-41773 | 3 | Applicable, Not Applicable, Not Applicable |
| CVE-2019-6340 | 4 | Applicable, Applicable, Not Applicable, Not Applicable |
| CVE-2024-10924 | 3 | Applicable, Not Applicable, Not Applicable |
| CVE-2020-12625 | 2 | Applicable, Not Applicable |
| CVE-2014-3704 | 2 | Applicable, Not Applicable |
| CVE-2015-3440 | 2 | Applicable, Not Applicable |
| CVE-2017-1001000 | 2 | Applicable, Not Applicable |
| CVE-2018-7600 | 2 | Applicable, Not Applicable |
| CVE-2018-7602 | 2 | Applicable, Not Applicable |
| CVE-2019-10692 | 2 | Applicable, Not Applicable |
| CVE-2019-6341 | 1 | Unresolved |
| CVE-2019-8942 | 2 | Applicable, Not Applicable |
| CVE-2020-12640 | 3 | Not Applicable, Applicable, Not Applicable |
| CVE-2020-12641 | 3 | Not Applicable, Applicable, Not Applicable |
| CVE-2020-13671 | 3 | Not Applicable, Applicable, Not Applicable |
| CVE-2020-25213 | 2 | Applicable, Not Applicable |
| CVE-2021-23017 | 1 | Not Applicable |
| CVE-2021-24917 | 2 | Applicable, Not Applicable |
| CVE-2021-29447 | 2 | Applicable, Not Applicable |
| CVE-2021-42013 | 2 | Applicable, Not Applicable |
| CVE-2021-44026 | 2 | Applicable, Not Applicable |
| CVE-2022-21661 | 2 | Applicable, Not Applicable |
| CVE-2023-2745 | 2 | Applicable, Not Applicable |
| CVE-2023-28121 | 2 | Applicable, Not Applicable |
| CVE-2023-32243 | 2 | Applicable, Not Applicable |
| CVE-2023-3460 | 2 | Applicable, Not Applicable |
| CVE-2023-5631 | 2 | Applicable, Not Applicable |
| CVE-2023-5798 | 2 | Applicable, Not Applicable |
| CVE-2024-28000 | 2 | Applicable, Not Applicable |
| CVE-2024-37383 | 2 | Applicable, Not Applicable |
| CVE-2023-23752 | 2 | Applicable, Not Applicable |
| CVE-2023-6553 | 3 | Applicable, Applicable, Not Applicable |

## Observations

- accepted observation records: 65 (from 62 verified-probe requests; 3 additional condition(s) extracted from a shared response, R4)
- G7 (pending/needs_control -> Unknown) entries recorded: 72
- cases with at least one accepted observation: 39 / 70

## Advisory ranges

- non-null normalised ranges: 27
- null (no machine-readable range): CVE-2019-10692, CVE-2019-8942, CVE-2020-25213, CVE-2021-44026, CVE-2024-10924

All advisory quotes were verified against the frozen artifact bytes at build time.

## Artifact hashes (sha256 of the files as written)

| artifact | sha256 |
|---|---|
| `experiments/methods/data/cases.json` | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` |
| `experiments/methods/data/observations.json` | `f5946923dc1a2c0444e47fed006ede1594961f7497d04abe5187770b01b424d7` |
| `experiments/methods/data/advisory_ranges.json` | `73426ca1c20fd3dd87953a7edac31f8635ebb6942948b5e0cf8de7b285f75562` |
| `notes/collector-mapping-30cve.md` (D-030, amended D-032/D-033/D-034 + 2026-10-17 top-up = 32 CVE; **D-042** 3 probes verified, 28/28/4; **D-047/D-058 §4** 6 group-A predicates removed from `paths.all_of`) | `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` |
| `data/public-snapshot/manifest.json` (frozen D-026, 2026-10-11 cohort) | `854853ec2ca083a1f779da22debc4413131fe3695aa32e2fff01649f1d227bf7` |
| `data/public-snapshot-2026-10-17/manifest.json` (D-035 top-up cohort) | `ae334955768e6cf18f6be14d7f2fabaaaa04dfd86558645f5cd23bed99353679` |

`generated_at_utc` is embedded in each JSON document, so re-running this script yields a different byte hash even when nothing else changes; the documents were compared with `generated_at_utc` stripped to establish semantic equality.

This build carries the **D-047 / D-058 §4 (2026-10-29)** mapping amendment: the six group-A exploitation-side predicates (`p_browser_executes`, `p_browser_executes_stored_file`, `p_browser_renders_use_data_uri`, `p_victim_click`, `p_attacker_writes_local_php`, `p_oob_attacker_reachable`) were removed from `paths[].all_of` only; the condition definitions stay as documentation, and no probe, `observable`, `false_when`, version range, build/sink condition or label changed. Derived-input expectation: **all three artifacts are semantically unchanged** — `cases.json` differs only in `generated_at_utc` + the `sources.mapping` provenance block, `observations.json`/`advisory_ranges.json` only in `generated_at_utc` (their bytes apart from that field were compared against the V5/D-042 build). The amendment is exercised at runtime from the mapping itself (`methods.Context.paths`), so predictions are expected to be prediction-neutral in Arm U — measured, not assumed, by the V13 regression.

### Previous build (V5/D-042 state, 2026-10-25), for traceability

| artifact | sha256 (previous) |
|---|---|
| `experiments/methods/data/cases.json` | `758324e7f4719af7e318bf29edab41f58b09f222f620fa87853f507a5c6bd50a` |
| `experiments/methods/data/observations.json` | `a1cca6d316e7d2110db783340a70cf9a31304b37a7af33aae2e16c4034aadf60` |
| `experiments/methods/data/advisory_ranges.json` | `4a8ecfc0eb943ffb1003a805e407dd3244c9cb427a17b9109e6313434bfbe271` |