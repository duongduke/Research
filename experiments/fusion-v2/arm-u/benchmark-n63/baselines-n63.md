# Arm U N=63 — six frozen v1 baselines re-scored (D-080)

Frozen v1 (D-068) predictions filtered to the 63-case shared-ingress cohort and
re-scored with the frozen `experiments/methods/metrics.py` convention
(unit = case; `Unknown` = `U_A + U_N`).

**No baseline was re-run.** Verdicts are byte-identical to
`baseline/baseline-v1-n65/predictions.json` (sha256
`763f047cc1b336dfdecbd4674da31690c54bdfb077b0eb1fc4ac82a95148ab86`); only the
denominator changed (65 → 63 by dropping the two CVE-2021-42013 cases).

## Cohort

- N = **63** cases (29 Applicable / 34 Not Applicable), 30 distinct CVEs.
- Source IDs: `experiments/fusion-v2/arm-u/verify-gate65/final-63-pass.tsv`
  (sha256 `fc0638ce87c432db62d0f7d132d9afbb0d0760d56a20853779c1d393e5d4841b`).
- Excluded: `CVE-2021-42013__vuln` (`acb`) and `CVE-2021-42013__fixed` (`8am`) —
  `pending-equivalence` / `not_run` (D-080).
- Access path: **hostname-routed ingress** (`http://case-<token>.lab.test:18080`).
  D-069 predictions were produced on the direct-loopback path — the access path
  differs even where build/config is identical.

## Per-method confusion and scores (N=63)

| method | TP | FP | TN | FN_def | U_A | U_N | Unknown | precision | recall | F1 | coverage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `cpe_only` | 13 | 3 | 11 | 0 | 16 | 20 | 36 | 0.8125 | 0.4483 | 0.5778 | 0.4286 |
| `advisory_only` | 12 | 2 | 11 | 0 | 17 | 21 | 38 | 0.8571 | 0.4138 | 0.5581 | 0.3968 |
| `patch_only` | 13 | 2 | 11 | 0 | 16 | 21 | 37 | 0.8667 | 0.4483 | 0.5909 | 0.4127 |
| `advisory_observed` | 8 | 0 | 12 | 0 | 21 | 22 | 43 | 1.0000 | 0.2759 | 0.4324 | 0.3175 |
| `fusion` | 8 | 0 | 13 | 0 | 21 | 21 | 42 | 1.0000 | 0.2759 | 0.4324 | 0.3333 |
| `nuclei_only` | 11 | 0 | 0 | 0 | 18 | 34 | 52 | 1.0000 | 0.3793 | 0.5500 | 0.1746 |

`Unknown` = `U_A + U_N` = `n_abstained`; every row sums to 63.

## D-069 (N=65) reference — not re-scored

| method | TP | FP | TN | U_A | U_N | Unknown | N |
|---|---:|---:|---:|---:|---:|---:|---:|
| `cpe_only` | 14 | 3 | 12 | 16 | 20 | 36 | 65 |
| `advisory_only` | 13 | 2 | 12 | 17 | 21 | 38 | 65 |
| `patch_only` | 14 | 2 | 12 | 16 | 21 | 37 | 65 |
| `advisory_observed` | 8 | 0 | 13 | 22 | 22 | 44 | 65 |
| `fusion` | 8 | 0 | 14 | 22 | 21 | 43 | 65 |
| `nuclei_only` | 11 | 0 | 0 | 19 | 35 | 54 | 65 |

D-069 values are copied from `baseline/baseline-v1-n65/metrics.json`
(sha256 `406e30f80a5331fc8b7fc56bc6d86d6487583a47188928266f5068a9d1b0d587`) for side-by-side
reading only. The N=63 block above is the result for this cohort.

## Reproduce

```bash
python3 experiments/fusion-v2/arm-u/benchmark-n63/build_n63.py
```

Read-only inputs are hashed into `baselines-n63-metrics.json` and
`freeze-manifest-n63-2026-11-09.json`.
