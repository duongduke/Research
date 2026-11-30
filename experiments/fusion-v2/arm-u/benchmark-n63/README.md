# `benchmark-n63` — Arm U N=63 freeze + frozen-v1 baseline re-score (D-080)

> **Evaluator-side artifact.** Contains token → case/container mapping. Do not hand to the scanner.

- **Decision:** D-080 (ACCEPTED 2026-11-09, user-directed) — one Arm U pass on
  **63 cases** through the shared hostname-routed ingress.
- **Date:** 2026-11-09.
- **Access path:** `http://case-<token>.lab.test:18080/` (lab nginx on
  `127.0.0.1:80`, Host-routed to the per-case clone backend; unknown Host → 421).
- **Scope of this artifact:** freeze the cohort/state/tool scope **before** the
  run, and re-score the **six frozen v1 baselines** offline on the same 63 IDs.
  No benchmark was executed here; no method was re-run.

## Files

| file | meaning |
|---|---|
| `freeze-manifest-n63-2026-11-09.json` | cohort (63 case entries), exclusions, lab state, config hashes, tool scope, method config |
| `baselines-n63-metrics.json` | per-method confusion + scores on N=63 (same shape/convention as D-069 `metrics.json`), with provenance and a clearly-labelled N=65 reference block |
| `baselines-n63.md` | one-row-per-method table (TP/FP/TN/Unknown) |
| `predictions-n63.json` | frozen v1 verdicts filtered to the 63 IDs (audit trail; byte-identical verdicts) |
| `build_n63.py` | deterministic generator for all of the above |

## Cohort derivation

`65 scored D-068 cases − 2 CVE-2021-42013 cases = 63`
(`29 Applicable / 34 Not Applicable`, 30 distinct CVEs).

- Source: `experiments/fusion-v2/arm-u/verify-gate65/final-63-pass.tsv`
  sha256 `fc0638ce87c432db62d0f7d132d9afbb0d0760d56a20853779c1d393e5d4841b`
  (63 unique tokens, 63 unique case_ids, every row `PASS`, no `CVE-2021-42013__*`).
- Per-case gate logs: `experiments/fusion-v2/arm-u/verify-gate65/logs/<token>.log`.
- `CVE-2019-6341__unresolved` (`9k3`) is **non-scored** (D-024) and was never in
  the 65 scored cohort; it is not an exclusion of this pass.

## Excluded (recorded, not suppressed)

| token | case_id | status | run | evidence |
|---|---|---|---|---|
| `acb` | `CVE-2021-42013__vuln` | `pending-equivalence` | `not_run` | `experiments/fusion-v2/arm-u/verify-gate65/evidence/acb-42013-encodings.txt` |
| `8am` | `CVE-2021-42013__fixed` | `pending-equivalence` | `not_run` | `experiments/fusion-v2/arm-u/verify-gate65/evidence/8am-42013-fixed.txt` |

Reason: nginx rejects the double-encoded `%%32%65` traversal at URI parse time
(`400` before proxying). The only encoding that reproduces CVE-2021-42013 on
Apache is therefore not observable through the shared ingress; the D-078.2
marker-equivalence check fails (ingress response ≠ direct-Apache response). The
historical D-069 label is kept as reference and is **not** applied to this cohort.

## Baseline re-score (N=63)

The six methods are the **frozen D-068 v1 predictions**
(`experiments/fusion-v2/baseline/baseline-v1-n65/predictions.json`, sha256 `763f047c…`), filtered to
the 63 case IDs. **No baseline was re-run**; only the denominator changed
(65 → 63). Confusion/scores are recomputed with the frozen
`experiments/methods/metrics.py` (D-026/D-027 R5): unit = case,
`Unknown = U_A + U_N`, `recall` keeps `U_A` in the denominator.

| method | TP | FP | TN | Unknown |
|---|---:|---:|---:|---:|
| `cpe_only` | 13 | 3 | 11 | 36 |
| `advisory_only` | 12 | 2 | 11 | 38 |
| `patch_only` | 13 | 2 | 11 | 37 |
| `advisory_observed` | 8 | 0 | 12 | 43 |
| `fusion` | 8 | 0 | 13 | 42 |
| `nuclei_only` | 11 | 0 | 0 | 52 |

Full precision/recall/F1/coverage: `baselines-n63.md` /
`baselines-n63-metrics.json`.

## Access-path difference vs D-069

D-069 (`baseline-v1-n65/`) predictions were produced on the **direct-loopback**
access path (per-case `127.0.0.1:<port>`). This cohort is defined on the
**hostname-routed ingress**. The access path differs even where the case
build/config is identical, so N=63 scores are not a like-for-like replacement
for D-069; the N=65 reference block is included only for side-by-side reading.

## Read-only inputs (unchanged)

| input | sha256 |
|---|---|
| `experiments/fusion-v2/baseline/baseline-v1-n65/predictions.json` | `763f047cc1b336dfdecbd4674da31690c54bdfb077b0eb1fc4ac82a95148ab86` |
| `experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json` | `406e30f80a5331fc8b7fc56bc6d86d6487583a47188928266f5068a9d1b0d587` |
| `experiments/fusion-v2/benchmark-freeze-manifest.json` (D-069) | `af6beef64c686ab935618293be9ab4e41992247a54b4c09c5c401d1d84f97eea` |
| `experiments/fusion-v2/benchmark-freeze-manifest-fix-v1.json` (D-069) | `790caf5f7832ab1538cd4d7cec4e272ca7fcdf050b72f15937c0d1f6d046adc2` |
| `experiments/fusion-v2/arm-u/ops/gate-spec.json` | `3366122bd612dcee47aef7141a9329777095be22d1daba8747a57a2ba3ffd948` |
| `experiments/fusion-v2/arm-u/case-table-70.csv` | `1cb34f11e9156e21b4aa8df83498c82c70547cd08655c182f350adce3a5c0324` |
| `experiments/fusion-v2/arm-u/phase2/plan-phase2.json` | `00ed54f2d7e8337e08c5bb4ae9113369ecc528aaadb28c4baffb1237e4ed5fb8` |
| `experiments/fusion-v2/arm-u/hostname-map-70.json` | `0eee2d5ce696a179363929e41648dc1db1588f726dc594fb62c194e4bfc74535` |
| `experiments/methods/data/cases.json` | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` |
| `experiments/methods/metrics.py` | `507b07e8fd3c321bca9df35d9b7f1767085b62a26b1d72c669981b7966e69ae2` |

No file under `baseline-v1-n65/`, the D-069 manifests, `runtime/policy.py`,
`legacy/` or `context/` was modified.

## Tool scope (frozen in the manifest)

- **nuclei** v3.11.1, binary sha256 `c4958814…`, template `CVE-2021-24917`
  sha256 `28425602…`; flags `-jsonl -nc -duc -ni -nh`; no-match → `Unknown`.
- **WPScan** 3.8.28, passive only (`--stealthy --plugins-detection passive`,
  no API token, no `--enumerate`).
- **Fusion v2** (DeepSeek) tools **on** (`--allow-native-tools` + allowlisted
  ingress origin).

## Reproduce

```bash
python3 experiments/fusion-v2/arm-u/benchmark-n63/build_n63.py
```

## Hashes (this artifact)

| file | sha256 |
|---|---|
| `freeze-manifest-n63-2026-11-09.json` | `0728dc9efffb2db1eddaadc8b5eeb221619af9a83a6a8e8387a61c726270b551` |
| `baselines-n63-metrics.json` | `f2dba58611aaece6f0c8c71c3ecbe89a44df8391cb1ccbc7eb9e4b0cc1f555c6` |
| `predictions-n63.json` | `e433c09091dacefa515ce627e6b35e9fec9f999b7b553d5b098c4477cd614eba` |
| `baselines-n63.md` | `1b8ed1c342905a4be32d8f902125632c96ba06454b883eaa03686e1acddee5b2` |

## Assumptions / open points for the researcher

1. **Fusion v2 model/request config** is inherited unchanged from the D-069
   manifest (`deepseek-flash`, temperature 0, base_url `https://api.deepseek.com`)
   because D-080 does not specify a new model config. If the run uses a different
   model/settings, the manifest's `tool_scope.fusion_v2` block must be updated
   **before** the run.
2. **Clone `Running` state** is taken from `experiments/fusion-v2/arm-u/verify-gate65/README.md`
   §Notes on scope and state (workspace-only artifact; the VM was not re-probed
   here). The run must re-check state per case at start.
3. The run itself (Fusion v2 live, actual WPScan/Nuclei invocation counts) is
   **not** part of this artifact and remains to be executed/reported.
