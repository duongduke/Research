# NOTE — D-101 (2026-11-19): run_status "kết luận khi đủ bằng chứng" + nuclei max_tokens 32k + builder guard

**Scope of this round (engineer, offline):** apply the three D-101 changes, add/update
offline tests, run the full suite, and re-score the *existing* d095b outputs under the
new rule. **No real API call, no lab/SSH, no benchmark run, no manifest build, no
commit.** The D-101 decision text is `context/DECISIONS.md` D-101.

---

## 1. Code/config changes

### 1a. `runtime/coordinator.py` — decisive verdict wins over `_infra_error`

Root cause (measured, not inferred — d095b `v2-on-nogen` token `24w`):

```
phase2-v2/v2-on-nogen/runs/24w/assess-report.json
  prediction: Not Applicable      (B=False via version 1.3.8)
  stop_reason: enough-evidence
  run_status:  error
  diagnostics: {"event": "claim_provider_error",
                "reason": "DeepSeek returned an incomplete response for role 'nuclei'
                           after 2 attempt(s): finish_reason='length'"}
```

`_call_provider` sets `self._infra_error = True` for **any** provider failure, and
`_finalize` then forced `run_status = "error"` on every exit path — even when the
verdict was already decisive. The pinned scorer
(`n63-final-d095b-2026-11-17/scorer/score_v2_profiles.py`, `NEGATIVE_RUN_STATUS =
("execution-error", "error", "partial")`) scores such a run as `Unknown`, so a correct
`Not Applicable` was discarded (a lost TN).

Changes:

* `_final_status(result, stop_reason)`: `if result["prediction"] != "Unknown": return
  "completed"` **first**; then `_infra_error -> "error"`; then the unchanged `partial`
  rules (non-clean stop reasons / `_tool_errors`) for an `Unknown` verdict.
* `_finalize(result, stop_reason, run_status)`: `_infra_error` downgrades to `"error"`
  **only when `result["prediction"] == "Unknown"`**. When the verdict is decisive the
  status is left as passed in (`completed`) and a diagnostic is appended:

  ```json
  {"event": "infra_error_after_decisive_verdict",
   "prediction": "<verdict>", "run_status": "completed",
   "branch_errors": [{"branch": "nuclei", "reason": "..."}],
   "reason": "an infrastructure/provider failure occurred, but the verdict was already
              decisive; run_status stays 'completed' (D-101 ...)"}
  ```

  The `_infra_error` flag itself is **not** cleared — the failure stays visible in
  `diagnostics` (and in `assess-report.json.diagnostics`, `api-attempts.jsonl`, and the
  per-case `claim_provider_error`/`verifier_provider_error` entries).

### 1b. `config/agents.example.yaml` — `nuclei.request_settings.max_tokens: 32768`

The `nuclei` block previously had no `request_settings` and inherited the global
`max_tokens: 2048`; the 24w failure above was **that role** (D-100 bumped only the
drafter). Wall clock is unchanged (global 30 s). Coordinator/recon (8192), verifier
(8192 + 120 s) and specialist (global 2048) untouched.

### 1c. `arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py` — guard + stale text

* `if drafter["max_tokens"] != 8192: raise SystemExit(...)` → `!= 32768` (message
  updated). The value now comes from `tr.DRAFTER_REQUEST_SETTINGS["max_tokens"]`
  (the effective override) instead of `roles["verifier"]["max_tokens"]`; otherwise the
  new guard could never pass.
* New provenance keys `max_tokens_inherited_from_verifier` (the verifier's 8192, kept
  for the record) and `max_tokens_changed_by: "D-100 (2026-11-19)"`; the comment that
  said the drafter "inherits the verifier's temperature/max_tokens" and the
  `request_settings_source` string were corrected.
* **Added (small, same class):** the role-budget guard loop now also pins
  `("nuclei", 32768)` so a future silent drift of the D-101 §2 budget aborts the build
  the same way the drafter drift does.
* The builder was **NOT executed** (no manifest built, per the task).

### 1d. `cli.py` — comment only (line ~1836)

"the drafter keeps the verifier's temperature/max_tokens budget" → "keeps the
verifier's temperature and has its own pinned budgets — D-100 max_tokens 32768 (no
longer the verifier's 8192) plus the D-097 120 s wall clock". No code change.

### File hashes after the round

| file | sha256 |
|---|---|
| `runtime/coordinator.py` | `11d6999f3a317a9d4c43c98227af5996b1fc6c5373bec76452273220efa92f8f` |
| `config/agents.example.yaml` | `73e46471c257968ae85360eca3acb70f436609a582508cf14616584c1465ac5d` |
| `cli.py` | `cd230681697a78f9233169277c504e0636db62f4b746ea950f75edb49f847094` |
| `arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py` | `6ea2cc3ba25484af849b490ed976d01df0944c140de14bf380d563a66e256bbf` |

Test file (`tests/test_phase45_runstatus_decisive.py`) sha256 after the final tidy:
`9553e5da1fffc9a6c8a286cb7e6fbc20177bf8fe1d81f3f99e6ed15dd06cdb16`.

## 2. Tests

* **New** `tests/test_phase45_runstatus_decisive.py` (6 tests):
  decisive+`_infra_error` → `completed` (pure `_final_status`, incl. a non-clean stop
  reason); `Unknown`+`_infra_error` → `error`; `Unknown`+tool error / `planner-stop-error`
  → `partial`; a clean `Unknown` stop stays `completed`; integration: a real
  mock-provider decisive run (`CVE-2024-10924__9_1_1_1_2fa_on` → `Applicable`) with a
  simulated failed nuclei branch keeps `completed`, keeps `_infra_error=True`, and
  records the `infra_error_after_decisive_verdict` diagnostic; the **24w shape**
  (`Not Applicable` + failed branch) keeps `completed`; the `Unknown`+failed-branch run
  is still downgraded to `error` and gets **no** override diagnostic.
* **Updated expectations** (consequence of the config change; 8 existing test functions):
  `test_phase5_settings_attempts.py` (nuclei 2048→32768 in the resolved role settings
  and the provider), `test_phase14_contract_v4_recon.py` (nuclei now has its own
  `request_settings`), `test_phase41_drafter_timeout.py`, `test_phase44_budget_changes.py`
  (nuclei 32768 + payload serialisation, specialist still 2048, nuclei timeout still 30).
* **Updated for the run_status change** (1 existing test):
  `test_phase3_smoke_deepseek.py::test_determined_verdict_does_not_mask_verifier_provider_error`
  — a determined `Applicable` with a verifier provider error is now `run_status=completed`
  and `rc=0`; the test now asserts the error is still surfaced via `provider_errors` and
  the new diagnostic.

## 3. Full suite

`python3 -m pytest -q` (before the round: **934 passed / 3 failed**)

**940 passed / 3 failed in 571.67 s** (final tree; an earlier run of the same tree
before a comment-only test tidy gave 940/3 in 569.57 s). The 3 failures are the known
manifest-invariant tests, which now additionally reflect this round's file changes:

| test | now fails on |
|---|---|
| `test_phase27_d087_campaign_freeze.py::test_campaign_manifest_hashes_still_match_the_workspace` | 5 pinned files differ from the d097 manifest (first: `cli.py`) |
| `test_phase29_d087_label_free_cases.py::test_1d_every_pinned_code_file_still_exists_and_hashes_to_its_pin` | same 5 files |
| `test_phase29_d087_label_free_cases.py::test_2g_manifest_is_reproducible_from_its_builder` | builder sha `de52a53f…` (pinned) ≠ `6ea2cc3b…` (current) |

Pinned-vs-current (`freeze-manifest-n63-campaign-d097-2026-11-18.json`, 67 code files,
5 differ):

| file | pinned (d097) | current |
|---|---|---|
| `cli.py` | `c3fb2d2d…` | `cd230681…` (this round, comment) |
| `runtime/coordinator.py` | `f05f62f1…` | `11d6999f…` (this round) |
| `runtime/nuclei_runner.py` | `fedcd1bf…` | `f23205122…` (D-099, pre-existing) |
| `runtime/raw_manifest.py` | `1a3b533c…` | `e449dfc5…` (D-099, pre-existing) |
| `runtime/template_research.py` | `012559cd…` | `8340f2e3…` (D-100, pre-existing) |

`config/agents.example.yaml` is **not** in the d097 `code.files` pin set, so D-101 §2
adds no 4th failing test — but it *is* pinned in the manifest's model/role block, so it
must be re-pinned at revision time together with the 5 files above and the builder.

## 4. Offline re-score of d095b (what-if of the D-101 §1 rule only)

Script: `reviews/artifacts/rescore_d095b_d101_runstatus.py` (read-only over the frozen
campaign; writes only its `--out`).
Artifact: `reviews/artifacts/d095b-rescore-D101-runstatus-2026-11-19.json`.

Rule applied: `scored = raw_prediction if raw_prediction != "Unknown" else "Unknown"`
(the pinned scorer's `error/partial/execution-error -> Unknown` is *not* applied).
GT: `arm-u/benchmark-n63/fusion-v2-live/cases-n63.tsv` `gt` column, 63 cases
(29 Applicable / 34 Not Applicable); cross-checked against
`experiments/methods/data/cases.json` → **0 mismatches**. Recomputing the **old** rule
reproduces the recorded `metrics-v2-on{,-nogen}.json` confusion exactly (integrity check).

| profile | rule | TP | FP | TN | FN_def | U_A | U_N | precision | recall (29) | F1 | coverage |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `v2-on` | old | 8 | 0 | 13 | 0 | 21 | 21 | 1.0000 | 0.2759 | 0.4324 | 0.3333 |
| `v2-on` | **D-101** | 8 | 0 | 13 | 0 | 21 | 21 | 1.0000 | 0.2759 | 0.4324 | 0.3333 |
| `v2-on-nogen` | old | 8 | 0 | 12 | 0 | 21 | 22 | 1.0000 | 0.2759 | 0.4324 | 0.3175 |
| `v2-on-nogen` | **D-101** | 8 | 0 | 13 | 0 | 21 | 21 | 1.0000 | 0.2759 | 0.4324 | 0.3333 |

Changed cases (**1**): `24w` = `CVE-2023-6553__1_3_8_active_fixed`,
raw `Not Applicable`, run_status `error`, GT `Not Applicable` → `Unknown` → **TN**
(`v2-on-nogen`). `v2-on` changed **0** cases (24w was `completed` in that profile).

All other `error`/`partial` runs had `raw = Unknown`, so they stay `Unknown`:
`v2-on`: `amh` (error), `ay4`/`kwf`/`m3s`/`mvz` (partial);
`v2-on-nogen`: `9j6`/`ay4`/`gc9`/`kwf`/`m3s`/`mvz` (partial).

**This is a what-if of the run_status fix only.** It does not measure the D-101 §2
nuclei 32k budget, the D-100 verifier 120 s budget, or any prediction change a real
re-run might produce; it assumes each recorded raw verdict would be unchanged.
