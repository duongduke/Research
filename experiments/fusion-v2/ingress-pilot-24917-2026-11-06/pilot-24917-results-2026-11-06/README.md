# Pilot Arm U — CVE-2021-24917 × 2 cases × 7 methods (2026-11-06)

**Phase 3 = real execution.** Fixture + ingress (phase 1) and the agentic
`assess` code (phase 2) already existed; this directory is the run output.

- Target: `labtest` loopback ingress — vuln `http://127.0.0.1:18029`,
  fixed `http://127.0.0.1:18030` (backend 18830/18831 never reachable from the
  scanner).
- Scanner: `walkzz@192.168.153.136` (Ubuntu 22.04.5), code synced to `~/armu`,
  SSH tunnel PID 4827 → ingress. Every request in this directory left the
  scanner host **through the ingress**, not through a backend port.
- Evaluator ground truth stays in
  `../pilot-24917-ingress-map-2026-11-06.json` (never given to the scanner or a
  model).
- **This pilot is separate from the D-069 / N=65 benchmark.** It does not change
  any frozen input, label, mapping, contract or benchmark result; the D-069 and
  fix-v1 freeze manifests still hash to `af6beef6…` / `790caf5f…`.

## Table — 7 methods × 2 cases (unit = case; raw records in this directory)

| # | method | case | verdict | reason (short) | evidence | run_status |
|---|---|---|---|---|---|---|
| 1 | `cpe_only` | `24917__vuln` | **Applicable** | observed 1.9 ∈ CPE (`versionEndExcluding 1.9.1`) | E5 from `capture-2026-11-06/18029-readme.body` (`Stable tag: 1.9`) | completed |
| 1 | `cpe_only` | `24917__fixed` | **Not Applicable** | observed 1.9.1 ∉ CPE | `…/18030-readme.body` (`Stable tag: 1.9.1`) | completed |
| 2 | `advisory_only` | `24917__vuln` | **Applicable** | 1.9 ∈ folded-advisory range ("Fixed in 1.9.1") | snapshot `advisory.html` + E5 capture | completed |
| 2 | `advisory_only` | `24917__fixed` | **Not Applicable** | 1.9.1 ∉ advisory range | same | completed |
| 3 | `patch_only` | `24917__vuln` | **Applicable** | 1.9 ∈ patch range (`< 1.9.1`) | `patch_ranges.json` + E5 capture | completed |
| 3 | `patch_only` | `24917__fixed` | **Not Applicable** | 1.9.1 ∉ patch range | same | completed |
| 4 | `advisory_observed` | `24917__vuln` | **Applicable** | B=True ∧ `path_referer_disclosure` → `p_secret_login_configured=True` (301 + non-`/wp-login.php` Location) | E5 capture + `18029-wplogin.hdr` | completed |
| 4 | `advisory_observed` | `24917__fixed` | **Not Applicable** | branch a: B=False (1.9.1) | E5 capture | completed |
| 5 | `fusion` (v1) | `24917__vuln` | **Applicable** | B=True, all path preconditions True | as #4 (precedence folded-advisory > patch > CPE) | completed |
| 5 | `fusion` (v1) | `24917__fixed` | **Not Applicable** | branch a: B=False (advisory precedence) | as above | completed |
| 6 | `nuclei_only` | `24917__vuln` | **Applicable** | template `CVE-2021-24917` **matched** at `http://127.0.0.1:18029/wp-admin/options.php` | `nuclei-native/CVE-2021-24917__vuln/nuclei.jsonl` (1 result) | completed (rc=0) |
| 6 | `nuclei_only` | `24917__fixed` | **Unknown** | no match (0 result lines); scanner silence ≠ safe verdict (one-sided contract) | `nuclei-native/CVE-2021-24917__fixed/nuclei.jsonl` (empty) + request dump in `rr/` | completed (rc=0) |
| 7 | `fusion_v2 agentic` | `24917__vuln` | **Applicable** | B=True; `path_referer_disclosure` P_i=True; 2 tasks (readme, redirect), 2 claims, 2 verifier acceptances | `fusion-v2-runs/pilot-ingress-24917-vuln-2026-11-06/` (`assess-report.json`, `decisions.json`, `ledger.jsonl`, `raw/`) | **completed** (6 API calls, 0 errors) |
| 7 | `fusion_v2 agentic` | `24917__fixed` | **Not Applicable** | branch a: B=False from readme 1.9.1; 1 task, 1 claim | `fusion-v2-runs/pilot-ingress-24917-fixed-2026-11-06/` | **completed** (4 API attempts; 1 verifier transport timeout retried successfully) |

Both cases match the evaluator-side expected labels (Applicable / Not
Applicable-branch-a), and all 13 determined cells are correct out of 14
(7 methods × 2 cases). The single `Unknown` (nuclei on the fixed build) is by
rule, not a miss: the frozen `nuclei_only` rule never returns `Not Applicable`.

## How each method was executed

- **1–5 (offline baselines).** `run_pilot_methods.py` loads the frozen mapping
  (`02eede51…`), the manifest-verified snapshot, `cases.json` (`504ecf92…`),
  advisory ranges and patch ranges through `experiments/methods/harness.py`, and
  runs the frozen implementations (`methods.py` `f129afd3…`) on **new
  observations built from the ingress captures** (`pilot-observations-2026-11-06.json`).
  No historical prediction is copied in; the old `captures-v4` files are not used.
- **6 (nuclei_only, native).** Pinned binary `c49588…` (v3.11.1) + pinned
  template `284256…`, one template per scan, flags identical in shape to the
  V12 driver (`-nc -duc -ni -nh -timeout 10 -retries 1 -rl 5 -sresp`), target
  `http://127.0.0.1:18029` / `:18030`. `run_pilot_nuclei_method.py` then feeds
  the live JSONL into the frozen `nuclei_only` rule (`pilot-nuclei-scan-2026-11-06.json`).
- **7 (fusion_v2 agentic).** `cli.py assess --url … --cve CVE-2021-24917
  --provider deepseek --transport http --tools on --allow-native-tools
  --nuclei-binary …/nuclei --wpscan-binary …/wpscan-dbhome --case-id …`.
  Real DeepSeek (`deepseek-flash`, `https://api.deepseek.com/chat/completions`),
  coordinator → recon/worker → verifier → conclusion loop (no scripted `demo`
  sequence).

## D-075 milestones on this pilot

| milestone | status | concrete evidence |
|---|---|---|
| Coordinator (DeepSeek) plans | **MET** | `fusion-v2-runs/pilot-ingress-24917-vuln-2026-11-06/api-attempts.jsonl` record 0/1 (role `coordinator`, `kind:"plan"`, `why_useful`); ledger `task` records with `check_id` + `discriminating_question` |
| Native **nuclei** runs inside the agentic loop | **NOT MET** (planner did not select it) | only 2 tasks ran (readme, redirect); planner text: "the nuclei check has an ambiguity that makes a no-match inconclusive (one-sided contract → Unknown)". The pinned binary did run natively standalone (method 6) with the correct signal |
| Native **WPScan** runs inside the agentic loop | **NOT MET** (planner deferred it) | planner text: "readme-first before passive WPScan, which reads the same readme and is not an independent source"; readme succeeded → WPScan not needed. WPScan 3.8.28 ran natively standalone (diagnostic below): it does **not** see the hidden plugin |
| Worker interprets evidence | **MET** | `steps[].claims[]` (check_id, assertion, value, version, reason), e.g. `claim-1e8c6edc…` / `claim-72903a17…` |
| Verifier uses evidence | **MET** | `steps[].verifier.checks` = `{evidence_refs: ok, hash: ok, scope: ok, g7: verified, contract: [true_match], dependency: {same-surface, independent}, conflict: false}` |
| Verdict has reason + evidence_refs | **MET** | `assess-report.json`: `prediction`, `reason`, `evidence_refs` (`claim-…`), `decisions.json` `decisive_evidence[]` with `artifact_sha256` |

Details and the exact record pointers: `MILESTONE-EVIDENCE-D075-2026-11-06.md`.

## Standalone WPScan diagnostic (why the planner skipped it)

`wpscan-standalone/wpscan-1802{9,30}.json` — passive profile
(`--stealthy --plugins-detection passive`), one run per origin:

- Detected plugins: `ultimate-member` (2.6.6), `woocommerce`, `woocommerce-payments`; core `6.1.1` (Rss Generator).
- **`wps-hide-login` is absent on both builds** — it emits no front-end asset and
  its readme probe is aggressive-only, which the passive policy blocks.
  So WPScan would have returned `Unknown` for `p_version_observed`; the readme
  probe (same source) is the only passive channel that yields 1.9 / 1.9.1.
  This is a measured repeat of `CURRENT_STATE` §151, now through the ingress.

## Deviations / limitations (full list in the manifest)

1. WPScan 3.8.28 was installed on the scanner host and `wpscan --update` ran once
   (setup, not a target action); all scans use `--no-update`.
2. The fusion_v2 WPScan runner isolates `HOME` per attempt, which hides
   `~/.wpscan` and makes WPScan abort (rc=4, no output). A pilot shim
   `/home/walkzz/bin/wpscan-dbhome` links the DB into the isolated `HOME`; **no
   fusion_v2 source or frozen contract was modified**.
3. `assess` reports `n_requests: 0` (the routing adapter does not delegate
   `request_count()`); the real count is in `raw/` (2 requests vuln, 1 fixed).
4. Observation `artifact_refs` inside the bundles are absolute scanner-host
   paths (`/home/walkzz/armu/...`); the same bytes are preserved in
   `fusion-v2-runs/<run>/raw/`.
5. This is a **2-case pilot**, not a benchmark: no metric is computed here and
   nothing is merged into the N=65 cohort.

## Files

```
capture-2026-11-06/                    10 raw HTTP exchanges through the ingress + SHA256SUMS
pilot-24917-results-2026-11-06/
  run_pilot_methods.py                 methods 1–5 driver (reuses frozen code)
  pilot-observations-2026-11-06.json   the two new observation records
  pilot-methods-2026-11-06.json        per method × case verdict/reason/evidence
  run_pilot_nuclei_method.py           method 6 scorer (frozen rule)
  pilot-nuclei-scan-2026-11-06.json    native scan record fed to `nuclei_only`
  pilot-nuclei-method-2026-11-06.json  method 6 verdicts
  nuclei-native/<case>/                cmd.txt, nuclei.jsonl, nuclei.log, rc.txt, rr/
  fusion-v2-runs/<run>/                api-attempts, assess-report, decisions, ledger, raw, manifest
  wpscan-standalone/                   passive WPScan JSON for both origins (diagnostic)
  artifacts/                           state verification (labtest) + scanner-host verification (walkzz)
  MILESTONE-EVIDENCE-D075-2026-11-06.md
```

## Reproduce

```bash
# on walkzz (tunnel already up, code in ~/armu)
cd ~/armu/experiments/fusion-v2
python3 cli.py assess --url http://127.0.0.1:18029 --cve CVE-2021-24917 \
  --provider deepseek --transport http --tools on --allow-native-tools \
  --nuclei-binary ~/nuclei-pinned/nuclei \
  --wpscan-binary ~/bin/wpscan-dbhome \
  --case-id CVE-2021-24917__vuln --run-id <new-run-id>
```

Manifest of this pilot: `../pilot-24917-manifest-2026-11-06.json`.
