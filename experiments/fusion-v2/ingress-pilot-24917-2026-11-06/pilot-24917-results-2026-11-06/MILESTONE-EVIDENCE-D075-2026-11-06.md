# D-075 milestone evidence — CVE-2021-24917 ingress pilot (2026-11-06)

Scope: only the two `assess` runs in `fusion-v2-runs/`. Every pointer below is a
file/record in this workspace copy. GT (`../pilot-24917-ingress-map-2026-11-06.json`)
is evaluator-side and was never in the runtime input.

Runs:
- `pilot-ingress-24917-vuln-2026-11-06` — `http://127.0.0.1:18029`
- `pilot-ingress-24917-fixed-2026-11-06` — `http://127.0.0.1:18030`

Provider: `deepseek` / `deepseek-flash` / `https://api.deepseek.com/chat/completions`
(all calls HTTP 200; 6 attempts vuln, 4 attempts fixed).

---

## M1 — Coordinator (DeepSeek) plans the assessment — **MET**

**File:** `fusion-v2-runs/pilot-ingress-24917-vuln-2026-11-06/api-attempts.jsonl`
**Records:** index 0 and 1 (`role: coordinator`, `kind: "plan"`, `content_redacted`).

Record 0 (turn 1):

```json
{"kind":"plan","stop":false,"task_id":"task-1308ece8d5f559076c06",
 "discriminating_question":"Does check observe_plugin_readme_version decide 'p_version_observed'? …",
 "why_useful":"product_identified is false and identity_missing is true, so no conclusion other than
 Unknown is reachable until the plugin version is observed. The readme probe is the preferred first
 channel (readme-first before passive WPScan, which reads the same readme and is not an independent
 source); a parseable 'Stable tag:' token would set p_version_observed … while a blocked/404 readme
 leaves identity Unknown and justifies a separate WPScan channel afterwards."}
```

Record 1 (turn 2):

```json
{"kind":"plan","stop":false,"task_id":"task-2d2aea9fc8cb4598f61a",
 "why_useful":"The only open precondition on the single impact path is p_secret_login_configured;
 the recon redirect probe directly decides it by checking for a non-default login redirect, whereas
 the nuclei check has an ambiguity that makes a no-match inconclusive (one-sided contract → Unknown)."}
```

Supporting: `ledger.jsonl` → 2 `task` records
(`check_id: observe_plugin_readme_version` / `probe_secret_login_redirect`,
each with `discriminating_question`, `scope`, `target_id`, `task_id`).

Fixed run: `fusion-v2-runs/pilot-ingress-24917-fixed-2026-11-06/api-attempts.jsonl`
record 0 = one plan task (readme only); the planner stopped after B=False
("enough-evidence").

**What this shows:** the plan is an LLM decision, not a script — the coordinator
weighed readme vs WPScan vs nuclei and justified each choice in its own words.

---

## M2 — Native **nuclei** binary ran inside the agentic loop — **NOT MET**

Observed: `tool_sequence` = `["observe_plugin_readme_version", "probe_secret_login_redirect"]`
(vuln) and `["observe_plugin_readme_version"]` (fixed). `tools.nuclei.is_live = true`
and the pin is reported, but the runner was **never invoked**:

- `assess-report.json` → `steps[]` contain only `recon` tasks.
- No `tools/nuclei-*/…` attempt directory exists in either run bundle.
- Reason (planner's own text, M1 record 1): the nuclei check maps to the same
  assertion as the redirect probe and a no-match is inconclusive, so it was not
  chosen once the direct observation decided the precondition.

**Compensating native evidence (outside the loop, method 6):**
`nuclei-native/CVE-2021-24917__vuln/nuclei.jsonl` — one result line,
`template-id: CVE-2021-24917`, `matched-at: http://127.0.0.1:18029/wp-admin/options.php`
(template sha `284256…`, binary sha `c49588…`, rc=0).
`nuclei-native/CVE-2021-24917__fixed/nuclei.jsonl` — empty (rc=0) while
`rr/http/127_0_0_1:18030_CVE_2021_24917.txt` proves the request was sent.

---

## M3 — Native **WPScan** binary ran inside the agentic loop — **NOT MET**

`tools.wpscan` reports `runner: wpscan-subprocess`, `is_live: true`, `version 3.8.28`,
`eligibility.eligible: true` — but no `tools/wpscan-*` attempt directory exists in
either bundle and `tool_sequence` never contains `wpscan_24917_version`.

Reason (policy + planner): the decided rule is readme-first; WPScan is a separate
channel only when the readme is blocked/ambiguous/conflicting. Here the readme
returned `Stable tag: 1.9` / `1.9.1` on the first attempt, so WPScan was
deliberately skipped ("readme-first before passive WPScan, which reads the same
readme and is not an independent source").

**Compensating native evidence (diagnostic, both origins):**
`wpscan-standalone/wpscan-18029.json` / `wpscan-18030.json` — real WPScan 3.8.28
passive runs through the ingress. Detected `ultimate-member` 2.6.6, `woocommerce`,
`woocommerce-payments`, WP core 6.1.1; **`wps-hide-login` absent on both builds**.
So a WPScan channel would have yielded `Unknown` for `p_version_observed` — the
same conclusion as `CURRENT_STATE` §151, now measured through the ingress.

---

## M4 — Worker interprets the arriving evidence — **MET**

`assess-report.json` → `steps[].claims[]` (also `api-attempts.jsonl` records 2/3,
`role: recon`):

```
claim-1e8c6edc50686bb9372e  p_version_observed=True   version={"version":"1.9","raw":"1.9"}
  evidence_refs ["obs-e4225fad43ed3fc28506"]
claim-72903a17fd488c2e52a0  p_secret_login_configured=True
  evidence_refs ["obs-437da3025388f52fe798"]
```

Both claims carry a model-written `reason` grounded in the excerpt text, and the
structured `version` field (not a version parsed out of prose) is what B uses:
`version_claims[0].version = "1.9"`, `source_tool: "live-http"`.

---

## M5 — Verifier uses concrete evidence — **MET**

`assess-report.json` → `steps[].verifier` (`api-attempts.jsonl` records 4/5,
`role: verifier`, `cross_check: supported` / `match`):

```json
{"acceptance":"accepted",
 "checks":{"evidence_refs":"ok","hash":"ok","scope":"ok","g7":"verified",
           "contract":[{"check_id":"probe_secret_login_redirect","true_match":true,
                        "false_match":false,"ambiguity_match":false}],
           "dependency":{"group":"same-surface:wps_hide_login_redirect","independent":true},
           "conflict":{"conflict":false},
           "evidence_view":[{"artifact_sha256":"852b5571fff72394fafc75130f9f16762609a90639351b2c91d95d7a536212b8",
                             "excerpt":"HTTP/1.1 301 Moved Permanently … Location: http://127.0.0.1:18029/-/-/-/-/-/-/-/-/-/-/"}]}}
```

The artifact hash is recomputed against the raw file
(`fusion-v2-runs/<run>/raw/asm-…/probe_secret_login_redirect-0.txt`,
sha256 `852b5571…`), the `true_when` regex is evaluated on the excerpt, and the
scope check ties the claim to this assessment/target/CVE/actor.

---

## M6 — Verdict carries reason + evidence_refs — **MET**

- `assess-report.json`: `prediction: "Applicable"`, `B: "True"`, `P_i: ["True"]`,
  `reason: "B=True and path(s) ['path_referer_disclosure'] have all preconditions True"`,
  `evidence_refs: ["claim-72903a17fd488c2e52a0","claim-1e8c6edc50686bb9372e"]`,
  `run_status: "completed"`, `stop_reason: "enough-evidence"`, `missing: []`.
- `decisions.json` → `decisions[0].decisive_evidence[]` carries, per assertion,
  `artifact_sha256`, `claims`, `observations` and the acceptance reason
  (the same record is what `evidence_refs` points at).
- Fixed run: `prediction: "Not Applicable"`,
  `reason: "branch a: B=False (tier 2: B from advisory …)"`, `B: "False"`,
  `P_i: ["Unknown"]`, `run_status: "completed"`, `evidence_refs` = 1 claim.

---

## Summary for the researcher

| D-075 milestone | status on this pilot |
|---|---|
| coordinator plans (DeepSeek) | **met** |
| nuclei native in the loop | **not met** — planner chose the direct probe; binary validated standalone |
| WPScan native in the loop | **not met** — readme-first succeeded; binary validated standalone (and is blind to this plugin) |
| worker interprets | **met** |
| verifier uses evidence | **met** |
| verdict reason + evidence_refs | **met** |

The gap is not a tool failure: both native runners were verified end-to-end
against the ingress origins, and the coordinator's own plan text shows it
considered them. For 24917 the CVE is decidable from two recon requests, so the
tool branch stayed unused. Any decision to *exercise* the tool branch on this
pair (e.g. a scripted `demo` run or a state where the readme is blocked) is a
separate scope decision — not taken here.
