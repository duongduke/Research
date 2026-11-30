# `baseline-recollect/` — N=63 baseline re-collection through the ingress (D-088)

> **Evaluator-side + scanner-side tooling, offline by default.** No network is touched
> unless `--execute` is passed. Nothing here writes to a frozen artifact; every run goes
> to a **new** output directory.

D-088 §1 requires the six baselines to be **re-collected** for the N=63 campaign: fresh
HTTP evidence acquired through `http://case-<token>.lab.test:18080`, re-extracted with the
**existing** offline extractors, and interpreted by **each baseline's own frozen rule**.
D-080's frozen numbers stay comparator/replay only.

D-089 (2026-11-12) refines that recipe: the default policy is `pinned_observation_post`
(GET/HEAD + exactly the three frozen **verified observation POST probes**, with their
benign wire bodies pinned in `recipe.REQUEST_PINS`; see `config/post-pins-d089.json` for
the v2 side), and an empty-body success is only projected from a **complete** framing
(`projection.response_framing`). GT/mapping/methods/metrics and every historical result
are unchanged.

Recipe spec (researcher review): `../offline-review/N63-BASELINE-RECIPE-2026-11-12.md`.
Nuclei scope table: `../offline-review/N63-NUCLEI-ONLY-SCOPE-TABLE-2026-11-12.md`.

## Files

| file | role |
|---|---|
| `cohort.py` | loads the D-080 freeze manifest and projects every row onto **6 allowlisted fields** (`case_id, cve_id, token, hostname, ingress_url, app_group`); a label/build/state field raises `LabelLeakError` |
| `recipe.py` | the deterministic plan: `(CVE, probe)` with `validation.status == verified` **and** a `VERIFIED_EXTRACTORS` spec → one request; everything else `not_run` **with a reason**; capture-dialect table; the **D-089** method-policy switch (`pinned_observation_post` default = GET/HEAD + the three allowlisted observation POST probes; `get_head_only` / `verified_post_allowed` opt-outs) and the three pinned wire bodies (`REQUEST_PINS`) |
| `projection.py` | wire response → the annotation dialect the frozen extractor reads (6 extractors); omits the annotation when the wire token is absent; **D-089 §3** `response_framing` refuses to project a byte count from an incomplete/contradictory capture |
| `capture.py` | acquisition: `runtime.transport.HttpTransport` + `runtime.policy.validate_check_request`, capture writer (same format as `adapters/live.py`), `FakeTransport` replay from saved captures |
| `extract.py` | re-extraction with `build_inputs._extract` / `_observation` / `_shared_extraction` (unchanged), fresh `observations.json` |
| `predict.py` | the five B/P_i baselines on the fresh observations + frozen reference ranges; label-free case view |
| `score.py` | **separate step**: attaches the frozen labels after prediction and calls the frozen `metrics.evaluate` |
| `run_recollect.py` | driver: plan → acquisition → extraction → prediction → (optional) score |
| `nuclei_only_recollect.py` | `nuclei_only` (CVE-2021-24917 only): pinned argv via `runtime.nuclei_runner.build_argv`, strict JSONL + `rr/http` cross-check, not_run rows from the scope table |

## Run

```bash
# 0) plan only (safe anywhere, no network) — writes recipe-<label>.{json,md}
python3 run_recollect.py --plan-only --out /tmp/n63-recipe

# 1) live collection on the scanner (after the freeze is approved)
python3 run_recollect.py --execute --out out/recollect-2026-11-12
python3 run_recollect.py --execute --method-policy get_head_only --out out/recollect-2026-11-12-gethead

# 2) metrics (labels are read only here, after predictions are on disk)
python3 run_recollect.py --score --out out/recollect-2026-11-12

# 3) offline replay of a previous run's captures (no socket; label gets a `-replay` suffix)
python3 run_recollect.py --replay-run out/recollect-2026-11-12 --out /tmp/replay-check

# 4) nuclei-only (plan first; --execute runs the pinned binary)
python3 nuclei_only_recollect.py --out out/recollect-2026-11-12-nuclei
python3 nuclei_only_recollect.py --execute --out out/recollect-2026-11-12-nuclei \
    --binary ~/nuclei-pinned/nuclei
```

`--only-token <tok>` restricts any run to selected cases (debugging); the default is all 63.

## Outputs (per run directory)

| artifact | content |
|---|---|
| `recipe-<label>.{json,md}` | the frozen plan: per-case steps, per-probe excluded reasons, request table |
| `acquisition-<label>.json` | per case/request: `ran` / `not_run` + reason, capture ref, status, bytes, `complete` |
| `captures/<case_id>/NN-<probe>.txt` + `.meta.json` | raw request/response captures (verbatim) + transport facts |
| `observations-<label>.json` | fresh method input, same schema as `experiments/methods/data/observations.json` |
| `extraction-report-<label>.json` | per probe: `ran` / `ran_no_evidence` / `not_run`, projection used, matched line |
| `predictions-<label>.json` / `.tsv` | per case × method predictions + the per-case run status |
| `run-metadata-<label>.json` | pins, input/output hashes, policy, python/platform |
| `metrics-<label>.json` | only with `--score` (labels after prediction) |
| `nuclei-scan-<label>.json`, `nuclei-only-predictions-<label>.json`, `nuclei-only-plan-<label>.json` | nuclei-only artifacts |

## Status vocabulary (per case / per probe)

* `ran` — the probe request was sent and the frozen extractor produced a value.
* `ran_no_evidence` — the request was sent, the frozen extractor matched nothing (e.g. the
  annotated token is genuinely absent); the condition stays `Unknown`. **Not** a negative.
* `not_run` — the request was not sent (policy, probe not `verified` in the mapping, no
  extractor spec, transport/policy failure); the reason is always recorded.
* `partial` (case level) — some requests ran and some did not.
* nuclei: `scanned_recollect_ingress` / `scanned_no_match` / `scanned_evidence_inconsistent`
  / `not_run_scope_table` / `not_run_missing_result` / `error`. **An error is not a no-match.**

## Invariants

1. **No GT/version into acquisition.** The six allowlisted manifest fields only; recursive
   forbidden-key scan of the cohort document; tripwire before every request; a test scans
   every acquisition artifact for GT keys.
2. **Frozen files are never written.** `methods.py`, `build_inputs.py`, `metrics.py`,
   `versioncmp.py`, `data/*.json`, the mapping, the D-080 manifest and D-069/V12 artifacts
   are read-only. A test hashes them before/after a full replay.
3. **`build_inputs.ARTIFACTS` is overlaid and restored** around every `_observation` call
   (asserted by identity after each run), so provenance points at `captures/…` only.
4. **Read-only acquisition, D-089 scope**: the campaign default `pinned_observation_post`
   sends GET/HEAD **plus exactly three allowlisted observation POST probes**
   (`CVE-2022-21661` `probe_fixture_route`, `CVE-2023-6553`
   `probe_direct_file_reachable`, `CVE-2024-10924` `probe_two_fa_route`) with their
   pinned benign wire bodies (21661 numeric manifest body, 6553 no body + the 18
   `Content-*` headers, 10924 `{}` + `Content-Type: application/json`). It is **not**
   a general POST policy: another verified POST probe is `not_run`
   (`method_not_in_policy:POST`). `--method-policy get_head_only` drops all POST;
   `verified_post_allowed` widens it to any verified POST. No payload, no CGI, no
   auth/cookie headers, no redirect following, loopback-or-ingress only.
5. **A measurement needs complete framing (D-089 §3)**: the `response_bytes`
   projection emits `### RESPONSE …` only for `complete=true` with
   `received == declared Content-Length`; an incomplete/contradictory capture
   (`complete=false`, `received 0 of 63`, no `Content-Length`) yields **no**
   annotation, so the frozen `empty_body_200` extractor cannot turn a truncated
   read into `True` — the condition stays `Unknown` with the capture and reason.
6. **Fresh directory only**: a non-empty output directory is refused, and a
   `--replay-run` artifact is labelled `<label>-replay` so a replay can never
   masquerade as the campaign run.

## Tests

```bash
cd experiments/fusion-v2 && python3 -m pytest tests/test_phase27_d088_baseline_recollect.py \
    tests/test_phase28_d089_post_scope.py -q
```

Covers: label-free cohort, URL form, recipe completeness/bounds, capture projections vs
**real** ingress captures (0 disagreements), the five baselines reproducing the D-080
confusion table on frozen observations, the GET/HEAD policy ablation, the placeholder-body
regression, the replay pipeline's statuses/provenance, the nuclei argv gate, JSONL↔raw
cross-check, error≠no-match, and the `nuclei_scan.json` schema round-trip.

Phase 28 adds the **D-089** regressions: the hash-pinned pin document, the v2 wire
reconciliation (v2 and the recipe send byte-identical bodies for the three probes), the
`pinned_observation_post` allowlist (a fourth POST probe is `not_run`), and the 6553
completeness fix through the real `extract_case` (complete-empty → `True`,
`0 of 63` → `Unknown`).
