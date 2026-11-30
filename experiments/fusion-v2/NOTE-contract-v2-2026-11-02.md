# Live contract v2 — Joomla `Accept` + 10924 readme probe (2026-11-02)

Round: `methodology/fusion-v2-live-spec-2026-11-02.md` §12 (D-064/D-065, PROPOSED).
Scope of this round: **code + offline tests only**. No SSH, no real API call, no
target request, no lab state change. Provider = mock, transport = `FakeTransport`.

## What changed

| File | Change |
|---|---|
| `config/evidence-contracts-live.json` | version `fusion-v2/evidence-contracts-live-2` (v1 was `4da02579…`). Adds `checks.observe_plugin_readme_version`, `request_overrides.probe_config_application_public` (`headers: ["Accept: */*"]`) and `probe_additions.CVE-2024-10924.observe_plugin_readme_version` (request `GET /wp-content/plugins/really-simple-ssl/readme.txt`, `maps_to: p_version_observed`, `validation_status: verified`). |
| `adapters/live.py` | `LiveContracts` carries `request_overrides` / `probe_additions` (+ provenance counts); `LiveAdapter.effective_request()` (override → probe addition → mapping), `request_source()`, `allowed_paths_for()`; `lookup()` enforces + sends the effective request and records the request source. |
| `runtime/coordinator.py` | `_probe_contracts()` merges `probe_additions[cve_id]` for the current CVE (mapping wins on a check it defines); `_has_probe_for` / `_candidate_tasks` / `_build_task` see the readme probe. |
| `rules/verifier.py` | G7 probe view = mapping probes + live-contract probe additions (`_probe_view`), so the readme probe's `validation_status` is the contract's, not a fallback. |
| `rules/conclusion.py` | `b_from_version_claim`: for a version claim whose probe is **not** in the frozen mapping, E5 is given an in-memory mapping copy with that probe registered — only when the accepted claim's verifier record shows `g7 == "verified"`. The mapping file and `methods.py` are untouched. |
| `cli.py` | live assessment `allowed_paths` = `adapter.allowed_paths_for(...)` (mapping + overrides + additions); manifest `live_contracts` also records `n_request_overrides` / `n_probe_additions`. |
| `README.md` | documents contract v2 and the two live-only layers. |
| `tests/test_phase9_contract_v2.py` | 10 new offline tests (see below). |
| `tests/test_phase7_live_contract.py` | document assertions updated for v2 (8 checks, new hash, new layers) — the behavioural checks are unchanged. |

`provider/interpreter.py` needed no change: the readme check is in the contract's
`checks` map, which the interpreter already applies (`extract` / `true_when` /
`version_from`).

## Why `rules/conclusion.py` was touched

`methods.fusion` E5 only accepts a version observation whose probe is registered
in the mapping with `validation.status == "verified"`. A live-contract probe
addition is by construction absent from the frozen mapping, so E5 returned
`no_capture` → `B=Unknown` even though the readme claim was accepted with
`version 9.1.1.1`. The fix registers the probe in the **in-memory** mapping copy
used for one derivation, gated on the verifier's recorded G7 result. `methods.py`
and the mapping (`02eede51…`) are unchanged; without the G7 proof the probe is not
registered and B remains `Unknown` (abstention preserved).

## Offline evidence (temp dir, not a run artifact)

Fixture: fake target on `127.0.0.1:8080`, provider mock.

1. **23752 `Accept`** — case `CVE-2023-23752__4_2_7_default`, responses =
   `joomla.xml` 4.2.7 + config JSON.
   - `prediction=Applicable`, `B=True`, `n_requests=2`.
   - raw capture `probe_config_application_public-0.txt` request block:
     `GET …/api/index.php/v1/config/application?public=true HTTP/1.1` then
     `Accept: */*`.
   - `provenance.json`: request sources `mapping`, `request_override`; the
     override entry lists header `["Accept"]`.
   - `manifest.json → live_contracts` = `fusion-v2/evidence-contracts-live-2`,
     sha `cd7b2ce6a28c…`, `n_checks=8`.
2. **10924 readme** — case `CVE-2024-10924__9_1_1_1_2fa_off`, responses =
   login page **without** the RSSSL asset, `two_fa` → 404 `rest_no_route`,
   `readme.txt` → 200 with `Stable tag: 9.1.1.1`.
   - `prediction=Not Applicable`, `B=True`, `P_i=[False]`, `n_requests=3`.
   - readme claim: `p_version_observed=True`, `accepted`, `version=9.1.1.1`,
     verifier `g7=verified`, contract `extracted=9.1.1.1`, `true_match=True`.
   - both 2FA condition claims are `False` from the same 404 response (one
     artifact hash).
   - raw capture `observe_plugin_readme_version-0.txt` shows the readme request
     and the 200 text/plain body.
   - **Ablation (same fixture minus the readme response)**: `prediction=Unknown`,
     `B=Unknown`, `P_i=[False]` — i.e. the NA-b result is attributable to the
     readme probe, not to a fixture artefact.

## Offline test result

`python3 -m pytest tests/ -q` → **218 passed** (208 before this round + 10 new),
no network. New tests cover: effective-request precedence + mapping unchanged;
Accept sent and enforced (and rejected without the override); 23752 4.2.7 →
Applicable; readme probe in `_candidate_tasks` with its request/maps_to/status;
2fa_off → B=True from readme + branch-b NA; 2fa_on unchanged (asset wins, readme
not used); readme 404 / `Stable tag: trunk` → Unknown (not False); replay
contracts carry no v2 layers; `offline-replay` still matches
`tests/baseline/offline-replay-phase1.json`; contract v2 sha ≠ `4da02579…` and the
live manifest records it with the mapping anchor unchanged.

## Interpretation status

D-064/D-065 remain **PROPOSED**. This round measures nothing on a real target:
the expected pilot delta (23752 4.2.7 Unknown→Applicable; 10924 2fa_off
Unknown→NA-b) is a *prediction from an offline fixture*. The confirming lab
re-run of exactly those two cases is the researcher's/lab's next step.
