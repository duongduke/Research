# Fusion v2 — offline skeleton (phase 1 + phase 2 + phase 3)

Status: **skeleton only**, implementing
`methodology/fusion-v2-skeleton-spec-2026-10-31.md` and
`methodology/fusion-v2-integration-spec-2026-11-01.md` for the PROPOSED design
`methodology/fusion-v2-agent-system-2026-10-31.md` (D-063, still **PROPOSED**).

This code runs **offline**: no DeepSeek key, no network call, no scanner, no
live target, no SSH/VM, no state change. `offline-replay` is the phase-1
regression anchor; phase 2 adds conflict finalization, the verifier component,
the raw-hash manifest, skill/model wiring, redaction hardening and the
`evidence-replay` / `smoke` modes. Phase 7 adds the **live execution path**
(`cli.py live`) per `methodology/fusion-v2-live-spec-2026-11-02.md`; it is
verified here with a **fake transport** and the mock provider only.

## Quick start

```bash
cd experiments/fusion-v2

python3 cli.py validate-config          # no network, no key required; skills mandatory
python3 cli.py offline-replay           # phase-1 regression anchor -> runs/<run_id>/
python3 cli.py evidence-replay          # redacted excerpt + contract -> claims -> decision
python3 cli.py smoke --provider mock    # mock planning -> worker -> verifier -> conclusion
# live execution path, offline verification (fake transport, no socket):
python3 cli.py live --transport fake --provider mock \
    --target-config /tmp/live-targets.json --fake-responses config/live-demo-fake-responses.json
# real provider (requires local keys/models; not run by the test suite):
# python3 cli.py smoke --provider deepseek --cases CVE-2024-10924__9_1_1_1_2fa_on
python3 -m pytest tests/ -q             # all tests (offline)
```

Useful options:

```bash
python3 cli.py offline-replay --cases CVE-2024-10924__9_1_1_1_2fa_on,CVE-2017-1001000__vuln
python3 cli.py offline-replay --run-id my-run --out /tmp/fusion-v2-run
python3 cli.py assess                   # explicit stub (exit 3)
```

`offline-replay` writes, for each run:

```text
runs/<run_id>/
  ledger.jsonl          # append-only records (assertions/tasks/observations/claims/decisions)
  ledger-summary.json   # derived assertion state + fingerprints
  decisions.json        # opaque assessment ids only; no ground truth
  raw-manifest.json     # every raw artifact read + every redacted excerpt, sha256/bytes/source/time
  manifest.json         # input hashes, provider/model/request settings, skills, mode
  provenance.json       # evidence-replay only: assertion -> excerpt -> artifact
  smoke-report.json     # smoke only: stage counts/errors/not-done
```

`runs/` is ignored by git (raw run output). No metric is computed in this phase.

## Layout

```text
config/agents.example.yaml   5 roles: key_env / model_env / skill; no key value
config/evidence-contracts.json       frozen replay contracts (d4f691c4…), unchanged
config/evidence-contracts-live.json  live raw-response contracts (F1/F2 + v2 overrides/additions); sha256 in the run manifest
.env.example                 5 empty per-role key variables
schemas/                     AssessmentRequest, TargetProfile, CVEKnowledge, Task,
                             Observation, Claim, Decision (+ validate / to_dict / from_dict)
provider/base.py             Provider protocol + deterministic MockProvider
provider/deepseek.py         DeepseekProvider HTTP client (per-role key/model, enforced endpoint)
provider/interpreter.py      deterministic contract mini-interpreter (evidence-replay stand-in)
runtime/ledger.py            append-only ledger, (cve, condition, scope) key, conflict state
runtime/raw_manifest.py      per-run raw hash manifest (read-once cache + excerpt entries)
runtime/skills.py            loads skills/common.md + skills/<role>.md into system prompts
runtime/policy.py            pure scope checks (origin/path/check contract/per-hop redirect) + redact
runtime/transport.py         Transport protocol + FakeTransport (offline) + HttpTransport (no redirect)
runtime/executor.py          policy -> adapter -> Observation (offline replay | live)
runtime/coordinator.py       plan -> validate -> execute -> claim -> accept -> conclude
rules/claims.py              thin wrapper over rules/verifier.py; preserves the public API
rules/verifier.py            evidence/hash/scope/G7/source-dependency/conflict checks
rules/conclusion.py          REUSES methods.py `_conclude_level2` (no new verdict rule)
adapters/knowledge.py        frozen mapping + snapshot -> public CVEKnowledge (+ raw probe request)
adapters/replay.py           frozen observations.json -> replay evidence
adapters/evidence.py         redacted raw excerpt + contract -> evidence-replay records
adapters/live.py             live HTTP acquisition: enforced request, raw capture, excerpt
adapters/benchmark.py        opaque-ID bridge (evaluator side; no GT join yet)
skills/                      common + 5 role skill documents (loaded into system prompts)
cli.py                       validate-config | offline-replay | evidence-replay | smoke | live | assess (stub)
LIVE-RUN.md                  batch order + per-VM target configs + baseline restore for the live run
tests/                       schema, conclusion cross-check, negative evidence,
                             scope/redaction, anti-loop, provider, leakage, CLI, phase-7 live
```

## Phase 7: live execution path (`cli.py live`)

`methodology/fusion-v2-live-spec-2026-11-02.md`. One coordinator-selected check →
one enforced HTTP request → raw capture + sha256 → redacted excerpt → worker/verifier
→ ledger → coordinator decides the next step or stops.

* `adapters/live.py` sends the **raw mapping request** of the check
  (`KnowledgeAdapter.probe_request`, not the sanitised model view), enforced by
  `runtime.policy.validate_check_request` (method ∈ {HEAD,GET,POST}, body only on
  POST and **wire-body** equal to the contract, headers a subset with no
  Authorization/Cookie, path+query equal, **host must be loopback**
  (`origin_not_loopback`), origin/path/traversal policy).
  Per live-spec §8, a trailing `# ...` in the mapping `body` is a prose note and
  is stripped before sending/comparing (`probe_two_fa_route` → body `{}`); a
  header entry without `:` is a note and is neither sent nor compared.  The
  frozen mapping is not amended.
* Redirects are handled **per hop** (`validate_redirect` before each hop, max 3);
  an outside-origin hop is blocked (`redirect_outside_origin`) and a hop that
  rewrites the query string is blocked (`query_changed`).
* Live interpretation uses `config/evidence-contracts-live.json`
  (`fusion-v2/evidence-contracts-live-2`, sha256 written to the run manifest;
  v1 was `4da02579…`): its two version patterns extract from **raw HTML** (asset
  `?ver=`, `<meta generator>`), and `probe_two_fa_route` declares
  `also_assertions=[p_skip_onboarding_route]` so **one 400/404 response yields
  two condition records from one request**.  v2 adds two live-only layers that
  never amend the frozen mapping:
  * `request_overrides.probe_config_application_public` → `headers: ["Accept: */*"]`
    (the mapping request has no `Accept`; without it Joomla answered 406),
    merged onto the mapping request by `LiveAdapter.effective_request`;
  * `probe_additions.CVE-2024-10924.observe_plugin_readme_version` → a static
    `readme.txt` probe deciding `p_version_observed` independently of 2FA
    (the asset `?ver=` signal is 2FA-gated), merged into the coordinator's probe
    view and the verifier's G7 view.
  The replay contract `config/evidence-contracts.json` (d4f691c4…) is untouched
  and still drives offline-replay / evidence-replay / smoke.
* Evidence for a live run is written to `runs/<run_id>/raw/<assessment_id>/<check>-<n>.txt`
  and registered in `raw-manifest.json` with `source="live"`. There is **no
  fallback to a historical artifact**; a transport error / timeout becomes
  `unavailable` with no predicate value.
* `config/live-targets.example.json` is the committed schema (`base_url` is the
  `http://127.0.0.1:<port>` placeholder); the real map `config/live-targets.json`
  is gitignored. The transport must run where the loopback port is reachable
  (on the lab VM, or through SSH forwards) and records `transport_location` /
  `transport_host` in the run manifest.
* `--cases` is **required**: `2fa_on`/`2fa_off` share one container state, so
  live never defaults to the 10 pilot cases. Batch order, per-VM target configs
  and the 10924 baseline restore are documented in `LIVE-RUN.md`.
* `17 requests / 10 pilot cases` is **nominal** (pilot plan §2); the run reports
  `n_requests` actually attempted, `n_responses_captured`, and why they differ
  (early stop, failure).
* `--transport fake` opens no socket: with `--fake-responses` it replays a
  deterministic target fixture, otherwise every check gets a plain 404 stub that
  decides nothing. The real `--transport http --provider deepseek` command is
  not run by this phase.

## Phase 8: LLM output robustness (`fix đợt 3`, live spec §11)

The live run `live-b1-10924-2fa-on` ended with `run_status=error` because the
model's second claim was not parseable JSON ("not valid JSON"). That is an
integration failure, not an evidence-based abstention. The provider now records
exactly why.

* **Order of operations in `DeepseekProvider.complete`**: strip **one** outer
  Markdown code fence (untagged or `json`-tagged; see `strip_one_outer_fence`;
  nested fences are not unwrapped)
  → `json.loads` → `isinstance(obj, dict)` → `redact_obj(..., drop_secret_fields=True)`
  → `json.dumps` → parse the serialised result again. The old "redact the raw
  string first, return the redacted string on failure" path is gone: a response
  that is not one complete JSON object is never returned.
* **No first-object extraction**: `{"a":1}{"b":2}` / trailing prose is rejected
  (`Extra data`), because `json.loads` is applied to the whole content.
* **One bounded retry** (`max_attempts=2`) covers `finish_reason=length`, empty
  content, invalid JSON and non-object JSON. Exhausted attempts raise
  `DeepseekOutputError` (HTTP 200, invalid model output) — distinct from
  `DeepseekHTTPError` (non-2xx) and `DeepseekTransportError` (network/timeout).
  No mock fallback, and the target request is never resent.
* **Diagnostics per attempt** (`api-attempts.jsonl`): `content_length`,
  `content_sha256` (hash of the full content), `content_redacted` (full content
  with the role key / `sk-…` / canaries redacted; `reason`/`note`/`cross_check`
  bounded to 200 chars), `parse_before` `{status,error,pos,lineno,colno}`,
  `parse_after` `{status}`, and `error_kind`. No API key and no long reasoning
  is stored.
* **`runs/<run_id>/live-report.json`**: per case — assessment_id, prediction,
  B, P_i, run_status, stop_reason, rounds, n_tasks, n_claims, n_verifications,
  conflicts, `provider_errors` (`event`, redacted `reason`, `kind`) and an `api`
  block with `http_status` / `finish_reason` / `error_kinds` per attempt. The
  run-level `summary` counts `n_invalid_model_output`, `n_http_error`,
  `n_transport_error`, `n_provider_response_invalid`, and the
  `error_taxonomy` states that invalid model output is **not** an abstention.
  A run that errors still writes every bundle file.


## Phase 10: transport retry + coordinator output budget

* **Coordinator output budget**: `config/agents.example.yaml` now overrides
  `max_tokens: 8192` for the **coordinator** as well as the verifier (the
  coordinator hit `finish_reason=length` once the candidate list grew with the
  readme probe addition). Every other role (recon, nuclei, specialist) still
  inherits the global settings (temperature 0, max_tokens 2048,
  timeout_seconds 30) — the global block is unchanged. Effective per-role values
  keep being recorded in `manifest.json` (`role_request_settings` +
  `providers[].request_settings`), in every `api-attempts.jsonl` record
  (`request_settings` + `usage`) and in `token_totals`.
* **Transport retry, once**: a transient network/timeout failure
  (`DeepseekTransportError`, `URLError`, `TimeoutError`, `socket.timeout`,
  `ConnectionError`) is normalised to `DeepseekTransportError` and retried
  **exactly once** inside the existing `max_attempts=2` loop. HTTP status errors
  (`DeepseekHTTPError`, e.g. 401/500), config/auth failures
  (`ProviderConfigError` / `ProviderNotConfigured`) and any other unexpected
  exception stay **terminal** — no broad "retry every exception" behaviour, no
  mock fallback, and the target request is never resent.
* **`retried` flag per attempt**: `api-attempts.jsonl` records carry
  `"retried": true` for a transient failure that was retried and `false`
  otherwise. This separates *recovered* from *final*: a recovered transport
  error is an attempt with `error_kind="transport_error"` + `retried=true`
  (no provider-error diagnostic), while the last, unresolved one is
  `error_kind="transport_error"` + `retried=false` and is the only one that
  produces a `claim_provider_error` / `verifier_provider_error` diagnostic
  (counted as `n_transport_error`).
* **`live-report.json`**: the per-case `api` block exposes `retried` on each
  attempt plus `n_retried`, and the run-level `summary` gains
  `n_retried_attempts`.

## Phase 11: planner synced with conclusion engine + stop-decision validation

* **`conclusion_state` in the plan payload**: every coordinator call now carries
  the conclusion engine's current view — `prediction`, `B`,
  `product_identified`, per-path `P_i` + undecided conditions, the flat
  `undecided_conditions` list and `identity_missing`. The frozen conclusion rule
  and the planner's stop heuristic can no longer drift apart silently.
* **Identity is a gate for every conclusion other than `Unknown`**: an untried
  identity/version check (E5 / `product_identified`) is decisive even when every
  impact path is already closed. **NA branch-b (config-blocked) needs correct
  product identification but NOT the exact version**; only `B` (Applicable /
  branch-a) needs a version.
* **Stop-decision validation + bounded re-plan**: when the planner reports
  `stop:true` while untried checks remain that could supply a decisive gate
  (identity when `product_identified=False`; an undecided path condition while
  `B≠False`), the runtime sends a `feedback` block and re-plans **at most once**
  (`_max_replans = 1`). If the planner still stops, the run records
  `planner-stop-error` with the decisive untried checks and keeps the prediction
  `Unknown` — it does not call this "evidence exhausted" and does not self-assign
  identity/verdict (stop reason maps to `run_status="partial"`).
* **live-report**: `planner_stop_error` is a provider-error event with its own
  taxonomy entry (a planner decision error, not evidence exhaustion).
* **Skills v2**: `skills/coordinator.md` and `skills/common.md` carry an explicit
  version line and spell out the three conclusion branches and the identity gate.

## Phase 12/13: evaluator-side scoring bridge + final gate

`score_benchmark.py` turns stored decisions into benchmark scores **offline**
(no network, no DeepSeek, no target, no re-run). It is evaluator-only and never
writes into a run directory.

* **Pipeline**: `decisions.json` (`runs/<run_id>/`) → `OpaqueBridge.real_case_id`
  maps each opaque `assessment_id` back to the benchmark `case_id` → the ground
  truth is joined **after** the prediction → `experiments/methods/metrics.py
  ::evaluate` computes the metrics. **D-026 stays frozen**: the bridge has no
  formula of its own and a monkeypatched `evaluate` changes its output (tests
  assert this), so precision / recall / F1 / coverage / Unknown rate keep the
  single source they had before.
* **`raw_prediction` vs `scored_prediction`** (benchmark plan §10): every record
  keeps the as-recorded `raw_prediction` and the `scored_prediction` used by the
  metric — `Unknown` when `run_status` is `error` or `partial`, otherwise the raw
  value. `score()` therefore turns a failed run's determinate verdict into an
  honest abstention (`U_A`/`U_N`), and `attribution.prediction_overrides` lists
  every `raw → scored` change with its `run_status`/`stop_reason`. The freeze
  formulas are **not** re-implemented.
* **Run identity is kept separate**: every record keeps `replicate`, `run_id`
  (from its run directory) and `run_status`/`stop_reason`; the report scores each
  replicate on its own and attributes decisions by `run_status` and
  `stop_reason`. A `partial`/`error` run is flagged, not silently averaged away.
* **Validation, never repair**: `invalid_id` (unmappable `assessment_id`),
  `duplicate_case_replicate` (same case twice in one replicate) and
  `missing_prediction` (empty / unknown prediction) are structural errors —
  they make the CLI exit non-zero. A cohort case with no decision is reported as
  `missing_case` + `completeness=false` and **is not auto-filled with
  `Unknown`** (it was not measured); in normal mode that alone does not fail the
  run.
* **Final mode (`--final` / `build_report(..., final=True)`)** is the
  pre-registered freeze check: exactly replicates `[1, 2, 3]`, one run directory
  per replicate, and **all 65 scored cases** declared by
  `config/benchmark-eligibility.json` (`N=65 = 70 − 4 Roundcube config_on
  excluded by D-068 − 1 Unresolved case`). The 5 excluded cases may be absent
  and never enter the metric; a missing/extra replicate, a missing scored case,
  an unscorable prediction, a duplicate or an unmappable id **blocks** the
  output: exit code ≠ 0 and only a diagnostic report is written (no benchmark
  metrics, no `Unknown` fill).
* **Three independent replicates, no vote**: `consistency()` reports each case's
  scored prediction per replicate (plus `raw_predictions`) and the agreement
  level (`3/3`, `2/3`, `0/3` all-different). It never votes the replicates into
  one answer and never selects a "best" replicate.
* **CLI**: `python3 score_benchmark.py --manifest <file> --cases <cases.json>
  --out <report.json> [--final] [--eligibility <manifest>]`; the manifest declares
  `{"runs": [{"replicate": 1, "dir": "runs/<run_id>"}, ...]}` (calibration and
  smoke runs are simply not listed). The report holds `cohort`, `validation`,
  `final_mode`, `per_replicate` (metrics + `n_present`/`n_completed`/
  `n_partial`/`n_error` + `n_prediction_overridden`), `attribution` and
  `consistency`; a short summary goes to stdout.
* **Tests**: `tests/test_phase12_scoring.py` covers the three verdicts, opaque-ID
  mapping, missing case, duplicate, errored run, consistency (no vote) and the
  frozen-metric delegation. `tests/test_phase13_scoring_final.py` adds
  `raw`/`scored` for error/partial, consistency on scored values, the final
  3×69 gate (missing replicate/case/prediction/duplicate, unresolved-case
  absence allowed) and the contract-v3 checks below.

## Phase 12/13: live contract v3 — executable unauth probes

The live contract `config/evidence-contracts-live.json` is now
**`fusion-v2/evidence-contracts-live-3`**, sha256
`53396058362f2e37db14a5dd2240e725c2bd96a57665d45604285c444eac84ac`
(v2 was `cd7b2ce6…`). It only adds deterministic interpretation rules for probes
whose frozen-mapping `interpret` was prose; the mapping `02eede51…`, the replay
contract `evidence-contracts.json` (`d4f691c4…`) and the request/validation data
are **unchanged** (requests still come from the mapping; `request_overrides` and
`probe_additions` keep their v2 content).

Added in v3 (readiness table §6.4 C-10 / D-067 unauth scope):

* `observe_php_version` — `X-Powered-By: PHP/8.x` (`p_php8_runtime`, CVE-2021-29447).
* `observe_fixture_asset_version` — Ele Custom Skin asset `?ver=3.1.3`
  (`p_trigger_plugin_present`, CVE-2022-21661; version token carried).
* `probe_fixture_route` — `admin-ajax.php` ecsload route present (200/5xx) vs
  ambiguity on 400/403 (CVE-2022-21661).
* `probe_secret_login_redirect` — 3xx with a `Location` that is not
  `/wp-login.php` (`p_secret_login_configured`, CVE-2021-24917); 200/4xx and a
  redirect back to `/wp-login.php` stay ambiguous.
* `probe_um_register_form` — 200 + `um-form` + `user_login-7` + `_wpnonce` on
  the `page-id-6` form (`p_open_registration_form`, CVE-2023-3460).

`pending_unobservable` — probes/conditions with no executable rule in the
**current** catalog/implementation. These are **catalog/implementation gaps**,
not a proof that the condition can never be observed unauth, and not a guarantee
that the case will score `Unknown`; a verdict still follows the B/identity/path
rule from whatever evidence the run actually acquires (no verdict is forced):

* `probe_comment_form` (CVE-2015-3440) — mapping status `pending`, no validated
  unauth capture/control in the current catalog.
* roundcube version (`CVE-2020-12625/44026/5631/37383`, `12640/12641` config-off)
  — no benign HTTP-observable version rule in the current catalog (D-023/§112).
* nginx backport (`CVE-2021-23017`) — `Server: nginx/1.18.0` does not expose the
  distro revision under the current probe; `p_build_patched_backport` is
  `observable:false` (D-020.2).
* Drupal exact core version / `p_core_version_lt_*` — `observable:false` in the
  current mapping; `observe_xgenerator_drupal` gives the product family only.
* `CVE-2019-10692` — readme is `Stable tag: trunk`; version only in the
  changelog head (deferred, D-042/D-043).
* `CVE-2024-28000` crawler semantics — C-07 `interpretation-unresolved`, no
  executable `true_when` agreed yet.
* `p_woocommerce_active` (`CVE-2023-28121`) / `p_plugin_wfm_present`
  (`CVE-2020-25213`) — mapping has no probe for these conditions in the current
  catalog.
* auth/session-only conditions — not observable under D-067 (unauth only); this
  leaves the condition Unknown, not the whole case.

`tests/test_phase13_scoring_final.py` re-checks the new rules against the real
saved raw captures, verifies that the eight v2 checks produce identical claims,
and confirms `offline-replay` / `evidence-replay` / `smoke` still reproduce the
10-case pilot baseline.


## Phase 6: version normalization + narrowed Apache excerpt

* Structured version = `{product, version, raw}` on claims/observations. The
  canonical bare `version` is what range matching uses; `raw` is provenance and
  `product` supports the product cross-check. `"Apache/2.4.49"` and `"2.4.49"`
  normalize to `version="2.4.49"`.
* The Apache `observe_server_header` evidence source now includes only the
  `Server:` header line; traversal request paths, marker content and reproduce
  output are excluded from the excerpt sent to the model.
* Evidence contract/source versions: `fusion-v2/evidence-contracts-2` and
  `fusion-v2/evidence-sources-2`.
  - `config/evidence-contracts.json` sha256 `d4f691c4107fda8ef47ada61cf7210319e115eead7ba7d7186c0bf58a0d726ab`
  - `config/evidence-sources.json` sha256 `b85c5c00d3d037bf53c3c88888de7bc71e7efdbdd4a175ba7b9755d4fd7397e6`

## Phase 5 trial: per-role request settings + truncation handling

* `config/agents.example.yaml` may override `request_settings` per role; missing
  keys inherit the global settings (temperature 0, max_tokens 2048,
  timeout_seconds 30). The verifier role currently overrides `max_tokens: 8192`.
  The effective per-role values are recorded in the run manifest, smoke
  `effective_settings`, and every `api-attempts.jsonl` record.
* `finish_reason == "length"` is treated as an incomplete response even when
  content is non-empty and JSON-parseable. It follows the same bounded retry as
  empty content (exactly one retry; then a provider error, never mock fallback).
* API `usage` counters are recorded per attempt when present (never invented);
  `manifest.json` / `smoke-report.json` add a per-run `token_totals` summary.

## Phase 4 hardening

* **Structured version carriage**: `Observation.version` and `Claim.version` are
  first-class fields. The verifier extracts the token from the evidence excerpt
  via the executable contract and copies it into the claim/ledger; `B` is
  computed from this field only (never parsed from free-text `reason` and never
  from ground truth). A claim version that does not match the excerpt token is
  rejected/partial; a version assertion without a structured token leaves `B`
  Unknown.
* **API attempts + empty-content retry**: every HTTP attempt is recorded in
  `runs/<id>/api-attempts.jsonl` with role/model/endpoint, attempt number,
  timing, HTTP status, finish_reason, content length, tool-call presence,
  truncated+redacted response snippet and error. Empty content with no tool calls
  gets exactly one retry; other failures are not retried and never fall back to
  mock.
* **Provider-error run status**: any provider/verifier error forces
  `run_status="error"` on every exit path, including an early decisive verdict;
  the redacted error is retained in diagnostics and smoke `provider_errors`.

## Phase 3 additions

* **Real DeepSeek HTTP provider**: `DeepseekProvider` POSTs Chat Completions to
  the enforced endpoint with tool-calls + JSON mode support. A transport is
  injectable for offline tests; production uses the stdlib urllib transport.
* **Provider selection**: `--provider {mock,deepseek}`; mock is the default for
  the two replay modes and mandatory/explicit for `smoke`.
* **Three-layer redaction**: model payload objects (secret fields removed),
  logs/diagnostics, and provider exceptions/HTTP error bodies. The key is only
  in the Authorization header; no key is written to any run file.
* **Verifier evidence view**: every claim gets `{excerpt, artifact_ref,
  artifact_sha256, contract}`; a decisive value that contradicts the executable
  `true_when`/`false_when` is rejected/partial. Two `p_version_observed` claims
  with different tokens on the same component/scope conflict and keep both raw
  claims.
* **Shared-path test**: CVE-2019-6340's shared conditions produce one assertion
  each; `path_rest` and `path_jsonapi` are evaluated from their own remaining
  conditions, so blocking one path does not block the other.
* **DeepSeek smoke**: `smoke --provider deepseek --cases <ids>` records the 4
  step trace (plan → worker → verifier → conclusion) with inspectable detail:
  planned tasks, worker claims, verifier decisions/checks, and the B derivation
  (observed version → per-source range verdicts → chosen source/precedence)
  plus per-path P_i. Provider/model/endpoint/request settings and redacted
  errors are recorded; it remains explicitly **not a benchmark**.

## Phase 2 additions

* **Conflict finalization** (`runtime/ledger.py`): assertions are keyed by
  `(cve_id, condition_id, scope_key)`. A new accepted True/False claim that
  disagrees with an existing accepted claim on the same assertion + scope turns
  the assertion into `Unknown` with `conflict=true`; both claims stay in
  `conflicts[]` and in the append-only claim records. Different scope is stored
  separately. A conflict on a non-decisive assertion (e.g. `B=False`) does not
  block finalization; the Decision records the conflict.
* **Shared conditions** (`rules/conclusion.assertion_ids_for` +
  `Ledger.init_assertions`): one assertion per condition id; `paths[].all_of`
  reference the same assertion. CVE-2019-6340 `p_link_field_fixture` /
  `p_auth_content_creation` are each one assertion used by both paths.
* **Verifier** (`rules/verifier.py`): resolves evidence refs, checks the
  artifact sha256 against the run's raw manifest, matches scope, enforces G7,
  reports source-dependency (`same-readme`/`same-range`/`same-response` are not
  independent), and reports conflicts. `rules/claims.py` remains the stable
  wrapper used by the coordinator.
* **Raw manifest** (`runtime/raw_manifest.py`): every raw artifact read is
  hashed once (cached) and recorded with path/sha256/bytes/source/time; each
  redacted excerpt is recorded with its own hash and assertion/check ids. A
  second read of the same path cannot produce a different hash.
* **Skills**: `skills/common.md` + `skills/<role>.md` are concatenated into each
  agent's system prompt. `validate-config` fails if a configured role's skill
  (or `common.md`) is missing.
* **Model wiring**: `DeepseekProvider` resolves its own `MODEL_ENV_BY_ROLE`
  variable or an explicit `model`; no model/key fallback across roles.
  Run metadata records the mock/real model and request settings; no key value
  is ever written or printed. Phase 3 enables the HTTP call only when
  `--provider deepseek` is selected; tests use an injected transport.
* **Redaction**: excerpts and provider payloads strip `Authorization`,
  `*API_KEY*`, JSON/YAML secret assignments, project canaries/markers
  (`RQ-C1-*`) and lab identifiers. The 23752 predicate needs the JConfig key
  names only; the canary/password value is removed.
* **Evidence replay** (`cli.py evidence-replay`): the worker sees only
  `{redacted excerpt, true_when/false_when/ambiguity_when contract text}`. The
  deterministic mini-interpreter applies executable contract data from
  `config/evidence-contracts.json`; `rules/claims.py` validates. `B` is derived
  from the accepted version claim via the frozen `methods.fusion` range matcher
  (advisory > patch > cpe). Reference `predicate_value`, labels, expected B and
  prediction stay test-side only.
* **Smoke** (`cli.py smoke`): the same mock pipeline on the 10 pilot cases; it
  writes a smoke report with errors and not-done items and is **not** a
  benchmark.

## How conclusion reuse is wired

`rules/conclusion.py` imports `experiments/methods/methods.py` (the frozen v1
implementation) and calls its `_conclude_level2` directly:

* `B` is taken from `methods.fusion(...)` tier 1–3 (the frozen v1 build rule);
  this module never recomputes a range/patch decision;
* the ledger supplies `P_i` values (accepted claims only);
* `_conclude_level2` produces the branch-a / branch-b / `Applicable` /
  `Not Applicable` / `Unknown` result. No local verdict rule exists.

`tests/test_conclusion.py` checks:

1. the thin wrapper is **byte-identical** to `methods.fusion` on the 10 pilot
   cases when given the same `(B, preds, evidence)`;
2. the runtime prediction is identical to v1 fusion on all 10 pilot cases;
3. monkeypatching `_conclude_level2` proves the runtime actually calls it.

**G7** is enforced twice: `rules/claims.py` refuses True/False unless the
mapping's probe `validation.status == "verified"` (otherwise `pending` +
`Unknown`), and `rules/conclusion.py` downgrades a v1-derived `B` to `Unknown`
when the ledger has no accepted version/build claim.

## Frozen inputs (read-only)

| Artifact | Hash |
|---|---|
| `notes/collector-mapping-30cve.md` | `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` |
| `experiments/methods/data/observations.json` (replay corpus) | `f5946923dc1a2c0444e47fed006ede1594961f7497d04abe5187770b01b424d7` |
| `experiments/methods/data/cases.json` (GT; only a label-free view is used) | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` |

The mapping and observations hashes are pinned in code; a mismatch is a hard
failure. The snapshot cohorts are loaded/verified through the frozen v1 harness
reader (`experiments/methods/harness.py`). No frozen file is written.

## Credentials and models

Five method-runtime roles, each with its **own** key variable and model variable:

| Role | Key env | Model env |
|---|---|---|
| coordinator | `FUSION_V2_DEEPSEEK_COORDINATOR_API_KEY` | `FUSION_V2_COORDINATOR_MODEL` |
| recon | `FUSION_V2_DEEPSEEK_RECON_API_KEY` | `FUSION_V2_RECON_MODEL` |
| nuclei | `FUSION_V2_DEEPSEEK_NUCLEI_API_KEY` | `FUSION_V2_NUCLEI_MODEL` |
| specialist | `FUSION_V2_DEEPSEEK_SPECIALIST_API_KEY` | `FUSION_V2_SPECIALIST_MODEL` |
| verifier | `FUSION_V2_DEEPSEEK_VERIFIER_API_KEY` | `FUSION_V2_VERIFIER_MODEL` |

Model priority is **env > config `agents.<role>.model` > error** (no hidden
default). Roles may share the same model value; keys are never shared or
borrowed. The key is sent only as `Authorization: Bearer` to the enforced
DeepSeek endpoint (`https://api.deepseek.com` or its `/v1` alias); other hosts
(including `api.openai.com`) and plain HTTP are rejected before a request.

A local `experiments/fusion-v2/.env` (or `<cwd>/.env`) is loaded once at CLI and
provider entry. Supported syntax is simple `KEY=value` / `export KEY=value`,
blank lines and `#` comments; real environment variables always win and values
are never printed. `validate-config` reports only `key_configured` /
`model_configured` booleans plus the variable names.

`--provider` defaults to `mock` for `offline-replay` / `evidence-replay`
(regression). `smoke` requires an explicit `--provider mock|deepseek`. A
deepseek run with a missing key/model, a non-DeepSeek endpoint or an HTTP/
transport error exits non-zero with a redacted error — it never silently falls
back to mock. The test suite injects a fake HTTP transport and never calls the
real API.

## Adapters

* `knowledge.py` builds the public `CVEKnowledge`: label / branch /
  `development_use` blocks, fixture descriptions, container/control-state names,
  case suffixes and raw experiment paths are stripped; artifact paths become
  opaque ids. This is best-effort de-identification, not a claim of anonymity.
* `replay.py` reads the frozen `observations.json` as evidence. Every observation
  is tagged `acquisition_mode="replay"` and keeps the real artifact hash; replay
  is never described as live collection.
* `benchmark.py` maps `case_id -> opaque assessment/target id` deterministically.
  The reverse map stays evaluator-side; `join_ground_truth()` is deliberately
  `NotImplementedError` (no label join in this phase).

## Spec ambiguities resolved here

1. **`skills/` is not in the spec §1 tree.** The config still declares the five
   `skills/<role>.md` paths (forward references); `validate-config` reports them
   as a warning instead of failing. No skill runtime is implemented.
2. **Anti-loop wording.** The spec says "a fingerprint already ran without a new
   accepted claim". A repeated *identical* check cannot learn anything from
   itself, so the ledger rejects the repeat even if that check produced claims,
   and only allows it when an accepted claim from a *different* task fingerprint
   appeared since the run. This is stricter than the literal wording and is what
   the anti-loop test asserts.
3. **Early stop on branch a.** Once `B=False` the loop stops before collecting
   remaining preconditions, so `P_i` may stay `Unknown` even though v1 computed
   it from already-frozen evidence. The prediction is unchanged; the runtime
   simply does not run unnecessary checks (stop rule (a)).
4. **Opaque gateway.** Replay uses a neutral loopback URL for the scope check and
   makes no request. As the design warns, changing an id does not by itself
   remove every possible state correlation; the limitation is recorded in the
   run manifest.
5. **Mapping contracts are prose.** The mapping's `true_when`/`false_when` are
   natural-language conditions; their executable regex form lives in
   `config/evidence-contracts.json` (data, with a `contract_ref` to the mapping),
   not hard-coded in an adapter. The model still receives the prose contract.
6. **`run_status`.** `completed` = the loop reached a normal stop, including an
   honest `Unknown` after every allowed action was tried; `partial` = the loop
   stopped early (no-progress / unresolved conflict / a tool failure) while the
   assessment was still incomplete; `error` = provider/plan/executor
   infrastructure failure. None of these is converted into a negative verdict.

## Not done in this phase

No live assessment, no DeepSeek inference, no scanner (Nuclei/WPScan/ZAP), no
Arm S facts, no ground-truth join, no metrics/benchmark, no changes to the frozen
mapping, snapshot, cases, labels or historical v1 results.

## Fix version 1 (D-070, 2026-11-03) — evidence view, transport, redirect, recon

The D-069 campaign (`benchmark-freeze-manifest.json` `af6beef6…`) stays frozen
byte-identical; these are a **new version** of the implementation. Four defects
measured by that campaign were fixed (detail:
`NOTE-fix-v1-2026-11-03.md`; attribution of the 7 delta cases:
`campaign-2026-11-03/attribution-7delta-2026-11-03.{json,md}`).

* **Evidence view** (`adapters/live.py::_excerpt`, `runtime/raw_manifest.py::record_excerpt`):
  the excerpt keeps the status line + headers, the head window up to `max_chars`,
  and — when a **contract-declared** regex (`extract.patterns`, `true_when`,
  `false_when`, `ambiguity_when`) matches past the head — an extra window around
  that match. Every excerpt entry now records `raw_sha256`, `excerpt_offset`,
  `excerpt_length`, `truncated`, `truncated_at` and `windows` (byte offsets into
  the raw artifact). No ground truth or reference verdict is consulted.
* **Transport** (`runtime/transport.py::HttpTransport.request`):
  `http.client.IncompleteRead` / `HTTPException` while reading a body is a
  **valid** response with `complete=false`, `declared_content_length` and
  `received_bytes` (the 0-byte CVE-2023-6553 `backup-heart.php` case); it is
  neither an error nor an "empty success".
* **Redirect as evidence** (`adapters/live.py::lookup`, `config/evidence-contracts-live.json`):
  new per-check `redirect: "evidence" | "follow"` (default `follow`).
  `probe_secret_login_redirect` is `evidence`: the 3xx + `Location` is recorded
  as the final observation (`redirect_followed=false`, redacted target), the hop
  is never followed, and scope control still runs for recording only. Live
  contract bumped **v3 `53396058…` → v4 `0911e3f3…`**; v3 is kept as
  `config/evidence-contracts-live-v3.json`.
* **Output budget** (`config/agents.example.yaml`): role `recon` now requests
  `max_tokens: 8192` (it hit `finish_reason=length` on the large WP excerpts);
  the global default and the other roles stay at 2048.

The replay contract `evidence-contracts.json` (`d4f691c4…`), the frozen mapping
`02eede51…`, `methods.py`/`metrics.py` and the campaign artifacts are untouched.
Tests: `tests/test_phase14_*.py` (30 new checks, offline, no socket).
