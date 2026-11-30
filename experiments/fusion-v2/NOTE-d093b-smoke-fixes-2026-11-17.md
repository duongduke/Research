# D-093 native-smoke follow-up — four defects fixed (offline)

Date: 2026-11-17. Scope: implementation + offline verification only. **No lab, no
scanner binary, no model call, no benchmark, no commit.** Authority: D-093 §5 +
`experiments/fusion-v2/arm-u/benchmark-n63/native-smoke-d093-2026-11-16/REPORT-2026-11-16.md`
(§3.1–3.5, §5.4–5.7) + `artifacts/worker-payload-gap.json`. No verifier/G7 rule,
frozen mapping, method or metric was changed.

## 1. Worker contract `validation_status` not propagated (critical)

`Coordinator._probe_contracts()` keeps a probe addition's `validation_status` at
the **top level** of the merged contract; `_worker_claim()` read only
`interpret["validation_status"]`. A verified probe therefore reached the worker as
`null` while the verifier's G7 view said `verified`, so a correct impact match
could never be proposed as `True`.

Fix (`runtime/coordinator.py`): `_acceptance_field(check_id, key, contract,
interpret)` resolves a field in the **same order the verifier resolves it** —
branch `interpretation` → merged contract → evidence-contract maps (`body_required`,
`empty_body_required`, …) → inline check contract. The evidence payload's
`contract` block now carries `validation_status`, `body_required`,
`empty_body_required`, `expected_path` and `endpoint_path`. Nothing new is a label,
a reference value or a prediction; every field is contract provenance the verifier
already uses. Regression: `tests/test_phase35_d093_smoke_fixes.py` asserts the
worker payload equals the `_probe_view` status for a verified (6553) and a pending
(41773) check.

## 2. 6553 excerpt / artifact pointed at exchange 1 (readme)

`runtime/nuclei_runner.py`: for a multi-exchange dump the observation is now bound
to the **deciding exchange** the JSONL match names (block N / exchange M):

* the deciding exchange is cut out of the same captured bytes into
  `rr/http/exchanges/<dump>__block2_exchange2.txt`; that slice is the observation's
  `artifact_ref`/`artifact_sha256/raw_sha256`, and it equals
  `multi_response.matched.raw_sha256` and `deciding_raw_sha256`;
* the excerpt **leads** with the deciding response and keeps the other captured
  responses after it, so a flow contract over several bodies (6553's
  `Backup Migration` + `200`) can still be re-derived and no captured exchange is
  dropped;
* `excerpt_offset` now counts into the slice artifact;
* the whole dump stays byte-exact in the attempt directory, is listed in
  `fixture_files` and cited as `nuclei.raw_dump_ref` / `raw_dump_sha256`;
* version-channel records are bound to **their own** block slice as well
  (`_version_channels`), so a version excerpt never rides on the impact hash.

No request is re-sent; `dump_errors` are unchanged; `deciding_block`,
`deciding_exchange`, `artifact_section` and `artifact_line` are in the trace.

## 3. 41773 — the V12 GET via `/cgi-bin/` + a sha-scoped traversal allowance

Measured matrix (report §4): V12 `GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd`
→ 200 + `root:` direct, 400 ingress; the derived `/icons/…` GET → 403 direct,
400 ingress.

* The derived artifact `experiments/methods/nuclei/templates/derived/CVE-2021-41773-lfi.yaml`
  now sends the **V12 GET** (read-only LFI file read; no `/bin/sh`, no CGI
  execution), own sha256 `9c85e38af6e811bf64f4be930804820ee0890d64538845089babd7b94a6943bc`,
  pinned in `config/nuclei-template-catalog.json` and in
  `config/evidence-contracts-nuclei.json` (request path + tool sha + note).
  The `/bin/sh` CGI-RCE branch stays refused.
* `runtime/policy.py`: new `TEMPLATE_TRAVERSAL_ALLOWANCE` registry keyed by the
  **template sha256**, listing the exact raw traversal path that template may
  send. `validate_request(..., traversal_allowance=...)` still refuses every
  traversal unless the raw path is listed **and** the run's own allowlist names it.
* `runtime/nuclei_matchers.py`: the pinned-stock gate reads the **same** registry,
  so the `/cgi-bin/` refusal has one narrow, sha-scoped exception (recorded as
  `requests[].traversal_allowance`); any other depth/encoding, any `/bin/sh` and
  all CGI stay refused.
* `runtime/executor.py` asks the adapter for the allowance
  (`NucleiReplayAdapter.traversal_allowance_for`) and passes it to the per-request
  policy, so the argv gate (`request_policy: true`) and the dispatch-time policy
  now agree for this template.
* The nginx **ingress 400** is recorded in the YAML, the catalog entry and the
  overlay note as the correctly-attributed ingress limit for this request.

## 4. 28000 — no `impact_confirmed` record off the readme/version block

`adapters/nuclei.py`: `_version_only_match(finding)` — when every matched block is
a block consumed by an observed version extractor, the main (impact-shaped) record
is not emitted; only the `p_version_observed` record remains. A no-match and a
template without a version extractor are unchanged, and 6553 (blocks 1+2 matched)
still emits its reachability record.

## 5. Verification

* New `tests/test_phase35_d093_smoke_fixes.py` (10 tests) covers all four defects,
  including: worker payload == verifier G7 status (verified and pending), the 6553
  slice/hash == the matched exchange while the dump is kept, the 41773 template ==
  the V12 GET + gate acceptance + executor no longer rejecting it, and 28000
  emitting only the version record.
* Updated the tests that encoded the fixed behaviour: the 41773 derived artifact
  assertions (phase32), the 28000 version-only claim expectation (phase33, now
  "no impact record at all"), the nuclei-overlay sha pins (phase15–20) and the
  campaign-manifest pin path (phase27/29).
* New campaign freeze manifest for this code state:
  `arm-u/benchmark-n63/freeze-manifest-n63-campaign-d093b-2026-11-17.json`
  (sha256 `7576c335ac1846744a57376e2312d386bab3b4ffcaf97fab4496171321ae103d`)
  (builder unchanged in process; the derived-artifact pin, overlay sha and scope
  text updated). The D-069/D-080 anchors, the frozen mapping, methods and metrics
  are untouched; the D-093 manifest `953ac5ca…` is left as the historical record
  of the smoke that found these defects.

## 6. What is NOT done (next step, not this round)

* No re-smoke. The next native smoke must use the d093b manifest and re-run the
  five cases; `verify_scanner_pins.py` must be pointed at it.
* The 41773 **ingress** cell still returns 400 for the (now correct) V12 request;
  that is a measured ingress limit, not a template defect. A direct-origin
  measurement is the one this artifact is validated against.
* `w8p` output still contains lab WordPress password hashes → redact before any
  hand-off (carried over from the smoke's publication note).
