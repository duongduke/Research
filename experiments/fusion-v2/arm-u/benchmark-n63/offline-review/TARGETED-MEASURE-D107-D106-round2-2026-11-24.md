# TARGETED MEASURE (round 2) — D-107 loopback resolution + D-106 6340 control pair (2026-11-24)

**Scope:** the same *targeted re-measure of 8 already-benchmarked cases* as the round-1 record
(`offline-review/TARGETED-MEASURE-D107-D106-2026-11-23.md`), re-run after the two offline fixes
documented in `NOTE-d107-loopback-resolve-and-6340-control-pair-2026-11-24.md`:

* `runtime/state_changing.py` — the loopback admission now **resolves** the hostname (a
  `case-<token>.lab.test:18080` origin that resolves to `127.0.0.1` is admitted, with
  `resolved_ips`/`basis` in the audit record);
* `config/validation-controls/CVE-2019-6340.json` + its capture pair — the trusted control set that
  lets the D-106 generated `state` check pass the claim-type oracle instead of `missing_fixture`.

Question: do the two CVEs now move at the verdict layer?

Run owner: lab/engineer subagent. Campaign dir (workspace):
`experiments/fusion-v2/arm-u/benchmark-n63/targeted-d107-d106-round2-2026-11-24/`.
Scanner: `/home/walkzz/n63-targeted-d107-d106-round2-2026-11-24/`; lab:
`/home/labtest/n63-targeted-d107-d106-round2-2026-11-24/`.
**No benchmark, no manifest build, no commit.** d095b / d098 / d099 not written.

**Environment:** scanner `walkzz@192.168.153.136` (real `deepseek-flash` provider via
`experiments/fusion-v2/.env`), lab `labtest@192.168.153.141`, sanctioned SSH local-forward
`127.0.0.1:18080 → lab 127.0.0.1:80`. Per case: gate → one `assess` → restore → ledger row; for
`dkg`/`8r5` also the D-107 snapshot → assess → read/delete/verify → state-verify runbook.
Loopback only, no CGI, no RCE. Run timestamps read `2026-11-24T04:31–04:39Z` (workspace date
2026-11-24).

---

## 1. Sync (and the pin that was already fixed)

Six files synced workspace → `/home/walkzz/armu`, re-hashed on the scanner (all OK). A proper
pre-sync backup was taken this time (`/home/walkzz/pre-sync-backup-d107-d106-round2-2026-11-24/`,
3 pre-existing files):

| path (relative to `armu`) | before (scanner) | after = workspace |
|---|---|---|
| `experiments/fusion-v2/runtime/state_changing.py` | `5b5d70d3…` | **`3294164593b2ea30…`** |
| `experiments/fusion-v2/adapters/live.py` | `62e5dd18…` | **`80d9c679dd81cc34…`** |
| `experiments/fusion-v2/config/validation-controls/CVE-2019-6340.json` | *absent* | **`178c3dcb3291c58e…`** |
| `…/captures/CVE-2019-6340/positive-GET-jsonapi-node-article.raw.txt` | *absent* | **`602cce685eb30df3…`** |
| `…/captures/CVE-2019-6340/negative-GET-jsonapi-node-article.raw.txt` | *absent* | **`fb723749e5e73806…`** |
| `experiments/fusion-v2/config/validation-controls/README.md` | `e762246b…` | `d9d141fa…` |

The **harness pin was already correct on the scanner** (`experiments/methods/harness.py`
`451d6efb…` = `MAPPING_SHA256 = 5c9291c5…`; `build_inputs.py` likewise), so no pass-1 abort this
time. The mapping file was not re-synced (workspace unchanged at `5c9291c5…`; every run would have
aborted with `HashMismatch` had the scanner's copy differed — none did). Live contract `12f1746f…`
(v6, 14 checks) unchanged. A full hash compare of `adapters/`, `runtime/`, `rules/`, `provider/`,
`config/`, `tools/`, `experiments/methods/` and `cli.py` between workspace and scanner found exactly
the six files above and nothing else.

**Offline pre-flight on the scanner** (no target contact): `loopback_origin("http://case-dkg.lab.test:18080/…")`
→ `ok=true, basis="resolved-loopback", resolved_ips=["127.0.0.1"]`;
`state_changing_probe_authorizes(...)` → `(True, "ok")`; `find_control_set("CVE-2019-6340")` →
found, `178c3dcb…`; a draft that carries `rq_c1.controls` gates to `verdict=passed, attested=true`
with `claim_condition_state ok`. (A draft *without* the controls block still takes the legacy
`fixture_positive`/`fixture_control` path — expected: the control set is injected at authoring time,
so the round-1 drafts on disk remain gate-pending; this run authored fresh ones.)

---

## 2. Run

Driver `run_targeted.sh` (`b09f189c…`) is round 1's driver with the new roots, the same 8-row
`cases-targeted-d107-d106-label-free.tsv` (`559b52f9…`), and the D-107 runbook for
`CVE-2015-3440`. `logs/campaign-v2-on.tsv` (`14aefffb…`): **8/8 `gate_rc=0`, `assess_rc=0`,
`restore_rc=0`, `restore_ok=true`**; `logs/restore-ledger.tsv` (`1def6585…`) 8 rows, 0 failures.
`dkg` and all four 6340 runs are `completed`/`partial` as noted per case below.

---

## 3. Per-case result — old (d099) vs new

Old = `n63-final-d099-2026-11-22/phase2-v2/v2-on/`; new = this campaign's `phase2-v2/v2-on/`.
`compare-targeted.json` (`a0437921…`).

| token | case | GT | old B | old P_i | old pred | new B | new P_i | new pred | changed |
|---|---|---|---|---|---|---|---|---|---|
| `dkg` | CVE-2015-3440__vuln | Applicable | True | `[Unknown]` | Unknown | True | **`[True]`** | **Applicable** | **yes** |
| `8r5` | CVE-2015-3440__fixed | Not Applicable | False | `[Unknown]` | Not Applicable | False | `[Unknown]` | Not Applicable | no |
| `dnw` | CVE-2019-6340__rest_off_jsonapi_on_869 | Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no |
| `7fq` | CVE-2019-6340__rest_on_869 | Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no |
| `gc9` | CVE-2019-6340__both_off_869 | Not Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no |
| `9j6` | CVE-2019-6340__rest_on_8610_fixed | Not Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no |
| `8a9` | CVE-2020-12625__1_4_3 | Applicable | Unknown | `[Unknown]` | Unknown | Unknown | `[Unknown]` | Unknown | no |
| `e5d` | CVE-2020-12625__1_4_4_fixed | Not Applicable | Unknown | `[Unknown]` | Unknown | Unknown | `[Unknown]` | Unknown | no |

**1/8 verdicts changed: `dkg` Unknown → Applicable** (correct, GT Applicable). Claim-layer changes:

| token | assertion | d099 | new |
|---|---|---|---|
| `dkg` | `p_comments_open_on_post` | accepted, Unknown | accepted, **True** |
| `dkg` | `p_content_column_is_text_64k` | *no claim* | accepted, **True** (v6 contract, `#comment-<id>` match) |
| `7fq` | `p_auth_content_creation` | *no claim* | accepted, Unknown (`probe_login_form`, new dispatch) |
| `dnw`,`7fq`,`gc9`,`9j6` | `p_jsonapi_route_on` | accepted, Unknown | **two claims each, both Unknown**: the frozen mapping probe (`accepted` on `7fq`/`gc9`/`9j6`; `pending` on `dnw`, whose 200 response hits the G7 rule) **and** the generated draft (`partial`, dispatch tool_error — §5) |
| `8a9`,`e5d` | `p_product_roundcube` | accepted, Unknown | accepted, True (unchanged since round 1) |

Tool sequences: `dkg` `[observe_wp_generator, probe_comment_form, probe_comment_content_full]`
(now all three execute); `8r5` unchanged; each 6340 case gains the draft check
(`draft_drupal_jsonapi_route_state` / `draft_cve_2019_6340_jsonapi_route_state` /
`draft_drupal_jsonapi_route_on` / `draft_cve_2019_6340_jsonapi_route`) plus, on `7fq`,
`probe_login_form` (the planner used the now-visible `p_auth_content_creation` gap); `8a9`/`e5d`
unchanged.

---

## 4. CVE-2015-3440 — probe admitted, POSTed, claimed, restored

### 4.1 What the assessment did

`runs/dkg/assess-report.json` (`run_status=completed`, `stop_reason=enough-evidence`):

| step | observation | claim |
|---|---|---|
| `observe_wp_generator` | `live-http:200` (generator `WordPress 4.2-src`) | `p_version_observed = True` |
| `probe_comment_form` | `live-http:200` (81,804-char view; `commentform` + `textarea[name=comment]`) | `p_comments_open_on_post = True` |
| **`probe_comment_content_full`** | **`live-http:302`**, artifact `runs/dkg/raw/…/probe_comment_content_full-0.txt` (`23a3aadf…`) | **`p_content_column_is_text_64k = True`** (accepted) |

Raw request/response (verbatim in the captured artifact):

```
POST http://case-dkg.lab.test:18080/wp-comments-post.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

comment=D107COLUMNPROBE…(290×A)…TAILEND&author=D107Probe&email=d107%40example.invalid&url=&comment_post_ID=1&comment_parent=0

HTTP/1.1 302 Found
…
Location: http://case-dkg.lab.test:18080/?p=1#comment-4
```

So the **resolved-loopback admission worked end-to-end**: the campaign hostname was admitted, the
one POST was sent, and the v6 `true_when` (`30x` + `^Location: …#comment-<id>`) matched with
`false_match=false`, `ambiguity_match=false`. `p_comments_open_on_post=True` and
`p_content_column_is_text_64k=True` are both `accepted` → `P_i=[True]`, `B=True` →
`prediction = Applicable` (*"B=True and path(s) ['path_comment_stored_xss'] have all
preconditions True"*).

### 4.2 Restore (evaluator side, per case, before anything else touched the clone)

| step | result | capture |
|---|---|---|
| snapshot | `state/dkg-before.json` (`snapshot_rc=0`) | lab |
| DB read (before delete) | `comment_ID=4, LENGTH=312, RIGHT(...,7)=TAILEND, comment_approved=0` ⇒ `stored_in_full=True` | `logs/d107-restore-dkg.json` (`af7024eb…`) |
| DELETE marker | `DELETE FROM wp_comments WHERE comment_content LIKE 'D107COLUMNPROBE%'` rc 0 | same |
| verify count | **0** (`rc=0`) | same |
| gate restore | `restore_rc=0` | `logs/restore-ledger.tsv` |
| whole-table state | comments **2 → 2** (IDs 1, 2 with their original lengths 145 / 65535), post 1 still `comment_status=open` | same |
| `state_tool.py verify` | `matches_baseline=true, problems=[]` (dkg and 8r5) | `logs/d107-state-verify-*.log` |
| re-gate after the run | `gate_action.sh gate dkg` → **PASS=6 FAIL=0** | operator run |

`8r5` (fixed): `B=False` stops the run at `observe_wp_generator` (`enough-evidence`), so no probe is
planned; marker rows 0 before/after, comments unchanged (1), state verify matches. `Not Applicable`
is unchanged from d099.

### 4.3 Reporting defect found (safety-relevant, not a verdict issue)

The run **did** POST a comment, but `assess-report.json` says:

```json
"state_changes": {"entries": [], "n": 0, "restore": [], "restore_required": false,
                  "note": "no state-changing probe ran in this assessment"}
```

and no `resolved_ips` / `origin_admission` record is persisted anywhere in the run directory
(`grep resolved_ips` over `assess-report.json`, `provenance.json`, `raw/` → nothing). Cause
(verified by reading the live path): the assess adapter is `WpscanRoutingAdapter`
(`instrument: "wpscan + nuclei tools"`), and **`NucleiReplayAdapter.provenance()` does not include
the wrapped live adapter's `state_changes`** — it returns a fixed dict (`acquisition_mode`,
`contracts`, `inner` = observations sha, `nuclei`, `wpscan`, …). `cli.py` reads
`adapter.provenance()["state_changes"]` from that wrapper, so the inner `LiveAdapter`'s
`state_changes` block (built from `self._state_change_records`, with `origin_admission`) never
reaches the report or `provenance.json`. The per-condition record *does* carry
`state_changing`/`restore_required`, but the report's step view drops those keys too.

Impact: **the report's restore obligation is blank exactly when it is needed.** This run's restore
was driven by the D-107 runbook (marker delete by SQL), not by the report field; an operator reading
only the report would believe no cleanup was due. This is a reporting fix (merge the inner live
adapter's `state_changes` into the wrapper provenance, or read it from the inner adapter), and it
must be fixed before any campaign run is trusted to record its own state changes.

---

## 5. CVE-2019-6340 — control pair clears the gate, admission passes, dispatch hits a runner-pin error

All four cases behaved identically up to admission. From `assess-report.generation_funnel` (schema
`fusion-v2/generation-funnel-2`) and `nuclei_trace`:

| funnel stage | observed (all 4) | evidence |
|---|---|---|
| catalog status | `approved` (pinned `nuclei_2019_6340`), still dispatched (406 no-match) | `nuclei_trace.scheduled` / `binary_result` |
| D-106 trigger | `applies=true`, `branch=approved-pending-condition`, `condition=p_jsonapi_route_on`, `candidates=[p_rest_module_on,p_jsonapi_route_on]` | `detail.generation_trigger` |
| sources | sufficient | `detail` |
| model called | `deepseek-flash`, 1 attempt, `schema_errors=0`, prompt 23,029 chars sha `6ef0d9f0…` (identical for all four) | `draft_research.provenance.attempts` |
| draft emitted | 4 different drafts: `dnw e4d980d0…`, `7fq 245b9373…`, `gc9 c461d592…`, `9j6 1d9b72a5…`; request `GET {{BaseURL}}/jsonapi/node/article` + `Accept: application/vnd.api+json` | `draft_research.written` |
| **gate** | **`verdict=passed`, `attested=true`, `trusted=true`, `scope="attested"`, `control_kinds=["capture"]`**, control-set `fb15423c…`; checks `controls_claim_kind` ok + `claim_condition_state` ok; `fixture_positive`/`fixture_control` **not evaluated at all** | `nuclei_trace.draft.gate` / `.attestation` |
| **admission** | **`state="admitted"`** — `scope_profile` ok (origin `http://case-<token>.lab.test:18080`, paths `/jsonapi`, `/jsonapi/node/article`, `/node/1`, `/user/login`), `draft_gate` ok, `validation_attestation` ok | `nuclei_trace.admission` |
| publication | published as an additive recon contract (`draft_execution.state="scheduled-for-recon"`); the approved pin keeps the nuclei schedule | `detail` sequence `dispatch` stage |
| **dispatch** | **attempted, refused at the runner's preflight**: `NucleiRunnerError: requested template '<draft id>' does not match the pinned template 'CVE-2019-6340'`, `stage="preflight"`, `launched=false` (no binary run) | `nuclei_trace.runner_error`, `steps[].observations[].reason` |
| claim | `p_jsonapi_route_on = Unknown / partial` (*"abstention without a verifiable artifact hash (no-match / tool error)"*) → `P_i` Unknown → verdict Unknown | `steps`, `detail.claim_values=["Unknown"]` |

Per-case dispatch error (all `launched=false`, `stage=preflight`):

| token | draft check id | "requested template" in the error |
|---|---|---|
| `dnw` | `draft_drupal_jsonapi_route_state` | `cve-2019-6340-jsonapi-route-state` |
| `7fq` | `draft_cve_2019_6340_jsonapi_route_state` | `draft_cve_2019_6340_jsonapi_route_state` |
| `gc9` | `draft_drupal_jsonapi_route_on` | `drupal-jsonapi-route-on` |
| `9j6` | `draft_cve_2019_6340_jsonapi_route` | `cve-2019-6340-jsonapi-route` |

All four runs are `run_status=partial` (the draft step is a `tool_error`; every other step is `ok`),
and the funnel's `dispatch` stage is `reached` with `detail.binary_dispatched=false`.

### 5.1 Root cause (confirmed by offline reproduction)

The 6340 run's nuclei runner is constructed for the **approved pinned stock** template with
`pinned_stock=True` (`cli.py::_assess_candidate_pins`, the `status=="approved" and scheduled` branch).
`coordinator._bind_native_runner` then calls `runner.bind_candidate(...)` **without** overriding
`pinned_stock`, so `template_gate` stays `PINNED_STOCK_GATE` and `load_pinned_artifact` refuses a
document that carries `rq_c1` (a model draft). Reproduced on the scanner with the real draft of
this run:

```
stock gate  (pinned_stock=True):  PinnedStockGateError: … the document carries rq_c1, so it is a
                                  model-authored draft: the pinned-stock gate only accepts a
                                  hash-pinned upstream template
draft gate  (pinned_stock=False): OK, template_id = draft_cve_2019_6340_jsonapi_route_state
```

`_bind_native_runner` catches the failure and returns `{"bound": false, "reason": …}`, but the
coordinator does not check it: it still does `self._native_checks.add(check_id)` (so the executor
routes the draft to the nuclei adapter) and records `target["native_binding"] = binding`. The next
`run(template_id=<draft id>)` then fails the runner's own equality check
(`runtime/nuclei_runner.py:_run_impl`) because the runner is still pinned to `CVE-2019-6340`.

Fix candidates (engineer/researcher call, **not** made here): pass `pinned_stock=False` when binding
a *draft* candidate (the gate the draft must pass is `DRAFT_GATE`, which already re-verifies the
hash), **and/or** branch on `binding["bound"]` — an unbound runner must not get the check in
`native_checks`, which would fall back to the read-only HTTP route (the draft is a single
unauthenticated GET, so the plain live-http probe could execute it under the same admitted scope).

### 5.2 The other 6340 condition paths (unchanged, for the record)

* `probe_jsonapi_route` (frozen mapping, `validation.status=pending`) — `dnw` observed **HTTP 200**
  but the claim is `Unknown / pending` under the G7 rule (*"probe validation.status=['pending'] is
  not 'verified'"*); `7fq`/`gc9`/`9j6` observed 404 → `ambiguity_when` → Unknown. Promoting this
  probe is a mapping amendment (D-105 protocol); even then `path_jsonapi.all_of` also requires
  `p_link_field_fixture` and `p_auth_content_creation`, both `observable: false`, so the path
  would stay Unknown.
* `probe_rest_route` — `7fq`/`gc9`/`9j6` 200 + HAL (matches `true_when`) → still Unknown (G7
  pending); `dnw` 406 → ambiguity.
* `probe_login_form` — dispatched on `7fq`, 200 → `p_auth_content_creation = Unknown`
  (login form presence never implies a role).

**Net for 6340: the control pair did its job** — the gate went from
`validation_rejected/missing_fixture` to **`passed` + attested + admitted**, a real milestone. The
chain now stops one step later, at the native-runner binding, so `p_jsonapi_route_on` is still
Unknown and **0/4 verdicts moved**.

---

## 6. Safety end state

* 0 containers with a non-loopback published port; ingress `127.0.0.1:80` only; `grep -c cgi
  nginx-ingress-all.conf` = **0**.
* D-107 marker rows: **0 in every `armu_*` database**; `armu_dkg` comments back to 2 (IDs 1, 2),
  post 1 `comment_status=open`; `dkg` re-gated PASS=6 FAIL=0; `state_tool verify` matches the
  pre-run snapshot for both 3440 clones.
* Exactly **one** comment POST was sent (one per assessment, `max_requests=1`); no retry, no CGI,
  no RCE, no full N=63 run. The comment id was 4 (auto-increment continued past the round-1
  supplement's deleted id 3) — the marker row was deleted and verified.

---

## 7. Findings for the researcher

1. **D-107 now moves the verdict when the origin resolves to loopback**: `dkg` `Unknown →
   Applicable` via a single POST + DB read + clean restore. The resolved-origin admission is the
   change that unblocked it; the fix behaves as designed (and is still exact on
   CVE/check/method/path/body-sha).
2. **The 6340 control pair works at the gate**: `passed/attested/admitted` in 4/4 cases, `fixture_*`
   no longer evaluated, `claim_condition_state` distinguishes 200-with-JSON from 404-HTML. This is
   the first time a generated condition candidate reaches admission on a real case.
3. **New blocker, one layer deeper (6340)**: the admitted draft cannot be bound to the
   stock-pinned nuclei runner, so dispatch fails at preflight (`launched=false`) and the claim stays
   Unknown. See §5.1 for the mechanism and two fix options. **0/4 verdicts** until that is fixed.
4. **Reporting defect (safety-relevant)**: the assess report's `state_changes` is empty even though
   the probe ran and needs a restore (§4.3). The `origin_admission`/`resolved_ips` audit record is
   lost for the same reason (wrapper `provenance()` does not merge the inner live adapter). Must be
   fixed before a campaign run's own report is trusted for restore bookkeeping.
5. **G7 is still the second 6340 ceiling**: `probe_jsonapi_route` returns Unknown on a 200 because
   its `validation.status` is `pending`; promoting it (D-105 protocol) would make `dnw`'s condition
   True but the path still needs two unobservable preconditions.
6. Minor documentation nit (not changed): the new NOTE's Fix-1 intro says the probe was refused
   "on all four 6340 cases and on `dkg`/`8r5`" — 6340 has no state-changing probe; it was `dkg`
   only (round-1 record §4.1).

---

## 8. Artifacts (this record's own hashes)

| file | sha256 |
|---|---|
| `targeted-d107-d106-round2-2026-11-24/run_targeted.sh` | `b09f189c96699d34…` |
| `…/pull_targeted.sh` | `d00e7cc53b11abe1…` |
| `…/build_compare.py` | `27f2ca6aaab611e1…` |
| `…/cases-targeted-d107-d106-label-free.tsv` | `559b52f959edc3b0…` |
| `…/tools/restore_ledger.py` | `e9bd814564efd4df…` |
| `…/compare-targeted.json` | `a0437921c7bc733b…` |
| `…/logs/campaign-v2-on.tsv` | `14aefffbc10b6533…` |
| `…/logs/restore-ledger.tsv` | `1def6585e7547d91…` |
| `…/logs/d107-state-change.tsv` | `b0068c8763837202…` |
| `…/logs/d107-restore-dkg.json` | `af7024eb8d59ce6b…` |
| `…/logs/d107-restore-8r5.json` | `89d5e236ee9ef4e1…` |
| `…/phase2-v2/v2-on/summary.tsv` | `970f7a8dcdd277f1…` |
| `…/phase2-v2/v2-on/PROFILE.json` | `0b2f21041bb56d1d…` |
| `…/d107-probe-raw/dkg-probe_comment_content_full-0.txt` (the 302 capture; == the observation's `artifact_sha256`) | `23a3aadf0abdbf5c…` |

`logs/d107-state-change.tsv` (3440 runbook):

| token | marker before | snapshot rc | probe (assess) | db read | delete rc | verify count | gate restore rc | state verify rc | marker after |
|---|---|---|---|---|---|---|---|---|---|
| `dkg` | 0 | 0 | dispatched, `live-http:302`, claim True | `4 / 312 / TAILEND / 0` → `stored_in_full=True` | 0 | **0** | 0 | 0 | 0 |
| `8r5` | 0 | 0 | `n=0` (run stops at `B=False`; probe not planned) | no row | 0 | 0 | 0 | 0 | 0 |

Pulled metadata (no raw bodies): `phase2-v2/v2-on/{results/*.json, summary.tsv, aggregates.json,
PROFILE.json, runs/<token>/{assess-report,decisions,manifest,raw-manifest}.json}`. Raw captures and
drafts stay on the scanner under `…/v2-on/runs/<token>/{raw,drafts}/`; the state snapshots stay on
the lab (`state/`).

---

## 9. Not done / open

* **No** benchmark, **no** re-score of the other 55 cases, **no** manifest revision, **no** commit.
  d099 remains the reported benchmark row; this is a targeted diagnostic.
* No fix was made for §4.3 (wrapper provenance) or §5.1 (draft binding to a stock-pinned runner);
  both are recorded with a reproduction and options.
* `config/validation-controls/README.md` is a d099 provenance input, so the next freeze must re-pin
  it plus `state_changing.py`, `adapters/live.py` and add the new control files.
* The 3440 restore must still run between profiles (a leftover marker comment makes the next POST a
  duplicate/flood 500) — unchanged by the resolved-origin admission.
