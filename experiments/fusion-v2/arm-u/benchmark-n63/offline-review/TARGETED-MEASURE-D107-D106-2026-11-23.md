# TARGETED MEASURE — D-107 (CVE-2015-3440) + D-106 (CVE-2019-6340) re-measure (2026-11-23)

**Scope:** a *targeted re-measure of 8 already-benchmarked cases* (4 CVE ids), **not** a benchmark
run and **not** a re-score of the other 55. Question: after the D-107 promotion
(`probe_comment_content_full` `pending → verified`, mapping `5c9291c5…`) and the D-106 round
(funnel misreport fix, per-probe excerpt budget, 6340 collection-route surface + `accept` carry),
did `B`, `P_i` or the verdict move on the cases those changes were meant to touch?

Run owner: lab/engineer subagent. Campaign dir (workspace):
`experiments/fusion-v2/arm-u/benchmark-n63/targeted-d107-d106-2026-11-23/`.
Scanner dir: `/home/walkzz/n63-targeted-d107-d106-2026-11-23/`; lab dir:
`/home/labtest/n63-targeted-d107-d106-2026-11-23/`.
**No benchmark, no manifest build, no commit.** d095b / d098 / d099 dirs were not written.

**Environment:** scanner `walkzz@192.168.153.136` (`/home/walkzz/armu` workspace mirror, real
`deepseek-flash` provider via `experiments/fusion-v2/.env`), lab `labtest@192.168.153.141`.
Ingress reached over the sanctioned SSH local-forward `127.0.0.1:18080 → lab 127.0.0.1:80`
(hostname-routed nginx; `default_server` returns 421). Per case: gate → one `assess` → restore →
restore-ledger row; for `dkg`/`8r5` additionally the D-107 snapshot/restore/verify runbook.
Loopback only, no CGI, no RCE.

*Tunnel note (operational defect found):* the runner's `start-tunnel.sh` uses
`SSH_ASKPASS=/home/walkzz/.n63-askpass.sh`, which `cat`s `/tmp/opencode/lab/labtest.pass` — that file
did **not** exist on the scanner, so no tunnel was running at the start of this pass and sshpass is
not installed there either. The pass provisioned the file (0600) for the duration and **removed it
again afterwards**; the scanner was left with no listeners. Provisioning that path is an operator
step before any future run.

**Clock:** scanner/lab UTC timestamps read `2026-11-23T18:08–18:25Z`; the workspace date label is
2026-11-24 (UTC+7) — same moment, recorded verbatim.

---

## 1. Sync to the scanner, and the one pin that aborted pass 1

18 files were synced workspace → `/home/walkzz/armu` in the first tar and **re-hashed on the scanner**
(all OK); two more (`experiments/methods/{harness,build_inputs}.py`, last table rows) were synced
after the pass-1 blocker below and re-hashed too:

| path (relative to `armu`) | before (scanner) | after = workspace |
|---|---|---|
| `notes/collector-mapping-30cve.md` | `611bfb87…` | **`5c9291c5bd282c1c…`** (D-107 promotion) |
| `experiments/fusion-v2/config/evidence-contracts-live.json` | `bf2ddee0…` | **`12f1746fa843c9bb…`** (v6, 14 checks) |
| `experiments/fusion-v2/config/evidence-contracts-live-v5.json` | *absent* | `bf2ddee0…` (history copy) |
| `experiments/fusion-v2/config/excerpt-budgets.json` | *absent* | `5f4fcb2d…` (3440 × `probe_comment_form` → 96,000) |
| `experiments/fusion-v2/config/observation-surfaces/CVE-2019-6340.json` | `acad84a7…` | **`5756f137…`** (collection route + `accept`) |
| `experiments/fusion-v2/config/observation-surfaces/README.md` | `967ebdd8…` | `9ced7121…` |
| `experiments/fusion-v2/runtime/state_changing.py` | *absent* | `5b5d70d3…` |
| `experiments/fusion-v2/tools/restore_state_change.py` | *absent* | `87a810a7…` |
| `experiments/fusion-v2/adapters/knowledge.py` | `8513bd39…` | `14f631d7…` (`MAPPING_SHA256 = 5c9291c5…`) |
| `experiments/fusion-v2/adapters/live.py` | `32f7e45e…` | `62e5dd18…` (D-107 admission + excerpt budget) |
| `experiments/fusion-v2/adapters/nuclei.py` / `demo.py` / `post_pins.py` | pre-D-107 | `7a436a7c…` / `03d980c4…` / `b31bbeea…` (prose pins) |
| `experiments/fusion-v2/runtime/generation_funnel.py` | `65e3229a…` | `b7441780…` |
| `experiments/fusion-v2/runtime/observation_goal.py` | `ea6ee99b…` | `8c146221…` (`accept` carry) |
| `experiments/fusion-v2/runtime/policy.py` | `2bd0ddd1…` | `290c1acb…` |
| `experiments/fusion-v2/cli.py` | `6e2bf08e…` | `79463f8d…` |
| `experiments/fusion-v2/arm-u/benchmark-n63/baseline-recollect/recipe.py` | `d96bbf41…` | `49823468…` |
| `experiments/methods/harness.py` | `53ea1e6c…` | `451d6efb…` (`MAPPING_SHA256 = 5c9291c5…`) |
| `experiments/methods/build_inputs.py` | `997ef83b…` | `65a19b98…` |

**Mapping/live-contract check on the scanner** (read back): mapping file = `5c9291c5…` =
`adapters/knowledge.py::MAPPING_SHA256`; live contract `fusion-v2/evidence-contracts-live-6`,
14 checks, sha `12f1746f…`. ✅

Already identical on the scanner (re-hashed, no sync needed): `runtime/coordinator.py`
(`0e45b534…`), `runtime/template_research.py` (`c800b185…`) and all four snapshot files
`data/public-snapshot/CVE-2019-6340/{public-docs.json `a58a4732…`, jsonapi.routing.yml `5278e08b…`,
src/Routing/Routes.php `0d018b9a…`, src/Controller/EntryPoint.php `9e978cd0…`}`.

**Blocker found on the first pass (recorded, not hidden).** The 18-file list above was built from
the change NOTEs; it **omitted `experiments/methods/{harness,build_inputs}.py`**, which were still
at the D-105 mapping pin (`611bfb87…`). The first driver pass therefore failed **before any target
request** — all 8 tokens `execution-error`, 0–1 s:

```
harness.HashMismatch: mapping sha256 mismatch:
  expected 611bfb87…, actual 5c9291c5… (/home/walkzz/armu/notes/collector-mapping-30cve.md)
```

That aborted pass is kept at `logs/attempt1-harness-pin-drift/` (workspace) and
`/home/walkzz/n63-targeted-d107-d106-2026-11-23/v2-on-attempt1-harness-pin-drift/` (scanner, 8
`execution-error` runs with no assess-report/raw artifacts). It contains no target observations;
`state_tool verify` on both 3440 clones matched their pre-pass snapshot, marker rows 0.

**Bookkeeping defect in this pass:** the intended scanner-side backup dir
`/home/walkzz/pre-sync-backup-d107-d106-2026-11-23/` was **not** populated — the backup loop read a
local `/tmp/opencode/sync-list.txt` that does not exist on the scanner, and the tar extraction ran
anyway. No unique data was lost (the scanner tree is a mirror; the pre-sync hashes are the table
above and in the D-105/D-106 record), but the backup step must be fixed before the next sync.

---

## 2. Run

Driver `run_targeted.sh` (`80ef5d25…`) is the d099 per-case driver through the D-105/D-106 targeted
driver, with: profile fixed `v2-on`; the 8-row `cases-targeted-d107-d106-label-free.tsv`
(`559b52f9…`, tokens/case ids/hosts copied verbatim from `fusion-v2-live/cases-n63-label-free.tsv`);
new scanner/lab output roots; and — for `CVE-2015-3440` only — the D-107 runbook
(`state_tool.py snapshot` → assess → `tools/restore_state_change.py --read --delete --verify` →
`state_tool.py verify`), whose exit codes are the ledger's snapshot/cleanup/verify fields
(`state_changing=1`). The legacy state-changing CVE list still hard-stops the driver.

`logs/campaign-v2-on.tsv` (`20fa613b…`) — **8/8 `gate_rc=0`, `assess_rc=0`, `restore_rc=0`,
`restore_ok=true`**; `logs/restore-ledger.tsv` (`f6433e8b…`) 8 rows, 0 `restore_ok=false`.
`dkg` is the one `run_status=partial` row: one dispatched probe was refused by policy (§4.1), which
is recorded, not hidden.

---

## 3. Per-case result — old (d099) vs new

Old = `n63-final-d099-2026-11-22/phase2-v2/v2-on/`; new = this campaign's `phase2-v2/v2-on/`
(8 `assess-report.json` + 8 `results/*.json` pulled). `compare-targeted.json` (`01d18955…`).

| token | case | GT | old B | old P_i | old pred | new B | new P_i | new pred | changed |
|---|---|---|---|---|---|---|---|---|---|
| `dkg` | CVE-2015-3440__vuln | Applicable | True | `[Unknown]` | Unknown | True | `[Unknown]` | Unknown | no |
| `8r5` | CVE-2015-3440__fixed | Not Applicable | False | `[Unknown]` | Not Applicable | False | `[Unknown]` | Not Applicable | no |
| `dnw` | CVE-2019-6340__rest_off_jsonapi_on_869 | Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no |
| `7fq` | CVE-2019-6340__rest_on_869 | Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no |
| `gc9` | CVE-2019-6340__both_off_869 | Not Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no |
| `9j6` | CVE-2019-6340__rest_on_8610_fixed | Not Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no |
| `8a9` | CVE-2020-12625__1_4_3 | Applicable | Unknown | `[Unknown]` | Unknown | Unknown | `[Unknown]` | Unknown | no |
| `e5d` | CVE-2020-12625__1_4_4_fixed | Not Applicable | Unknown | `[Unknown]` | Unknown | Unknown | `[Unknown]` | Unknown | no |

**0/8 verdicts changed, 0/8 `B` changed, 0/8 `P_i` `Unknown→True`.** What did move is at the
claim layer:

| token | assertion | d099 | new |
|---|---|---|---|
| `dkg` | `p_comments_open_on_post` (`probe_comment_form`) | accepted, **Unknown** (G7: `validation.status=pending` **and** excerpt truncated) | accepted, **True** (81,804-char view, `commentform` + `textarea[name=comment]` visible) |
| `dkg` | `p_content_column_is_text_64k` (`probe_comment_content_full`) | *no claim* (condition `observable: false`, no probe in the plan) | **partial / Unknown** — probe dispatched, refused at admission `origin_not_loopback` (§4.1) |
| `8a9`, `e5d` | `p_product_roundcube` (`probe_login_page`) | accepted, Unknown | accepted, True (D-105, unchanged since the D-105/D-106 measure) |

Tool sequences: `dkg` `[observe_wp_generator, probe_comment_form]` →
`[observe_wp_generator, probe_comment_form, probe_comment_content_full]` (the new probe **is**
planned and dispatched); `8r5` unchanged (`[observe_wp_generator]`, stops at `enough-evidence` with
`B=False`); all four 6340 cases unchanged (`[nuclei_2019_6340, probe_rest_route, probe_jsonapi_route]`,
5 raw-manifest entries = 1 nuclei dispatch (3 artifacts) + 2 recon probes, same as d099);
`8a9`/`e5d` unchanged.

---

## 4. CVE-2015-3440 — the state-changing probe and the restore, traced

### 4.1 What the assessment itself did (sanctioned ingress topology)

`runs/dkg/assess-report.json`:

* the planner dispatched `probe_comment_content_full` as the third recon step
  (`tool_sequence` / `steps[].check_id`, `assertions: ["p_content_column_is_text_64k"]`);
* the adapter **refused it before opening a socket**:
  `observations[0] = {"execution_status": "unavailable", "reason":
  "state_change_not_allowed: origin_not_loopback", "artifact_refs": []}`;
* `assess-report.state_changes = {"n": 0, "restore_required": false, "entries": [], …}` and
  `runs/dkg/raw-manifest.json` has **2** files (`observe_wp_generator-0.txt`,
  `probe_comment_form-0.txt`) — i.e. **no request was sent** for the probe;
* claim: `p_content_column_is_text_64k = Unknown / partial`,
  reason *"abstention without a verifiable artifact hash (no-match / tool error)…"*;
  `run_status=partial`, `stop_reason=relevant-actions-exhausted`.

**Root cause (measured, deterministic):** `runtime/state_changing.py::_is_loopback_url` compares the
URL **hostname string** against `("127.0.0.1","localhost","::1")`; the campaign origin is
`http://case-dkg.lab.test:18080`, which resolves to 127.0.0.1 via `/etc/hosts` but is **not** in the
loopback tuple. D-107 states explicitly that the D-076 ingress allowlist is *not* enough for a state
change, and the runner shim patches only `cli`/`nuclei_runner`/`wpscan_runner`, not
`runtime.state_changing`. Reproduction on the scanner (workspace code):

```
state_changing_probe_authorizes(..., url="http://case-dkg.lab.test:18080") -> (False, 'origin_not_loopback')
state_changing_probe_authorizes(..., url="http://127.0.0.1:19004")          -> (True,  'ok')
```

So under the sanctioned topology D-107 cannot fire, by construction. `8r5` was not expected to
probe at all (`B=False` stops the run at the generator, exactly as in d099).

### 4.2 The probe on the real scored clone (supplement, loopback origin)

To answer "does the probe fire on `dkg` and is the clone restored", the same frozen request was run
once against the same scored clone over a **loopback** origin (`127.0.0.1:19004`, the clone's own
loopback port, reached from the lab host) with the frozen runtime functions. Script
`d107_scored_probe.sh` (`fe5aa88d…`), captures in `d107-scored-dkg/`:

| # | fact | capture | sha256 |
|---|---|---|---|
| 1 | preflight: `comment_content` = `text`/65535, `sql_mode` strict, post 1 `open`, comments 2, marker 0, listener `127.0.0.1:19004` only | `01-preflight.txt` | `bba10499…` |
| 2 | wire body = the frozen 406-byte body, sha **`2d8b0246…`**; admission `(True, "ok")` on the loopback URL | `02-frozen-body.json` / `03-wire-body.txt` | `559c8836…` / `2d8b0246…` |
| 3 | **one** `POST /wp-comments-post.php` → **HTTP 302**, `Location: http://case-dkg.lab.test:18080/?p=1#comment-3`, not followed | `04-post-response.raw` | `fa08d26e…` |
| 4 | HTTP read: `read_state_change_response` → `value=True, comment_id=3` | `05-evaluation.json` | `346b2ea7…` |
| 5 | **DB read (decisive):** `comment_ID=3, LENGTH=312, RIGHT(...,7)=TAILEND, comment_approved=0` ⇒ `stored_in_full → True` | `05-evaluation.json` / `06-restore.txt` | — |
| 6 | restore: marker rows **1 → 0**, comments **2 → 2**, post 1 still `comment_status=open`, `RESTORE_OK=yes` | `06-restore.txt` / `07-postflight.txt` | `a8f2952e…` / `1d70d08f…` |
| 7 | replay through the frozen code: v6 `true_when` matches, `false_when`/`ambiguity_when` do not; `stored_in_full(255,…)` and `(312,'AAAAAAA')` → False | `08-runtime-replay.txt` | `843f3c12…` |

After the supplement the clone was re-gated: `gate_action.sh gate dkg` → **PASS=6 FAIL=0**, and
`state_tool.py verify --token dkg` → `matches_baseline=true, problems=[]`.

Observed side effect (recorded, not restored by design): the `302` also sets the three
`comment_author_*` cookies for the probe author (`D107Probe` / `d107@example.invalid`, not a
credential). They are client-side only; the probe run used no cookie jar, so nothing persists and
the server-side state is what `07-postflight.txt` verifies.

### 4.3 What this means for the verdict (facts, not a new claim)

* `p_comments_open_on_post = True` (accepted) is now **measured** on `dkg` — the D-106 excerpt
  budget is what moved it (d099's 8,000-char head cut before the comment area; the run's view was
  81,804 chars and contained both tokens).
* `p_content_column_is_text_64k` is now **observable in principle**: the frozen request on the real
  scored clone returns 302 + `#comment-3` and the DB read is decisive (`312` / `TAILEND`).
* The only obstruction to a `P_i=True` measurement is the **admission** rule (§4.1). This pass did
  **not** run a full `assess` under a loopback origin: on a scored clone the WP canonical redirect
  (`siteurl = http://case-dkg.lab.test:18080`) would make `observe_wp_generator`'s
  `redirect_policy: follow` hop out of an `http://127.0.0.1:<port>` origin, so such a run would
  change the environment of the *other* probes too. Changing any of that is a decision (below),
  not a lab step.
* **Not established by this pass:** the end-to-end verdict of `dkg` under an admitted probe. It was
  not measured; the two conditions are now each supported (one by an accepted claim, one by a
  decisive DB read), but no run combines them.

---

## 5. CVE-2019-6340 — the D-106 generation funnel, traced

All four cases behaved identically. From `assess-report.generation_funnel` (schema
`fusion-v2/generation-funnel-2`) and `draft_research`:

| funnel stage | observed | evidence |
|---|---|---|
| catalog status | `approved` (pinned `nuclei_2019_6340`) | `nuclei_trace.scheduled`, `catalog_status` |
| **D-106 trigger** | **applies** — `branch="approved-pending-condition"`, `condition="p_jsonapi_route_on"`, `candidates=["p_rest_module_on","p_jsonapi_route_on"]`, `surfaces=["drupal8_jsonapi_collection_route"]`, `blocked_by_existing_check=[]` | `generation_funnel.detail.generation_trigger` |
| reason for the other candidate | `p_rest_module_on`: no verified surface; stays pending, no endpoint invented | trigger record |
| sources | **sufficient** (`has_supported_observation=true`) | `detail` |
| **model called** | **yes** — `deepseek` / `deepseek-flash`, 1 attempt, `parse_state=drafted`, `schema_errors=0`, prompt **23,029** chars, sha `6ef0d9f0…` (**identical for all four cases**), `no_ground_truth_inputs=true` | `draft_research.provenance.attempts` |
| draft emitted | **yes**, 4 different drafts: `dnw 5a22e719…`, `7fq 259239d4…`, `gc9 577690ee…`, `9j6 d222ad24…` | `draft_research.written` |
| draft request | `GET {{BaseURL}}/jsonapi/node/article` + **`Accept: application/vnd.api+json`** in all four (D-106 accept carry) | draft `raw_text` |
| pinned nuclei template | still dispatched, `406 Not Acceptable` (`hal_json`), no-match | `nuclei_trace.called` / `binary_result` |
| **admitted / dispatched?** | **no** — `terminal_state="validation_rejected"`, `reason_tag="missing_fixture"`, reasons `fixture_positive`/`fixture_control` "no match fixture declared"; `dispatched=false`, `target_contacted=false`, `observation_created=false` | `generation_funnel`, `draft_research.reasons` |
| claim produced | none → `p_jsonapi_route_on` stays Unknown → `P_i` Unknown → verdict Unknown | report |

**The funnel misreport is fixed (D-106 Fix 1 verified end-to-end).** In d099 no generation branch
ran at all (`draft_research` is null; the funnel note is the pre-D-106 shape), so its
`applies=false / not_applicable` is *correct* for that run. The misreport appears in the
D-105/D-106 measure: `generation_funnel.applies=false / not_applicable` next to a
`draft_research` that said `model-research-condition` + `drafted`. Now:

| run | `applies` | `terminal_state` | `branch` | model/draft |
|---|---|---|---|---|
| d099 (frozen benchmark run) | false | `not_applicable` | — | no generation branch ran (`draft_research: null`; funnel note *"the catalog status is not `missing`; no generation branch applies"*, i.e. the pre-D-106 funnel shape) |
| targeted D-105/D-106 (2026-11-23) | false | `not_applicable` | — (contradicted `draft_research`) | 4/4 model calls, 4/4 drafts |
| **this pass** | **true** | **`validation_rejected`** | `approved-pending-condition` | 4/4 model calls, 4/4 drafts |

Stage sequence: `sources → generation → output → schema → validation(reached, rejected)`;
`admission/dispatch/claim` not reached; `generation_trigger_source="plan"` (not the fallback).
The 6340 draft's `check_id` is model-chosen and differs per case (`draft_drupal_jsonapi_route`,
`draft_drupal8_jsonapi_route_on`, `draft_cve_2019_6340_jsonapi_route`,
`draft_cve_2019_6340_jsonapi_route_state`) — it is recorded per case, not credited to the pinned
template.

**Net:** D-106 fired, the drafter ran, and the draft now requests the route the lab measured as
working (`/jsonapi/node/article` + JSON:API media type). The chain still stops at the trusted-control
gate: `config/validation-controls/` has no `CVE-2019-6340.json` pair, so nothing is admitted or
dispatched and 0 verdicts move. That blocker is unchanged from the D-105/D-106 measure.

---

## 6. Safety end state (re-checked after the run and after the supplement)

* 0 containers with a non-loopback published port (`docker ps` grep `0.0.0.0|[::]` → none); all
  `armu-*` clones stay on `127.0.0.1:190xx`.
* ingress listening on `127.0.0.1:80` only; `grep -c cgi nginx-ingress-all.conf` = **0**.
* D-107 marker rows: **0 in every `armu_*` database** (not just `armu_dkg`/`armu_8r5`).
* `dkg` re-gated PASS after the supplement; `state_tool verify` matches the pre-run snapshot.
* No CGI, no RCE, no payload beyond the single 312-char benign comment marker; no full N=63 run.

---

## 7. Findings for the researcher (facts; decisions are yours)

1. **D-107 cannot fire under the sanctioned D-076 topology.** `origin_not_loopback` is a
   *deliberate* D-107 rule, but it makes the probe unreachable on every real Arm-U case (all run on
   `case-<token>.lab.test:18080`). Options are a decision, e.g. (a) amend D-107 to admit the
   campaign origin when it *resolves* to loopback (and record the resolved IP), (b) run 3440 over a
   per-case loopback tunnel with a matching `siteurl` (changes the environment of the other probes),
   or (c) keep the probe a lab-only control and record `p_content_column_is_text_64k` as
   "measured in the control, not in the assess". The current state is (c) by construction.
2. **The D-106 excerpt budget is verdict-relevant**: `p_comments_open_on_post` moved
   `Unknown → True` on `dkg` (the first real precondition movement on 3440). It is a *view* change
   recorded in D-106; this is its first measured effect.
3. **D-107's probe is correct on the real clone** (302 + `#comment-3`, DB `312`/`TAILEND`, restore
   clean, post 1 still open, re-gate PASS). The evidence layer is sound; only admission blocks it.
4. **D-106's funnel fix and `accept` carry are confirmed in a real run**; 6340 still stops at the
   missing control pair (`config/validation-controls/CVE-2019-6340.json`), unchanged.
5. **`run_status=partial` is the honest label** for `dkg` (one dispatched step unavailable). Any
   campaign aggregate that counts only `completed` would silently drop it; the d099 aggregation
   already treats `partial` separately.
6. **Minor stale note (evaluator side, not in the measurement path):** the `gate-spec.json`
   `dkg` evaluator block still says `p_content_column_is_text_64k observable:false (CSV)`, which
   D-107 superseded. It only prints in the gate log.
7. **Process defect:** the scanner-side pre-sync backup was not written (§1) because the backup loop
   read a path that exists only on the workstation; and the first pass aborted on
   `experiments/methods/harness.py` still pinning the D-105 mapping — the same class of failure as
   the D-105/D-106 pass. A pre-flight `sha256sum` of **every** file the NOTEs name (including
   `experiments/methods/`) must run before the assess loop.

---

## 8. Artifacts (this record's own hashes)

| file | sha256 |
|---|---|
| `targeted-d107-d106-2026-11-23/run_targeted.sh` | `80ef5d257fd433ac…` |
| `…/pull_targeted.sh` | `843e99ef7198d519…` |
| `…/build_compare.py` | `27f2ca6aaab611e1…` |
| `…/d107_scored_probe.sh` | `fe5aa88d573ff12f…` |
| `…/cases-targeted-d107-d106-label-free.tsv` | `559b52f959edc3b0…` |
| `…/tools/restore_ledger.py` | `e9bd814564efd4df…` |
| `…/compare-targeted.json` | `01d1895516d3ba58…` |
| `…/logs/campaign-v2-on.tsv` | `20fa613b22448fd3…` |
| `…/logs/restore-ledger.tsv` | `f6433e8b7fde6ec1…` |
| `…/logs/d107-state-change.tsv` | `5be5b5f543ba72bd…` |
| `…/phase2-v2/v2-on/summary.tsv` | `1fc6213abc1135db…` |
| `…/phase2-v2/v2-on/PROFILE.json` | `558cb16fa0de6c91…` |
| `…/d107-scored-dkg/{01-preflight,02-frozen-body,03-wire-body,04-post-response.raw,05-evaluation,06-restore,07-postflight,08-runtime-replay}` | §4.2 table |

Pulled metadata (no raw bodies): `phase2-v2/v2-on/{results/*.json, summary.tsv, aggregates.json,
PROFILE.json, runs/<token>/{assess-report,decisions,manifest,raw-manifest,provenance}.json}`.
Raw response bodies, the drafts and the API-attempt log stay on the scanner under
`/home/walkzz/n63-targeted-d107-d106-2026-11-23/v2-on/runs/<token>/{raw,drafts}/`.

`logs/d107-state-change.tsv` (the 3440 runbook, one row per 3440 token):

| token | marker_before | snapshot_rc | probe (assess) | db_read | delete_rc | verify_count | gate_restore_rc | state_verify_rc | marker_after |
|---|---|---|---|---|---|---|---|---|---|
| `8r5` | 0 | 0 | `n=0` (run stopped at `B=False`; probe never planned) | no row | 0 | 0 | 0 | 0 | 0 |
| `dkg` | 0 | 0 | `n=0`, dispatched but `origin_not_loopback` (§4.1) | no row | 0 | 0 | 0 | 0 | 0 |

(The decisive DB read for `dkg` is the **supplement** capture in `d107-scored-dkg/05-evaluation.json`,
not this table: the sanctioned run sent no POST.)

---

## 9. Not done / open

* **No** benchmark, **no** re-score of the other 55 cases, **no** manifest revision, **no** commit.
  The d099 rows remain the reported numbers; this pass is a targeted diagnostic.
* **No end-to-end `dkg` verdict under an admitted D-107 probe** (see §4.3/§7.1) — needs a decision.
* The `config/validation-controls/CVE-2019-6340.json` control pair (lab work) is still the only
  blocker between the 6340 draft and a dispatched, claimed candidate.
* The snapshot manifest (`data/public-snapshot/…`, 4 unlisted files) and the campaign freeze
  manifest were not regenerated; the d099 pins still describe pre-D-107 code.
