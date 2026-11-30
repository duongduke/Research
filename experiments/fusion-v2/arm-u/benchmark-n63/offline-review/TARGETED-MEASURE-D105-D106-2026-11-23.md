# TARGETED MEASURE — D-105 / D-106 affected cases (2026-11-23)

**Scope:** a *targeted re-measure of 8 already-benchmarked cases* (3 CVE ids), **not** a benchmark
run. Question: did the D-105 mapping amendment (2 probes `pending → verified`) and the D-106
generation trigger + 6340 snapshot amendment change `B`, `P_i`, or the verdict on the cases they
were intended to touch?

Run owner: lab/engineer subagent. Campaign dir (workspace):
`experiments/fusion-v2/arm-u/benchmark-n63/targeted-d105-d106-2026-11-23/`.
**No benchmark, no manifest build, no commit.** d095b / d098 / d099 directories and the frozen
d099 manifest were not written to; every measured byte landed in the new-scratch dir above and in
its scanner counterpart `/home/walkzz/n63-targeted-d105-d106-2026-11-23/`.

**Environment:** scanner `walkzz@192.168.153.136` (`/home/walkzz/armu` = workspace mirror, real
`deepseek-flash` provider via `.env`), lab `labtest@192.168.153.141`. Ingress reached from the
scanner over the existing SSH local-forward `127.0.0.1:18080 → lab 127.0.0.1:80`. Per case:
gate → one `assess` → restore → restore-ledger row. Loopback only, no CGI, no payloads (the
targeted CVEs are all recon/generation cases).

**Timestamps:** run timestamps are **UTC from the scanner/lab clock** and read
`2026-11-22T20:12–20:17Z`; the workspace's local date label is `2026-11-23` (UTC+7), i.e. the same
moment — nothing is skewed, recorded verbatim.

---

## 1. Sync to the scanner (and the pin that was still missing)

Changed files synced workspace → `/home/walkzz/armu` (scanner-side backup at
`/home/walkzz/pre-sync-backup-d105-d106-2026-11-23/`), re-hashed **on the scanner**:

| path (relative to `armu`) | before (scanner) | after = workspace | note |
|---|---|---|---|
| `notes/collector-mapping-30cve.md` | `02eede51…` | **`611bfb87…`** | D-105 amendment (2 probes `verified`) |
| `experiments/fusion-v2/adapters/knowledge.py` | `71426355…` | `8513bd39…` | `MAPPING_SHA256 = 611bfb87…` (read back on the scanner) |
| `experiments/fusion-v2/adapters/live.py` | `3a2112e6…` | `32f7e45e…` | D-106 allowance paths |
| `experiments/fusion-v2/cli.py` | `cd230681…` | `6e2bf08e…` | D-106 allowance + funnel call |
| `experiments/fusion-v2/config/observation-surfaces/CVE-2019-6340.json` | *absent* | `acad84a7…` | D-106 surface (dir existed, file did not) |
| `experiments/fusion-v2/config/observation-surfaces/README.md` | `d289b3d6…` | `967ebdd8…` | 6340 surface docs |
| `experiments/fusion-v2/runtime/coordinator.py` | `11d6999f…` | `0e45b534…` | D-106 trigger |
| `experiments/fusion-v2/runtime/observation_goal.py` | `cc465346…` | `ea6ee99b…` | `required_channel` + `condition_id` |
| `experiments/fusion-v2/runtime/policy.py` | `a2824e66…` | `2bd0ddd1…` | `READ_ONLY_CONDITION_ALLOWANCE` |
| `experiments/fusion-v2/runtime/template_research.py` | `8340f2e3…` | `c800b185…` | `goal_channel` |
| `experiments/fusion-v2/runtime/generation_funnel.py` | `0996bfd7…` | `65e3229a…` | approved branch |
| `data/public-snapshot/CVE-2019-6340/public-docs.json` (new) | *absent* | `a58a4732…` | 3 pinned docs |
| `data/public-snapshot/CVE-2019-6340/jsonapi.routing.yml` (new) | *absent* | `5278e08b…` | |
| `data/public-snapshot/CVE-2019-6340/src/Routing/Routes.php` (new) | *absent* | `0d018b9a…` | |
| `data/public-snapshot/CVE-2019-6340/src/Controller/EntryPoint.php` (new) | *absent* | `9e978cd0…` | |
| `experiments/methods/harness.py` | `35e22eee…` | `53ea1e6c…` | **found missing** (see below) |
| `experiments/methods/build_inputs.py` | `f3c91793…` | `997ef83b…` | synced for pin consistency (not executed) |

**Mapping check on the scanner:** `sha256sum notes/collector-mapping-30cve.md` =
`611bfb87730ec89bbed90c565a1bb20599720c5092fd36d2bfe18aa6d663db21`, identical to
`adapters/knowledge.py::MAPPING_SHA256`. ✅

**Blocker found on the first attempt (recorded, not hidden).** The task's premise that the
D-105/D-106 runtime code was "already synced" was **false for this scanner tree**: all of
`coordinator.py`, `observation_goal.py`, `template_research.py`, `generation_funnel.py`,
`policy.py`, `adapters/live.py`, `cli.py` and the observation-surfaces dir were still at the
pre-D-105/pre-D-106 bytes, and `config/observation-surfaces/CVE-2019-6340.json` did not exist.
Worse, **`experiments/methods/harness.py` still pinned the pre-amendment mapping**
(`02eede51…`), so the *first* driver pass failed **before any target request was sent**:
`harness.HashMismatch: mapping sha256 mismatch: expected 02eede51…, actual 611bfb87…`
(all 8 cases → `execution-error`, 0–1 s). That aborted pass is kept at
`logs/attempt1-harness-pin-drift/` and `/home/walkzz/n63-targeted-d105-d106-2026-11-23/v2-on-attempt1-harness-pin-drift/`;
it contains **no target observations** (the CLI aborts while building services, before the
adapter runs). After syncing `harness.py` (+`build_inputs.py`) the pass ran clean.

**D-106 preconditions verified offline on the scanner before the run** (no target contact):
`collect_sources("CVE-2019-6340")` → `has_cve_description=True`,
`has_supported_observation=True`, `sufficient=True`, `reasons=[]`; kept surface
`drupal8_jsonapi_entry_point → p_jsonapi_route_on`; `drupal8_rest_module_state` still dropped
("evidence does not document ['endpoint','response_signal']").

---

## 2. Run

Driver: `run_targeted.sh` (sha256 `92eaf47d…`), a scratch copy of the d099 per-case driver
(`run_phase2.sh` `c2075c57…`) with only the profile (fixed `v2-on`), the 8-row case list
(`cases-targeted-label-free.tsv` `559b52f9…`, tokens/case ids/hosts copied verbatim from
`fusion-v2-live/cases-n63-label-free.tsv`), the scanner output root and the ledger path changed.
No state-changing CVE is among the 8; the driver hard-stops if that assumption ever fails.

```
bash run_targeted.sh                      # gate → assess (v2-on) → restore, per token
bash pull_targeted.sh                     # metadata only (no raw bodies) into phase2-v2/v2-on/
python3 compare_targeted.py               # old d099 vs new, per case
```

`logs/campaign-v2-on.tsv` (`50002a55…`) — **8/8 rows `gate_rc=0`, `assess_rc=0`, `restore_rc=0`,
`restore_ok=true`**; no blocked/snapshot/gate/no-runner stop; `logs/restore-ledger.tsv`
(`e4f5c064…`) 8 rows, 0 `restore_ok=false`.

**Safety end state re-checked after the run:** 0 `armu-*` container ports published off loopback,
ingress listening on `127.0.0.1:80` only, 0 `cgi` lines in the ingress config. No CGI, no
RCE/payload request was sent by any of the 8 cases.

---

## 3. Per-case result — old (d099) vs new

Old = `n63-final-d099-2026-11-22/phase2-v2/v2-on/`; new = this campaign's `phase2-v2/v2-on/`
(8 `assess-report.json` + 8 `results/*.json` pulled). `compare-targeted.json` `78aa7f5b…`,
`claims-diff.json` `b31bcf46…`.

| token | case | GT | old B | old P_i | old pred | new B | new P_i | new pred | P_i Unknown→True | prediction changed | scored |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `dkg` | CVE-2015-3440__vuln | Applicable | True | `[Unknown]` | Unknown | True | `[Unknown]` | Unknown | **no** | **no** | U_A→U_A |
| `8r5` | CVE-2015-3440__fixed | Not Applicable | False | `[Unknown]` | Not Applicable | False | `[Unknown]` | Not Applicable | no | no | TN→TN |
| `8a9` | CVE-2020-12625__1_4_3 | Applicable | Unknown | `[Unknown]` | Unknown | Unknown | `[Unknown]` | Unknown | **no** | **no** | U_A→U_A |
| `e5d` | CVE-2020-12625__1_4_4_fixed | Not Applicable | Unknown | `[Unknown]` | Unknown | Unknown | `[Unknown]` | Unknown | no | no | U_N→U_N |
| `dnw` | CVE-2019-6340__rest_off_jsonapi_on_869 | Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | **no** | **no** | U_A→U_A |
| `7fq` | CVE-2019-6340__rest_on_869 | Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no | no | U_A→U_A |
| `gc9` | CVE-2019-6340__both_off_869 | Not Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no | no | U_N→U_N |
| `9j6` | CVE-2019-6340__rest_on_8610_fixed | Not Applicable | Unknown | `[Unknown, Unknown]` | Unknown | Unknown | `[Unknown, Unknown]` | Unknown | no | no | U_N→U_N |

**Answer to the two questions asked:**
* any `P_i` that changed `Unknown → True`: **none (0/8)**;
* any verdict that changed: **none (0/8)**; no case changed `B` either.
All 8 runs are `run_status=completed`. Request shape per case (from `raw-manifest.json`):
`dkg` 2 recon probes (`observe_wp_generator`, `probe_comment_form`), `8r5` 1, `8a9`/`e5d` 1
(`probe_login_page`), and each of the four 6340 cases 3 target requests — 1 nuclei dispatch
(`nuclei_2019_6340`) + 2 recon probes (`probe_rest_route`, `probe_jsonapi_route`) — unchanged
from d099.

### 3.1 What *did* change: claim-level values (not the verdict layer)

| token | assertion | d099 | new |
|---|---|---|---|
| `8a9` | `p_product_roundcube` (`probe_login_page`) | accepted, **Unknown** ("validation.status=pending ⇒ G7 forbids True/False") | accepted, **True** (roundcube_sessid / `rcmail` / RC logo / login form) |
| `e5d` | `p_product_roundcube` (`probe_login_page`) | accepted, **Unknown** (same G7 reason) | accepted, **True** |
| `dnw` | `p_jsonapi_route_on` (`probe_jsonapi_route`) | accepted, Unknown (long excerpt-match reason + pending status) | **pending**, Unknown ("G7 gate: validation.status=['pending'] …") |

`dkg`'s `p_comments_open_on_post` stayed `accepted / Unknown` (reason changed, see §5.1);
`8r5`'s `p_version_observed` stayed True; every 6340 condition stayed Unknown.

So D-105 **did open the G7 gate** for `probe_login_page` — the claim value moved
`Unknown → True` — it simply cannot reach the verdict layer for that CVE (§5.2).

---

## 4. CVE-2019-6340 — the D-106 generation funnel, traced

All four 6340 cases behaved identically. From `runs/<token>/assess-report.json`
(`draft_research`, `nuclei_trace`):

| funnel stage (D-097 numbering) | observed | evidence |
|---|---|---|
| catalog status | `approved` (pinned `nuclei_2019_6340` template) | `nuclei_trace.scheduled` |
| **D-106 trigger applies?** | **YES** — `branch="approved-pending-condition"`, `decision="D-106"`, `condition="p_jsonapi_route_on"`, `candidates=["p_rest_module_on","p_jsonapi_route_on"]`, `surfaces=["drupal8_jsonapi_entry_point"]`, `blocked_by_existing_check=[]` | `draft_research.generation_trigger` |
| reason for the other candidate | `p_rest_module_on: no verified observation surface in the packet supports goal 'condition'` → stays pending, no endpoint invented | `generation_trigger.reasons` |
| sources | **sufficient** (`has_cve_description=true`, `has_supported_observation=true`) | `draft_research` |
| **model called?** | **YES** — provider `deepseek`, model `deepseek-flash`, 1 attempt, `parse_state="drafted"`, `schema_errors=[]`, `schema_repairs=0`, prompt 22,786 chars (`ab15ff97…` — *identical prompt for all four cases*, i.e. the token/case identity is not in the prompt), `not_a_real_model=false`, `no_ground_truth_inputs=true` | `draft_research.provenance` |
| draft emitted | **YES** — `state="drafted"`; written to `runs/<token>/drafts/draft-CVE-2019-6340.yaml` (+`template-CVE-2019-6340.yaml`), e.g. `7fq` template sha `88b90ec6…`; each case produced a *different* draft (4 different raw_sha256) | `draft_research.written` |
| **admitted / dispatched?** | **NO** — offline validation gate rejected: `"gate: fixture_positive: no match fixture declared (offline gate needs one)"`, `"gate: fixture_control: no no_match fixture declared (offline gate needs one)"`; `target_contacted=false`, `observation_created=false` | `draft_research.reasons` |
| claim produced | none → `p_jsonapi_route_on` / `p_rest_module_on` stay `Unknown` → `P_i` Unknown → verdict Unknown | `reason` |

**Net:** D-106 fired and the drafter ran and produced a schema-valid candidate in all four
cases; the chain then stopped at the **trusted-control gate** (`config/validation-controls/`
holds only its `README.md` — no `CVE-2019-6340.json` control pair), so nothing was admitted,
dispatched, or claimed. The verdict could not move. This is the expected shape of D-106 (a
draft is not a verdict) but it means **D-106 alone still yields 0 verdict changes for 6340**;
the missing piece is the lab control pair, not the trigger.

> Note the difference from the D-106 decision text: D-106 lists "a control pair in
> `config/validation-controls/`" among the *prerequisites that keep generation at
> `insufficient_sources`*. Observed: the sources stage passed and the **model was called and a
> draft was written with no control pair present**; the absence is enforced later, by the offline
> validation gate (`validation_rejected`, reason tags `fixture_positive`/`fixture_control`). Fact
> recorded; whether the decision text or the implementation should change is the researcher's call.

### 4.1 Reporting defect found: `generation_funnel` mislabels the D-106 branch

In all four 6340 reports the `generation_funnel` block says

```json
{"applies": false, "catalog_status": "approved", "terminal": "not_applicable",
 "detail": {"note": "the catalog status is not `missing` and no D-106 condition trigger applies; no generation branch applies"}}
```

while `draft_research` in the **same report** records `branch="model-research-condition"`,
`state="drafted"`. The block and the record contradict each other.

Cause (verified, offline, no code changed): `runtime/coordinator.py:243` stores
`self.nuclei_plan = dict(nuclei_plan)` (**shallow copy**) and `_maybe_research_template` writes
`plan["generation_trigger"]` onto that copy; `cli.py:2410` builds the funnel from its **own**
`nuclei_plan`, which never receives the key. Reproduction (workspace code):

```
plan WITH  generation_trigger  -> build_generation_funnel(...).applies == True
plan WITHOUT generation_trigger -> applies == False  + exactly the note seen in the reports
dict(orig) copy, then coord["generation_trigger"]=... -> "generation_trigger" in orig == False
```

Impact: `offline-review/aggregate_generation_funnel.py` reads `generation_funnel` from the
reports, so a campaign-level generation table would report **0** D-106 branches for 6340 even
though 4 model calls and 4 drafts happened. Display-only (the funnel is not a decision input) but
it must not be quoted as "the D-106 branch did not fire".

---

## 5. Why nothing moved — three independent, measured reasons

### 5.1 CVE-2015-3440 (`dkg`) — the promoted probe is dispatched but its signal is outside the excerpt window, and a second precondition is unobservable

* `probe_comment_form` **was** dispatched (`tool_sequence = [observe_wp_generator, probe_comment_form]`),
  and with the D-105 promotion the claim was adjudicated on the contract instead of being refused
  for `pending`. It still abstained:
  *"HTTP 200 observed, but the excerpt is truncated ('…[excerpt truncated]') before the comment area;
  no 'commentform' or textarea[name=comment] token is visible."*
* Measured sizes: the live raw artifact `runs/dkg/raw/…/probe_comment_form-0.txt` is **82,092 B**
  (full body captured), but the agent view is capped at
  `adapters/live.py::DEFAULT_MAX_CHARS = 8000` chars of head, and a signal window is only added
  for **contract-declared** regex anchors (`_anchor_patterns`), which this mapping probe does not
  declare. The decisive token is far outside the head: in the D-105 control capture itself
  (`controls-d105/captures/CVE-2015-3440/01-comments-open/response.body`, 81,417 B)
  `commentform` first occurs at **byte 78,574** (`textarea` at 79,457; absent in the closed
  capture, 78,769 B). So the capture that validated the check has its signal **~78.5 KB** into a
  body the runtime only shows the first 8 KB of.
* Independent second blocker: `path_comment_stored_xss.all_of = [p_comments_open_on_post,
  p_content_column_is_text_64k]` and `p_content_column_is_text_64k` is `observable: false`
  (MySQL TEXT schema = ground truth). Even a decisive `True` from the comment-form probe leaves
  `P_i = Unknown`. The report states both: *"undecided precondition(s) ['p_comments_open_on_post',
  'p_content_column_is_text_64k']"*.
* `8r5` is unaffected by construction: `B=False` (4.2.1 outside `<4.2.1`) → `Not Applicable (a)`,
  one request, `stop_reason=enough-evidence`.

### 5.2 CVE-2020-12625 (`8a9`, `e5d`) — the identity predicate becomes True, but `B` is derived from a *version* claim and the impact path needs an unobservable auth condition

* `probe_login_page` → `p_product_roundcube = True` (accepted) in both cases — a genuine,
  attributable D-105 effect.
* `B` stayed `Unknown` with `missing: B — "build affectedness not determined"`. `B` is produced by
  `rules/conclusion.py::b_from_version_claim` from an **accepted version claim**
  (`p_version_observed`). CVE-2020-12625's mapping has **no** `p_version_observed`; its build
  conditions are `p_product_roundcube` (identity) and `p_version_lt_144`
  (`observable: false`, `/CHANGELOG` 403). The "verified probe binding" identity ground
  (`_identity_grounds` path 3, which D-105 now unlocks) is only reachable **from a version claim**
  — and there is none.
* `P_1 = path_cdata_xss.all_of = [p_message_view_auth]`, `observable: false` → `P_i = Unknown`
  regardless of identity.
* ⇒ verdict `Unknown` before and after, `product_identified=false` before and after. D-105's
  promotion here improves the *evidence record* (identity is now True from a validated check)
  but is **verdict-inert** under the frozen mapping + B rule. Flagged for the researcher: if a
  build-kind identity predicate is meant to feed `B` when the version is unobservable, that is a
  conclusion-rule question (new decision), not something D-105 was allowed to change.

### 5.3 CVE-2019-6340 (`dnw`,`7fq`,`gc9`,`9j6`) — generation fires but the control gate holds it

See §4. `p_rest_module_on` stays Unknown (no verified surface), `p_jsonapi_route_on` stays
Unknown (`probe_jsonapi_route` is still `pending`; D-105 did not promote it — it was not in
scope), the drafted candidate is rejected for lack of fixtures/controls, and
`p_link_field_fixture` / `p_auth_content_creation` remain unobservable. All four verdicts are
unchanged.

Minor nuance (not a verdict change): in `dnw` the `p_jsonapi_route_on` claim's **acceptance
label** moved `accepted → pending` (value Unknown in both; both texts cite the same
`validation.status=pending` G7 rule). The two runs have identical structure
(`n_claims=3`, `n_verifications=3`, `rounds=2`), so this is a difference in how the claim's
abstention was written (model-authored reason vs. gate-emitted `pending` label), not a different
rule being applied. `7fq`/`gc9`/`9j6` kept `accepted / Unknown`. Recorded as an instability of the
abstention *label*, with the value unchanged.

---

## 6. Verdict of this targeted measure

1. **D-105 promotion is real but did not move any verdict on its intended cases.** 0/8 verdict
   changes, 0/8 `P_i` `Unknown→True`. The visible effects are
   `p_product_roundcube Unknown→True` on `8a9`/`e5d` (claim layer only) and the `dnw`
   acceptance-label change (§3.1) with the same value.
2. **3440 cannot be decided by D-105 alone**: the comment-form signal sits ~78.5 KB into an
   ~81 KB page while the runtime excerpt is 8 KB, and a second path condition (DB `TEXT` column)
   is unobservable by design.
3. **12625 cannot be decided at Arm U**: identity is now True, but `B` needs a version claim this
   CVE has no observable path to, and the impact path needs an unobservable authenticated view.
4. **6340's D-106 trigger works end-to-end up to the control gate**: 4/4 model calls, 4/4
   schema-valid drafts, 0 admissions → 0 verdicts. The blocker is the missing
   `config/validation-controls/CVE-2019-6340.json` control pair (lab work), not the trigger.
5. **Two defects found** (display/reporting only for #1):
   * `generation_funnel` reports `applies=false / not_applicable` for a branch that demonstrably
     ran (shallow-copy divergence, `coordinator.py:243` vs `cli.py:2410`); the campaign aggregator
     would undercount it.
   * the scanner tree was **not** carrying the D-105/D-106 code or the mapping pin (contrary to
     the task premise) and `experiments/methods/harness.py` was one amendment behind — that pin
     alone aborted the first pass before any request.
6. **No blocker on safety/reproducibility:** 8/8 gate/assess/restore rc 0, 8/8 restore_ok,
   loopback-only end state re-verified.

---

## 7. Artifacts (this record's own hashes)

| file | sha256 |
|---|---|
| `targeted-d105-d106-2026-11-23/run_targeted.sh` | `92eaf47d664c70b6544330cd0a4d3042fb34ca736524fe72740005141932bd18` |
| `…/pull_targeted.sh` | `72c9420f70105dcb3b3363a4aa4f92279f8182e2f2fc5c917d719de6579eae2e` |
| `…/compare_targeted.py` | `5e0bcf24794f575ac7d5bfa17f693bd915e99469d3d15c95ed667173f36d9fb9` |
| `…/cases-targeted-label-free.tsv` | `559b52f959edc3b019a49d6daed9e9e6fa188ebca88c9603a476a24ce9847570` |
| `…/logs/campaign-v2-on.tsv` | `50002a559e9d2dcd7f8636f49fc25eb6e27404a544c8051f55cb4864d13bc468` |
| `…/logs/restore-ledger.tsv` | `e4f5c064347a49c9f8de5cfc87e5a8ff581982865df86aa4ef51780acf1de0e3` |
| `…/compare-targeted.json` | `78aa7f5b64f50f6eaf7b37fa2ccc3beebd155bc5a47269f2e4475f90a20eaf9d` |
| `…/claims-diff.json` | `b31bcf46646b05ece59b204e62bdcdb31183aece9c17aa4a95a2f8d421454f04` |

Pulled measurement metadata (no raw bodies): `…/phase2-v2/v2-on/{results/*.json, summary.tsv,
aggregates.json, PROFILE.json, runs/<token>/{assess-report,decisions,manifest,raw-manifest}.json}`.
Raw captures, drafts and the API-attempt log stay on the scanner under
`/home/walkzz/n63-targeted-d105-d106-2026-11-23/v2-on/runs/<token>/{raw,drafts}/`
(the raw tree holds response bodies; not copied into the workspace).

## 8. Not done / open

* **No** benchmark, **no** new manifest revision, **no** re-score of the other 55 cases, **no**
  commit. The d099 rows stay the reported numbers; this pass is a targeted diagnostic only.
* The D-105 verdict-inertness of 12625 (§5.2) and the `generation_funnel` defect (§4.1) are
  **findings for the researcher**, not changes made here. Fixing either is a new decision
  (conclusion rule / mapping or runner amendment), and the funnel defect would also need a
  re-run of any campaign table that quoted the generation funnel.
* Remaining lab work that would unblock 6340: the `CVE-2019-6340` control pair (REST-on/off and
  JSON:API-on/off captures on non-scored clones) into `config/validation-controls/`, then a
  re-measure of the same 4 tokens.
