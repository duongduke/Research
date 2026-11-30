# NOTE — d100 revision: D-105…D-109 freeze-manifest re-pin (2026-11-24)

**Status: offline, execution of already-ACCEPTED decisions.** D-105, D-106 (ACCEPTED
2026-11-22), D-107 (ACCEPTED 2026-11-23), D-108 and D-109 (ACCEPTED 2026-11-24) are in
`context/DECISIONS.md`. This note records the *revision build* that pins them. It
introduces no methodology, no measurement, no capture, no API call, no lab/SSH and no
benchmark run. No frozen scorer, ground truth, stock template, historical manifest or
`legacy/` file was modified (the mapping amendment was already executed by D-105/D-107;
this build only pins its bytes).

`d100` here is the **revision id** for the lineage `d099 → d100`; it is *not* decision
D-100 (the earlier verifier-timeout/drafter-budget fix, already pinned by d098).

---

## 1. What changed on disk since d099 (input inventory)

| input | d099 | d100 | authorizing decision |
|---|---|---|---|
| `notes/collector-mapping-30cve.md` | `02eede51…` | **`5c611094…`** | D-105 (G7 flips) + D-107 (observable content column) |
| `config/evidence-contracts-live.json` | `bf2ddee0…` (v5) | **`82f7f7e7…`** (v7) | D-105/D-107 (allowance + probe descriptor) |
| `config/evidence-contracts-live-v5.json` | unpinned | **`bf2ddee0…`** | history copy |
| `config/evidence-contracts-live-v6.json` | unpinned | **`12f1746f…`** | history copy |
| `config/evidence-contracts-nuclei.json` | `c198f599…` | **`1b470491…`** | D-109 (6340 derived hal_json entry) |
| `config/nuclei-template-catalog.json` | `55a40c56…` | **`7f0c6359…`** | D-109 |
| `derived/CVE-2023-6553-impact.yaml` | `c702fc6b…` | `c702fc6b…` (unchanged) | D-103 (still pinned) |
| `derived/CVE-2019-6340-hal.yaml` | unpinned | **`8533a2d9…`** | D-109 |
| `config/excerpt-budgets.json` | unpinned | **`5f4fcb2d…`** | D-107/Funnel-fix follow-up |
| `config/validation-controls/` (1 JSON + 2 captures + README) | README only | **per-file pins** | D-106/D-109 |
| `config/observation-surfaces/` (1 JSON + README) | README only | **per-file pins** | D-106 |
| `data/public-snapshot/CVE-2019-6340/` (7 files) | unpinned | **per-file pins** | D-106 (see §4 caveat) |
| `tools/restore_state_change.py` | unpinned | **`87a810a7…`** | D-107 |
| `experiments/methods/harness.py` | unpinned | **pinned** | freezing the method harness |
| `experiments/methods/build_inputs.py` | `f3c91793…` | `6e294e96…` | method-input regeneration |

The four superseded mapping files are pinned byte-identically as `contracts.mapping.archives`:
`02eede51` (D-047), `611bfb87` (D-105), `f1524b37` (D-107 pending), `5c9291c5` (D-107
verified). Current mapping = `5c611094`.

> **Caveat recorded, not resolved (1):** `public-docs.json` still carries its own
> “PROPOSAL ONLY — not applied” marker. The manifest pins the bytes and quotes that
> marker verbatim; it does **not** claim the D-026/D-027 snapshot amendment was
> accepted or that `verify_snapshot.py` has been re-run (the 4 unlisted files remain
> listed in TODO).
>
> **Caveat recorded, not resolved (2):** the mapping's **last** amendment (2026-11-24:
> `probe_jsonapi_route` pending→verified, `p_link_field_fixture` observable→true, a new
> pending `probe_link_field_attribute`) declares in its own header that its **decision
> entry is pending researcher sign-off**. The manifest pins the bytes and quotes that
> status in `contracts.mapping.mode`; it does not treat the amendment as accepted.

---

## 2. Builder anchor re-pin and input inventory

`arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py` hard-coded the d099 overlay
anchor (`NUCLEI_OVERLAY_SHA256 = c198f599…`). Updated to `1b470491…`. The live-contract
pin already matched `82f7f7e7…`; the key was renamed `contracts.live_contract_v5` →
`contracts.live_contract` (with `version` read from disk = `…-live-7`) and a `history`
block was added for v5/v6. The catalog/template pins remain computed from disk.

The builder also gained (this revision, recorded here):

* `d105_d109_inputs` — per-file pins for excerpt budgets, restore tool, the 6340
  public-snapshot files, and the state-changing allowance presence;
* per-file `files` maps in `generated_path_d097.observation_goal.surfaces_root` and
  `.trusted_validation.registry` (the registries are no longer empty; only 6340 is
  populated, and the state text says exactly that);
* `binary_template.nuclei_derived_impact` — explicit 6553 + 6340 derived-template pins
  with a `catalog_entry_sha256_matches` cross-check;
* `frozen_method_inputs.files.harness.py`;
* `mapping.archives` (the 4 lineage files).

Both annotators' input scanner now also collects path-like `{relpath: sha256}` maps
(registry/snapshot/archive files), so the 96 file inputs + 9 tree inputs of
`build_provenance` cover every individually pinned file.

The pre-run scanner check `preflight-2026-11-12/verify_scanner_pins.py` was updated to
read `contracts.live_contract` instead of the renamed key (it is not a manifest pin).

**New builder sha256:** `99910c1bc9faa5818a86d421e9fe2628696f69c50ea93243d316c98ed85fed75`
(was `c38001c8…`). Saved byte-for-byte:
`arm-u/benchmark-n63/builders-saved/build_freeze_manifest_n63_campaign.99910c1bc9fa.py`.

---

## 3. Artifacts (paths + sha256)

| path | sha256 | role |
|---|---|---|
| `arm-u/benchmark-n63/freeze-manifest-n63-campaign-d100-2026-11-24.json` | `1d9e3484fc8e9c007cb7ec64b5cf92d7e7f9042474e1c0b44d6438c2ee5d3e4e` | **official d100** (`rev-d100-2026-11-24`) |
| `arm-u/benchmark-n63/freeze-manifest-n63-campaign-d100-candidate-2026-11-24.json` | `14171f4b770da2c4e1ce8567b6e1a961da52e4f60daaf1c224ea9f281e9bc2df` | candidate / input milestone (`rev-d100-candidate-2026-11-24`) |
| `arm-u/benchmark-n63/builders-saved/build_freeze_manifest_n63_campaign.99910c1bc9fa.py` | `99910c1bc9faa5818a86d421e9fe2628696f69c50ea93243d316c98ed85fed75` | saved stage-1 builder (= live bytes) |
| `arm-u/benchmark-n63/build_d100_candidate_with_build_provenance.py` | `6bfa67a1c39b763ca00926ee28e62c0984ed01a74daf1df3c2d677d1a17dfd71` | stage 1.5 candidate annotator |
| `arm-u/benchmark-n63/build_d100_release_with_build_provenance.py` | `a70bf6db8fd70aca62e6f3f1516a3611bef4dd7c28f611ceece4cd75ac00228b` | stage 2 release annotator |
| `arm-u/benchmark-n63/verify_build_provenance_d100.py` | `db36e7704a8bcb58c340c4042e7b42cdac75ac5ae6dca6dc01be4755b206fa15` | independent stdlib verifier (reader only) |

Predecessor unchanged: `freeze-manifest-n63-campaign-d099-2026-11-22.json` = `2cc2b6d1…`.
Every historical manifest (`d093…d099`, incl. the d099 candidate) still hashes to its
recorded value.

---

## 4. Build protocol executed

```
stage 1   pinned builder bytes (99910c1b…) from the saved copy
          --at 2026-11-12T00:00:00Z --frozen-at 2026-11-24T00:00:00Z
          --model deepseek-flash --drafter-model deepseek-flash
stage 1.5 build_d100_candidate_with_build_provenance.py -> candidate 14171f4b…
          rewrites ONLY revision / previous_revision / frozen_at_note / decisions and
          adds the candidate build_provenance (any other diff aborts, exit 6)
--- repoint test_phase27 + test_phase29 at the d100 manifest ---
stage 2   build_d100_release_with_build_provenance.py   -> official 1d9e3484…
          re-runs stage 1, requires code.files == candidate, exactly those 2 test pins
          moved, recomputes tests_tree_sha256, adds released_from + release provenance
```

`generated_at_utc` stays the builder-marker `2026-11-12T00:00:00Z` (D-094 §6); only the
`frozen_at` marker moves (`2026-11-22` → `2026-11-24`). All six effective model ids are
`deepseek-flash`, and `model_request_retry` is byte-identical to d099 (no budget moved).

### 4.1 Runtime code — `code.files`, 68 files (67 → 68), **12 moved + 1 added** (all authorized by D-105…D-109)

| file | d099 | d100 |
|---|---|---|
| `adapters/demo.py` | `f904399e…` | `b8d754ad…` |
| `adapters/knowledge.py` | `71426355…` | `22a2b9d0…` |
| `adapters/live.py` | `3a2112e6…` | `748d7ce0…` |
| `adapters/nuclei.py` | `64729e5b…` | `6f810122…` |
| `adapters/post_pins.py` | `d84e7d25…` | `f4da2477…` |
| `baseline-recollect/recipe.py` | `d96bbf41…` | `49823468…` |
| `cli.py` | `cd230681…` | `af64e365…` |
| `runtime/coordinator.py` | `11d6999f…` | `7f6b2cca…` |
| `runtime/generation_funnel.py` | `0996bfd7…` | `b7441780…` |
| `runtime/observation_goal.py` | `cc465346…` | `9c3cf17e…` |
| `runtime/policy.py` | `a2824e66…` | `a7d75b99…` |
| `runtime/template_research.py` | `8340f2e3…` | `c800b185…` |
| **`runtime/state_changing.py`** | — | **`32941645…` (new)** |

`code_tree_sha256` `634e7dcc…` → `4f8801a3…`; `code_all_tree_sha256` `ff175e3c…` →
`85937214…`.

### 4.2 Tests — 78 → 86 files

* 8 new suites: `test_phase47_g7_promotion_trigger.py`, `test_phase48_mapping_amendment.py`,
  `test_phase49_funnel_and_excerpt_fixes.py`, `test_phase50_3440_content_column.py`,
  `test_phase51_d106_control_pair.py`, `test_phase52_6340_preconditions.py`,
  `test_phase53_round2_dispatch_and_state_report.py`, `test_phase54_6340_derived_impact.py`;
* 14 existing suites changed (phase7/9/13/14×2/15/16/17/18/19/20/27-d088/28/39);
* repointed by the release: `test_phase27` (`639280d8…` → `fb8b6201…`) and
  `test_phase29` (`c7318960…` → `1604a7f6…`);
* `tests_tree_sha256` `b566564a…` (d099) → `fe20b1fb…` (candidate) → `de28ee0c…` (d100).

### 4.3 Frozen anchors re-read (all on-disk values)

| anchor | value |
|---|---|
| catalog | **`7f0c6359…`** (was `55a40c56…`) |
| nuclei overlay | **`1b470491…`** (was `c198f599…`) |
| live contract v7 | **`82f7f7e7…`** (+ v5 `bf2ddee0…`, v6 `12f1746f…`) |
| collector mapping | **`5c611094…`** (+ 4 archives) |
| D-089 post pins | `fb99396d…` (unchanged; adapter `f4da2477…`) |
| baseline recipe | `49823468…` (unchanged request pins `185d9ca5…`) |
| derived 6553 impact | `c702fc6b…` (unchanged) |
| derived 6340 hal | **`8533a2d9…`** |
| cohort / GT / label-free cases | byte-identical to d099 (`504ecf92…` / `d6fc1e13…`) |
| measurement rows / phase-2 scorer / generation policy | byte-identical to d099 |

6340's G7 `validation_status` remains `pending` (no control pair exists); the D-109
entry changes the artifact, not the G7 status.

### 4.4 `previous_revision` and provenance gap

`previous_revision` names the official d099 revision (`2cc2b6d1…`,
`rev-d099-2026-11-22`), with `predecessor_reason_kept_verbatim` = d099's own
`previous_revision.reason`; it records the 12 moved + 1 added code pins, the 8 added
tests, the 14 changed tests, the 2 repoints, and
`model_role_budget_moved_vs_predecessor = {}`.

`decisions` = builder list + D-103/D-104 (carried from d099 to keep the accepted chain
complete) + D-105…D-109. D-098 stays PROPOSED; D-102 stays DEFERRED.

The d096 `980a7332…` provenance gap for `runtime/template_research.py` is carried
forward **verbatim** from d099: every non-live field byte-identical; the two live pin
fields are re-derived from this revision's `code.files` and therefore differ
(`template_research.py` `c800b185…`, `observation_goal.py` `9c3cf17e…`). No resolution
of the gap is claimed or fabricated.

### 4.5 D-109 accuracy correction (same revision, before release)

The D-109 decision's rationale was that the stock 6340 406 came from missing
`Content-Type`/`Accept` format headers. The lab verification of **2026-11-24**
(`context/CURRENT_STATE.md` §234) **still saw 406 on all four states**: the residual
cause is the request path/auth (a POST to `/node/1` does not match the REST route; only
the `/node` collection does, and content creation needs the D-015 credential+CSRF), so
the derived artifact is a **no-op** for the verdict and 6340's G7 stays `pending`.

The freeze pins the derived artifact as the catalog artifact of record (D-109 is
ACCEPTED) but its `binary_template.nuclei_derived_scope_note` quotes this measured
finding instead of the decision's expectation. The catalog/advisory files themselves
were **not** edited (their bytes are the D-109 artifacts); only the manifest note
records the correction. The builder was therefore rebuilt in this session; **two
earlier official builds are superseded and referenced by no artifact**:
`cb153185…` (before this note fix) and `79908277…` (before the second correction below).
The final artifact is `1d9e3484…`.

A second factual correction was applied in the same pass: the 3440 state-changing
allowance lives in `runtime/state_changing.py` (`STATE_CHANGING_PROBE_ALLOWANCE`, one
entry `CVE-2015-3440: probe_comment_content_full`), **not** in `runtime/policy.py`
(policy holds the read-only/template allowances and `wire_body()`). The manifest block
`d105_d109_inputs.state_changing_allowance` now reports the module, the symbol, the
entry list and the policy role separately.

Build ordering detail (same as d097…d099): the candidate must be built while
`test_phase27`/`test_phase29` still name the **predecessor** d099 manifest; the release
then repoints them at d100 and proves exactly those two pins moved. The candidate’s
pre-release check pins are therefore `ce4fe2fc…` (phase27) and `68b4edeb…` (phase29).

---

## 5. Verification (real commands, real output)

### 5.1 Independent verifier (C7 rebuilds twice)

```
$ python3 experiments/fusion-v2/arm-u/benchmark-n63/verify_build_provenance_d100.py
PASS C1: … sha256 1d9e3484… carries build_provenance (105 inputs) + released_from
PASS C2: live builder … still hashes to 99910c1b…
PASS C3: saved builder bytes hash to the pinned 99910c1b…
PASS C4.1.5: stage-1.5 annotator … hashes to 6bfa67a1…
PASS C4.2: stage-2 annotator … hashes to a70bf6db…
PASS C5: released from …d100-candidate… (14171f4b…); code.files identical (68 files);
         exactly 2 test pins moved (86 test files); d096 gap carried verbatim;
         diff is exactly the two test pins + tree + revision/frozen_at_note/released_from/build_provenance
PASS C6: 96 file inputs still hash to their recorded sha256; 9 tree inputs recorded
PASS C7.1 / C7.2: rebuild #1 / #2 byte-identical (1d9e3484…)
PASS C7: two independent temp rebuilds from the pinned release stage are byte-identical
ALL CHECKS PASSED   (exit 0)
```

### 5.2 Two explicit release rebuilds

The verifier's C7.1/C7.2 executed the release stage twice in isolated temp dirs; both
outputs are byte-identical to the committed manifest `1d9e3484…`.

### 5.3 Targeted tests

```
$ python3 -m pytest tests/test_phase27_… tests/test_phase29_… -q
34 passed
```

---

## 6. Full suite

`python3 -m pytest -q` from `experiments/fusion-v2/` (offline, final tree with the
official d100 manifest in place, 2026-11-25):

```
1113 passed in 821.40s (0:13:41)          # rc=0
```

At the start of this session the two manifest-invariant suites were **3 failed / 30
passed** — exactly the known pin-drift (phase27 manifest hash, phase29 code-pin `1d`,
phase29 builder reproducibility `2g`). After the d100 release + the two repoints:
**0 failed**. Two earlier full runs on the same test tree (before the two §4.5
manifest-fact corrections) were also 1113 passed / 0 failed (1083 s, 869 s).

---

## 7. Scope guard / open items

* No commit. No API call. No lab/SSH. No benchmark or capture run. No network.
* Untouched: the scorer, ground truth, stock templates, cohort, measurement rows,
  the D-093…d099 manifests, `legacy/`, `context/CODEX_HANDOFF.md`.
* Open for the researcher/lab: (1) the full N=63 benchmark has NOT been run under d100;
  (2) the 6340 public-docs proposal still needs the snapshot owner's sign-off and a
  regenerated snapshot manifest (the 4 unlisted files remain open in TODO); (3) the
  d100 manifest is not yet named by the campaign runner/lab staging docs.
