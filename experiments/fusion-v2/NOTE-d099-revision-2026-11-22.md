# NOTE — d099 revision: D-104 promotion + freeze-manifest re-pin (2026-11-22)

**Status: offline, execution of already-ACCEPTED decisions.** D-103 (`ACCEPTED
2026-11-20`) and D-104 (`ACCEPTED 2026-11-22`) are in `context/DECISIONS.md`. This note
records the *revision build* that pins them. It introduces no methodology, no
measurement, no capture, no API call, no lab/SSH and no benchmark run. No frozen
mapping, scorer, ground truth, stock template, conclusion rule, model budget or
historical manifest was modified.

`d099` here is the **revision id** for the lineage `d098 → d099`; it is *not* decision
D-099 (the earlier operational-fix decision, already pinned by d098).

---

## 1. Change 1 — D-104 promotion (`config/evidence-contracts-nuclei.json`)

`probe_additions.CVE-2023-6553.nuclei_2023_6553`:

| field | d098 | d099 |
|---|---|---|
| `validation_status` | `pending` | **`verified`** |
| `validation_note` | "…the stock scans-v12 captures … can NOT validate … pending until a real control pair exists" | the measured control pair below |

The new note records (verbatim facts):

- affected 1.3.7 `amh` (active) and `s8k` (inactive-files-present) → nuclei **MATCH** on
  the derived impact artifact (`c702fc6b…`, rev.2 flush+die payload): HTTP 200 with
  `uid=33(www-data) gid=33(www-data) groups=33(www-data)` (54 B, `matcher-status: true`);
- fixed 1.3.8 `24w` → **no match** (HTTP 200, `Incorrect parameters.`, 21 B);
- captures: `arm-u/benchmark-n63/offline-review/6553-impact/rev2/artifacts/`
  (`nuclei/{amh,s8k,24w}/`, `lab/` state snapshots, `sync/` sha256 lists; `SHA256SUMS`
  re-verified: 23 files OK);
- **n=1** — one measurement per case (no repeated control), accepted per D-104.

A D-104 entry was appended to the document's top-level `notes` list, matching the
D-093/D-094/D-103 convention. Nothing else changed: assertion stays
`impact_confirmed`, `true_when`/`false_when`/`ambiguity_when` unchanged,
`template_sha256 = c702fc6b…` unchanged, and **no other check's**
`validation_status` moved (the verified set is now 8: 24917, 10692, 23752, 7600,
28121, 10924, 28000, 6553; 9 stay pending).

**New contract sha256:**
`c198f59930b8612d109057d3a6050fd4835a6095ca10fb89eeaaf0d5829391ee`
(was `49590062…` in d098).

## 2. Change 2 — builder anchor re-pin

`arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py` hard-coded
`NUCLEI_OVERLAY_SHA256 = 66f39c27…` (pre-D-103). Updated to the new contract sha
`c198f599…` plus the accompanying comment. No other hard-coded anchor was stale: the
catalog pin is computed (`sha256_file`), the template pin comes from
`runtime.nuclei_runner.TEMPLATE_SHA256` (`28425602…`, unchanged), and the live
contract / post pins / mapping / derived-41773 / label-free-cases anchors all matched
on disk. A probe build (to `/tmp`) completed with `rc=0` and no anchor drift.

**New builder sha256:**
`c38001c8544ecf9e86c0d672cf5103eb7a2d2819a9739bf6278252a1ac74243e`
(was `6ea2cc3b…` in d098).
Saved byte-for-byte copy:
`arm-u/benchmark-n63/builders-saved/build_freeze_manifest_n63_campaign.c38001c8544e.py`
(same sha).

## 3. Change 3 — tests updated for the promoted G7 status

| file | change |
|---|---|
| `tests/test_phase46_6553_impact.py` | docstring (d); `test_d2` rewritten: asserts `validation_status == "verified"`, the control-pair facts (amh/s8k/24w, uid/gid line, `Incorrect parameters.`, `n=1`, rev.2 path), and that 25213/41773 stay pending |
| `tests/test_phase32_d091_catalog_conclusion_impact.py` | `verified` set now includes `nuclei_2023_6553`; it leaves the `pending` set |
| `tests/test_phase33_d091_chain_impact.py` | the 6553 id-line claim is now `acceptance == "accepted"`, `value == "True"` |
| `tests/test_phase35_d093_smoke_fixes.py` | worker-payload param `(CHECK_6553, "verified")`; the observation test asserts the accepted claim |
| `tests/test_phase15/16/17/18/19/20_*.py` | overlay anchor sha `49590062…` → `c198f599…` (same maintenance D-094/D-103 performed) |

Kept as negative/control assertions: the request shape stays refused for a non-6553
CVE and any other sha, a tampered sha is refused, a non-match/empty 200 is never a
match, a file-writing variant is `state_changing=true`, and 25213/41773 keep their own
G7 status.

## 4. Change 4 — d099 revision (lineage d098 → d099)

### 4.1 Artifacts (paths + sha256)

| path | sha256 | role |
|---|---|---|
| `arm-u/benchmark-n63/freeze-manifest-n63-campaign-d099-2026-11-22.json` | `2cc2b6d1b11ff6d101a19556736088947cb21f36bc994a3790fe3484b1741e66` | **official d099** (`rev-d099-2026-11-22`) |
| `arm-u/benchmark-n63/freeze-manifest-n63-campaign-d099-candidate-2026-11-22.json` | `e2133863300cf32b1afa73aeb1e133c6aaf48d4dc244d308249c5151fc4ca517` | candidate / input milestone (`rev-d099-candidate-2026-11-22`) |
| `arm-u/benchmark-n63/builders-saved/build_freeze_manifest_n63_campaign.c38001c8544e.py` | `c38001c8544ecf9e86c0d672cf5103eb7a2d2819a9739bf6278252a1ac74243e` | saved stage-1 builder (= live bytes) |
| `arm-u/benchmark-n63/build_d099_candidate_with_build_provenance.py` | `f6fccaf32cab1c4d8d31fdc418d0c217ae212c45f9c28d58a6a19e63bf1a2e2b` | stage 1.5 candidate annotator |
| `arm-u/benchmark-n63/build_d099_release_with_build_provenance.py` | `667bb6c67641574ceacdc9bb84e73fb9da0909fb8ff64a2d885efee9ed960ef0` | stage 2 release annotator |
| `arm-u/benchmark-n63/verify_build_provenance_d099.py` | `fa3945cc2ab7dbbc361012ef4d72628b1b2d0688df075217a1bb15da3b075673` | independent stdlib verifier (reader only; not embedded) |

Predecessor unchanged: `freeze-manifest-n63-campaign-d098-2026-11-19.json` =
`82cffdb5…`. Every historical manifest (`d093…d098`, incl. the d098 candidate) still
hashes to its recorded value.

### 4.2 Build protocol executed

```
stage 1   pinned builder bytes (c38001c8…) from the saved copy
          --at 2026-11-12T00:00:00Z --frozen-at 2026-11-22T00:00:00Z
          --model deepseek-flash --drafter-model deepseek-flash
stage 1.5 build_d099_candidate_with_build_provenance.py  -> candidate e2133863…
          rewrites ONLY revision / previous_revision / frozen_at_note / decisions and
          adds the candidate build_provenance (any other diff aborts, exit 6)
--- repoint test_phase27 + test_phase29 at the d099 manifest ---
stage 2   build_d099_release_with_build_provenance.py    -> official 2cc2b6d1…
          re-runs stage 1, requires code.files == candidate, exactly those 2 test pins
          moved, recomputes tests_tree_sha256, adds released_from + release provenance
```

`generated_at_utc` stays the builder-marker `2026-11-12T00:00:00Z` (D-094 §6); only the
`frozen_at` marker moves (`2026-11-19` → `2026-11-22`). All six effective model ids are
`deepseek-flash`.

### 4.3 What the official manifest pins vs d098

**Runtime code — `code.files`, 67 files, 3 moved** (all authorized by D-103):

| file | d098 | d099 |
|---|---|---|
| `runtime/policy.py` | `648a46d9b05a…` | `a2824e6613a0…` |
| `runtime/nuclei_matchers.py` | `7ffe3c5ac132…` | `9f7f6036d3ea…` |
| `runtime/nuclei_execution.py` | `70841ff464d8…` | `7f70d57ceb70…` |

**Tests — `code.tests_files`, 77 → 78 files**: added
`test_phase46_6553_impact.py`; 10 changed by D-103; **repointed by the release**
`test_phase27` (`fb3c2e75…` → `639280d8…`) and `test_phase29`
(`5b93e027…` → `c7318960…`); `tests_tree_sha256` `5ec6a752…` (candidate) →
`b566564a…` (d099).

**Frozen anchors re-read (all on-disk values):**

| anchor | value |
|---|---|
| derived 6553 template `derived/CVE-2023-6553-impact.yaml` | `c702fc6b780b…` (unchanged) |
| stock 6553 template `CVE-2023-6553.yaml` | `8b998219…` (unchanged) |
| template catalog | `55a40c56e82e…` (was `f65ffba5…` in d098; D-103 amended it) |
| nuclei contract overlay | **`c198f59930b8…`** (D-104; was `49590062…` in d098) |
| live contract v5 | `bf2ddee0…` (unchanged) |
| D-089 post pins | `fb99396d…` (unchanged) |
| collector mapping | `02eede51…` (unchanged, frozen) |
| `runtime/template_research.py` | `8340f2e3…` (unchanged vs d098) |
| `runtime/observation_goal.py` | `cc465346…` (unchanged vs d098) |
| `config/agents.example.yaml` budgets | drafter 32768, nuclei 32768, verifier 120 s (unchanged vs d098) |

Unchanged vs d098 (asserted by the stage-2 guards): cohort/ingress/state-restore, GT
`cases.json` + label-free cases, scorer, baseline recipe, generation policy,
measurement rows and the model/role budget block.

### 4.4 `previous_revision` and provenance gap

`previous_revision` names the official d098 revision (`82cffdb5…`,
`rev-d098-2026-11-19`), with `predecessor_reason_kept_verbatim` = d098's own
`previous_revision.reason`; it records the 3 moved code pins, the 1 added test, the 10
changed tests, the 2 repoints, and `model_role_budget_moved_vs_predecessor = {}` (no
budget moved).

The d096 `980a7332…` provenance gap for `runtime/template_research.py` is carried
forward **verbatim** from d098: every field byte-identical; the two live pin fields are
re-derived from this revision's `code.files`. Because `template_research.py` and
`observation_goal.py` did not move between d098 and d099, those two live values are
unchanged. No resolution of the gap is claimed or fabricated.

`decisions` = builder list + `D-103 (ACCEPTED 2026-11-20)` + `D-104 (ACCEPTED
2026-11-22)`; D-098 stays PROPOSED, D-102 stays DEFERRED (no bytes moved for it).

## 5. Verification (real commands, real output)

### 5.1 New verifier (C7 rebuilds twice)

```
$ python3 experiments/fusion-v2/arm-u/benchmark-n63/verify_build_provenance_d099.py
PASS C1: … sha256 2cc2b6d1… carries build_provenance (75 inputs) + released_from
PASS C2: live builder … still hashes to c38001c8…
PASS C3: saved builder bytes hash to the pinned c38001c8…
PASS C4.1.5: stage-1.5 annotator … hashes to f6fccaf3…
PASS C4.2: stage-2 annotator … hashes to 667bb6c6…
PASS C5: released from …d099-candidate… (e2133863…); code.files identical (67 files);
         exactly 2 test pins moved (78 test files); d096 gap carried verbatim;
         diff is exactly the two test pins + tree + revision/frozen_at_note/released_from/build_provenance
PASS C6: 66 file inputs still hash to their recorded sha256; 9 tree inputs recorded
PASS C7.1 / C7.2: rebuild #1 / #2 byte-identical (2cc2b6d1…)
PASS C7: two independent temp rebuilds from the pinned release stage are byte-identical
ALL CHECKS PASSED   (exit 0)
```

### 5.2 Two explicit rebuilds (manual, independent of the verifier)

```
$ build_d099_release_with_build_provenance.py --out /tmp/…/released.json   # ×2
2cc2b6d1b11ff6d101a19556736088947cb21f36bc994a3790fe3484b1741e66  rebuild #1
2cc2b6d1b11ff6d101a19556736088947cb21f36bc994a3790fe3484b1741e66  rebuild #2
2cc2b6d1b11ff6d101a19556736088947cb21f36bc994a3790fe3484b1741e66  committed d099 manifest
```

### 5.3 Targeted test runs

```
$ python3 -m pytest tests/test_phase27_… tests/test_phase29_… -q
33 passed
$ python3 -m pytest tests/test_phase15/16/17/18/19/20_… -q
154 passed
$ python3 -m pytest tests/test_phase32… test_phase33… test_phase35… test_phase46… -q
67 passed
```

Full-suite totals: see §6.

## 6. Full suite

`python3 -m pytest -q` from `experiments/fusion-v2/` (2026-11-22, offline):

```
958 passed in 1028.56s (0:17:08)          # rc=0
```

Before the repoint, the same tree was 949 passed / 9 failed (3 known d098
manifest-invariant failures + 6 overlay-anchor tests pinned to the pre-D-104
contract sha). The d099 repoint + anchor updates turn all 9 into passes:
**958 passed / 0 failed** (the earlier 949-pass baseline plus the 9 fixed; the
test-file edits add no new failure).

## 7. Scope guard / open items

* No commit. No API call. No lab/SSH. No benchmark or capture run. No network.
* Untouched: the frozen mapping `02eede51…`, the scorer, ground truth, stock
  templates, the D-093…d098 manifests, `legacy/`, `context/CODEX_HANDOFF.md`.
* Open for the researcher: (1) the D-099/D-100/D-101 campaign runner and lab handoff
  still name the d098 manifest — repointing them at d099 is a separate step; (2) the
  D-103 full N=63 benchmark re-run (nuclei_only + the three v2 configs) is NOT run
  here.
