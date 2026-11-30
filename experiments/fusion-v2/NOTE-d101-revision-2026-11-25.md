# NOTE — d101 revision: GĐ4 freeze-manifest re-pin (2026-11-25)

**Status: offline, execution of already-ACCEPTED decisions.** D-110, D-111 and D-112
(ACCEPTED 2026-11-25) are in `context/DECISIONS.md`. This note records the *revision
build* that pins their bytes. It introduces no methodology, no measurement, no capture,
no API call, no lab/SSH and no benchmark run.

`d101` is the **revision id** for the lineage `d100 → d101`; it is not a decision id.

---

## 1. What changed on disk since d100 (input inventory)

| input | d100 | d101 | authorizing decision |
|---|---|---|---|
| `notes/collector-mapping-30cve.md` | `5c611094…` | **`c56fb643…`** | D-110/D-111 (GĐ4 probes), executed as the D-105-protocol amendment (P3) |
| `notes/archive/…-GD4-5c611094-superseded-2026-11-25.md` | — | **`5c611094…`** | byte-identical predecessor archive |
| `config/auth-probes-d110.json` | — | **`94f134ed…`** | D-111 §2 — **mandatory** auth layer (3 bindings) |
| `config/auth-secrets.example.json` | — | **`907f470e…`** | D-111 §1 — registry SHAPE only (references; no value) |
| `.env.example` | unpinned | **`d84ce580…`** | D-111 §1 — declares `FUSION_V2_AUTH_SECRET_DIR` |
| `derived/CVE-2019-6340-hal.yaml` | `8533a2d9…` | **`520cca13…`** | D-111 §4 (lab-measured request: `/node`, `field_link`, `uid=` on 500) |
| `config/nuclei-template-catalog.json` | `7f0c6359…` | **`9be2a8cd…`** | D-111 (6340 entry re-pin) |
| `config/evidence-contracts-nuclei.json` | `1b470491…` (v2) | **`6774cfb5…`** (v3) | D-111 (6340 check + probe addition) |
| `baseline-recollect/recipe.py` | `49823468…` | **`73e7d883…`** | D-111 ruling 4 (auth probes recorded `not_run`) |
| `experiments/methods/harness.py` | `ea1e8d9f…` | `0d63c86f…` | mapping re-pin |
| `experiments/methods/build_inputs.py` | `6e294e96…` | `17f8268d…` | mapping re-pin (data NOT regenerated — see §7) |

Unchanged and still pinned: live contract **v7 `82f7f7e7…`** (+ v5/v6 history), D-089 post
pins, excerpt budgets, validation controls, observation surfaces, the 6340 public snapshot,
derived 6553 (`c702fc6b…`), GT `cases.json` (`504ecf92…`) + label-free cases (`d6fc1e13…`),
cohort/measurement rows/phase-2 scorer, model/request/retry budget, prompts/skills.

## 2. Builder anchor re-pin

`arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py`:

* `NUCLEI_OVERLAY_SHA256` `1b470491…` → **`6774cfb5…`** (P1b correction);
* mapping pin + lineage `… -> 5c611094 -> c56fb643` + the GĐ4 archive in
  `MAPPING_ARCHIVE_PINS`;
* **new** `gd4_auth` block: the auth layer (path/sha/schema/decision/**3 bindings**/
  `input_is_mandatory: true`/gate requirement), the credential-store policy (env-only, no
  workspace fallback, fail-closed `secret_dir_unset`, `.gitignore` second line of defence,
  values never in repo), the registry example (roles/kinds/ref_names only), `.env.example`,
  the three runtime modules, and the nuclei `-H` injection scope;
* catalog / derived 6340 / derived 6553 / live contract / recipe pins are computed from disk
  and now read the new bytes.

**New builder sha256:** `074c735b3adfdd3671ae79dfc3a8c7aba8d17f1d91e7ba75a766f5d88a1ffed3`
(was `99910c1b…`). Saved byte-for-byte:
`builders-saved/build_freeze_manifest_n63_campaign.074c735b3adf.py`.

## 3. Artifacts (paths + sha256)

| path | sha256 | role |
|---|---|---|
| `arm-u/benchmark-n63/freeze-manifest-n63-campaign-d101-2026-11-25.json` | `f2b408e750088eedfa39fd873d3851d95a89d758f62cd97a44a84ee1e800a3e7` | **official d101** (`rev-d101-2026-11-25`) |
| `arm-u/benchmark-n63/freeze-manifest-n63-campaign-d101-candidate-2026-11-25.json` | `8e302050296a3e56bdd661cb2a3e97e9dacec481cd625a84ccaf3eb738460913` | candidate / input milestone (`rev-d101-candidate-2026-11-25`) |
| `arm-u/benchmark-n63/builders-saved/build_freeze_manifest_n63_campaign.074c735b3adf.py` | `074c735b…` | saved stage-1 builder (= live bytes) |
| `arm-u/benchmark-n63/build_d101_candidate_with_build_provenance.py` | `ee98450bf7d4f9be3e48a71f292d419e96c16e01e3d57c14dea81d08653e9bfa` | stage 1.5 candidate annotator |
| `arm-u/benchmark-n63/build_d101_release_with_build_provenance.py` | `a3f183018a707fd41d0a9fe3322a2d7a55011d996a4ea474fb61642b926d1f3c` | stage 2 release annotator |
| `arm-u/benchmark-n63/verify_build_provenance_d101.py` | `57b700d57f85e223e797a46fbb455050ea7239990b37fc4584b4c33d74571836` | independent stdlib verifier (reader only) |

Predecessor unchanged: d100 `1d9e3484…`; d100 candidate `14171f4b…`; d099 `2cc2b6d1…`;
d098 `82cffdb5…`. Every historical manifest still hashes to its recorded value.

## 4. Build protocol executed

```
stage 1   pinned builder bytes (074c735b…) from the saved copy
          --at 2026-11-12T00:00:00Z --frozen-at 2026-11-25T00:00:00Z
          --model deepseek-flash --drafter-model deepseek-flash
stage 1.5 build_d101_candidate_with_build_provenance.py -> candidate 8e302050…
          rewrites ONLY revision / previous_revision / frozen_at_note / decisions and
          adds the candidate build_provenance (any other diff aborts, exit 6)
--- repoint test_phase27 + test_phase29 at the d101 manifest (path pin; the release
    proves exactly those two test pins move) ---
stage 2   build_d101_release_with_build_provenance.py   -> official f2b408e7…
          re-runs stage 1, requires code.files == candidate, exactly those 2 test pins
          moved, recomputes tests_tree_sha256, adds released_from + release provenance
```

`generated_at_utc` stays the builder-marker `2026-11-12T00:00:00Z` (D-094 §6); only
`frozen_at` moves (`2026-11-24` → `2026-11-25`). All six effective model ids are
`deepseek-flash`; `model_request_retry` is byte-identical to d100.

> Build-order note (same discipline as d097…d100): the candidate must be built while the
> two test files still name the **predecessor** d100 manifest, otherwise the release has
> nothing to repoint. The candidate therefore pins the pre-repoint test bytes
> (`c234928a…` phase27, `1604a7f6…` phase29); the release moves exactly those two to
> `a83aa0a0…` / `391d7c72…`.

### 4.1 Runtime code — `code.files` 68 → 71 (**6 moved + 3 added**)

| file | d100 | d101 | decision |
|---|---|---|---|
| `adapters/knowledge.py` | `22a2b9d0…` | `1f8d9d6a…` | mapping pin (P3) |
| `adapters/live.py` | `748d7ce0…` | `8a30cd13…` | D-111 (auth admission, redaction) |
| `adapters/nuclei.py` | `6f810122…` | `a84f46b2…` | D-111 (bind_auth + provenance) |
| `baseline-recollect/recipe.py` | `49823468…` | `73e7d883…` | D-111 ruling 4 |
| `runtime/nuclei_runner.py` | `f2320512…` | `91b681d7…` | D-111 (`-H` injection, redacted argv) |
| `runtime/state_changing.py` | `32941645…` | `46d4a879…` | D-111 (allowance auth block) |
| **`runtime/auth_secrets.py`** | — | **new** | D-111 §1 |
| **`runtime/auth_admission.py`** | — | **new** | D-111 §3 |
| **`runtime/auth_nuclei.py`** | — | **new** | D-111 §4 |

`code_tree_sha256` `4f8801a3…` → `31af203e…`; `code_all_tree_sha256` `85937214…` →
`423ca6da…`.

### 4.2 Tests — 86 → 89 files

* 3 new suites: `test_phase55_gd4_auth_mechanism.py`,
  `test_phase56_gd4_nuclei_auth_injection.py`,
  `test_phase57_gd4_mapping_amendment.py`;
* 17 amended suites (anchor re-pins for the mapping/overlay/catalog/derived changes:
  phase9/13/14/15/16/17/18/19/20/28/39/47/48/50/52/54 + phase27-d088); phase52's D-107
  proof now compares **archives** and pins the live file separately; phase27-d088 records
  the auth probes as `not_run` with reason `auth_arm_out_of_scope`;
* repointed by the release: `test_phase27_d087` (`c234928a…` → `a83aa0a0…`) and
  `test_phase29_d087` (`1604a7f6…` → `391d7c72…`);
* `tests_tree_sha256` `15d9c9d9…` (pre-repoint candidate) → `0c7a60e6…` (release).

### 4.3 `previous_revision` and provenance gap

`previous_revision` names the official d100 revision (`1d9e3484…`,
`rev-d100-2026-11-24`) with `predecessor_reason_kept_verbatim` = d100's own reason. It
records the 6 moved + 3 added code pins, the 3 added tests, the 17 changed tests,
the 2 repoints, and `model_role_budget_moved_vs_predecessor = {}`.

`decisions` = builder list + D-103…D-112 (the accepted chain). D-098 stays PROPOSED;
D-102 stays DEFERRED.

The d096 `980a7332…` provenance gap for `runtime/template_research.py` is carried
forward **verbatim** from d100; only the two live pin fields are re-derived. No
resolution is claimed.

## 5. Verification (real commands, real output)

```
$ python3 experiments/fusion-v2/arm-u/benchmark-n63/verify_build_provenance_d101.py
PASS C1: … sha256 f2b408e7… carries build_provenance (112 inputs) + released_from
PASS C2: live builder … still hashes to 074c735b…
PASS C3: saved builder bytes hash to the pinned 074c735b…
PASS C4.1.5: stage-1.5 annotator … hashes to ee98450b…
PASS C4.2: stage-2 annotator … hashes to a3f18301…
PASS C5: released from …d101-candidate… (8e302050…); code.files identical (71 files);
         exactly 2 test pins moved (89 test files); d096 gap carried verbatim;
         diff is exactly the two test pins + tree + revision/frozen_at_note/
         released_from/build_provenance
PASS C6: 103 file inputs still hash to their recorded sha256; 9 tree inputs recorded
PASS C7.1 / C7.2: rebuild #1 / #2 byte-identical (f2b408e7…)
PASS C7: two independent temp rebuilds from the pinned release stage are byte-identical
ALL CHECKS PASSED   (exit 0)
```

## 6. Manifest diff d100 → d101 (scope proof)

Changed top-level roots: `code`, `contracts`, `catalog`, `binary_template`,
`nuclei_scope_d091`, `baseline_recipe`, `frozen_method_inputs`, `d105_d109_inputs`,
`gd4_auth` (new), `decisions`, `previous_revision`, `released_from`, `build_provenance`,
`revision`, `frozen_at`, `frozen_at_note`, `generated_path_d097` (one test-pin entry).

Every leaf is an authorized GĐ4 consequence: 6 moved + 3 added code pins; 17 changed + 3
added test pins + 2 repoints; mapping sha/lineage/new archive; overlay v3; catalog sha +
`amended_at/amended_by`; derived 6340 in 3 places; recipe/harness/build_inputs sha;
state-changing module sha; the new `gd4_auth` block.

Verified **identical** to d100: `cohort_ingress_state_restore`, `measurement_rows`,
`phase2_scoring`, `model_request_retry`, `prompts_skills`, `anchors_read_only`,
`run_and_keep`, `pre_run_checks`, `scope`, `visibility`, `manifest_id`, live contract v7,
D-089 post pins, excerpt budgets, 6340 public snapshot, validation controls, observation
surfaces, GT `cases.json`, label-free cases.

## 6.1 Full suite

`python3 -m pytest -q` from `experiments/fusion-v2/` on the final tree (official d101 in
place, 2026-11-26):

```
1176 passed in 870.09s (0:14:30)          # rc=0, 0 failed
```

Before the re-freeze the three known pin-drift tests were red (phase27 manifest hash,
phase29 `1d` code pins, phase29 `2g` builder reproducibility). After the d101 release +
the two repoints: **0 failed**. The suite grew 1158 → 1176 (+18: the `gd4_auth` /
derived-6340 / freeze-shape assertions added to the existing manifest suites).

## 7. Scope guard / open items

* No commit. No API call. No lab/SSH. No benchmark or capture run. No network.
* Untouched: scorer, ground truth, cohort, stock templates, the d093…d100 manifests,
  `legacy/`, `context/CODEX_HANDOFF.md`.
* **`auth-secrets.example.json` is pinned as an input** (its sha256 is in `gd4_auth`) —
  it is the committed *shape* of the registry. `config/auth-secrets.json` and the
  credential values are **deliberately not pinned**: they are gitignored / outside the
  repository, and this manifest must never be able to carry a secret.
* **P5b (scanner gate) must enforce the auth layer**: a run without
  `config/auth-probes-d110.json` at the pinned sha must fail closed (`layer_missing`),
  never run an auth probe unauthenticated.
* `experiments/methods/data/*` was **not regenerated**: the four new probes have no
  `VERIFIED_EXTRACTORS`, so `observations.json` would only change its `unobserved[]`
  text; the V3 inputs and the unauth `.3793` anchor stay byte-identical. Regenerate
  explicitly (and re-derive the Arm S/U baselines) only when a measurement needs it.
* P4 runs in parallel (targeted, authenticated arm). **If P4 exposes a code bug, this
  revision must be re-frozen** (new revision id); the manifest is not edited in place.
* The d101 manifest is not yet named by the campaign runner/lab staging docs.
