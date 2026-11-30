# NOTE — D-098 (PROPOSED) TOCTOU closure + N=63 candidate manifest (2026-11-18)

**Status: implementation + offline rehearsal only. D-098 remains PROPOSED.** This note
reports an offline code/test change, one newly built **candidate** manifest and the
test evidence around them. It contains no measurement, no capture, no pilot result and
no interpretation of a research outcome. Nothing under `context/`, `legacy/`, or any
frozen/historical manifest, raw artifact or ground truth was edited.

Inputs read before starting: `reviews/Ra_soat_D098_public_doc_va_pin_d096_2026-11-18.md`,
`context/CURRENT_STATE.md` §209–§211, `context/DECISIONS.md` D-098 (kept PROPOSED),
`experiments/fusion-v2/NOTE-d098-public-doc-loader-2026-11-18.md`.

---

## 1. TOCTOU closure — code change

### The gap (as the review stated it)

The loader read each public doc **three times**:

| step | file / line | read |
|---|---|---|
| pin check | `runtime/template_research.py` `_load_public_docs` | `path.read_bytes()` → `sha256` compared with the manifest pin |
| provenance record | `runtime/template_research.py` `_read_artifact` | the file was opened **again** for `sha256`/`bytes` |
| quote check | `runtime/observation_goal.py` `_verify_evidence` | `_text_of(path)` opened it **again**, and `artifact_sha256` opened it a fourth time |

Between any two of those reads the file could change, so the bytes quoted as evidence
need not be the bytes that satisfied the pin.

### The fix — one read, verified buffer is authoritative

1. `_load_public_docs()` reads each doc **once**, hashes that buffer, and on a match:
   * builds the `public_doc` artifact from that same buffer
     (`_read_artifact(..., data=data)` — new optional keyword, default `None` keeps the
     old read-on-demand behaviour for advisory/NVD/CPE/README), and
   * returns a content map `verified: {repo-relative path: bytes}`.
2. `collect_sources()` keeps that map (`verified_artifacts`) and passes it to
   `load_observation_surfaces(..., verified_artifacts=...)`.
3. `_verify_evidence()` looks the artifact up in that map **first**: when present it
   decodes the buffer for the verbatim quote check and computes `artifact_sha256`
   from it. It does not stat or read the path at all (so a post-verification delete is
   irrelevant); for artifacts outside the map it behaves exactly as before.
4. `load_observation_surfaces()` gained one optional keyword
   (`verified_artifacts=None`); every existing caller keeps the old path. A packet with
   no `public-docs.json` therefore yields an empty map → identical behaviour to
   pre-change.

`_text_of(path)` (unused after the change) was replaced by `_text_of_bytes(data)`.

### Files touched

| path | before | after |
|---|---|---|
| `runtime/template_research.py` | `de199f76…` (D-098 loader, pre-fix) | `012559cd78eaf3a5d34cf8fb96554c393ab37021f580dc6a1cc99cec7100bf08` |
| `runtime/observation_goal.py` | `fb67405782eb68b2d6ee7df4dac94b89acbac2091f92a59ba0cf38a7b2d1dc2b` (d096 pin) | `cc46534672ed8ce240043ba945d8260e14973d19c74f49f8b68421e2e6083186` |
| `tests/test_phase40_d098_public_doc.py` | 13 tests | 17 tests, `692f260077cca594547e0aec108af2ae232aea3b833a9d6f41c5680aa17ce89b` |
| `arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py` | d096 revision | candidate revision, `de52a53f377e8edd156b9fe84a716330652954d5a5e4154e46c3dcbcd869e498` |

`observation_goal.py` had to be touched: the entry point that performs the quote check
is its `load_observation_surfaces` → `_verify_evidence` path. It was the only way to make
the verified bytes authoritative without duplicating the surface verification inside
`template_research.py`.

### New regression tests (`test_phase40_d098_public_doc.py` §8)

The window is opened for real: the test monkeypatches
`template_research.load_observation_surfaces` with a wrapper that mutates the file and
then calls the real function, i.e. the change happens **after** the pin check and
**before** the quote check. The hook asserts it ran exactly once.

| test | what it proves |
|---|---|
| `test_a_file_changed_after_the_pin_check_cannot_change_the_verified_bytes` | append-only change mid-processing: the surface is still verified, `artifact_sha256` == the pin, the `public_docs.docs[].sha256`/`bytes` describe the verified buffer, while the on-disk hash is shown to differ |
| `test_a_quote_that_exists_only_in_the_file_rewritten_after_the_pin_check_is_rejected` | the file is replaced wholesale: the original quotes are gone from disk yet still verify (verified bytes), and a quote present **only** in the rewritten file is dropped as "not a verbatim substring" |
| `test_a_doc_deleted_after_the_pin_check_still_verifies_against_the_buffer` | the path is unlinked mid-processing and the surface/artifact still verify against the pin |
| `test_a_packet_with_no_manifest_yields_no_verified_buffer` | backward compatibility: no manifest → `artifacts == []`, `verified == {}`, and the pre-D-097/98 packet path is unchanged |

The pre-existing "changed **before** load → rejected" tests are untouched and still
pass (`test_changed_bytes_with_the_quote_intact_are_dropped_by_the_pin`,
`test_the_sha_pin_is_checked_before_the_quote`).

**Discrimination check (not a claim of an experiment):** with the store neutered
(`verified = {}`, i.e. the old re-read behaviour emulated by a one-line temporary edit,
restored immediately), the three new TOCTOU tests fail (`3 failed, 14 passed`); with the
fix in place all 17 pass. The tests therefore do detect a re-read.

---

## 2. Functional audit — does the current file still carry D-097 §2 (and D-098)?

`runtime/template_research.py` at `012559cd…` (current) was read directly. Nothing was
"restored" and no claim is made about the lost `980a7332…` bytes.

| D-097 §2 / D-098 feature | present? | where | covered by a test? |
|---|---|---|---|
| `collect_sources()` returns `has_cve_description` **and** `has_supported_observation` (plus their conjunction `sufficient`) | **yes** | `template_research.py` return dict (~L769–785) | yes — `test_phase39…::test_description_is_not_an_observation_goal_directed_sources`; `test_phase22…::test_drafter_prompt_carries_no_ground_truth_material`; `test_phase40…` (doc never satisfies the description) |
| `load_observation_surfaces()` integrated (allowed-artifacts allowlist + verbatim quotes + per-role requirement) | **yes** | integration at ~L780–788; implementation `runtime/observation_goal.py` | yes — phase39 (kept/dropped surfaces, "verbatim" reason), phase40 (unlisted doc refused by the allowlist), phase22 (payload carries the typed goal) |
| `sanitise_case_readme()` drops Precondition/Manifest/Probe/Repro sections **and** target-design lines | **yes** | `sanitise_case_readme` L380–409 + `_LABEL_SECTION_RE`/`_TARGET_DESIGN_LINE_RE` | **partly** — `test_phase22…::test_the_case_readme_never_prompts_with_the_target_probe_design` asserts `Precondition table`, `GET /`, `generator content`, `fixed_version`, `affected_range` are absent, and the label-line test asserts `built + labelled` is gone. The literal headings `Manifest (pins)` / `Repro method` are **not** asserted by name; verified by hand this turn on `experiments/26cve/CVE-2017-1001000/README.md` (output keeps only the title, the loopback blockquote and `## Notes`). Reported, not "fixed": changing a historical test file would change its pin. |
| `build_drafter_messages()` sends `observation_goal`, `source_references_schema`, `claim_type_rules` | **yes** | payload keys at L881, L887, L895 (plus `required_rq_c1` switching to `REQUIRED_RQ_C1_GOAL` when a goal exists) | **partly** — `observation_goal` is asserted (phase22 types the goal and forbids target answers; phase39 checks no control bytes/labels leak into `sources`+`observation_goal`); `source_references` is covered behaviourally (`test_source_references_are_checked_not_invented`); the literal keys `source_references_schema` / `claim_type_rules` are not asserted by name anywhere. |
| D-098 `public_doc` ingestion (per-CVE `public-docs.json`, `fusion-v2/public-docs-1`, sha256 pin verified before allowlist, descriptive-only) | **yes** | `PUBLIC_DOCS_*`, `_empty_public_docs`, `_resolve_public_doc_path`, `_load_public_docs`, `collect_sources` | yes — 17 tests in `test_phase40_d098_public_doc.py` |
| D-098 TOCTOU closure | **yes** (this turn) | `_read_artifact(data=)`, `verified` map, `load_observation_surfaces(verified_artifacts=)`, `_verify_evidence` | yes — 4 tests (§1) |

Phase 39 (`test_phase39_d097_generated_path.py`, the D-097 generated path) passes
**28/28** against the current tree. That is the evidence that the pre-D-098 drift is a
provenance gap rather than an observed behaviour regression — it does **not** prove the
lost `980a7332…` bytes ever produced this behaviour.

---

## 3. Candidate manifest (proposal, not a freeze)

`experiments/fusion-v2/arm-u/benchmark-n63/freeze-manifest-n63-campaign-d097-candidate-2026-11-18.json`
— sha256 `c6f00dc331607319f615be28a2f8d1903191b17da97ce4a10d76b4af56b0801c`.

| field | value |
|---|---|
| `revision` | `rev-d097-candidate-2026-11-18` |
| `previous_revision.superseded_manifest_sha256` | `301ab29b589d15b2fd4e0ca5465be4a8d3c6c81446f380c8f69311be328b717e` (d096, unchanged on disk) |
| `generated_at_utc` (builder marker) | `2026-11-12T00:00:00Z` (deterministic default) |
| `frozen_at` | `2026-11-18T00:00:00Z` |
| catalog | `f65ffba560b13a946d28342808b7969a14778ff64e799bfb942f4f9f8d727def` (17 approved / 2 out_of_scope / 13 missing) |
| nuclei overlay | `66f39c27df6feab81801738b2949e14d8a3a9e15a5eee99cd5fda088c2806a73` |
| CVE-2020-25213 G7 | `pending` (unchanged) |
| code pins | 67 files; 2 differ from d096 (`template_research.py`, `observation_goal.py`), 65/67 unchanged |
| test pins | 72 files (71 d096 test files unchanged + the new phase40 file) |
| build | byte-identical on rebuild from `build_freeze_manifest_n63_campaign.py` (`de52a53f…`) |

`provenance_gap` recorded inside `previous_revision` (exact text):

> The d096 pin `980a7332…` for `runtime/template_research.py` is NOT reproducible: those
> bytes are lost (no git blob, no workspace copy) and the pre-D-098 `0a3d6681…` is the
> nearest surviving ancestor; the drift is functionally compatible per phase39. This
> revision pins the current file (`de199f76…` + TOCTOU) and records the gap instead of
> hiding it. **This does NOT certify the history of the lost bytes.**

with the structured fields `d096_pin_sha256`, `d096_pin_reproducible: false`,
`nearest_surviving_ancestor_sha256` (+ role), `lost_bytes_search`,
`drift_predates_d098: true`, `functional_compatibility_evidence`,
`this_revision_pins_sha256`, `this_revision_pins_observation_goal_sha256`,
`this_revision_pin_relation`, `code_pins_deviating_from_d096`.

### Diff d096 → candidate (complete)

Top-level keys: **none added, none removed.** Changed values:

| top-level key | what changed |
|---|---|
| `revision` | `rev-d096-2026-11-18` → `rev-d097-candidate-2026-11-18` |
| `previous_revision` | new `reason` (D-098 paragraph prepended, D-097 text kept as predecessor), `superseded_manifest_sha256` d095b `9a3b8203…` → d096 `301ab29b…`, new `superseded_revision`, new `provenance_gap`, corrected `note` |
| `decisions` | `D-098 (PROPOSED 2026-11-18; ingestion mechanism only — recorded as PROPOSED, not accepted)` appended |
| `frozen_at_note` | names the candidate rebuild instead of D-097 |
| `code.files` | `runtime/template_research.py` `980a7332…` → `012559cd…`; `runtime/observation_goal.py` `fb674057…` → `cc465346…` (only these two) |
| `code.tests_files` | + `tests/test_phase40_d098_public_doc.py` `692f2600…` (no d096 test file changed) |
| `code.code_tree_sha256`, `code.code_all_tree_sha256`, `code.subtrees.runtime_and_cli.tree_sha256`, `code.tests_tree_sha256` | derived re-hashes of the above |
| `prompts_skills.prompt_files_shell` | derived: it pins `template_research.py`'s hash |
| `generated_path_d097.public_docs_d098` | **new nested block**: `manifest_filename`, `schema` (`fusion-v2/public-docs-1`), `source_kind`, `loader`, `descriptive_only`, `never_satisfies`, `prompt`, `toctou_closure`, `registry_state` (EMPTY), note (PROPOSED) |

Nothing else moved: cohort (63 cases / 29–34 labels), GT + label-free cases, mapping,
catalog, overlay, live contract, post pins, campaign runner dir and files, score pins,
baseline recipe/request pins, generation policy/funnel, measurement rows, 25213 status.
No top-level key was added or removed, so no downstream reader of the manifest sees a
new shape besides the nested `public_docs_d098` block.

---

## 4. Tests — real environment, real numbers

Environment: WSL2 Linux x86_64, `Python 3.13.12`, `pytest 9.0.2`, run from
`experiments/fusion-v2`, offline (`-p no:cacheprovider`): no API, no provider call, no
lab, no SSH, no Docker, no network, synthetic packets in `tmp_path` only.

| run | command (abridged) | result |
|---|---|---|
| phase40 (D-098 loader + TOCTOU) | `pytest tests/test_phase40_d098_public_doc.py -q` | **17 passed** in 0.92 s |
| phase39 (D-097 generated path) | `pytest tests/test_phase39_d097_generated_path.py -q` | **28 passed** in 18.37 s |
| phase22 + phase24 + phase25 | `pytest tests/test_phase22… tests/test_phase24… tests/test_phase25… -q` | **66 passed** in 57.42 s |
| phase27 + phase29 → **candidate** | `pytest tests/test_phase27… tests/test_phase29… -q -p repoint_manifest` (scratch plugin outside the workspace sets `MANIFEST_PATH`) | **33 passed** in 6.23 s |
| phase27 + phase29 → **d096** (historical control) | `pytest tests/test_phase27… tests/test_phase29… -q` | **3 failed, 30 passed** in 6.59 s |
| full suite | `pytest tests -q` | **910 passed, 3 failed** in 550.82 s (the same three historical failures as the d096 control run; the previous NOTE recorded 906/3, the +4 are the new TOCTOU tests) |

### Historical vs candidate split

The d096 run fails exactly three tests:

1. `test_phase27_d087_campaign_freeze.py::test_campaign_manifest_hashes_still_match_the_workspace`
2. `test_phase29_d087_label_free_cases.py::test_1d_every_pinned_code_file_still_exists_and_hashes_to_its_pin`
3. `test_phase29_d087_label_free_cases.py::test_2g_manifest_is_reproducible_from_its_builder`

All three are **historical**: they compare the workspace against the d096 manifest, and
the workspace had already drifted from it before this turn (`template_research.py`
was `0a3d6681…` pre-D-098, `observation_goal.py` was still `fb674057…` then and is
`cc465346…` now). Test 3 fails because a manifest built *now* can never equal the dated
d096 file once the code differs from its pins — the same reason it failed in
`NOTE-d098-public-doc-loader-2026-11-18.md` §5.

Against the **candidate** manifest, the same two suites are **33/33 green**, including
both pin-invariant tests and the builder-reproducibility test. So no failure in that pair
is attributable to the candidate.

Note on method: the candidate run uses a scratch pytest plugin (`/tmp/opencode/
repoint_manifest.py`, outside the workspace) that rebinds `MANIFEST_PATH`, because
editing the two test files would change their pinned `tests_files` hashes and make the
"reproducible from its builder" test fail for a self-inflicted reason. The builder
reproducibility was also checked directly: `build_...py --out /tmp/…` then `cmp` against
the committed candidate → byte-identical.

---

## 5. Reported, not "fixed" / open items for the researcher

1. **The builder itself is not pinned by any manifest.** `build_freeze_manifest_n63_campaign.py`
   (`de52a53f…` now) sits outside `code.files`, so the candidate cannot be regenerated
   byte-identically unless this hash is kept elsewhere — the same failure mode that lost
   `980a…`, at one level up. Pinning the builder is a manifest-scope decision, not made here.
2. **`observation_goal.py` now deviates from its d096 pin** (`fb674057…` → `cc465346…`).
   This is disclosed in the candidate and is a second code pin deviation, not a hidden one.
3. **Two D-097 §2 prompt/sanitisation keys are covered only indirectly** (§2 table):
   `claim_type_rules` / `source_references_schema` are not asserted by name, and the
   README `Manifest` / `Repro` headings are not asserted by name. Adding those assertions
   means editing a historical test file (pin change); left to a decision.
4. **D-098 stays PROPOSED.** The candidate exists to be reviewed, not executed; no pilot,
   no `public-docs.json` for a real CVE, no candidate selection.
5. **`test_phase27` / `test_phase29` still point at the d096 manifest** (unchanged). The
   candidate was exercised by rebinding `MANIFEST_PATH` from outside the workspace rather
   than editing the pinned test files; moving those two pointers is part of *accepting* a
   revision, not part of proposing one.

## 6. Not done (scope guard)

No API call, no SSH/lab/capture, no pilot, no benchmark/`N=63` run. No non-candidate
manifest was rebuilt. No historical manifest, raw artifact, ground truth, `legacy/`,
`context/` or other frozen file was edited; `freeze-manifest-n63-campaign-d096-2026-11-18.json`
is still `301ab29b…`.
