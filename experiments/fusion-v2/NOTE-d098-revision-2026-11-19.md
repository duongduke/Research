# NOTE — d098 revision: freeze manifest re-pin of D-099 + D-100 + D-101 (2026-11-19)

**Status: offline, execution of already-ACCEPTED decisions.** D-099, D-100 and D-101 are
`ACCEPTED 2026-11-19` in `context/DECISIONS.md`. This note records the *revision build*
that pins those changes — it introduces no methodology, no measurement, no capture, no
API call, no lab/SSH and no benchmark run. No frozen config, mapping, scorer, ground
truth, stock template or historical manifest was modified.

`d098` here is the **revision id** requested for the lineage `d097 → d098`; it is *not*
decision D-098 (public-document ingestion, still `PROPOSED`). The two are kept distinct:
the manifest's `decisions` list carries D-098 as PROPOSED and adds D-099/D-100/D-101 as
ACCEPTED.

---

## 1. Artifacts (paths + sha256)

| path | sha256 | role |
|---|---|---|
| `arm-u/benchmark-n63/freeze-manifest-n63-campaign-d098-2026-11-19.json` | `82cffdb55fb0489a3babe1bcb0b731fb6e8fb25b90be59eb89b8378557494504` | **official d098 revision** (`rev-d098-2026-11-19`) |
| `arm-u/benchmark-n63/freeze-manifest-n63-campaign-d098-candidate-2026-11-19.json` | `e25e45e3a4e1dbe58b75454d8775aa6fe8ac4d5fd8d6932813ab4450ddf6fb48` | candidate / **input milestone** (`rev-d098-candidate-2026-11-19`) |
| `arm-u/benchmark-n63/builders-saved/build_freeze_manifest_n63_campaign.6ea2cc3ba254.py` | `6ea2cc3ba25484af849b490ed976d01df0944c140de14bf380d563a66e256bbf` | byte-for-byte saved copy of the **new** stage-1 builder (= live bytes) |
| `arm-u/benchmark-n63/build_d098_candidate_with_build_provenance.py` | `fd8c6f9f6013d72feeea6514f1fae90d800d3bbbcc059b905bbe6c609c2185dc` | stage 1.5: candidate annotator |
| `arm-u/benchmark-n63/build_d098_release_with_build_provenance.py` | `09eddb48f6fed2ece9f454b62abdc5a47244a601e52f7e98d949e7c7912f5615` | stage 2: release annotator |
| `arm-u/benchmark-n63/verify_build_provenance_d098.py` | `2a12df7086a5ddbbbf80c8e94493542ec71e00c5eaf28660fc13d892f2c9f19a` | independent stdlib verifier (reader only; its hash is not embedded) |

Predecessor (unchanged, kept as a dated artifact):
`freeze-manifest-n63-campaign-d097-2026-11-18.json` = `407b6868dd17390c2ebd063a312926ec8ed102211dc40aec7f9bb1d279db7862`.
Every historical manifest `d093…d097` (incl. both d097 candidates) still hashes to the
value recorded before this round (checked this turn).

## 2. Why the builder pin moved (auditable d097 → d098 chain)

| | d097 | d098 |
|---|---|---|
| pinned builder sha256 | `de52a53f377e8edd156b9fe84a716330652954d5a5e4154e46c3dcbcd869e498` | `6ea2cc3ba25484af849b490ed976d01df0944c140de14bf380d563a66e256bbf` |
| saved copy | `builders-saved/…de52a53f377e.py` | `builders-saved/…6ea2cc3ba254.py` |
| why | — | **D-101 §3 changed the guard** `drafter["max_tokens"] != 8192` → `!= 32768` |

`diff de52a53f… 6ea2cc3b…` = **4 hunks, 32 changed lines**, all from D-100/D-101:
(1) the drafter `max_tokens` value now comes from
`runtime.template_research.DRAFTER_REQUEST_SETTINGS["max_tokens"]` instead of
`roles["verifier"]["max_tokens"]`; (2) two provenance keys added
(`max_tokens_inherited_from_verifier`, `max_tokens_changed_by`); (3) the drafter guard
8192 → 32768 (+ message); (4) the role-budget guard loop now also pins
`("nuclei", 32768)`, matching D-101 §2; plus the two comment/`request_settings_source`
strings. No other builder logic changed.

The builder is **outside `code.files`**, so it is pinned only by
`build_provenance.builder_sha256` + `saved_builder_sha256` (this is the d096 `980a7332…`
loss mode one level up). The saved copy is what stage 1 actually executes (compiled with
`__file__` = the canonical builder path, so every repo-relative root is unchanged).

## 3. Build protocol actually executed

```
stage 1   pinned builder bytes (6ea2cc3b…) from the saved copy
          python3 <saved bytes> --at 2026-11-12T00:00:00Z \
                                --frozen-at 2026-11-19T00:00:00Z \
                                --model deepseek-flash --drafter-model deepseek-flash \
                                --out <temp>
stage 1.5 build_d098_candidate_with_build_provenance.py   -> candidate e25e45e3…
          rewrites ONLY revision / previous_revision / frozen_at_note / decisions and adds
          the candidate build_provenance; any other diff vs stage 1 aborts (exit 6)
          [built while phase27/phase29 still named the d097 manifest]
--- repoint phase27 + phase29 at the d098 manifest (pin-drift fix) ---
stage 2   build_d098_release_with_build_provenance.py     -> official 82cffdb5…
          re-runs stage 1, requires code.files == candidate, exactly those 2 test pins
          moved, recomputes tests_tree_sha256, adds released_from + release provenance
```

`generated_at_utc` stays the builder-marker `2026-11-12T00:00:00Z` (D-094 §6); only the
`frozen_at` marker moves (`2026-11-18` → `2026-11-19`). All six effective model ids are
`deepseek-flash`.

## 4. What the official manifest pins vs d097

**Runtime code — `code.files`, 67 files, 5 moved** (all authorized by D-099/D-100/D-101):

| file | d097 | d098 |
|---|---|---|
| `cli.py` | `c3fb2d2d1148…` | `cd230681697a…` (comment only, D-101 §1d) |
| `runtime/coordinator.py` | `f05f62f1e107…` | `11d6999f3a31…` (D-099 fix 2 + D-101 §1) |
| `runtime/nuclei_runner.py` | `fedcd1bf5d9f…` | `f23205122ff1…` (D-099 fix 1) |
| `runtime/raw_manifest.py` | `1a3b533c87dc…` | `e449dfc53032…` (D-099 fix 1) |
| `runtime/template_research.py` | `012559cd78ea…` | `8340f2e35532…` (D-100 §2) |

**Tests — `code.tests_files`, 72 → 77 files**

* added 5: `test_phase41_drafter_timeout.py`, `test_phase42_nuclei_adapter_valueerror.py`,
  `test_phase43_planner_stop_decidability.py`, `test_phase44_budget_changes.py`,
  `test_phase45_runstatus_decisive.py`;
* changed by the build: `test_phase14_contract_v4_recon.py`, `test_phase3_smoke_deepseek.py`,
  `test_phase5_settings_attempts.py`;
* **repointed by the release** (candidate → d098):
  `test_phase27_d087_campaign_freeze.py` `2f6ffe72364f…` → `e924c4c3d041…`,
  `test_phase29_d087_label_free_cases.py` `e882e52191aa…` → `5b93e027311f…`;
* `tests_tree_sha256` `d3e52374ea7d…` (candidate) → `d75d4f5b79cf…` (d098).

**Model/role budget block (builder-owned, re-read from `config/agents.example.yaml` +
`runtime/template_research.py`)**: drafter `max_tokens` 8192 → 32768 (D-100 §2),
verifier `timeout_seconds` 30 → 120 (D-100 §1), nuclei `max_tokens` 2048 → 32768
(D-101 §2). `config/agents.example.yaml` is not in `code.files`; it is pinned through this
block and as an explicit `build_provenance` input (`73e46471c257…`).

Unchanged vs d097 (asserted by the stage-2 guards): cohort/ingress/state-restore, GT
`cases.json` + label-free cases, catalog, live contract, nuclei overlay, post pins,
baseline recipe, generation policy, measurement rows, the 25213 status, and every
`d093…d097` manifest.

## 5. `previous_revision` — d097 predecessor + provenance gap (verbatim policy)

`previous_revision` names the **official d097 revision** (`407b6868…`,
`rev-d097-2026-11-18`), with `predecessor_reason_kept_verbatim` = d097's own
`previous_revision.reason`, and:

* `code_pins_moved_vs_predecessor` — the 5 files above (old → new);
* `test_pins_added_vs_predecessor`, `test_pins_changed_vs_predecessor`,
  `test_pins_repointed_at_release`;
* `model_role_budget_moved_vs_predecessor` — the three budget moves with their decisions.

**Provenance gap (d096 `980a7332…` for `runtime/template_research.py`)** is carried
forward **verbatim** from d097: `subject`, `d096_pin_sha256`, `d096_pin_reproducible:
false`, `nearest_surviving_ancestor_sha256`, `lost_bytes_search`,
`functional_compatibility_evidence`, `code_pins_deviating_from_d096`, `statement` are
byte-identical. The **only** two fields that move are the two *live* pin fields
`this_revision_pins_sha256` (`012559cd…` → `8340f2e3…`, because D-100 changed
`template_research.py`) and `this_revision_pins_observation_goal_sha256` (unchanged
here) — both are re-derived from this revision's own `code.files` and are checked by both
the annotator (exit 6) and the verifier (C5). **No resolution of the 980a7332… gap is
claimed or fabricated.**

Residual wording nit (reported, not fixed — builder-owned text): the gap's
`this_revision_pin_relation` still reads "de199f76… (D-098 loader) + the TOCTOU fix =
the template_research.py hash pinned here". `template_research.py` has since moved again
under D-100 (§2, drafter `max_tokens`), so that sentence is now incomplete (not false
about the gap itself). The accurate pin is `code.files` /
`this_revision_pins_sha256`. Fixing the sentence means editing the builder = a new
builder pin, so it was left for a later revision.

`decisions` = the builder list + `D-099 (ACCEPTED 2026-11-19)`, `D-100 (ACCEPTED
2026-11-19)`, `D-101 (ACCEPTED 2026-11-19)`; D-098 stays PROPOSED.

## 6. Verification (real commands, real output)

### 6.1 New verifier on the official manifest

```
$ python3 experiments/fusion-v2/arm-u/benchmark-n63/verify_build_provenance_d098.py
PASS C1: … sha256 82cffdb5… carries build_provenance (75 inputs) + released_from
PASS C2: live builder … still hashes to 6ea2cc3b…
PASS C3: saved builder bytes hash to the pinned 6ea2cc3b…
PASS C4.1.5: stage-1.5 annotator …build_d098_candidate_with_build_provenance.py hashes to fd8c6f9f…
PASS C4.2: stage-2 annotator …build_d098_release_with_build_provenance.py hashes to 09eddb48…
PASS C5: released from …d098-candidate… (e25e45e3…); code.files identical (67 files); exactly 2 test pins moved (77 test files); d096 gap carried verbatim (2 live pin fields re-derived); diff is exactly the two test pins + tree + revision/frozen_at_note/released_from/build_provenance
PASS C6: 66 file inputs still hash to their recorded sha256; 9 tree inputs recorded
PASS C7.1 / C7.2: rebuild #1 / #2 byte-identical (82cffdb5…)
PASS C7: two independent temp rebuilds from the pinned release stage are byte-identical to the committed manifest
ALL CHECKS PASSED   (exit 0)
```

### 6.2 Two explicit rebuilds (manual, independent of the verifier)

```
$ build_d098_release_with_build_provenance.py --out /tmp/…/released.json   # ×2
82cffdb55fb0489a3babe1bcb0b731fb6e8fb25b90be59eb89b8378557494504  rebuild #1
82cffdb55fb0489a3babe1bcb0b731fb6e8fb25b90be59eb89b8378557494504  rebuild #2
82cffdb55fb0489a3babe1bcb0b731fb6e8fb25b90be59eb89b8378557494504  committed d098 manifest
```

### 6.3 The **d097** verifier (lineage-specific — expected not to pass on d098)

`verify_build_provenance.py` is the d097 **candidate2** verifier. Running it now:

* **C2 FAILS** — by design: it pins the *live* builder at `de52a53f…`, but D-101 changed
  the builder to `6ea2cc3b…` (that is exactly the drift that motivated this revision).
  With `--allow-builder-drift` it downgrades to a WARNING and C1/C3/C4/C5 pass.
* **C6 then FAILS** on `config/agents.example.yaml`: candidate2 recorded `ca3a3d65…`,
  the file is now `73e46471…` (D-100/D-101 budget edits). That is historical input drift
  of the d097 candidate2, not a defect of this revision — the d098 manifest pins the
  current bytes and C6 passes for it.
* C7 is skipped under `--allow-builder-drift`.

So: the correct verifier for this revision is `verify_build_provenance_d098.py`; the d097
verifier stays in the tree as the d097-lineage reader and its C2 is the fail-closed guard
that told us to record a new revision.

## 7. Tests

```
$ python3 -m pytest tests/test_phase27_d087_campaign_freeze.py \
                    tests/test_phase29_d087_label_free_cases.py -q
33 passed in 9.08s
```

The three previously failing manifest-invariant tests now pass against d098:
`test_phase27…::test_campaign_manifest_hashes_still_match_the_workspace`,
`test_phase29…::test_1d_every_pinned_code_file_still_exists_and_hashes_to_its_pin`,
`test_phase29…::test_2g_manifest_is_reproducible_from_its_builder` (now rebuilds the
pinned **release** stage, which internally re-runs stage 1).

`test_2g` cannot byte-reproduce the *candidate* from the released tree by construction: the
candidate was built while the two test pins still named d097, and after the repoint their
bytes are newer. Its identity is pinned by `released_from.sha256` (checked), and the
release itself is reproducible (C7 / §6.2). This is the same asymmetry the d097 release
had.

Full-suite totals: see §8.

## 8. Full suite (this turn)

`python3 -m pytest -q` from `experiments/fusion-v2/`:

```
943 passed in 643.80s (0:10:43)          # rc=0
```

Before this round the same suite was **940 passed / 3 failed** (the three known
manifest-invariant failures listed in §7, NOTE-d101 §3). Repointing phase27/phase29 at
d098 turns them into passes, and the two test files' own edits add no new failure:
**943 passed / 0 failed**.

### 6.4 Fail-closed probes (new verifier, real output)

```
$ # one byte flipped in a COPY of the saved builder (offset 500, XOR 1)
$ python3 …/verify_build_provenance_d098.py --saved-builder /tmp/…/tamper/b.py
FAIL C3: saved builder drift at /tmp/…/tamper/b.py: sha256 77b82183… != pinned 6ea2cc3b… Refusing to execute it.
$ # a later edit appended to a COPY of the live builder
$ python3 …/verify_build_provenance_d098.py --builder /tmp/…/tamper/live.py
FAIL C2: builder drift at experiments/fusion-v2/arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py: sha256 36287121… != pinned 6ea2cc3b…. This revision's provenance no longer describes the builder on disk — do NOT re-emit it under this provenance; record a new revision instead.
```

## 9. Scope guard / open items

* No commit. No API call. No lab/SSH. No benchmark or capture run. No network.
* Untouched: `config/evidence-contracts*.json`, `config/nuclei-template-catalog.json`,
  the mapping, the scorer, ground truth, stock templates, `context/`, `legacy/`, and every
  historical manifest (d093…d097 incl. both d097 candidates).
* Open for the researcher: (1) the residual gap sentence in §5 (builder-owned wording);
  (2) whether `decisions` should keep growing in the builder itself instead of being
  extended by the candidate annotator (currently the annotator appends exactly the three
  ACCEPTED entries and fails on anything else); (3) the d098 manifest supersedes d097 as
  *the* revision a run would use — repointing the campaign runner / lab handoff at it is a
  separate step, not done here.
