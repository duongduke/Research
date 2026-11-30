# NOTE — d102 revision: auth-merge fix + 6340 G7 promotion (2026-11-26)

**Status: offline, execution of already-ACCEPTED decisions / the D-104–D-105 promotion
protocol.** No lab, no API, no nuclei binary, no benchmark, no commit. Three things
happened in this round:

1. **review + regression test of the P4 auth-merge fix** — the lab's fix is correct but
   was **incomplete**: a third merge dropped the layer; fixed here;
2. **6340 `pending → verified`** on the P4 control pair (D-104/D-105 protocol);
3. **re-freeze d102** on top of d101.

---

# 1. Auth-layer merge: review of the P4 fix

## 1.1 What the lab fixed (correct)

`adapters/nuclei.py cc5de647…` + `adapters/demo.py 8f4fd408…`:

* `NucleiContracts.__init__` accepts/keeps `auth` + `auth_meta` (deep copies);
* `with_nuclei_contracts` and `with_demo_contracts` pass
  `auth=copy.deepcopy(base.auth)` / `auth_meta=…` into the rebuilt object.

That is the right shape: the layer is read **by attribute** (`LiveAdapter`:
`getattr(contracts, "auth", None)`), so a rebuilt object must carry it; a plain-dict
base is covered by `getattr(...) or {}` in the same two functions. Both functions also
return the base **object itself** when the flag is off, so the no-tools path was never
affected.

## 1.2 The fix was NOT complete — a third merge still dropped the layer

`runtime/template_draft.with_draft_contracts` (used by `runtime/coordinator.py` on the
**D-106 generated path** and by `cli.py`) rebuilt the contracts object via
`type(base)(…)` **without** `auth`/`auth_meta`, and its plain-dict fallback branch did
not set them either. Consequence: in `v2-on` with generation on, as soon as one
model-authored draft was merged, every **later** check of that assessment lost the auth
layer and any auth probe would run unauthenticated — the same fail-open, one merge
later.

**Fix (this round):** `runtime/template_draft.py` now carries
`auth`/`auth_meta` through both branches. Reviewed against every other rebuild site:

| rebuild site | carries auth? |
|---|---|
| `with_nuclei_contracts` | **yes** (P4 fix, re-pinned in d102) |
| `with_demo_contracts` | **yes** (P4 fix, re-pinned in d102) |
| `with_draft_contracts` | **yes** (fixed here, new in d102) |
| `nuclei_contracts()` / `demo_contracts()` factories | n/a — they build the *overlay* (no base); the overlay is only ever passed as `overlay=` to the merges above |
| `LiveContracts(...)` construction | only in `load_live_contracts` (the owner of the layer) |
| `NucleiReplayAdapter` / `WpscanRoutingAdapter` | wrap, never rebuild |
| plain-dict contract passed to `LiveAdapter` | reads `contracts.get("auth")` — unaffected by merges |

So after this round there is **no remaining code path that rebuilds an
attribute-carrying contracts object without the layer**. The residual risk is
configuration, not code: a scanner that simply lacks the (pinned) layer file —
mitigated by the d102 manifest pin + the P5b gate, and by the runtime's
`layer_missing` refusal **when a probe declares auth**.

## 1.3 Regression test (`tests/test_phase58_gd4_auth_merge.py`, 4 tests)

* `test_the_three_contract_merges_keep_the_auth_layer` — the real 3 bindings survive
  nuclei → demo → draft, and `cli._assess_contracts(services, tools_on=True)` keeps them;
* `test_tools_off_returns_the_base_object_untouched` — identity, layer intact;
* `test_the_auth_probe_authenticates_after_the_tools_on_merges` — end-to-end
  (`FakeTransport`): after the three merges the request carries `Cookie` **and**
  `X-WP-Nonce`, the record carries `auth:{role,kind,ref_name}` only, no value leaks;
* `test_a_declaration_without_a_loaded_layer_fails_closed` — a probe that declares auth
  with no layer is refused (`auth_not_admitted: layer_missing`), 0 requests.

**Mutation checks** (temporary edit → run → revert; each one restored byte-exactly):

| mutation | result |
|---|---|
| remove `auth=`/`auth_meta=` from `with_nuclei_contracts` | **2 failed** |
| remove them from `with_demo_contracts` | **2 failed** |
| remove them from `with_draft_contracts` | **2 failed** |
| reverted | 4 passed |

---

# 2. CVE-2019-6340 `pending → verified` (D-104/D-105 protocol)

`config/evidence-contracts-nuclei.json` → **`4ac3838bc5422347f26aa503151b3202808cf1a718d9ef573cc0a245357df0a8`**
(was `6774cfb5…`; version stays `fusion-v2/evidence-contracts-nuclei-3`, the same
practice as D-094/D-103/D-104 within v2).

Only `probe_additions.CVE-2019-6340.nuclei_2019_6340` changed:

* `validation_status`: `pending` → **`verified`**;
* `validation_note`: the measured control pair + the P4 caveats (below);
* `artifact_refs` (new): the four decisive P4 exchanges under
  `arm-u/benchmark-n63/targeted-gd4-p4-2026-11-25/raw/{7fq,9j6,gc9,dnw}/nuclei-6340-exchange.txt`.

**Control (n=1/case, loopback, one POST per case):**

| case | state | HTTP | `uid=` | template |
|---|---|---|---|---|
| `7fq` | 8.6.9 REST-on | **500** | `uid=33(www-data) gid=33(www-data) groups=33(www-data)` | **match** |
| `9j6` | 8.6.10 fixed REST-on | 500 generic | no | no-match |
| `gc9` | 8.6.9 both-off | 406 | no | no-match |
| `dnw` | 8.6.9 REST-off / JSON:API-on | 406 (`No route found for the specified format hal_json`) | no | no-match |

**Caveats carried verbatim in the note:** the first 6340 round answered **403** with
the `uid=` line still in the body because the Drupal `flood` table held
`basic_auth.failed_login_ip/user` rows; the throttle was cleared and the *same*
request then authenticated (500 + uid=) — a 403 was never read as evidence. `7fq`'s
pre-clear flood rows were **not snapshotted** before clearing (P4 deviation §5);
dnw/gc9/9j6 were snapshotted and restored. `gc9` was repaired to the canonical
both-off state before measuring.

**Unchanged:** the matcher (`uid=`/`gid=`/`groups=` AND 500), `true_when`,
`assertion: impact_confirmed`, the request, every other check/CVE, and the derived
template `520cca13…`. The check object carries no `validation_status` of its own (G7 is
read from the probe addition), so there was nothing else to flip.

---

# 3. d102 re-freeze

`d102` = `d101` (`f2b408e7…`) + the three merge fixes + the 6340 promotion.

## 3.1 Builder

`arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py`:

* `NUCLEI_OVERLAY_SHA256` `6774cfb5…` → **`4ac3838b…`** (+ the amendment note);
* mapping/auth-layer/catalog/derived pins are unchanged (computed from disk, same bytes).

**New builder sha256:** `4bdb2b762328ffc7c4246afa7213163eb8db638fbe2f70392b9db5ba25978aca`
(was `074c735b…`). Saved byte-for-byte:
`builders-saved/build_freeze_manifest_n63_campaign.4bdb2b762328.py`.

## 3.2 Artifacts

| path | sha256 | role |
|---|---|---|
| `freeze-manifest-n63-campaign-d102-2026-11-26.json` | **`98718b44531c3f191fe7153d9bb9aa8a5be699261465c608e933e59c1fdfa02d`** | official d102 (`rev-d102-2026-11-26`) |
| `…-d102-candidate-2026-11-26.json` | `70e1830dc041eaf59cf02f657203b10346f4f303859bbfd010b57791e12d3f15` | candidate (`rev-d102-candidate-2026-11-26`) |
| `build_d102_candidate_with_build_provenance.py` | `2a4cdac71bad54b71780be4b048d819261cb18d4e1cf68cd07bb154b86ca6cfb` | stage 1.5 |
| `build_d102_release_with_build_provenance.py` | `ff4f3ce1eeab1ef2763f970b85054806dba3c0643bb3d8728712a46dcb25fd3c` | stage 2 |
| `verify_build_provenance_d102.py` | `3bcf942018b00f7fa5ca6848b5ed537d090e46a429fffed3f9b94cc8f10d4b1d` | verifier (reader only) |

`previous_revision` = d101 `f2b408e7…` (`rev-d101-2026-11-25`). d100 `1d9e3484…`,
d101 candidate `8e302050…`, d102 candidate `70e1830d…`; every older manifest still
hashes to its recorded value.

## 3.3 Manifest diff d101 → d102 (scope proof)

Changed roots: `code`, `contracts`, `nuclei_scope_d091`, `previous_revision`,
`released_from`, `build_provenance`, `revision`, `frozen_at`, `frozen_at_note`.

| change | value |
|---|---|
| 3 moved code pins | `adapters/demo.py` (b8d754ad→**8f4fd408**), `adapters/nuclei.py` (a84f46b2→**cc5de647**), `runtime/template_draft.py` (e099c953→**415e5ac1**) |
| 1 added test | `test_phase58_gd4_auth_merge.py` (90 test files) |
| 11 amended tests | phase15/16/17/18/19/20 (overlay anchor), phase27 + phase29 (repoint), phase32/47/54 (promotion assertions) |
| overlay | `6774cfb5…` → **`4ac3838b…`** |
| G7 map | `nuclei_scope_d091.g7_validation_status.nuclei_2019_6340`: `pending` → `verified` |

**Identical to d101:** mapping `c56fb643…`, auth layer `94f134ed…` (3 bindings),
derived 6340 `520cca13…`, catalog `9be2a8cd…`, live contract v7 `82f7f7e7…`, cohort,
GT `cases.json`, label-free cases, measurement rows, phase-2 scorer, model/request/
retry budget, prompts/skills, post pins, excerpt budgets, snapshot, validation controls.
No new decision: the merge fix restores the behaviour D-111 already specified, and the
promotion executes the D-104/D-105 protocol.

## 3.4 Verification

```
$ python3 arm-u/benchmark-n63/verify_build_provenance_d102.py
PASS C1: … sha256 98718b44… carries build_provenance (112 inputs) + released_from
PASS C2: live builder … still hashes to 4bdb2b76…
PASS C3: saved builder bytes hash to the pinned 4bdb2b76…
PASS C4.1.5: stage-1.5 annotator … hashes to 2a4cdac7…
PASS C4.2: stage-2 annotator … hashes to ff4f3ce1…
PASS C5: released from …d102-candidate… (70e1830d…); code.files identical (71 files);
         exactly 2 test pins moved (90 test files); d096 gap carried verbatim;
         diff is exactly the two test pins + tree + revision/frozen_at_note/
         released_from/build_provenance
PASS C6: 103 file inputs still hash to their recorded sha256; 9 tree inputs recorded
PASS C7.1 / C7.2: rebuild #1 / #2 byte-identical (98718b44…)
PASS C7: two independent temp rebuilds from the pinned release stage are byte-identical
ALL CHECKS PASSED   (exit 0)
```

## 3.5 Full suite

```
python3 -m pytest -q tests        # experiments/fusion-v2/, final tree
1180 passed in 523.56s (0:08:43)  # rc=0, 0 failed
```

(1176 at d101 + the 4 new `test_phase58` tests.)

---

# 4. Open / next

* **P5b**: the scanner staging gate must verify the d102 pins, including the auth layer
  and `nuclei_overlay 4ac3838b…`; a missing layer must fail closed.
* **P4 evidence still pending for other cases**: 7602 needs the mapping decision
  (version→B) and a bigger excerpt; 8942 stays Unknown by design (D-112); 6340's `dnw`
  (JSON:API vector) has no artifact. Those are separate decisions, not this re-freeze.
* **No commit**, no benchmark; the unauth N=63 anchor (`.3793`) is untouched.
