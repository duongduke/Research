# NOTE — CVE-2019-6340 preconditions: JSON:API probe promotion + link-field observability (2026-11-24)

**Scope.** OFFLINE only (no lab, no SSH, no DeepSeek/API, no nuclei, no benchmark, no commit).
Inputs: `context/CURRENT_STATE.md` §232, the frozen mapping `notes/collector-mapping-30cve.md`
(`5c9291c5…`), the D-106 trusted control pair (`arm-u/benchmark-n63/offline-review/controls-d106-6340/`),
the live contract v6 (`config/evidence-contracts-live.json`, `12f1746f…`).

**Parallel-session boundary.** This round does **not** touch `runtime/nuclei_runner.py` or the
`cli.py` provenance/runner-binding fix (owned by another session). No file under `runtime/` or
`cli.py` was modified except pinned docstrings in `runtime/observation_goal.py` /
`runtime/policy.py` (short mapping hash in prose only).

---

## 1. What actually blocked `path_jsonapi`

`CVE-2019-6340.reference.paths`:

```
path_rest     all_of: [p_rest_module_on,        p_link_field_fixture, p_auth_content_creation]
path_jsonapi  all_of: [p_jsonapi_route_on,      p_link_field_fixture, p_auth_content_creation]
```

| condition | `observable` before | probe / status before | real blocker |
|---|---|---|---|
| `p_jsonapi_route_on` | **true** (already) | `probe_jsonapi_route` = **pending** | G7 gate: a 200 + JSON:API body returned **Unknown** (round-2, `dnw`) because `validation.status != verified` |
| `p_link_field_fixture` | **false** | none | mapping note claimed "observable only with a permission/field list" — **falsified by measurement** (see §3) |
| `p_auth_content_creation` | **false** | `probe_login_form` = `needs_control` | no unauthenticated HTTP signal for an actor's role/permission (D-067); `probe_login_form` is explicitly ambiguous for role |
| `p_rest_module_on` (other path) | true | `probe_rest_route` = pending | no public doc for the Drupal 8.6 REST entity route → D-106 surface stays **dropped** |

So the two `observable: false` conditions on `path_jsonapi.all_of` were
**`p_link_field_fixture`** and **`p_auth_content_creation`** (the parent brief's "jsonapi route /
rest module" pair is the *other* axis: `p_jsonapi_route_on` was already `observable: true`; its
problem was `validation.status`). `p_core_version_lt_8610` is also `observable: false` but is
`kind: build` and lives outside the paths.

**Additional blocker found (not a precondition): `B` cannot be established.** The 6340 block has
**no** `p_version_observed` condition and **no** version probe; `p_product_drupal8` maps to no
probe. `rules/conclusion.py::b_from_version_claim` requires an accepted identity claim **with a
version**, so `B = Unknown` on every Arm-U case. Consequence: even with `P_i = True`, the verdict
stays `Unknown` (only an `impact_confirmed` claim could decide it without `B`, and that needs the
authenticated exploit path).

## 2. What was implemented

### 2.1 Mapping amendment (protocol D-105)

`notes/collector-mapping-30cve.md`

* `5c9291c5bd282c1cd89420306a1ddc2917e05c7680a33be935d603d7cd15b2e2` (archive, byte-identical:
  `notes/archive/collector-mapping-30cve-D107-5c9291c5-superseded-2026-11-24.md`)
* **→ `5c61109439e7b8cd3722b84c95966591ac170a47f61c9904a62eaa3567152c90`** (2 726 lines, 32 YAML blocks, all parse)

Changes (structured diff, 3 leaves + 1 new probe block):

1. `CVE-2019-6340.probe_jsonapi_route.validation` — `status: pending → verified`,
   `control_state_ids` → the D-106 dev-clone states (`d106_drupal869_jsonapi_on` /
   `d106_drupal869_jsonapi_off`), `artifact_refs` → the two control capture directories + the
   control-capture document, new `note`. `request`, `interpret`, `maps_to` are **byte-identical**.
2. `CVE-2019-6340.reference.conditions.p_link_field_fixture` — `observable: false → true` + a note
   citing the measured JSON:API field shape (the old "needs a permission/field list" note was wrong).
3. **New probe** `probe_link_field_attribute` — `GET /jsonapi/node/article` with
   `Accept: application/vnd.api+json`, read-only, unauth, 1 request, no body, no state change;
   `validation.status: pending` (one control state only; no field-absent control).
4. `p_auth_content_creation` — **untouched** (still `observable: false`, note unchanged).
   `path_rest` / `path_jsonapi` / `method.contract` — untouched.
5. Section A (probe/observable counts) **recounted from the file**: `verified 31 → 32`,
   `pending 26 → 26` (−1 promoted, +1 new probe), `needs_control 4`, probes `61 → 62`,
   `observable: false` conditions `69 → 68`. The table had been stale since D-042; every row was
   recomputed mechanically.

Pins updated: `experiments/fusion-v2/adapters/knowledge.py`,
`experiments/methods/{harness,build_inputs}.py`,
`arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py`, tests
phase9/13/14/15/16/17/18/19/20/27/28/39/47/48/50, plus short-hash prose in
`adapters/{live,post_pins}.py`, `runtime/{observation_goal,policy}.py`.

### 2.2 Live contract v7 (`config/evidence-contracts-live.json`)

`12f1746fa843c9bb9aded45a546046614ef1677b72597153c0b655f8cbf1f94c` (v6, kept byte-identical as
`config/evidence-contracts-live-v6.json`)
**→ `82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd`** (v7, 15 checks).

Why: the frozen mapping's `interpret` is prose. Without an **executable** contract, the verifier
does not evaluate `ambiguity_when` for a check that has no live-contract entry, so after the
promotion a model-proposed `False` from a 404 would have been accepted as decisive. v7 adds one
one-sided check:

```
probe_jsonapi_route:
  assertion: p_jsonapi_route_on
  true_when:  (?s)HTTP/1\.[01]\s+200\b(?=.*?"jsonapi"\s*:\s*\{)(?=.*?"data"\s*:\s*\[)
  false_when: null                         # one-sided on purpose (G3)
  ambiguity_when: (?s)HTTP/1\.[01]\s+(?:403|404|406)\b
  body_required: true
```

Verified offline against the two committed captures: positive → `true_when` only; negative
(404 Drupal page, which does contain `data-drupal-*` attributes) → `ambiguity_when` only. `v7` is
otherwise byte-identical to v6.

## 3. Evidence used (all committed, no new capture)

`arm-u/benchmark-n63/offline-review/controls-d106-6340/`
(clone `d106-drupal869-dev`, loopback `127.0.0.1:19120`, module toggled + reverted, `n=1`/state):

| state | status | body sha256 | what the body shows |
|---|---|---|---|
| JSON:API on | 200 | `3f6289f3…` (4 832 B) | JSON:API document `data`+`jsonapi`+`links`, 2 `node--article` resources; nid=2 has `field_link = {"uri": "http://example.com/benign", "title": null, "options": []}` |
| JSON:API off | 404 | `9a3b6e0c…` (8 236 B) | ordinary Drupal "Page not found" HTML, no JSON, no `field_link` |

The control document itself records pair 1 as **"COLLECTED — DISCRIMINATING ✅"**.

## 4. Honest limitations of this amendment

1. **The JSON:API promotion is one-sided.** The frozen `interpret` lists a bare 404 under
   `ambiguity_when` (G3) and this amendment did **not** rewrite `false_when`. So the probe can
   decide **True** (200 + JSON:API envelope) and never `False`; `gc9` (both modules off) and
   `9j6` (fixed) cannot become branch-a negatives from this probe.
2. **`probe_link_field_attribute` is `pending`.** One captured state (field present) and no
   "field absent / same-name non-link field" control. Until a lab control exists, a True claim is
   held at Unknown by G7 — the condition is *observable*, not *decided*.
3. **`p_auth_content_creation` remains unobservable.** No fabricated probe. Options for the
   researcher: (a) accept the Arm-U ceiling; (b) treat the actor capability as an explicit
   scenario assumption (methodology change); (c) re-open authenticated observation (revises D-067);
   (d) decide this case on Arm S server facts (already collected as `value` in
   `experiments/arm-s/arm-s-collect-1-2026-10-29/derived/CVE-2019-6340__*.p_auth_content_creation.json`).
4. **`B` still blocks the verdict** (no `p_version_observed`, no version probe; `X-Generator`
   exposes "Drupal 8" only). Even with both P_i preconditions resolved, 6340 stays `Unknown` at
   Arm U unless a version/identity observation or an `impact_confirmed` claim is added.
5. **D-106 generation for 6340 is now superseded by design.** `_generation_trigger` clause (c)
   ("no *deciding* check") now sees `probe_jsonapi_route` as verified, so the approved-generation
   branch no longer fires for the JSON:API condition. The verification path is the frozen mapping
   probe again; the D-106 mechanism is unchanged for CVEs without a verified check. Phase 47
   expectations were updated to state this explicitly (no guarantee weakened).
6. **REST vector unchanged.** `p_rest_module_on` stays `observable: true` but has no citable
   public doc for the Drupal 8.6 entity route in the stored packet (`data/public-snapshot/CVE-2019-6340/`
   holds jsonapi 8.x-1.24 sources only) and no control pair. No public doc is available offline;
   the surface stays dropped. Options: pin a Drupal core 8.6 REST-module source (e.g.
   `core/modules/rest/src/Plugin/rest/resource/EntityResource.php` + the route derivation) into the
   packet like D-106 did for jsonapi, or grant a recorded development-capture allowance — a new
   decision either way.
7. **Not regenerated / not rebuilt:** `experiments/methods/data/*` (no VERIFIED_EXTRACTORS entry
   for either 6340 probe, so values are unchanged; only `unobserved[]` text would move),
   `config/benchmark-eligibility.json`, `readiness/readiness.json` (now predates the amendment:
   its `path_observable`/`verdict_capability` axes were derived from the old flags), and any
   freeze manifest (d099 still describes pre-amendment code/mapping/contract).

## 5. Runtime behaviour measured offline (tests, no socket)

Driven through `claims.accept(...)` with the **real** knowledge view, the **real** case request and
the **live** contract v7 (a fake artifact verifier: no file/socket I/O):

| check | excerpt | claim | result |
|---|---|---|---|
| `probe_jsonapi_route` | positive capture (200 + JSON:API) | True | **accepted / True**, `g7 = verified` |
| `probe_jsonapi_route` | negative capture (404 HTML) | False | partial / **Unknown** (one-sided) |
| `probe_jsonapi_route` | negative capture | True | partial / **Unknown** |
| `probe_link_field_attribute` | positive capture | True | **pending / Unknown** (status still `pending`) |

## 6. Tests

New `tests/test_phase52_6340_preconditions.py` (**23 tests**): archive byte-identity + all live
pins; diff confined to one CVE / 3 leaves / 1 appended probe; the two other 6340 probes
byte-identical (parsed **and** literal); promotion = validation-only; new probe request equals the
captured effective request; paths/contract unchanged; `p_auth_content_creation` untouched; count
deltas; the Section-A statistics table recomputed against the file; both cited capture directories
verify against their own `SHA256SUMS`; status/body-hash facts; field-signal extraction from the
real body; interpret semantics (`null` = ambiguity); live contract v7 pin + one-sided enforcement
against both captures; the four G7 cases above; and the baseline recipe records the new probe as
`not_run: probe_not_verified:pending`.

**Full suite (this round, 16 m 31 s): `1095 passed / 3 failed` (1 098 collected).** The 3 failures
are the known freeze-manifest pin-drift family — `test_phase27_d087::test_campaign_manifest_hashes…`,
`test_phase29_d087::test_1d_…code pins`, `test_phase29_d087::test_2g_…builder reproducible` — the
d099 manifest still pins the pre-amendment mapping / live contract / builder bytes. No functional
failure. (A parallel session added `test_phase53_round2_dispatch_and_state_report.py`, 7 tests,
which pass against this tree; they are part of the 1 098.)

## 8. Expected delta for the next targeted run (prediction, not measured)

On `dnw` (`rest_off_jsonapi_on_869`) the frozen `probe_jsonapi_route` already returns 200 with a
JSON:API document, so its claim should move **Unknown → True** (`p_jsonapi_route_on`). On `7fq`,
`gc9`, `9j6` the same probe answers 404 → still Unknown (one-sided). **No verdict change is
predicted**: `path_jsonapi` still needs `p_link_field_fixture` (new probe `pending` → G7 blocks)
and `p_auth_content_creation` (unobservable), and `B` is still Unknown.


## 7. Awaiting the researcher (no self-service here)

1. A decision entry for this amendment (the mapping preamble says "engineer execution; decision
   entry pending researcher sign-off"). It also needs the researcher's acceptance of the
   **one-sided** promotion.
2. A decision for `p_auth_content_creation` (§4.3), and for `B` (§4.4).
3. A decision for the REST vector's public doc (§4.6).
4. Whether/when to collect the field-absent control that would promote
   `probe_link_field_attribute`.
