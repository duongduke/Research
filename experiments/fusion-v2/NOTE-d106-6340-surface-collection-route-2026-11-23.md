# NOTE — CVE-2019-6340 D-106 observation surface: entry point → collection route (2026-11-23)

> Engineer record. **Offline only**: no lab, no API, no nuclei binary, no benchmark,
> **no commit**, **no mapping edit** (the frozen `interpret` of `probe_jsonapi_route`
> is untouched), no snapshot/manifest build, no control registration.
>
> Input: the D-106 lab controls
> (`arm-u/benchmark-n63/offline-review/controls-d106-6340/CONTROL-CAPTURES-2026-11-23.md`,
> flags F1/F2/F5) and the pinned public docs already in the packet
> (`data/public-snapshot/CVE-2019-6340/{public-docs.json,src/Routing/Routes.php,src/Controller/EntryPoint.php}`).

## 1. Defect (lab-measured, not inferred)

The D-106 surface `drupal8_jsonapi_entry_point` declared `GET /jsonapi` as the
`p_jsonapi_route_on` observation, with the response signal "HTTP 200 JSON:API document
with a `data` array and a `links` object".  Measured on the non-scored 8.6.9 +
contrib `jsonapi` 8.x-1.24 clone:

* unauth `GET /jsonapi` (any `Accept`, incl. none) → **406**
  `{"errors":[{"title":"Not Acceptable","status":406,"detail":"Not acceptable format: api_json"}]}`;
* 200 + `data`/`links` only **with** credentials (supplementary capture);
* `GET /jsonapi/node/article` (the frozen mapping's `probe_jsonapi_route` request,
  `Accept: application/vnd.api+json`) → **200** + JSON `data`/`jsonapi`/`links` when the
  module is enabled, **404** Drupal page when it is disabled.

Cause: `Routes::getEntryPointRoute` builds `Route("/{$path_prefix}")` (no trailing
segment); jsonapi's `FormatSetter` only sets the `api_json` request format for a
flagged route or for `{base_path}/` + the JSON:API media type, so the entry point's
format requirement fails unauthenticated.

Consequence: the D-106 generated draft was `GET /jsonapi` with
`status == 200 && regex(body, '"data"\s*:\s*\[\]') && regex(body, '"links"\s*:\s*\{')`
(measured `gc9` report) — a request that cannot return the declared positive.

## 2. Change

`config/observation-surfaces/CVE-2019-6340.json` (surface `p_jsonapi_route_on`):

| field | before | now |
|---|---|---|
| `surface_id` | `drupal8_jsonapi_entry_point` | `drupal8_jsonapi_collection_route` |
| `method` / `access_model` / `request_class` | `GET` / `unauth` / `read_only` | unchanged |
| `path` | `/jsonapi` | **`/jsonapi/node/article`** |
| `accept` (declarative) | — | **`application/vnd.api+json`** |
| `response_signal` evidence | `EntryPoint.php` `CacheableJsonResponse(['data'=>[], 'links'=>$urls])` | **`Routes.php` `$collection_route->addDefaults(['serialization_class' => JsonApiDocumentTopLevel::class]);`** |

Exact `response_signal` now declared:

> HTTP 200 with a JSON:API document for the node--article collection: a top-level
> 'data' array of resource objects plus a 'links' object; 404 with an ordinary Drupal
> HTML page (no JSON) when the JSON:API routes are not enabled.  The documented
> request is a GET of this collection route with the content-negotiation header
> 'Accept: application/vnd.api+json' (a media type, not a credential).

Evidence kept/cited (all verbatim substrings of the pinned docs; the loader verified
them):

* `endpoint` — `Routes.php`: `` // Collection route like `/jsonapi/node/article`. ``
* `endpoint` — `Routes.php`: `$collection_route = new Route('/' . $resource_type->getPath());`
* `response_signal` — `Routes.php`: `$collection_route->addDefaults(['serialization_class' => JsonApiDocumentTopLevel::class]);`
* `check_scope` — `advisory.html`: `the site has another web services module enabled`

The entry-point route registration (`$routes->add('jsonapi.resource_list', …)`) and the
entry-point controller quote are **no longer cited**.  `p_rest_module_on` is unchanged
and still declared-but-dropped (`GET /node/1`, no stored public doc for the 8.6 entity
route).

Also updated: `config/observation-surfaces/README.md` (the amendment paragraph now
describes the collection route and the 406 entry point).

## 3. Offline verification (workspace code, current tree)

```
collect_sources("CVE-2019-6340")
  sufficient = True   has_cve_description = True   has_supported_observation = True
  reasons = []        public_docs = 3 docs / 0 drops
  kept      = [("drupal8_jsonapi_collection_route", "p_jsonapi_route_on", "/jsonapi/node/article")]
  dropped   = [("drupal8_rest_module_state", "evidence does not document ['endpoint','response_signal']…")]
select_observation_goal(..., required_channel="p_jsonapi_route_on")
  goal_kind = condition   channel = p_jsonapi_route_on   surfaces = ["drupal8_jsonapi_collection_route"]
select_observation_goal(..., required_channel="p_rest_module_on")
  surfaces = []  + "no verified observation surface …" (fail-closed, unchanged)
```

The drafter payload built from this packet now carries
`observation_goal.surfaces[0].path == "/jsonapi/node/article"` (no `/jsonapi` request
path anywhere in the prompt).

**Hashes**

| item | sha256 |
|---|---|
| surface file (before) | `acad84a748e08f3f3490adda69256c14f960921ef93d9cbce6cf50b7cd62aeca` |
| **surface file (now)** | **`5756f1373792c22ec9ad6914261f8ac04b356aee2a0b12b3302629aaa83bb2b0`** |
| **kept surface record (now)** | **`9311a9c817d28aef17a9a4d16ad939eed25a2e0ca79347cfde9d8ebd9815ae70`** |
| pinned `Routes.php` (evidence) | `0d018b9a5cc9b9935d6e51954ea6c6bb0a060d215f572d4569e720a55faed8f1` |
| pinned `advisory.html` (check scope) | `303017746fac3bb42ce193a158f0531c5801a7b0e486c5eb8da14eed3e9d883b` |

## 4. Tests updated

* `tests/test_phase47_g7_promotion_trigger.py`
  `test_the_real_6340_packet_is_now_sufficient_and_the_jsonapi_surface_is_kept`:
  asserts the declared path `/jsonapi/node/article` (and explicitly `!= "/jsonapi"`),
  the declared `accept`, the `data`/`links`/`404` signal, the collection-route
  endpoint quote, the `Routes.php` response quote, the kept surface id, that the
  surface is **not** dropped (no reason names it), and the trigger surfaces it.
* `tests/test_phase48_mapping_amendment.py`
  `test_the_surface_quotes_are_verbatim_substrings_of_the_pinned_docs`: asserts the
  kept path, the collection-route endpoint quotes, that the entry-point registration
  is not cited, and that the response quote is `Routes.php` /
  `JsonApiDocumentTopLevel::class` (not `EntryPoint.php` / `'links' => $urls`), with
  the pinned artifact hashes; plus the not-dropped assertion.
* `tests/test_phase49_funnel_and_excerpt_fixes.py`: the synthetic `draft_research`
  record's surface id follows the rename (it mirrors the real trace shape).

These three modules: **51 passed** at the pre-D-107 tree (before the concurrent
amendment landed).  After the concurrent D-107 mapping/live-contract amendment,
**33 passed / 2 failed** in phase47+48, and both failures are D-107 mapping-count
tests (`test_the_structured_diff_is_confined_to_the_two_validation_blocks`,
`test_the_whole_cohort_keeps_its_status_counts`) that the D-107 round must update —
they are not caused by this surface change (they passed before it).

## 5. Deliberately NOT done

* The frozen mapping `notes/collector-mapping-30cve.md` (its
  `probe_jsonapi_route.interpret`, in particular) — untouched.
* `READ_ONLY_CONDITION_ALLOWANCE` — untouched; it still admits both `/jsonapi` and
  `/jsonapi/node/article` for `p_jsonapi_route_on`.
* `config/validation-controls/` — not written; the lab control pair is not registered.
* No snapshot/manifest build, no benchmark, no commit.

## 6. Open items for the researcher (facts, not decisions)

1. **`response_signal` text vs verbatim quote.**  The loader
   (`runtime.observation_goal.load_observation_surfaces`) checks only the `evidence`
   quotes for verbatim membership; the `response_signal` field is free text.  No pinned
   artifact contains a verbatim description of the *collection* route's response — the
   only verbatim `data`/`links` fragment in the packet is the entry-point controller
   (which the task excludes).  The surface is therefore grounded by the collection
   route's own `serialization_class => JsonApiDocumentTopLevel::class` quote, and the
   `response_signal` stays descriptive (a bare PHP fragment as the signal risks the
   drafter matching the class name instead of the JSON body).
2. **`Accept` is not carried by the loader.**  The kept surface record exposes only
   `surface_id/goal_kinds/method/path/response_signal/access_model/request_class/
   evidence/condition_id`; an `accept`/`headers` field is dropped.  The header is
   therefore conveyed only in the `response_signal` text.  If the lab control pair is
   registered and the request-equality rule
   (`runtime/template_draft._request_matches_effective`) must match
   `["Accept: application/vnd.api+json"]`, the generated draft must declare exactly
   that header — a loader/schema change (carry `accept` into the kept record) is the
   clean fix; it was **not** made here.
3. **F5 — G7 vs D-106 are different paths.**  The frozen `probe_jsonapi_route`
   `interpret` still classifies `HTTP 404` as `ambiguity_when`, so on the G7 path the
   "off" state stays `Unknown` (the `gc9` both-off case would not become Not
   Applicable).  The lab pair proves the *probe* discriminates; turning the 404 into a
   `False` needs an `interpret` amendment (and the D-105-style promotion), which is a
   separate decision.  This D-106 generation path is unaffected: the generated probe
   carries its own ± matcher derived from the surface signal.
4. **Entry point still admitted.**  `READ_ONLY_CONDITION_ALLOWANCE["CVE-2019-6340"]
   ["p_jsonapi_route_on"]["paths"]` still includes `/jsonapi`.  A generated draft that
   chose it would be admitted and would observe 406; consider removing it (or
   annotating it as the rejected 406 shape) in a follow-up policy revision.
5. **Stale note in the snapshot artifact.**
   `data/public-snapshot/CVE-2019-6340/public-docs.json` still says
   "PROPOSAL ONLY — not applied", although the three docs are applied and load.  It is
   a frozen snapshot artifact (unlisted in the manifest); editing it is a separate
   recorded action.
6. **Re-pin.**  The surface file and the campaign freeze manifest
   (`arm-u/benchmark-n63/freeze-manifest-n63-campaign-d099-2026-11-22.json`) must be
   re-pinned at the next freeze (`5756f137…`).

## 7. Full-suite note (two runs; the tree was being amended concurrently)

Run 1 (`python3 -m pytest tests/ -q`, 523 s) started while **another session was
concurrently executing the D-107 mapping amendment** (mapping `611bfb87…` →
`f1524b37…`, live contracts v5 → v6, `adapters/knowledge.py` re-pin, archive created
at 18:55): **69 failed / 940 passed**, all from the mid-run tree change (live-contract
v6 vs v5 anchors, mapping-hash mismatches, D-107 count tests) — not from this surface
change.

Run 2, after that round settled (2026-11-23, 706 s): **1003 passed / 7 failed**.

* **3 expected pin-drift** (the d099 manifest describes the pre-amendment code):
  `test_phase27::test_campaign_manifest_hashes_still_match_the_workspace`,
  `test_phase29::test_1d_every_pinned_code_file_still_exists_and_hashes_to_its_pin`,
  `test_phase29::test_2g_manifest_is_reproducible_from_its_builder`.
* **4 from the concurrent D-107 round** (live-contract v6 / new mapping probe), not
  from this change:
  `test_phase14_redirect_evidence::test_contract_marks_the_secret_login_probe_as_evidence`
  (v6), `test_phase27_d088_baseline_recollect::test_recipe_covers_every_probe_exactly_once`
  (`assert 73 == 71`, the recipe predates the added probes),
  `test_phase7_live_contract::test_live_contracts_document_is_valid_and_separate_from_replay`
  (v6 vs v5), `test_phase9_contract_v2::test_contract_v2_has_a_new_hash_and_is_recorded_in_the_manifest`
  (v6 vs v5).

No failure is in the three modules touched here (phase47/48/49 all pass).

