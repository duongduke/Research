# D-106 follow-up — carry the per-surface `accept` header through the loader

Date: 2026-11-23 · Offline only (no API, no lab, no benchmark, no commit).

## Problem

The 6340 surface packet declares `accept: application/vnd.api+json` on
`drupal8_jsonapi_collection_route`, but
`runtime.observation_goal.load_observation_surfaces` copied only
`surface_id/goal_kinds/method/path/response_signal/access_model/request_class/
evidence/evidence_roles[/condition_id]` into the kept record. The header was lost,
so the D-106 drafter payload (`observation_goal.surfaces[]`) described
`GET /jsonapi/node/article` without the media type the lab measured as required:
the same route answers **406** (`FormatSetter`, no `api_json` format) without it,
and 200 with it (control pair `arm-u/benchmark-n63/offline-review/
controls-d106-6340/control-pair/`).

## Change (minimal, per-surface, no global default)

`runtime/observation_goal.py::load_observation_surfaces`:

* reads `accept = str(entry.get("accept") or "").strip()`;
* rejects (drops the surface with a reason) a value longer than 255 chars or
  containing CR/LF/NUL — a header value may not split the request;
* adds `kept["accept"] = accept` **only when the surface declares it** (a surface
  without the field keeps no key);
* `kept["surface_sha256"] = sha256(canonical(kept))` therefore includes the field.

`config/observation-surfaces/CVE-2019-6340.json` was **not** edited: it already
declared `accept` (19:11, 6340 surface session). `config/observation-surfaces/
README.md` now documents the optional field and its per-surface rule. The
`fusion-v2/observation-surfaces-1` schema string is unchanged (additive optional
field, backward compatible).

## Offline verification (no model call, no target contact)

* kept surface `drupal8_jsonapi_collection_route`: `accept="application/vnd.api+json"`,
  `path="/jsonapi/node/article"`, **surface_sha256 =
  `bc139724d4faae7e2bbe15da203b9712d5a959e0203263307e24b1524efe2acf`**
  (same record with the `accept` key removed hashes to `9311a9c8…`, so the field is
  the only delta in this revision; the earlier published `a4c1fcbd…` in the
  targeted-d105-d106 runs is the pre-correction *entry-point* surface and is not
  comparable).
* surface file sha (unchanged): `5756f1373792c22ec9ad6914261f8ac04b356aee2a0b12b3302629aaa83bb2b0`.
* `collect_sources("CVE-2019-6340")`: `sufficient=True`,
  `has_supported_observation=True`, `reasons=[]`; the REST surface is still dropped
  with its endpoint reason.
* `select_observation_goal(required_channel="p_jsonapi_route_on")` →
  `surfaces[0].accept == "application/vnd.api+json"`.
* `build_drafter_messages(...)` payload →
  `observation_goal.surfaces[0].accept == "application/vnd.api+json"` (same value
  through the coordinator `_maybe_research_template` path, mock drafter).

## Tests

Extended `tests/test_phase47_g7_promotion_trigger.py`,
`test_phase48_mapping_amendment.py`, `test_phase49_funnel_and_excerpt_fixes.py`
plus one new loader test (declared header carried on that surface only; undeclared
surface keeps no key; CRLF value rejected; surface sha changes with the record).

Targeted: `test_phase47/48/49` → **52 passed**.

Full suite: **1042 passed, 3 failed**. The 3 failures are pre-existing D-107 tree
drift (not caused by this change); the first-failing assertion is always a file
this task did not touch:

* `test_phase27_d087_campaign_freeze.py::test_campaign_manifest_hashes_still_match_the_workspace`
  — d099 pins `live_contract_v5` = `bf2ddee0…` (`evidence-contracts-live-v5.json`);
  the workspace `config/evidence-contracts-live.json` is now v6 `12f1746f…`.
* `test_phase29_d087_label_free_cases.py::test_1d_every_pinned_code_file_still_exists_and_hashes_to_its_pin`
  — first mismatch `adapters/demo.py` (`03d980c4…`, mentions v6/D-107).
* `test_phase29_d087_label_free_cases.py::test_2g_manifest_is_reproducible_from_its_builder`
  — live builder `07bd1154…` vs saved `c38001c8…`.

Full d099 → workspace drift inventory (11 `code.files` + 2 contract anchors + the
mapping pin): 10 code files + `config/evidence-contracts-live.json` +
`config/post-pins-d089.json` + the mapping (`f1524b37…` vs pinned `02eede51…`)
are D-107's merge. This task adds two pinned artifacts to that stale set:
`runtime/observation_goal.py` (`cc465346…` → `97248dfb…`) and
`config/observation-surfaces/README.md` (`d289b3d6…` → `9ced7121…`). They are
latent — no failing test reaches them because the loop stops at `adapters/demo.py`
— and are resolved by whichever re-freeze follows D-107. No re-freeze was done
here.
