# NOTE — D-105 control spec + D-106 scoped `approved` generation trigger (offline)

Date: 2026-11-22 · Engineer (Fusion v2) · Scope: **offline only** — no lab, no API,
no SSH/Docker, no nuclei binary, no benchmark, **no commit**.

Decisions implemented/guarded: **D-106 ACCEPTED** (open the generation trigger to
`approved`, scoped) and **D-105 ACCEPTED** (G7 promotion only *after* a
discriminating control). D-104's promoted check is untouched.

## 1. D-105 — what the control spec concluded

Full spec: `arm-u/benchmark-n63/offline-review/CONTROL-SPEC-D105-2026-11-22.md`.

| check | condition | status field | discriminating | control requested |
|---|---|---|---|---|
| `probe_comment_form` (3440) | `p_comments_open_on_post` | `notes/collector-mapping-30cve.md` → `CVE-2015-3440.method.probes[].validation.status` = `pending` | **yes** (config on/off) | comments open vs closed on the same non-scored 4.2-src clone |
| `probe_async_handler` (28000) | `p_nopriv_async_handler` | `…CVE-2024-28000.method.probes[].validation.status` = `pending` | **NO** — `28000-repro.txt` records `trigger hash gen: 200` on **both** 6.3.0.1 and 6.4 | **none — refused** |
| `probe_login_page` (12625) | `p_product_roundcube` | `…CVE-2020-12625.method.probes[].validation.status` = `pending` | **yes** (identity) | Roundcube 1.4.3 positive + wrong-product decoy, same request |

Mechanism finding: **not the same as D-104**. D-104 flipped a *nuclei overlay*
entry (`config/evidence-contracts-nuclei.json` → `probe_additions.CVE-2023-6553.
nuclei_2023_6553.validation_status`). These three are **frozen-mapping recon
probes**: `rules/verifier._probe_view` merges an overlay addition only when the
check id is *not* in the mapping, and `adapters/live.py` prefers the mapping value
first — so an overlay entry would be a silent no-op. Promotion = **mapping
amendment** (`02eede51…` → new sha, `MAPPING_SHA256`, the ~10 test pins, the
freeze-manifest builder) followed by a re-freeze. Nothing was flipped.

28000 is refused as *non-discriminating*, not as *capture-missing*: the fix is in
the router-hash strength, the `wp_ajax_nopriv_async_litespeed` handler answers on
both releases, and the only affected/fixed difference in the retained evidence
(`litespeed.router.hash` `'XtUkDq'` vs `''`) is a **DB** fact. That probe is also a
**state-changing POST** (it generates a fresh crawler hash), so it must never be
scheduled as a read-only recon probe. The 28000 decision already has a
discriminating `verified` nuclei check (`nuclei_2024_28000`).

## 2. D-106 — the trigger diff

### `runtime/coordinator.py`

* New constant `APPROVED_TRIGGER_BRANCH = "approved-pending-condition"`.
* New `Coordinator._generation_trigger(status) -> dict`: `missing` returns
  `applies=True, branch="missing"` **without touching state or sources** (the old
  path is byte-identical); `approved` is evaluated against the D-106 clauses:
  * `generation_enabled` and `nuclei_enabled()` must be on;
  * iterate `_undecided_conditions()`, keep only `observable is True` conditions
    whose ledger value is `Unknown`/absent;
  * **coverage clause**: a condition is blocked only when an existing loaded check
    maps to it **and can decide** (`_probe_can_decide` → `validation_status ==
    "verified"`). `pending`/`needs_control` checks cover nothing (the G7 gate keeps
    them at Unknown), which is exactly the 6340 shape;
  * **surface clause**: `collect_sources(...)` (read-only, no model) and
    `select_observation_goal(..., required_channel=<condition>)` must return a
    verified surface *naming that condition*;
  * anything else records a precise reason and applies nothing.
* `_maybe_research_template` now dispatches on the trigger and introduces
  `target = plan` for `missing` (unchanged) vs `plan["condition_draft"]` for
  `approved`. The approved plan's pinned fields (`draft`, `execution`,
  `template_origin`, `scheduled`, `scheduled_check`, `reason`) are **never**
  overwritten; the approved nuclei template keeps the schedule.
* The drafted approved candidate is recorded, and by default **not published**
  (no trusted control set → G7 `pending` → it could only produce Unknown). With a
  trusted attestation it is published as an additive contract for the Recon path,
  still without taking the schedule.
* The draft call passes `goal_channel=<condition>` so the goal cannot drift.

### `runtime/observation_goal.py`

* `load_observation_surfaces` now carries an optional `condition_id` into the kept
  surface (and into `surface_sha256`) — the precise link between a surface and one
  condition.
* `goal_surfaces(..., condition_id=None)`: a condition goal only accepts surfaces
  that **name** that condition.
* `select_observation_goal(..., required_channel=None)`: restricts candidates to
  one channel; an unknown/unobservable/off-path channel returns `goal_kind=None`
  with a reason instead of drifting.

### `runtime/template_research.py`

* `draft_template(..., goal_channel=None)` → `required_channel`; provenance gains
  `goal_channel`.

### `runtime/generation_funnel.py`

* `applies` is now `status == "missing"` **or** the recorded
  `plan["generation_trigger"]["branch"] == "approved-pending-condition"`; the
  approved branch reports `catalog_status: "approved"`, `detail.branch`,
  `detail.generation_trigger`, and never marks the `missing` stage.

## 3. D-106 — 6340 surfaces + admission

* **`config/observation-surfaces/CVE-2019-6340.json`** (new): two surfaces,
  `drupal8_rest_module_state` (`condition_id: p_rest_module_on`, `GET /node/1`,
  `?_format=hal_json` in the signal) and `drupal8_jsonapi_entry_point`
  (`condition_id: p_jsonapi_route_on`, `GET /jsonapi`), each `GET`, `read_only`,
  `unauth`, with an explicit `assumption` block and `needs_lab_verification`.
  **They are deliberately not yet verifiable**: the stored packet
  (`data/public-snapshot/CVE-2019-6340/`) documents no endpoint/response shape, so
  `load_observation_surfaces` drops both with
  `evidence does not document ['endpoint','response_signal']`. The real 6340 case
  therefore still fails closed to `insufficient_sources` — verified by a test.
* **`runtime/policy.py`**: new `READ_ONLY_CONDITION_ALLOWANCE` (CVE-2019-6340 only)
  + `read_only_condition_allowance/paths/authorizes`. Entries are `GET`/`HEAD`
  only, exact paths (`/node/1`; `/jsonapi`, `/jsonapi/node/article`),
  `loopback_only: true`, `state_changing: false`, `access_model: unauth`. The same
  path is refused for every other CVE and for `POST`; `validate_request` still
  enforces the origin (an off-origin `/jsonapi` stays `origin_not_allowed`). The
  paths are added to `LiveAdapter.allowed_paths_for` and `cli._allowed_paths`.
* **Endpoint assumption flagged for lab verification** (`/rest/`): Drupal **8**
  has no stock `/rest/` prefix route — REST resources are served at the entity
  route with `?_format=hal_json` (the mapping probe). `/rest/` is the Drupal
  9.2+/REST-UI convention and must not be named on 8.6.
* **Prepared (unapplied) public-doc bundle** for the JSON:API surface:
  `arm-u/benchmark-n63/offline-review/d106-6340/public-docs-proposal/` — the
  official `jsonapi-8.x-1.24` source files (URLs + sha256), the proposed
  `public-docs.json`, and the exact verbatim quotes (`Routes.php` entry-point route
  + `EntryPoint.php` `'data' => []` / `'links' => $urls`). Applying it modifies the
  frozen D-026/D-027 snapshot → needs the owner's sign-off; not applied.
  **Dry-run proven (offline, temp copy):** the bundle loads with 3 docs / 0 drops and,
  with those two quotes, the packet becomes `sufficient` and the goal selects
  `condition / p_jsonapi_route_on`.

## 4. Tests

New `tests/test_phase47_g7_promotion_trigger.py` (18 tests): `missing` unchanged and
state-free; approved fires for a pending condition with a verified surface and keeps
the approved schedule; goal does not drift (`required_channel`); a *verified*
existing check blocks (no duplicate) while a *pending* one does not; no surface →
nothing researched, no model call; the committed 6340 surfaces are declared-but-
dropped; funnel reports the approved branch + its sources stage; allowance is
GET/HEAD + loopback + no-state-change + CVE-scoped and never widens the origin;
D-105 checks are still `pending` with no control and no overlay entry; 32243's
nonce predicate is presence-only (not a pair); frozen anchors untouched.

Full suite: **974 passed / 3 failed in 607.9 s**.  The three failures are the known
pin-drift tests, now failing because this pass changed the pinned code bytes:
`test_phase27_d087_campaign_freeze.py::test_campaign_manifest_hashes_still_match_the_workspace`,
`test_phase29_d087_label_free_cases.py::test_1d_every_pinned_code_file_still_exists_and_hashes_to_its_pin`,
`test_phase29_d087_label_free_cases.py::test_2g_manifest_is_reproducible_from_its_builder`.
No functional failure.  They are repaired only by a **new manifest revision** (the
d099 manifest still describes the pre-D-106 code).

## 5. Changed files (sha256, for re-pinning)

| file | sha256 |
|---|---|
| `runtime/policy.py` | `666144bbf2eece5afe590a5bb6d61a260575340325a1850bece96a0188372656` |
| `runtime/coordinator.py` | `0e45b5342a9381ecbd4887f29fa8ab267d7e5d24a91b195fe3ded4ad5805bbf3` |
| `runtime/observation_goal.py` | `19b6b92b80a9140b1cb27bfed490c0017295bf7a71262d37e17e855e54436d14` |
| `runtime/template_research.py` | `c800b1859ac629ccca21993728abcc4fcc017dade8aad11ed69a5804d3bd10ee` |
| `runtime/generation_funnel.py` | `65e3229a419840350499d4b803d60d82fa3a1c624e4806f593ae871f280a29d2` |
| `adapters/live.py` | `a8768d2a8966d949aedfcc0795ec47099965ad8b7f8c94745c6df656b9d8b9d8` |
| `cli.py` | `6e2bf08eae17091ae12ffb8b214d3f99bb4ca285cb563b37531c0a0293f50fc7` |
| `config/observation-surfaces/CVE-2019-6340.json` | `c2d691242008d53650a0afa6416ec5b06302506796ee12400b5141287ca0db1c` |
| `config/observation-surfaces/README.md` (amended) | `967ebdd86dd8a125e8e1ac5239ba3b6eaeee7173fbd2550ec7deb3fcef9439ba` |
| `tests/test_phase47_g7_promotion_trigger.py` | `3fdbb0167c68510040a110d4cb1b19827a15d90bc03b39bf7a567d30f48077b8` |

Anchors **not** changed: mapping `02eede51…`, cases `504ecf92…`, D-055 spec
`de3ff7e5…`, contract overlay `c198f599…`, live contract v5 `bf2ddee0…`,
catalog `55a40c56…`. No manifest was built; the d099 manifest still describes the
pre-D-106 code.

> Note: the d099 manifest also pins `config/observation-surfaces/README.md` as one
> `build_provenance` input; the D-106 amendment above changes it, so the next
> revision must pick up both the code pins and that input hash.

## 6. Open items (for the researcher)

1. **D-106 interpretation to confirm**: clause (c) is implemented as "no check that
   can *decide* the condition" (verified). A literal "no check at all" reading would
   exclude the named 6340 case (it has two `pending` mapping probes), so the
   effective-coverage reading is the only one that keeps D-106 meaningful. Recorded
   here rather than silently chosen.
2. **6340 surface evidence** needs either the prepared public-doc bundle (snapshot
   amendment sign-off) or a recorded development-capture allowance; the REST vector
   additionally needs a Drupal 8.6 REST endpoint document (none stored).
3. **28000 recon check** stays `pending`; a future promotion needs an interpret
   amendment with a release-tied HTTP signal, not a status flip.
4. `/rest/` naming in the D-106 text is Drupal-9 shorthand — do not implement it.
5. The generated approved condition candidate is **not dispatched** in this pass
   (no trusted control set). A dispatch/measurement decision comes after the lab
   collects 6340 controls.
