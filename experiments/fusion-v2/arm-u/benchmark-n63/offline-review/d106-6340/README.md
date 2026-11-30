# D-106 — `public-docs` bundle for CVE-2019-6340 (**APPLIED 2026-11-23**)

Status: **applied**. The three files + `public-docs.json` now live in
`data/public-snapshot/CVE-2019-6340/` (sha256 verified against the pins below) and
`config/observation-surfaces/CVE-2019-6340.json` cites them, so the JSON:API
surface verifies and the packet is `sufficient`. The REST condition stays declared
-but-dropped (no public doc; `/rest/` is not a Drupal 8 route).

Snapshot bookkeeping still open: `experiments/public-snapshot/verify_snapshot.py`
now reports **4 unlisted files** (`public-docs.json`, `jsonapi.routing.yml`,
`src/Routing/Routes.php`, `src/Controller/EntryPoint.php`) and 0 hash mismatches —
the D-026/D-027 snapshot `manifest.json` was deliberately **not** regenerated in
this step. That regeneration is a separate, recorded amendment action.

The text below is the proposal as written *before* applying it; the dry-run section
is the check that was actually executed.

## Why this exists

D-106 opens the generation branch for an `approved` CVE whose conclusion is
blocked by a pending condition **only if** `config/observation-surfaces/`
documents a *verified* surface for that condition. A surface is verified only
when each of its evidence quotes is a verbatim substring of an artifact **of
that CVE's own stored packet**.

The stored packet for CVE-2019-6340 (`data/public-snapshot/CVE-2019-6340/`:
`advisory.html`, `cpe.json`, `nvd.json`) states the *precondition* ("The site
has the Drupal 8 core RESTful Web Services (rest) module enabled and allows
GET, PATCH or POST requests") but documents **no endpoint and no response
shape**. The declared surfaces therefore stay dropped and the branch fails
closed to `insufficient_sources`.

The official contributed-module release that the lab actually deployed for
8.6 (D-014) is already in the workspace at
`experiments/pilot-3cve/releases/jsonapi-8.x-1.24.tar.gz`
(sha256 `141bcabf80c9084699f1dc7b23a6303ee53042f0abcf42c46e2aac279a116e30`).
Three files extracted from it verbatim are staged here.

## What applying it means

1. Copy the tree into the snapshot:
   `public-docs-proposal/CVE-2019-6340/{public-docs.json,jsonapi.routing.yml,src/...}`
   → `data/public-snapshot/CVE-2019-6340/`.
2. This **amends the frozen D-026/D-027 snapshot**: `verify_snapshot.py` will
   report the new files as *unlisted* until `manifest.json` is regenerated, and
   the snapshot hash lineage changes. That needs the snapshot owner's sign-off
   and a recorded amendment — do not apply silently.
3. Then extend `config/observation-surfaces/CVE-2019-6340.json`: add the
   `endpoint` / `response_signal` evidence entries below to
   `drupal8_jsonapi_entry_point` (the file already declares the surface, its
   path, its response signal and its assumptions).

## Exact quotes available in the staged docs (verbatim)

| role | artifact | quote |
|---|---|---|
| `endpoint` | `src/Routing/Routes.php` | ``    // Collection route like `/jsonapi/node/article`.`` |
| `endpoint` | `src/Routing/Routes.php` | `Route("/{$path_prefix}")` |
| `response_signal` | `src/Controller/EntryPoint.php` | `'data' => [],` + `'links' => $urls,` (contiguous block) |

## What is still missing (REST vector, `p_rest_module_on`)

No stored document describes the Drupal 8.6 REST entity endpoint. The mapping
probe (`GET /node/1?_format=hal_json`) is a **development capture**, not public
documentation, and D-097 §2 only lets a surface cite this CVE's stored public
packet. Two honest options:

* **(a) public doc**: pin the Drupal core 8.6.9 `rest` module routing/README
  from a public source into the same packet and quote it; or
* **(b) approved development packet**: extend the surface packet kind to
  `development-capture` and add a recorded allowance for a *non-scored* lab
  capture (the pilot's `experiments/pilot-3cve/artifacts/http-verification.txt`
  is a scored-adjacent record and must not be pasted into the prompt as-is).

Until one of them is recorded, `drupal8_rest_module_state` stays dropped and
the trigger will prefer the JSON:API condition (once it is verifiable).

## Dry-run verification of this bundle (offline, temp copy — nothing applied)

Copied `data/public-snapshot/CVE-2019-6340/{advisory.html,cpe.json,nvd.json}` + this
tree into a temp directory and ran the real loaders against it:

* `template_research.collect_sources(...)` → `public_docs.found = true`, **3 docs, 0
  dropped** (every sha256 pin matched);
* with the two quotes above added to a copy of the `/jsonapi` surface, the packet
  reports `has_cve_description = true`, `has_supported_observation = true`,
  `sufficient = true`, and `select_observation_goal(..., required_channel =
  "p_jsonapi_route_on")` selects `condition / p_jsonapi_route_on /
  drupal8_jsonapi_entry_point`.

So applying the bundle + quoting these lines is sufficient for the D-106 trigger to
fire for the JSON:API condition. Without it the trigger stays closed (fail-closed),
which is what the committed surface file and its test assert.

## Residual policy note

`Routes.php:136` shows the JSON:API *collection* route accepts `GET` **and**
`POST` — the POST is the CVE's sink. The D-106 allowance
(`runtime/policy.py::READ_ONLY_CONDITION_ALLOWANCE`) authorises **GET/HEAD
only** on `/jsonapi` and `/jsonapi/node/article`, and the surface packet is
GET/HEAD-only, so a condition probe cannot use the sink. The general check
method allowlist still permits POST for other contracts; that is unchanged by
D-106 and must not be read as an authorisation for a JSON:API POST.
