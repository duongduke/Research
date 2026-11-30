# `config/observation-surfaces/` — the pinned observation packet (D-097 §2)

An advisory and a version range *describe* a CVE; they do not describe an
**observation**.  D-097 §2 therefore separates two things the old `sufficient`
flag conflated:

* `has_cve_description` — a real advisory + an NVD/CPE range + a product/version
  statement (the stored public snapshots);
* `has_supported_observation` — at least one **verified observation surface**: a
  documented read-only endpoint plus the response signal it carries, each backed by
  a quote that is a **verbatim substring** of a stored artifact of that CVE's packet.

Without the second flag the generation branch stays `pending` with a reason; it
never lets the model invent an endpoint or a version.

A run points at this directory with `--draft-surfaces-root` (default: this
directory); `<source-root>/<CVE>/observation-surfaces.json` is also read.  One file
per CVE, `<CVE-ID>.json`:

```json
{
  "schema": "fusion-v2/observation-surfaces-1",
  "cve_id": "CVE-...",
  "packet_kind": "public-documentation | development-capture | test-fixture",
  "surfaces": [
    {
      "surface_id": "stable_id",
      "goal_kinds": ["identity", "component_version"],
      "method": "GET",
      "path": "/",
      "response_signal": "meta name=\"generator\" content=\"<product> <version>\"",
      "accept": "<optional: the Accept media type the endpoint requires, e.g. application/vnd.api+json>",
      "access_model": "unauth",
      "request_class": "read_only",
      "evidence": [
        {"role": "endpoint", "artifact": "<repo-relative stored artifact>",
         "quote": "<verbatim substring of that artifact that documents the endpoint>"},
        {"role": "response_signal", "artifact": "<...>",
         "quote": "<verbatim substring that documents the response signal>"}
      ]
    }
  ]
}
```

Rules enforced by `runtime/observation_goal.load_observation_surfaces`:

* the method must be `GET`/`HEAD` (read-only) and the path absolute;
* the optional `accept` field is a **per-surface declared** header the endpoint needs
  (a media type, never a credential); when declared it is validated as a single
  header value and carried into the kept surface record so the drafter's
  `observation_goal.surfaces[]` carries the exact request.  It is **not** a global
  default — a surface that does not declare it keeps no `accept` key;
* the evidence artifact must belong to **this CVE's** stored packet (no extra
  material may be smuggled into the prompt);
* both an `endpoint` and a `response_signal` quote are required, and each quote must
  be a verbatim substring of the cited artifact — a surface that fails any check is
  **dropped with a reason**, never repaired.

## Current state (2026-11-18): **EMPTY**

No surface packet has been collected for any CVE yet.  The stored public sources
carry advisory prose, NVD records and CPE ranges — not documented response
observations — and the case READMEs are reproduction records whose
"Precondition/Manifest" tables state the scored target's probe design and expected
values (they are stripped from the prompt; see
`runtime.template_research.sanitise_case_readme`).

## Amendment (2026-11-22, D-106; corrected 2026-11-23) — one **verified** packet

`CVE-2019-6340.json` now exists.  It declares the two condition surfaces the D-106
branch needs (`p_rest_module_on` → `GET /node/1`, `p_jsonapi_route_on` →
`GET /jsonapi/node/article`) with their endpoint/response-signal assumptions.

The `p_jsonapi_route_on` surface is **kept** (verified): its endpoint/response
quotes are verbatim substrings of the pinned contrib `jsonapi-8.x-1.24` sources
(`src/Routing/Routes.php`).  The surface is the JSON:API **collection route**
`GET /jsonapi/node/article` (`Accept: application/vnd.api+json`), not the bare
entry point: on the lab 8.6.9 deployment an unauthenticated `GET /jsonapi` answers
**406** (`Not acceptable format: api_json`) because `FormatSetter` only sets the
`api_json` format for a flagged route or for `{base_path}/` + the JSON:API media
type, and 200 only with credentials.  The collection route is flagged, readable
unauthenticated, and the lab control pair measured 200 + JSON `data`/`links` with
the module on vs 404 with it off
(`arm-u/benchmark-n63/offline-review/controls-d106-6340/control-pair/`).

The REST vector is still declared-but-dropped: no stored public document describes
the Drupal 8.6 REST entity endpoint (Drupal 8 has **no** `/rest/` prefix route;
`/rest/` is Drupal 9.2+), so the loader drops it with a reason.

This paragraph supersedes the "EMPTY" statement above only for that one CVE.

A future pilot must collect, per generated CVE, from **public documentation only**
(vendor advisories, API docs, release metadata, upstream source) or from an approved
development deployment:

1. the request the product answers (method + path + any query);
2. the response field/header/body token that carries the fact (version, product,
   condition state);
3. the citation for each (URL + revision/hash + the verbatim quote);
4. the out-of-scope cases (needs auth, needs config, no read-only surface) — those
   stay `pending` and are reported as such.
