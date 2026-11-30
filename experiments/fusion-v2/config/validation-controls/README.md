# `config/validation-controls/` — the **trusted validator** control registry (D-097 §4)

This directory is the generated path's *trusted validation* registry.  It is
**not** the static-draft lookup (`config/template-drafts/`): the two inputs are
deliberately separate so that a pre-built YAML can never stand in for a fresh model
candidate and a directory that supplies drafts can never supply the material that
"verifies" one.

A run points at this registry with `--validation-controls-dir` (default: this
directory).  One file per CVE, named `<CVE-ID>.json`, with this shape:

```json
{
  "schema": "fusion-v2/draft-control-set-1",
  "cve_id": "CVE-...",
  "claim_kind": "version | identity | state | impact",
  "packet_kind": "development-capture",
  "controls": {
    "affected": {"path": "<capture>", "sha256": "<pinned>", "kind": "capture",
                 "expect_version": "<the version this capture shows>",
                 "request": {"method": "GET", "path": "/", "query": "",
                             "headers": ["Accept: text/html"], "body": null},
                 "provenance": {"collected_from": "<approved non-scored instance>",
                                "collected_at_utc": "<iso-8601>",
                                "independent_expected": "<how the expected value was established without the candidate>"},
                 "completeness": {"status_line": true, "headers": true, "body": true,
                                  "truncated": false}},
    "fixed": {"...": "same shape, the fixed release"},
    "positive" / "negative" / "wrong_product" / "decoy": {"...": "per claim kind"}
  }
}
```

Required controls per claim kind (`runtime/template_draft.ORACLE_REQUIRED_CONTROLS`):

| claim kind | required controls | what is proven |
|---|---|---|
| `identity` | `positive`, `wrong_product` | the correct product is recognised and a *different* product is not (presence ≠ CVE) |
| `version` | `affected`, `fixed` | the extractor returns each release's **own** correct version (the range comparison happens later) |
| `state` | `positive`, `negative` | the deployment condition's own positive/negative state |
| `impact` | `positive`, `decoy` | a genuine in-scope effect witness, never a generic error/login page |

Hard rules the gate enforces:

* every control is pinned by `sha256`; the capture must hash to its pin;
* the control's declared `request` must equal the candidate's **effective** request
  (method / path / query / headers / body) — a capture for another request proves
  nothing and is rejected;
* every control needs a provenance block and a completeness block;
* `impact` controls must be `kind: "capture"`; a synthetic response can never
  witness an effect;
* the attestation is `trusted` only when **all** required controls are
  `kind: "capture"`.  A synthetic/mixed set still exercises the mechanism
  (`scope: "regression-only"`) but grants no admission and promotes nothing;
* **no scored target may be used as a control.**  Controls come from approved
  development instances (or the public documentation surfaces), never from the
  N=63 cohort cases.

## Current state (2026-11-23): **one registered pair — CVE-2019-6340**

`CVE-2019-6340.json` registers the lab-collected discriminating pair for
`p_jsonapi_route_on` (claim kind `state`): the same effective request
(`GET /jsonapi/node/article`, `Accept: application/vnd.api+json`, unauthenticated)
against the non-scored clone `d106-drupal869-dev` with the contributed
`drupal/jsonapi` 8.x-1.24 module **enabled** (200 + JSON `data`/`links`) and
**disabled** (404, ordinary Drupal page).  The two capture files live under
`captures/CVE-2019-6340/` (the lab's `response.head` + `response.body` verbatim)
and the provenance cites the lab directory, the body/header sha256 and how the ON/OFF
state was established independently of any generated candidate.  Source capture:
`arm-u/benchmark-n63/offline-review/controls-d106-6340/`.

Everything else is still absent on purpose.  The d096 revision was an **offline**
revision with no control collected, and the two fixture captures that exist
(`config/template-drafts/fixtures/CVE-2017-1001000__{vuln,fixed}__observe_wp_generator-0.txt`)
come from the **scored** N=63 targets `q7r`/`vrs`, so D-097 §4 forbids using them
as controls.

A generated draft for any other CVE still ends
`validation_rejected`/`controls_unavailable` (pending) — the honest outcome — until
a lab capture collects, for that CVE, the same effective request on both relevant
states with an independently established expectation and the control type its claim
kind requires.
