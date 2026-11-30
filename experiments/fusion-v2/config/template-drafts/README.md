# Template drafts — **OFFLINE FIXTURE MATERIAL ONLY** (D-075 / D-082)

> Since D-082 the runtime **never reads this directory on its own**. A `missing`
> catalog entry is handled by the coordinator's *model research + author* branch
> (`runtime/template_research.py`): stored public sources → drafter model →
> YAML + evidence contract → gate → candidate. The YAML files here are kept as
> **offline fixtures** for the gate/trace tests and can only be loaded when a run
> passes `--draft-fixture-dir` explicitly (fixture replay).

Hand-authored YAML drafts used as fixtures for CVEs whose catalog entry is
`missing` (`config/nuclei-template-catalog.json`). **No model generated these
files.** `runtime/template_draft.py` runs the same gate on them that a
model-authored draft must pass.

| file | sha256 | CVE | match → assertion | gate |
|---|---|---|---|---|
| `CVE-2017-1001000.yaml` | `5e668c75c7dc006bbb161ac30d5f0ae873622be33917c7ac9245a4e450c0e19c` | CVE-2017-1001000 | `status == 200 && contains(body,'content="WordPress 4.7.1"')` → `p_version_observed` (version → B) | **passed** (8/8 checks) |
| `CVE-2023-5798.yaml` | `f322eaec7797c05fa193222329471ef28e2838a262485d76f22ce42ab5dc4048` | CVE-2023-5798 | `status == 200 && contains(body,'rq-c1-ssrf')` → `p_proxy_unvalidated` (impact) | **pending** (auth-gated, impact probe, no fixture) |
| `fixture-registry.json` | — | CVE-2017-1001000 | evaluator-side positive/control captures (paths + sha256) | validation only |

## Gate checks (each one recorded in the `draft` trace record)

`yaml_schema`, `cve_product`, `request_read_only`, `auth_scope` (D-067
unauthenticated), `matcher_read_only`, `assertion_mapping`, `fixture_positive`,
`fixture_control`.

The **live-execution** gate (`runtime/nuclei_execution.py`) is a second,
separate decision: schema/request/origin/auth-scope/matcher/mapping/fixtures +
the argv policy + the request allowlist + an explicitly approved lab scope. An
offline gate can approve a candidate as *eligible* but never grants the right to
run the binary.

## Why `CVE-2017-1001000` (and not another missing CVE)

The version token is observable **unauthenticated** on the front page
(`<meta name="generator" content="WordPress 4.7.1" />`) for both the vulnerable and
fixed builds, so a read-only version-check draft can be validated on a real
positive **and** a real control capture. It only contributes to `B` (affected
release), never to a path precondition.

## Fixtures

Both fixtures are **byte-identical copies** of saved raw captures from the D-080
N=63 live run (originals under
`experiments/fusion-v2/arm-u/benchmark-n63/fusion-v2-live/runs/` are untouched):

| fixture | sha256 | source |
|---|---|---|
| `fixtures/CVE-2017-1001000__vuln__observe_wp_generator-0.txt` | `6d2937d90961d86a6a8d713bec745625dcccdcd2ff33737d958f2f2e621031a3` | `runs/q7r/raw/asm-f6ef15054786099fd5502488/observe_wp_generator-0.txt` (WP 4.7.1) |
| `fixtures/CVE-2017-1001000__fixed__observe_wp_generator-0.txt` | `c0694ef5c2c6bb49cc8820b87f46777ef2b2e518d4562b0207808d33f7613954` | `runs/vrs/raw/asm-b90f4069f7b6090d38a1e91b/observe_wp_generator-0.txt` (WP 4.7.2) |

Fixtures are **validation material only**: they never become target evidence
(`gate.uses_target_evidence = false`), and a model may not supply its own
fixture paths (they are stripped and replaced by the evaluator's registry).

## Safety invariants

- A draft **cannot** add itself to the allowlist: the contract exists only inside
  one in-memory assessment's contract object (`with_draft_contracts`), and the
  frozen live/replay/nuclei documents are never edited.
- The **control** fixture exists only to validate the template. It is never used
  as target verdict evidence.
- The gate rejects non-GET/HEAD, request bodies, credential headers, dynamic sink
  query keys, CGI paths, exploit payload tokens, non read-only matchers, and any
  assertion that is not a current mapping condition.
- A draft that fails any check stays `pending` with its reasons; the coordinator
  keeps running the checks it is already allowed to run.
- Generated (model) drafts are written into the **run directory** (`<out>/drafts/`),
  never into this directory.
