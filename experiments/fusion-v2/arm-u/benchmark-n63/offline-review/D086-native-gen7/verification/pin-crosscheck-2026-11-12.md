# D-086 §4 — pin cross-check (read-only, offline)

Date: 2026-11-12. Every value below was recomputed from the files in this bundle /
the workspace; nothing here was copied from a report without re-hashing.

## Candidate (one artifact for both targets)

| artifact | sha256 | match |
|---|---|---|
| raw gen7 model answer (`draft_attempts[-1].raw_text` envelope) | `4b6fa0d126ed4a77728d18e92e9338fc2344ce8e08d8dc407bbef26e5a8c764c` | = D-085 `raw_sha256` generation provenance |
| re-serialized draft `draft-CVE-2017-1001000.yaml` (key `on` kept as string) | `d4534b26721db9c9e6e01b8828541e5187f4c94c1fc52f8c8ee4366981900bee` | = D-086 replay `reserialized_sha256` |
| nuclei projection `template-CVE-2017-1001000.yaml` (`id`/`info`/`http` only) | `9fbf002663d5c898e4932638b2849a6db7f060ad2a44050260e061f43d79c0a8` | **byte-identical to the projection the D-085 run wrote** (`written.template.sha256`) |

- `contract.true_when.on = "extracted"` (string), keys `["on", "pattern"]`,
  `true_when.pattern = ^4\.7(\.0|\.1)?$`.
- template id `draft_cve_2017_1001000_wp_rest_id_version`, check id
  `draft_cve_2017_1001000_wp_rest_id`, assertion `p_version_observed` (kind `version`).
- `validate_draft_schema` = 0 errors; `gate_draft` = 9/9 checks passed.

Because the projection drops `rq_c1`, the parser fix cannot change it — that is why
its hash equals the D-085 artifact, while the draft hash changed (its `rq_c1.contract`
used to be re-serialized with the boolean key `true:`).

## Evaluator-side fixture material (template validation only, never target evidence)

| file | sha256 |
|---|---|
| `fixture-registry.json` (D-085, CVE-2017-1001000 entry) | `37e285faaab3e6d15fddfbb39f607b6c0e3d8d3b17d2bcbb15080b20e9f84f44` |
| positive capture `CVE-2017-1001000__vuln__observe_wp_generator-0.txt` | `6d2937d90961d86a6a8d713bec745625dcccdcd2ff33737d958f2f2e621031a3` |
| control capture `CVE-2017-1001000__fixed__observe_wp_generator-0.txt` | `c0694ef5c2c6bb49cc8820b87f46777ef2b2e518d4562b0207808d33f7613954` |

The gate attaches these to the draft **in memory** only; the pinned draft file on disk
does not carry a `fixtures` block (its hash is the D-086 `d4534b26…` value).

## Synthetic case view (label-free, from public CPE knowledge + URL)

- `product_key = wordpress`, `identity_tokens = ["wordpress"]`,
  `cpe_vendor_product = ["wordpress:wordpress"]`, `identity_family = null`.
- This is what makes identity grounding possible for the accepted excerpt
  (`<meta name="generator" content="WordPress 4.7.1" />` contains the token
  `wordpress`); the model-draft contract itself declares `identity_binding: false`
  (`runtime/template_draft.py::draft_contracts_for_plan`, D-086 §3), so the draft
  gate alone never supplies identity.
