# NOTE — d103 revision (2026-11-26): D-113 7602 wiring, D-114 JSON:API, redaction fix

**Status: candidate + official d103 release built and verified offline. No benchmark, no
lab/API/real nuclei run, no commit.** This note records what the d103 revision pins and
the one design that still needs the researcher's review before the revision is treated
as final (the 7602 B-wiring, §5).

- Previous revision: **d102** `freeze-manifest-n63-campaign-d102-2026-11-26.json`
  sha256 `98718b44531c3f191fe7153d9bb9aa8a5be699261465c608e933e59c1fdfa02d`.
- d103 candidate: `freeze-manifest-n63-campaign-d103-candidate-2026-11-26.json`
  sha256 `2d61a49a43b7bd64c3d2c0f1211a81aca9621b8ccd12f26a90dcc7fd06177dbb`.
- **d103 official**: `freeze-manifest-n63-campaign-d103-2026-11-26.json`
  sha256 `d030875a769bc151b51708615a2fbdfa8a513f39a8ecf1fcafe4bb130cadf763`
  (`rev-d103-2026-11-26`).
- Verifier: `verify_build_provenance_d103.py` — **ALL CHECKS PASSED** (two independent
  temp rebuilds byte-identical to the committed manifest).

---

## 1. Credential-redaction fix (highest priority; before the template enters the campaign)

### Why

The JSON:API preflight (2026-11-26) measured that Drupal 8.6.9's JSON:API exception body
echoes the whole request inside `meta.exception` — including `Authorization: Basic <token>`
**and** `Php-Auth-Pw: <plaintext password>` (11 echoes in one 31.9 KB body). Two gaps
existed: `runtime.policy.redact()` knew `Authorization`/`Basic` but not the PHP auth
headers, and the nuclei excerpt/raw path never received the resolved credential values (so
the plaintext password — not derivable from the base64 token by pattern — could land in a
model-visible excerpt or an artifact).

### What changed

| file | sha256 | change |
|---|---|---|
| `runtime/policy.py` | `adcc634026b3db196bcc2987a4182968d581c4dcc78af0ee81f0b1ad6148d275` | `Php-Auth-Pw/User/Digest`, `X-PHP-Auth-*` (anchored header line + JSON/array key + env assignment); the header-line rule is `^…` MULTILINE so a one-line JSON trace cannot swallow the decisive `uid=` line |
| `runtime/auth_secrets.py` | `0f13b14c22754a861edabce1f4fc146436b774f3bfd2bb1fa298a66aa8a5ff79` | `_redaction_values()`: token, header value, and the decoded basic **plaintext password** — exposed only as a redaction list, never recorded |
| `runtime/auth_nuclei.py` | `3a7ffbc6dfadd458a2747b3d86386de8bd5bf617c34097250ca69fd855011e53` | `resolve_template_auth()` returns `redaction_values`; `AUTH_TEMPLATE_HEADER_ALLOWANCE` gains the JSON:API sha (§2) |
| `runtime/nuclei_runner.py` | `d69555759b40d06d9d62ac23a288a194688174395c80c9353c8cc32fb73740db` | `redact_fixture_text(text, secrets=None)`; `bind_auth` stores the values; `_scrub_artifacts()` rewrites the JSONL and **every** `rr` dump with `redact(..., secrets=values)` **before** `_read_jsonl_strict`/hashing; excerpts, request/response headers, Location and extracted results use the same values; finding records `auth.artifact_occurrences_redacted` |
| `adapters/live.py` | `f8afdf6b60378ca5731322d2c85f7d5da7570804415efa6f1e96a9f1ff8dfc08` | the auth redaction list also includes `redaction_values` (decoded password) |

The recorded `raw_sha256` is the hash of the **scrubbed** bytes (the scrub runs before the
read). The credential itself still exists only in the subprocess argv; the recorded argv
is redacted (`<redacted:D110>`), and `values_recorded: false` is kept.

### Tests

- `tests/test_phase60_gd4_redaction.py` — 5 passed (patterns in every shape; resolver
  exposes the password only as a redaction value; live-adapter echo scrub; nuclei
  artifacts scrubbed before hashing; a no-credential run is unchanged).
- `tests/test_phase61_d114_6340_jsonapi.py` — includes the JSON:API-path 500 echo
  regression and **mutation checks**:
  - removing the `Php-Auth-*` patterns makes the same trace leak again (red);
  - removing the resolved secret values leaves an unlabelled echo (red);
  - a runner with an empty value list keeps the credential in its artifacts (red).
- End-to-end: `matcher_status` true, `uid=` line preserved, token/`Basic`/password absent
  from the finding and from every written artifact, `raw_sha256 == sha256(raw_ref)`.

### Remaining leak paths (disclosed, not silently accepted)

1. **Process argv**: the credential is passed to nuclei with `-H`, so it is visible in the
   local process table for the lifetime of the subprocess (loopback-only lab). The
   recorded argv is redacted; nothing can hide argv from the OS.
2. **Transient on-disk window**: nuclei writes the raw response before the runtime can
   scrub it. A crash between the write and `_scrub_artifacts` could leave the credential
   in the `rr` dump on disk (the run would fail, not publish). The window is the
   subprocess exit → parse boundary.
3. **Unresolved values**: the value-level scrub covers the credential values this run
   resolved. A secret the scanner did not resolve (e.g. a value from a different store
   entry) is only covered by the pattern rules, which cannot know an unlabelled value.
4. Pattern fallback is intentionally conservative; the authoritative control is the
   value list. `.gitignore` and the external `FUSION_V2_AUTH_SECRET_DIR` remain the
   storage boundary.

---

## 2. D-114 — JSON:API derived template + catalog admission + contract

### Artifact

`experiments/methods/nuclei/templates/derived/CVE-2019-6340-jsonapi.yaml`
sha256 **`7d758af727e3491d7a094dc8aac0b1ccc0551cd469e6611584e794dc4e08207a`**
(504 B body, body sha `0e19d0163a72e0402a47e21a2a8cc74acad9d0c01ba5d7329429ad678a9e8ff6`).

- `id: CVE-2019-6340` (the pinned-stock gate binds an artifact to its CVE; the lab note's
  suggested `-jsonapi` id would be refused). The two files are distinguished by sha +
  check id.
- `POST {{BaseURL}}/jsonapi/node/article`, `Content-Type`/`Accept:
  application/vnd.api+json`.
- Body: `data.type = node--article`, `attributes.field_link = {uri, options}`; the
  `options` string is byte-identical to the measured Gadget (`scripts/gadget-id.txt`,
  file sha `8f0f7f899c32cb4bc2e3216fbd6b0cc73f73d1e84dd580de2ce0e28812770d74`), one
  hard-coded read-only `system("id")`. There is no `_links.type.href`, so the body is
  byte-fixed (no origin embedded).
- Matcher: `uid=` + `gid=` + `groups=` (AND) **and** status 500. 404/406/403 and a
  500 with no id line do not match.
- No `Authorization` in the file; it is injected at dispatch time (D-111 ruling 3).
- Gate: `load_pinned_stock_artifact(..., cve_id="CVE-2019-6340")` accepts it (1 block,
  1 request); it is refused for another CVE.

### Catalog

`config/nuclei-template-catalog.json` sha256
**`4fbfc8bc3aa94aa9bfe0627c28f8a57c7a84b7bef1a586e95c9c8c447952d6e6`**.
The `CVE-2019-6340` entry keeps its own HAL artifact (`520cca13…`) and gains
`alternates: [{contract_check_id: nuclei_2019_6340_jsonapi, template_path:
…/CVE-2019-6340-jsonapi.yaml, template_sha256: 7d758af7…, template_origin: derived,
derived_of: CVE-2019-6340, assertion: impact_confirmed}]`.

`runtime/nuclei_catalog.py` (`b36b4b4a02f8205bf3622a22f515d3531b6ca4803e3ea3d47026acbd22f3d659`)
validates and pins each alternate exactly like the entry itself; duplicate/ambiguous check
ids are refused, an alternate on a non-approved entry is refused, and a drifted alternate
is reported (`pin_ok: false`) and refused by the adapter. `artifact_for_check(cve, check)`
resolves the file per check.

### Contract

`config/evidence-contracts-nuclei.json` sha256
**`70d157b73b2b9451dbc693a91286bc9fee63e57c004babf8cb74aa4662e94cf0`** (18 checks /
18 additions). New `checks.nuclei_2019_6340_jsonapi` + `probe_additions.CVE-2019-6340.
nuclei_2019_6340_jsonapi`:

- `assertion` / `maps_to`: `impact_confirmed`;
- request: POST `/jsonapi/node/article`, JSON:API headers, `body_sha256` = `body_template_sha256`
  = `0e19d016…`, 504 B;
- `true_when`: `(?s)HTTP/1\.[01]\s+500\b(?=.*?uid=)(?=.*?gid=)(?=.*?groups=)`;
- `false_when: null`, `otherwise: Unknown`; the 3xx/400/401/403/404/406 list is the
  ambiguity branch;
- `validation_status: verified`, with `artifact_refs` under
  `offline-review/gd4-jsonapi-preflight-2026-11-26/`;
- the REST check `nuclei_2019_6340` and its addition are unchanged (`520cca13…`).

### Auth allowance + per-check dispatch

`AUTH_TEMPLATE_HEADER_ALLOWANCE["CVE-2019-6340"]` now has exactly the two reviewed shas
(`520cca13…`, `7d758af7…`). `adapters/nuclei.py`
(`4d34c4819eb46a8e2abb4886a59f7834874179a4a655cf54688e65dd3267fb45`) binds the runner per
**check**: the contract's `tool.template_sha256` resolves through the catalog; an alternate
or a runner left on another artifact of the same CVE is re-bound with `bind_candidate(...,
pinned_stock=True)`; a missing/drifted/unresolved artifact raises (fail closed). A runner
deliberately bound to a different file is left alone (the pre-D-114 behaviour).

---

## 3. Promote control (D-104/D-105 protocol)

`nuclei_2019_6340_jsonapi`: `pending → verified` on a measured affected/no-match pair,
loopback only, n=1/case, evaluator-side captures:

| case | state | status | id line | verdict |
|---|---|---|---|---|
| `dnw` | 8.6.9, REST off / contrib jsonapi on | 500 | `uid=33(www-data) gid=33(www-data) groups=33(www-data)` | **match** |
| `dev-8610-jsonapi` | 8.6.10 + contrib jsonapi (non-scored control clone) | 500 (same error path) | none | **no-match** (deserializer fixed) |
| `gc9` | 8.6.9 both off | route/format rejection | none | no-match |
| `7fq` | 8.6.9 REST on / JSON:API off | route/format rejection | none | no-match |
| `9j6` | 8.6.10, REST on / JSON:API off | route rejection | none | no-match |

Caveat carried verbatim: the error trace echoes the request (hence §1); no 403/throttle
state is read as evidence.

---

## 4. Manifest d103 and the diff vs d102

- d103 official sha256 **`d030875a769bc151b51708615a2fbdfa8a513f39a8ecf1fcafe4bb130cadf763`**;
  `released_from` = candidate `2d61a49a…`; `previous_revision` = d102 `98718b44…`.
- Build chain: builder `1e1c8f13…` (saved copy
  `builders-saved/build_freeze_manifest_n63_campaign.1e1c8f13192a.py`), candidate annotator
  `f01ffece…`, release annotator `c9a52984…`; verifier `d1ca690a…` (reader only).
- Tests: 93 pins (90 at d102 + phase59/60/61); exactly the two phase27/phase29 pins are
  repointed at release time; `tests_tree_sha256` `07636699… → 0e6cedd5…`.
- Code: 71 pins, **10 moved vs d102** (adapters/knowledge.py, adapters/live.py,
  adapters/nuclei.py, rules/conclusion.py, runtime/auth_nuclei.py,
  runtime/auth_secrets.py, runtime/coordinator.py, runtime/nuclei_catalog.py,
  runtime/nuclei_runner.py, runtime/policy.py); no module added/removed.
- Inputs: catalog `4fbfc8bc…` (was `9be2a8cd…`), overlay `70d157b7…` (was `4ac3838b…`),
  excerpt budgets `9418c763…` (was `5f4fcb2d…`), mapping `a6b75495…` (D-113; was
  `c56fb643…` at d102), new JSON:API artifact `7d758af7…`.
- Decisions: D-113, D-114 appended as ACCEPTED 2026-11-26.
- Unchanged: live contract v7 `82f7f7e7…`, GT `cases.json` `504ecf92…`, cohort, scorer,
  conclusion rules (except the D-113 B-wiring), model budget, measurement rows.

Verification: `verify_build_provenance_d103.py` → **ALL CHECKS PASSED**; two independent
rebuilds byte-identical. Full suite: see §6 (run after the final rebuild).

---

## 5. 7602 B-wiring design — FOR RESEARCHER REVIEW (before finalizing d103)

This is the one design the researcher asked to see before the revision is treated as
final. It is implemented and pinned by `tests/test_phase59_d113_7602_wiring.py` (10
passed), but it encodes a general semantic rule, so it is called out explicitly.

### Mechanism

1. **Mapping annotation** (`notes/collector-mapping-30cve.md`, sha `a6b75495…`): the
   condition `p_core_version_lt_759` now carries
   `is_version_condition: true` and `version_condition_of: p_product_drupal7`. No new
   probe and no count change; the annotation says "an accepted BOOLEAN claim on this
   condition is the affected-range verdict (B), **provided** the named identity condition
   is also accepted True".
2. **Adapter**: `adapters/knowledge.py` carries the two fields through the parsed
   condition record (`is_version_condition` / `version_condition_of`).
3. **Conclusion engine** (`rules/conclusion.py`):
   - `_version_condition_ids` collects the annotated conditions;
   - `_accepted_identity` requires the named identity condition to be accepted **True**
     (a missing/false identity does not produce B);
   - `_b_from_boolean_version_condition` computes
     `B = identity ∧ boolean condition`;
   - the "no version string" branch uses it (Drupal 7 has no `p_version_observed`);
   - `assertion_ids_for` includes the annotated condition, so the claim is scheduled;
   - `evidence.fusion_v2.version_conditions` records the derivation (which condition,
     which identity, the boolean value) for the verifier/report.
4. **Planner** (`runtime/coordinator.py`): while B is undecided, `_candidate_tasks`
   schedules the probe of an annotated version condition (same gate as identity/version
   scheduling, D-066); `_decisive_candidates` treats it as decisive while B is undeclared.
5. **Excerpt budget** (`config/excerpt-budgets.json`): `CVE-2018-7602:
   probe_authenticated_session = 16000` (measured token offsets 11,717 / 11,867).

### Verified effect (offline, from the stored captures)

- Drupal 7.58: `p_product_drupal7 = True ∧ p_core_version_lt_759 = True` → `B = True` →
  `Applicable` (with the authenticated-session condition True).
- Drupal 7.59: `p_product_drupal7 = True ∧ p_core_version_lt_759 = False` → `B = False`
  → `Not Applicable`.
- A missing/unreadable `CHANGELOG.txt` is ambiguity → `Unknown`, never `False`.

### Flagged for sign-off

- The design is **generic** (annotation-driven; no CVE id or literal version in the
  engine), but it introduces a second way to establish B (a boolean condition + identity)
  alongside the existing `p_version_observed` channel. The researcher should confirm that
  this is the desired semantics (B = identity ∧ affected-range predicate) and that a
  False boolean is a **positive** signal only when the probe actually parsed a version
  (the mapping note says so; the engine requires the accepted boolean claim).
- A **fourth change beyond the three D-113 gaps** was necessary and is flagged here:
  `observe_xgenerator_drupal` (the `p_product_drupal7` identity probe) was promoted
  `pending → verified` on the 7.58/7.59 X-Generator pair, because `gate_b` requires an
  accepted identity claim before B can be derived. This is a mapping status change, not a
  rule change; it is recorded in the mapping preamble/amendment log (no probe count
  change: 37/24/2, 63 probes).

If the researcher rejects either point, d103 must be rebuilt after the mapping/engine
change (the manifest pins the mapping sha and the code hashes).

---

## 6. Full suite

Final run against the frozen d103 manifest (all edits landed before the final rebuild):

```
python3 -m pytest -q tests
1212 passed in 560.20s (0:09:20)   # exit 0, 0 failed
```

The suite includes `test_phase29::test_2g`, which rebuilds the full pinned chain
(stage 1 builder → stage 1.5 candidate → stage 2 release) and byte-compares the result
with `freeze-manifest-n63-campaign-d103-2026-11-26.json`.
