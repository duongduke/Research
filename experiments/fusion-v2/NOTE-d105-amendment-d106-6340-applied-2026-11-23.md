# NOTE — D-105 mapping amendment + D-106 6340 snapshot amendment (execution)

Date: 2026-11-23 · Engineer (Fusion v2) · **Offline only**: no lab, no API, no nuclei,
no benchmark, **no manifest build**, **no commit**.

Inputs (authoritative): `arm-u/benchmark-n63/offline-review/CONTROL-CAPTURES-2026-11-23.md`
+ `controls-d105/captures/**` (lab, 2026-11-22T17:37:33–34Z).

## 1. D-105 — mapping amendment (`notes/collector-mapping-30cve.md`)

**Hash chain:** `02eede51…` → **`611bfb87730ec89bbed90c565a1bb20599720c5092fd36d2bfe18aa6d663db21`**
Superseded bytes archived byte-identical at
`notes/archive/collector-mapping-30cve-D047-02eede51-superseded-2026-11-23.md`
(sha256 `02eede51…`, verified by a test).

### Diff (exactly two `validation` blocks + one preamble record)

| block | field | before | after |
|---|---|---|---|
| `CVE-2015-3440.method.probes[1]` (`probe_comment_form`) | `validation.status` | `pending` | **`verified`** |
| | `control_state_ids` | `["wp420_src","wp421"]` (scored pair, diagnostic only) | `["d105_wp420_comments_open","d105_wp420_comments_closed"]` |
| | `artifact_refs` | `[]` | the two `controls-d105/captures/CVE-2015-3440/*` dirs |
| | `note` | "no HTTP capture of this request…" | D-105 note: n=1/state, body sha256 `0d024f88…` / `f4c6a543…`, full-body scan, 0 redirect, `Accept: text/html` sent, scored pair not used |
| `CVE-2020-12625.method.probes[0]` (`probe_login_page`) | `validation.status` | `pending` | **`verified`** |
| | `control_state_ids` | `["rc143","rc144"]` | `["d105_rc143_positive","d105_snappymail301_wrong_product"]` |
| | `artifact_refs` | pilot `http-verification.txt` (status-only) | the two `controls-d105/captures/CVE-2020-12625/*` dirs |
| | `note` | "artifact only recorded status…" | D-105 note: identity pair, Roundcube 1.4.3 tokens ×7/×7/×1 vs SnappyMail 3.0.1 0 hits, identity-only (no 1.4.3/1.4.4 discrimination) |

Preamble: one `Amendment 2026-11-23 (D-105 ACCEPTED, execution)` block recording the two
flips, the untouched fields, the refused 28000 probe and the superseded hash.

**Structured proof (test-enforced):** parsing both files as YAML yields 11 leaf
differences, every one inside those two `validation` blocks; `request`, `maps_to`,
`interpret` (`true_when`/`false_when`/`ambiguity_when`/`otherwise`) and every other
probe/block are byte-identical. Status counts move `verified 30→32`, `pending 26→24`,
`needs_control` unchanged.

**Not touched:** `probe_async_handler` (CVE-2024-28000, still `pending` — 200 on both
6.3.0.1 and 6.4, no discriminating pair) and every CVE-2023-32243 probe (deep-equal to
the archive).

### Pin updates (files that asserted the old hash)

| file | change |
|---|---|
| `adapters/knowledge.py` | `MAPPING_SHA256` → new + docstring hash |
| `experiments/methods/harness.py` | `MAPPING_SHA256` → new (2 occurrences) + amendment comment |
| `experiments/methods/build_inputs.py` | `MAPPING_SHA256` → new + amendment comment |
| `arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py` | `MAPPING_SHA256` → new (builder sha `c38001c8…` → `21585e1b…`; no manifest built) |
| tests | `test_phase13` (constant), `test_phase14` (inline), `test_phase15/16/17/19/20/28` (ANCHORS), `test_phase18` (ANCHORS), `test_phase9` (2 inline), `test_phase39` (constant), `test_phase47` (frozen-anchor assert) |
| prose only | `adapters/live.py`, `adapters/post_pins.py` (×2), `runtime/observation_goal.py`, `runtime/policy.py`, and the docstrings in `test_phase13/18/19` |

**Not** touched on purpose (dated evidence must keep the hash it was recorded
against): `builders-saved/*`, `arm-s-collect-1*/scripts/*`, `arm-s-topup*/scripts/*`,
`ingress-pilot-*/run_pilot_methods.py`, `offline-review/6553-verifier/*` (its trial
overlay is a 2026-11-10 derivation record), `readiness/*`, `tmp/build_live_contract_v5.py`,
the Arm-S collection records under `experiments/arm-s/**`, and the frozen live/nuclei/
replay contracts.

### Method inputs (deliberate non-action)

`experiments/methods/data/{cases,observations,advisory_ranges}.json` were **not**
regenerated. They are frozen benchmark inputs and belong to the `02eede51…`
generation. This amendment **cannot change their values**: neither promoted probe has
an entry in `VERIFIED_EXTRACTORS`, so a flip to `verified` only changes the
`unobserved[]` status/reason text (never an `observed` value). Regenerating them is a
separate, recorded step before any Arm S/U baseline re-derivation.

## 2. D-106 — 6340 snapshot amendment (applied)

| file (new, under `data/public-snapshot/CVE-2019-6340/`) | sha256 |
|---|---|
| `public-docs.json` (manifest: 3 docs, url+revision+pin) | `a58a4732d481363f655daaf6ae6e8059e96aedd44475e77c01fa6d24914d64aa` |
| `jsonapi.routing.yml` | `5278e08b65c8bb1c20f781604b541bc5b06ab1e9c8576f38516b458f571daf38` |
| `src/Routing/Routes.php` | `0d018b9a5cc9b9935d6e51954ea6c6bb0a060d215f572d4569e720a55faed8f1` |
| `src/Controller/EntryPoint.php` | `9e978cd01aaba6283b445239291337de7e1e39c24ac53730b253d9989314bc3b` |

Source: the official contrib release `jsonapi-8.x-1.24` already stored at
`experiments/pilot-3cve/releases/jsonapi-8.x-1.24.tar.gz`
(sha256 `141bcabf80c9084699f1dc7b23a6303ee53042f0abcf42c46e2aac279a116e30`) — the module
the lab deployed for 8.6 under D-014.

`config/observation-surfaces/CVE-2019-6340.json` (sha256 `acad84a7…`) gained, for
`drupal8_jsonapi_entry_point`, two verbatim `endpoint` quotes
(`// Collection route like \`/jsonapi/node/article\`.`,
`$routes->add('jsonapi.resource_list', static::getEntryPointRoute(...))`) and one
`response_signal` quote (`CacheableJsonResponse(['data' => [], 'links' => $urls, …])`),
keeping the advisory `check_scope` quote. The surface stays `GET` / `read_only` /
`unauth`; `READ_ONLY_CONDITION_ALLOWANCE` is unchanged (`/node/1`, `/jsonapi`,
`/jsonapi/node/article`).

**Measured result (offline):** `collect_sources("CVE-2019-6340")` →
`public_docs` 3 docs / **0 drops**; `has_cve_description=True`,
`has_supported_observation=True`, `sufficient=True`, `reasons=[]`; kept surface
`drupal8_jsonapi_entry_point` (roles `endpoint`, `response_signal`, `check_scope`);
`p_rest_module_on` surface **still dropped** with
"evidence does not document ['endpoint','response_signal']".

**Consequence (intended, not measured):** the real 6340 case's D-106 trigger now
applies with `condition=p_jsonapi_route_on` (the REST condition records its reason),
so a `--generation on` run of an approved 6340 case will actually call the drafter.
That is the D-106 point; its effect on a verdict is **not** measured here.

**Expected (unmeasured) effect of the D-105 flips.** The G7 gate can now return
True/False for `p_comments_open_on_post` (3440) and `p_product_roundcube` (12625) from
those recon probes, where it previously forced `Unknown`. A run that dispatches them
can therefore move `P_i`/`B` on the 3440 cases (`dkg`, `8r5`) and the identity of the
12625 cases (`8a9`, `e5d`). Nothing was measured: no targeted run and no benchmark was
executed, and the frozen method inputs are unchanged (§1). This is the delta the
user's targeted measure is meant to observe.

**Recorded assumption / open bookkeeping:** adding files to
`data/public-snapshot/CVE-2019-6340/` amends the D-026/D-027 snapshot. The user
instructed the apply; the snapshot `manifest.json`/`manifest.md` were **not**
regenerated. `experiments/public-snapshot/verify_snapshot.py --dir data/public-snapshot`
now reports `92 artifacts checked / 0 hash mismatches / 0 missing / 4 unlisted`
(the four new files), exit 0. Regenerating the snapshot manifest is the remaining
recorded step. The REST vector needs a public doc or a development-capture allowance
(a separate decision) — `/rest/` remains wrong for Drupal 8.

## 3. Tests

New `tests/test_phase48_mapping_amendment.py` (**16 tests**): archive byte-identity;
every live pin follows; preamble chain; the two probes verified + capture-citing; the
`interpret`/request fields byte-identical to the archive; the structured diff confined
to the two validation blocks; 28000/32243 unchanged; status counts; knowledge view;
each cited capture dir verifies against its own `SHA256SUMS` and `meta.json`
(GET/200/0 redirects/complete body); the note's body hashes are the real bytes; the
6340 public-docs manifest pins; surface quotes verbatim against the pinned docs; the
REST drop; read-only/loopback surface + allowance paths.

Updated: `test_phase47` (D-105 guard now "2 verified / 28000 pending"; the 6340 packet
test now asserts sufficient + jsonapi kept), `test_phase18` (its 2026-11-10 trial
overlay keeps its dated mapping hash; the test now checks the archive instead of
demanding the overlay track every later amendment), and the hash pins listed in §1.

Full suite: **990 passed / 3 failed in 838.5 s** (`python3 -m pytest -q`, final run after the post-run doc/comment edits; an earlier full run gave the same 990/3 in 748.3 s).  The three failures are exactly the
known pin-drift tests, now additionally carrying the mapping + snapshot amendment:

* `test_phase27_d087_campaign_freeze.py::test_campaign_manifest_hashes_still_match_the_workspace`
* `test_phase29_d087_label_free_cases.py::test_1d_every_pinned_code_file_still_exists_and_hashes_to_its_pin`
* `test_phase29_d087_label_free_cases.py::test_2g_manifest_is_reproducible_from_its_builder`

No functional failure: they fail because the d099 manifest still pins the pre-amendment
code bytes, the `02eede51…` mapping, and the old builder sha (`c38001c8…`).  A new
manifest revision repairs them; that is **not** part of this pass.  `adapters/post_pins.py`
was kept byte-identical on purpose (its only needed change was prose), so it is **not**
part of the drift.

## 4. Not done

No manifest build (the d099 manifest still describes the pre-amendment code/mapping);
no method-input regeneration; no snapshot-manifest regeneration; no lab/API/benchmark;
no commit.

## 5. Changed files (sha256)

| file | sha256 |
|---|---|
| `notes/collector-mapping-30cve.md` | `611bfb87730ec89bbed90c565a1bb20599720c5092fd36d2bfe18aa6d663db21` |
| `notes/archive/collector-mapping-30cve-D047-02eede51-superseded-2026-11-23.md` (new) | `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` |
| `config/observation-surfaces/CVE-2019-6340.json` | `acad84a748e08f3f3490adda69256c14f960921ef93d9cbce6cf50b7cd62aeca` |
| `data/public-snapshot/CVE-2019-6340/public-docs.json` (new) | `a58a4732d481363f655daaf6ae6e8059e96aedd44475e77c01fa6d24914d64aa` |
| `data/public-snapshot/CVE-2019-6340/{jsonapi.routing.yml,src/**}` (3 new) | pins in §2 |
| `adapters/knowledge.py` | `8513bd398f081eb997d670d2979b20ec73b4630ece40f58a607ec773d79b67da` |
| `arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py` | `21585e1b925ce9dfc5cd064adcbf838b7f0aeb32450c8995ac2e577c0a677ed7` |
| `experiments/methods/harness.py` | `53ea1e6c55f5ef09090b26dc98c2aae90674cabe4b0151504a597a0d4111d564` |
| `experiments/methods/build_inputs.py` | `997ef83b370a69fdb1ab982ba878518689645f1bb7a2023a9c32ae12f89df804` |
| `tests/test_phase48_mapping_amendment.py` (new) | `fe68509b91db66eae0ad1e0b1b41e8a3d6173fe2b34939a06cfd8a262f4cb70c` |
| test pin files (12) + `runtime/*`/`adapters/*` prose | see §1 |
| `adapters/post_pins.py` | `d84e7d250e258231265142574051ead693a7d6ec0e9fdc8193d02f0bd6eab32a` (**unchanged** — comment reverted to keep the contract pin stable) |
| `tests/test_phase47_g7_promotion_trigger.py` | `a5dd6703792da2253f7d4246e00136fef588215a97068dd158db2fa1806993ed` |
