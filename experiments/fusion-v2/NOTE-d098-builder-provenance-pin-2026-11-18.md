# NOTE — builder-provenance pin for the D-097 candidate2 (2026-11-18)

**Status: offline implementation + verification record. D-098 remains PROPOSED.** This
note reports a new *candidate* manifest, two new offline scripts and a saved copy of the
stage-1 builder. It contains no measurement, no capture, no API call, no lab/benchmark
run and no interpretation of a research outcome. Nothing under `context/`, `legacy/` or
any historical/frozen manifest, raw artifact or ground truth was edited.

Motivation (open item §5.1 of `NOTE-d098-toctou-and-candidate-manifest-2026-11-18.md`):
the campaign freeze builder `build_freeze_manifest_n63_campaign.py` is **not** pinned by
any manifest — it sits outside `code.files` — so the candidate `c6f00dc3…` could not be
regenerated once the builder changed. That is the `980a7332…` loss mode one level up.

---

## 1. What was added (paths, hashes)

| path | sha256 | role |
|---|---|---|
| `arm-u/benchmark-n63/freeze-manifest-n63-campaign-d097-candidate2-2026-11-18.json` | `381a9c59f0eed2209de2c6b464231190dc286a49e24032a4c986df953afa4804` | **new candidate** (not a freeze) |
| `arm-u/benchmark-n63/builders-saved/build_freeze_manifest_n63_campaign.de52a53f377e.py` | `de52a53f377e8edd156b9fe84a716330652954d5a5e4154e46c3dcbcd869e498` | byte-for-byte saved copy of the **stage-1 builder** (identical to the live builder) |
| `arm-u/benchmark-n63/build_candidate2_with_build_provenance.py` | `e4020e7d4b140e09f39c76490cff007017809bfc566932dbba70fec6da7f9b97` | **stage 2**: runs stage 1 from the saved bytes and re-emits it with `build_provenance` + `derived_from_candidate` |
| `arm-u/benchmark-n63/verify_build_provenance.py` | `46b97be9e69093ac6dfc306a5c6f8b0587d4e3082c1a5ded6650a984860309b7` | independent **stdlib-only verifier** (reader; its hash is not embedded) |

Unchanged on disk (checked this turn):

| path | sha256 |
|---|---|
| `freeze-manifest-n63-campaign-d096-2026-11-18.json` | `301ab29b589d15b2fd4e0ca5465be4a8d3c6c81446f380c8f69311be328b717e` |
| `freeze-manifest-n63-campaign-d097-candidate-2026-11-18.json` | `c6f00dc331607319f615be28a2f8d1903191b17da97ce4a10d76b4af56b0801c` |
| `build_freeze_manifest_n63_campaign.py` | `de52a53f377e8edd156b9fe84a716330652954d5a5e4154e46c3dcbcd869e498` (**not modified**) |

The stage-1 builder was **not** edited. Stage 2 was kept as a separate script so the
bytes that generated `c6f00dc3…` stay exactly `de52a53f…`.

---

## 2. `build_provenance` (new top-level key, verbatim values)

| field | value |
|---|---|
| `builder_path` | `experiments/fusion-v2/arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py` |
| `builder_sha256` | `de52a53f377e8edd156b9fe84a716330652954d5a5e4154e46c3dcbcd869e498` |
| `builder_in_code_files` | `false` (this is why the block exists) |
| `saved_builder_path` | `experiments/fusion-v2/arm-u/benchmark-n63/builders-saved/build_freeze_manifest_n63_campaign.de52a53f377e.py` |
| `saved_builder_sha256` | `de52a53f…` (equal to `builder_sha256`; enforced by the verifier) |
| `build_chain` | stage 1 = builder `de52a53f…`; stage 2 = `build_candidate2_with_build_provenance.py` `e4020e7d…`; stage 2.5 = the verifier (reader, not pinned in the manifest) |
| `python_version` | `3.13.12 (main, Feb  4 2026, 15:06:39) [GCC 15.2.0]` |
| `pyyaml_version` | `6.0.3` |
| `inputs` | **75 entries**: 66 files (each re-hashed from disk when the block was written) + 9 trees |

`inputs` composition: every pin the builder reads in a `path`/`sha256`,
`template_path`/`template_sha256` or path→sha256-map shape (registry anchors d069/d069
fix-v1/d080, live contract, nuclei overlay, post pins + adapter, catalog, mapping,
`cases.json` / `cases-label-free.json`, recipe + runner, campaign runner files, scorer,
the 17 nuclei templates + the derived 41773 template, the 6 skill files, the d097 test
support + fixture + phase39 test, the offline-review documents and aggregator), plus the
two reads with no other pin (`config/agents.example.yaml`, the stock
`templates/CVE-2021-41773.yaml`). Tree entries cover the per-file code/test pins:
`code_tree`, 7 `code.subtrees.*` and the `tests` tree — those per-file hashes are
byte-identical to `derived_from_candidate.code` (checked by the verifier).

`build_params` (effective, as recorded): `--at 2026-11-12T00:00:00Z`,
`--frozen-at 2026-11-18T00:00:00Z`, `--model deepseek-flash`,
`--drafter-model deepseek-flash` (all six model ids asserted to be `deepseek-flash`
from the stage-1 output), `--force` not used, `--out <temp file>`. The output path is
**content-independent** — the builder never records it — which is why two temp rebuilds
must produce the same bytes; stage 1 executes the **saved** bytes compiled with
`__file__ = builder_path`, so the builder's repo-relative roots are unchanged while the
executed bytes are the pinned copy.

`derived_from_candidate`: `path` = the `c6f00dc3…` candidate, `sha256` =
`c6f00dc331607319f615be28a2f8d1903191b17da97ce4a10d76b4af56b0801c`, plus the declared
diff scope.

---

## 3. Diff `c6f00dc3…` → candidate2 (complete)

```
@@ -185,6 +185,742 @@      + "build_provenance": { … }
@@ -1286,6 +2022,18 @@    + "derived_from_candidate": { … }
@@ -1306,7 +2054,7 @@     - / + "frozen_at_note": … (appended one sentence)
@@ -2191,7 +2939,7 @@     - / + "revision": "rev-d097-candidate-2026-11-18" -> "rev-d097-candidate2-2026-11-18"
```

2 removed lines (both replaced), 0 keys removed, 2 keys added. `code` (67 code files +
72 test files), `previous_revision` (d096 `301ab29b…` **with the verbatim
`provenance_gap`**), cohort, catalog, overlay, contracts, recipe, policy, measurement
rows and the 25213 status are unchanged — the stage-2 script refuses to write if any
other key differs at any depth, and the verifier re-checks the same predicate.

---

## 4. Verification (real commands, real output)

### 4.1 Verifier on the committed candidate2

```
$ python3 experiments/fusion-v2/arm-u/benchmark-n63/verify_build_provenance.py
PASS C1: freeze-manifest-n63-campaign-d097-candidate2-2026-11-18.json sha256 381a9c59… carries build_provenance (75 inputs)
PASS C2: live builder …/build_freeze_manifest_n63_campaign.py still hashes to de52a53f…
PASS C3: saved builder bytes hash to the pinned de52a53f…
PASS C4: stage-2 annotator …/build_candidate2_with_build_provenance.py hashes to e4020e7d…
PASS C5: derived from …/freeze-manifest-n63-campaign-d097-candidate-2026-11-18.json (c6f00dc3…); code section identical (67 code files, 72 test files); diff is exactly +build_provenance +derived_from_candidate ~revision ~frozen_at_note
PASS C6: 66 file inputs still hash to their recorded sha256; 9 tree inputs recorded (…)
PASS C7.1: rebuild #1 into /tmp/verify-candidate2-1-zkkyf151/candidate2.json is byte-identical (381a9c59…)
PASS C7.2: rebuild #2 into /tmp/verify-candidate2-2-2n0d9j36/candidate2.json is byte-identical (381a9c59…)
PASS C7: two independent temp rebuilds from the saved builder bytes are byte-identical to the committed manifest (381a9c59…)
VERIFIER verify_build_provenance.py sha256 46b97be9… (reader only: its hash is not embedded in the manifest)
ALL CHECKS PASSED
$ echo $?
0
```

### 4.2 One byte flipped in a copy of the saved builder → rejected before running

```
$ cp builders-saved/build_freeze_manifest_n63_campaign.de52a53f377e.py /tmp/opencode/tamper/builder_tampered.py
$ # one byte flipped at offset 207 (e -> E)
$ sha256sum /tmp/opencode/tamper/builder_tampered.py
15eae9156f0ab084a8438861b21838863d7fbb80007abf1009329e4becc828ec  /tmp/opencode/tamper/builder_tampered.py
$ python3 …/verify_build_provenance.py --saved-builder /tmp/opencode/tamper/builder_tampered.py
PASS C1: … sha256 381a9c59… carries build_provenance (75 inputs)
PASS C2: live builder … still hashes to de52a53f…
FAIL C3: saved builder drift at /tmp/opencode/tamper/builder_tampered.py: sha256 15eae915… != pinned de52a53f… (builder_sha256 de52a53f…). Refusing to execute it.
$ echo $?
4
```

### 4.3 Live builder path edited → fail closed (the C2 guard, requirement 4)

```
$ cp …/build_freeze_manifest_n63_campaign.py /tmp/opencode/tamper/live_builder_edited.py
$ printf '\n# a later edit to the builder\n' >> /tmp/opencode/tamper/live_builder_edited.py
$ python3 …/verify_build_provenance.py --builder /tmp/opencode/tamper/live_builder_edited.py
PASS C1: …
FAIL C2: builder drift at experiments/fusion-v2/arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py: sha256 320bfd9b… != pinned de52a53f…. This revision's provenance no longer describes the builder on disk — do NOT re-emit it under this provenance; record a new revision instead.
$ echo $?
3
```

`--allow-builder-drift` downgrades C2 to a printed `WARNING` and skips C7; it is never
silent and is never the default.

### 4.4 Stage-2 scope guards

```
$ python3 …/build_candidate2_with_build_provenance.py
ABORT (2): refusing to overwrite …/freeze-manifest-n63-campaign-d097-candidate2-2026-11-18.json: pass --force to re-generate candidate2
$ python3 …/build_candidate2_with_build_provenance.py --out …/freeze-manifest-n63-campaign-d097-candidate-2026-11-18.json --force
ABORT (2): refusing to write the base candidate (c6f00dc3…): this step only emits a NEW artifact
```

### 4.5 Tests (offline, WSL2, Python 3.13.12)

| run | command (abridged) | result |
|---|---|---|
| manifest/runner suites vs **d096** (unchanged historical baseline) | `pytest tests/test_phase26… test_phase27… (both) test_phase28… test_phase29… test_phase30… test_phase36… test_phase38… test_phase40… -q` | **168 passed, 3 failed** — the same three historical failures recorded before this turn |
| phase27 + phase29 → **candidate2** (scratch plugin outside the workspace rebinds `MANIFEST_PATH`) | `PYTHONPATH=/tmp/opencode pytest test_phase27_d087_campaign_freeze.py test_phase29_d087_label_free_cases.py -q -p repoint_manifest_candidate2` | **32 passed, 1 failed** |

The single failure against candidate2 is
`test_phase29…::test_2g_manifest_is_reproducible_from_its_builder`, which runs **stage 1
only** and compares the result to `MANIFEST_PATH`; stage 1 alone yields `c6f00dc3…`, so
the test cannot pass for a manifest that also carries the stage-2 block. The equivalent
proof for candidate2 is verifier C7 (two full two-stage rebuilds, byte-identical). No
pinned test file was edited (that would change `code.tests_files`).

---

## 5. Open items (reported, not fixed)

1. **candidate2 is a candidate.** D-098 is still PROPOSED; promoting it (and repointing
   phase27/phase29 / the campaign runner at it) is a separate, later step. `phase27` and
   `phase29` still point at the d096 manifest.
2. `test_phase29…::test_2g_manifest_is_reproducible_from_its_builder` runs stage 1 only;
   if a future revision is built in two stages, that test needs to run the pinned
   two-stage chain (i.e. a test edit = a pin change) or the manifest needs a
   `reproduce` command the test can execute.
3. The saved builder copy is byte-identical to the live builder today. A future *edit* to
   the builder leaves the saved copy as the historical pin (intended), and from then on
   C2 fails closed until a new revision records the new hash.
4. `build_provenance.python_version` / `pyyaml_version` make the rebuild check
   environment-sensitive: a different Python build or PyYAML version will change those
   two strings and therefore the rebuilt bytes. That is deliberate (the pin names the
   environment it was built in), but it means cross-machine verification needs the same
   interpreter/PyYAML.

## 6. Not done (scope guard)

No API call, no SSH/lab/capture, no pilot, no benchmark/`N=63` run, no network. No
frozen or historical artifact was modified or rewritten; no non-candidate manifest was
built; the stage-1 builder bytes were not edited.
