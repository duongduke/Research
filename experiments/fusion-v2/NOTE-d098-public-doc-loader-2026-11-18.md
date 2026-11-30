# NOTE — D-098 (PROPOSED) public-documentation ingestion, offline loader change (2026-11-18)

**Status: implementation only. D-098 remains PROPOSED.** This note reports an offline
code/test change; it contains no measurement, no capture, no pilot result and no
interpretation of a research outcome. Nothing under `context/` was edited.

Scope (as delegated): add a `public_doc` source kind to the observation-surface packet
loader for identity/version observations. **Not touched:** advisory/NVD/CPE
affected-range logic, the gate, the claim oracle, admission, the frozen mapping, the
d096 (and every earlier) manifest/raw/ground truth, `legacy/`, or any benchmark output.

## 1. What changed

| path | change |
|---|---|
| `experiments/fusion-v2/runtime/template_research.py` | `collect_sources()` now loads a per-CVE, SHA256-pinned public-documentation manifest (`<cve_snapshot_dir>/public-docs.json`) and adds each verified doc as a `public_doc` artifact; the result gains a `public_docs` record. New helpers: `_empty_public_docs()`, `_resolve_public_doc_path()`, `_load_public_docs()`. New constants: `PUBLIC_DOCS_FILENAME = "public-docs.json"`, `PUBLIC_DOCS_SCHEMA = "fusion-v2/public-docs-1"`. |
| `experiments/fusion-v2/tests/test_phase40_d098_public_doc.py` | new offline suite (13 tests, synthetic packets in `tmp_path`). |
| `experiments/fusion-v2/tests/fixtures/d098/` | a shipped **synthetic, non-control** example packet + README (see §6). |

`runtime/observation_goal.py` was **not** modified: `_verify_evidence()` already checks
the allowlist and the verbatim quote, and the pin is now enforced *before* a doc can
enter `allowed_artifacts`, so no change was needed there. Its hash still matches the
d096 pin (`fb674057…`).

### Verification order (requirement 2)

1. `_load_public_docs()` reads the manifest entry, resolves the file **inside this CVE's
   snapshot dir only**, reads the bytes and compares `sha256(bytes)` with the pin.
2. Only on a match is a `public_doc` artifact appended, so only then can the path appear
   in `allowed_artifacts` passed to `load_observation_surfaces()`.
3. `load_observation_surfaces()` then checks the surface quote as a verbatim substring.

A doc with changed bytes is therefore rejected even when every quoted sentence is still
present (`test_changed_bytes_with_the_quote_intact_are_dropped_by_the_pin`), and when
both the bytes and the quote are wrong the recorded reason is the pin, not the quote
(`test_the_sha_pin_is_checked_before_the_quote`).

### Description vs observation (requirements 1, 3)

`public_doc` is descriptive only:

* `has_cve_description` still requires a real advisory + NVD/CPE range; a valid pinned
  doc cannot create it (`test_a_public_doc_never_satisfies_has_cve_description`).
* Doc-drop reasons go into `public_docs.dropped`/`public_docs.reasons`, **not** into the
  packet `reasons`, so a broken optional doc cannot invalidate the CVE description.
* The packet with no manifest (or `"docs": []`) is byte-for-byte identical to the
  pre-change output apart from the new `public_docs` key
  (`test_a_packet_without_a_public_docs_manifest_is_unchanged`, which also asserts the
  pre-D-097 path — advisory-quoted surface kept, artifact kinds `advisory/nvd/cpe`).

## 2. Manifest schema (`<cve_snapshot_dir>/public-docs.json`)

```json
{
  "schema": "fusion-v2/public-docs-1",
  "cve_id": "CVE-1900-0001",
  "packet_kind": "test-fixture",
  "docs": [
    {
      "file": "docs/generator-meta.md",
      "url": "https://example.invalid/docs/generator-meta",
      "revision": "synthetic-example-1",
      "sha256": "<64 hex: the pin>",
      "product": "ExampleProduct",
      "release": "0.0.0"
    }
  ]
}
```

### Schema details decided by the engineer — please confirm

1. **Manifest location:** `<cve_snapshot_dir>/public-docs.json`, one per CVE, mirroring
   `observation-surfaces.json`. Not a global inventory.
2. **`schema` is required** and must equal `fusion-v2/public-docs-1`; any other value
   drops the whole file with a reason (no guessing at a future format). `cve_id` is
   optional but, when present, must match the requested CVE (otherwise the whole file is
   refused), like the surface-file guard.
3. **`file` is relative to the CVE snapshot dir**; absolute paths, `..` escapes and
   symlinks resolving outside it are rejected. Sub-directories are allowed
   (`docs/x.md`).
4. **`sha256` is required** (64 hex, case-insensitive). An unpinned entry is never
   loaded. Compared against the literal file bytes.
5. **`url` is not required on its own:** an entry must carry at least one of `url` or
   `revision`, so every doc has a traceable public attribution.
6. **Duplicates:** the first entry for a resolved path wins; later duplicates are
   dropped with a reason (deterministic, order is the manifest order).
7. **`public_docs.docs[].file` in the returned record** is the *resolved repo-relative*
   path (same convention as `artifacts[].path`), not the manifest's literal string.
8. **Prompt:** the doc body is **not** copied into `brief`/the drafter prompt; only the
   surface's verified quotes travel (via the observation goal), which keeps the prompt
   bounded. If the researcher wants a bounded excerpt in `brief` (like
   `MAX_ADVISORY_CHARS`), that is a separate change.
9. **`public_doc` artifacts carry** `kind`, `path`, `sha256`, `bytes` (as before) plus
   `url`, `revision`, `pinned_sha256`, `manifest`, `product`, `release`.

## 3. Diff (`runtime/template_research.py`)

```diff
--- a/experiments/fusion-v2/runtime/template_research.py
+++ b/experiments/fusion-v2/runtime/template_research.py
@@ -81,6 +81,8 @@
     "CONTRACT_SCHEMA",
     "SOURCE_ROOTS",
     "CASE_README_ROOT",
+    "PUBLIC_DOCS_FILENAME",
+    "PUBLIC_DOCS_SCHEMA",
     "DraftResearchError",
     "MockTemplateDrafter",
     "collect_sources",
@@ -114,6 +116,18 @@
 MAX_README_CHARS = 3000
 MAX_TOTAL_CHARS = 16000
 
+#: D-098 §"loader" — the per-CVE **public-documentation manifest**.
+#:
+#: Vendor/API documentation is *descriptive* material (where and how a public
+#: HTTP response carries an identity/version fact).  It is never discovered by
+#: globbing the snapshot directory: only the files listed in this manifest are
+#: read, and only when their bytes still hash to the pinned ``sha256``.  A
+#: manifest entry that is missing, out of the CVE directory or off-pin is
+#: dropped with a reason and never enters the packet allowlist.
+PUBLIC_DOCS_FILENAME = "public-docs.json"
+PUBLIC_DOCS_SCHEMA = "fusion-v2/public-docs-1"
+_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
+
 #: The draft shape the gate requires.  Validation happens **before** any evaluator
 #: fixture is injected (D-085 §1), so a missing block is a schema error, not a gate
 #: result.
@@ -425,6 +439,164 @@
     return out
 
 
+def _empty_public_docs() -> dict:
+    return {
+        "schema": PUBLIC_DOCS_SCHEMA,
+        "found": False,
+        "path": None,
+        "sha256": None,
+        "docs": [],
+        "dropped": [],
+        "reasons": [],
+    }
+
+
+def _resolve_public_doc_path(directory: Path, declared: str):
+    """``(path, reason)`` for one manifest ``file`` value (relative to ``directory``)."""
+    declared = str(declared or "").strip()
+    if not declared:
+        return None, "public-doc entry has no `file`"
+    candidate = Path(declared)
+    if candidate.is_absolute() or declared.startswith(("/", "\\")):
+        return None, f"public-doc file {declared!r} must be relative to the CVE snapshot dir"
+    try:
+        root = Path(directory).resolve()
+        resolved = (Path(directory) / candidate).resolve()
+    except OSError:
+        return None, f"public-doc file {declared!r} cannot be resolved"
+    try:
+        resolved.relative_to(root)
+    except ValueError:
+        return None, (
+            f"public-doc file {declared!r} escapes the CVE snapshot dir ({root.name})"
+        )
+    if not resolved.is_file():
+        return None, f"public-doc file {declared!r} is missing from the CVE snapshot dir"
+    return resolved, None
+
+
+def _load_public_docs(directory: Path, cve_id: str, *, repo_root: Path):
+    """Load the pinned public-documentation manifest for one CVE snapshot dir.
+
+    D-098 (PROPOSED) §"loader": the packet may *cite* public documentation only
+    through an explicit, human-editable manifest (``public-docs.json``) whose
+    entries carry the file path, a public URL/revision and the expected
+    SHA256.  Returns ``(artifacts, report)``.
+
+    Order of verification matters: the bytes on disk are hashed **first**; only
+    an entry whose digest equals the pin becomes a ``public_doc`` artifact and
+    therefore enters ``allowed_artifacts``.  Only after that may
+    :func:`runtime.observation_goal.load_observation_surfaces` accept a surface
+    quote that is a verbatim substring of the doc.  A missing, out-of-scope or
+    off-pin entry is dropped with a reason and never read as evidence.
+
+    The result is purely additive: no manifest (or an empty ``docs`` list)
+    contributes nothing, so a packet without one behaves exactly as before.
+    ``public_doc`` is a *descriptive* source, so it is not part of the
+    advisory/range test that sets ``has_cve_description``.
+    """
+    report = _empty_public_docs()
+    manifest_path = Path(directory) / PUBLIC_DOCS_FILENAME
+    if not manifest_path.is_file():
+        return [], report
+    report["found"] = True
+    try:
+        report["path"] = str(manifest_path.resolve().relative_to(Path(repo_root).resolve()))
+    except ValueError:
+        report["path"] = str(manifest_path)
+    raw = manifest_path.read_bytes()
+    report["sha256"] = _sha256_bytes(raw)
+    try:
+        document = json.loads(raw.decode("utf-8"))
+    except (OSError, ValueError) as exc:
+        report["reasons"].append(f"public-docs manifest is not valid JSON: {exc}")
+        return [], report
+    if not isinstance(document, dict) or not isinstance(document.get("docs"), list):
+        report["reasons"].append(
+            "public-docs manifest must be a mapping with a `docs` list"
+        )
+        return [], report
+    declared_schema = str(document.get("schema") or "").strip()
+    if declared_schema != PUBLIC_DOCS_SCHEMA:
+        # An unknown revision of the manifest is not guessed at: no doc is read.
+        report["reasons"].append(
+            f"public-docs manifest schema {declared_schema!r} is not {PUBLIC_DOCS_SCHEMA!r}"
+        )
+        return [], report
+    declared_cve = str(document.get("cve_id") or cve_id).strip().upper()
+    if declared_cve != str(cve_id).strip().upper():
+        report["reasons"].append(
+            f"public-docs manifest is for {declared_cve!r}, not {str(cve_id).upper()!r}"
+        )
+        return [], report
+
+    artifacts: List[dict] = []
+    seen_files = set()
+    for index, entry in enumerate(document.get("docs") or []):
+        if not isinstance(entry, dict):
+            report["dropped"].append({"index": index, "reason": "entry must be a mapping"})
+            continue
+        declared_file = str(entry.get("file") or "").strip()
+        expected = str(entry.get("sha256") or "").strip().lower()
+        if not _SHA256_HEX_RE.match(expected):
+            report["dropped"].append({
+                "file": declared_file,
+                "reason": "public-doc entry needs a 64-hex `sha256` pin "
+                          "(an unpinned document is never loaded)",
+            })
+            continue
+        if not (str(entry.get("url") or "").strip() or str(entry.get("revision") or "").strip()):
+            report["dropped"].append({
+                "file": declared_file,
+                "reason": "public-doc entry needs a public `url` or a `revision`",
+            })
+            continue
+        path, reason = _resolve_public_doc_path(directory, declared_file)
+        if path is None:
+            report["dropped"].append({"file": declared_file, "reason": reason})
+            continue
+        try:
+            relative = str(path.relative_to(Path(repo_root).resolve()))
+        except ValueError:
+            relative = str(path)
+        if relative in seen_files:
+            report["dropped"].append({
+                "file": declared_file,
+                "reason": f"duplicate public-doc entry for {relative!r} (first entry wins)",
+            })
+            continue
+        data = path.read_bytes()
+        actual = _sha256_bytes(data)
+        if actual != expected:
+            report["dropped"].append({
+                "file": declared_file,
+                "reason": (f"public-doc sha256 mismatch for {relative!r}: "
+                           f"pinned {expected}, bytes hash to {actual}"),
+                "pinned_sha256": expected,
+                "actual_sha256": actual,
+            })
+            continue
+        seen_files.add(relative)
+        artifact = _read_artifact(path, "public_doc", repo_root=repo_root)
+        artifact.update({
+            "url": str(entry.get("url") or ""),
+            "revision": str(entry.get("revision") or ""),
+            "pinned_sha256": expected,
+            "manifest": report["path"],
+            "product": str(entry.get("product") or ""),
+            "release": str(entry.get("release") or ""),
+        })
+        artifacts.append(artifact)
+        report["docs"].append({
+            "file": relative,
+            "url": artifact["url"],
+            "revision": artifact["revision"],
+            "sha256": actual,
+            "bytes": artifact["bytes"],
+            "product": artifact["product"],
+            "release": artifact["release"],
+        })
+    return artifacts, report
 
 
 def collect_sources(
@@ -438,8 +610,9 @@
 ) -> dict:
     """Collect the stored public sources for one CVE (no labels, no benchmark data).
 
-    Returns ``{"cve_id", "artifacts", "missing", "reasons", "sufficient", "brief",
-    "has_cve_description", "has_supported_observation", "observation_surfaces"}``.
+    Returns ``{"cve_id", "artifacts", "missing", "public_docs", "reasons",
+    "sufficient", "brief", "has_cve_description", "has_supported_observation",
+    "observation_surfaces"}``.
 
     D-097 §2 splits two things the old single ``sufficient`` flag conflated:
 
@@ -453,6 +626,13 @@
     ``sufficient`` is now their conjunction: advisory + range alone is *not* an
     observation, and the caller must keep the branch ``pending`` with the reason
     instead of letting the model invent an endpoint or a version.
+
+    D-098 (PROPOSED) adds one further stored source kind, ``public_doc``: vendor /
+    API documentation listed explicitly in ``<CVE>/public-docs.json`` and pinned by
+    SHA256.  It is **descriptive** (where/how a public response carries an
+    identity or version fact), so it never counts towards ``has_cve_description``;
+    an off-pin or unlisted file is dropped before it can enter
+    ``allowed_artifacts`` and therefore before any surface may quote it.
     """
     repo_root = Path(repo_root)
     roots = [Path(root) for root in (source_roots or SOURCE_ROOTS)]
@@ -471,6 +651,7 @@
     }
 
     cohort = next((root for root in roots if (root / cve_id).is_dir()), None)
+    public_docs = _empty_public_docs()
     if cohort is None:
         missing.append(
             "no stored public snapshot directory for this CVE under "
@@ -529,6 +710,11 @@
         else:
             missing.append("no stored CPE/version range for this CVE")
 
+        # D-098: pinned public documentation (descriptive; never a range source).
+        doc_artifacts, public_docs = _load_public_docs(
+            directory, cve_id, repo_root=repo_root)
+        artifacts.extend(doc_artifacts)
+
     if include_case_readme:
         readme = Path(case_readme_root or CASE_README_ROOT) / cve_id / "README.md"
         if readme.exists():
@@ -580,6 +766,7 @@
         "cve_id": cve_id,
         "artifacts": artifacts,
         "missing": missing,
+        "public_docs": public_docs,
         "reasons": all_reasons if not (has_cve_description and has_supported_observation) else [],
         "description_reasons": reasons,
         "has_cve_description": has_cve_description,
```

## 4. Tests

Environment: WSL2 Linux `6.18.58.1-microsoft-standard-WSL2` x86_64, `Python 3.13.12`,
`pytest 9.0.2`, run from `experiments/fusion-v2` (offline; synthetic packets only, no
network, no provider call, no lab).

```
$ python -m pytest tests/test_phase40_d098_public_doc.py -q
13 passed in 0.87s

$ python -m pytest tests/test_phase39_d097_generated_path.py \
    tests/test_phase22_d082_flow_completion.py \
    tests/test_phase24_d085_drafter_identity.py \
    tests/test_phase25_d086_parser_grammar_identity.py -q
94 passed in 72.86s
```

Test list (each loads through the real `collect_sources()` path):

| test | what it pins down |
|---|---|
| `test_a_pinned_public_doc_is_loaded_and_its_verbatim_surface_is_accepted` | correct CVE + correct pin + verbatim quote → `public_doc` artifact, surface kept, evidence hashes equal the pin |
| `test_changed_bytes_with_the_quote_intact_are_dropped_by_the_pin` | appended bytes, quotes still verbatim → doc dropped at ingestion, no allowlist entry, surface rejected, `has_cve_description` unaffected, doc text absent from `brief` |
| `test_the_sha_pin_is_checked_before_the_quote` | wrong bytes *and* missing quote → the reason is the pin, never "verbatim" |
| `test_a_document_outside_this_cves_manifest_is_rejected` | unlisted file with identical bytes/quotes → surface rejected (not in this CVE's packet) |
| `test_a_manifest_for_another_cve_is_refused_whole` | manifest `cve_id` mismatch → no doc loaded |
| `test_a_manifest_file_outside_the_cve_directory_is_refused` | `../../outside.md` → rejected |
| `test_a_manifest_entry_whose_file_is_missing_is_dropped` | listed file absent → dropped with reason |
| `test_an_unpinned_or_unattributed_entry_is_dropped` | no/invalid `sha256`, and no `url`/`revision` → dropped |
| `test_a_quote_absent_from_the_pinned_doc_is_rejected_at_the_surface_step` | pin passes, quote absent → surface dropped, doc still loaded |
| `test_a_packet_without_a_public_docs_manifest_is_unchanged` | pre-change packet path identical apart from `public_docs`; empty `docs` list equivalent |
| `test_a_malformed_manifest_is_recorded_and_ignored` | invalid JSON → recorded reason, packet otherwise unchanged |
| `test_a_public_doc_never_satisfies_has_cve_description` | doc + surface without advisory/range → `sufficient` false |
| `test_the_shipped_d098_example_packet_is_pinned_and_accepted` | the shipped example loads end to end and its pin matches the doc bytes |

Full suite: `python -m pytest tests -q -p no:cacheprovider` → **906 passed, 3 failed**.
All three failures are the pre-existing frozen-pin drift described in §5 (they fail
identically with the pre-change bytes restored); nothing else regressed.

## 5. Frozen-pin status — reported, not "fixed"

`runtime/template_research.py` is pinned by the historical campaign manifests. Current
digests:

| state | sha256 |
|---|---|
| d096 manifest pin for `runtime/template_research.py` | `980a7332 606aa16d ac6dbb9a accf1128 d559d137 71f7b49d 97b4af17 ca84f955` |
| working-tree file **before** this change | `0a3d6681 89333612 6710779d 64e5944b a27a4926 2de78997 8242f23a bf063ed8` |
| working-tree file **after** this change | `de199f76 a7142b70 54b057a5 e7d80ce7 3030f4c4 b9caf986 5b967735 6cdf004c` |

**The workspace had already drifted from the d096 pin before this turn.** The pre-change
file was 0a3d6681…, not the pinned 980a7332… . Confirmed by temporarily restoring the
pre-change bytes and re-running the invariant tests: they fail the same way
(`test_phase27_d087_campaign_freeze.py::test_campaign_manifest_hashes_still_match_the_workspace`,
`test_phase29_d087_label_free_cases.py::test_1d_…`, `…::test_2g_…`). `runtime/observation_goal.py`
still matches its pin (`fb674057…`) and was not touched.

No manifest was rebuilt and no d096 byte was edited (self-hash still `301ab29b…`).
Two consequences for the researcher to decide on:

1. The three manifest-invariant tests cannot pass again until a **new** campaign manifest
   revision is frozen (the established d093→d096 pattern), which is a separate,
   explicitly accepted step. This change does not do that.
2. Because the drift pre-dates this change, it should be accounted for separately from
   D-098: the d096 pin for `template_research.py` already did not describe the delivered
   file.

## 6. Shipped example (synthetic, NON-control)

`tests/fixtures/d098/example-packet/CVE-1900-0001/` (see its `README.md`): a complete
mini packet — `advisory.html`/`nvd.json`/`cpe.json` (so a description exists),
`docs/generator-meta.md` (the "public documentation"), `public-docs.json` with the real
pin `3d135e16…`, and `observation-surfaces.json` whose two quotes are verbatim substrings
of the doc. `CVE-1900-0001` does not exist; this is an example, not a control, not a
scored target.

Real output of the production loader on it:

```json
{"has_cve_description": true,
 "has_supported_observation": true,
 "sufficient": true,
 "artifacts": [["advisory", ".../advisory.html", "b973e056c23c"],
               ["nvd", ".../nvd.json", "9bad5a1f4be3"],
               ["cpe", ".../cpe.json", "d16148ec2db7"],
               ["public_doc", ".../docs/generator-meta.md", "3d135e160c1d"]],
 "public_docs": {"schema": "fusion-v2/public-docs-1", "found": true,
                 "path": ".../CVE-1900-0001/public-docs.json",
                 "sha256": "ca88cea2…",
                 "docs": [{"file": ".../docs/generator-meta.md",
                           "url": "https://example.invalid/docs/generator-meta",
                           "revision": "synthetic-example-1",
                           "sha256": "3d135e160c1d…", "bytes": 539,
                           "product": "ExampleProduct", "release": "0.0.0"}],
                 "dropped": [], "reasons": []},
 "kept_surfaces": ["example_generator_meta"],
 "evidence": [["endpoint", ".../docs/generator-meta.md", "3d135e160c1d"],
              ["response_signal", ".../docs/generator-meta.md", "3d135e160c1d"]]}
```

## 7. Notes to record (not encoded as code)

* The Batch 3 pair `b3-wp-3440-vuln` / `b3-wp-3440-fixed` is the **direct source** of the
  N=63 clones (`armu-dkg`, `armu-8r5`; `experiments/fusion-v2/arm-u/phase2/plan-phase2.md:49–50`).
  Treat it as **historical diagnostic only**; keep the HTTP token `4.2-src` exactly as the
  frozen mapping has it.
* CVE-2023-5798: recon already ran `home_no_assistant_version` and did **not** obtain a
  version, so it is **not** a candidate until a public source documents a suitable surface.
* This change only makes the *ingestion mechanism* available. No `public-docs.json` was
  added for any real/scored CVE, no candidate was selected, and there is no pilot result.
  D-098 stays **PROPOSED**.

## 8. Not done (scope guard)

No API call, no SSH/lab/capture, no pilot, no benchmark/`N=63` run, no manifest rebuild,
no edit of `legacy/`, `context/` or any frozen artifact. `D-098` status untouched.
