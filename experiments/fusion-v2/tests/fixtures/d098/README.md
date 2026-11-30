# `tests/fixtures/d098/` — D-098 pinned public-documentation example

**Synthetic example, not evidence.** Nothing here was collected, fetched or measured.
`CVE-1900-0001` does not exist. This packet is **not a control**, **not a scored
target** and carries no label; it only demonstrates the D-098 public-documentation
ingestion mechanism end to end.

`example-packet/CVE-1900-0001/` is a complete, loadable source packet:

| file | role |
|---|---|
| `advisory.html`, `nvd.json`, `cpe.json` | minimal synthetic advisory + range so `has_cve_description` can be true |
| `docs/generator-meta.md` | the synthetic "public documentation" a surface may quote |
| `public-docs.json` | the manifest: file + URL/revision + the **real** SHA256 pin of the doc |
| `observation-surfaces.json` | one surface whose two evidence quotes are verbatim substrings of the doc |

`tests/test_phase40_d098_public_doc.py` loads it through the production path

```python
collect_sources("CVE-1900-0001",
                source_roots=["experiments/fusion-v2/tests/fixtures/d098/example-packet"],
                include_case_readme=False)
```

and asserts `has_cve_description is True`, `has_supported_observation is True`, a
`public_doc` artifact in the packet, and a kept surface citing that doc. The test
also re-hashes `docs/generator-meta.md` and compares it with the manifest pin, so a
stale example fails loudly instead of drifting.

## Editing rules

* If you edit `docs/generator-meta.md`, update its `sha256` in `public-docs.json`
  in the same change (the test recomputes it).
* If you edit the doc's quoted sentences, update the matching `quote` values in
  `observation-surfaces.json` as well: an unquoted sentence drops the surface.
* Keep the text clearly synthetic. Never copy a real target's observed version or a
  case README into this directory.
