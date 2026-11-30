# data/public-snapshot — frozen public-data snapshot (RQ-C1 benchmark)

**Snapshot date: 2026-10-11** (accepted decision **D-026**: CPE/NVD/advisory data is
snapshotted as of this date; no live re-fetch during evaluation).

This directory is a **frozen artifact**. Do not edit the files in place; regenerate
with the tooling in `experiments/public-snapshot/` (see its `README.md`).

## Amendment 2026-11-23 (D-106) — one CVE packet extended with pinned public docs

`CVE-2019-6340/` gained four files (no existing file was edited):

```
CVE-2019-6340/
├── public-docs.json            # fusion-v2/public-docs-1: 3 docs, URL/revision + sha256
├── jsonapi.routing.yml         # sha256 5278e08b…
└── src/
    ├── Routing/Routes.php      # sha256 0d018b9a…
    └── Controller/EntryPoint.php  # sha256 9e978cd0…
```

Source: the official contrib release `jsonapi-8.x-1.24`
(`experiments/pilot-3cve/releases/jsonapi-8.x-1.24.tar.gz`, sha256 `141bcabf…`) — the
module the lab deployed for Drupal 8.6 under D-014.  Purpose: give the D-106
observation surface for `p_jsonapi_route_on` a documentable endpoint + response signal
(D-097 §2).  The REST condition (`p_rest_module_on`) got **no** document and stays
dropped (Drupal 8 has no `/rest/` route).

**`manifest.json` / `manifest.md` were NOT regenerated** in that step:
`verify_snapshot.py` now reports `92 artifacts / 0 hash mismatches / 0 missing /
4 unlisted` (the four files above), exit 0.  Regenerating the manifest is a separate,
recorded action.

## Contents

```
public-snapshot/
├── manifest.json          # machine-readable provenance: URLs, fetch timestamps, sha256
├── manifest.md            # human-readable summary of the same
├── quality-report.md      # mechanical data-quality report (no interpretation)
├── <CVE-ID>/
│   ├── nvd.json           # verbatim NVD 2.0 API response for the CVE
│   ├── cpe.json           # extracted configurations/cpeMatch (CPE names + version ranges)
│   └── advisory.html      # verbatim vendor/NVD advisory page
│       (advisory-fallback.html + advisory-primary.error.txt where the recorded URL failed)
└── ...
```

## Coverage (actual, 2026-10-11)

- 30/30 benchmark CVEs have **NVD record + CPE extraction**.
- 28/30 have the **advisory URL recorded in the workspace**; 2 use a documented
  fallback because the recorded URL is bot-protected:
  - **CVE-2020-25213** — `plugins.trac.wordpress.org/changeset/2373068` → HTTP 403
    JS bot-challenge to non-browser clients. Fallback: the vendor-hosted
    `wordpress.org/plugins/wp-file-manager/` page/changelog.
  - **CVE-2024-10924** — `wordfence.com/blog/2024/11/...` → HTTP 202 Cloudflare
    challenge, empty body. Fallback: the vendor-hosted
    `wordpress.org/plugins/really-simple-ssl/` page/changelog.
- No NVD record is missing `configurations`; no CVE has zero CPE match criteria.
- Fetch window (actual UTC): 2026-10-11T09:52:39Z → 10:01:16Z.

## Verifying

```bash
python3 experiments/public-snapshot/verify_snapshot.py --dir data/public-snapshot
```

Re-hashes every artifact listed in `manifest.json` (including the failed-response
audit bodies) and reports mismatches, missing files and unlisted files. Expected
output: `OK — snapshot matches manifest.json` (92 hashed artifacts on 2026-10-11).

## Provenance notes

- `nvd.json` / `advisory.*` are raw response bytes; the `sha256` in the manifest is
  over the saved bytes.
- `cpe.json` is a derived extraction of the `configurations` tree in the same
  `nvd.json` (plus the raw tree, kept for audit).
- The advisory URL per CVE and its provenance (workspace note row, or NVD reference
  where the workspace note was truncated/missing) are recorded in
  `experiments/public-snapshot/sources.json` and repeated per CVE in the manifest.
- Raw artifacts live here; **interpretation belongs in `notes/` or `reviews/`, not here.**
