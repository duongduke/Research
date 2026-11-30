# P-B gate — NOT MET (CVE-2020-12640 `config_on_vuln`, `config_on_fixed`)

Date: 2026-10-29 (UTC run `arm-s-preflight-6case-2026-10-29`).
Authority: `reviews/Phe_duyet_scope_preflight_Arm_S_6ca_2026-10-29.md` §5 (D-056).
Result: **both `config_on` cases are PENDING. No clone was created, no original
instance was modified, no installer was copied, no DB was created or reused.**

## What the gate requires

1. `INSTALLER_SOURCE` must be the **same release/tree** as the clone, with a source
   file and hash; not another version, not `latest` (§5, §5 "Nguồn `INSTALLER_SOURCE`").
2. The clone must be isolated: no shared DB, credentials, DSN or writable mount with
   the original instance; private writable state; loopback-only publish (§5).
3. Only a recipe that does **not** touch the original DB, or an already approved
   isolated snapshot, may be used. **No new DB service, no schema/DB change** in this
   scope; if a DB recipe is missing, the case is pending (§5, D-056).

## What was checked (records)

| Check | Record | Result |
|---|---|---|
| installer dir inside pinned 1.4.3 image | `CVE-2020-12640__config_on_vuln__installer_source_probe_143__standalone__20261029T130440Z` | `find / -maxdepth 6 -type d -name installer` → empty; `/usr/src/roundcubemail` is the **dist** tree with **no `installer/`** |
| installer dir inside pinned 1.4.4 image | `CVE-2020-12640__config_on_fixed__installer_source_probe_144__standalone__20261029T130442Z` | same: no `installer/` |
| image source tree ↔ release tie | `_shared__image_source_tree_version__standalone__20261029T130452Z` | `RCMAIL_VERSION 1.4.3` / `1.4.4` in `/usr/src/roundcubemail/.../iniset.php`; the tree itself has no installer |
| pre-existing local archive on the VM | `_shared__installer_source_host_search__standalone__20261029T130452Z` | none under `/home /srv /opt /var/tmp` (depth 5) |
| installer dir in the running docroots | case-4 records (`r4`/`r5`/`r6`) and case-6 `state_verify_installer_dir` | absent in all four Roundcube containers |

The upstream **dist** build used by `roundcube/roundcubemail` images does not ship
`installer/`. The only version-matched source would be the upstream **complete**
release archive, which is not present on the VM or in the images. Fetching it is not
covered by the approved discovery reads and would still not satisfy gate 2/3.

## Second, independent blocker

Even with an installer source, a clone cannot be brought to the declared state inside
this scope:

- The original stack (`b4-net` / `b4-db`, MariaDB volume `mariadb-data`) is shared by
  `b4-rc-1443` and `b4-rc-1444`; D-056 §5 forbids sharing that DB/credentials/DSN
  with a clone.
- A private DB would require a **new DB service or a new schema**, explicitly out of
  scope ("Việc dựng thêm DB snapshot/helper là scope riêng").
- There is no already-approved isolated DB snapshot recipe for these two cases.

So the Roundcube installer path cannot be completed through step 2+ without either
touching the original DB or creating a new DB service — both excluded.

## Consequences (recorded, not repaired)

- `CVE-2020-12640__config_on_vuln`: **pending** — no case instance exists (the clone
  was never created); the case's two facts (`version`, `p_installer_public`) were
  **not** collected under this case_id.
- `CVE-2020-12640__config_on_fixed`: **pending** — `b4-rc-1444` serves 1.4.4 with
  `installer/` **absent** (`state_verify_installer_dir` rc=1) and loopback 404
  (`state_verify_installer_http`), i.e. `state_mismatch` against the declared
  `config_on`. Prep P-B is the only approved route and its gate failed.
- No `state_mismatch` repair was attempted; the declared state was **not** faked by
  editing config, copying files, or reusing the original DB.
- Case 4 (`config_off`, `b4-rc-1443`) was read normally: see
  `derived/CVE-2020-12640__config_off.*.json`.
