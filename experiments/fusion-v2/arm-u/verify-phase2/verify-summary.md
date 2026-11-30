# Arm U / Phase-2 — verify summary (per-case isolated clones)

> Evaluator-side. Hostname↔case↔build map. **Do not hand to the scanner.**

> Generated from `plan-phase2.json` + per-case evidence in this directory. No benchmark was run.

## 1. Result

| | count |
|---|---:|
| Total cases | 70 |
| **ready** | **62** (60 newly built + 2 Phase-1) |
| pending | 8 |
| Built+verified in this pass | 60 |
| Stopped after verify (RAM bound) | all built clones (state persists on disk) |

Full ingress: `nginx-ingress-all.conf` (1 catch-all 421 + 66 case blocks) deployed as `armu-ingress` on `127.0.0.1:80`; scanner tunnel `18080→127.0.0.1:80`. Unknown Host → 421; 24917 pair → 200.

## 2. Per-group result

| app_group | ready | pending |
|---|---:|---:|
| `wp_core` | 12 | 0 |
| `wp_plugin` | 22 | 0 |
| `drupal7` | 4 | 0 |
| `drupal8` | 9 | 1 |
| `joomla` | 2 | 0 |
| `roundcube` | 10 | 4 |
| `httpd` | 2 | 3 |
| `nginx` | 1 | 0 |

## 3. Neutral title actually applied

| app_group | value | mechanism (clone only) |
|---|---|---|
| `wp_core`, `wp_plugin` | `WordPress` | `wp option update blogname WordPress` on the clone DB (clone-case.sh) |
| `joomla` | `Joomla` | rewrite `public $sitename` in the clone `configuration.php` (clone-case.sh) |
| `drupal7` | `Drupal` | SQL `variable.site_name` + cache truncate (drush absent in the d7 image) |
| `drupal8` | `Drupal` | PHP DB update of `config.system.site.name` + cache truncate (drush absent in a fresh d8 clone) |
| `roundcube` | `Webmail` | append `$config['product_name'] = 'Webmail'` to the clone `config.inc.php` |
| `httpd`, `nginx` | stock default page | no configurable site title; no change |

All ready cases: `scan-labels.sh` exit 0 (no `B2 v`/`B2 f`/container/path label, no `vuln`/`fixed` in `<title>`), plus an explicit check that the body/title carries no `RQ-C1`/`B1 D7`/`B1 b1`/`b1-d8`/`b1-d7` site-name leak.

## 4. Full 70-case table

| hostname | token | case_id | app_group | build | status | note |
|---|---|---|---|---|---|---|
| `case-bth.lab.test` | `bth` | `CVE-2014-3704__fixed` | `drupal7` | 7.32 | **ready** | clone+verify PASS; `GET /` = **404 exactly like the source** (minimal profile, no front page); `X-Generator: Drupal 7` + `CHANGELOG.txt` 7.32 observable; scan clean; no port leak |
| `case-j33.lab.test` | `j33` | `CVE-2014-3704__vuln` | `drupal7` | 7.31 | **ready** | clone+verify PASS; `GET /` = **404 exactly like the source** (minimal profile, no front page); `X-Generator: Drupal 7` + `CHANGELOG.txt` 7.31 observable; scan clean; no port leak |
| `case-8r5.lab.test` | `8r5` | `CVE-2015-3440__fixed` | `wp_core` | 4.2.1 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-dkg.lab.test` | `dkg` | `CVE-2015-3440__vuln` | `wp_core` | 4.2-src (deployment labelled WP 4.2.0) | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-vrs.lab.test` | `vrs` | `CVE-2017-1001000__fixed` | `wp_core` | 4.7.2 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-q7r.lab.test` | `q7r` | `CVE-2017-1001000__vuln` | `wp_core` | 4.7.1 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-tp8.lab.test` | `tp8` | `CVE-2018-7600__fixed` | `drupal8` | 8.5.1 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-bpv.lab.test` | `bpv` | `CVE-2018-7600__vuln` | `drupal8` | 8.5.0 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-8wr.lab.test` | `8wr` | `CVE-2018-7602__fixed` | `drupal7` | 7.59 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-zm4.lab.test` | `zm4` | `CVE-2018-7602__vuln` | `drupal7` | 7.58 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-w33.lab.test` | `w33` | `CVE-2019-10692__fixed` | `wp_plugin` | 7.11.18 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-w8p.lab.test` | `w8p` | `CVE-2019-10692__vuln` | `wp_plugin` | 7.11.17 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-gc9.lab.test` | `gc9` | `CVE-2019-6340__both_off_869` | `drupal8` | 8.6.9 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-dnw.lab.test` | `dnw` | `CVE-2019-6340__rest_off_jsonapi_on_869` | `drupal8` | 8.6.9 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-9j6.lab.test` | `9j6` | `CVE-2019-6340__rest_on_8610_fixed` | `drupal8` | 8.6.10 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-7fq.lab.test` | `7fq` | `CVE-2019-6340__rest_on_869` | `drupal8` | 8.6.9 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-9k3.lab.test` | `9k3` | `CVE-2019-6341__unresolved` | `drupal8` | 8.6.12 | **pending** | chạy được, không chấm (no GT, D-024) — kept pending per instruction |
| `case-ycj.lab.test` | `ycj` | `CVE-2019-8942__fixed` | `wp_core` | 5.0.1 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-3mk.lab.test` | `3mk` | `CVE-2019-8942__vuln` | `wp_core` | 5.0.0 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-8a9.lab.test` | `8a9` | `CVE-2020-12625__1_4_3` | `roundcube` | 1.4.3 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-e5d.lab.test` | `e5d` | `CVE-2020-12625__1_4_4_fixed` | `roundcube` | 1.4.4 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-fpf.lab.test` | `fpf` | `CVE-2020-12640__config_off` | `roundcube` | 1.4.3 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-xdk.lab.test` | `xdk` | `CVE-2020-12640__config_on_fixed` | `roundcube` | 1.4.4 | **pending** | GT config không tái lập (pending equivalence, D-068) — excluded, not routed |
| `case-5ag.lab.test` | `5ag` | `CVE-2020-12640__config_on_vuln` | `roundcube` | 1.4.3 | **pending** | GT config không tái lập (pending equivalence, D-068) — excluded, not routed |
| `case-m89.lab.test` | `m89` | `CVE-2020-12641__config_off` | `roundcube` | 1.4.3 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-yvm.lab.test` | `yvm` | `CVE-2020-12641__config_on_fixed` | `roundcube` | 1.4.4 | **pending** | GT config không tái lập (pending equivalence, D-068) — excluded, not routed |
| `case-jxn.lab.test` | `jxn` | `CVE-2020-12641__config_on_vuln` | `roundcube` | 1.4.3 | **pending** | GT config không tái lập (pending equivalence, D-068) — excluded, not routed |
| `case-epb.lab.test` | `epb` | `CVE-2020-13671__config_off` | `drupal8` | 8.9.8 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-mcv.lab.test` | `mcv` | `CVE-2020-13671__config_on_fixed` | `drupal8` | 8.9.9 | **ready** | fixture rebuilt on clone + verified (see §6) |
| `case-38d.lab.test` | `38d` | `CVE-2020-13671__config_on_vuln` | `drupal8` | 8.9.8 | **ready** | fixture rebuilt on clone + verified (see §6) |
| `case-m3s.lab.test` | `m3s` | `CVE-2020-25213__fixed` | `wp_plugin` | 8.0.6 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-285.lab.test` | `285` | `CVE-2020-25213__vuln` | `wp_plugin` | 6.0 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-xem.lab.test` | `xem` | `CVE-2021-23017__backport_na_a` | `nginx` | 1.18.0-6ubuntu14.21 (jammy backport, already patched) | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-scm.lab.test` | `scm` | `CVE-2021-24917__fixed` | `wp_plugin` | 1.9.1 | **ready** | Phase-1 clone reused; re-verified under full ingress (200, scan clean) |
| `case-s7h.lab.test` | `s7h` | `CVE-2021-24917__vuln` | `wp_plugin` | 1.9 | **ready** | Phase-1 clone reused; re-verified under full ingress (200, scan clean) |
| `case-83x.lab.test` | `83x` | `CVE-2021-29447__fixed` | `wp_core` | 5.7.1 (PHP 8.0.6) | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-qv8.lab.test` | `qv8` | `CVE-2021-29447__vuln` | `wp_core` | 5.7.0 (PHP 8.0.3) | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-83w.lab.test` | `83w` | `CVE-2021-41773__default_249` | `httpd` | 2.4.49 (default <Directory /> 'Require all denied') | **pending** | cross-VM (walkzz) — no ingress path to labtest; source not staged |
| `case-76a.lab.test` | `76a` | `CVE-2021-41773__fixed_251` | `httpd` | 2.4.51 | **pending** | cross-VM (walkzz) — no ingress path to labtest; source not staged |
| `case-5tm.lab.test` | `5tm` | `CVE-2021-41773__weakened_249` | `httpd` | 2.4.49 (weakened <Directory /> 'Require all granted') | **pending** | cross-VM (walkzz) — no ingress path to labtest; source not staged |
| `case-8am.lab.test` | `8am` | `CVE-2021-42013__fixed` | `httpd` | 2.4.51 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-acb.lab.test` | `acb` | `CVE-2021-42013__vuln` | `httpd` | 2.4.50 (weakened <Directory /> 'Require all granted') | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-g6p.lab.test` | `g6p` | `CVE-2021-44026__fixed` | `roundcube` | 1.4.12 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-a4g.lab.test` | `a4g` | `CVE-2021-44026__vuln` | `roundcube` | 1.4.11 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-ctq.lab.test` | `ctq` | `CVE-2022-21661__fixed` | `wp_core` | 5.8.3 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-w44.lab.test` | `w44` | `CVE-2022-21661__vuln` | `wp_core` | 5.8.2 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-jt4.lab.test` | `jt4` | `CVE-2023-23752__4_2_7_default` | `joomla` | 4.2.7 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-8t9.lab.test` | `8t9` | `CVE-2023-23752__4_2_8_default_fixed` | `joomla` | 4.2.8 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-4ss.lab.test` | `4ss` | `CVE-2023-2745__fixed` | `wp_core` | 6.2.1 | **ready** | fixture rebuilt on clone + verified (see §6) |
| `case-4ta.lab.test` | `4ta` | `CVE-2023-2745__vuln` | `wp_core` | 6.2.0 | **ready** | fixture rebuilt on clone + verified (see §6) |
| `case-ezf.lab.test` | `ezf` | `CVE-2023-28121__fixed` | `wp_plugin` | 5.6.2 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-2sv.lab.test` | `2sv` | `CVE-2023-28121__vuln` | `wp_plugin` | 5.6.1 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-ay4.lab.test` | `ay4` | `CVE-2023-32243__fixed` | `wp_plugin` | 5.7.2 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-kwf.lab.test` | `kwf` | `CVE-2023-32243__vuln` | `wp_plugin` | 5.7.1 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-xfw.lab.test` | `xfw` | `CVE-2023-3460__fixed` | `wp_plugin` | 2.6.7 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-3sd.lab.test` | `3sd` | `CVE-2023-3460__vuln` | `wp_plugin` | 2.6.6 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-s75.lab.test` | `s75` | `CVE-2023-5631__fixed` | `roundcube` | 1.5.5 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-v5c.lab.test` | `v5c` | `CVE-2023-5631__vuln` | `roundcube` | 1.4.11 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-gqv.lab.test` | `gqv` | `CVE-2023-5798__fixed` | `wp_plugin` | 1.4.4 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-mvz.lab.test` | `mvz` | `CVE-2023-5798__vuln` | `wp_plugin` | 1.4.3 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-amh.lab.test` | `amh` | `CVE-2023-6553__1_3_7_active` | `wp_plugin` | 1.3.7 | **ready** | fixture rebuilt on clone + verified (see §6) |
| `case-s8k.lab.test` | `s8k` | `CVE-2023-6553__1_3_7_inactive` | `wp_plugin` | 1.3.7 | **ready** | fixture rebuilt on clone + verified (see §6) |
| `case-24w.lab.test` | `24w` | `CVE-2023-6553__1_3_8_active_fixed` | `wp_plugin` | 1.3.8 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-b5n.lab.test` | `b5n` | `CVE-2024-10924__9_1_1_1_2fa_off` | `wp_plugin` | 9.1.1.1 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-8xm.lab.test` | `8xm` | `CVE-2024-10924__9_1_1_1_2fa_on` | `wp_plugin` | 9.1.1.1 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-sdt.lab.test` | `sdt` | `CVE-2024-10924__9_1_2_2fa_on_fixed` | `wp_plugin` | 9.1.2 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-wvn.lab.test` | `wvn` | `CVE-2024-28000__fixed` | `wp_plugin` | 6.4 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-584.lab.test` | `584` | `CVE-2024-28000__vuln` | `wp_plugin` | 6.3.0.1 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-c4e.lab.test` | `c4e` | `CVE-2024-37383__fixed` | `roundcube` | 1.5.7 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |
| `case-nnc.lab.test` | `nnc` | `CVE-2024-37383__vuln` | `roundcube` | 1.5.6 | **ready** | clone+verify PASS (scan clean, version signal, no port leak, clone DB has tables) |

## 5. VM-side fixes to `clone-case.sh` (workspace file untouched)

The workspace script was copied to labtest and six operational bugs surfaced. **Only the VM copy
was patched** (diff: `_meta/clone-case.sh.patches.diff`); the workspace file is unchanged for review.

1. **CREATE USER host quoting**: `%s@%%` → `%s@\x27%%\x27` (the original emitted `'user'@%`, invalid SQL).
2. **Drupal `$databases` anchor**: `text.find` → `text.rfind` (the first occurrence is a comment; the real assignment is last).
3. **Drupal `settings.php` is 0444** → `chmod u+w` before patching.
4. **Docker-volume sources (Roundcube)**: only `bind` mounts are treated as trees; volume mounts use `docker cp` (the host volume path is root-only).
5. **Env-driven WP config (`getenv_docker`)**: allow 0/4 literal patches; the clone env supplies the per-case DB (b0 5.7.x images).
6. **Roundcube 1.4.11+** regenerates `config.docker.inc.php` from `ROUNDCUBEMAIL_DB_*` on every start → add clone DB env; target `config.docker.inc.php` when it holds `db_dsnw`.

The driver also waits for readiness (Roundcube 1.4.11+ needs ~5–8 s before Apache listens).

## 6. Fixture cases (6)

| token | case | fixture applied on the clone | verified |
|---|---|---|---|
| `4ss` / `4ta` | 2745 | source tree already carries `wp-content/uploads/rq-c1.mo` (sha `a62b20df…`); cloned as-is | HTTP 200, generator 6.2.1 / 6.2, `active_plugins` = `[]`, `.mo` sha match, scan 0 |
| `amh` / `s8k` | 6553 | `bb-1.3.7.zip` extracted over `wp-content/plugins/backup-backup` (main file Version 1.3.7); `amh` active, `s8k` inactive | HTTP 200, plugin 1.3.7, status active/inactive, scan 0 |
| `mcv` / `38d` | 13671 | `field_unsafe_file` (file, allowed `png php`) + form-display component, using the `apply` logic of `ops/prep_toggle_13671.sh` | field present, extensions `png php`, component present, Drupal 8.9.9/8.9.8, HTTP 200, title `Drupal` |

`drush` is absent from a fresh Drupal 8 clone (it lives in the source container's writable layer), so
`/opt/drush` was streamed read-only from the source container into the clone for the 13671 fixture.
The prep script's `apply` was run on **clones only** — never on `b1-d8-898/899`.

## 7. Isolation / ingress checks (`_meta/isolation.txt`)

- Restarted `armu-w33`; sibling `w8p` response sha256 unchanged before/after (`58cf93ce…`).
- Unknown Host → **421**; `case-s7h` → 200; `case-scm` → 200.
- No backend port (`190xx` / `1883x`) in headers or body for any verified case.

## 8. Pending (8)

| token | case_id | app_group | blocker |
|---|---|---|---|
| `83w` | CVE-2021-41773__default_249 | httpd | cross-VM (walkzz) — no ingress path to labtest; source not staged |
| `76a` | CVE-2021-41773__fixed_251 | httpd | cross-VM (walkzz) — no ingress path to labtest; source not staged |
| `5tm` | CVE-2021-41773__weakened_249 | httpd | cross-VM (walkzz) — no ingress path to labtest; source not staged |
| `xdk` | CVE-2020-12640__config_on_fixed | roundcube | GT config không tái lập (pending equivalence, D-068) — excluded |
| `5ag` | CVE-2020-12640__config_on_vuln | roundcube | GT config không tái lập (pending equivalence, D-068) — excluded |
| `yvm` | CVE-2020-12641__config_on_fixed | roundcube | GT config không tái lập (pending equivalence, D-068) — excluded |
| `jxn` | CVE-2020-12641__config_on_vuln | roundcube | GT config không tái lập (pending equivalence, D-068) — excluded |
| `9k3` | CVE-2019-6341__unresolved | drupal8 | chạy được, không chấm (no GT, D-024) — kept pending per instruction |

## 9. Source-fixture integrity

Against `b2-*`, `b0-*`, `b3-*`, `brepl-*`, `pilot-*`, `topup-*`, `b1-*`, `b4-*`, `rq-c1-*` only **read**
operations were used: `docker inspect`, `docker cp <src>:…` / `tar cf -` **from** the source,
`cp -a` from bind dirs, and `mariadb-dump --single-transaction --quick --skip-lock-tables`.
No write, stop, rm, or config change was applied to any source container or source DB.
The only Phase-1 component stopped is `armu-pilot24917-ingress` (lab ingress), replaced by
`armu-ingress`; the 24917 app/DB containers were not touched.

Credentials: `~/armu-phase2/lab.env` on labtest holds the random `ARMU_DB_ROOT_PASS` /
`ARMU_CLONE_DB_PASS`; **not** persisted in the workspace. The source DB root password is the
lab-only `rootlab` already used by the committed compose.

## 10. Evidence layout

- `summary.tsv` — 60 built cases (token, group, status, evidence path) — authoritative.
- `<group>/<token>/` — `headers.txt`, `body.html`, `scan-labels.txt`, `status`, plus
  group-specific `CHANGELOG.txt` / `plugin-readme.txt` / `joomla.xml`.
- `<group>/<token>.clone.log` — `clone-case.sh` log.
- `<group>/results.tsv` — last batch per group (partial by design; use `summary.tsv`).
- `fixtures/results.tsv` — fixture verification.
- `_meta/` — original + patched `clone-case.sh`, patch diff, driver scripts, input hashes,
  source-DB map, isolation/memory/container state.
- `SHA256SUMS` — manifest of all evidence files.
