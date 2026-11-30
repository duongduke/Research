# GUARD — bootstrap guard for the Drupal 8.6.9 / 8.6.10 read window

Scope: `drush` reads in `pilot-drupal-vuln` / `pilot-drupal-fixed` (rows C3, C6, C7, C10, C16, C19).

## Recovery data taken BEFORE the reads

- DB dumps (consistent, `--single-transaction`, routines+triggers): `prep/db/drupal_vuln.sql` (8,298,075 B, sha256 `447339f652435c0b5697b1bd41990261de21f4e483f41fef357b18ad254b3249`), `prep/db/drupal_fixed.sql` (6,453,635 B, sha256 `0557a8b47a2c93b370d3d5742df7ed76b4c5cadd01ae976032a5098fabb8087b`).
- File side-effect surface (`sites/default`, 6 files each): `prep/fs-before-{vuln,fixed}.txt` (`92653e03…` / `e240eca0…`), re-hashed after the reads: `prep/fs-after-*.txt`.
- Config-table content hash before/after (canonical, name+collection keyed): see `prep/guard-config-verification.json`.

## Observed side effect

| metric | before | after |
|---|---|---|
| `config_rows` | 181 | 181 |
| `cache_config` | 219 | 221 |
| `cache_container` | 1 | 1 |
| `cache_discovery` | 49 | 49 |
| `config_rows_f` | 181 | 181 |
| `cache_config_f` | 200 | 202 |
| `cache_container_f` | 1 | 1 |
| `cache_discovery_f` | 42 | 42 |

Config rows identical before/after: `drupal_vuln` = True (sha256 edbd23c703313518…), `drupal_fixed` = True (sha256 b09226ac25a68e7e…).

File surface (`sites/default`) identical: `diff` empty for both instances.

Conclusion recorded, not interpreted: the reads wrote **cache rows only** (cache_config +2 on each instance); no config, no schema, no file change. Recovery path = restore the two DB dumps if a later step needs the exact pre-read cache state. `state_effect: observed` is set on the drush records.
