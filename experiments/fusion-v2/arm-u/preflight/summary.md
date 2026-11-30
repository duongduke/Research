# Arm U / D-079.1 preflight — evidence summary

> **EVALUATOR-SIDE ONLY.** SSH / `docker exec` / DB reads on the labtest clones.
> Nothing here (hostnames, clone names, DB names, build/state) may be given to the
> scanner (D-076/D-079). No benchmark was run.

- Date: 2026-11-07 · host `labtest` · loopback only · source fixtures untouched
- Items: **47** (14 version + 33 config) · **ok 29** · **not-ok 18**
- Method: `ops/preflight-run.sh` per `check_type`; `ok` decided by
  `finalize-evidence.py` (observed == plan `expect`; for the 8 `expect:null`
  Roundcube items the dossier wiring **and** `imap_tcp=1` are required).
- Raw per-item evidence: `arm-u/preflight/<token>-<item>.txt`;
  machine-readable map: `arm-u/preflight/preflight-evidence.json`
  (draft from the runner kept as `preflight-evidence.draft.json`).

## Priority — CVE-2024-28000 (`wvn`, `584`)

`wp option` / DB read returned **`plugin=inactive crawler=0` on both clones**
(expect `plugin=active crawler=1`) → **both items NOT OK, blocker for D-079.4**.

- `litespeed-cache` is installed (6.3.0.1 on `584`, 6.4 on `wvn`) but is **not in
  `active_plugins`**; `litespeed.conf.crawler` exists with an **empty value**
  (`''` ⇒ off by the check's own truth table). `litespeed.router.hash=XtUkDq`
  is left over from the original reproduction.
- The clone DB is a full `mariadb-dump` of the b2 source DB; the **source stack
  itself is in this post-repro state** (same `active_plugins`, same empty crawler).
  So this is not a clone-only divergence.
- State was **not modified** (no `wp plugin activate`, no crawler option write).

## Blockers (18 items)

| items | cause |
|---|---|
| `584::config`, `wvn::config` | LiteSpeed plugin inactive + crawler option off (above) |
| `8a9/a4g/c4e/e5d/g6p/nnc/s75/v5c::config` | `imap_tcp=0` — host `imap` not resolvable on `armu-phase2-net`; GreenMail `b4-imap`/`pilot-imap` live only on `b4-net`/`pilot-net` |
| `285::config`, `m3s::config` | `wp-file-manager` installed but inactive (plan expects active) |
| `ay4::config`, `kwf::config` | Elementor + Essential Addons installed but inactive (32243 P2 requires Elementor active) |
| `38d::config`, `mcv::config` | **plan-command defect**, not a state defect: `field.storage.node.*` does not hold the extension list; `field.field.node.article.field_unsafe_file.settings.file_extensions='png php'` is present and correct |
| `9k3::version`, `9k3::config` | no clone at all (`armu-9k3` / `armu_9k3` absent) — case is `pending`/no-GT, not one of the 65 scored |

## Additional observations (not plan items, for the researcher)

- Every clone derived from the b2 stack shares one `active_plugins` list
  (`ultimate-member`, `woocommerce-payments`, `woocommerce`). Consequences beyond
  the gated items: `w33`/`w8p` (CVE-2019-10692, `wp-google-maps`) also have the
  plugin **inactive**, while the 10692 dossier's P2 says "plugin active" — that
  state is **not gated** by any preflight item. `3sd`/`xfw` (Ultimate Member) and
  `2sv`/`ezf` (WooCommerce Payments) do have their plugin active.
- `topup-*` clones (`amh`/`s8k`/`24w`) and `brepl-*` (`gqv`/`mvz`) match their
  declared plugin states.

## Reproduce

```bash
# on labtest, from the workspace ops/ directory (copied to ~/armu-phase2/ops)
set -a; . ~/armu-phase2/lab.env; set +a
export ARMU_CLONE_ROOT=$HOME/armu-phase2
export ARMU_INGRESS_CONF=$HOME/armu-phase2/nginx-ingress-all.conf
# start only the clones needed by exec-based checks (DB/CLI groups do not need the app container)
for t in 38d 7fq 9j6 bpv dnw epb gc9 mcv tp8 xem 4ss 4ta 8a9 a4g c4e e5d g6p nnc s75 v5c; do
  ./case-gate.sh "$t" start; done
./preflight-run.sh --priority
./preflight-run.sh --only docker_exec_version,dpkg_version,file_sha
./preflight-run.sh --only roundcube_config,db_query,drupal_field_config
./preflight-run.sh --only wpcli_plugin_list,wpcli_plugin_header,wpcli_user_role
```

`preflight-run.sh` never writes `ok:true`; the final flags come from
`finalize-evidence.py` (this directory). No `gate-spec.json` change and no
`resolve-manual.py` run were performed.

## Per-item table

| token | item | check_type | observed | expect | ok | blocker |
|---|---|---|---|---|---|---|
| `8r5` | config | db_query | text | text | ok |  |
| `dkg` | config | db_query | text | text | ok |  |
| `tp8` | version | docker_exec_version | 8.5.1 | 8.5.1 | ok |  |
| `bpv` | version | docker_exec_version | 8.5.0 | 8.5.0 | ok |  |
| `w33` | version | wpcli_plugin_header | 7.11.18 | 7.11.18 | ok |  |
| `w8p` | version | wpcli_plugin_header | 7.11.17 | 7.11.17 | ok |  |
| `gc9` | version | docker_exec_version | 8.6.9 | 8.6.9 | ok |  |
| `dnw` | version | docker_exec_version | 8.6.9 | 8.6.9 | ok |  |
| `9j6` | version | docker_exec_version | 8.6.10 | 8.6.10 | ok |  |
| `7fq` | version | docker_exec_version | 8.6.9 | 8.6.9 | ok |  |
| `9k3` | config | drupal_field_config | (empty) | register=open user_picture=1 | **NOT OK** | no clone: DB armu_9k3 does not exist (case 9k3 = CVE-2019-6341__unresolved, pending/no-GT, never cloned; not one of the 65 scored cases). |
| `9k3` | version | docker_exec_version | (empty) | 8.6.12 | **NOT OK** | no clone: container armu-9k3 and DB armu_9k3 do not exist. Case 9k3 (CVE-2019-6341__unresolved) is status=pending / 'no GT (D-024)' in plan-phase2 and was never cloned; it is NOT one of the 65 scored cases. |
| `ycj` | config | wpcli_user_role | role=author upload_files=1 edit_posts=1 | role=author upload_files=1 edit_posts=1 | ok |  |
| `3mk` | config | wpcli_user_role | role=author upload_files=1 edit_posts=1 | role=author upload_files=1 edit_posts=1 | ok |  |
| `8a9` | config | roundcube_config | db=armu_8a9 imap=imap:3143 smtp=imap:3025 imap_tcp=0 | null (dossier) | **NOT OK** | imap_tcp=0: host 'imap' does not resolve on armu-phase2-net (GreenMail b4-imap/pilot-imap are attached only to b4-net/pilot-net). Effective wiring matches the dossier (db=armu_8a9, imap=imap:3143, smtp=imap:3025) but the mail backend is unreachable. Blocker per PREFLIGHT.md §2. See supplementary-roundcube-reachability.txt. |
| `e5d` | config | roundcube_config | db=armu_e5d imap=imap:3143 smtp=imap:3025 imap_tcp=0 | null (dossier) | **NOT OK** | imap_tcp=0: host 'imap' does not resolve on armu-phase2-net (GreenMail b4-imap/pilot-imap are attached only to b4-net/pilot-net). Effective wiring matches the dossier (db=armu_e5d, imap=imap:3143, smtp=imap:3025) but the mail backend is unreachable. Blocker per PREFLIGHT.md §2. See supplementary-roundcube-reachability.txt. |
| `epb` | config | drupal_field_config | unsafe_ext_fields=0 | unsafe_ext_fields=0 | ok |  |
| `epb` | version | docker_exec_version | 8.9.8 | 8.9.8 | ok |  |
| `mcv` | config | drupal_field_config | unsafe_ext_fields=0 | unsafe_ext_fields=1 | **NOT OK** | plan command targets field.storage.node.*, but the fixture lives on the field instance: field.field.node.article.field_unsafe_file.settings.file_extensions='png php' (verified). State is correct; the plan/gate command must be fixed before fold-in. See supplementary-drupal-field-config.txt. |
| `mcv` | version | docker_exec_version | 8.9.9 | 8.9.9 | ok |  |
| `38d` | config | drupal_field_config | unsafe_ext_fields=0 | unsafe_ext_fields=1 | **NOT OK** | plan command targets field.storage.node.*, but the fixture lives on the field instance: field.field.node.article.field_unsafe_file.settings.file_extensions='png php' (verified). State is correct; the plan/gate command must be fixed before fold-in. See supplementary-drupal-field-config.txt. |
| `38d` | version | docker_exec_version | 8.9.8 | 8.9.8 | ok |  |
| `m3s` | config | wpcli_plugin_list | wp-file-manager,inactive,8.0.6 | wp-file-manager,active,8.0.6 | **NOT OK** | wp-file-manager 8.0.6 installed but inactive; plan expects active. Same 25213 P2 note as 285::config -> researcher decision. |
| `m3s` | version | wpcli_plugin_header | 8.0.6 | 8.0.6 | ok |  |
| `285` | config | wpcli_plugin_list | wp-file-manager,inactive,6.0 | wp-file-manager,active,6.0 | **NOT OK** | wp-file-manager 6.0 installed but inactive; plan expects active. The 25213 dossier's P2 is 'connector.minimal.php reachable (file exists)', which does not require activation -> researcher decision (activate plugin vs relax expect). |
| `xem` | version | dpkg_version | 1.18.0-6ubuntu14.21 | 1.18.0-6ubuntu14.21 | ok |  |
| `83x` | config | wpcli_user_role | role=author upload_files=1 | role=author upload_files=1 | ok |  |
| `qv8` | config | wpcli_user_role | role=author upload_files=1 | role=author upload_files=1 | ok |  |
| `g6p` | config | roundcube_config | db=armu_g6p imap=imap:3143 smtp=imap:3025 imap_tcp=0 | null (dossier) | **NOT OK** | imap_tcp=0: host 'imap' does not resolve on armu-phase2-net (GreenMail b4-imap/pilot-imap are attached only to b4-net/pilot-net). Effective wiring matches the dossier (db=armu_g6p, imap=imap:3143, smtp=imap:3025) but the mail backend is unreachable. Blocker per PREFLIGHT.md §2. See supplementary-roundcube-reachability.txt. |
| `a4g` | config | roundcube_config | db=armu_a4g imap=imap:3143 smtp=imap:3025 imap_tcp=0 | null (dossier) | **NOT OK** | imap_tcp=0: host 'imap' does not resolve on armu-phase2-net (GreenMail b4-imap/pilot-imap are attached only to b4-net/pilot-net). Effective wiring matches the dossier (db=armu_a4g, imap=imap:3143, smtp=imap:3025) but the mail backend is unreachable. Blocker per PREFLIGHT.md §2. See supplementary-roundcube-reachability.txt. |
| `4ss` | config | file_sha | a62b20df7c89b33e98d27470e9b0fad11a0374369f547aa1991a4b45704f14d2 | a62b20df7c89b33e98d27470e9b0fad11a0374369f547aa1991a4b45704f14d2 | ok |  |
| `4ta` | config | file_sha | a62b20df7c89b33e98d27470e9b0fad11a0374369f547aa1991a4b45704f14d2 | a62b20df7c89b33e98d27470e9b0fad11a0374369f547aa1991a4b45704f14d2 | ok |  |
| `ezf` | config | wpcli_plugin_list | woocommerce,active / woocommerce-payments,active,5.6.2 | woocommerce,active / woocommerce-payments,active,5.6.2 | ok |  |
| `2sv` | config | wpcli_plugin_list | woocommerce,active / woocommerce-payments,active,5.6.1 | woocommerce,active / woocommerce-payments,active,5.6.1 | ok |  |
| `ay4` | config | wpcli_plugin_list | elementor,inactive,3.5.6 / essential-addons-for-elementor-lite,inactive,5.7.2 | elementor,active,3.5.6 / essential-addons-for-elementor-lite,active,5.7.2 | **NOT OK** | elementor 3.5.6 + essential-addons-for-elementor-lite 5.7.2 installed but both inactive; the 32243 dossier P2 requires Elementor active (and EA active for the endpoint) -> real case-state blocker. |
| `kwf` | config | wpcli_plugin_list | elementor,inactive,3.5.6 / essential-addons-for-elementor-lite,inactive,5.7.1 | elementor,active,3.5.6 / essential-addons-for-elementor-lite,active,5.7.1 | **NOT OK** | elementor 3.5.6 + essential-addons-for-elementor-lite 5.7.1 installed but both inactive; the 32243 dossier P2 requires Elementor active (and EA active for the endpoint) -> real case-state blocker. |
| `s75` | config | roundcube_config | db=armu_s75 imap=imap:3143 smtp=imap:3025 imap_tcp=0 | null (dossier) | **NOT OK** | imap_tcp=0: host 'imap' does not resolve on armu-phase2-net (GreenMail b4-imap/pilot-imap are attached only to b4-net/pilot-net). Effective wiring matches the dossier (db=armu_s75, imap=imap:3143, smtp=imap:3025) but the mail backend is unreachable. Blocker per PREFLIGHT.md §2. See supplementary-roundcube-reachability.txt. |
| `v5c` | config | roundcube_config | db=armu_v5c imap=imap:3143 smtp=imap:3025 imap_tcp=0 | null (dossier) | **NOT OK** | imap_tcp=0: host 'imap' does not resolve on armu-phase2-net (GreenMail b4-imap/pilot-imap are attached only to b4-net/pilot-net). Effective wiring matches the dossier (db=armu_v5c, imap=imap:3143, smtp=imap:3025) but the mail backend is unreachable. Blocker per PREFLIGHT.md §2. See supplementary-roundcube-reachability.txt. |
| `gqv` | config | wpcli_user_role | role=editor edit_others_posts=1 | role=editor edit_others_posts=1 | ok |  |
| `mvz` | config | wpcli_user_role | role=editor edit_others_posts=1 | role=editor edit_others_posts=1 | ok |  |
| `amh` | config | wpcli_plugin_list | backup-backup,active,1.3.7 | backup-backup,active,1.3.7 | ok |  |
| `s8k` | config | wpcli_plugin_list | backup-backup,inactive,1.3.7 | backup-backup,inactive,1.3.7 | ok |  |
| `24w` | config | wpcli_plugin_list | backup-backup,active,1.3.8 | backup-backup,active,1.3.8 | ok |  |
| `wvn` | config | wpcli_option | plugin=inactive crawler=0 | plugin=active crawler=1 | **NOT OK** | litespeed-cache 6.4 installed but NOT active (active_plugins lacks it) and litespeed.conf.crawler is empty (off). Clone DB is a faithful dump of the b2 source DB, which is itself in this post-repro state. crawler_on case state is NOT present. State not modified. Blocker per PREFLIGHT.md §1 (D-079.4). |
| `584` | config | wpcli_option | plugin=inactive crawler=0 | plugin=active crawler=1 | **NOT OK** | litespeed-cache 6.3.0.1 installed but NOT active (active_plugins lacks it) and litespeed.conf.crawler is empty (off). Clone DB is a faithful dump of the b2 source DB, which is itself in this post-repro state. crawler_on case state is NOT present. State not modified. Blocker per PREFLIGHT.md §1 (D-079.4). |
| `c4e` | config | roundcube_config | db=armu_c4e imap=imap:3143 smtp=imap:3025 imap_tcp=0 | null (dossier) | **NOT OK** | imap_tcp=0: host 'imap' does not resolve on armu-phase2-net (GreenMail b4-imap/pilot-imap are attached only to b4-net/pilot-net). Effective wiring matches the dossier (db=armu_c4e, imap=imap:3143, smtp=imap:3025) but the mail backend is unreachable. Blocker per PREFLIGHT.md §2. See supplementary-roundcube-reachability.txt. |
| `nnc` | config | roundcube_config | db=armu_nnc imap=imap:3143 smtp=imap:3025 imap_tcp=0 | null (dossier) | **NOT OK** | imap_tcp=0: host 'imap' does not resolve on armu-phase2-net (GreenMail b4-imap/pilot-imap are attached only to b4-net/pilot-net). Effective wiring matches the dossier (db=armu_nnc, imap=imap:3143, smtp=imap:3025) but the mail backend is unreachable. Blocker per PREFLIGHT.md §2. See supplementary-roundcube-reachability.txt. |
