# Arm U / D-079 execution-plan state fixes — `preflight2` evidence summary

> **EVALUATOR-SIDE ONLY.** SSH / `docker exec` / DB reads on the `labtest`
> clones. Nothing here (hostnames, clone names, DB names, build/state, mailbox
> names) may be given to the scanner (D-076/D-079). No benchmark was run and no
> git commit was made.

- Date: 2026-11-09 · host `labtest` (192.168.153.141) · loopback only · source
  fixtures (`b2-*`, `b1-*`, `b4-*`, `pilot-*`, …) untouched
- Scope: D-079 execution plan items 1–4 (state prep + dedicated GreenMail) and
  the changed-item re-collection (13671 / 25213 / 10692 / Roundcube ×8)
- New evidence root: `experiments/fusion-v2/arm-u/preflight2/`
  (`arm-u/preflight/` from 2026-11-07 was **not** modified)
- Ops inputs on the VM were synced to the workspace revision **2026-11-09**
  (`preflight-plan.json` sha256 `19086370…`, `gate-spec.json` `d3f5dc56…`,
  `case-gate.sh` `e2edd1c3…`); the previous VM copies are kept in
  `~/armu-phase2/ops/.bak-2026-11-07/`.
- `resolve-manual.py` was **not** run. Every entry in
  `preflight2/preflight-evidence.json` remains `ok:false` (the runner never
  self-confirms); this summary reports observed values only.

## Headline

| group | result |
|---|---|
| 28000 `wvn`/`584` (LiteSpeed + crawler) | **observed `plugin=active crawler=1` on both** (23/23 re-collected items match the plan `expect`) |
| 32243 `ay4`/`kwf` (Elementor + EA) | **both plugins active, versions unchanged** |
| 25213 `285`/`m3s` (WP File Manager) | **both plugins active**; connector actual = **200** on 6.0, **301** on 8.0.6 (not 404 — see blocker B-1) |
| 13671 `mcv`/`38d` (fixed `drupal_field_config`) | **`unsafe_ext_fields=1` on both**; control `epb` = 0 |
| 10692 `w33`/`w8p` (REST route) | **HTTP 200** on both, markers JSON returned |
| Roundcube ×8 + dedicated GreenMail | **8/8** `imap_tcp=1 login=1 creds=1`, per-case mailbox + benign mail verified, isolation verified |

---

## Phase A — plugin state restored on the clones

Method: `clone-case.sh`'s `wpcli()` pattern — `docker run --rm --network
armu-phase2-net` with `wordpress:cli-php7.4` and the clone's per-case DB env.
Only `armu-*` clone trees/DBs were written. Script: `prep-phase-a.sh`;
raw output: `state/`.

| token | state restored | post-state evidence | PASS/FAIL |
|---|---|---|---|
| `wvn` | litespeed-cache active + `litespeed.conf.crawler=1` | `state/wvn-eval.txt` → `plugin=active crawler=1`; `state/wvn-post-plugin-list.txt` → `litespeed-cache,active,6.4`; `state/wvn-crawler-option-get.txt` | **PASS** |
| `584` | same | `state/584-eval.txt` → `plugin=active crawler=1`; `state/584-post-plugin-list.txt` → `litespeed-cache,active,6.3.0.1` | **PASS** |
| `ay4` | elementor + essential-addons-for-elementor-lite active | `state/ay4-post-plugin-list.txt` → `elementor,active,3.5.6` / `essential-addons-for-elementor-lite,active,5.7.2` | **PASS** |
| `kwf` | same | `state/kwf-post-plugin-list.txt` → `elementor,active,3.5.6` / `essential-addons-for-elementor-lite,active,5.7.1` | **PASS** |
| `285` | wp-file-manager active | `state/285-post-plugin-list.txt` → `wp-file-manager,active,6.0` | **PASS** |
| `m3s` | wp-file-manager active | `state/m3s-post-plugin-list.txt` → `wp-file-manager,active,8.0.6` | **PASS** |
| `w33` | wp-google-maps active | `state/w33-post-plugin-list.txt` → `wp-google-maps,active,7.11.18` | **PASS** |
| `w8p` | wp-google-maps active | `state/w8p-post-plugin-list.txt` → `wp-google-maps,active,7.11.17` | **PASS** |

Activation commands and pre-state lists are in `state/<token>-activate-*.txt` and
`state/<token>-pre-plugin-list.txt`. Versions were not changed.

Observation (not a blocker): on `285` the 6.0 plugin logged a PHP warning while
`wp plugin list` loaded it — `fopen(.../uploads/wp-file-manager-pro/fm_backup/
index.php): Permission denied`. The file exists (`1000:1000 644`) and the
connector is reachable (200), so the case state is intact; the warning is a
file-hardening side effect of running wp-cli as container root on the bind
mount. Raw output: `state/285-post-plugin-list.txt`.

---

## Phase B — dedicated GreenMail `armu-greenmail`

Scripts: `greenmail-up.sh` (bring-up), `mailcheck.php` +
`greenmail-verify.sh` (login / benign send / read-back / isolation).

| property | value |
|---|---|
| container | `armu-greenmail` (image `greenmail/standalone@sha256:d6db42a4fc258fec0948b1ae7b579fd06947cc92087c162ec0597972a6c36850`, same digest as the existing `b4-imap`/`pilot-imap`) |
| network | `armu-phase2-net` only (`172.30.0.27`); **no published ports** |
| IMAP / SMTP | container-side `3143` / `3025` (auth enabled via `-Dgreenmail.users=…`) |
| mailboxes | 8 isolated users: `armu8a9 armua4g armuc4e armue5d armug6p armunnc armus75 armuv5c` |
| creds convention | `ARMU_GREENMAIL_USER_<token>` / `ARMU_GREENMAIL_PASS_<token>` (fallback `ARMU_GREENMAIL_USER`/`ARMU_GREENMAIL_PASS` supported by the gate command) |
| creds storage | VM only: `~/armu-phase2/armu-greenmail.env` (mode 600, generated with `openssl rand -hex 16`); container env in `~/armu-phase2/armu-greenmail.container.env` (600). Values are **not** copied into the workspace and are not printed. |
| exposure | `loopback-check.txt` — all `armu-*` publishes are `127.0.0.1:*`; only host listeners outside loopback are `sshd 0.0.0.0:22` and `systemd-resolved 127.0.0.53/54`. |

Per-case mailbox checks (`greenmail/<token>-*.txt`):

| token | IMAP LOGIN | benign mail sent | landed in own mailbox | foreign subject absent (isolation) |
|---|---|---|---|---|
| `8a9` | `login=1 result=OK` | `smtp=1 to=armu8a9@localhost` | `count=1` | `count=0` |
| `a4g` | OK | `armua4g` | 1 | 0 |
| `c4e` | OK | `armuc4e` | 1 | 0 |
| `e5d` | OK | `armue5d` | 1 | 0 |
| `g6p` | OK | `armug6p` | 1 | 0 |
| `nnc` | OK | `armunnc` | 1 | 0 |
| `s75` | OK | `armus75` | 1 | 0 |
| `v5c` | OK | `armuv5c` | 1 | 0 |

Clone config repointing (`roundcube-point-greenmail.sh`, `roundcube/*-effective.txt`):

- `8a9` (1.4.3) and `e5d` (1.4.4): entrypoint ignores `ROUNDCUBEMAIL_*` when
  `config.inc.php` exists → `config.inc.php` edited directly
  (`default_host`/`smtp_server` = `armu-greenmail`, ports 3143/3025) and the
  container restarted.
- `g6p` (1.4.12), `a4g`/`v5c` (1.4.11), `s75` (1.5.5), `c4e` (1.5.7),
  `nnc` (1.5.6): entrypoint **regenerates** `config.docker.inc.php` from
  `ROUNDCUBEMAIL_*` on every start → the clone env file was updated and the
  container recreated with the same image, network, loopback port binding and
  bind mount. `docker inspect` now shows `ROUNDCUBEMAIL_DEFAULT_HOST=armu-greenmail`
  / `ROUNDCUBEMAIL_SMTP_SERVER=armu-greenmail` and the regenerated file carries
  `default_host='armu-greenmail'` / `smtp_server='armu-greenmail'`.
- All 8 clone backend ports stayed `127.0.0.1:190xx` (19020/19021/19037/19038/
  19051/19052/19063/19064).

---

## Phase C — re-collected evidence for the changed items

Runner: `preflight-run.sh` with `ARMU_PREFLIGHT_DIR=…/preflight2/items`,
`ARMU_PREFLIGHT_EVIDENCE=…/preflight2/preflight-evidence.json`,
`ARMU_EVIDENCE_REF_PREFIX=arm-u/preflight2/items`. Script `phase-c-run.sh`;
logs in `logs/`.

### C.1 — 13671 fixed `drupal_field_config`

Command now targets the field **instance**
`field.field.node.article.field_unsafe_file.settings.file_extensions` (not
`field.storage.node.*`).

| token | observed | plan expect | verdict |
|---|---|---|---|
| `mcv` | `unsafe_ext_fields=1` | `unsafe_ext_fields=1` | **match** (`items/mcv-config.txt`) |
| `38d` | `unsafe_ext_fields=1` | `unsafe_ext_fields=1` | **match** (`items/38d-config.txt`) |
| `epb` (control) | `unsafe_ext_fields=0` | `unsafe_ext_fields=0` | **match** (`items/epb-config.txt`) |

Builds unchanged: `mcv` 8.9.9, `38d` 8.9.8, `epb` 8.9.8
(`items/*-version.txt`).

### C.2 — 25213 connector probe (ACTUAL status)

`GET /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php`,
read-only, through the ingress (`Host: case-<token>.lab.test:18080`) and
directly on the clone port (`probes/`).

| token | build | file on disk | ingress status | direct status | notes |
|---|---|---|---|---|---|
| `285` | 6.0 | present (9120 B) | **200** | **200** | body `{"error":["errUnknownCmd"]}` (elFinder executed; no `cmd` supplied) |
| `m3s` | 8.0.6 | **absent** | **301** | **301** | `Location: …/connector.minimal.php/`, `X-Redirect-By: WordPress` (canonical redirect). The trailing-slash URL returns 200 with the **WordPress front page** (no elFinder markers). |

**Actual = 301 on 8.0.6, not 404.** This matches the historical repro's 301;
`gate-spec.json` currently expects `{"status": 404}` for `m3s`, so
`case-gate.sh m3s verify` reports `FAIL config_probe … 301 (expected 404)`
(`gate-verify/m3s.log`). See blocker **B-1**.

### C.3 — 10692 REST route

`GET /?rest_route=/wpgmza/v1/markers` (plain permalinks).

| token | ingress | direct | body |
|---|---|---|---|
| `w33` | **200** | **200** | marker JSON array (`id/map_id/address/…`) |
| `w8p` | **200** | **200** | same shape |

Evidence: `probes/w33-rest.*`, `probes/w8p-rest.*`.

### C.4 — Roundcube ×8 updated `roundcube_config` gate

Plan `expect`: `db=armu_<token> imap=armu-greenmail:3143
smtp=armu-greenmail:3025 imap_tcp=1 login=1 creds=1`.

All 8 observed **exactly** that line (`items/<token>-config.txt`), including a
read-only IMAP `LOGIN`/`LOGOUT` from inside the clone to `armu-greenmail:3143`.
No mail mutation in this gate (the benign message came from Phase B).

### C.5 — preflight evidence map

`preflight2/preflight-evidence.json` — **23 items**, all `rc=0`, all
`ok:false` (not resolved). 23/23 observed values equal the plan `expect`:

```
285::config  wp-file-manager,active,6.0
m3s::config  wp-file-manager,active,8.0.6
ay4::config  elementor,active,3.5.6 / essential-addons-for-elementor-lite,active,5.7.2
kwf::config  elementor,active,3.5.6 / essential-addons-for-elementor-lite,active,5.7.1
wvn::config  plugin=active crawler=1
584::config  plugin=active crawler=1
mcv::config  unsafe_ext_fields=1      mcv::version 8.9.9
38d::config  unsafe_ext_fields=1      38d::version 8.9.8
epb::config  unsafe_ext_fields=0      epb::version 8.9.8
8a9/a4g/c4e/e5d/g6p/nnc/s75/v5c::config  db=armu_<t> imap=armu-greenmail:3143 smtp=armu-greenmail:3025 imap_tcp=1 login=1 creds=1
m3s::version 8.0.6   w33::version 7.11.18   w8p::version 7.11.17
```

---

## Re-verify via `case-gate.sh <token> verify` (`gate-verify/`)

Run for the changed tokens + the Drupal 8 family (read-only HTTP + evaluator
checks; **not** the strict `gate` action, and no `ARMU_GATE_ALLOW_MANUAL`).

**Clean (`rc=0`):** `285`, `w33`, `w8p`, `8a9`, `a4g`, `c4e`, `e5d`, `g6p`,
`nnc`, `v5c`, `wvn`, `584`, `ay4`, `kwf`.

Observed failures (all outside the assigned state fixes except B-1):

| token(s) | failing check | observed | classification |
|---|---|---|---|
| `m3s` | `config_probe` connector | 301 (expected 404) | gate/state reconciliation — **B-1** |
| `mcv`, `38d`, `7fq`, `9j6`, `bpv`, `dnw`, `gc9`, `epb`, `tp8` | `ingress_route` identity `/CHANGELOG.txt` | ingress 404 vs direct 404, **body differs** (the 404 page echoes the requested URL/host) | gate-spec defect — **B-2** |
| `7fq`, `9j6`, `dnw` | `port_leak` | `13335` found in the accumulated ingress body | **false positive** — `"last_comment_timestamp":1791333506` in `/node/1?_format=hal_json` matches `133[0-9]{2}` — **B-3** |
| `s75` (first run only) | `port_leak` | `13302` | **transient false positive**: 3 immediate re-runs PASS; not reproducible in 25 `/` fetches — **B-3** |
| `dnw` | `config_probe /jsonapi/node/article`; `config_probe /node/1?_format=hal_json` | 404 (expected 200); 200 (expected 406) | **real clone-state gap** — the clone has no `jsonapi` module (`core.extension` lacks it; no `modules/contrib/jsonapi` or `core/modules/jsonapi`) → `rest_off_jsonapi_on_869` state not applied — **B-4** |

---

## Blockers / open items for the researcher (nothing marked resolved)

- **B-1 `m3s` connector expectation.** 8.0.6 has no
  `lib/php/connector.minimal.php`; WordPress canonical-redirects the missing
  path to a trailing slash (**301**), then serves the front page (200). The
  gate expects 404. Decide whether the fixed-state predicate is `404`,
  `301 + no elFinder body`, or a follow-redirect status. Evidence:
  `probes/m3s-connector.txt`, `gate-verify/m3s.log`. `285` is unambiguous
  (200 + `errUnknownCmd`).
- **B-2 Drupal 8 identity path.** `gate-spec.json` uses
  `identity_path: /CHANGELOG.txt`, but Drupal 8.9 ships the changelog at
  `core/CHANGELOG.txt`; the docroot file is absent (source `b1-d8-899` also
  lacks it), so both sides 404 and the 404 page echoes the host → body hash
  differs. `/core/CHANGELOG.txt` returns 200 with byte-identical bodies via
  ingress and direct (sha256 `c58e459e…`, checked on `mcv`). Affects all 9
  Drupal 8 clones above; no gate-spec edit was made. Evidence:
  `gate-verify/{mcv,38d,7fq,9j6,bpv,dnw,gc9,epb,tp8}.log`.
- **B-3 `port_leak` heuristic.** The check greps any `133[0-9]{2}` in ingress
  responses; Drupal's `last_comment_timestamp` (e.g. `1791333506`) and
  Roundcube random tokens can contain such substrings. Observed on
  `7fq/9j6/dnw` (deterministic, timestamp) and `s75` (one-off). No real
  backend/DB port was visible (`armu-db` 13340, `b1-db` 13312 are not in the
  responses). Evidence: the logs above.
- **B-4 `dnw` JSON:API state.** `CVE-2019-6340__rest_off_jsonapi_on_869`
  requires contrib `jsonapi` 8.x-1.24; the clone's `core.extension` lists
  `hal`, `rest`, `serialization` but **not** `jsonapi`, and the module tree is
  absent. `/jsonapi/node/article` → 404 (expect 200), HAL → 200 (expect 406).
  This is a state-prep item outside the D-079 fixes executed here; it blocks
  the `dnw` case for the N=65 pass. Evidence: `gate-verify/dnw.log`, plus the
  DB query recorded in this session (`core.extension`, `armu_dnw`).
- **`9k3`** still has no clone (`armu-9k3`/`armu_9k3` absent); it is outside
  the 65 scored cases (unchanged from the 2026-11-07 preflight).

---

## Artifacts & reproduce

```
preflight2/
  prep-phase-a.sh, state/                 Phase A activations + post-state
  greenmail-up.sh, greenmail-verify.sh, mailcheck.php,
  greenmail/                              GreenMail container + per-case mailbox checks
  roundcube-point-greenmail.sh, roundcube/ clone config repointing evidence
  phase-c-run.sh, items/, preflight-evidence.json, logs/
  phase-c-probes.sh, probes/              connector + REST probes (ingress/direct)
  gate-verify/                            case-gate.sh <token> verify logs
  loopback-check.txt                      exposure check
```

Reproduce on `labtest` (credentials from `~/armu-phase2/lab.env` and
`~/armu-phase2/armu-greenmail.env`, both 600; never printed):

```bash
cd ~/armu-phase2/preflight2
./prep-phase-a.sh
./greenmail-up.sh && ./greenmail-verify.sh
./roundcube-point-greenmail.sh
./phase-c-run.sh
./phase-c-probes.sh
```

Workspace-side checks (unchanged spec/plan): `python3
build_preflight_plan.py --check` → `47 items, 0 expect:null`; `python3
build_gate_spec.py --check` → `66 cases, 65 scored`.

## What was NOT done

- No `resolve-manual.py` run; no `ok:true` written; `gate-spec.json` not edited.
- `arm-u/preflight/` (2026-11-07) untouched (file mtimes still 2026-11-07).
- No source-fixture writes: only `armu-*` clones and the new `armu-greenmail`.
- No benchmark, no N=65 run, no git commit.
- No `ARMU_GATE_ALLOW_MANUAL` override anywhere.
