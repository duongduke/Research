# Arm U — per-case ops + readiness gate (D-078.3)

> **Evaluator-side.** `gate-spec.json` maps hostname → case → build/state/port.
> Do **not** hand it (or this file) to the scanner.

`case-gate.sh` replaces the 24917-only `case-ops.sh` as the general entry point
for every scored case (65) plus the no-GT `6341` case. The 24917 pair is folded
into the same engine (its actual Phase-1 container/DB/network/tree are in the
spec; no wrapper is needed).

## Files

| File | Role |
|---|---|
| `gate-spec.json` | generated per-case spec (66 cases) |
| `build_gate_spec.py` | reproducible generator; `--check` validates the file |
| `case-gate.sh` | the tool: `start|stop|verify|restore|gate` |
| `preflight-plan.json` / `.md` | D-079.1: one evaluator-side check per `manual` item |
| `build_preflight_plan.py` | reproducible preflight-plan generator; `--check` validates it |
| `resolve-manual.py` | folds `preflight-evidence.json` into `gate-spec.json` (verified items only) |
| `PREFLIGHT.md` | lab runbook for the preflight |
| `tests/smoke-gate.sh` | workspace-only smoke harness (HTTP check kinds) |
| `tests/smoke-evaluator.sh` | workspace-only smoke harness (`evaluator` kind + resolve-manual) |
| `tests/stub-gate-*.sh` | test-only `docker` / `curl` stubs |

## Usage

```bash
# on labtest, from the workspace copy of arm-u/ops
set -a; . ~/armu-phase2/lab.env; set +a          # ARMU_CLONE_DB_PASS / ARMU_DB_ROOT_PASS
export ARMU_INGRESS_CONF=~/armu-phase2/nginx-ingress-all.conf

./case-gate.sh s7h start
./case-gate.sh s7h gate          # strict pre-run gate; rc 0 = safe to measure
./case-gate.sh s7h verify        # same checks, rc 1 only on FAIL
./case-gate.sh s7h restore       # between runs: siteurl/home + neutral title + pinned state
./case-gate.sh s7h stop
```

`gate` = `verify` **plus**:

1. the clone container (`armu-<token>` / the Phase-1 `armu-pilot24917-*`) is
   `Running`;
2. the ingress config maps `<hostname>` to that clone's backend port
   (`docker exec armu-ingress nginx -T`, or `ARMU_INGRESS_CONF`);
3. a static identity path (plugin readme / `readme.html` / `CHANGELOG.txt` —
   `core/CHANGELOG.txt` for Drupal 8 — / `joomla.xml` / the app root) is
   byte-identical through the ingress and directly on the clone port. `GET /`
   is checked for status only: a WordPress direct request may
   canonical-redirect to the ingress `siteurl`.

Exit codes: `0` ok · `1` check FAIL · `2` usage/env · `3` unknown token or a
strict gate blocked by a `MANUAL` check · `5` docker/restore step failed.

`MANUAL` checks are **not** fake passes: they name state that is not
HTTP-observable (DB-level config, planted fixtures, auth/GT-only state, or an
exact build that the HTTP signal cannot expose). `verify` reports them and
still returns 0 if nothing FAILed; `gate` blocks (rc 3) unless the operator
confirms them and re-runs with `ARMU_GATE_ALLOW_MANUAL=1`.

**D-079.1 preflight (no blanket override).** Each `manual` item is resolved
individually into an `evaluator` gate: the lab runs the command from
`preflight-plan.json`, records `preflight-evidence.json` + per-item evidence
under `arm-u/preflight/`, and `resolve-manual.py` converts only the `ok:true`
items. Unverified items stay `manual` and `gate` still blocks. `PREFLIGHT.md`
is the runbook. Do not set `ARMU_GATE_ALLOW_MANUAL=1` globally; after a complete
preflight the strict `gate` must pass with no manual item left.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `ARMU_GATE_SPEC` | `ops/gate-spec.json` | spec path |
| `ARMU_INGRESS_ADDR` | `127.0.0.1:80` | ingress listener (host mode) |
| `ARMU_INGRESS_PORT` | `18080` | scanner-side port in `Host:` / `--resolve` |
| `ARMU_GATE_HTTP_MODE` | `host` | `host` = `-H Host:` to `ARMU_INGRESS_ADDR`; `resolve` = `--resolve host:18080:127.0.0.1` |
| `ARMU_INGRESS_CONTAINER` | `armu-ingress` | live `nginx -T` source |
| `ARMU_INGRESS_CONF` | `phase2/nginx-ingress-all.conf` | fallback config |
| `ARMU_SCAN_LABELS` | `ops/scan-labels.sh` | label scanner |
| `ARMU_PILOT_COMPOSE_DIR` | `$HOME/armu-pilot-24917` | 24917 trees/DB |
| `ARMU_CLONE_ROOT` | `$HOME/armu-phase2` | Phase-2 trees |
| `ARMU_DB_PASS` | — | 24917 DB password (env only) |
| `ARMU_CLONE_DB_PASS` | — | Phase-2 per-case DB password (env only) |
| `ARMU_DB_ROOT_PASS` | — | `armu-db` root (Drupal 7 title restore only) |

Credentials are **never** stored in the spec or printed. The spec stores only
the *name* of the env var (`db_pass_env`).

## Gate checks

| `check` | What it does |
|---|---|
| `version` | `server_header`, `x_generator`, `wp_generator`, `readme_stable_tag`, `changelog`, `joomla_xml`, `php_header`, `rcversion` |
| `config_probe` | status / body substring / `Location` substring / header regex; optional `path_as_is` and `direct_compare` (D-078.2 marker equivalence) |
| `label_scan` | `scan-labels.sh` exit 0 |
| `ingress_route` | `GET /` status + static identity path ingress-vs-direct + upstream port |
| `port_leak` | no standalone `190xx` / `1883x` / `1330x-1334x` in any ingress response (a port must not be part of a longer digit run, so e.g. the timestamp `1791333506` is not a leak) |
| `manual` | known non-HTTP-observable state (reported, not faked) |
| `evaluator` | D-079.1 resolved item: run the gate's `command` on labtest (docker exec / DB read on the clone) and compare its trimmed stdout with `expect`; PASS only on exact match. Never scanner input. |

## Spec schema (per case)

`token`, `hostname`, `case_id`, `cve_id`, `app_group`, `scored`, `status`,
`blocker`, `clone_container`, `clone_backend_port`, `clone_db`,
`clone_db_user`, `db_host`, `db_network`, `db_pass_env`, `tree_root_env`,
`tree_subpath`, `wp_plugin_slug`, `plugin_state`, `whl_page`,
`neutral_title`, `root_status`, `gates[]`.

Gate kinds: `version`, `config_probe`, `label_scan`, `ingress_route`,
`port_leak`, `manual`, and `evaluator` (fields `command`, `expect`,
`evidence_ref`, `manual_item`, `manual_note`; produced by `resolve-manual.py`).

## Validation

```bash
python3 -m json.tool ops/gate-spec.json > /dev/null
python3 ops/build_gate_spec.py --check        # 66 cases, 65 scored
python3 -m json.tool ops/preflight-plan.json > /dev/null
python3 ops/build_preflight_plan.py --check   # 47 manual items
bash -n ops/case-gate.sh
shellcheck -S warning ops/case-gate.sh
bash ops/tests/smoke-gate.sh                  # HTTP check kinds
bash ops/tests/smoke-evaluator.sh             # evaluator kind + resolve-manual
```

## 24917 handling

The two Phase-1 containers are **folded in**, not wrapped:

- `s7h` → container `armu-pilot24917-vuln`, DB `wp_pilot24917_v`, network
  `armu-pilot24917-net`, tree `$ARMU_PILOT_COMPOSE_DIR/wordpress/v`.
- `scm` → `armu-pilot24917-fixed`, `wp_pilot24917_f`, `wordpress/f`.

Their gates are the real 24917 signals: readme `Stable tag` (1.9 / 1.9.1),
`/wp-login.php` → 301 on the ingress origin, and `/wp-admin/options.php` +
`Referer` → 302 with `?rqsecret` / `?404`. Both pass `gate` (rc 0) with no
`MANUAL` entry.

## Known limitations (review these)

1. **Drupal 8 exact minor build** (`8.5.0` vs `8.5.1`, `8.6.9` vs `8.6.10`,
   `8.9.8` vs `8.9.9`, …) is **not** HTTP-observable: `X-Generator` only
   exposes `Drupal 8`. The spec records the exact build and emits a `MANUAL`
   gate; the evaluator-side source is `core/lib/Drupal.php` (as used by
   `verify-phase2`).
2. **CVE-2019-10692** readme `Stable tag` is `trunk`; the plugin version is not
   pinned by the readme. The `wpgmza/v1/markers` route probe confirms the
   feature but not the build → `MANUAL`.
3. **CVE-2020-25213 fixed** readme `Stable tag` is `8.0.5` while the plugin
   header is `8.0.6` (design-map §2.1 records the mismatch); the readme check
   confirms the observed readme, not the header → `MANUAL`.
4. **CVE-2021-23017 (nginx)** `Server: nginx/1.18.0 (Ubuntu)` cannot confirm
   the Ubuntu package revision (R2); `dpkg 1.18.0-6ubuntu14.21` is ground
   truth → `MANUAL`.
5. **Config-state gates** exist only where an artifact pins an HTTP signal
   (24917 redirects, 6340 module routes, 12640/12641 installer 404, 23752 API,
   3460 registration form, 10924 2FA route, 41773/42013 marker, 21661 fixture
   asset, 10692 markers route). DB-level state (2FA option, plugin
   active/inactive, planted `.mo`, unsafe file field, crawler option,
   author/editor roles, auth mail sessions) is `MANUAL`.
6. **`restore`** re-applies `siteurl`/`home`, the neutral title, and the pinned
   plugin/`whl_page` state. It does **not** re-apply every `config_state`
   (2FA, module on/off, installer, planted fixtures) — the `gate` is the
   detector for those. Drupal 8 `site_name` is not automated (SQL/config is
   not portable); Drupal 7 is restored via `armu-db` when
   `ARMU_DB_ROOT_PASS` is set.
7. The three **CVE-2021-41773** cases are in the spec (D-078 authorizes cloning
   them) but their clones do not exist yet; `gate` fails loudly until they are
   built. The marker probe uses `--path-as-is` and `direct_compare` so a
   nginx path-normalisation difference is recorded (D-078.2), not hidden.
