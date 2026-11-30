# Arm U · F1–F3 verification (CVE-2021-24917 pair)

Date: **2026-11-07** (capture timestamps are UTC: `2026-11-06T18:5x–19:0xZ`).
Scope: **F1–F3 only** (D-077) on the two Phase-1 clones — neutral title,
421 catch-all, `restore` vs `teardown`, sibling isolation. **No benchmark.**
Basis: `context/DECISIONS.md` D-076/D-077; `methodology/fusion-v2-arm-u-phase1-spec-2026-11-07.md`.
This directory is **separate from** and does **not** modify `../verify/` (Phase-1).

> **Evaluator-side.** Contains hostname ↔ case ↔ backend/GT-adjacent info.
> Do not hand to the scanner.

## 1. Topology (unchanged from Phase-1)

```
workspace/WSL host (scanner)                    labtest (192.168.153.141)
127.0.0.1:18080 (ssh -L)  ───────────────────▶  127.0.0.1:80  armu-pilot24917-ingress (nginx, host net)
                                                   ├─ default_server  -> 421 (no proxy)      [F2]
                                                   ├─ case-s7h.lab.test -> 127.0.0.1:18830  (WPS Hide Login 1.9)
                                                   └─ case-scm.lab.test -> 127.0.0.1:18831  (WPS Hide Login 1.9.1)
                                                127.0.0.1:13330 armu-pilot24917-db (wp_pilot24917_v / _f)
```

The tunnel (`pid 28330`) was already open and still listening on `127.0.0.1:18080`
(`00-scanner-tunnel.txt`). Backend/DB ports are VM-loopback only and are not
reachable from the scanner.

## 2. What was synced to labtest (task A)

The workspace F1–F3 revision was copied into the compose dir the ingress mounts
(`~/armu-pilot-24917/`). sha256 workspace == VM for all three files:

| file | sha256 |
|---|---|
| `nginx/ingress-hostname.conf` | `8c392f0e35bfa9752fe76f95eda2dc0f0157dda806a9c2921f0a46960e3db2b0` |
| `ops/case-ops.sh` | `7a191f618489015e4476b7f798481eab3df4fea9fa460143905eca8c7e670fde` |
| `ops/scan-labels.sh` | `c94157dda0f9029af7bcddba6403da3ee72b795f79302ff59dad881a572eb97e` |

The pre-F1–F3 `nginx/ingress-hostname.conf` + `ops/case-ops.sh` were saved on the VM
under `/tmp/armu-phase1-orig/` before overwriting (not part of the workspace).

Reload (not restart) so the running ingress picks up the new config without
recreating containers:

```bash
docker exec armu-pilot24917-ingress nginx -t
docker exec armu-pilot24917-ingress nginx -s reload
ss -tln | grep -E ':(80|13330|18830|18831)\b'   # 127.0.0.1:80 LISTEN
```

Effective config now has `listen 127.0.0.1:80 default_server; server_name _; return 421;`
(`01-sync-and-ingress.txt`).

## 3. Commands run (reproduce)

On **labtest** (`~/armu-pilot-24917/ops`):

```bash
bash case-ops.sh s7h restore      # F1: blogname B2 v -> WordPress
bash case-ops.sh scm restore      # F1: blogname B2 f -> WordPress
bash case-ops.sh s7h verify       # 18/18 PASS
bash case-ops.sh scm verify       # 18/18 PASS

# F3 dirty / restore / teardown cycle (s7h only)
wp option update blogname "B2 v"; wp plugin deactivate wps-hide-login   # via the wpcli pattern
bash case-ops.sh s7h restore      # back to ready; sibling checked before/after
bash case-ops.sh s7h teardown     # pilot-style: siteurl/home -> 127.0.0.1:18830
bash case-ops.sh s7h restore      # back to ready
bash case-ops.sh s7h verify
bash case-ops.sh scm verify
```

On the **scanner** (workspace host, through the tunnel):

```bash
bash experiments/fusion-v2/arm-u/ops/scan-labels.sh http://case-s7h.lab.test:18080/
bash experiments/fusion-v2/arm-u/ops/scan-labels.sh http://case-scm.lab.test:18080/
curl --resolve case-zzz.lab.test:18080:127.0.0.1 http://case-zzz.lab.test:18080/   # 421
```

**Scanner resolution note (deviation, documented):** `scan-labels.sh` has no
`--resolve` flag, and this host has no `case-*.lab.test` entry in `/etc/hosts`
(and no non-apt sudo to add one). The scans were run with an unchanged
`scan-labels.sh` and a `curl` shim earlier in `PATH` that injects
`--resolve <host>:18080:127.0.0.1` for the four lab hostnames (`05a-scanner-shim.txt`).
The script's own documented alternative — `ARMU_SCAN_HOST=<host>:18080` against
`http://127.0.0.1:18080/` — is equivalent and does not need the shim.

## 4. Evidence index

| File | Content |
|---|---|
| `00-scanner-tunnel.txt` | scanner-side tunnel listener; backend ports closed on the scanner |
| `01-sync-and-ingress.txt` | workspace↔VM sha256, effective nginx catch-all, `ss -tln`, loopback-only ports |
| `03-f1-restore-s7h.txt` | `case-ops.sh s7h restore`: `B2 v -> WordPress`, sibling unchanged |
| `04-f1-restore-scm.txt` | `case-ops.sh scm restore`: `B2 f -> WordPress`, sibling unchanged |
| `05-f1-scan-labels-s7h.txt` | `scan-labels.sh` on s7h — **exit 0**, home + feed clean |
| `05a-scanner-shim.txt` | the `--resolve` curl shim used on the scanner (script unchanged) |
| `06-f1-scan-labels-scm.txt` | `scan-labels.sh` on scm — **exit 0**, home + feed clean |
| `07-f1-titles-home-feed.txt` | manual `<title>` extraction: home + `/feed/` + `/?feed=rss2`, no `B2 v`/`B2 f` |
| `08-f1-legit-signals.txt` | readme `Stable tag` 1.9 / 1.9.1, `options.php` 302 markers, no backend-port leak |
| `09-f2-421-routing.txt` | assigned Host → 200 fixture; `case-zzz`/`case-qqq` → 421, body is nginx, not the fixture |
| `10-f3-dirty-s7h.txt` | s7h dirtied (`B2 v`, plugin inactive) + scanner view + sibling state |
| `11-f3-restore-s7h.txt` | `restore` returns s7h to ready; sibling unchanged |
| `12-f3-sibling-unchanged.txt` | scm still 1.9.1 / `?404` / `WordPress` after the cycle |
| `12-f3-restore-failloud-smoke.txt` | workspace smoke test 43/43, incl. "restore detects a sibling change (rc=1 + loud ERROR)" |
| `13-f3-teardown-s7h.txt` | `teardown` warning + siteurl→backend + scanner sees backend port in `Location` |
| `14-f3-restore-after-teardown.txt` | `restore` after teardown → ready state again |
| `15-caseops-verify-s7h.txt` | `case-ops.sh s7h verify` — 18/18 PASS, exit 0 |
| `16-caseops-verify-scm.txt` | `case-ops.sh scm verify` — 18/18 PASS, exit 0 |
| `17-phase1-sha256-check.txt` | `../verify/SHA256SUMS` re-verified: 45/45 OK |
| `18-originals-untouched.txt` | `b2-wp-v/f` still `B2 v`/`B2 f`; b2 containers not restarted; b2 DBs unchanged |
| `verify-summary.md` | PASS/FAIL per F1/F2/F3 assertion |
| `SHA256SUMS` | hashes of every file here except itself |

## 5. Findings / deviations (no ops-script bug found)

1. **`/feed/` is not an RSS document in this deployment** (plain permalinks): it
   returns the home page. `scan-labels.sh` already falls back to `/?feed=rss2` and
   reports which path it scanned; both paths were also checked manually and carry
   `<title>WordPress</title>` with no `B2 v`/`B2 f`.
2. **`verify` now reports 18 checks, not the Phase-1 "11/11".** The F1–F3 revision
   added `blogname`, home-title, RSS-title, and sibling checks; the original 11
   are a subset. Not a regression.
3. **Teardown visibly exposes the backend port** (by design, D-077.3): after
   `teardown`, the scanner saw `Location: http://127.0.0.1:18830/…` on
   `options.php` and `http://case-s7h.lab.test:18830/…` on `/wp-login.php`, and
   `GET /` became a 301 to the loopback origin. `restore` returned the case to
   the ingress origin.
4. **`scan-labels.sh` non-2xx behaviour** (unchanged): a 421 is reported as a WARN
   and the (nginx) body is scanned; it exits 0 when clean. Covered by the smoke test.
5. **No write to `b2-*`**: `b2-wp-v/f` still serve `B2 v`/`B2 f`, their containers
   were not restarted (`StartedAt 14:35Z`, before this pass), and the b2 DBs still
   hold the original `blogname`. Only `wp_pilot24917_v/_f` were changed.
