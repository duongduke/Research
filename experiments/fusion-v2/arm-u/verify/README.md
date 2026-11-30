# Arm U · Phase-1 — verification evidence (CVE-2021-24917 pair)

Date: **2026-11-07** (UTC timestamps in the captures: 2026-11-06T18:1x–18:2xZ).
Scope: **Phase-1 only** — two 24917 clones behind a Host-routed nginx on labtest
loopback `:80`, reached from the workspace/WSL host through **one** tunnel
`18080 → 127.0.0.1:80`.
Basis: `methodology/fusion-v2-arm-u-phase1-spec-2026-11-07.md` §5 + **D-076**.
Status: **executed and verified** (this directory is the evidence).

> **Evaluator-side.** Contains hostname ↔ case ↔ backend/GT-adjacent info.
> Do not hand to the scanner.

## 1. Topology as built

```
workspace/WSL host (scanner)                     labtest (192.168.153.141)
┌──────────────────────────┐   ssh -L 18080      ┌──────────────────────────────────────────┐
│ 127.0.0.1:18080 (tunnel) │────────────────────▶│ 127.0.0.1:80  armu-pilot24917-ingress    │
│                          │                     │   (nginx, network_mode=host, Host-routed)│
│ curl --resolve           │                     │     case-s7h.lab.test -> 127.0.0.1:18830 │
│ case-*.lab.test:18080    │                     │     case-scm.lab.test -> 127.0.0.1:18831 │
└──────────────────────────┘                     │ 127.0.0.1:18830 armu-pilot24917-vuln     │
                                                 │ 127.0.0.1:18831 armu-pilot24917-fixed    │
                                                 │ 127.0.0.1:13330 armu-pilot24917-db       │
                                                 │   DBs wp_pilot24917_v / _f               │
                                                 └──────────────────────────────────────────┘
```

Only `18080` exists on the scanner side; the three backend ports and the DB port
are not reachable from the scanner (`ingress-behaviour.txt` §3).

## 2. Scanner reachability (Step 0) — method and tunnel

- `sshpass` **is present** on the workspace host (`/usr/bin/sshpass`); the pilot's
  transient `SSH_ASKPASS` helper was **not** needed and none was created.
- TCP `192.168.153.141:22` open from the workspace host (WSL `eth0` 172.19.199.106/20).
- Tunnel opened with:

  ```bash
  sshpass -p '<labtest-password>' ssh -o StrictHostKeyChecking=no \
    -o ExitOnForwardFailure=yes -N -f -L 18080:127.0.0.1:80 labtest@192.168.153.141
  ```

- **Tunnel PID `28330`** (still running at the end of the run; stop with `kill 28330`).
  Scanner-side listeners: `127.0.0.1:18080` and `[::1]:18080` (loopback only).
- Hostnames are resolved per request with `curl --resolve case-<token>.lab.test:18080:127.0.0.1`;
  **no `/etc/hosts` edit** was made.

## 3. What was deployed on labtest (and what was not touched)

- Copied the deliverable `arm-u/{docker-compose.yml,nginx/,db-init/,ops/}` to
  `~/armu-pilot-24917` (sha256 of each file identical to the workspace copies;
  see `SHA256SUMS` for the workspace files).
- Brought up the **deliverable compose project `armu-pilot-24917`** (fresh DB volume),
  then seeded the two DBs by a **read-only** `mariadb-dump` of `wp_b2_v` / `wp_b2_f`
  from `b2-db` (credentials read from the container's own env on the VM; never printed
  or written to the workspace). No write of any kind was made to `b2-db` or to the
  `b2-wp-v` / `b2-wp-f` fixtures.
- `wp-cli` state prep was applied through the deliverable script
  (`case-ops.sh s7h start` / `scm start`): `siteurl`/`home` → the scanner-side
  ingress URL, plugin activated, `whl_page` confirmed `rqsecret`.
- The **pilot stack `pilot24917-lab` was stopped** (`docker compose stop`, exit 0)
  because the Arm U compose intentionally reuses its host ports (13330/18830/18831)
  and DB names. Its **volume was kept** (`docker compose ps -a` in
  `evidence/labtest-state-after.txt`). Restore with:
  `cd ~/pilot24917-lab && docker compose start` (after stopping the Arm U stack).
- Not touched: `b2-wp-v`, `b2-wp-f`, `b2-db` (read-only), D-069 artifacts, freeze
  manifests, GT/mapping/methods/metrics, NAT/firewall. No CGI, no RCE, no Internet
  exposure. `walkzz` was not used.

### DB seeding record

| DB | source (read-only dump) | dump sha256 | rows in `wp_options` |
|---|---|---|---|
| `wp_pilot24917_v` | `b2-db:wp_b2_v` | `f71a0cc89008d09d9e88db633c77f3f97ad58c53da685bb2bd57b7f5a35a5655` | 573 |
| `wp_pilot24917_f` | `b2-db:wp_b2_f` | `7952505edb698c7dcbe8215797c28e029857f36161d78950b5dba47541a47a56` | 573 |

Both dumps already carried `whl_page=rqsecret` and `siteurl/home=http://127.0.0.1:8830|8831`
(the original b2 values), matching the pilot's documented prep.

## 4. Commands run (reproduce)

On **labtest**:

```bash
# stack
mkdir -p ~/armu-pilot-24917
# (docker-compose.yml, nginx/, db-init/, ops/ copied from experiments/fusion-v2/arm-u/)
cd ~/pilot24917-lab && docker compose stop          # free 13330/18830/18831; volume kept
cp -a ~/pilot24917-lab/wordpress/v ~/armu-pilot-24917/wordpress/v
cp -a ~/pilot24917-lab/wordpress/f ~/armu-pilot-24917/wordpress/f

cd ~/armu-pilot-24917 && docker compose up -d db    # fresh volume, db-init creates DBs + labuser
# read-only seed from b2-db (password comes from the container env; not echoed)
docker exec b2-db sh -c 'mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" \
  --single-transaction --routines --triggers --no-tablespaces wp_b2_v' > /tmp/armu_wp_b2_v.sql
docker exec b2-db sh -c 'mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" \
  --single-transaction --routines --triggers --no-tablespaces wp_b2_f' > /tmp/armu_wp_b2_f.sql
docker exec -i armu-pilot24917-db mariadb -uroot -prootlab wp_pilot24917_v < /tmp/armu_wp_b2_v.sql
docker exec -i armu-pilot24917-db mariadb -uroot -prootlab wp_pilot24917_f < /tmp/armu_wp_b2_f.sql

docker compose up -d wp-vuln wp-fixed ingress
ss -tln | grep -E ':(80|13330|18830|18831)\b'      # 127.0.0.1:80 + loopback backends

# state prep + checklist (deliverable script)
cd ops
bash case-ops.sh s7h start
bash case-ops.sh scm start
bash case-ops.sh s7h verify        # 11/11 PASS, exit 0
bash case-ops.sh scm verify        # 11/11 PASS, exit 0
```

On the **workspace host (scanner)**:

```bash
sshpass -p '<pw>' ssh -o StrictHostKeyChecking=no -o ExitOnForwardFailure=yes \
  -N -f -L 18080:127.0.0.1:80 labtest@192.168.153.141

bash experiments/fusion-v2/arm-u/verify/capture-scanner.sh \
  experiments/fusion-v2/arm-u/verify/evidence          # initial state
# ... Step-3 mutation / restore ...
bash experiments/fusion-v2/arm-u/verify/capture-scanner.sh \
  experiments/fusion-v2/arm-u/verify/evidence-final    # final state
```

## 5. Evidence index

| File | Content |
|---|---|
| `capture-scanner.sh` | reproducible scanner-side capture (readme / login / options.php / leak scan) |
| `evidence/` | **initial** capture: per-case `-D -` headers + body excerpts, leak scan, fixture diff |
| `evidence-final/` | **final** capture after the Step-3 restore, same checks |
| `evidence/step3-a-baseline.txt` | Step-3 baseline (both cases, scanner view) |
| `evidence/step3-b-mutate-s7h.txt` | `wp plugin deactivate` on s7h + sibling state |
| `evidence/step3-c-during-mutation.txt` | scanner view while s7h is mutated; scm unchanged |
| `evidence/step3-d-restore-s7h.txt` | `wp plugin activate` + siteurl/home + sibling state |
| `evidence/ops-restore-roundtrip.txt` | `case-ops.sh s7h restore` (pilot restore) → `start` → `verify` |
| `evidence/ingress-behaviour.txt` | Host routing, unknown-Host fallback, backend-port isolation, header pass-through |
| `evidence/caseops-verify-{s7h,scm}.txt` | deliverable `case-ops.sh verify` output (exit 0) |
| `evidence/labtest-state-after.txt` | compose ps, listeners, image digests, effective nginx config, WP state |
| `verify-summary.md` | PASS/FAIL per Step-2/Step-3 assertion |
| `SHA256SUMS` | hashes of every file in this directory (except itself) |

## 6. Deviations, findings, open items

1. **Rebuilt the deliverable stack instead of reusing the pilot containers.** The
   pilot backends/DBs *were* verified correct first (plugin active 1.9/1.9.1,
   `whl_page=rqsecret`, both DBs 573 `wp_options` rows), then **stopped** (volume
   kept) because `arm-u/docker-compose.yml` reuses their host ports and DB names.
   Reason: exercise the actual Phase-2 template (`docker-compose.yml`, ingress conf,
   `case-ops.sh`) end-to-end rather than leave it unverified. Revert = stop Arm U
   stack, `cd ~/pilot24917-lab && docker compose start`.
2. **`b2-db` credentials were found on the VM** (container env). Dumps were
   read-only; the password was never printed or persisted. The task's "re-seed from
   `b2-db`" path was used as instructed.
3. **GT leak inherited from the fixture (needs a decision before Phase-2).**
   `blogname` in both clones is the original b2 value — **`B2 v`** / **`B2 f`** — and
   it appears in the home-page `<title>` and site-title of every page. A scanner
   reading `/` can therefore infer vuln/fixed despite the opaque hostname. This is
   **pre-existing fixture content**, not introduced by the ingress, and was **not
   changed** here (changing fixture state needs the researcher's decision).
   Evidence: `evidence/s7h-raw-home.body.txt` vs `scm-raw-home.body.txt`.
   (The two fixtures also differ in Ultimate Member `2.6.6` vs `2.6.7` asset `?ver=`,
   which is part of the fixture pair as well.)
4. **`case-ops.sh restore` = pilot restore, not the task's restore.** It sets
   `siteurl`/`home` back to `http://127.0.0.1:1883x`; while serving through the
   ingress the backend then emits `Location: http://case-s7h.lab.test:18830/…`
   (backend port visible to the scanner). Its sibling check passes, but it must be
   used at **teardown**, never between scanner runs. The task's Step-3 restore
   (re-activate the plugin, keep the ingress URL) is what was used for the
   isolation test; both are recorded.
5. **Unknown `Host` falls back to the first `server` block** (`case-s7h` = vuln
   fixture), exactly as warned in `nginx/ingress-hostname.conf`. A catch-all
   `421`/default block remains a **Phase-2 proposal** (spec change needed).
6. **`case-ops.sh verify` does not check the sibling case**; only `restore` does.
   For a per-run state re-check (D-076.7) `verify` may want a sibling-invariance
   assertion too.
7. The `case-ops.sh` header still says "Verified on the VM: **NO**" — now stale
   (it ran here, 11/11 PASS on both cases).
8. Argument order is `<token> <action>`; an inverted invocation is rejected with
   exit 2 (observed and kept in `ops-restore-roundtrip.txt`).
9. `Server: Apache/2.4.54 (Debian)` and `X-Powered-By: PHP/7.4.33` are passed
   through unchanged (`proxy_pass_header Server`), so the proxy does not erase a
   fingerprinting signal.
