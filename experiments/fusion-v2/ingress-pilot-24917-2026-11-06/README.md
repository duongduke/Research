# Ingress pilot — CVE-2021-24917 (WPS Hide Login 1.9 vs 1.9.1)

Date: 2026-11-06. Status: **built + verified**. Evaluator-side preparation only.
Scope: two *separate* clone fixtures + a loopback nginx ingress on `labtest`.
The original `b2-wp-v`/`b2-wp-f` fixture, NAT/firewall, the cohort and the
D-069 artifacts were **not** modified.

## Topology (loopback only)

```
walkzz (scanner)                     labtest
┌──────────────┐   SSH tunnel   ┌─────────────────────────────────────────────┐
│ 127.0.0.1:   │───────────────▶│ 127.0.0.1:18029 nginx ──▶ 127.0.0.1:18830   │
│   18029/18030│                │ 127.0.0.1:18030 nginx ──▶ 127.0.0.1:18831   │
└──────────────┘                │            pilot24917-vuln / -fixed         │
                                │            DB: 127.0.0.1:13330              │
                                └─────────────────────────────────────────────┘
```

- Ingress ports: **18029** = vuln, **18030** = fixed (neutral ports per
  `methodology/fusion-v2-arm-u-access-redesign-2026-11-06.md` §C table).
- Backend ports: 18830 / 18831, published on `127.0.0.1` only.
- No backend port is reachable from walkzz; only the two ingress ports via the tunnel.

## Tunnel

Run on walkzz (operator enters the labtest password; walkzz has no sshpass/key):

```bash
ssh -N -L 18029:127.0.0.1:18029 -L 18030:127.0.0.1:18030 labtest@192.168.153.141
```

For the 2026-11-06 verification a transient `SSH_ASKPASS` helper was used
non-interactively and deleted afterwards. The tunnel terminates at nginx, not at
the WordPress backend.

## Reproduce / restore

```bash
# on labtest
cd ~/pilot24917-lab
docker compose up -d          # db, wp-vuln, wp-fixed, ingress
bash ~/pilot24917-lab/verify-pilot24917.sh

# stop (keep data)
docker compose stop
# remove containers (keep volume)
docker compose down
# full delete
docker compose down -v && rm -rf ~/pilot24917-lab
```

Files in this directory are the reproducible source of the stack:
`docker-compose.yml`, `nginx/ingress.conf`, `db-init/01-init.sql`, `verify-pilot24917.sh`.
They were copied to `/home/labtest/pilot24917-lab/` on the VM.

## WP state prep (the only state changes)

The clones are copies of the `b2` WordPress trees; the DBs are dumps of
`wp_b2_v` / `wp_b2_f` imported into new databases `wp_pilot24917_v` /
`wp_pilot24917_f` in a **new** mariadb container/volume. Changes applied to the
clones only:

```bash
wp option update siteurl http://127.0.0.1:18029   # 18030 for fixed
wp option update home    http://127.0.0.1:18029
wp plugin activate wps-hide-login
```

Restore of the siteurl/home on each clone (if ever needed):
`wp option update siteurl http://127.0.0.1:18830` (resp. `18831`) and same for `home`.
The original `b2-db` databases were only read (mysqldump), never written.

## Verification (2026-11-06)

| Check | vuln (18029) | fixed (18030) |
|---|---|---|
| `wp plugin list` | wps-hide-login **active 1.9** | **active 1.9.1** |
| `whl_page` | `rqsecret` | `rqsecret` |
| readme Stable tag | `1.9` | `1.9.1` |
| `/wp-login.php` | 301 → `/-/-/.../` | 301 → `/-/-/.../` |
| `/wp-admin/options.php` + Referer | 302 → `/?rqsecret&redirect_to=…&reauth=1` | 302 → `/?404` |
| backend port leak | none | none |

Full logs: `artifacts/verify-labtest-2026-11-06.txt`,
`artifacts/verify-walkzz-2026-11-06.txt`. Path comparison:
`COMPARISON-2026-11-06.md`. Port→backend map: `pilot-24917-ingress-map-2026-11-06.json`.
