# Inventory & measurements — access-path audit 2026-11-06 (READ-ONLY)

Evidence classes used below:
- **[OBS]** observed from a vantage point (scanner-side connect/HTTP, or a process listing).
- **[CFG]** read from configuration / Docker metadata on the VM.
- **[UNV]** not verified (see blockers in `README.md` §3).

---

## 1. VM network inventory

| | **labtest** | **walkzz** | **kali** |
|---|---|---|---|
| OS / kernel | Ubuntu 24.04.5 LTS / 6.8.0-146-generic | Ubuntu 22.04.5 LTS / 6.8.0-138-generic | not reachable [UNV] |
| NIC(s) | `ens33` (single NIC) | `ens33`, `ens37` (two NICs) | — |
| MAC | `00:0c:29:51:32:29` (ens33) | `00:0c:29:a2:83:50` (ens33), `00:0c:29:a2:83:5a` (ens37) | — |
| IP | `192.168.153.141/24` | `192.168.153.136/24` (ens33), `10.10.19.10/24` (ens37) | `192.168.153.129` (declared) |
| Default route | `default via 192.168.153.2 dev ens33` (DHCP) | `default via 192.168.153.2 dev ens33` (DHCP) | — |
| Extra routes | 11 Docker bridges `172.18–172.27.0.0/16`, `docker0 172.17/16` (linkdown) | `10.10.19.0/24 dev ens37`, `10.10.10.0/24 via 10.10.19.1 dev ens37` (static), `docker0` linkdown | — |
| Adapter mode | **VMware NAT** (VMnet8) — inferred | **ens33 = VMware NAT (VMnet8); ens37 = host-only (VMnet1)** — inferred | — |
| Firewall | ufw **active** [OBS `systemctl is-active`]; **rules unreadable** (`sudo` password) [UNV] | ufw **active** [OBS]; **rules unreadable** [UNV] | — |
| SSH | `0.0.0.0:22`, `[::]:22` [OBS] | `0.0.0.0:22`, `[::]:22` [OBS] | — |
| Host web server | **none** [OBS] | **nginx 1.18.0 (Ubuntu)** on `0.0.0.0:80` + `[::]:80` — stock default site, `Server: nginx` (`server_tokens off`), `server_name _;`, **no `proxy_pass`** [CFG] | — |
| Other listeners | 60× `127.0.0.1:<port>` Docker userland-proxy [OBS]; `127.0.0.53/54:53` (systemd-resolved) | `127.0.0.1:631` (CUPS), `127.0.0.1:40901` (unknown, pre-existing) | — |
| Off-loopback container port | **0** (only sshd) [OBS] | **0** (all container ports were loopback; containers currently stopped) [OBS] | — |
| Clock | Etc/UTC 14:49 | Asia/Ho_Chi_Minh 21:49 (= same UTC instant) | — |

**Mode evidence [OBS/CFG]:** `ens33` MACs are VMware `00:0c:29:*`; the NAT gateway `192.168.153.2`
has VMware MAC `00:50:56:e1:cc:d1`; `192.168.153.1` (`00:50:56:c0:00:08`) is the VMware host
adapter and is **not** a route gateway. The `.2` gateway plus the 192.168.153.0/24 addressing is
the VMnet8 (NAT) signature; `10.10.19.0/24` with gateway `10.10.19.1` on the second NIC is the
VMnet1 (host-only) signature. **The exact VMware adapter assignment is a host-side setting and was
not read [UNV].**

### 1.1 Firewall / NAT — what could and could not be read

- [OBS] `sudo -n true` → `sudo: a password is required` on **both** VMs.
- [OBS] `sudo -n iptables -L -n`, `nft list ruleset`, `ufw status` → refused (same reason).
- [CFG] `/etc/ufw/ufw.conf` readable; `/etc/ufw/user.rules`, `user6.rules` are `0640 root:root` → **not readable**.
- [OBS] `net.ipv4.ip_forward = 1` on both (normal for Docker).
- [OBS] `docker info` → `EnableUserlandProxy: true`, `docker-proxy` process count on labtest = **60**
  (one per published port + DB/IMAP ports).
- **No port-forward found in practice:** no fixture port answered on the VM NIC (see §3). Whether a
  VMware NAT port-forward *table* exists is [UNV] (lives on the Windows host).

---

## 2. Docker inventory

### 2.1 labtest `192.168.153.141`

| Item | Value |
|---|---|
| Containers | **61 total**: 58 running, 3 exited |
| Exited (intentional) | `b0-attacker`, `b2-attacker`, `brepl-attacker` — image `python:3.12-alpine` (out-of-band injectors, not method inputs) |
| Port bindings | **All** `127.0.0.1:<port>->80/tcp` (apps) and `127.0.0.1:1330x/1331x->3306/tcp` (DB) — **no `0.0.0.0`, no `host` network mode** [CFG `docker inspect`] |
| Networks | 10 per-batch bridges (`pilot-net`, `batch0-net`, `b1-net`, `b1a-net`, `b2-net`, `b3-net`, `b4-net`, `brepl-net`, `topup-net`, `nginx-23017_default`) + default `bridge`/`host`/`none`. Example `b2-net`: driver bridge, `172.23.0.0/16`, `internal=false` |
| DB containers (9) | `mariadb:10.11` digest `sha256:7db29378d4fd…`, one per lab group: `pilot-db` 13306, `b0-db` 13307, `brepl-db` 13308, `b3-db` 13309, `b2-db` 13310, `b4-db` 13311, `b1-db` 13312, `topup-db` 13313 — **all loopback** |
| Mail containers (2) | `greenmail/standalone:2.1.3` `sha256:d6db42a4fc25…`: `pilot-imap` (`127.0.0.1:3025->3025`, `127.0.0.1:3143->3143`), `b4-imap` (`127.0.0.1:3026`, `127.0.0.1:3144`) |
| App images (pinned) | `wordpress:6.7.1-apache`, `wordpress:6.1.1-php7.4-apache`, `wordpress:5.8.2/5.8.3-apache`, `wordpress:6.2/6.2.0/6.2.1-apache`, `wordpress:6.4.3-apache`, `roundcube/roundcubemail:1.4.3/1.4.4/1.4.11/1.4.12/1.5.3/1.5.5/1.5.6/1.5.7-apache`, `php:8.0-apache`, `httpd:2.4.50/2.4.51`, `drupal@sha256:d6073e2f…`, `rq-c1/nginx-jammy-backport:1.18.0`, `rq-c1/php80-apache-joomla:1.0` — all with recorded digests |
| Volumes | 6 named MariaDB data volumes (`pilot-lab_mariadb-data`, `batch0…`, `batch1…`, `batch2…`, `batch3…`, `batch4-lab_mariadb-data`, `brepl-lab_mariadb-data`, `topup-lab_mariadb-data`) + ~30 anonymous local volumes |
| Reverse proxy / gateway | **none** (no nginx/caddy/traefik/haproxy container; `b0-nginx-jammy` is the nginx CVE *target*, not a proxy) |
| Restart policy | app containers `unless-stopped` (why 58 came back after the 14:35 boot) |

### 2.2 walkzz `192.168.153.136`

| Item | Value |
|---|---|
| Containers | **3 total, 0 running** — `rq-c1-apache49-lab` (was 8083), `rq-c1-apache49` (8081), `rq-c1-apache51` (8082); all **Exited (0) 3 days ago** |
| Port bindings (when up) | `127.0.0.1:808x->80` only [OBS in readiness + `ss` shows nothing now] |
| Networks | default `bridge`, `host`, `none` only |
| Volumes | none |
| Host web | stock nginx `0.0.0.0:80` (see §1) — **not** a gateway |
| Note | these 3 containers are the entire walkzz slice (CVE-2021-41773 ×3) and are currently **down** |

---

## 3. Reachability matrix

Legend: **OK** = TCP connect succeeded; **FAIL** = connection refused / no route / timeout;
**n/t** = not tested (host unreachable).

| Vantage → target | result | note |
|---|---|---|
| **walkzz** → `192.168.153.141:22` | **OK** | inter-VM SSH works |
| **walkzz** → `192.168.153.141:80` | **FAIL** | no host web on labtest |
| **walkzz** → `192.168.153.141:8081` | **FAIL** | container port is loopback-only |
| **walkzz** → `192.168.153.141:8830` | **FAIL** | idem (the 24917 case port) |
| **walkzz** → `192.168.153.141:8190` | **FAIL** | idem (nginx target) |
| **walkzz** → `192.168.153.136:80` (self) | **OK** | host nginx placeholder |
| **walkzz** → `192.168.153.136:8081` (self) | **FAIL** | Apache container stopped |
| **walkzz** → `192.168.153.129:22 / :80` | **FAIL** | Kali unreachable |
| **walkzz** → `192.168.153.2:22` | **FAIL** | NAT gateway, no SSH |
| **labtest** → `192.168.153.136:22` | **OK** | |
| **labtest** → `192.168.153.136:80` | **OK** | host nginx placeholder |
| **labtest** → `192.168.153.136:8081` | **FAIL** | container stopped (and loopback-bound even when up) |
| **labtest** → `192.168.153.141:8081` (**own NIC IP**) | **FAIL** | `curl: (7) … Couldn't connect`; same port on `127.0.0.1` = **200** |
| **labtest** → `192.168.153.129:22 / :80` | **FAIL** | Kali unreachable; `ip neigh` → `192.168.153.129 … FAILED` |
| **workspace host** `172.19.199.106/20` → `192.168.153.141:22` | **OK** | routed via `172.19.192.1` |
| … → `192.168.153.141:80 / :8081 / :8830` | **FAIL** | 404-mapped: no listener off-loopback |
| … → `192.168.153.136:22` | **OK** | |
| … → `192.168.153.136:80` | **OK** | `HTTP/1.1 200`, `Server: nginx` |
| … → `192.168.153.136:8081` | **FAIL** | stopped |
| … → `192.168.153.129:22` | **FAIL** | Kali unreachable |
| **from Kali** (the intended scanner) | **n/t** | host does not answer ping/TCP from any vantage |

**Reading:** the only network-reachable services on the VM subnet are **SSH 22 on both VMs** and the
**unrelated nginx on walkzz:80**. No fixture is reachable over the VM network from anywhere,
including the VM's own NIC IP. That is consistent with D-005 (loopback binding) and confirms the
isolation did not silently change.

---

## 4. Traced request path (case `CVE-2021-24917__vuln` → `b2-wp-v:8830`)

### 4.1 The three possible routes, and what actually happens

```
(A) scanner on the VM / CLI on the VM  ("on-vm-loopback" — what D-069 used)
    scanner → 127.0.0.1:8830 (docker-proxy, userland) → 172.23.0.1 (b2-net gw)
            → b2-wp-v 172.23.0.3:80 (Apache/2.4.54 + PHP/7.4.33, WordPress)      [OBS: 200]

(B) scanner on another machine via SSH local forward
    scanner → 127.0.0.1:<local> (ssh client) → sshd:22 … → 127.0.0.1:8830 on labtest
            → docker-proxy → b2-wp-v:80                                          [OBS: 200/301]
    ✅ only if <local> == 8830, otherwise WordPress absolute Location breaks (see §4.3)

(C) scanner on another machine over the VM network  ("just use the VM IP")
    scanner → 192.168.153.141:8830 → REFUSED (nothing bound off-loopback)         [OBS]
```

### 4.2 Observed evidence (all benign GET/HEAD)

```
# on labtest, loopback (route A)
GET /                -> 200  Server: Apache/2.4.54 (Debian)  X-Powered-By: PHP/7.4.33
GET /wp-login.php    -> 200  (WordPress login form; plugin currently INACTIVE)
GET /rqsecret        -> 301  Location: http://127.0.0.1:8830/rqsecret/   (WP canonical redirect)
GET /wp-content/plugins/wps-hide-login/readme.txt -> 200  "Stable tag: 1.9"

# container-side proof (docker logs b2-wp-v)
172.23.0.1 - - [...] "GET / HTTP/1.1" 200 65479 "-" "curl/8.5.0"
   ^ source = Docker bridge gateway, i.e. the request arrived through host docker-proxy

# false ingress attempt (route C)
curl http://192.168.153.141:8830/  -> curl: (7) Couldn't connect to server
curl http://192.168.153.141:8081/  -> curl: (7) Couldn't connect to server
```

Container-side mapping [CFG]: `docker port b2-wp-v` → `80/tcp -> 127.0.0.1:8830`.
`siteurl`/`home` in the WordPress DB [CFG] = `http://127.0.0.1:8830` (fixed: `8831`).

### 4.3 SSH-tunnel behaviour — the decisive measurement

```
# different local port (18830 -> remote 8830)
GET http://127.0.0.1:18830/          -> 301  Location: http://127.0.0.1:8830/
GET http://127.0.0.1:18830/rqsecret  -> 301  Location: http://127.0.0.1:8830/rqsecret/
        ^ the client cannot follow: 127.0.0.1:8830 is not its own listener

# same local port (8831 -> remote 8831)
GET http://127.0.0.1:8831/           -> 200  (no redirect, Link: http://127.0.0.1:8831/…)
GET http://127.0.0.1:8831/wp-content/plugins/wps-hide-login/readme.txt -> 200
```

So a **same-port tunnel** preserves URL fidelity; a different-port tunnel (or any host/port
rewrite) is corrupted by the application's absolute URLs. This is an application-layer constraint
(WordPress `siteurl`), not a network one: Drupal/Joomla/Roundcube were checked and do **not**
bake the port into their root response (`200`, no absolute `Location` on `/`).

Host-header probe (informative, not a fix): `GET /` with `Host: example.test` on `127.0.0.1:8830`
→ `301 Location: http://example.test:8830/` — i.e. WordPress keeps the client Host but still
**leaks the VM-side port** `8830`.

### 4.4 Client-facing web port comparison (§4 of the brief)

- **No client-facing gateway exists** for any fixture: labtest has no host web server; walkzz's
  nginx:80 is a static placeholder with **no `proxy_pass`/`alias` to any container** [CFG].
- Therefore the "same URL/port via ingress vs direct loopback" comparison can only be the
  **negative** one, which was performed:
  - via ingress (VM NIC IP, same port): **connection refused**;
  - via loopback (same port): **HTTP 200** with identical `Server`/`X-Powered-By`/WP `Link`.
- The tunnel test in §4.3 is the closest available *positive* ingress analogue: same bytes, but
  absolute `Location` differs whenever the port differs.

**Conclusion for this sub-task: no ingress path exists to compare, and no state was changed to
create one.**

---

## 5. Structural findings for the "1 URL + 1 CVE" design

### 5.1 Every live target is loopback-only, HTTP-only

From `experiments/fusion-v2/config/live-targets.labtest.json` + `…walkzz.json` (evaluator-side,
gitignored) [CFG]:

| Property | value |
|---|---|
| case URLs | **66** (63 labtest + 3 walkzz) |
| host in every URL | `127.0.0.1` (100 %) |
| scheme | `http` (66/66); **0 URLs on `https`** |
| unique ports | **46** among the 66 URLs (`8081`–`8930` on labtest, `8081–8083` on walkzz) |
| ports present on **both** VMs | **8081, 8082, 8083** |

Hard-coded policy (source, `experiments/fusion-v2/runtime/policy.py`): the live path rejects any
non-loopback host with `origin_not_loopback` before sending. So today the method **cannot** be
pointed at a routable URL at all — the URL must be `127.0.0.1:<port>` reachable from the CLI host.

### 5.2 One URL does not identify one case

From `readiness/readiness.json` (70 inventory rows) [CFG]:

- 70 cases → **47 distinct `(vm, port)` endpoints**;
- **9 endpoints serve more than one case**:

| endpoint | #cases | cases |
|---|---:|---|
| labtest:8830 | 7 | 2019-10692 vuln, 2020-25213 vuln, 2021-24917 vuln, 2023-28121 vuln, 2023-32243 vuln, 2023-3460 vuln, 2024-28000 vuln |
| labtest:8831 | 7 | same 7 CVEs, `fixed` |
| labtest:8841 | 4 | 2020-12640 config_off/config_on_vuln, 2020-12641 config_off/config_on_vuln |
| labtest:8083 | 3 | 2019-6340 rest_on / rest_off+jsonapi_on / both_off |
| labtest:8930 | 3 | 2023-6553 1.3.7 active / 1.3.7 inactive / 1.3.8 fixed |
| labtest:8081 | 2 | 2024-10924 2FA on / 2FA off |
| labtest:8842 | 2 | 2020-12640 / 12641 config_on_fixed (**excluded from cohort, D-068**) |
| labtest:8907 | 2 | 2020-13671 config_off / config_on_vuln |
| labtest:8843 | 2 | 2021-44026 vuln, 2023-5631 vuln |

For those endpoints, the case variant is **state** (plugin active/inactive, 2FA on/off, Drupal
module state, installer present), which `URL + CVE` cannot express. Any redesign that hands the
scanner "1 URL + 1 CVE" must either (a) encode the variant in the URL (distinct port/vhost/path
per state), or (b) run state-by-state with the same URL and record the live state per run.

### 5.3 Current observed readiness state (unchanged, not reset)

| Observation | Evidence |
|---|---|
| labtest containers all came back after the 14:35 boot (`unless-stopped`); 58 up | [OBS `docker ps`] |
| walkzz's 3 Apache containers are **stopped** (Exited 0, 3 days) → `8081–8083` refused | [OBS] |
| `b2-wp-v` / `b2-wp-f`: `active_plugins` = ultimate-member, woocommerce-payments, woocommerce only → **wps-hide-login / litespeed-cache / elementor / wp-google-maps inactive** (matches `needs-toggle` in the readiness table) | [CFG DB read] |
| `whl_page = rqsecret` present on both builds; `siteurl = http://127.0.0.1:8830` / `:8831` | [CFG] |
| `GET /wp-login.php` (no Referer) → **200 form** ⇒ contract `ambiguity_when` ⇒ a live run in this state is `Unknown`, not Applicable | [OBS] |
| 5 app ports listening but not in the 70-case cohort: `8842` (excluded config_on_fixed), `8845` (b4-rc-153), `8905` (b1-d8-852), `8906` (b1-d8-853), `8910` (b1-d8-8613) | [OBS] |

None of the above was changed during this audit.

---

## 6. What this implies for the redesign (observations only — not a decision)

1. A scanner on a separate machine can reach the fixtures **only** through an SSH tunnel; the
   current tunnel must use the **same port number** as the VM to keep absolute URLs valid, which
   collides for `8081/8082/8083` across the two VMs.
2. Alternatively the scanner must run on the VM (`on-vm-loopback`), which is what D-069 did and is
   not "a scanner on its own machine".
3. A routable single URL (VM IP or hostname) requires a binding change (non-loopback publish) or a
   reverse proxy/gateway — neither exists today, and either would be a deliberate isolation change
   that D-005 was written to avoid.
4. HTTPS is not present at all; adding it requires a TLS front end.
5. Because 9 endpoints are multi-case, "1 URL + 1 CVE" needs a case-variant rule independent of the
   URL (state schedule), or a variant-specific URL.
