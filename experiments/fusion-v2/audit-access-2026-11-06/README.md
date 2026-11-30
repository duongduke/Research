# Access-path audit — Fusion v2 lab (READ-ONLY), 2026-11-06

> **Scope:** read-only audit of the current lab access path, to inform a redesign of the
> Arm U access path (target: a scanner on a separate machine receives 1 URL + 1 CVE and
> assesses over unauthenticated HTTP/HTTPS).
>
> **Nothing was changed:** no NAT/firewall/Docker/ufw change, no container start/stop/toggle,
> no fixture change, no scan of the lab, no commit, nothing written to `context/`.
> All requests sent were benign `GET`/`HEAD` on already-ready fixtures (max 6 requests per
> fixture) plus TCP connect tests.
>
> **Timestamp of observation:** 2026-11-06 14:42–14:52 UTC (labtest clock = UTC,
> walkzz clock = UTC+07; the two clocks agree on the UTC instant).
>
> **Ground rules applied:** `context/DECISIONS.md` D-005 (loopback + SSH tunnel),
> D-067 (unauth only), D-068 (cohort 65), D-069 (benchmark campaign), D-074 (native scope).

## 1. How the audit was performed

Access: password SSH (`sshpass`, password read from the gitignored `ssh_vm.txt`, never
printed or stored in this artifact). Tooling on the workspace host: `ssh`, `sshpass`,
`curl`, `nc`, `ping`.

Helper used (not persisted in the repo):

```bash
# /tmp/opencode/labssh.sh <ip> <user> <remote command...>
pw=$(awk -v ip="$1" 'BEGIN{f=0} /^ip:/{f=($2==ip)} f&&/^pass:/{sub(/^pass:[ ]*/,"");print;exit}' ssh_vm.txt)
SSHPASS="$pw" sshpass -e ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o LogLevel=ERROR -o ConnectTimeout=10 "$2@$1" "${@:3}"
```

Commands run **on each VM** (read-only):

```bash
ip -br addr; ip route; ip -br link; ip neigh
cat /sys/class/net/*/address; lspci | grep -i ethernet
ss -tlnp ; ss -tlnH | awk '{print $4}'      # listeners, loopback vs 0.0.0.0
systemctl is-active ufw ; command -v iptables nft ufw ; cat /etc/ufw/ufw.conf
sudo -n iptables -L -n ; sudo -n nft list ruleset ; sudo -n ufw status
docker ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}'
docker network ls ; docker network inspect <net> ; docker volume ls
docker image ls --digests ; docker inspect <c> (NetworkMode/PortBindings/RestartPolicy)
nginx -v ; grep -RnE 'server_name|proxy_pass|listen|root' /etc/nginx/sites-enabled/
```

Commands run **from a scanner candidate** (workspace host, walkzz, labtest):

```bash
timeout 3 bash -c 'echo > /dev/tcp/<ip>/<port>'   # connect test only
curl -sS -m5 -I http://<ip>/                      # HEAD only
ssh -N -L <port>:127.0.0.1:<port> labtest@192.168.153.141   # transient, closed after test
```

## 2. Result summary (short)

1. **There is no client-facing ingress.** Every fixture container is published on
   `127.0.0.1:<port>` of its VM. No host web server on labtest; walkzz has an **unrelated**
   stock nginx on `0.0.0.0:80` (static "Welcome to nginx!", `server_tokens off`, no
   `proxy_pass`) — it is **not** a gateway to any case.
2. **No NAT/port-forward carries a fixture port out of the VM.** Verified empirically from
   three vantage points: the VM's own NIC IP, the peer VM, and the workspace host all get
   connection-refused on `192.168.153.141:8081` while `127.0.0.1:8081` on the VM answers 200.
3. **The only working access paths are loopback and loopback-with-SSH-tunnel**, exactly as
   D-005/D-069 describe (`transport_location = on-vm-loopback` or `ssh-tunnel-*`).
4. **A same-port SSH tunnel works and is content-identical** (`-L 8831:127.0.0.1:8831` → 200,
   no redirect). A **different-port** tunnel injects a wrong absolute `Location` because the
   WordPress `siteurl` is baked to `http://127.0.0.1:8830` (observed: `Location:
   http://127.0.0.1:8830/` while the client is on `127.0.0.1:18830`).
5. **URL ≠ case.** 70 inventory cases live behind **47 (VM, port) endpoints**; 9 endpoints
   host 2–7 cases, and the variant (`vuln`/`fixed`, 2FA on/off, plugin active/inactive) is
   state, not URL. Three port numbers (`8081`, `8082`, `8083`) exist on **both** VMs, so a
   flat "one local port per URL" tunnel scheme collides across VMs.
6. **No HTTPS anywhere in the cohort** (0 listeners on 443; all 66 live-target URLs are
   `http://`), so an HTTPS unauth path cannot be exercised in this lab as-is.
7. **The intended scanner host (Kali `192.168.153.129`) is not reachable** (ICMP + TCP fail
   from workspace host, labtest and walkzz; ARP `FAILED` on labtest) — it is off or off-network.
   Reachability was therefore tested from walkzz and from the workspace host instead.

## 3. Blockers (explicit, not silently resolved)

| # | Blocker | Impact | What would close it |
|---|---|---|---|
| B1 | `sudo -n` requires a password on both VMs → `iptables -L -n`, `nft list ruleset`, `ufw status` all refused; `/etc/ufw/user.rules` is `0640 root:root`. | Host firewall rules **unverified**; only listener-level evidence (nothing bound off-loopback) supports the isolation claim. | Passwordless rules for one read-only `iptables -S`/`ufw status` run, or user-supplied output. |
| B2 | VMware NAT / port-forward table lives on the Windows host, not readable from the guests. | "no port-forward exists" is proven only **empirically** (refused from 3 vantage points), not from config. | Read-only view of VMware `vmnetnat.conf` on the host. |
| B3 | Kali `192.168.153.129` unreachable (ARP FAILED, ICMP/TCP fail). | The planned scanner host could not be tested from. Substituted walkzz + workspace host. | Power on / attach the Kali VM to VMnet8. |
| B4 | No client-facing web gateway exists to compare against. | The "ingress vs loopback" comparison is limited to the negative NIC-IP test + like-for-like tunnel test. | None needed unless a gateway is built (a design decision, not taken here). |
| B5 | No TLS listener in the cohort. | HTTPS unauth assessment is untestable in the current lab. | Add a TLS front end (design decision, not taken here). |
| B6 | walkzz's 3 Apache containers are **Exited (0) 3 days ago**. | The 3 CVE-2021-41773 cases are not servable right now (`8081–8083` refused). | `docker start` of the 3 containers + CGI gate (a prep action; explicitly not done in a read-only pass). |

## 4. Where the details are

- `inventory.md` — VM/network tables, reachability matrix, Docker inventory, the traced
  request path, and the per-case URL/port structure.
- `raw/` — the verbatim command outputs quoted in `inventory.md` are reproduced inline there;
  each block is labeled with the command that produced it, so it can be re-run.
