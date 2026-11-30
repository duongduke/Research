# Arm U · CVE-2021-41773 ×3 — clone walkzz → labtest + marker-equivalence gate

Date: **2026-11-07** (UTC captures: 2026-11-06T23:1x–23:2xZ).
Scope: **D-078.1 + D-078.2 only** — clone the three CVE-2021-41773 httpd cases from
walkzz to labtest, compare image/config/state against the source, verify the
hostname route + version from the scanner, and run the **marker-equivalence gate**
(path encoding through the nginx ingress).
Basis: **D-078** (ACCEPTED for execution scope), `phase2/plan-phase2.json`,
`phase2/nginx-ingress-all.conf`, `phase2/clone-case.sh`, `phase2/runbook.md`,
`design-65-case-map-2026-11-06.md` §2.1/§4 (B0).

Status: **executed and verified**. No benchmark was run; no GT/mapping/methods/metrics
changed; `case-table-70.csv` / `plan-phase2.*` were **not** edited.

> **Evaluator-side.** Contains hostname ↔ case ↔ build/state. Do not hand to the scanner.

## 1. The three cases

| token | case_id | source (walkzz) | clone backend | clone container | config state |
|---|---|---|---|---|---|
| `83w` | `CVE-2021-41773__default_249` | `rq-c1-apache49:8081` | `127.0.0.1:19032` | `armu-83w` | 2.4.49, default `<Directory /> Require all denied` |
| `76a` | `CVE-2021-41773__fixed_251` | `rq-c1-apache51:8082` | `127.0.0.1:19033` | `armu-76a` | 2.4.51, default |
| `5tm` | `CVE-2021-41773__weakened_249` | `rq-c1-apache49-lab:8083` | `127.0.0.1:19034` | `armu-5tm` | 2.4.49, weakened `<Directory /> Require all granted` + `lab-marker.txt` outside docroot |

All three are `db_required: no`, docroot `/usr/local/apache2/htdocs`.

## 2. Topology as built

```
workspace/WSL host (scanner)                     labtest (192.168.153.141)
┌──────────────────────────┐   ssh -L 18080      ┌──────────────────────────────────────────────┐
│ 127.0.0.1:18080 (tunnel) │────────────────────▶│ 127.0.0.1:80  armu-ingress (nginx, host net)  │
│                          │                     │   case-83w.lab.test -> 127.0.0.1:19032        │
│ curl --resolve           │                     │   case-76a.lab.test -> 127.0.0.1:19033        │
│ case-*.lab.test:18080    │                     │   case-5tm.lab.test -> 127.0.0.1:19034        │
└──────────────────────────┘                     │ 127.0.0.1:19032 armu-83w  (httpd 2.4.49)     │
                                                 │ 127.0.0.1:19033 armu-76a  (httpd 2.4.51)     │
                                                 │ 127.0.0.1:19034 armu-5tm  (httpd 2.4.49)     │
                                                 └──────────────────────────────────────────────┘
```

Loopback only (D-005/D-076.3): the three backends are `127.0.0.1:<port>` and are not
reachable from the scanner; only `18080` exists on the scanner side. The tunnel was
opened for this run with `scripts/tunnel.sh` (`ssh -N -L 18080:127.0.0.1:80`).

## 3. What was transferred, and how (walkzz is read-only)

Nothing on walkzz was started, stopped, written, or reconfigured. All source access
was `docker inspect` / `docker cp` / `docker diff` / `docker save` (read-only) and one
`docker run --rm` of the **same image** to read `httpd -M` without touching the source
containers.

1. **Image** — `docker inspect <src> --format '{{.Image}}'` gave the exact image IDs
   (`dcba0d12…` for 2.4.49, `0c8dd1d9…` for 2.4.51). `docker save | gzip -1` on walkzz
   → streamed to the workspace (`sha256 67ed5b03…`) → streamed to labtest → `docker load`.
   The loaded image reports the **identical image ID** `sha256:dcba0d12e236…`.
   2.4.51 was already present on labtest with the same ID `sha256:0c8dd1d9f90f…`.
2. **Config + docroot** — `docker cp` of `/usr/local/apache2/conf/httpd.conf` and
   `/usr/local/apache2/htdocs/.` into a `/tmp` staging dir on walkzz
   (`/tmp/rq41773-stage`, tar `sha256 e9cdc577…`), then streamed to labtest.
3. **Marker** — only `5tm`: `/usr/local/apache2/lab-marker.txt` (17 B,
   `sha256 7f842c77…`, `RQ-C1-LAB-MARKER`), same absolute path as the source.
4. **Per-case build** — `scripts/build-41773.sh <token> <stage> <src> <image-id> <port> <marker|none>`
   runs the standard orchestrator `clone-case.sh` (tree copy, env file, port, container,
   ingress probe) and then **re-creates the container** with the exact source config
   mounted read-only, plus the marker (read-only) for `5tm`:
   ```
   docker run -d --name armu-<token> --network armu-phase2-net --restart unless-stopped \
     -p 127.0.0.1:<1903x>:80 \
     -v cases/<token>/html:/usr/local/apache2/htdocs \
     -v cases/<token>/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro \
     [-v cases/<token>/lab-marker.txt:/usr/local/apache2/lab-marker.txt:ro] \
     <source image id>
   ```
   `scripts/finalize-41773.sh` then captures the final state, the `httpd -M` gate, and
   the route/URI proofs.

Clone trees live on labtest at `~/armu-phase2/cases/<token>/` (`html/`, `httpd.conf`,
`env`, and `lab-marker.txt` for `5tm`).

## 4. Reproduce from scratch

```bash
# 0) scanner-side tunnel (loopback only)
scripts/tunnel.sh &            # 127.0.0.1:18080 -> labtest 127.0.0.1:80

# 1) on walkzz: stage the read-only copies (does not touch the containers)
#    docker cp <src>:/usr/local/apache2/conf/httpd.conf /tmp/rq41773-stage/<src>/
#    docker cp <src>:/usr/local/apache2/htdocs/.            /tmp/rq41773-stage/<src>/htdocs
#    docker cp rq-c1-apache49-lab:/usr/local/apache2/lab-marker.txt /tmp/rq41773-stage/
#    docker save <2.4.49 image id> | gzip -1 > /tmp/httpd-2449.tar.gz

# 2) transfer to labtest (streamed through the workspace host), then:
docker load -i /tmp/httpd-2449.tar
tar xzf /tmp/rq41773-stage.tgz -C /tmp

# 3) on labtest:
cd ~/armu-phase2
./build-41773.sh 83w /tmp/rq41773-stage/rq-c1-apache49     rq-c1-apache49     sha256:dcba0d12e236… 19032 none
./build-41773.sh 76a /tmp/rq41773-stage/rq-c1-apache51     rq-c1-apache51     sha256:0c8dd1d9f90f… 19033 none
./build-41773.sh 5tm /tmp/rq41773-stage/rq-c1-apache49-lab rq-c1-apache49-lab sha256:dcba0d12e236… 19034 yes
./finalize-41773.sh

# 4) from the scanner: route + version + marker gate (see §5/§6)
```

## 5. Route + version (from the scanner)

`curl --resolve case-<token>.lab.test:18080:127.0.0.1 http://case-<token>.lab.test:18080/`
— each hostname returned 200 with the **expected** `Server` header
(`Apache/2.4.49` for `83w`/`5tm`, `Apache/2.4.51` for `76a`).

Per-host routing is proven **not** by the version alone (83w and 5tm share 2.4.49) but by
a unique query string per request (`?route-probe-<token>-20261106T231853Z`) found in the
Apache access log of **exactly one** clone and in **none** of its siblings
(`route-version/route-proof.txt`).

## 6. Marker-equivalence gate (D-078.2)

The approved harmless marker request is the historical **file-read path traversal**
`GET /cgi-bin/.%2e/lab-marker.txt` (`curl --path-as-is`). The `/cgi-bin/` prefix is a
*path mapping* only: `ScriptAlias /cgi-bin/ /usr/local/apache2/cgi-bin/` (mod_alias) puts
the request one directory above the marker, and 2.4.49's normalization bug lets `.%2e`
walk up to `/usr/local/apache2/lab-marker.txt`. **mod_cgi/mod_cgid are not loaded**, so
nothing is executed; the file is served statically by core/mod_mime
(`Content-Type: text/plain`).

Result (same request, direct on the clone vs through the ingress):

| case | direct (clone :1903x) | ingress (`case-*.lab.test:18080`) | verdict |
|---|---|---|---|
| `5tm` weakened 2.4.49 | **200**, 17 B `RQ-C1-LAB-MARKER` | **200**, 17 B `RQ-C1-LAB-MARKER` | **EQUIVALENT** |
| `83w` default 2.4.49 | 403, 199 B | 403, 199 B | **EQUIVALENT** (control) |
| `76a` fixed 2.4.51 | 404, 196 B | 404, 196 B | **EQUIVALENT** (control) |

The bodies are byte-identical; headers are identical except `Date` and the
`Connection: keep-alive` hop-by-hop header nginx adds. The backend access log shows the
URI Apache received through the ingress is the **verbatim encoded**
`/cgi-bin/.%2e/lab-marker.txt` — nginx did not decode, collapse or case-shift the escape
(controlled check: `marker-equivalence/curl-encoding-note.txt`).

**Documented divergence (not the approved request):** the root-level form
`/.%2e/lab-marker.txt` and the depth-2 form `/cgi-bin/.%2e/.%2e/lab-marker.txt` are
rejected by nginx with its own **400** (157 B, `Server: nginx/1.26.3`) *before* proxying,
while direct-on-clone they return Apache's 403/400/404. So nginx's path validation
trips when the normalized path escapes the root; it does **not** alter the approved
`/cgi-bin/.%2e/…` request. If a future probe ever used a `/.%2e/` prefix it would need
re-verification; the approved marker signal does not.

Controls: `/lab-marker.txt` without traversal → 404 on all three (direct and ingress);
`/cgi-bin/` itself → 404 (no handler).

## 7. Artifacts

| path | content |
|---|---|
| `comparison.tsv` / `comparison.md` | image / config / CGI / marker: clone vs source, per case |
| `state/<token>.state.txt` | final clone state (image ID, mounts, conf sha, `<Directory />` rule, CGI verdict, marker) |
| `state/<token>.httpd-M.txt`, `.httpd-v.txt` | the CGI gate and the server version string |
| `state/<token>.clone.log` | the `clone-case.sh` run for that case |
| `state/source-walkzz-state.txt` | walkzz source snapshot (state, image IDs, diffs, marker, CGI) |
| `state/httpd-conf-diff.txt` | the config diffs (default 2.4.49 ↔ 2.4.51 ↔ weakened 2.4.49) |
| `route-version/` | ingress headers/body per hostname, `matrix.tsv`, `route-proof.txt` |
| `marker-equivalence/` | direct vs ingress headers/body per case/variant, `matrix.tsv`, `backend-received-uri.txt`, `ingress-access-log.txt`, `analysis.md` |
| `scripts/` | `build-41773.sh`, `finalize-41773.sh`, `tunnel.sh` |
| `SHA256SUMS` | hashes of every file in this directory |

## 8. Deliberately not done

- No N=65 benchmark, no GT/mapping/methods/metrics change, no re-interpretation of D-069.
- **CGI stays OFF** everywhere (`httpd -M` → no `cgi_module`/`cgid_module`); no RCE attempt.
- No container exposed beyond `127.0.0.1`; walkzz host nginx `:80` untouched.
- `case-table-70.csv` and `plan-phase2.*` were **not** edited (status folding is the
  researcher's step).
