# verify-summary — CVE-2021-41773 ×3 (D-078)

Date: 2026-11-07 (captures 2026-11-06T23:13–23:21Z). Evidence: this directory.
Basis: **D-078**; `phase2/plan-phase2.json`; `phase2/nginx-ingress-all.conf`.
**No benchmark was run.** `case-table-70.csv` and `plan-phase2.*` were not edited.

## 1. Verdict per case

| token | case_id | image | config | CGI off | marker | route | version | marker-equivalence | overall |
|---|---|---|---|---|---|---|---|---|---|
| `83w` | `CVE-2021-41773__default_249` | PASS | PASS | PASS | PASS | PASS | PASS | PASS (control) | **PASS** |
| `76a` | `CVE-2021-41773__fixed_251` | PASS | PASS | PASS | PASS | PASS | PASS | PASS (control) | **PASS** |
| `5tm` | `CVE-2021-41773__weakened_249` | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **PASS** |

`pending-equivalence`: **none** on the approved marker request.

## 2. Assertion detail

### A. Clone vs source (Task B)

| # | assertion | 83w | 76a | 5tm |
|---|---|---|---|---|
| A1 | clone image ID == source image ID | PASS `dcba0d12…` | PASS `0c8dd1d9…` | PASS `dcba0d12…` |
| A2 | `httpd.conf` sha == source (default cases == image default; 5tm == source bind file) | PASS `50c86e0b…` | PASS `c45f7e2a…` | PASS `ea0c6356…` |
| A3 | intended state: `<Directory />` rule / `Alias /lab/` | PASS `denied`, 0 | PASS `denied`, 0 | PASS `granted`, 1 |
| A4 | `httpd -M` → **no** cgi module (source and clone) | PASS `NO_CGI_MODULE` | PASS `NO_CGI_MODULE` | PASS `NO_CGI_MODULE` |
| A5 | `lab-marker.txt` presence matches source | PASS absent | PASS absent | PASS present, `sha256:7f842c77…`, 17 B, `root:root`, same mtime |
| A6 | docroot `index.html` sha == source | PASS `f2dcc96d…` | PASS `f2dcc96d…` | PASS `f2dcc96d…` |
| A7 | backend bound `127.0.0.1` only (D-005) | PASS `127.0.0.1:19032` | PASS `127.0.0.1:19033` | PASS `127.0.0.1:19034` |

### B. Route + version from the scanner (Task C)

| # | assertion | result |
|---|---|---|
| B1 | `case-83w.lab.test:18080` routes to **armu-83w** (not a sibling) | PASS — unique `?route-probe-83w-20261106T231853Z` appears only in `armu-83w`'s log; siblings 0 |
| B2 | `case-76a.lab.test:18080` routes to **armu-76a** | PASS — same method; siblings 0 |
| B3 | `case-5tm.lab.test:18080` routes to **armu-5tm** | PASS — same method; siblings 0 |
| B4 | `Server` version correct | PASS — `Apache/2.4.49 (Unix)` / `Apache/2.4.51 (Unix)` / `Apache/2.4.49 (Unix)` |
| B5 | status codes | PASS — 200 / 200 / 200, body 45 B `It works!` |
| B6 | unknown Host still 421 (F2 intact) + Phase-1 pair still 200 | PASS — `case-unknown.lab.test` → 421; `case-s7h`/`case-scm` → 200 (`state/ingress-regression.txt`) |

### C. Marker-equivalence gate (Task D)

| # | assertion | result |
|---|---|---|
| C1 | approved request `GET /cgi-bin/.%2e/lab-marker.txt` direct-on-clone reproduces the historical signals | PASS — 5tm 200 + `RQ-C1-LAB-MARKER`; 83w 403; 76a 404 (matches `experiments/reproduce-cve-2021-41773/03–05-*.txt`) |
| C2 | same request through the ingress is **identical** (status + body) | PASS — all three; bodies byte-identical, headers differ only `Date` + nginx `Connection: keep-alive` |
| C3 | nginx forwards the encoded path unaltered for the approved request | PASS — Apache receives the escape as sent (not decoded to `.`, not collapsed; case preserved — `curl-encoding-note.txt`) |
| C4 | `5tm` GT remains valid through the ingress | **PASS — equivalent** |
| C5 | `83w` / `76a` controls equivalent | **PASS — equivalent** |
| C6 | divergence documented for non-approved forms | PASS — `/.%2e/…` and depth-2 are answered **400 by nginx** (157 B, `nginx/1.26.3`) instead of Apache's 403/400/404; recorded, not used as a signal |

### D. Safety / scope

| # | assertion | result |
|---|---|---|
| D1 | CGI stays OFF (no `cgi_module`/`cgid_module`), no RCE attempted | PASS |
| D2 | nothing published beyond `127.0.0.1`; scanner reaches only `18080` | PASS |
| D3 | walkzz source fixtures never written | PASS — `docker diff` identical to the pre-run state (only the pre-existing marker add for `5tm`); `StartedAt` 2026-11-03, `RestartCount=0`; only read-only `inspect`/`cp`/`save` used |
| D4 | walkzz source containers "still running" | **NOT APPLICABLE AS PHRASED** — all three were **exited** before this run (`FinishedAt 2026-11-03T11:59Z`) and were not started, stopped or modified by this work. See §3. |
| D5 | no benchmark, no GT/mapping/methods/metrics change, no plan/table edit | PASS |

## 3. Notes / discrepancies (recorded, not resolved)

1. **Source containers are exited, not running.** At the start of this session all three
   walkzz containers reported `State=exited` (`FinishedAt` 2026-11-03T11:59Z,
   `RestartCount=0`), contradicting `design-65-case-map` §2.1 ("đã làm 00:25Z; chưa stop").
   They were **not** started, because starting them would change source state and was not
   needed: `docker cp`, `docker inspect`, `docker diff`, `docker save` all work on stopped
   containers, and the CGI gate was read with a throw-away `docker run --rm` of the same
   image. If the B0 batch later needs the sources live, that is a separate, explicit step.
2. **`5tm` marker mtime.** `docker cp`/tar truncated the sub-second mtime; it was restored
   to `2026-09-30T00:13:55.775464Z` (recovered from the source `ETag`) so that
   `Last-Modified` and `ETag` match the source exactly. Recorded in `comparison.md` §5.
3. **`RepoTags`/`RepoDigests` on the 2.4.49 clone are empty** (loaded from `docker save`,
   no registry pull). Image identity is the content-addressed ID, which is identical.
4. **`plan-phase2.json` on labtest still says `pending` for these three tokens**, and the
   workspace copy's blocker text differs (`cross-VM (walkzz)…` vs `chưa clone…`). Status
   folding is deliberately left to the researcher; no plan/table file was edited.
5. `armu-83w`, `armu-76a`, `armu-5tm` are left **running** so the researcher can inspect
   them; they are RAM-cheap (~40–80 MB each). Stop with `docker stop armu-<token>`.
6. The scanner tunnel opened for this run is still up: `ssh` PID **79645** (parent
   `sshpass` PID **79642**), listener `127.0.0.1:18080` + `[::1]:18080` only. Stop with
   `kill 79642`. Post-build regression (`state/ingress-regression.txt`): unknown Host →
   421, the Phase-1 24917 pair → 200, the three new hostnames → 200.
