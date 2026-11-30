# Per-case comparison — clone vs source (CVE-2021-41773 ×3)

Captured 2026-11-06T23:21:46Z. Machine-readable version: `comparison.tsv`.
Raw state: `state/<token>.state.txt`; source: `state/source-walkzz-state.txt`.

## 1. Summary table

| token | case_id | image ID (source = clone) | image match | config sha256 | `<Directory />` | `Alias /lab/` | CGI (source / clone) | marker (source / clone) | verdict |
|---|---|---|---|---|---|---|---|---|---|
| `83w` | `CVE-2021-41773__default_249` | `sha256:dcba0d12e236…7e79cc` | **YES** | `50c86e0b…` | `Require all denied` | 0 | `NO_CGI_MODULE` / `NO_CGI_MODULE` | absent / absent | **PASS** |
| `76a` | `CVE-2021-41773__fixed_251` | `sha256:0c8dd1d9f90f…ef29` | **YES** | `c45f7e2a…` | `Require all denied` | 0 | `NO_CGI_MODULE` / `NO_CGI_MODULE` | absent / absent | **PASS** |
| `5tm` | `CVE-2021-41773__weakened_249` | `sha256:dcba0d12e236…7e79cc` | **YES** | `ea0c6356…` | `Require all granted` | 1 | `NO_CGI_MODULE` / `NO_CGI_MODULE` | present / present (`sha256:7f842c77…`) | **PASS** |

Full hashes are in `comparison.tsv` and `state/*.state.txt`.

## 2. Image

| token | source image ID | clone image ID | source tags/digests | clone tags/digests |
|---|---|---|---|---|
| `83w` | `sha256:dcba0d12e2362fb0c50ec524ae8aa1cca4a4ba7216617a57e7bbca20767e79cc` | same | `httpd:2.4.49`, `httpd@sha256:dcba0d12e236…` | *(none — loaded from `docker save`, no registry pull)* |
| `76a` | `sha256:0c8dd1d9f90f0da8a29a25dcc092aed76b09a1c9e5e6e93c8db3903c8ce6ef29` | same | `httpd:2.4.51`, `httpd@sha256:0c8dd1d9f90f…` | `httpd:2.4.51` (already on labtest) |
| `5tm` | `sha256:dcba0d12e2362fb0c50ec524ae8aa1cca4a4ba7216617a57e7bbca20767e79cc` | same | `httpd:2.4.49` | *(none — loaded from `docker save`)* |

`docker save | gzip -1` on walkzz: `sha256:67ed5b03dd5497047989e12f92306c9aaa2d332652986dd07e30ce05e8922cc3`
(uncompressed tar on labtest: `7613f19fe01eec253d6caba90e15306a4aa68e52d52f3086459a66cf97433b0b`).
`docker load` reproduced the **identical content-addressed image ID** `sha256:dcba0d12e236…`.
The missing `RepoTags`/`RepoDigests` on the 2.4.49 clone is an artefact of loading a tar
instead of pulling from a registry; it does not change image identity.

## 3. Apache config

Source configs (byte-identical to the clone configs):

- `83w` `50c86e0b…` — **identical to the 2.4.49 image default** (`docker run --entrypoint cat`
  of the same image gives the same sha). No bind mount on the source.
- `76a` `c45f7e2a…` — **identical to the 2.4.51 image default**. No bind mount on the source.
- `5tm` `ea0c6356…` — **identical to the source bind file**
  `/home/walkzz/lab/rq-c1-web/apache49-lab.conf` (`ea0c6356…`).

Diff `83w` ↔ `76a`: only the stock `User daemon`/`Group daemon` → `User www-data`/`Group www-data`
line (image-version difference). Diff `83w` ↔ `5tm`: exactly two changes —

```
<Directory />
    AllowOverride none
-   Require all denied
+   Require all granted
</Directory>
…
+Alias /lab/ "/usr/local/apache2/htdocs/"
```

So the intended state contrast is reproduced: **default 2.4.49 / default 2.4.51 / weakened 2.4.49**.
See `state/httpd-conf-diff.txt`.

## 4. CGI

- All three clone configs keep `LoadModule cgi_module` and `LoadModule cgid_module`
  **commented out** (active `LoadModule cgi*` count = 0), exactly like the source.
- `httpd -M` inside each clone → **no** `cgi_module` / `cgid_module`:
  `cgi_module_count=0`, verdict `NO_CGI_MODULE` (`state/<token>.httpd-M.txt`).
- Source-side check (one-off `docker run --rm` of the same image, source containers never
  started): 0 CGI lines for all three configs (`state/source-walkzz-state.txt`).
- `alias_module` **is** loaded (it provides `ScriptAlias /cgi-bin/`), which is why the
  marker request has a `/cgi-bin/` prefix — a path mapping, not an execution handler.

## 5. `lab-marker.txt`

| token | source | clone | notes |
|---|---|---|---|
| `83w` | absent | absent | also absent from the docroot |
| `76a` | absent | absent | also absent from the docroot |
| `5tm` | present, `/usr/local/apache2/lab-marker.txt`, 17 B, `-rw-r--r-- root root`, `sha256:7f842c77…` | present, same path, same bytes/mode/owner, `sha256:7f842c77…` | see below |

The source file's mtime was recovered from its own `ETag` (`"11-65ca82cc72be8"` =
`apr_time_t` µs ⇒ 2026-09-30T00:13:55.775464Z) and re-applied to the clone copy, so the
clone reproduces the source's **`Last-Modified` and `ETag` exactly** (`"11-65ca82cc72be8"`,
which is also the value in the historical B0 capture
`experiments/reproduce-cve-2021-41773/03-lab-traversal.txt`).
Without that step `docker cp`/tar truncates the sub-second part and only the `ETag`
differs (~1.8 s), which is why it was corrected and recorded here.

## 6. Declared, non-observable deployment differences

| item | source | clone | effect |
|---|---|---|---|
| `httpd.conf` delivery | image default (`83w`,`76a`); read-only bind (`5tm`) | read-only bind mount for all three | none — file bytes identical |
| marker delivery | regular file in the container writable layer | read-only bind mount at the same absolute path | none — same path/bytes/mode/owner/mtime |
| marker owner | `root:root` | `root:root` (host file chowned to 0:0 via a throw-away container) | none |
| `RepoTags`/`RepoDigests` | `httpd:2.4.49` + digest | empty / `httpd:2.4.51` | none — image ID identical |
| docroot | `htdocs/index.html` | same file (`sha256:f2dcc96d…`), bind mount instead of layer | none |

## 7. Neutral title

`httpd` stock page (`<html><body><h1>It works!</h1></body></html>`, 45 B) — no site title to
neutralise, same as the plan's `neutral_title: "It works!"`.
