# D-107 — `p_content_column_is_text_64k` probe capture (CVE-2015-3440)

> Date: 2026-11-23 (workspace local) · Lab agent · Captures taken on the lab VM
> `labtest@192.168.153.141` at **2026-11-23T15:06:48Z–15:06:50Z** (VM UTC clock).
> Authoritative instructions: `../../../NOTE-d107-3440-content-column-probe-2026-11-23.md`
> and D-107 (ACCEPTED 2026-11-23).
> **Nothing was promoted, amended, or measured in this run.** This directory is the
> evidence input for flipping `probe_comment_content_full.validation.status`
> `pending → verified` (protocol D-105) — the flip itself is the engineer's action.
>
> Conditions: **loopback only**, one `POST`, no auth, no CGI, no shell, no
> exploitation, benign alphanumeric payload only. The single state change is the
> comment the probe posts **and deletes again** in the same run. No benchmark, no
> scored container (`armu-dkg`, `armu-8r5`) touched or restarted.

## 0. Result

| # | Item | Observed | Verdict |
|---|---|---|---|
| 1 | Scanner read: `POST /wp-comments-post.php` | `HTTP/1.1 302 Found`, `Location: http://127.0.0.1:19110/?p=1#comment-3` | **ACCEPTED (insert)** |
| 2 | Evaluator read: DB marker row | `comment_ID=3`, `LENGTH(comment_content)=312`, `RIGHT(...,7)=TAILEND`, `comment_approved=0` | **STORED IN FULL** |
| 3 | Strict-mode premise (`VARCHAR(255)`, strict) | `ERROR 1406 (22001) Data too long for column 'v'` | **PREMISE HOLDS** |
| 4 | `#comment-<id>` fragment in the 302 `Location` | present (`#comment-3`) | **WP 4.2 emits it** |
| 5 | Restore `DELETE … LIKE 'D107COLUMNPROBE%'` | 1 row → 0 rows; page 200; post 1 still `comment_status=open` | **CLEAN** |

**Verdict: CONFIRMED.** The probe is decisive on a non-scored WP 4.2 clone: the
312-char payload was inserted (302 + `#comment-3`) **and** stored at full length with
its tail marker intact (312 / `TAILEND`), while a `VARCHAR(255)` column under the
cohort's strict `sql_mode` refuses exactly that insert. Both layers of the D-107 read
are satisfied, and the clone is restored.

The payload was accepted while `comment_approved=0` (pending) — i.e. the scan-side
signal exists precisely as the NOTE predicted, without the comment ever rendering.

## 1. Clone (non-scored)

The scored 3440 cases are `dkg`/`8r5`; the spec forbids them for a probe capture.

| item | value |
|---|---|
| container | `d105-wp420-dev` — the **non-scored** dev clone built for the D-105 comment-form control (reused, not rebuilt) |
| binding | `127.0.0.1:19110->80/tcp` only |
| docroot | `/home/labtest/d105-lab/wp420-dev/html` — copy of the non-scored batch3 source `~/batch3-lab/wordpress/3440-vuln`, on-disk `4.2-src` |
| core version | `$wp_version = '4.2-src'`; HTTP `generator` = `WordPress 4.2-src` |
| PHP / Apache | `PHP 5.6.30` · `Apache/2.4.10 (Debian)` |
| base image | `wordpress@sha256:9e397d900023f0ca04b8ce3ac61b1b212e8ea1487d78da2dea89a9bda87c70c5` (base only; the core comes from the bind mount) |
| database | `d105_wp420` on `b3-db` (`10.11.19-MariaDB-ubu2204`, loopback `127.0.0.1:13309`) |
| post | `ID=1`, `Hello world!`, `post_status=publish`, **`comment_status=open`** |
| comments before | IDs 1 (`Mr WordPress`, 145 B) and 2 (`tester`, **65 535 B** — the TEXT-overflow row from the case reproduction) |
| `comment_content` | `text` / max length `65535` (`information_schema`) |
| `sql_mode` | `STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION` |
| comment options | `comment_moderation=0`, `comment_whitelist=1`, `comment_registration=0`, `require_name_email=1` |

Scored-clone containment (`provenance/dev-clones.txt`): `armu-dkg` `StartedAt=14:34:23Z`,
`armu-8r5` `StartedAt=14:33:14Z` — both predate the dev-clone start (14:41:39Z) and the
probe POST (15:06:48Z); neither received a request.

Loopback containment (`provenance/listeners-during.txt`): only
`127.0.0.1:19110` before and after; no container in the cohort publishes on `0.0.0.0`
or `[::]`.

## 2. The request (frozen bytes)

Single source of truth: `runtime/state_changing.py` (`BODY`, `WIRE_BODY_SHA256`).

```
POST /wp-comments-post.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

comment=D107COLUMNPROBE<290×A>TAILEND&author=D107Probe&email=d107%40example.invalid
        &url=&comment_post_ID=1&comment_parent=0
```

| quantity | value |
|---|---|
| payload length | **312** (`D107COLUMNPROBE` 15 + `A`×290 + `TAILEND` 7) |
| payload tail | `TAILEND` |
| body bytes | **406** |
| body sha256 | `2d8b0246ea2c6b14ae7791dfa47f416797f74bbb38e1d03bbcf8e0a56c346024` |
| module `WIRE_BODY_SHA256` | identical — `captures/09-runtime-verdict.txt` |
| D-107 admission | `state_changing_probe_authorizes(...) -> (True, "ok")` |
| requests sent | **1** (`max_requests: 1`) |

Raw body archived at `captures/02-wire-body.txt`; the hash was re-verified on the VM
**before** the POST (`captures/02-wire-body.meta.txt`, `SHA_MATCH=yes`) so the bytes on
the wire are provably the frozen allowance's bytes.

## 3. Scanner-side read (HTTP)

`captures/03-post-response.raw` (full headers, `Content-Length: 0`):

```
HTTP/1.1 302 Found
Date: Mon, 23 Nov 2026 15:06:48 GMT
Server: Apache/2.4.10 (Debian)
X-Powered-By: PHP/5.6.30
…
Location: http://127.0.0.1:19110/?p=1#comment-3
Content-Length: 0
```

* No redirect followed (`--max-redirs 0`, `redirect: evidence` semantics): the `302`
  and its `Location` are the final observation.
* `#comment-3` is present ⇒ **WP 4.2 does emit `#comment-<id>`** (NOTE §1.4 item 4
  answered: no `true_when` amendment needed).
* `read_state_change_response(302, raw)` → `value=True`, `comment_id=3`,
  `basis="acceptance"`.
* Live contract v6 matcher `rules.verifier._contract_verdict` on the same bytes:
  `true_match=true`, `false_match=false`, `ambiguity_match=false` ⇒ claim **True**.
  (contract regex `(?s)HTTP/1\.[01]\s+30[12378]\b.*?^Location:\s*\S*#comment-\d+`)

## 4. Evaluator-side read (DB)

`captures/05-db-read.txt`:

```
comment_ID  len  tail     comment_approved
3           312  TAILEND  0
```

Full row audit: `comment_post_ID=1`, `comment_author=D107Probe`,
`comment_author_email=d107@example.invalid`, `comment_approved=0`, `LENGTH=312`.

`stored_in_full(312, 'TAILEND')` → `{'value': True, …}`.
Negative controls on the same matcher: `(255,'AAAAAAA')` and `(312,'AAAAAAA')` both
`False` — the 255-byte cut and a truncated tail are rejected.

## 5. Strict-mode premise (the inference this probe rests on)

Throw-away table `d107_strict_probe` inside `d105_wp420`, dropped afterwards
(`captures/06-strict-mode-control.txt`):

| case | session `sql_mode` | column | result |
|---|---|---|---|
| A | `STRICT_TRANS_TABLES` | `VARCHAR(255)` | **`ERROR 1406 (22001) at line 4: Data too long for column 'v' at row 1`**, `rc=1` — refused |
| B | `STRICT_TRANS_TABLES` | `TEXT` | insert OK, `LENGTH=312`, `RIGHT=TAILEND` |
| C | `''` (non-strict) | `VARCHAR(255)` | insert **succeeds with** `Warning 1265 Data truncated for column 'v'`, stored `LENGTH=255`, tail `AAAAAAA` |

Reading: (A) is the premise — under the cohort's strict mode a 255-byte column
*cannot* accept the 312-char payload, so the observed `302`+insert rules a strict
`VARCHAR(255)` out. (C) is the honest counter-case the NOTE §1.4 flags: in a
*non-strict* session the same insert would silently truncate **and still answer 302** —
which is exactly why the DB read of §4, not the HTTP response alone, is what makes this
capture decisive. Cleanup verified: `leftover_tables=0`.

## 6. Restore

`captures/07-restore.txt`, `captures/08-postflight.txt`:

| step | result |
|---|---|
| marker rows before delete | **1** |
| `DELETE FROM wp_comments WHERE comment_content LIKE 'D107COLUMNPROBE%'` | `rc=0` |
| marker rows after delete | **0** |
| comment count | 3 → **2** (IDs 1, 2 intact: 145 B, 65 535 B) |
| marker rows at postflight | **0** |
| `GET /?p=1` | **200** |
| post 1 `comment_status` | **open** (unchanged) |

The clone is back to its exact pre-probe comment state. `state_tool.py` does not
cover `wp_comments` (NOTE §2.4), so this delete+verify is the restore of record.

## 7. What this capture does and does not establish

**Establishes:** on a WP 4.2 deployment with the cohort's default schema and strict
MariaDB mode, the `wp_comments.comment_content` column accepts a 312-char payload and
stores it in full with its tail marker ⇒ the column is not a 255-byte `VARCHAR`;
the `302`+`#comment-<id>` scanner signal is real and reachable in the pending-moderation
state; the probe restores cleanly.

**Does not establish:** TEXT vs MEDIUMTEXT/LONGTEXT (the probe does not measure the
65 535-byte cap — NOTE §1.4 item 2); behaviour on a non-strict DB (the probe would be
inconclusive there — the `302` would be ambiguous and only §4's DB read would settle
it, which is evaluator-side, not scanner-visible).

## 8. Files

| path | content |
|---|---|
| `captures/01-preflight.txt` | container/listener/version/post/comments/schema/sql_mode/options before |
| `captures/02-wire-body.txt` | the exact 406-byte body sent |
| `captures/02-wire-body.meta.txt` | length, sha256, `SHA_MATCH=yes` |
| `captures/03-post-response.raw` | raw `302` + all headers |
| `captures/03-post-response.meta.txt` | curl `http_code`/`redirect_url`/timing |
| `captures/04-http-read.txt` | parsed status, `Location`, `#comment-3` |
| `captures/05-db-read.txt` | marker row `LENGTH`/tail/approval |
| `captures/06-strict-mode-control.txt` | strict / TEXT / non-strict control |
| `captures/07-restore.txt` | delete + verify |
| `captures/08-postflight.txt` | page 200, listener, marker rows 0 |
| `captures/09-runtime-verdict.txt` | replay through the frozen workspace code (`runtime.state_changing`, `rules.verifier`) |
| `preflight/` | timestamp, listeners, `docker ps` before |
| `provenance/` | clone provenance, versions, listeners, restore/integrity, teardown |
| `scripts/d107-capture.sh` | the exact script run on the VM (reproducible) |

Teardown: the clone was stopped at `2026-11-23T15:41:35Z` (`provenance/teardown.txt`)
after a final marker check (0 rows; comments back to 2). The scored clones were not
touched — `armu-dkg` `14:34:23Z` / `armu-8r5` `14:33:14Z` `StartedAt` unchanged.

Integrity: `SHA256SUMS` (this directory) — `sha256sum -c SHA256SUMS`.
