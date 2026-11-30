# D-105 — G7 control captures (two discriminating pairs)

> Date: 2026-11-23 (workspace local) · Lab agent · Captures taken on the lab VM
> `labtest@192.168.153.141` at **2026-11-22T17:37:33Z–17:37:34Z** (VM UTC clock).
> Authoritative instructions: `../CONTROL-SPEC-D105-2026-11-22.md`.
> **Nothing was promoted, amended, or measured in this run.** This directory is
> the evidence input for the `pending → verified` mapping flip (D-105).
>
> Conditions: loopback only, **GET only**, no auth, no CGI, no exploitation,
> read-only HTTP, the single state change allowed by the spec (a `comment_status`
> toggle on a non-scored dev clone, reverted). No benchmark, no scored container
> touched.

## 0. Result

| # | Check (condition) | Pair captured | Discriminating | Verdict |
|---|---|---|---|---|
| 1 | `probe_comment_form` (`p_comments_open_on_post`, CVE-2015-3440) | comments **open** vs **closed**, same post, same 4.2-src build | token present / absent (0 occurrences) | **COLLECTED — DISCRIMINATING** |
| 2 | `probe_login_page` (`p_product_roundcube`, CVE-2020-12625) | Roundcube 1.4.3 vs **SnappyMail 3.0.1** (another webmail) | Roundcube tokens present / all absent (0) | **COLLECTED — DISCRIMINATING** |

Both sides of both pairs were captured with complete bodies (no truncation),
full response headers, and the exact request as sent. `probe_async_handler`
(CVE-2024-28000) was **not** captured — the spec refuses it as non-discriminating.

## 1. CVE-2015-3440 — `probe_comment_form` (config open vs closed)

**Probe under test:** `GET /?p=1` · `Accept: text/html` · no auth.

**Dev clone (non-scored).** The spec forbids the scored cases `dkg`/`8r5`.

| item | value |
|---|---|
| container | `d105-wp420-dev` (loopback `127.0.0.1:19110`) |
| docroot | `/home/labtest/d105-lab/wp420-dev/html` — copy of the **non-scored** batch3 source `b3-wp-3440-vuln` (`~/batch3-lab/wordpress/3440-vuln`, on-disk `4.2-src`) |
| docroot identity | content hash of all files except `wp-config.php` = `1e14f832d0690dff2cbb884390cf93e0f3542c0cfc244a4c1687be27ed25dac3` — **identical** to the source, before and after the run |
| core version | `$wp_version = '4.2-src'` (`wp-includes/version.php`) |
| base image | `wordpress@sha256:9e397d900023f0ca04b8ce3ac61b1b212e8ea1487d78da2dea89a9bda87c70c5` (same digest as `armu-dkg`/`armu-8r5`; the image env says `WORDPRESS_VERSION=4.7.1` but the core comes from the bind mount, which is `4.2-src`) |
| theme | `twentyfifteen` (same as the source) |
| database | `d105_wp420` on `b3-db` — `mariadb-dump --single-transaction` of the non-scored `wp_3440_vuln`, imported; `siteurl`/`home` rewritten to `http://127.0.0.1:19110`, `blogname` set to the neutral cohort title `WordPress` |
| post used | **post_id = 1**, `Hello world!`, `post_status=publish` |

**Toggle method (wp-cli is not installed in the image → DB update, as the spec allows), on the clone DB only:**

```
docker exec b3-db mariadb -uroot -prootlab d105_wp420 \
  -e "UPDATE wp_posts SET comment_status='closed' WHERE ID=1;"     # A -> B
docker exec b3-db mariadb -uroot -prootlab d105_wp420 \
  -e "UPDATE wp_posts SET comment_status='open'   WHERE ID=1;"     # revert
```

DB value recorded at each step (`captures/CVE-2015-3440/post1-state-*.tsv`):

| step | `ID|post_title|post_status|comment_status` |
|---|---|---|
| before (source state) | `1|Hello world!|publish|open` |
| toggled | `1|Hello world!|publish|closed` |
| restored | `1|Hello world!|publish|open` |

**Captures** (`captures/CVE-2015-3440/…`, all `HTTP/1.1 200 OK`, 0 redirects):

| capture | target | sha256(body) | bytes | `id="commentform"` | `name="comment"` | `<textarea` | post identity |
|---|---|---|---|---|---|---|---|
| `01-comments-open` | `http://127.0.0.1:19110/?p=1` | `0d024f883e41016eba5a2135f7668f0c082cc3655c0663ad463aa19a23b0c16e` | 81417 | **1** | **1** | 1 | `<title>Hello world! \| WordPress</title>`; `<body class="single single-post postid-1 …">` |
| `02-comments-closed` | same URL, same clone, `comment_status=closed` | `f4c6a543dc84b5ed8aaa9ec44a3154094b36f027b9d5e964c31802d7c0cbb675` | 78769 | **0** | **0** | **0** | `<title>Hello world! \| WordPress</title>`; `<body class="single single-post postid-1 …">`; `Comments are closed` ×1 |

* Positive body contains exactly the mapping tokens: one
  `<form … id="commentform" …>` and one
  `<textarea id="comment" name="comment" cols="45" rows="8" …>`.
* Negative body is the **same post page** (same title, same `postid-1` body
  class, no redirect) with **neither** token anywhere in the whole 78 769-byte
  body (full-body scan, not a prefix), and it says `Comments are closed`.
* The 2 648-byte size difference is consistent with the removed comment-form
  block plus the added `Comments are closed` line; the post identity is the same
  on both sides.

**Residual risk (recorded as the spec asks).** Theme = `twentyfifteen`; the
negative capture was scanned over the **entire** body for both tokens (0 hits),
so no script-template comment form is hiding in it.

## 2. CVE-2020-12625 — `probe_login_page` (Roundcube identity)

**Probe under test:** `GET /?_task=login` · `Accept: text/html` · no auth ·
same method/path/headers on both sides (host differs by design).

| | positive | wrong product |
|---|---|---|
| target | `d105-rc143-dev` @ `127.0.0.1:19111` | `d105-snappymail-dev` @ `127.0.0.1:19112` |
| product | Roundcube Webmail **1.4.3** | **SnappyMail 3.0.1** — a *second webmail* |
| provenance | image `roundcube/roundcubemail@sha256:0ee2f1b7a008b719ec8e0a36020e9a4e773acc5ca9dde787742e180d7c78628c` (same digest as `b4-rc-1443` / `armu-8a9`); fresh DB `d105_rc143` initialised by the image entrypoint (15 tables); `ROUNDCUBEMAIL_VERSION=1.4.3` and `define('RCMAIL_VERSION', '1.4.3')` | image `djmaze/snappymail@sha256:e2fa8e4f348905831f95826bf6c0711e15f85aec2bab3e96ffca0dd45b2e8aed`; `define('APP_VERSION', '3.0.1')` (`/snappymail/index.php:5`); throw-away container, no auth, loopback |
| non-scored | yes — the scored cases are `8a9` (1.4.3) / `e5d` (1.4.4), **not used** | yes |

**Captures** (all `HTTP/1.1 200 OK`, 0 redirects):

| capture | target | sha256(body) | bytes | `rcmail` | `roundcube` | `loginform` |
|---|---|---|---|---|---|---|
| `01-roundcube-positive` | `http://127.0.0.1:19111/?_task=login` | `78d8292a24f6b4c54c12ba1d2ab85931df1bb36e4bc72c7fe13768fc41610351` | 5092 | **7** | **7** | **1** |
| `02-snappymail-wrong-product` | `http://127.0.0.1:19112/?_task=login` | `ea897cdf167c90b3b96cb2f7b951963d9bd795436e873a9e401b791498c4e572` | 169472 | **0** | **0** | **0** |

* Positive identity evidence: `<title>Roundcube Webmail :: Welcome to Roundcube
  Webmail</title>`, `rcmail.gui_object('loginform', 'form…')` in the inline JS,
  and a Roundcube-shaped login form.
* Decoy is genuinely a webmail login page (`SnappyMail`, `buttonLogin`, its
  assets `snappymail/v/3.0.1/...`) and carries **zero** Roundcube tokens. It
  ignores `?_task=login` and returns its own login SPA with `200`, so the
  effective request is identical to the positive side.
* **The spec's assumption is therefore *not* needed:** the decoy is "another
  webmail", which matches the literal `false_when`, not a non-webmail reading.
  (If the reviewer prefers a non-webmail decoy, the same probe can be taken on
  the non-scored WP dev clone, but it is not required here.)
* Version note: this is an **identity** control only. `/?_task=login` does not
  distinguish 1.4.3 from 1.4.4 (`/CHANGELOG` 403), as the spec states.
* Reproducibility caveat: the Roundcube page contains a per-session
  `request_token`, so its body hash is run-specific; the token *presence* result
  is stable.

## 3. Preflight / isolation / non-interference

* New listeners are loopback only: `127.0.0.1:19110`, `127.0.0.1:19111`,
  `127.0.0.1:19112`, verified **while the dev clones were running**
  (`provenance/listeners-during.txt`): `ss` shows `127.0.0.1:` binds only, docker
  publishes `127.0.0.1:PORT->…`, and no container has a `0.0.0.0`/`[::]`
  published port. After the run all three ports are closed
  (`provenance/restore-and-integrity.txt` §3). `preflight/ss-listeners-before.txt`
  is the pre-creation snapshot (it therefore does not list them).
* **Scored cohort untouched** (`provenance/restore-and-integrity.txt` §4/§10):
  pre vs post of all 70 containers whose name starts with `armu-` (the 63-case
  cohort clone stacks + the shared db/ingress/imap + the 24917 pilot stack) —
  names+images hash `368465859e6495531cd01ed199012316b184aeee2948611f79a1e4e2be59907d`
  (identical), and `inspect` (image + mounts + env) hash
  `dcb243a2913ee7bec080e4e574f59e578262b121674fbb70717c886081fc03f7`
  (identical). `armu-dkg`/`armu-8r5` still running, `restarts=0`, same start time;
  no HTTP request was sent to them.
* Source instances used only read-only (`b3-wp-3440-vuln`, `b3-wp-3440-fixed`,
  `b4-rc-1443`, `b4-rc-1444`): same `StartedAt`, `restarts=0`; the 4.2-src
  docroot hash is unchanged.

## 4. Restore (done)

* `comment_status` back to its original `open` (`1|Hello world!|publish|open`).
* Dev containers **stopped** (`d105-wp420-dev`, `d105-rc143-dev`,
  `d105-snappymail-dev`: `Exited (0)`); the three ports are closed.
* Dev-only databases are **kept** (`d105_wp420` 11 tables, `d105_rc143` 15
  tables) and the containers are kept (stopped) so the exact state can be
  re-started for replay; nothing under `batch3-lab`/`batch4-lab` was modified.
* Run-owned resources are exactly: 3 containers + 2 dev databases + the pulled
  SnappyMail image + `~/d105-lab/` (scripts, captures, provenance). No shared
  network, image tag, or source container was modified.

## 5. Deviations and assumptions (explicit)

1. **Path used for 12625 = `/?_task=login`**, not `GET /`. The mapping probe and
   the CONTROL-SPEC both specify `/?_task=login`; the dispatch note said
   "GET /". Both return `200` on the clone — `GET /` was captured as
   `captures/CVE-2020-12625/00-roundcube-root-supplementary/` (5081 B, same
   tokens) and is **not** part of the control pair.
2. **Toggle via DB**, not wp-cli (wp-cli is not installed in the WordPress
   image). The spec permits this ("otherwise via DB"); the SQL, the DB value at
   every step, and the revert are recorded.
3. `blogname` on the WP clone set to the neutral cohort title `WordPress`, and
   `siteurl`/`home` rewritten to the clone's own loopback URL (standard clone
   convention). Neither affects the probe tokens.
4. The cloned DB carries a pre-existing large test comment (id 2, author
   `tester`) inherited from the source; it is why the bodies are ~80 KB. It is
   identical on both sides and does not carry either token.
5. `Content-Length` is absent on these responses (PHP/Apache close-delimited or
   chunked), so body completeness is evidenced by clean curl completion plus
   the recorded framing (`Transfer-Encoding: chunked`), not by a length match —
   `meta.json` says `content_length_header: null` and `body_complete: true`
   with that basis (`verification.txt` per capture). `response.body` is the HTTP
   **entity** as delivered (curl removes chunk framing); `curl-trace.txt` keeps
   the raw wire framing and the exact request bytes.
6. No capture was taken from any scored case; the dev clones are new, non-scored
   instances. `probe_async_handler` (28000) is out of scope per the spec.

## 6. What the engineer can use for the flip (not done here)

Artifact refs (paths relative to this directory):

* `probe_comment_form` →
  `controls-d105/captures/CVE-2015-3440/01-comments-open/` and
  `controls-d105/captures/CVE-2015-3440/02-comments-closed/`
* `probe_login_page` →
  `controls-d105/captures/CVE-2020-12625/01-roundcube-positive/` and
  `controls-d105/captures/CVE-2020-12625/02-snappymail-wrong-product/`

Each capture dir holds `request.txt`, `response.head`, `response.body`,
`curl-trace.txt`, `token-check.txt`, `verification.txt`, `meta.json`,
`SHA256SUMS`. Body/header hashes are listed in §1–§2 and in `SHA256SUMS` here.

## 7. Reproduce

VM side (still present, containers stopped):

```
~/d105-lab/setup-wp420-dev.sh          # builds the non-scored 4.2-src clone + DB
~/d105-lab/setup-rc143-dev.sh          # builds the non-scored Roundcube 1.4.3 clone + DB
~/d105-lab/setup-snappymail-decoy.sh   # pulls/creates the SnappyMail decoy
~/d105-lab/d105-capture.sh             # takes both pairs (toggles + reverts comment_status)
~/d105-lab/d105-verify.sh              # stored-byte verification + provenance dump
~/d105-lab/d105-restore.sh             # stop clones + cohort integrity check
```

Workspace copy of the same scripts: `scripts/`. Exported bundle
`/tmp/opencode/d105-artifacts.tgz` on the workstation had sha256
`a77920638c5c271aa75e90fce11ac1700b0b24ca7a350eac7f3f1066df6a9794` before
extraction into this directory (the copy of that bundle in the workspace is
`scripts/` + `captures/` + `provenance/` + `preflight/`).
