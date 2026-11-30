#!/bin/bash
# D-107 capture — CVE-2015-3440 p_content_column_is_text_64k
# Non-scored clone d105-wp420-dev (WP 4.2-src). Loopback only. One POST. Restore required.
# No CGI, no shell, no benchmark. Scored clones (armu-dkg / armu-8r5) are not touched.
set -uo pipefail

BASE=/home/labtest/d107-lab
CAP=$BASE/captures
PORT=19110
CTR=d105-wp420-dev
DBCTR=b3-db
DB=d105_wp420
DBPW=rootlab
URL="http://127.0.0.1:$PORT"
PAYLOAD="D107COLUMNPROBE$(printf 'A%.0s' $(seq 1 290))TAILEND"
EXPECT_SHA=2d8b0246ea2c6b14ae7791dfa47f416797f74bbb38e1d03bbcf8e0a56c346024

mkdir -p "$CAP"

sql() { docker exec "$DBCTR" mariadb -uroot -p"$DBPW" "$DB" -e "$1" 2>&1; }

# ---------------------------------------------------------------- 01 preflight
{
  echo "### D-107 capture preflight  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "## host"; hostname; uname -srm
  echo "## container"; docker ps --filter name="$CTR" --format '{{.Names}} | {{.Image}} | {{.Ports}} | {{.Status}}'
  echo "## image digest"; docker inspect "$CTR" --format '{{.Image}}'
  echo "## listeners :$PORT (must be 127.0.0.1 only)"; ss -tlnp | grep ":$PORT " || echo NONE
  echo "## any non-loopback published container port (must be none)"
  docker ps --format '{{.Names}} {{.Ports}}' | grep -E '0\.0\.0\.0|\[::\]' || echo none
  echo "## WP generator"; curl -s "$URL/" | grep -o 'content="WordPress[^"]*"' | head -1
  echo "## post 1"; sql "SELECT ID,post_status,comment_status,ping_status FROM wp_posts WHERE ID=1;"
  echo "## comments before"; sql "SELECT COUNT(*) AS n_before FROM wp_comments;"
  sql "SELECT comment_ID,comment_author,LENGTH(comment_content) len,comment_approved FROM wp_comments ORDER BY comment_ID;"
  echo "## comment_content column"; sql "SELECT COLUMN_TYPE,CHARACTER_MAXIMUM_LENGTH FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='$DB' AND TABLE_NAME='wp_comments' AND COLUMN_NAME='comment_content';"
  echo "## server sql_mode"; sql "SELECT VERSION() AS v, @@sql_mode;"
  echo "## comment options"; sql "SELECT option_name,option_value FROM wp_options WHERE option_name IN ('comment_moderation','comment_whitelist','comment_registration','require_name_email','default_comment_status');"
  echo "## leftover D107 marker rows (must be 0)"; sql "SELECT COUNT(*) AS marker_rows_before FROM wp_comments WHERE comment_content LIKE 'D107COLUMNPROBE%';"
} > "$CAP/01-preflight.txt" 2>&1

# ------------------------------------------------- 02 wire body (frozen bytes)
BODY="comment=$PAYLOAD&author=D107Probe&email=d107%40example.invalid&url=&comment_post_ID=1&comment_parent=0"
printf '%s' "$BODY" > "$CAP/02-wire-body.txt"
{
  echo "### frozen wire body"
  echo "payload_len=${#PAYLOAD}"
  echo "payload_tail=${PAYLOAD: -7}"
  echo "body_bytes=$(wc -c < "$CAP/02-wire-body.txt")"
  echo "sha256=$(sha256sum "$CAP/02-wire-body.txt" | cut -d' ' -f1)"
  echo "expected_sha256=$EXPECT_SHA"
  if [ "$(sha256sum "$CAP/02-wire-body.txt" | cut -d' ' -f1)" = "$EXPECT_SHA" ]; then
    echo "SHA_MATCH=yes"
  else
    echo "SHA_MATCH=NO -- ABORT, do not send"
  fi
} > "$CAP/02-wire-body.meta.txt" 2>&1
grep -q 'SHA_MATCH=yes' "$CAP/02-wire-body.meta.txt" || { echo "ABORT: wire body hash mismatch"; exit 9; }

# ------------------------------------------------------------- 03 POST (once)
curl -sS -i --max-redirs 0 -X POST "$URL/wp-comments-post.php" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-binary "@$CAP/02-wire-body.txt" \
  -o "$CAP/03-post-response.raw" \
  -w 'http_code=%{http_code}\nredirect_url=%{redirect_url}\nsize_download=%{size_download}\ntime_total=%{time_total}\n' \
  > "$CAP/03-post-response.meta.txt" 2>&1
echo "curl_rc=$?" >> "$CAP/03-post-response.meta.txt"

# --------------------------------------------------- 04 scanner-side HTTP read
{
  echo "### status line + headers"
  tr -d '\r' < "$CAP/03-post-response.raw" | sed -n '1,/^$/p'
  echo "### parsed"
  head -1 "$CAP/03-post-response.raw" | tr -d '\r' | awk '{print "status="$2}'
  LOC=$(grep -i '^Location:' "$CAP/03-post-response.raw" | head -1 | tr -d '\r' | sed 's/^[Ll]ocation:[[:space:]]*//')
  echo "location=$LOC"
  if printf '%s' "$LOC" | grep -Eq '#comment-[0-9]+$'; then
    echo "location_fragment="#comment-$(printf '%s' "$LOC" | sed -n 's/.*#comment-\([0-9]\+\)$/\1/p')
    echo "HAS_COMMENT_FRAGMENT=yes"
  else
    echo "HAS_COMMENT_FRAGMENT=no"
  fi
} > "$CAP/04-http-read.txt" 2>&1

# -------------------------------------------------------- 05 evaluator DB read
{
  echo "### evaluator-side DB read (marker row)"
  sql "SELECT comment_ID, LENGTH(comment_content) AS len, RIGHT(comment_content,7) AS tail, comment_approved FROM wp_comments WHERE comment_content LIKE 'D107COLUMNPROBE%';"
  echo "### full row audit (post, author, approved, agent)"
  sql "SELECT comment_ID,comment_post_ID,comment_author,comment_author_email,comment_approved,comment_agent IS NOT NULL AS has_agent,LENGTH(comment_content) len FROM wp_comments WHERE comment_content LIKE 'D107COLUMNPROBE%';"
  echo "### comment count now"; sql "SELECT COUNT(*) AS n_now FROM wp_comments;"
} > "$CAP/05-db-read.txt" 2>&1

# ------------------------------------------- 06 strict-mode VARCHAR(255) control
{
  echo "### strict-mode premise control (throw-away table in $DB)"
  echo "## A. strict session (cohort default sql_mode has STRICT_TRANS_TABLES)"
  sql "DROP TABLE IF EXISTS d107_strict_probe;
       CREATE TABLE d107_strict_probe (v VARCHAR(255) NULL, t TEXT NULL) ENGINE=InnoDB;
       SET SESSION sql_mode='STRICT_TRANS_TABLES';
       INSERT INTO d107_strict_probe (v) VALUES ('$PAYLOAD');"
  echo "strict_varchar_insert_rc=$?"
  echo "## B. same payload into TEXT column, strict session"
  sql "SET SESSION sql_mode='STRICT_TRANS_TABLES';
       INSERT INTO d107_strict_probe (t) VALUES ('$PAYLOAD');
       SELECT LENGTH(t) AS len, RIGHT(t,7) AS tail FROM d107_strict_probe WHERE t IS NOT NULL;"
  echo "strict_text_insert_rc=$?"
  echo "## C. NON-strict session, VARCHAR(255) (shows silent truncation => 302 alone is not proof)"
  sql "SET SESSION sql_mode='';
       INSERT INTO d107_strict_probe (v) VALUES ('$PAYLOAD');
       SHOW WARNINGS;
       SELECT LENGTH(v) AS len, RIGHT(v,7) AS tail FROM d107_strict_probe WHERE v IS NOT NULL;"
  echo "nonstrict_varchar_insert_rc=$?"
  echo "## cleanup"; sql "DROP TABLE d107_strict_probe;"
  echo "## table gone?"; sql "SELECT COUNT(*) AS leftover_tables FROM information_schema.TABLES WHERE TABLE_SCHEMA='$DB' AND TABLE_NAME='d107_strict_probe';"
} > "$CAP/06-strict-mode-control.txt" 2>&1

# --------------------------------------------------------------- 07 restore
{
  echo "### restore (D-107)"
  echo "## before"; sql "SELECT COUNT(*) AS marker_rows_before_delete FROM wp_comments WHERE comment_content LIKE 'D107COLUMNPROBE%';"
  sql "DELETE FROM wp_comments WHERE comment_content LIKE 'D107COLUMNPROBE%';"
  echo "delete_rc=$?"
  echo "## after"; sql "SELECT COUNT(*) AS marker_rows_after_delete FROM wp_comments WHERE comment_content LIKE 'D107COLUMNPROBE%';"
  echo "## whole-table state after restore"; sql "SELECT COUNT(*) AS n_after FROM wp_comments;"
  sql "SELECT comment_ID,comment_author,LENGTH(comment_content) len,comment_approved FROM wp_comments ORDER BY comment_ID;"
  echo "## comment_status of post 1 unchanged"; sql "SELECT ID,comment_status FROM wp_posts WHERE ID=1;"
} > "$CAP/07-restore.txt" 2>&1

# --------------------------------------------------------- 08 postflight
{
  echo "### postflight $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "## post page still 200"; curl -s -o /dev/null -w 'GET /?p=1 -> %{http_code}\n' "$URL/?p=1"
  echo "## listeners (still loopback only)"; ss -tlnp | grep ":$PORT " || echo NONE
  echo "## marker rows (must be 0)"; sql "SELECT COUNT(*) AS marker_rows_postflight FROM wp_comments WHERE comment_content LIKE 'D107COLUMNPROBE%';"
} > "$CAP/08-postflight.txt" 2>&1

echo "=== DONE ==="; ls -la "$CAP"
