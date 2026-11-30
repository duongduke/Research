#!/bin/bash
# D-105 — local verification of stored captures + provenance artifacts. No new HTTP requests.
set -uo pipefail
ROOT=/home/labtest/d105-lab/captures
PV=/home/labtest/d105-lab/provenance
mkdir -p "$PV"

for d in "$ROOT"/CVE-*/*/; do
  d=${d%/}
  {
    echo "# Stored-capture verification (no new request; scan of the saved bytes)"
    echo "capture_dir: $d"
    echo "verified_at_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "## sizes"
    echo "file_bytes:"
    wc -c "$d/request.txt" "$d/response.head" "$d/response.body" "$d/curl-trace.txt"
    echo
    echo "## transport framing (from response.head)"
    grep -iE '^(HTTP/|content-length:|transfer-encoding:|content-type:)' "$d/response.head" | tr -d '\r' || true
    echo
    echo "## curl transfer completion (tail of trace)"
    tail -3 "$d/curl-trace.txt"
    echo
    echo "## failure markers in trace (expect none)"
    grep -icE 'Recv failure|transfer closed|partial file|Connection #0 to host.*left intact' "$d/curl-trace.txt" >/dev/null || true
    grep -nE 'Recv failure|transfer closed|partial file|Operation timed out' "$d/curl-trace.txt" || echo "none"
    echo
    echo "## body token scan (fixed-string, case-insensitive, whole stored body)"
    case "$d" in
      *2015-3440*) toks=('id="commentform"' 'name="comment"' '<title>Hello world!' 'entry-title">Hello world!' 'Comments are closed') ;;
      *)           toks=('rcmail' 'roundcube' 'loginform' 'snappymail') ;;
    esac
    for t in "${toks[@]}"; do
      printf '  %-26s occurrences=%s\n' "$t" "$(grep -oiF -- "$t" "$d/response.body" | wc -l | tr -d ' ')"
    done
    echo
    echo "## sha256 (recomputed)"
    ( cd "$d" && sha256sum response.body response.head request.txt curl-trace.txt )
    echo
    echo "## file SHA256SUMS as written at capture time"
    cat "$d/SHA256SUMS"
  } > "$d/verification.txt"
  echo "wrote $d/verification.txt"
done

# ---- provenance: dev clone containers + images (no state change) ----
{
  echo "# D-105 dev-clone provenance ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
  for c in d105-wp420-dev d105-rc143-dev d105-snappymail-dev; do
    echo
    echo "## container: $c"
    docker inspect "$c" --format 'image_ref={{.Config.Image}}
image_id={{.Image}}
created={{.Created}}
started={{.State.StartedAt}}
running={{.State.Running}}
restart_count={{.RestartCount}}
ports={{json .HostConfig.PortBindings}}
networks={{json .NetworkSettings.Networks}}
mounts={{json .Mounts}}
env={{json .Config.Env}}'
  done
  echo
  echo "## image digests"
  for i in wordpress@sha256:9e397d900023f0ca04b8ce3ac61b1b212e8ea1487d78da2dea89a9bda87c70c5 \
           roundcube/roundcubemail@sha256:0ee2f1b7a008b719ec8e0a36020e9a4e773acc5ca9dde787742e180d7c78628c \
           djmaze/snappymail@sha256:e2fa8e4f348905831f95826bf6c0711e15f85aec2bab3e96ffca0dd45b2e8aed; do
    echo "-- $i"
    docker image inspect "$i" --format 'id={{.Id}}
repo_digests={{json .RepoDigests}}
created={{.Created}}' 2>&1
  done
  echo
  echo "## source instances (read-only; scored cases armu-dkg/armu-8r5/armu-8a9/armu-e5d are NOT used)"
  for c in b3-wp-3440-vuln b3-wp-3440-fixed b4-rc-1443 b4-rc-1444; do
    docker inspect "$c" --format "{{.Name}} image={{.Image}} started={{.State.StartedAt}} restarts={{.RestartCount}} mounts={{json .Mounts}}"
  done
  echo
  echo "## document-root identity of the WP dev clone vs its non-scored source (content hash)"
  ( cd /home/labtest/batch3-lab/wordpress/3440-vuln && find . -type f ! -name wp-config.php -print0 | sort -z | xargs -0 sha256sum ) | sha256sum | sed 's/^/source(4.2-src, minus wp-config): /'
  ( cd /home/labtest/d105-lab/wp420-dev/html && find . -type f ! -name wp-config.php -print0 | sort -z | xargs -0 sha256sum ) | sha256sum | sed 's/^/dev-clone(minus wp-config):        /'
  echo "wp-config diff (DB_NAME line only expected):"
  diff <(grep DB_NAME /home/labtest/batch3-lab/wordpress/3440-vuln/wp-config.php) <(grep DB_NAME /home/labtest/d105-lab/wp420-dev/html/wp-config.php) || true
  echo
  echo "## WordPress version marker in the dev clone core file"
  grep -m1 "wp_version = " /home/labtest/d105-lab/wp420-dev/html/wp-includes/version.php
  echo "## Roundcube version marker in the dev clone container"
  docker exec d105-rc143-dev sh -c "grep -m1 RCMAIL_VERSION /var/www/html/program/include/rcmail.php; grep -m1 'Roundcube Webmail' /var/www/html/CHANGELOG | head -1" 2>&1 || true
  echo "## SnappyMail version marker"
  docker exec d105-snappymail-dev sh -c "ls /var/www 2>/dev/null; grep -rim1 'version' /var/www/snappymail/_data_/_default_/configs/application.ini 2>/dev/null" 2>&1 | head -5 || true
} > "$PV/dev-clones.txt"
echo "wrote $PV/dev-clones.txt"
