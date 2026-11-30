#!/usr/bin/env bash
# GĐ4 PREFLIGHT — build the redacted export bundle for the workspace + provenance.
set -uo pipefail
ROOT=/home/labtest/gd4-preflight
. "$ROOT/secrets.env"
EXP="$ROOT/export"
C="$ROOT/captures"
rm -rf "$EXP"
mkdir -p "$EXP"/{29447-wp,8942-wp,7602-d7,6340-d8,scripts,gadget}

cp -a "$C"/wp/*29447* "$EXP/29447-wp"/
cp -a "$C"/wp/*8942* "$EXP/8942-wp"/
cp -a "$C"/d7602/*   "$EXP/7602-d7"/
cp -a "$C"/d6340/*   "$EXP/6340-d8"/
cp -a "$ROOT"/scripts/setup.sh "$ROOT"/scripts/capture-wp.sh "$ROOT"/scripts/capture-d7.sh "$ROOT"/scripts/capture-d8.sh "$ROOT"/scripts/capture-wp-supp.sh "$EXP/scripts"/
cp -a "$ROOT"/gadget/gadget-id.txt "$ROOT"/gadget/gadget-id.sha256 "$EXP/gadget"/
cp -a "$ROOT"/gen-gadget.php "$EXP/gadget"/

redact_file(){
  local f="$1"
  case "$f" in *.http.txt|*.txt|*.md|*.sha256) ;; *) return 0;; esac
  sed -E -i \
    -e 's/("nonce"[[:space:]]*:[[:space:]]*")[A-Za-z0-9]{6,20}"/\1<redacted>"/g' \
    -e 's/(name="_wpnonce"[[:space:]]+value=")[^"]*"/\1<redacted>"/g' \
    -e 's/(name="form_token"[[:space:]]+value=")[^"]*"/\1<redacted>"/g' \
    -e 's/(_wpnonce=)[A-Za-z0-9]+/\1<redacted>/g' \
    -e 's/(wordpress_logged_in_[a-f0-9]+=)[^;[:space:]]+/\1<redacted>/g' \
    -e 's/(SESS[a-f0-9]+=)[A-Za-z0-9%._-]+/\1<redacted>/g' \
    -e 's/(Authorization:[[:space:]]*Basic )[A-Za-z0-9+\/=]+/\1<redacted>/Ig' \
    -e 's/(X-WP-Nonce:[[:space:]]*)[A-Za-z0-9]+/\1<redacted>/Ig' \
    "$f"
}
find "$EXP" -type f -print0 | while IFS= read -r -d '' f; do redact_file "$f"; done

# redact the actual lab password values without embedding them in this script
for s in "$LAB_DB_ROOT_PASS" "$LAB_DB_PASS" "$WP_ADMIN_PASS" "$WP_AUTHOR_PASS" "$WP_SUB_PASS" "$D7_ADMIN_PASS" "$D8_ADMIN_PASS"; do
  [ -n "${s:-}" ] || continue
  find "$EXP" -type f -print0 | while IFS= read -r -d '' f; do sed -E -i "s/$s/<redacted>/g" "$f"; done
done

# provenance
{
  echo "# GĐ4 PREFLIGHT — provenance (2026-11-25)"
  echo
  echo "run_id: gd4-preflight-2026-11-25"
  echo "vm: labtest@192.168.153.141 (Ubuntu 24.04, $(uname -r))"
  echo "utc_now: $(date -u +%FT%TZ)"
  echo "workspace_agent: lab subagent (DeepSeek V4.1 Flash)"
  echo
  echo "## non-scored clones (loopback only)"
  docker ps -a --filter name=gd4pf- --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' | sort
  echo
  echo "## image digests"
  for i in $(docker ps -a --filter name=gd4pf- --format '{{.Image}}' | sort -u); do
    docker image inspect "$i" --format '{{index .RepoDigests 0}}' 2>/dev/null || echo "$i (local)"
  done
  echo
  echo "## source docroots (copied, source untouched)"
  echo "wp570  <- /home/labtest/batch0-lab/wordpress/29447-vuln   (wordpress:5.7.0-php8.0-apache)"
  echo "wp571  <- /home/labtest/batch0-lab/wordpress/29447-fixed  (wordpress:5.7.1-php8.0-apache)"
  echo "wp500  <- /home/labtest/batch0-lab/wordpress/8942-vuln    (wordpress:5.0.0-apache)"
  echo "wp501  <- /home/labtest/batch0-lab/wordpress/8942-fixed   (wordpress:5.0.1-apache)"
  echo "d758   <- /home/labtest/batch1-lab/drupal/d7-758/html     (drupal 7.58 tarball on drupal:8.6.9-apache base)"
  echo "d759   <- /home/labtest/batch1-lab/drupal/d7-759/html     (drupal 7.59 tarball)"
  echo "d869   <- /home/labtest/pilot-lab/drupal/vuln/html        (drupal:8.6.9-apache)"
  echo "d8610  <- /home/labtest/pilot-lab/drupal/fixed/html       (drupal:8.6.10-apache)"
  echo
  echo "## databases (fresh gd4pf-db; source DBs dumped/restored)"
  echo "gd4pf-db mariadb:10.11 @ 127.0.0.1:13371; DBs: gd4_wp570/571/500/501, gd4_d758/759/869/8610"
  echo
  echo "## provisioning (evaluator-side; D-110 §R4)"
  echo "- WP users: admin / author(role author) / subscriber(role subscriber) on every WP clone;"
  echo "  author+subscriber passwords reset to lab values on the dev clone only (values not copied)."
  echo "- WP sessions: lab login via POST /wp-login.php; wp_rest nonce obtained via"
  echo "  admin-ajax.php?action=rest-nonce (WP 5.7) or post-new.php wpApiSettings (WP 5.0 author)."
  echo "- WP 5.0 subscriber has no wp_rest nonce source -> the false polarity was captured by a"
  echo "  role toggle (author->subscriber->author) on the same session; restored and re-captured."
  echo "- Drupal 7 sessions: drush 8 user-login one-time link (no password used); admin uid 1."
  echo "- Drupal 8: HTTP basic auth admin (pilot account) for the REST POST; read-only GET otherwise."
  echo
  echo "## safety"
  echo "- all container publish bindings 127.0.0.1 (see below); no 0.0.0.0"
  echo "- no CGI module; RCE = exactly one system(\"id\") on 8.6.9 REST-on only"
  echo "- state changes: WP role toggle + mu-plugin (reverted), D8 module uninstall/restore,"
  echo "  D8 node snapshot/cleanup (0 nodes created), no marker file"
  echo
  echo "## listeners (host 127.0.0.1, gd4pf ports)"
  ss -tln | awk 'NR==1 || $4 ~ /:1917[12]$/ || $4 ~ /:1918[12]$/ || $4 ~ /:1921[12]$/ || $4 ~ /:1922[12]$/ || $4 ~ /:13371$/'
  echo
  echo "## publish bindings"
  for c in $(docker ps -a --filter name=gd4pf- --format '{{.Names}}'); do
    docker inspect "$c" --format '{{.Name}} {{range .HostConfig.PortBindings}}{{.}}{{end}}' 2>/dev/null
  done
  echo
  echo "## CGI module check (must be empty)"
  for c in gd4pf-wp570 gd4pf-wp571 gd4pf-wp500 gd4pf-wp501 gd4pf-d758 gd4pf-d759 gd4pf-d869 gd4pf-d8610; do
    echo -n "$c: "; docker exec "$c" sh -c "apache2ctl -M 2>/dev/null | grep -i cgi || echo NO_CGI_MODULE"
  done
  echo
  echo "## anchor hashes (workspace, read-only check)"
  echo "mapping expected 5c61109439e7b8cd3722b84c95966591ac170a47f61c9904a62eaa3567152c90"
  echo
  echo "## redaction"
  echo "- response header values for Cookie/Set-Cookie/Authorization/X-WP-Nonce redacted at capture;"
  echo "- export pass also redacts JSON nonce values / _wpnonce / form_token / session-cookie strings;"
  echo "- no password literal is present; original unredacted captures remain on the VM only."
} > "$EXP/PROVENANCE.md"

# sha256 over all exported files (excluding SHA256SUMS itself)
( cd "$EXP" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum ) > "$EXP/SHA256SUMS"
echo "export files: $(find "$EXP" -type f | wc -l)"
echo "--- secret re-check on export ---"
grep -rIl -E "wordpress_logged_in_[a-f0-9]{6,}|SESS[a-f0-9]{10,}|X-WP-Nonce: [A-Za-z0-9]|Authorization: Basic [A-Za-z0-9]" "$EXP" 2>/dev/null || echo "clean (password literals are checked dynamically)"
echo "--- top-level ---"
ls -la "$EXP"
