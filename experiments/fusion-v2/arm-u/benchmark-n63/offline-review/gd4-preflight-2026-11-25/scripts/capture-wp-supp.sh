#!/usr/bin/env bash
# GĐ4 PREFLIGHT — supplemental: WP 5.0.1 Site Health absence + ground-truth file listing.
set -uo pipefail
ROOT=/home/labtest/gd4-preflight
. "$ROOT/secrets.env"
OUT="$ROOT/captures/wp"
TMP="$ROOT/captures/tmp"
mkdir -p "$OUT" "$TMP"
redact(){ sed -E -e 's/^(Set-Cookie:[[:space:]]*).*/\1<redacted>/I' -e 's/^(Cookie:[[:space:]]*).*/\1<redacted>/I' -e 's/^(X-WP-Nonce:[[:space:]]*).*/\1<redacted>/I'; }
capture(){ local out="$1" label="$2" port="$3" path="$4" jar="$5" follow="${6:-0}"
  local hdr="$TMP/h.$$"
  local body="$TMP/b.$$"
  local args=(-s -m 15 -D "$hdr" -o "$body")
  [ "$follow" = 1 ] && args+=(-L --max-redirs 3)
  curl "${args[@]}" -b "$jar" "http://127.0.0.1:$port$path"
  { echo "### request"; echo "$label"; echo "GET $path HTTP/1.1"; echo "Host: 127.0.0.1:$port"; echo "Cookie: <redacted:session>"; echo; echo "### response"; redact < "$hdr"; echo; head -c 200000 "$body"; echo; } > "$out"
  rm -f "$hdr" "$body"; echo "wrote $out"
}
login_wp(){ local port="$1" u="$2" p="$3" jar="$4"; rm -f "$jar"
  curl -s -m 15 -c "$jar" -o /dev/null "http://127.0.0.1:$port/wp-login.php"
  curl -s -m 15 -b "$jar" -c "$jar" -o /dev/null --data-urlencode "log=$u" --data-urlencode "pwd=$p" --data-urlencode "wp-submit=Log In" --data-urlencode "redirect_to=http://127.0.0.1:$port/wp-admin/" --data-urlencode "testcookie=1" "http://127.0.0.1:$port/wp-login.php"
}
P=19182; J="$TMP/8942-wp501-admin.jar"; login_wp "$P" admin "$WP_ADMIN_PASS" "$J"
capture "$OUT/8942-wp501-10-admin-root.http.txt" "admin GET /wp-admin/ (WP 5.0.1 proof)" "$P" "/wp-admin/" "$J"
capture "$OUT/8942-wp501-11-site-health-php.http.txt" "admin GET /wp-admin/site-health.php (WP 5.0.1, follow)" "$P" "/wp-admin/site-health.php" "$J" 1
capture "$OUT/8942-wp501-12-site-health-info-php.http.txt" "admin GET /wp-admin/site-health-info.php (WP 5.0.1, follow)" "$P" "/wp-admin/site-health-info.php" "$J" 1
{
  echo "== ground truth: Site Health files present in WP 5.0.x docroots? =="
  for c in gd4pf-wp500 gd4pf-wp501; do
    echo -n "$c wp-admin/site-health.php: "; docker exec "$c" sh -c 'test -f /var/www/html/wp-admin/site-health.php && echo PRESENT || echo ABSENT'
    echo -n "$c wp-admin/site-health-info.php: "; docker exec "$c" sh -c 'test -f /var/www/html/wp-admin/site-health-info.php && echo PRESENT || echo ABSENT'
    echo -n "$c wp-admin/includes/class-wp-site-health.php: "; docker exec "$c" sh -c 'test -f /var/www/html/wp-admin/includes/class-wp-site-health.php && echo PRESENT || echo ABSENT'
    echo -n "$c wp-admin/site-health.php/ final title: "
    curl -s -L --max-redirs 3 -b "$J" "http://127.0.0.1:$([ "$c" = gd4pf-wp500 ] && echo 19181 || echo 19182)/wp-admin/site-health.php" | grep -o '<title>[^<]*' | head -1
  done
  echo "== comparison: WP 5.7.0 (29447 clone) =="
  echo -n "gd4pf-wp570 wp-admin/site-health.php: "; docker exec gd4pf-wp570 sh -c 'test -f /var/www/html/wp-admin/site-health.php && echo PRESENT || echo ABSENT'
  echo -n "gd4pf-wp570 wp-admin/site-health-info.php: "; docker exec gd4pf-wp570 sh -c 'test -f /var/www/html/wp-admin/site-health-info.php && echo PRESENT || echo ABSENT'
} > "$OUT/8942-16-site-health-file-ground-truth.txt" 2>&1
cat "$OUT/8942-16-site-health-file-ground-truth.txt"
rm -f "$TMP"/*.jar
echo "SUPPLEMENT DONE"
