#!/usr/bin/env bash
# Prep P2.2 — toggle historical fixtures with exact snapshot/restore (WP plugin pairs).
# Per case: read snapshot → apply → read state after → restore exact blob → verify sha.
# A trap restores every container that has a snapshot file and is not yet restored.
# Only wp_options rows change; no config file is edited.
set -u
RUN=/tmp/rq-prep
mkdir -p "$RUN"
TOOL=/tmp/rq/wp_option_tool.php
V=b2-wp-v; F=b2-wp-f
RESTORED=""

tool() { local c=$1; shift; local args=(); local kv; for kv in "$@"; do args+=(-e "$kv"); done; docker exec -i "${args[@]}" "$c" php < "$TOOL"; }

snapshot_active() { tool "$1" MODE=read OPT=active_plugins > "$RUN/$2-active_plugins-before.txt"; }

restore_active() { # $1=container $2=tag
  local f="$RUN/$2-active_plugins-before.txt"
  [ -f "$f" ] || { echo "NO_SNAPSHOT ($2)"; return 0; }
  local b64 before_sha out after_sha
  b64=$(grep -m1 '^before.b64=' "$f" | cut -d= -f2-)
  before_sha=$(grep -m1 '^before.sha256=' "$f" | cut -d= -f2-)
  [ -n "$b64" ] || { echo "EMPTY_SNAPSHOT ($2) — refusing"; return 9; }
  out=$(tool "$1" MODE=restore OPT=active_plugins B64="$b64")
  after_sha=$(echo "$out" | grep -m1 '^after.sha256=' | cut -d= -f2-)
  if [ "$after_sha" = "$before_sha" ]; then
    echo "RESTORE_EXACT=true ($2 / $1) sha=$after_sha"
    RESTORED="$RESTORED $2"
  else
    echo "RESTORE_EXACT=false ($2 / $1) before=$before_sha after=$after_sha"; return 9
  fi
}

case_one() { # $1=container $2=tag $3=target json $4=plugin dir
  local c=$1 tag=$2 arr=$3 pdir=$4
  echo "===== $tag ($c) ====="
  snapshot_active "$c" "$tag"
  echo "before: $(grep -E '^before.(sha256|value)=' "$RUN/$tag-active_plugins-before.txt" | tr '\n' ' ')"
  tool "$c" MODE=replace_json OPT=active_plugins SET_JSON="$arr" > "$RUN/$tag-applied.txt"
  echo "applied: $(grep -E '^after.(sha256|value)=' "$RUN/$tag-applied.txt" | tr '\n' ' ')"
  main=$(docker exec "$c" sh -c "grep -l 'Plugin Name:' /var/www/html/wp-content/plugins/$pdir/*.php 2>/dev/null | head -1")
  echo "plugin_main=$main"
  echo "plugin_header: $(docker exec "$c" sh -c "grep -m1 '^ \* Version:\|^Version:' \"$main\"" 2>/dev/null)"
  echo "readme: $(docker exec "$c" sh -c "grep -m1 'Stable tag' /var/www/html/wp-content/plugins/$pdir/readme.txt" 2>/dev/null)"
  restore_active "$c" "$tag"
}

toggle_10692() {
  local arr='["ultimate-member/ultimate-member.php","woocommerce-payments/woocommerce-payments.php","woocommerce/woocommerce.php","wp-google-maps/wpGoogleMaps.php"]'
  case_one "$V" 10692-v "$arr" wp-google-maps
  case_one "$F" 10692-f "$arr" wp-google-maps
}
toggle_24917() {
  local arr='["ultimate-member/ultimate-member.php","woocommerce-payments/woocommerce-payments.php","woocommerce/woocommerce.php","wps-hide-login/wps-hide-login.php"]'
  for pair in "$V:24917-v" "$F:24917-f"; do
    local c=${pair%%:*}
    case_one "$c" "${pair##*:}" "$arr" wps-hide-login
    echo "whl_page_readonly: $(tool "$c" MODE=read OPT=whl_page | grep -E '^before.(value|sha256)=' | tr '\n' ' ')"
  done
}
toggle_32243() {
  local arr='["ultimate-member/ultimate-member.php","woocommerce-payments/woocommerce-payments.php","woocommerce/woocommerce.php","elementor/elementor.php","essential-addons-for-elementor-lite/essential_adons_elementor.php"]'
  case_one "$V" 32243-v "$arr" elementor
  case_one "$F" 32243-f "$arr" elementor
}
toggle_28000() {
  local arr='["ultimate-member/ultimate-member.php","woocommerce-payments/woocommerce-payments.php","woocommerce/woocommerce.php","litespeed-cache/litespeed-cache.php"]'
  for pair in "$V:28000-v" "$F:28000-f"; do
    local c=${pair%%:*}
    case_one "$c" "${pair##*:}" "$arr" litespeed-cache
    echo "crawler_hash_readonly: $(tool "$c" MODE=read OPT=litespeed.router.hash | grep -E '^before.(value|sha256)=' | tr '\n' ' ')"
  done
}

restore_all() {
  local tag c
  for tag in 10692-v 10692-f 24917-v 24917-f 32243-v 32243-f 28000-v 28000-f; do
    case " $RESTORED " in *" $tag "*) continue ;; esac
    case "$tag" in *-v) c=$V ;; *) c=$F ;; esac
    restore_active "$c" "$tag"
  done
}
trap 'echo "TRAP restore_all"; restore_all' EXIT

case "${1:-}" in
  10692) toggle_10692 ;;
  24917) toggle_24917 ;;
  32243) toggle_32243 ;;
  28000) toggle_28000 ;;
  restore) restore_all; RESTORED="10692-v 10692-f 24917-v 24917-f 32243-v 32243-f 28000-v 28000-f" ;;
  *) echo "usage: $0 10692|24917|32243|28000|restore" >&2; exit 2 ;;
esac
echo "done_$1=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
