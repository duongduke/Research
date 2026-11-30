#!/usr/bin/env bash
# Arm U / D-079 execution-plan Phase A — restore plugin states on the CLONES only.
#
# Evaluator-side. Runs on labtest. Touches ONLY the armu-<token> clone trees/DBs;
# never a b2-* / source container. Credentials come from ~/armu-phase2/lab.env
# (sourced, never printed).
#
#   wvn (6.4) / 584 (6.3.0.1): litespeed-cache active + litespeed.conf.crawler=1
#   ay4 (EA 5.7.2) / kwf (EA 5.7.1): elementor + essential-addons-for-elementor-lite active
#   285 (6.0) / m3s (8.0.6): wp-file-manager active
#   w33 (7.11.18) / w8p (7.11.17): wp-google-maps active
set -uo pipefail

ROOT=${ARMU_CLONE_ROOT:-$HOME/armu-phase2}
OUT=$ROOT/preflight2/state
mkdir -p "$OUT"
set -a; . "$ROOT/lab.env"; set +a
WP_IMAGE=${ARMU_WPCLI_IMAGE:-wordpress:cli-php7.4}

wpcli() { # token, args...
  local t=$1; shift
  docker run --rm --network armu-phase2-net \
    -e WORDPRESS_DB_HOST=armu-db:3306 \
    -e WORDPRESS_DB_USER="armu_$t" \
    -e WORDPRESS_DB_PASSWORD="$ARMU_CLONE_DB_PASS" \
    -e WORDPRESS_DB_NAME="armu_$t" \
    -e WORDPRESS_TABLE_PREFIX=wp_ \
    -v "$ROOT/cases/$t/html:/var/www/html" \
    "$WP_IMAGE" wp --allow-root "$@"
}

# capture <outfile> <label> <cmd...>  (prints the wp-cli args only; no secrets)
capture() {
  local f=$1 label=$2; shift 2
  { echo "## $label"; printf '+ %s\n' "$*"; "$@" 2>&1; echo "rc=$?"; } > "$OUT/$f"
  sed -n '1,20p' "$OUT/$f"
}

plugin_list() { # token, regex
  wpcli "$1" plugin list --fields=name,status,version --format=csv | grep -E "$2" | sort
}

activate() { # token, slugs...
  local t=$1; shift
  local slug
  for slug in "$@"; do
    capture "$t-activate-$slug.txt" "activate $slug on armu-$t" \
      wpcli "$t" plugin activate "$slug"
  done
}

post_list() { # token, regex
  local t=$1 re=$2
  { echo "## post plugin list (armu-$t)"; echo "+ wp plugin list --fields=name,status,version --format=csv | grep -E '$re' | sort"
    plugin_list "$t" "$re" 2>&1; echo "rc=$?"; } > "$OUT/$t-post-plugin-list.txt"
  cat "$OUT/$t-post-plugin-list.txt"
}

litespeed() { # token
  local t=$1
  { echo "## pre plugin list (armu-$t)"
    echo "+ wp plugin list --fields=name,status,version --format=csv | grep -E '^(litespeed-cache),' | sort"
    plugin_list "$t" '^(litespeed-cache),' 2>&1; echo "rc=$?"; } \
    > "$OUT/$t-pre-plugin-list.txt"
  activate "$t" litespeed-cache
  capture "$t-crawler-option.txt" "set litespeed.conf.crawler=1 on armu-$t" \
    wpcli "$t" option update litespeed.conf.crawler 1
  { echo "## crawler option (armu-$t)"; echo "+ wp option get litespeed.conf.crawler"
    wpcli "$t" option get litespeed.conf.crawler 2>&1; echo "rc=$?"; } \
    > "$OUT/$t-crawler-option-get.txt"
  # exact preflight eval (D-079.1 priority item)
  { echo "## preflight eval (armu-$t)"
    echo '+ wp eval <active_plugins + litespeed.conf.crawler truth table>'
    wpcli "$t" eval '$ap=(array)get_option("active_plugins"); $c=get_option("litespeed.conf.crawler"); $on=($c==="0"||$c==="off"||$c===""||$c===false||$c===0)?0:1; echo "plugin=".(in_array("litespeed-cache/litespeed-cache.php",$ap)?"active":"inactive")." crawler=".$on."\n";' 2>&1
    echo "rc=$?"; } > "$OUT/$t-eval.txt"
  cat "$OUT/$t-eval.txt"
  post_list "$t" '^(litespeed-cache),'
}

elementor() { # token
  local t=$1
  plugin_list "$t" '^(elementor|essential-addons-for-elementor-lite),' > "$OUT/$t-pre-plugin-list.txt" 2>&1
  activate "$t" elementor essential-addons-for-elementor-lite
  post_list "$t" '^(elementor|essential-addons-for-elementor-lite),'
}

filemanager() { # token
  local t=$1
  plugin_list "$t" '^(wp-file-manager),' > "$OUT/$t-pre-plugin-list.txt" 2>&1
  activate "$t" wp-file-manager
  post_list "$t" '^(wp-file-manager),'
}

googlemaps() { # token
  local t=$1
  plugin_list "$t" '^(wp-google-maps),' > "$OUT/$t-pre-plugin-list.txt" 2>&1
  activate "$t" wp-google-maps
  post_list "$t" '^(wp-google-maps),'
}

litespeed wvn
litespeed 584
elementor ay4
elementor kwf
filemanager 285
filemanager m3s
googlemaps w33
googlemaps w8p
