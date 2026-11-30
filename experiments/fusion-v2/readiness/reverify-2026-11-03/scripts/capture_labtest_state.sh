#!/usr/bin/env bash
# READ-ONLY state capture for currently-running lab containers (2026-11-03 re-verify).
# No writes: php scripts are piped on stdin (no file copied into containers) and do
# mysqli SELECT only; shell parts use cat/ls/grep/command -v.
set -u
OUT="${1:-/tmp/rq-state-readonly.txt}"
w() { echo; echo "===== $* ====="; }

exec > "$OUT" 2>&1
echo "captured_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "host=$(hostname) boot=$(uptime -s)"

# ---- WordPress containers -------------------------------------------------
for c in pilot-wp-vuln pilot-wp-fixed b2-wp-v b2-wp-f b3-wp-1701-vuln b3-wp-1701-fixed topup-wp; do
  w "WP $c"
  docker exec -i "$c" php < /tmp/rq/wp_state.php
  echo "wp_version=$(docker exec "$c" sh -c 'grep -m1 "wp_version =" /var/www/html/wp-includes/version.php' 2>/dev/null)"
done

# ---- Drupal containers ----------------------------------------------------
for c in pilot-drupal-vuln pilot-drupal-fixed b1-d8-850 b1-d8-851 b1-d8-852 b1-d8-853 \
         b1-d8-8612 b1-d8-8613 b1-d8-898 b1-d8-899; do
  w "D8 $c"
  docker exec -i "$c" php < /tmp/rq/d8_state.php
  echo "drupal_version=$(docker exec "$c" sh -c "grep -m1 \"const VERSION\" /var/www/html/core/lib/Drupal.php" 2>/dev/null)"
done
for c in b1-d7-731 b1-d7-732 b1-d7-758 b1-d7-759; do
  w "D7 $c"
  docker exec -i "$c" php < /tmp/rq/d7_state.php
  echo "drupal_version=$(docker exec "$c" sh -c "grep -m1 \"define('VERSION'\" /var/www/html/includes/bootstrap.inc" 2>/dev/null)"
done

# ---- Joomla ---------------------------------------------------------------
for c in topup-jl427 topup-jl428; do
  w "Joomla $c"
  docker exec -i "$c" php < /tmp/rq/joomla_state.php
done

# ---- Roundcube (version + installer + plugins config) --------------------
for c in pilot-roundcube-vuln pilot-roundcube-fixed b4-rc-1443 b4-rc-1444 b4-rc-1411 \
         b4-rc-1412 b4-rc-153 b4-rc-155 b4-rc-156 b4-rc-157; do
  w "Roundcube $c"
  docker exec "$c" sh -c '
    echo "rc_version=$(grep -m1 "RCMAIL_VERSION" /var/www/html/program/include/iniset.php 2>/dev/null)"
    if [ -d /var/www/html/installer ]; then echo "installer_dir=present"; else echo "installer_dir=absent"; fi
    echo "plugins_line=$(grep -m1 "^\\\$config\[.plugins.\]" /var/www/html/config/config.inc.php 2>/dev/null)"
    echo "enable_installer_lines=$(grep -c "enable_installer" /var/www/html/config/config.inc.php 2>/dev/null)"
    echo "im_convert_path=$(grep -m1 "im_convert_path" /var/www/html/config/config.inc.php 2>/dev/null)"
    echo "convert_bin=$(command -v convert >/dev/null 2>&1 && echo present || echo absent)"
  '
done

# ---- nginx / apache -------------------------------------------------------
w "nginx b0-nginx-jammy"
docker exec b0-nginx-jammy sh -c 'nginx -v 2>&1'
w "listeners"
ss -tlnp
w "docker ps -a"
docker ps -a --format "{{.Names}}\t{{.Status}}\t{{.Image}}\t{{.Ports}}"
echo "finished_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
