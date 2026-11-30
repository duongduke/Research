#!/usr/bin/env bash
# Prep P2.3 — CVE-2023-6553: build/verify the 1.3.7 active + 1.3.7 inactive fixtures
# from the PINNED bb-1.3.7.zip, then restore the 1.3.8 fixed control exactly.
# Only the plugin directory tree + wp_options.active_plugins change; a trap restores 1.3.8.
set -u
RUN=/tmp/rq-prep; mkdir -p "$RUN"
LAB=/home/labtest/topup-lab
PLUG=$LAB/wordpress/wp-content/plugins/backup-backup
Z137=$LAB/bb-1.3.7.zip; Z138=$LAB/bb-1.3.8.zip
H137=bdd399bf6abdb27b35fdc2e3ebbf7eda044d9d03e7c9ebe829f9da4c51e48f0c
H138=f8c98d4696e76a09a8cf7df873ca8017131a53b702bef915bbc2966568574e44
HEART137=8796fcf29979b8c714b03359e088e8e16dc0df99d3067d32472cfed88e74327f
HEART138=31379471e1fcf3d83c89e8f502aa6aafecfa863ebee7d839946e8dbddec70ae3
C=topup-wp; TOOL=/tmp/rq/wp_option_tool.php
WT() { bash $LAB/wpcli.sh "$@" 2>/dev/null; }
state() { # $1=tag
  echo "[$1] plugin=$(WT plugin get backup-backup --field=version) status=$(WT plugin get backup-backup --field=status)"
  echo "[$1] readme=$(docker exec $C sh -c "grep -m1 'Stable tag' /var/www/html/wp-content/plugins/backup-backup/readme.txt")"
  echo "[$1] heart_sha=$(docker exec $C sha256sum /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php | cut -d' ' -f1)"
  echo "[$1] marker=$(docker exec $C sh -c 'ls /tmp/rq-c1-poc-marker 2>/dev/null || echo ABSENT')"
  echo "[$1] http_readme=$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 http://127.0.0.1:8930/wp-content/plugins/backup-backup/readme.txt)"
  echo "[$1] http_directfile=$(curl -s -o /dev/null -w '%{http_code}/%{size_download}B' --max-time 6 http://127.0.0.1:8930/wp-content/plugins/backup-backup/includes/backup-heart.php)"
}
extract() { rm -rf "$PLUG"; ( cd "$LAB" && python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall('wordpress/wp-content/plugins')" "$1" ); chmod -R u=rwX,g=rwX,o=rX "$PLUG"; }

echo "== pin check =="
echo "zip137=$(sha256sum $Z137 | cut -d' ' -f1) expect=$H137"
echo "zip138=$(sha256sum $Z138 | cut -d' ' -f1) expect=$H138"

echo "== snapshot ==" | tee "$RUN/6553-before.txt"
state before | tee -a "$RUN/6553-before.txt"
docker exec -i -e MODE=read -e OPT=active_plugins $C php < "$TOOL" > "$RUN/6553-active_plugins-before.txt"
B64=$(grep -m1 '^before.b64=' "$RUN/6553-active_plugins-before.txt" | cut -d= -f2-)

restore() {
  echo "== restore 1.3.8 control (trap) ==" | tee "$RUN/6553-restore.txt"
  WT plugin deactivate backup-backup >/dev/null 2>&1 || true
  extract "$Z138"
  WT plugin activate backup-backup
  docker exec -i -e MODE=restore -e OPT=active_plugins -e B64="$B64" $C php < "$TOOL" | tee -a "$RUN/6553-restore.txt"
  state restored | tee -a "$RUN/6553-restore.txt"
  docker exec $C sh -c 'rm -f /tmp/rq-c1-poc-marker'
}
trap 'restore' EXIT

echo "== build 1.3.7 ACTIVE ==" | tee "$RUN/6553-states.txt"
WT plugin deactivate backup-backup >/dev/null 2>&1 || true
extract "$Z137"
WT plugin activate backup-backup
state 1.3.7-active | tee -a "$RUN/6553-states.txt"
echo "heart_matches_1.3.7=$(docker exec $C sha256sum /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php | cut -d' ' -f1 | grep -q $HEART137 && echo true || echo false)" | tee -a "$RUN/6553-states.txt"

echo "== build 1.3.7 INACTIVE (files present) ==" | tee -a "$RUN/6553-states.txt"
WT plugin deactivate backup-backup
state 1.3.7-inactive | tee -a "$RUN/6553-states.txt"

restore
trap - EXIT
