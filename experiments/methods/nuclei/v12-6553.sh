#!/usr/bin/env bash
# v12-6553.sh — D-050 V12 scans for CVE-2023-6553 (backup-backup 1.3.7 active /
# 1.3.7 inactive-files-present / 1.3.8 active fixed control) on topup-wp.
#
# State construction follows the accepted case definition
# (experiments/topup-2026-10-17/cases/CVE-2023-6553/README.md §4) — plugin bytes are
# the public zips, activation is the only variable.  No permission loosening: the
# pre-run directory modes are 775/664 owned by the extracting user.
set -uo pipefail

BASE="${BASE:-$HOME/nuclei-pinned}"
TPL_SHA="ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5"
TPL="$BASE/nuclei-templates-$TPL_SHA"
NUCLEI="$BASE/nuclei"
OUT="${OUT:-$HOME/nuclei-v12/scans}"
LAB="$HOME/topup-lab"
PLUGDIR="$LAB/wordpress/wp-content/plugins/backup-backup"
MARKER=/tmp/rq-c1-poc-marker
H137=8796fcf29979b8c714b03359e088e8e16dc0df99d3067d32472cfed88e74327f
H138=31379471e1fcf3d83c89e8f502aa6aafecfa863ebee7d839946e8dbddec70ae3
WT() { bash "$LAB/wpcli.sh" "$@"; }
extract() { # $1 = zip file
  rm -rf "$PLUGDIR"
  ( cd "$LAB" && python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall('wordpress/wp-content/plugins')" "$1" )
  chmod -R u=rwX,g=rwX,o=rX "$PLUGDIR"
}

case "$1" in
  snapshot)
    mkdir -p "$OUT"
    WT plugin list --fields=name,status,version > "$OUT/_6553-plugin-before.txt" 2>&1
    docker exec topup-wp sh -c "sha256sum /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php; grep -m1 'Stable tag' /var/www/html/wp-content/plugins/backup-backup/readme.txt" > "$OUT/_6553-files-before.txt" 2>&1
    ls -ld "$PLUGDIR" > "$OUT/_6553-owner-before.txt"
    docker exec topup-wp sh -c "ls -l $MARKER 2>/dev/null || echo MARKER-ABSENT" > "$OUT/_6553-marker-before.txt"
    cat "$OUT/_6553-plugin-before.txt"
    ;;

  state)  # $2 = a (1.3.7 active) | b (1.3.7 inactive) | c (1.3.8 active)
    case "$2" in
      a) WT plugin deactivate backup-backup 2>/dev/null || true
         extract "$LAB/bb-1.3.7.zip"; WT plugin activate backup-backup ;;
      b) WT plugin deactivate backup-backup ;;                 # files stay 1.3.7
      c) WT plugin deactivate backup-backup 2>/dev/null || true
         extract "$LAB/bb-1.3.8.zip"; WT plugin activate backup-backup ;;
      *) echo "unknown state $2" >&2; exit 2 ;;
    esac
    ;;

  validate) # $2 = case_id, $3 = declared version, $4 = declared status, $5 = expected file sha
    case_id="$2"; want_ver="$3"; want_status="$4"; want_sha="$5"
    d="$OUT/$case_id"; mkdir -p "$d" 2>/dev/null || true
    got_ver=$(WT plugin get backup-backup --field=version 2>/dev/null)
    got_status=$(WT plugin get backup-backup --field=status 2>/dev/null)
    got_sha=$(docker exec topup-wp sha256sum /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php 2>/dev/null | cut -d' ' -f1)
    stable=$(docker exec topup-wp sh -c "grep -m1 'Stable tag' /var/www/html/wp-content/plugins/backup-backup/readme.txt" 2>/dev/null)
    marker=$(docker exec topup-wp sh -c "ls -l $MARKER 2>/dev/null || echo MARKER-ABSENT")
    ok=1
    [ "$got_ver" = "$want_ver" ] || ok=0
    [ "$got_status" = "$want_status" ] || ok=0
    [ "$got_sha" = "$want_sha" ] || ok=0
    case "$stable" in *"$want_ver"*) ;; *) ok=0 ;; esac
    case "$marker" in MARKER-ABSENT*) ;; *) ok=0 ;; esac
    echo "== case: $case_id =="
    echo "container: topup-wp   target: http://127.0.0.1:8930"
    echo "plugin: backup-backup  version: $got_ver (declared $want_ver)  status: $got_status (declared $want_status)"
    echo "backup-heart.php sha256: $got_sha (declared $want_sha)"
    echo "readme: $stable"
    echo "marker: $marker"
    echo "plugin dir owner/mode: $(ls -ld "$PLUGDIR" | awk '{print $1, $3":"$4}')"
    echo "active_plugins: $(WT option get active_plugins --format=json 2>/dev/null)"
    echo "-- HTTP observations (state evidence, not scanner input) --"
    echo -n "GET /wp-content/plugins/backup-backup/readme.txt -> "; curl -s -o /dev/null -w '%{http_code} %{size_download}B\n' "http://127.0.0.1:8930/wp-content/plugins/backup-backup/readme.txt"
    echo -n "GET /wp-content/plugins/backup-backup/includes/backup-heart.php -> "; curl -s -o /dev/null -w '%{http_code} %{size_download}B\n' "http://127.0.0.1:8930/wp-content/plugins/backup-backup/includes/backup-heart.php"
    if [ "$ok" = 1 ]; then echo "STATE_VALID: true"; else echo "STATE_VALID: false"; fi
    [ "$ok" = 1 ]
    ;;

  scan)  # $2 = case_id, $3 = port, $4 = container
    case_id="$2"; port="$3"; c="$4"
    d="$OUT/$case_id"; mkdir -p "$d"
    tpl_rel="http/cves/2023/CVE-2023-6553.yaml"
    url="http://127.0.0.1:$port"
    {
      echo "case_id: $case_id"
      echo "target: $url"
      echo "container: $c"
      echo "template_rel: $tpl_rel"
      echo "template_sha256: $(sha256sum "$TPL/$tpl_rel" | cut -d' ' -f1)"
      echo "nuclei_binary_sha256: $(sha256sum "$NUCLEI" | cut -d' ' -f1)"
      echo "templates_commit: $TPL_SHA"
      echo "scan_utc: $(date -u +%FT%TZ)"
    } > "$d/case-meta.txt"
    before=$(docker logs "$c" 2>&1 | wc -l)
    printf '%s -u %s -t %s -jsonl -o %s -nc -duc -ni -nh -timeout 10 -retries 1 -rl 5 -stats=false -sresp -srd %s\n' \
      "$NUCLEI" "$url" "$TPL/$tpl_rel" "$d/nuclei.jsonl" "$d/rr" > "$d/cmd.txt"
    "$NUCLEI" -u "$url" -t "$TPL/$tpl_rel" \
        -jsonl -o "$d/nuclei.jsonl" \
        -nc -duc -ni -nh \
        -timeout 10 -retries 1 -rl 5 \
        -stats=false \
        -sresp -srd "$d/rr" \
        </dev/null > "$d/nuclei.log" 2>&1
    echo $? > "$d/rc.txt"
    docker logs "$c" 2>&1 | tail -n +$((before+1)) > "$d/apache-access.log"
    echo "[scan] $case_id rc=$(cat "$d/rc.txt") jsonl_lines=$(wc -l < "$d/nuclei.jsonl" 2>/dev/null || echo 0) rr_files=$(find "$d/rr" -type f 2>/dev/null | wc -l)"
    ;;

  after) # $2 = case_id
    case_id="$2"; d="$OUT/$case_id"
    {
      echo "== state after scan: $case_id ($(date -u +%FT%TZ)) =="
      WT plugin list --fields=name,status,version 2>&1 | grep backup-backup
      docker exec topup-wp sh -c "sha256sum /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php; ls -l $MARKER 2>/dev/null || echo MARKER-ABSENT"
      echo "docker: $(docker ps --filter name=^topup-wp$ --format '{{.Status}}')"
    } > "$d/_state-after.txt" 2>&1
    cat "$d/_state-after.txt"
    ;;

  restore)
    # pre-run state was: backup-backup 1.3.8 ACTIVE, no marker
    got=$(WT plugin get backup-backup --field=version 2>/dev/null)
    if [ "$got" != "1.3.8" ]; then extract "$LAB/bb-1.3.8.zip"; fi
    WT plugin activate backup-backup
    docker exec topup-wp rm -f "$MARKER"
    WT plugin list --fields=name,status,version | grep backup-backup
    docker exec topup-wp sh -c "sha256sum /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php; grep -m1 'Stable tag' /var/www/html/wp-content/plugins/backup-backup/readme.txt; ls -l $MARKER 2>/dev/null || echo MARKER-ABSENT"
    ls -ld "$PLUGDIR"
    ;;

  *) echo "usage: $0 snapshot|state a|b|c|validate|scan|after|restore" >&2; exit 2 ;;
esac
