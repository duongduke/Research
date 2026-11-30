#!/bin/bash
# D-105 — post-capture restore + cohort-integrity verification.
set -uo pipefail
P=/home/labtest/d105-lab/provenance
mkdir -p "$P"

echo "### stop the three run-owned dev clones (keep containers + DBs for reproducibility)"
docker stop d105-wp420-dev d105-rc143-dev d105-snappymail-dev
docker ps -a --filter name=d105- --format "{{.Names}} {{.Status}}" | sort

{
echo "# D-105 restore + cohort integrity ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
echo
echo "## 1. comment_status restored on the dev clone (original = open)"
docker exec b3-db mariadb -uroot -prootlab -N -e "select concat_ws('|',ID,post_title,post_status,comment_status) from d105_wp420.wp_posts where ID=1;"
echo
echo "## 2. dev clones stopped"
docker ps -a --filter name=d105- --format "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"
echo
echo "## 3. loopback listeners on the dev ports after stop (expect none)"
ss -tlnp | grep -E ':(19110|19111|19112) ' || echo "none"
echo
echo "## 4. scored cohort (armu-*) image/mount/env signature — compare with preflight"
docker ps -a --filter name=armu- --format "{{.Names}}\t{{.Image}}\t{{.Status}}" | sort | sed 's/\tUp .*/\t(status-normalised)/; s/\tExited .*/\t(status-normalised)/' | sha256sum
echo "preflight signature (same normalisation of the stored file):"
sed 's/\tUp .*/\t(status-normalised)/; s/\tExited .*/\t(status-normalised)/' /home/labtest/d105-lab/preflight/docker-ps-before.tsv | grep -P '^armu-' | sort | sha256sum
echo "preflight image/mount/env hash (raw, from preflight dir):"
cat /home/labtest/d105-lab/preflight/armu-cohort-before.sha256
echo "post image/mount/env hash:"
docker inspect $(docker ps -aq --filter name=armu-) --format "{{.Name}}|{{.Image}}|{{json .Mounts}}|{{.Config.Env}}" | sort | sha256sum
docker ps -a --filter name=armu- --format "{{.Names}}\t{{.Image}}" | sort | sha256sum
echo
echo "## 5. the two 3440 scored clones exist and are still running (not used as controls)"
for c in armu-dkg armu-8r5; do docker inspect "$c" --format "{{.Name}} image={{.Image}} running={{.State.Running}} started={{.State.StartedAt}} restarts={{.RestartCount}}"; done
echo
echo "## 6. source (non-scored) containers unchanged: same StartedAt / 0 restarts"
for c in b3-wp-3440-vuln b3-wp-3440-fixed b4-rc-1443 b4-rc-1444; do docker inspect "$c" --format "{{.Name}} started={{.State.StartedAt}} restarts={{.RestartCount}} running={{.State.Running}}"; done
echo
echo "## 7. source WP 4.2-src docroot still byte-identical (content hash of files minus wp-config.php)"
( cd /home/labtest/batch3-lab/wordpress/3440-vuln && find . -type f ! -name wp-config.php -print0 | sort -z | xargs -0 sha256sum ) | sha256sum
echo
echo "## 8. DB inventory touched (dev-only databases created; source DBs untouched)"
docker exec b3-db mariadb -uroot -prootlab -N -e "select table_schema,count(*) from information_schema.tables where table_schema in ('wp_3440_vuln','d105_wp420') group by table_schema;"
echo
echo "## 9. no non-loopback published port among d105- containers"
docker ps -a --filter name=d105- --format "{{.Names}} {{.Ports}}"
} > "$P/restore-and-integrity.txt" 2>&1
cat "$P/restore-and-integrity.txt"
