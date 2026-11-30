#!/bin/bash
# D-105 G7 control — build a NON-SCORED development clone of WordPress 4.2-src
# Source: batch3-lab b3-wp-3440-vuln (WP 4.2.0 / docroot "4.2-src"; NOT a scored case).
# The scored N=63 clones armu-dkg / armu-8r5 are NOT read, copied or modified here.
# Loopback only: 127.0.0.1:19110. No CGI. Read-only HTTP capture + one comment_status toggle.
set -euo pipefail

SRC=/home/labtest/batch3-lab/wordpress/3440-vuln
DST=/home/labtest/d105-lab/wp420-dev
PORT=19110
DB=d105_wp420
IMG=wordpress@sha256:9e397d900023f0ca04b8ce3ac61b1b212e8ea1487d78da2dea89a9bda87c70c5
SRCDB=wp_3440_vuln

mkdir -p "$DST"
if [ ! -d "$DST/html" ]; then
  cp -a "$SRC" "$DST/html"
fi
chmod -R u+w "$DST/html"
# point the clone at its own database
sed -i "s/define('DB_NAME', *'$SRCDB');/define('DB_NAME', '$DB');/" "$DST/html/wp-config.php"
grep -n "DB_NAME" "$DST/html/wp-config.php"

# own database, cloned read-only from the (non-scored) batch3 source DB
docker exec b3-db sh -c "mariadb -uroot -prootlab -e 'DROP DATABASE IF EXISTS $DB; CREATE DATABASE $DB CHARACTER SET utf8;'"
docker exec b3-db sh -c "mariadb-dump -uroot -prootlab --single-transaction $SRCDB" | docker exec -i b3-db sh -c "mariadb -uroot -prootlab $DB"
# neutral site identity (same convention as the N=63 clones) + loopback url of THIS clone
docker exec b3-db mariadb -uroot -prootlab "$DB" -e "
  UPDATE wp_options SET option_value='http://127.0.0.1:$PORT' WHERE option_name IN ('siteurl','home');
  UPDATE wp_options SET option_value='WordPress' WHERE option_name='blogname';
  SELECT option_name,option_value FROM wp_options WHERE option_name IN ('siteurl','home','blogname','permalink_structure');"

if ! docker inspect d105-wp420-dev >/dev/null 2>&1; then
  docker run -d --name d105-wp420-dev \
    --network b3-net \
    -p 127.0.0.1:$PORT:80 \
    -e WORDPRESS_DB_HOST=db:3306 \
    -e WORDPRESS_DB_USER=labuser \
    -e WORDPRESS_DB_PASSWORD=labpass \
    -e WORDPRESS_DB_NAME=$DB \
    -e WORDPRESS_TABLE_PREFIX=wp_ \
    -e "WORDPRESS_CONFIG_EXTRA=define('WP_AUTO_UPDATE_CORE', false);" \
    -v "$DST/html":/var/www/html \
    --restart unless-stopped \
    "$IMG"
else
  docker start d105-wp420-dev
fi
sleep 3
docker ps --filter name=d105-wp420-dev --format "{{.Names}} {{.Image}} {{.Ports}} {{.Status}}"
ss -tlnp | grep ":$PORT " || true
