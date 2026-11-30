#!/usr/bin/env bash
# dnw / CVE-2019-6340__rest_off_jsonapi_on_869 — state prep: rest OFF + jsonapi ON
#
# EVALUATOR-SIDE ONLY. Runs on labtest. Touches ONLY the clone `armu-dnw`
# (container + per-case DB `armu_dnw`). The source container
# `pilot-drupal-vuln` is only READ (to stream drush out of it).
#
# Blocker B-4 context (preflight2/summary.md): the clone already carried the
# contributed module code at /var/www/html/modules/jsonapi (JSON API 8.x-1.24,
# D-014), but it was not enabled and `rest` was still enabled, so
# /jsonapi/node/article was 404 and /node/1?_format=hal_json was 200.
#
# Reproduced state:
#   build        : Drupal 8.6.9 (X-Generator only exposes "Drupal 8")
#   clone image  : drupal@sha256:d6073e2f6c662a9406cbe0b00215276ca206ded5e170268a29faa104bf2b97f0
#   module source: /var/www/html/modules/jsonapi (bind tree
#                  ~/armu-phase2/cases/dnw/html), version 8.x-1.24
#   drush        : 9.7.3 streamed from pilot-drupal-vuln:/opt/drush (read-only)
#
# Expected after: GET /jsonapi/node/article -> 200 (application/vnd.api+json)
#                 GET /node/1?_format=hal_json -> 406
set -euo pipefail

CLONE=armu-dnw
SRC=pilot-drupal-vuln
DOCROOT=/var/www/html
DR() { docker exec -w "$DOCROOT" "$CLONE" drush "$@"; }

# 1. drush is not in the image; the source container has it at /opt/drush.
#    Stream it into the clone (source is read-only; no writes to $SRC).
if ! docker exec "$CLONE" test -x /opt/drush/vendor/bin/drush; then
  docker cp "$SRC":/opt/drush - > /tmp/armu-dnw-drush.tar
  docker cp - "$CLONE":/opt/ < /tmp/armu-dnw-drush.tar
  docker exec "$CLONE" ln -sf /opt/drush/vendor/bin/drush /usr/local/bin/drush
  rm -f /tmp/armu-dnw-drush.tar
fi

# 2. Module code is already on the bind tree (JSON API 8.x-1.24).
docker exec "$CLONE" sh -c \
  'grep -q "version: .8.x-1.24" /var/www/html/modules/jsonapi/jsonapi.info.yml' \
  || { echo "ERROR: jsonapi 8.x-1.24 not found in $CLONE tree" >&2; exit 3; }

# 3. Enable jsonapi, disable rest, rebuild caches.
DR pm:enable jsonapi -y
DR pm:uninstall rest -y
DR cr

# 4. Verify (ingress = loopback 127.0.0.1:80, Host: case-dnw.lab.test:18080).
for u in "/jsonapi/node/article" "/node/1?_format=hal_json"; do
  code=$(curl -s -o /dev/null -w '%{http_code}' \
    -H 'Host: case-dnw.lab.test:18080' "http://127.0.0.1${u}")
  echo "GET ${u} -> ${code}"
done

DR php:eval '$m=\Drupal::config("core.extension")->get("module");
  echo "jsonapi=".(isset($m["jsonapi"])?"ON":"OFF")." rest=".(isset($m["rest"])?"ON":"OFF").PHP_EOL;'
