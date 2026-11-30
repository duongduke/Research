#!/bin/bash
# D-106 provenance snapshot (dev clone running; no state change).
set -uo pipefail
PV=/home/labtest/d106-lab/provenance
mkdir -p "$PV"
DEV=/home/labtest/d106-lab/drupal869-dev
SRC=/home/labtest/pilot-lab/drupal/vuln/html

{
  echo "# D-106 dev-clone provenance ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
  echo
  echo "## container: d106-drupal869-dev"
  docker inspect d106-drupal869-dev --format 'image_ref={{.Config.Image}}
image_id={{.Image}}
created={{.Created}}
started={{.State.StartedAt}}
running={{.State.Running}}
restart_count={{.RestartCount}}
ports={{json .HostConfig.PortBindings}}
networks={{json .NetworkSettings.Networks}}
mounts={{json .Mounts}}'
  echo
  echo "## image digest"
  docker image inspect drupal@sha256:d6073e2f6c662a9406cbe0b00215276ca206ded5e170268a29faa104bf2b97f0 \
    --format 'id={{.Id}}
repo_digests={{json .RepoDigests}}
created={{.Created}}' 2>&1
  echo "image env DRUPAL_VERSION: $(docker image inspect drupal@sha256:d6073e2f6c662a9406cbe0b00215276ca206ded5e170268a29faa104bf2b97f0 --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -i drupal_version | paste -sd, -)"
  echo "PHP env: $(docker image inspect drupal@sha256:d6073e2f6c662a9406cbe0b00215276ca206ded5e170268a29faa104bf2b97f0 --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -E '^PHP_VERSION=' | paste -sd, -)"
  echo
  echo "## core + contrib version markers (clone docroot)"
  grep -m1 "const VERSION = " "$DEV/html/core/lib/Drupal.php"
  grep -m2 "^version:\|^core:" "$DEV/html/modules/jsonapi/jsonapi.info.yml"
  echo "docroot: $DEV/html"
  echo
  echo "## content identity: clone vs non-scored source (per-tree sha256 of file hashes)"
  for t in core modules/jsonapi; do
    a=$(cd "$SRC/$t" && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')
    b=$(cd "$DEV/html/$t" && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')
    printf '  %-16s source=%s clone=%s %s\n' "$t" "$a" "$b" "$([ "$a" = "$b" ] && echo IDENTICAL || echo DIFFERS)"
  done
  echo
  echo "## settings.php difference (expected: the dev DB name only)"
  diff <(grep -E "^\s*'(database|host|username)' =>" "$SRC/sites/default/settings.php") \
       <(grep -E "^\s*'(database|host|username)' =>" "$DEV/html/sites/default/settings.php") || true
  echo
  echo "## dev DB"
  docker exec pilot-db mariadb -uroot -prootlab -N -e "select count(*) from information_schema.tables where table_schema='d106_d869';" | sed 's/^/d106_d869 tables: /'
  docker exec pilot-db mariadb -uroot -prootlab -N -e "select data from d106_d869.config where name='core.extension';" | sha256sum | sed 's/^/core.extension sha256 (current): /'
  docker exec pilot-db mariadb -uroot -prootlab -N -e "select name from d106_d869.key_value where collection='system.schema' and name in ('system','node','jsonapi');" 2>/dev/null | sed 's/^/schema installed: /'
  echo
  echo "## source instances (read-only; the scored armu-dnw/7fq/gc9/9j6 are NOT used as controls)"
  for c in pilot-drupal-vuln pilot-drupal-fixed pilot-db; do
    docker inspect "$c" --format "{{.Name}} image={{.Image}} started={{.State.StartedAt}} restarts={{.RestartCount}} running={{.State.Running}}"
  done
  echo
  echo "## source docroot identity (must be unchanged by this run)"
  ( cd "$SRC/core" && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum ) | sed 's/^/source core: /'
  echo "source sites/default/settings.php sha256: $(sha256sum "$SRC/sites/default/settings.php" | awk '{print $1}')"
} > "$PV/dev-clones.txt"

{
  echo "# listeners while the dev clone is running ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
  echo "## the dev clone's listener"
  ss -tln | grep -E ':19120 ' || echo "NOT LISTENING"
  echo
  echo "## any TCP listener NOT bound to 127.0.0.1 (expect only the VM's own sshd 0.0.0.0:22 + the systemd-resolved stubs; no lab container)"
  ss -tln | awk 'NR==1 || $4 !~ /^127\.0\.0\.1:/' || true
  echo
  echo "## docker port bindings of the dev clone"
  docker inspect d106-drupal869-dev --format '{{json .HostConfig.PortBindings}}'
  echo
  echo "## host-published container ports not bound to 127.0.0.1 (expect none)"
  docker ps --format '{{.Names}}\t{{.Ports}}' | grep -- '->' | grep -v '127.0.0.1:' || echo "none"
} > "$PV/listeners-during.txt"
echo "wrote $PV/dev-clones.txt and $PV/listeners-during.txt"
