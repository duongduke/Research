#!/usr/bin/env bash
# Arm U / D-079 execution-plan Phase B — dedicated GreenMail for the 8 Roundcube cases.
#
# Evaluator-side, runs on labtest. Internal Docker network only: no published
# ports (the mail backend is reachable only from armu-phase2-net). Per-case
# mailbox = distinct GreenMail user, so cases are isolated.
#
# Credentials live in $ROOT/armu-greenmail.env (chmod 600) and are never
# printed. The container's own env (GREENMAIL_OPTS) is passed via a 600 env
# file so the user/password list does not appear in the docker-run argv.
set -euo pipefail

ROOT=${ARMU_CLONE_ROOT:-$HOME/armu-phase2}
CRED=$ROOT/armu-greenmail.env
CONTAINER_ENV=$ROOT/armu-greenmail.container.env
OUT=$ROOT/preflight2/greenmail
IMAGE=${ARMU_GREENMAIL_IMAGE:-greenmail/standalone@sha256:d6db42a4fc258fec0948b1ae7b579fd06947cc92087c162ec0597972a6c36850}
NET=${ARMU_NET:-armu-phase2-net}
TOKENS="8a9 a4g c4e e5d g6p nnc s75 v5c"

mkdir -p "$OUT"

if [ ! -f "$CRED" ]; then
  umask 077
  : > "$CRED"
  for t in $TOKENS; do
    u="armu$t"
    p=$(openssl rand -hex 16)
    printf 'ARMU_GREENMAIL_USER_%s=%s\n' "$t" "$u" >> "$CRED"
    printf 'ARMU_GREENMAIL_PASS_%s=%s\n' "$t" "$p" >> "$CRED"
  done
fi
chmod 600 "$CRED"
set -a; . "$CRED"; set +a

users=""
for t in $TOKENS; do
  uv="ARMU_GREENMAIL_USER_$t"; pv="ARMU_GREENMAIL_PASS_$t"
  u=${!uv}; p=${!pv}
  [ -n "$u" ] && [ -n "$p" ] || { echo "missing creds for $t" >&2; exit 2; }
  users="${users:+$users,}$u:$p@localhost"
done

umask 077
printf 'GREENMAIL_OPTS=-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users=%s\n' "$users" > "$CONTAINER_ENV"
chmod 600 "$CONTAINER_ENV"

docker rm -f armu-greenmail >/dev/null 2>&1 || true
docker run -d --name armu-greenmail \
  --network "$NET" \
  --restart unless-stopped \
  --env-file "$CONTAINER_ENV" \
  "$IMAGE" >/dev/null

# wait for the IMAP port to accept a TCP connection inside the network
ok=0
for i in $(seq 1 40); do
  if docker exec armu-8a9 php -r '$f=@fsockopen("armu-greenmail",3143,$e,$s,2); if($f){fclose($f); exit(0);} exit(1);' 2>/dev/null; then
    ok=1; break
  fi
  sleep 1
done
[ "$ok" = 1 ] || { echo "armu-greenmail IMAP did not come up" >&2; docker logs armu-greenmail 2>&1 | tail -20; exit 5; }

{
  echo "container: armu-greenmail"
  echo "network:   $NET"
  echo "image:     $IMAGE"
  echo "published: none (internal Docker network only)"
  docker inspect armu-greenmail --format 'state={{.State.Status}} ip={{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}'
  echo "ports (container-side): $(docker inspect armu-greenmail --format '{{json .Config.ExposedPorts}}')"
  echo "mailboxes: $(for t in $TOKENS; do uv=ARMU_GREENMAIL_USER_$t; printf '%s ' "${!uv}"; done)"
  echo "imap-ready: $ok"
} > "$OUT/container.txt"
cat "$OUT/container.txt"
