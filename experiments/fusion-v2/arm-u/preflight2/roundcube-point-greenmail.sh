#!/usr/bin/env bash
# Arm U / D-079 execution-plan Phase B — point the 8 Roundcube clones at the
# dedicated armu-greenmail (IMAP 3143 / SMTP 3025 on armu-phase2-net).
#
# Two image generations:
#   * 1.4.3 / 1.4.4 (8a9, e5d): the entrypoint ignores ROUNDCUBEMAIL_* when
#     config.inc.php exists -> edit config.inc.php in place (bind-mounted tree).
#   * 1.4.11+ (g6p, a4g, v5c, s75, c4e, nnc): the entrypoint REGENERATES
#     config/config.docker.inc.php from ROUNDCUBEMAIL_* on every start -> update
#     the clone env file and recreate the clone container with that env file.
#
# Clone-only; no source container and no DB write.
set -euo pipefail

ROOT=${ARMU_CLONE_ROOT:-$HOME/armu-phase2}
OUT=$ROOT/preflight2/roundcube
NET=${ARMU_NET:-armu-phase2-net}
GM=${ARMU_GREENMAIL_HOST:-armu-greenmail}
mkdir -p "$OUT"

OLD="8a9 e5d"
NEW="g6p a4g v5c s75 c4e nnc"
declare -A PORTS=([8a9]=19020 [e5d]=19021 [g6p]=19037 [a4g]=19038 [s75]=19051 [v5c]=19052 [c4e]=19063 [nnc]=19064)

for t in $OLD; do
  cfg=$ROOT/cases/$t/html/config/config.inc.php
  cp -p "$cfg" "$OUT/$t-config.inc.php.before"
  python3 - "$cfg" "$GM" <<'PY'
import re, sys
path, host = sys.argv[1], sys.argv[2]
s = open(path, encoding="utf-8", errors="surrogateescape").read()
for key in ("default_host", "smtp_server"):
    pat = re.compile(r"(\$config\['" + key + r"'\]\s*=\s*')[^']*(')")
    s, n = pat.subn(lambda m: m.group(1) + host + m.group(2), s, count=1)
    if n != 1:
        sys.exit(f"ERROR: {key} not patched in {path}")
open(path, "w", encoding="utf-8", errors="surrogateescape").write(s)
print(f"patched {path}: default_host/smtp_server -> {host}")
PY
  { echo "== $t (old entrypoint: config.inc.php direct edit)"; grep -n "default_host\|default_port\|smtp_server\|smtp_port" "$cfg"; } \
    > "$OUT/$t-effective.txt"
  cat "$OUT/$t-effective.txt"
  docker restart "armu-$t" >/dev/null
done

for t in $NEW; do
  envf=$ROOT/cases/$t/env
  cp -p "$envf" "$OUT/$t-env.before"
  python3 - "$envf" "$GM" <<'PY'
import sys
path, host = sys.argv[1], sys.argv[2]
lines = open(path, encoding="utf-8").read().splitlines()
want = {"ROUNDCUBEMAIL_DEFAULT_HOST": host, "ROUNDCUBEMAIL_SMTP_SERVER": host}
out, seen = [], set()
for line in lines:
    k = line.split("=", 1)[0]
    if k in want:
        out.append(f"{k}={want[k]}"); seen.add(k)
    else:
        out.append(line)
for k, v in want.items():
    if k not in seen:
        out.append(f"{k}={v}")
open(path, "w", encoding="utf-8").write("\n".join(out) + "\n")
print("updated env:", ", ".join(f"{k}={v}" for k, v in want.items()))
PY
  img=$(docker inspect "armu-$t" --format '{{.Config.Image}}')
  port=${PORTS[$t]}
  docker rm -f "armu-$t" >/dev/null
  docker run -d --name "armu-$t" \
    --network "$NET" \
    --restart unless-stopped \
    -p "127.0.0.1:${port}:80" \
    -v "$ROOT/cases/$t/html:/var/www/html" \
    --env-file "$envf" \
    "$img" >/dev/null
done

# wait for the regenerated config to carry the GreenMail host
for t in $NEW; do
  cfg=$ROOT/cases/$t/html/config/config.docker.inc.php
  ok=0
  for i in $(seq 1 60); do
    if grep -q "default_host'\] = '$GM'" "$cfg" 2>/dev/null; then ok=1; break; fi
    sleep 1
  done
  [ "$ok" = 1 ] || { echo "ERROR: $t config.docker.inc.php did not regenerate" >&2; exit 5; }
  { echo "== $t (new entrypoint: env -> regenerated config.docker.inc.php)"
    grep -n "default_host\|default_port\|smtp_server\|smtp_port" "$cfg"
    echo "-- container env:"
    docker inspect "armu-$t" --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -E '^ROUNDCUBEMAIL_(DEFAULT_HOST|DEFAULT_PORT|SMTP_SERVER|SMTP_PORT)='
    echo "-- port: $(docker inspect "armu-$t" --format '{{json .HostConfig.PortBindings}}')"
  } > "$OUT/$t-effective.txt"
  cat "$OUT/$t-effective.txt"
done
