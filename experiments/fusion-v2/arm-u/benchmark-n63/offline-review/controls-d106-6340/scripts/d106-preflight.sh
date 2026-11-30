#!/bin/bash
# D-106 preflight snapshot (before any clone/capture activity). Read-only.
set -uo pipefail
PV=/home/labtest/d106-lab/preflight
mkdir -p "$PV"
date -u +%Y-%m-%dT%H:%M:%SZ > "$PV/ts-utc.txt"
ss -tlnp > "$PV/ss-listeners-before.txt" 2>&1
docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' | sort > "$PV/docker-ps-before.tsv"
# scored N=63 cohort: names+images+started+restart count (armu-* only)
for c in $(docker ps -a --format '{{.Names}}' | grep '^armu-' | sort); do
  docker inspect "$c" --format '{{.Name}} image={{.Image}} started={{.State.StartedAt}} restarts={{.RestartCount}} running={{.State.Running}}'
done > "$PV/armu-cohort-before.inspect.txt"
sha256sum "$PV/armu-cohort-before.inspect.txt" > "$PV/armu-cohort-before.sha256"
echo "containers: $(wc -l < "$PV/armu-cohort-before.inspect.txt")"
grep -E 'armu-(dnw|7fq|gc9|9j6)\b' "$PV/armu-cohort-before.inspect.txt"
