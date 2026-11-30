#!/usr/bin/env bash
# Arm U / D-079.1 — batch preflight runner (EVALUATOR-SIDE, runs on labtest).
#
#   preflight-run.sh [--dry-run] [--priority] [--only TYPE[,TYPE...]]
#                    [--token TOK[,TOK...]] [--limit N]
#
# Reads `preflight-plan.json` and runs each entry's `command` (docker exec /
# DB read / wp-cli on the clone).  For every item it writes:
#   * an evidence file  $ARMU_PREFLIGHT_DIR/<token>-<item>.txt  (command + stdout + stderr + rc)
#   * a draft entry in   $ARMU_PREFLIGHT_DIR/../preflight-evidence.json
#
# SAFETY: the runner NEVER writes `ok: true` on its own.  A human must read the
# evidence file and set `ok` to true; resolve-manual.py only converts `ok:true`.
# Re-running keeps `ok:true` only when the new `observed` is byte-identical to
# the previously confirmed one; otherwise it resets to false.
#
# The commands are evaluator-side (SSH/docker exec/DB).  Their output must
# never be handed to the scanner.
#
# Environment (same as case-gate.sh; `set -a; . ~/armu-phase2/lab.env; set +a`):
#   ARMU_CLONE_ROOT, ARMU_CLONE_DB_PASS, ARMU_DB_ROOT_PASS
#   ARMU_PREFLIGHT_DIR   default: <ops>/../preflight
#   ARMU_EVIDENCE_REF_PREFIX default: arm-u/preflight
#   ARMU_PREFLIGHT_EVIDENCE default: <ops>/preflight-evidence.json
set -uo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PLAN=${ARMU_PREFLIGHT_PLAN:-$HERE/preflight-plan.json}
EVIDENCE=${ARMU_PREFLIGHT_EVIDENCE:-$HERE/preflight-evidence.json}
OUTDIR=${ARMU_PREFLIGHT_DIR:-$HERE/../preflight}
REF_PREFIX=${ARMU_EVIDENCE_REF_PREFIX:-arm-u/preflight}

DRY=0 PRIORITY=0 ONLY="" TOKENS="" LIMIT=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --priority) PRIORITY=1 ;;
    --only) ONLY=${2:-}; shift ;;
    --token) TOKENS=${2:-}; shift ;;
    --limit) LIMIT=${2:-0}; shift ;;
    -h|--help)
      sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done

[ -r "$PLAN" ] || { echo "ERROR: cannot read $PLAN" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 required" >&2; exit 2; }
if [ "$DRY" -eq 0 ]; then
  mkdir -p "$OUTDIR" || { echo "ERROR: cannot create $OUTDIR" >&2; exit 2; }
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/armu-preflight.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT
LIST="$WORK/list"

python3 - "$PLAN" "$PRIORITY" "$ONLY" "$TOKENS" "$LIMIT" > "$LIST" <<'PY'
import json, sys
path, prio, only, tokens, limit = sys.argv[1:6]
doc = json.load(open(path, encoding="utf-8"))
only = {x.strip() for x in only.split(",") if x.strip()}
tokens = {x.strip() for x in tokens.split(",") if x.strip()}
limit = int(limit or 0)
rows = []
for e in doc["entries"]:
    if prio == "1" and not e.get("priority"):
        continue
    if only and e["check_type"] not in only:
        continue
    if tokens and e["token"] not in tokens:
        continue
    rows.append(e)
if limit > 0:
    rows = rows[:limit]
for e in rows:
    print("\x1f".join([e["evidence_key"], e["check_type"], e["command"]]))
PY

TOTAL=$(wc -l < "$LIST" | tr -d ' ')
if [ "$TOTAL" -eq 0 ]; then
  echo "no entries matched the filter" >&2
  exit 2
fi

say() { printf '%s\n' "$*"; }
say "== preflight-run: $TOTAL item(s), evidence -> $OUTDIR =="

n=0 rc_items=0
while IFS=$'\x1f' read -r key ctype cmd; do
  n=$((n + 1))
  tok=${key%%::*}; item=${key##*::}
  ref="$REF_PREFIX/$tok-$item.txt"
  out="$WORK/out"; err="$WORK/err"
  : > "$out"; : > "$err"
  if [ "$DRY" -eq 1 ]; then
    say "[$n/$TOTAL] $key ($ctype) DRY-RUN"
    printf '%s\n' "$cmd"
    continue
  fi
  say "[$n/$TOTAL] $key ($ctype)"
  bash -c "$cmd" >"$out" 2>"$err" </dev/null
  rc=$?
  observed=$(sed -e 's/\r$//' -e 's/[[:space:]]*$//' "$out" \
    | awk 'NF{last=NR} {a[NR]=$0} END{for(i=1;i<=last;i++) print a[i]}')
  {
    printf 'item: %s\ncheck_type: %s\ncommand: %s\nrc: %s\n\n' "$key" "$ctype" "$cmd" "$rc"
    printf -- '--- stdout ---\n'; cat "$out"
    printf -- '\n--- stderr ---\n'; cat "$err"
    printf -- '\n--- end ---\n'
  } > "$OUTDIR/$tok-$item.txt"
  if [ "$rc" -eq 0 ]; then
    say "      rc=0 observed: $(printf '%s' "$observed" | head -n 3 | tr '\n' '|')"
  else
    rc_items=$((rc_items + 1))
    say "      rc=$rc  (see $OUTDIR/$tok-$item.txt)"
  fi
  python3 - "$EVIDENCE" "$key" "$ctype" "$observed" "$ref" "$rc" "$cmd" <<'PY'
import json, os, sys, tempfile, datetime
path, key, ctype, observed, ref, rc, cmd = sys.argv[1:8]
doc = {}
if os.path.isfile(path):
    try:
        doc = json.load(open(path, encoding="utf-8"))
    except json.JSONDecodeError:
        raise SystemExit(f"ERROR: {path} is not valid JSON")
old = doc.get(key, {})
ok = bool(old.get("ok") is True and old.get("observed") == observed and int(rc) == 0)
doc[key] = {
    "observed": observed,
    "evidence_ref": ref,
    "ok": ok,
    "check_type": ctype,
    "command": cmd,
    "rc": int(rc),
    "collected_at_utc": datetime.datetime.now(datetime.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
}
os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)),
                           prefix="preflight-evidence.", suffix=".tmp")
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
os.replace(tmp, path)
PY
done < "$LIST"

if [ "$DRY" -eq 1 ]; then
  say "== dry-run: nothing executed, no evidence written =="
  exit 0
fi

say "== done: $TOTAL item(s), $rc_items command error(s) =="
say "   evidence file: $EVIDENCE"
say "   every entry is ok:false until a human reads the evidence and confirms it."
say "   next: review $OUTDIR, set ok:true, then run: python3 resolve-manual.py"
[ "$rc_items" -eq 0 ]
