#!/usr/bin/env bash
# Local smoke test for the D-079.1 preflight tooling — no VM, no Docker, no network.
#
#   bash experiments/fusion-v2/arm-u/ops/tests/smoke-evaluator.sh
#
# Covers:
#   * case-gate.sh `evaluator` check-kind: PASS / wrong value / command error /
#     empty expect; `verify` and `gate` both honour it; `gate` rc 0 with no manual;
#   * resolve-manual.py: converts exactly the ok:true items, leaves unverified and
#     conflicted items manual, is byte-idempotent, ignores unknown evidence keys;
#   * build_gate_spec.py --check accepts evaluator gates and rejects an evaluator
#     gate without a confirmed expect.
set -uo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
OPS=$(cd -- "$HERE/.." && pwd)
GATE="$OPS/case-gate.sh"
RESOLVE="$OPS/resolve-manual.py"
BUILD="$OPS/build_gate_spec.py"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/armu-eval-smoke.XXXXXX") || exit 2
BIN=$WORK/bin
mkdir -p "$BIN" "$WORK/preflight"
trap 'rm -rf "$WORK"' EXIT

export ARMU_GATE_SPEC=$WORK/spec.json
export ARMU_INGRESS_ADDR=127.0.0.1:80
export ARMU_INGRESS_PORT=18080
export ARMU_INGRESS_CONF=$OPS/../phase2/nginx-ingress-all.conf
export PATH="$BIN:$PATH"

cat > "$BIN/docker" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  inspect) echo true ;;
  *) exit 0 ;;
esac
EOF
cat > "$BIN/curl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$BIN/docker" "$BIN/curl" "$GATE" "$RESOLVE" "$BUILD"

PASS=0
FAIL=0
ok()  { printf 'PASS  %s\n' "$*"; PASS=$((PASS + 1)); }
bad() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
check_rc() { # desc expected actual
  if [ "$2" = "$3" ]; then ok "$1 (rc=$3)"; else bad "$1 (expected rc=$2 got rc=$3)"; fi
}
check_grep() { # desc pattern file
  if grep -qE -- "$2" "$3"; then ok "$1"; else bad "$1 (missing '$2')"; fi
}
run() { # outfile, env-assignments..., -- token action
  local out=$1; shift
  local envs=()
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do envs+=("$1"); shift; done
  [ "${1:-}" = "--" ] && shift
  env "${envs[@]}" bash "$GATE" "$@" >"$out" 2>&1
  echo $?
}

# --------------------------------------------------------------------------- #
# minimal one-case spec helper
# --------------------------------------------------------------------------- #
write_spec() { # file expect command
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
path, expect, command = sys.argv[1], sys.argv[2], sys.argv[3]
exp = None if expect == "__NULL__" else expect
doc = {"cases": [{
    "token": "tst", "hostname": "case-tst.lab.test", "case_id": "TST",
    "cve_id": "CVE-TST", "app_group": "wp_core", "scored": True,
    "status": "ready", "blocker": "", "clone_container": "armu-tst",
    "clone_backend_port": 19099, "clone_db": "armu_tst",
    "clone_db_user": "armu_tst", "db_host": "armu-db:3306",
    "db_network": "armu-phase2-net", "db_pass_env": "ARMU_CLONE_DB_PASS",
    "tree_root_env": "ARMU_CLONE_ROOT", "tree_subpath": "cases/tst/html",
    "wp_plugin_slug": None, "plugin_state": None, "whl_page": None,
    "neutral_title": "WordPress", "root_status": 200,
    "gates": [{"check": "evaluator", "command": command, "expect": exp,
               "evidence_ref": "armu/preflight/tst-config.txt",
               "manual_item": "tst::config", "manual_note": "test", "note": "test"}],
}]}
json.dump(doc, open(path, "w", encoding="utf-8"), indent=2)
PY
}

# --------------------------------------------------------------- evaluator PASS
write_spec "$WORK/spec.json" "value=ok" "printf 'value=ok\\n'"
out=$WORK/pass-verify.out; rc=$(run "$out" -- tst verify)
check_rc "evaluator PASS -> verify rc 0" 0 "$rc"
check_grep "evaluator PASS line" 'PASS  evaluator\[armu/preflight/tst-config.txt\] -> value=ok' "$out"

out=$WORK/pass-gate.out; rc=$(run "$out" -- tst gate)
check_rc "evaluator PASS -> gate rc 0 (no manual)" 0 "$rc"
check_grep "evaluator gate says OK" 'GATE OK' "$out"

# --------------------------------------------------------------- wrong value
write_spec "$WORK/spec.json" "value=no" "printf 'value=ok\\n'"
out=$WORK/wrong.out; rc=$(run "$out" -- tst verify)
check_rc "evaluator wrong value -> rc 1" 1 "$rc"
check_grep "evaluator wrong value is a FAIL" "observed 'value=ok' \(expected 'value=no'\)" "$out"

# ------------------------------------------------------------ command failure
write_spec "$WORK/spec.json" "value=ok" "printf 'value=ok\\n'; exit 3"
out=$WORK/err.out; rc=$(run "$out" -- tst verify)
check_rc "evaluator command error -> rc 1" 1 "$rc"
check_grep "evaluator command error is a FAIL" 'command exited 3' "$out"

# --------------------------------------------------------------- empty expect
write_spec "$WORK/spec.json" "__NULL__" "printf 'value=ok\\n'"
out=$WORK/nullexp.out; rc=$(run "$out" -- tst verify)
check_rc "evaluator null expect -> rc 1" 1 "$rc"
check_grep "evaluator null expect is a FAIL" 'empty expect' "$out"

# ------------------------------------------------------ manual still blocks gate
python3 - "$WORK/spec.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
doc["cases"][0]["gates"] = [{"check": "manual", "expect": None, "note": "unverified item"}]
json.dump(doc, open(sys.argv[1], "w", encoding="utf-8"), indent=2)
PY
out=$WORK/manual-verify.out; rc=$(run "$out" -- tst verify)
check_rc "manual -> verify rc 0 (reported, not failed)" 0 "$rc"
check_grep "manual is reported" 'MANUAL  unverified item' "$out"
out=$WORK/manual-gate.out; rc=$(run "$out" -- tst gate)
check_rc "manual -> gate rc 3" 3 "$rc"
check_grep "manual gate is blocked" 'GATE BLOCKED' "$out"

# --------------------------------------------------------------------------- #
# resolve-manual.py
# --------------------------------------------------------------------------- #
write_plan() { # file
  cat > "$1" <<'JSON'
{
  "entries": [
    {"token": "a", "case_id": "A", "app_group": "wp_core", "item": "version",
     "check_type": "docker_exec_version", "command": "echo v1", "expect": "v1",
     "priority": false, "reason": "note-version", "evidence_key": "a::version", "note": ""},
    {"token": "a", "case_id": "A", "app_group": "wp_core", "item": "config",
     "check_type": "wpcli_option", "command": "echo c1", "expect": "c1",
     "priority": false, "reason": "note-config", "evidence_key": "a::config", "note": ""},
    {"token": "b", "case_id": "B", "app_group": "roundcube", "item": "config",
     "check_type": "roundcube_config", "command": "echo c2", "expect": null,
     "priority": false, "reason": "note-gt", "evidence_key": "b::config", "note": ""}
  ]
}
JSON
}
write_resolve_spec() { # file
  cat > "$1" <<'JSON'
{
  "cases": [
    {"token": "a", "gates": [
      {"check": "manual", "expect": null, "note": "note-version"},
      {"check": "manual", "expect": null, "note": "note-config"}
    ]},
    {"token": "b", "gates": [
      {"check": "manual", "expect": null, "note": "note-gt"}
    ]}
  ]
}
JSON
}
write_plan "$WORK/plan.json"
write_resolve_spec "$WORK/spec-resolve.json"
cat > "$WORK/evidence.json" <<'JSON'
{
  "a::version": {"observed": "v1", "evidence_ref": "arm-u/preflight/a-version.txt", "ok": true},
  "a::config":  {"observed": "bad", "evidence_ref": "arm-u/preflight/a-config.txt", "ok": false},
  "b::config":  {"observed": "db=armu_b imap=imap:3143 smtp=imap:3025 imap_tcp=1",
                 "evidence_ref": "arm-u/preflight/b-config.txt", "ok": true},
  "z::config":  {"observed": "x", "evidence_ref": "arm-u/preflight/z.txt", "ok": true}
}
JSON

out=$WORK/resolve1.out
rc=$(python3 "$RESOLVE" --spec "$WORK/spec-resolve.json" --plan "$WORK/plan.json" \
      --evidence "$WORK/evidence.json" --out "$WORK/resolved1.json" >"$out" 2>&1; echo $?)
check_rc "resolve-manual rc 0" 0 "$rc"
check_grep "resolve converted 2" 'converted this run : 2' "$out"
check_grep "resolve kept 1 manual" 'kept manual        : 1' "$out"
check_grep "resolve warns unknown evidence key" 'evidence key not in plan: z::config' "$out"

python3 - "$WORK/resolved1.json" <<'PY' && ok "resolve converts exactly the verified items" || bad "resolve conversion shape"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
a, b = d["cases"][0], d["cases"][1]
assert a["gates"][0]["check"] == "evaluator", a["gates"][0]
assert a["gates"][0]["expect"] == "v1"
assert a["gates"][0]["manual_item"] == "a::version"
assert a["gates"][0]["evidence_ref"] == "arm-u/preflight/a-version.txt"
assert a["gates"][1]["check"] == "manual", a["gates"][1]
assert a["gates"][1]["expect"] is None
assert b["gates"][0]["check"] == "evaluator", b["gates"][0]
assert b["gates"][0]["expect"].startswith("db=armu_b")
assert d["preflight"]["resolved_items"] == 2
assert d["preflight"]["remaining_manual_items"] == 1
PY

# idempotent: same evidence, resolved spec as input -> byte-identical output
python3 "$RESOLVE" --spec "$WORK/resolved1.json" --plan "$WORK/plan.json" \
  --evidence "$WORK/evidence.json" --out "$WORK/resolved2.json" >"$WORK/resolve2.out" 2>&1
if cmp -s "$WORK/resolved1.json" "$WORK/resolved2.json"; then
  ok "resolve-manual is byte-idempotent"
else
  bad "resolve-manual is not byte-idempotent"
fi

# conflict: concrete expect vs different observed -> rc 2, item stays manual
cat > "$WORK/evidence-conflict.json" <<'JSON'
{
  "a::version": {"observed": "WRONG", "evidence_ref": "arm-u/preflight/a-version.txt", "ok": true},
  "a::config":  {"observed": "bad", "evidence_ref": "arm-u/preflight/a-config.txt", "ok": false},
  "b::config":  {"observed": "db=armu_b imap=imap:3143 smtp=imap:3025 imap_tcp=1",
                 "evidence_ref": "arm-u/preflight/b-config.txt", "ok": true}
}
JSON
out=$WORK/conflict.out
rc=$(python3 "$RESOLVE" --spec "$WORK/spec-resolve.json" --plan "$WORK/plan.json" \
      --evidence "$WORK/evidence-conflict.json" --out "$WORK/conflict.json" >"$out" 2>&1; echo $?)
check_rc "resolve conflict -> rc 2" 2 "$rc"
check_grep "resolve conflict is reported" 'CONFLICT  a::version' "$out"
python3 - "$WORK/conflict.json" <<'PY' && ok "conflict item stays manual" || bad "conflict item was converted"
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d["cases"][0]["gates"][0]["check"] == "manual"
PY

# --------------------------------------------------------------------------- #
# build_gate_spec.py --check accepts evaluator gates
# --------------------------------------------------------------------------- #
cp "$OPS/gate-spec.json" "$WORK/spec-eval.json"
python3 - "$WORK/spec-eval.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
for c in d["cases"]:
    for i, g in enumerate(c["gates"]):
        if g["check"] == "manual":
            c["gates"][i] = {"check": "evaluator", "command": "echo x", "expect": "x",
                             "evidence_ref": "arm-u/preflight/x.txt",
                             "manual_item": f"{c['token']}::config", "manual_note": g["note"]}
            break
    else:
        continue
    break
json.dump(d, open(p, "w", encoding="utf-8"), indent=2)
PY
out=$WORK/check-eval.out
rc=$(python3 "$BUILD" --check --spec "$WORK/spec-eval.json" >"$out" 2>&1; echo $?)
check_rc "build_gate_spec --check accepts evaluator gate" 0 "$rc"

python3 - "$WORK/spec-eval.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
for c in d["cases"]:
    for g in c["gates"]:
        if g["check"] == "evaluator":
            g["expect"] = None
            break
    else:
        continue
    break
json.dump(d, open(p, "w", encoding="utf-8"), indent=2)
PY
out=$WORK/check-bad.out
rc=$(python3 "$BUILD" --check --spec "$WORK/spec-eval.json" >"$out" 2>&1; echo $?)
check_rc "build_gate_spec --check rejects evaluator without expect" 1 "$rc"
check_grep "bad evaluator expect is reported" 'must have a confirmed expect' "$out"

# ------------------------------------------------------------------ summary
printf '\n================ RESULT ================\n'
printf 'PASS=%s FAIL=%s\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
