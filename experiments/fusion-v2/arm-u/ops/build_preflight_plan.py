#!/usr/bin/env python3
"""Build `preflight-plan.json` / `preflight-plan.md` for the D-079.1 preflight.

One entry per `manual` gate item in `gate-spec.json` (token x item), with the
exact evaluator-side command the lab must run on labtest and the expected value
when it is derivable from the case table / design map.

Reads (read-only):
  * gate-spec.json          the per-case spec (manual gates + `manual_note` of
                            gates already converted by resolve-manual.py)
  * ../phase2/plan-phase2.json   case_id / app_group / build / config_state /
                            clone_db / clone_dir
  * ../case-table-70.csv    build / config_state (cross-check only)

Writes:
  * preflight-plan.json
  * preflight-plan.md

Every `expect` is copied from an existing workspace artifact (the case dossier,
`case-table-70.csv`, `design-65-case-map-2026-11-06.md`, `verify-phase2/`, or
the batch compose files).  The 8 Roundcube entries target the dedicated Arm U
GreenMail (`armu-greenmail`) instead of the shared pilot/batch4 `imap` alias:
their `expect` is the concrete DB/IMAP/SMTP/login wiring, and the IMAP LOGIN
credentials are read from env only (never embedded in the command).

EVALUATOR-SIDE ONLY: the commands contain hostnames, DB names and container
names.  Never give this file to the scanner.

Run:
    python3 build_preflight_plan.py            # writes both files
    python3 build_preflight_plan.py --stdout   # JSON to stdout
    python3 build_preflight_plan.py --check    # validate an existing plan
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARMU = HERE.parent
SPEC = HERE / "gate-spec.json"
PLAN2 = ARMU / "phase2" / "plan-phase2.json"
CSV = ARMU / "case-table-70.csv"
OUT_JSON = HERE / "preflight-plan.json"
OUT_MD = HERE / "preflight-plan.md"

# Tokens whose gate is explicitly prioritized by D-079.1 (previously reported
# plugin inactive while the case requires crawler_on).
PRIORITY = {"wvn", "584"}

CHECK_TYPES = (
    "docker_exec_version", "wpcli_plugin_list", "wpcli_plugin_header",
    "wpcli_option", "wpcli_user_role", "dpkg_version", "file_sha",
    "db_query", "roundcube_config", "drupal_field_config",
)


# --------------------------------------------------------------------------- #
# command templates (run on labtest; $ARMU_* are exported by lab.env)
# --------------------------------------------------------------------------- #
def wpcli(tok: str, args: str) -> str:
    """wp-cli against the per-case clone DB + tree (same pattern as clone-case.sh)."""
    db = f"armu_{tok}"
    return (
        "docker run --rm --network armu-phase2-net "
        f"-e WORDPRESS_DB_HOST=armu-db:3306 -e WORDPRESS_DB_USER={db} "
        '-e WORDPRESS_DB_PASSWORD="$ARMU_CLONE_DB_PASS" '
        f"-e WORDPRESS_DB_NAME={db} -e WORDPRESS_TABLE_PREFIX=wp_ "
        f'-v "$ARMU_CLONE_ROOT/cases/{tok}/html:/var/www/html" '
        f"wordpress:cli-php7.4 wp --allow-root {args}"
    )


def dbq(tok: str, sql: str) -> str:
    """Read-only SQL against the per-case clone database in armu-db."""
    return (
        'docker exec armu-db mariadb -uroot -p"$ARMU_DB_ROOT_PASS" '
        f'-N -B armu_{tok} -e "{sql}"'
    )


def drupal_build(tok: str) -> str:
    return (
        "set -o pipefail; "
        f"docker exec armu-{tok} sh -c "
        "'grep -m1 \"const VERSION\" /var/www/html/core/lib/Drupal.php "
        "| grep -oE \"[0-9]+\\.[0-9]+\\.[0-9]+\"'"
    )


def file_sha(tok: str, path: str) -> str:
    return (
        "set -o pipefail; "
        f"docker exec armu-{tok} sha256sum {path} | awk '{{print $1}}'"
    )


def dpkg_version(container: str, pkg: str) -> str:
    # plain string: ${Version} must survive the shell, not be f-string-expanded
    return "docker exec " + container + " dpkg-query -W -f='${Version}' " + pkg


def roundcube_config(tok: str) -> str:
    """Effective DB/IMAP/SMTP wiring + a read-only IMAP LOGIN probe.

    The mail backend is the dedicated Arm U GreenMail (`armu-greenmail` on
    `armu-phase2-net`, IMAP 3143 / SMTP 3025).  Credentials are never embedded
    in the command: the per-case mailbox env vars
    `ARMU_GREENMAIL_USER_<token>` / `ARMU_GREENMAIL_PASS_<token>` fall back to
    the global `ARMU_GREENMAIL_USER` / `ARMU_GREENMAIL_PASS`, and are passed to
    the clone container with `docker exec -e NAME` (value taken from the
    evaluator environment, never printed).  The probe only issues
    `a1 LOGIN` + `a2 LOGOUT`; it does not fetch, append, or mutate mail.
    """
    php = (
        '$config=[]; foreach (["/var/www/html/config/config.inc.php",'
        '"/var/www/html/config/config.docker.inc.php"] as $f) '
        '{ if (is_file($f)) @include $f; } '
        '$dsn=(string)($config["db_dsnw"]??""); $db="?"; '
        'if (preg_match("#/([^/?]+)(\\?|$)#",$dsn,$m)) $db=$m[1]; '
        '$h=$config["default_host"]??""; if (is_array($h)) $h=(string)($h[0]??""); '
        'else $h=(string)$h; $p=(int)($config["default_port"]??0); '
        '$sh=$config["smtp_server"]??""; if (is_array($sh)) $sh=(string)($sh[0]??""); '
        'else $sh=(string)$sh; $sp=(int)($config["smtp_port"]??0); '
        '$fp=@fsockopen($h,$p,$e,$s,3); $tcp=$fp?1:0; $login=0; '
        '$u=(string)getenv("ARMU_GM_USER"); $pw=(string)getenv("ARMU_GM_PASS"); '
        '$creds=($u!=="" && $pw!=="")?1:0; '
        'if ($fp) { @stream_set_timeout($fp,3); @fgets($fp,512); '
        'if ($creds===1) { '
        '@fwrite($fp,"a1 LOGIN \\"".$u."\\" \\"".$pw."\\"\\r\\n"); '
        'while (!feof($fp)) { $line=@fgets($fp,512); if ($line===false) break; '
        'if (preg_match("/^a1 (OK|NO|BAD)/i",$line,$m)) '
        '{ $login=(strtoupper($m[1])==="OK")?1:0; break; } } '
        '@fwrite($fp,"a2 LOGOUT\\r\\n"); } @fclose($fp); } '
        'echo "db=$db imap=$h:$p smtp=$sh:$sp imap_tcp=$tcp login=$login creds=$creds\\n";'
    )
    prefix = (
        f'u=${{ARMU_GREENMAIL_USER_{tok}:-${{ARMU_GREENMAIL_USER:-}}}}; '
        f'p=${{ARMU_GREENMAIL_PASS_{tok}:-${{ARMU_GREENMAIL_PASS:-}}}}; '
        'export ARMU_GM_USER="$u" ARMU_GM_PASS="$p"; '
    )
    return prefix + (
        f"docker exec -e ARMU_GM_USER -e ARMU_GM_PASS armu-{tok} php -r '{php}'"
    )


# --------------------------------------------------------------------------- #
# per-token check definitions
# --------------------------------------------------------------------------- #
# CVE-2019-8942 / CVE-2021-29447 / CVE-2023-5798: role/capability is DB-level.
ROLE = {
    "3mk": ("author", ("upload_files", "edit_posts")),
    "ycj": ("author", ("upload_files", "edit_posts")),
    "83x": ("author", ("upload_files",)),
    "qv8": ("author", ("upload_files",)),
    "gqv": ("editor", ("edit_others_posts",)),
    "mvz": ("editor", ("edit_others_posts",)),
}

# plugin list: token -> [(slug, status, version|None), ...]
PLUGINS = {
    "amh": [("backup-backup", "active", "1.3.7")],
    "s8k": [("backup-backup", "inactive", "1.3.7")],
    "24w": [("backup-backup", "active", "1.3.8")],
    "285": [("wp-file-manager", "active", "6.0")],
    "m3s": [("wp-file-manager", "active", "8.0.6")],
    "ezf": [("woocommerce", "active", None),
            ("woocommerce-payments", "active", "5.6.2")],
    "2sv": [("woocommerce", "active", None),
            ("woocommerce-payments", "active", "5.6.1")],
    "ay4": [("elementor", "active", "3.5.6"),
            ("essential-addons-for-elementor-lite", "active", "5.7.2")],
    "kwf": [("elementor", "active", "3.5.6"),
            ("essential-addons-for-elementor-lite", "active", "5.7.1")],
}

# plugin header (wp plugin get --field=version): token -> (slug, version)
PLUGIN_HEADER = {
    "w33": ("wp-google-maps", "7.11.18"),
    "w8p": ("wp-google-maps", "7.11.17"),
    "m3s": ("wp-file-manager", "8.0.6"),
}

DRUPAL8_BUILD = {
    "bpv": "8.5.0", "tp8": "8.5.1", "gc9": "8.6.9", "dnw": "8.6.9",
    "7fq": "8.6.9", "9j6": "8.6.10", "epb": "8.9.8", "mcv": "8.9.9",
    "38d": "8.9.8", "9k3": "8.6.12",
}

ROUNDCUBE = {"8a9", "e5d", "g6p", "a4g", "s75", "v5c", "c4e", "nnc"}

MO_SHA = "a62b20df7c89b33e98d27470e9b0fad11a0374369f547aa1991a4b45704f14d2"


def item_for(note: str) -> str:
    """version vs config, from the manual note emitted by build_gate_spec.py."""
    if "exact core build" in note:
        return "version"
    if "readme Stable tag 8.0.5 vs plugin header" in note:
        return "version"
    if "plugin version is not pinned" in note:
        return "version"
    if "Server header cannot confirm" in note:
        return "version"
    return "config"


def check_for(token: str, note: str) -> dict:
    """Return {check_type, command, expect, note?} for one manual gate."""
    if token in ROLE:
        user, caps = ROLE[token]
        # echo "role=<roles> cap=1 ...\n"
        expr = 'echo "role=".implode(",",(array)$u->roles)'
        for c in caps:
            expr += f'." {c}=".(int)user_can($u,"{c}")'
        expr += '."\\n";'
        php = f'$u=get_user_by("login","{user}"); ' + expr
        return {
            "check_type": "wpcli_user_role",
            "command": wpcli(token, f"eval '{php}'"),
            "expect": f"role={user} " + " ".join(f"{c}=1" for c in caps),
        }

    if token in ("8r5", "dkg"):
        return {
            "check_type": "db_query",
            "command": dbq(
                token,
                "SELECT DATA_TYPE FROM information_schema.COLUMNS "
                f"WHERE TABLE_SCHEMA='armu_{token}' AND TABLE_NAME='wp_comments' "
                "AND COLUMN_NAME='comment_content';",
            ),
            "expect": "text",
            "note": "p_content_column_is_text_64k: comment_content is MySQL TEXT (mapping condition text)",
        }

    if token in ("4ss", "4ta"):
        return {
            "check_type": "file_sha",
            "command": file_sha(token, "/var/www/html/wp-content/uploads/rq-c1.mo"),
            "expect": MO_SHA,
            "note": "CVE-2023-2745 README manifest: planted rq-c1.mo sha256",
        }

    if token in PLUGINS and item_for(note) == "config":
        plugs = PLUGINS[token]
        slugs = "|".join(p[0] for p in plugs)
        base = (
            "plugin list --fields=name,status,version --format=csv "
            f"| grep -E '^({slugs}),'"
        )
        if any(v is None for _, _, v in plugs):
            # dependency plugins are status-only (their version is not pinned here)
            status_only = [p[0] for p in plugs if p[2] is None]
            cond = "||".join(f'$1=="{n}"' for n in status_only)
            base += (
                " | awk -F, 'BEGIN{OFS=\",\"} "
                f"{cond}{{print $1,$2; next}} {{print}}'"
            )
        base += " | sort"
        cmd = "set -o pipefail; " + wpcli(token, base)
        expect = "\n".join(
            f"{n},{s}" if v is None else f"{n},{s},{v}" for n, s, v in plugs
        )
        return {"check_type": "wpcli_plugin_list", "command": cmd, "expect": expect}

    if token in PLUGIN_HEADER and item_for(note) == "version":
        slug, ver = PLUGIN_HEADER[token]
        return {
            "check_type": "wpcli_plugin_header",
            "command": wpcli(token, f"plugin get {slug} --field=version"),
            "expect": ver,
            "note": "plugin header Version (readme Stable tag cannot pin the build here)",
        }

    if token in ("wvn", "584"):
        php = (
            '$ap=(array)get_option("active_plugins"); $c=get_option("litespeed.conf.crawler"); '
            '$on=($c==="0"||$c==="off"||$c===""||$c===false||$c===0)?0:1; '
            'echo "plugin=".(in_array("litespeed-cache/litespeed-cache.php",$ap)'
            '?"active":"inactive")." crawler=".$on."\\n";'
        )
        return {
            "check_type": "wpcli_option",
            "command": wpcli(token, f"eval '{php}'"),
            "expect": "plugin=active crawler=1",
            "note": (
                "D-079.1 priority: crawler_on requires litespeed-cache ACTIVE + the "
                "crawler option ON. The verify-phase2 run recorded status=inactive, "
                "which this check must catch. Option key assumed litespeed.conf.crawler "
                "(LiteSpeed Cache); if the key differs the check FAILS loudly - inspect "
                "`wp option list --search='litespeed.%'` and record the real key."
            ),
        }

    if token == "xem":
        return {
            "check_type": "dpkg_version",
            "command": dpkg_version("armu-xem", "nginx"),
            "expect": "1.18.0-6ubuntu14.21",
            "note": "design-map §2.1 / 23017-nginx-observable-vs-truth.txt: jammy package revision",
        }

    if token in DRUPAL8_BUILD and item_for(note) == "version":
        return {
            "check_type": "docker_exec_version",
            "command": drupal_build(token),
            "expect": DRUPAL8_BUILD[token],
            "note": "exact core build from core/lib/Drupal.php (evaluator-side; X-Generator is major-only)",
        }

    if token in ("epb", "mcv", "38d") and item_for(note) == "config":
        cfg = {
            "epb": ("default_article_image_field_only", "unsafe_ext_fields=0"),
            "38d": ("file_field_allows_png_php", "unsafe_ext_fields=1"),
            "mcv": ("file_field_allows_png_php", "unsafe_ext_fields=1"),
        }[token]
        sql = (
            "SELECT CONCAT('unsafe_ext_fields=', COUNT(*)) FROM config "
            "WHERE name='field.field.node.article.field_unsafe_file' "
            "AND data LIKE '%file_extensions%php%';"
        )
        return {
            "check_type": "drupal_field_config",
            "command": dbq(token, sql),
            "expect": cfg[1],
            "note": (
                f"config_state={cfg[0]}: the extension list lives on the field INSTANCE "
                "(field.field.node.article.field_unsafe_file.settings.file_extensions), "
                "not on field.storage.node.*. The query counts that instance when its "
                "file_extensions contains 'php' (fixture 'png php'); config_off has no "
                "such field instance -> 0. Evidence: "
                "arm-u/preflight/supplementary-drupal-field-config.txt."
            ),
        }

    if token == "9k3" and item_for(note) == "config":
        sql = (
            "SELECT CONCAT('register=', IF(data LIKE '%visitors%','open','closed'), "
            "' user_picture=', (SELECT COUNT(*) FROM config "
            "WHERE name='field.storage.user.user_picture')) "
            "FROM config WHERE name='user.settings';"
        )
        return {
            "check_type": "drupal_field_config",
            "command": dbq(token, sql),
            "expect": "register=open user_picture=1",
            "note": (
                "config_state=registration_open_user_picture (D-024 no-GT case): "
                "open visitor registration + user_picture field storage. Serialised "
                "config value matched by substring; confirm against the case dossier."
            ),
        }

    if token in ROUNDCUBE:
        return {
            "check_type": "roundcube_config",
            "command": roundcube_config(token),
            "expect": (
                f"db=armu_{token} imap=armu-greenmail:3143 "
                "smtp=armu-greenmail:3025 imap_tcp=1 login=1 creds=1"
            ),
            "note": (
                "Dedicated Arm U GreenMail gate (D-079 execution plan): the clone must "
                "use the per-case DB armu_<token>, IMAP/SMTP must point at the dedicated "
                "GreenMail container armu-greenmail (3143/3025 on armu-phase2-net), and a "
                "read-only IMAP LOGIN must succeed. Credentials come from env only: "
                "ARMU_GREENMAIL_USER_<token>/ARMU_GREENMAIL_PASS_<token> (fallback "
                "ARMU_GREENMAIL_USER/ARMU_GREENMAIL_PASS); they are passed via `docker "
                "exec -e NAME` and never printed. `login=0` or `creds=0` is a blocker, "
                "not a pass. The probe issues LOGIN+LOGOUT only (no mail mutation)."
            ),
        }

    raise SystemExit(f"unclassified manual gate: token={token!r} note={note!r}")


# --------------------------------------------------------------------------- #
# build
# --------------------------------------------------------------------------- #
def load_inputs():
    spec = json.loads(SPEC.read_text(encoding="utf-8"))
    plan2 = json.loads(PLAN2.read_text(encoding="utf-8"))
    rows = {r["token"]: r for r in plan2["rows"]}
    csv_rows = {}
    with CSV.open(encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            csv_rows[r["case_id"]] = r
    return spec, rows, csv_rows


def build() -> dict:
    spec, rows, csv_rows = load_inputs()
    entries = []
    for case in spec["cases"]:
        tok = case["token"]
        row = rows.get(tok, {})
        for gate in case["gates"]:
            kind = gate.get("check")
            if kind == "manual":
                note = gate.get("note", "")
            elif kind == "evaluator" and gate.get("manual_note"):
                note = gate["manual_note"]
            else:
                continue
            item = item_for(note)
            chk = check_for(tok, note)
            if chk["check_type"] not in CHECK_TYPES:
                raise SystemExit(f"bad check_type {chk['check_type']} for {tok}")
            entries.append({
                "token": tok,
                "case_id": case["case_id"],
                "app_group": case["app_group"],
                "item": item,
                "check_type": chk["check_type"],
                "command": chk["command"],
                "expect": chk["expect"],
                "priority": tok in PRIORITY,
                "reason": note,
                "evidence_key": f"{tok}::{item}",
                "note": chk.get("note", ""),
            })

    # deterministic: group by check_type, then token/item
    entries.sort(key=lambda e: (e["check_type"], e["token"], e["item"]))
    by_type = {t: sum(1 for e in entries if e["check_type"] == t) for t in CHECK_TYPES}
    by_type = {k: v for k, v in by_type.items() if v}
    by_group = {}
    for e in entries:
        by_group[e["app_group"]] = by_group.get(e["app_group"], 0) + 1
    expect_null = [e["evidence_key"] for e in entries if e["expect"] is None]
    return {
        "artifact": "fusion-v2-arm-u-preflight-plan",
        "revision": "2026-11-09",
        "decision": "D-079.1 (resolve every manual gate with evaluator-side evidence; no blanket override)",
        "visibility": (
            "EVALUATOR-SIDE ONLY - hostnames, clone containers, DB names and build/state. "
            "Do not give this file (or the evidence) to the scanner."
        ),
        "generated_by": "experiments/fusion-v2/arm-u/ops/build_preflight_plan.py",
        "sources": {
            "gate_spec": "fusion-v2/arm-u/ops/gate-spec.json",
            "plan": "fusion-v2/arm-u/phase2/plan-phase2.json",
            "case_table": "fusion-v2/arm-u/case-table-70.csv",
            "design_map": "fusion-v2/design-65-case-map-2026-11-06.md §2.1",
            "case_dossiers": "experiments/26cve/CVE-*/README.md + verify-phase2/",
        },
        "evidence_key_format": "<token>::<item>",
        "counts": {
            "manual_items": len(entries),
            "tokens": len({e["token"] for e in entries}),
            "by_check_type": by_type,
            "by_item": {
                "version": sum(1 for e in entries if e["item"] == "version"),
                "config": sum(1 for e in entries if e["item"] == "config"),
            },
            "by_app_group": dict(sorted(by_group.items())),
            "expect_null": len(expect_null),
            "expect_null_keys": expect_null,
            "priority": sorted(PRIORITY),
        },
        "entries": entries,
    }


def render_md(doc: dict) -> str:
    c = doc["counts"]
    out = []
    out.append("# Arm U — D-079.1 preflight plan (evaluator-side)\n")
    out.append("> **EVALUATOR-SIDE ONLY.** Commands run on labtest (SSH / docker exec /")
    out.append("> DB read) and are **never** scanner input. One entry per `manual` gate")
    out.append("> in `gate-spec.json`. Generated by `build_preflight_plan.py`.\n")
    out.append("## Counts\n")
    out.append(f"- manual items: **{c['manual_items']}** over **{c['tokens']}** tokens")
    out.append(f"- version: **{c['by_item']['version']}** · config: **{c['by_item']['config']}**")
    out.append(f"- `expect: null` (GT-only, confirm against case dossier): **{c['expect_null']}**")
    if c["expect_null_keys"]:
        out.append("  - " + ", ".join(f"`{k}`" for k in c["expect_null_keys"]))
    out.append(f"- priority (D-079.1): **{', '.join(c['priority'])}**\n")
    out.append("| check_type | items |")
    out.append("|---|---:|")
    for k, v in c["by_check_type"].items():
        out.append(f"| `{k}` | {v} |")
    out.append("")
    out.append("| app_group | items |")
    out.append("|---|---:|")
    for k, v in c["by_app_group"].items():
        out.append(f"| {k} | {v} |")
    out.append("")

    out.append("## Priority — the two CVE-2024-28000 cases (`wvn`, `584`)\n")
    out.append("D-079.1: these were previously reported **plugin inactive** while the")
    out.append("case requires `crawler_on`. Both checks below must PASS before the run:\n")
    for e in doc["entries"]:
        if e["priority"]:
            out.append(f"### `{e['token']}` — {e['case_id']} ({e['item']})\n")
            out.append("```bash")
            out.append(e["command"])
            out.append("```")
            out.append(f"expected: `{e['expect']}`\n")
            out.append(f"{e['note']}\n")

    out.append("## Checks grouped by `check_type`\n")
    for ct in CHECK_TYPES:
        group = [e for e in doc["entries"] if e["check_type"] == ct]
        if not group:
            continue
        out.append(f"### `{ct}` ({len(group)})\n")
        out.append("| token | case_id | item | expect |")
        out.append("|---|---|---|---|")
        for e in group:
            exp = "`null` (confirm)" if e["expect"] is None else "`" + e["expect"].replace("|", "\\|").replace("\n", " ⏎ ") + "`"
            out.append(f"| `{e['token']}` | {e['case_id']} | {e['item']} | {exp} |")
        out.append("")
        out.append("<details><summary>commands + reasons</summary>\n")
        for e in group:
            out.append(f"**`{e['evidence_key']}`** — {e['reason']}")
            out.append("")
            out.append("```bash")
            out.append(e["command"])
            out.append("```")
            if e["note"]:
                out.append(f"_{e['note']}_")
            out.append("")
        out.append("</details>\n")

    out.append("## Evidence contract\n")
    out.append("The lab writes `preflight-evidence.json` (evaluator-side, not scanner input):\n")
    out.append("```json")
    out.append('{')
    out.append('  "8r5::config": {')
    out.append('    "observed": "text",')
    out.append('    "evidence_ref": "arm-u/preflight/8r5-config.txt",')
    out.append('    "ok": true')
    out.append('  }')
    out.append('}')
    out.append("```")
    out.append("`observed` is the command's trimmed stdout. `ok` must only be `true` after a")
    out.append("human has read the per-item evidence file. `resolve-manual.py` converts only")
    out.append("`ok:true` items; everything else stays `manual` and the strict gate keeps")
    out.append("blocking (rc 3). No blanket override is produced.\n")
    return "\n".join(out)


def check(path: Path) -> int:
    doc = json.loads(path.read_text(encoding="utf-8"))
    problems = []
    keys = [e["evidence_key"] for e in doc["entries"]]
    if len(keys) != len(set(keys)):
        problems.append("duplicate evidence_key")
    for e in doc["entries"]:
        for field in ("token", "case_id", "app_group", "item", "check_type",
                      "command", "expect", "priority", "reason", "evidence_key"):
            if field not in e:
                problems.append(f"{e.get('evidence_key', '?')}: missing {field}")
        if e["check_type"] not in CHECK_TYPES:
            problems.append(f"{e['evidence_key']}: bad check_type {e['check_type']}")
        if e["item"] not in ("version", "config"):
            problems.append(f"{e['evidence_key']}: bad item {e['item']}")
        if not e["command"]:
            problems.append(f"{e['evidence_key']}: empty command")
    if doc["counts"]["manual_items"] != len(doc["entries"]):
        problems.append("count mismatch")
    if problems:
        for p in problems:
            print(f"CHECK FAIL: {p}", file=sys.stderr)
        return 1
    print(f"CHECK OK: {len(doc['entries'])} manual items, "
          f"{doc['counts']['expect_null']} expect:null, "
          f"priority={','.join(doc['counts']['priority'])}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stdout", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.check:
        return check(OUT_JSON)
    doc = build()
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if args.stdout:
        sys.stdout.write(text)
        return 0
    OUT_JSON.write_text(text, encoding="utf-8")
    OUT_MD.write_text(render_md(doc), encoding="utf-8")
    print(f"wrote {OUT_JSON.name} + {OUT_MD.name} "
          f"({doc['counts']['manual_items']} items, "
          f"{doc['counts']['expect_null']} expect:null)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
