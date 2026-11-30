#!/usr/bin/env python3
"""Arm U / Phase-2 — derive the 70-case clone plan + the all-hostname ingress.

Inputs (read-only; sha256 pinned below and re-checked before writing):
  ../hostname-map-70.json                       opaque hostname per case
  ../case-table-70.csv                          status / blocker / source vm+container+port
  ../../design-65-case-map-2026-11-06.csv       source DB / bind dir / batch / build / config_state

Outputs (this directory):
  plan-phase2.json      machine-readable plan (evaluator-side)
  plan-phase2.csv       same rows, flat
  plan-phase2.md        human rendering
  nginx-ingress-all.conf  one `server` block per routable case + 421 default_server

Nothing here guesses a DB name, credential or fixture. Where the design map
says "chưa ghi" the plan says "chưa ghi" and keeps the case `pending`.

Usage:
  python3 build_plan_phase2.py            # write outputs
  python3 build_plan_phase2.py --check    # exit 0 iff outputs already match
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARM_U = HERE.parent
FUSION_V2 = ARM_U.parent

HOSTNAME_MAP = ARM_U / "hostname-map-70.json"
CASE_TABLE = ARM_U / "case-table-70.csv"
DESIGN_MAP = FUSION_V2 / "design-65-case-map-2026-11-06.csv"

OUT_JSON = HERE / "plan-phase2.json"
OUT_CSV = HERE / "plan-phase2.csv"
OUT_MD = HERE / "plan-phase2.md"
OUT_NGINX = HERE / "nginx-ingress-all.conf"

# Anchors of the frozen inputs this plan is derived from. A drift is a hard
# failure: the plan must never be silently rebuilt from different data.
#
# Re-pin 2026-11-07 (Phase-2 status fold-in): `case-table-70.csv` was revised
# from `verify-phase2/verify-summary.md` (62 ready / 8 pending) and its sha256
# below updated from b8f9cbf3… to 6a0a5b42…. The other two anchors are unchanged.
#
# Re-pin 2026-11-07 (CVE-2021-41773 fold-in): the 3 httpd clones were built and
# verified on labtest (`verify-41773/verify-summary.md`, marker-equivalence PASS)
# and folded into `case-table-70.csv` as ready (65 ready / 5 pending); sha256
# updated 6a0a5b42… -> 1cb34f11…. The other two anchors are unchanged.
ANCHORS = {
    "hostname-map-70.json": "0eee2d5ce696a179363929e41648dc1db1588f726dc594fb62c194e4bfc74535",
    "case-table-70.csv": "1cb34f11e9156e21b4aa8df83498c82c70547cd08655c182f350adce3a5c0324",
    "design-65-case-map-2026-11-06.csv": "f32aee29a1aa721df2dfa69208acb8f8448117249fba3da7e8028335681e48b8",
}

# --------------------------------------------------------------------------- #
# App group table (one row per CVE ID). Derived from the registry / design map:
# the product that the CVE lives in, not the deployment harness.
# --------------------------------------------------------------------------- #
APP_GROUP = {
    "CVE-2014-3704": ("drupal7", "Drupal 7 core (Drupalgeddon)"),
    "CVE-2015-3440": ("wp_core", "WordPress core 4.2 comment XSS"),
    "CVE-2017-1001000": ("wp_core", "WordPress core 4.7 REST content injection"),
    "CVE-2018-7600": ("drupal8", "Drupal 8 core (Drupalgeddon2)"),
    "CVE-2018-7602": ("drupal7", "Drupal 7 core (Drupalgeddon2 follow-up)"),
    "CVE-2019-10692": ("wp_plugin", "WP Google Maps plugin"),
    "CVE-2019-6340": ("drupal8", "Drupal 8 core REST/JSON:API"),
    "CVE-2019-6341": ("drupal8", "Drupal 8 core file upload"),
    "CVE-2019-8942": ("wp_core", "WordPress core 5.0 post/attachment"),
    "CVE-2020-12625": ("roundcube", "Roundcube core"),
    "CVE-2020-12640": ("roundcube", "Roundcube core plugins LFI"),
    "CVE-2020-12641": ("roundcube", "Roundcube core installer RCE"),
    "CVE-2020-13671": ("drupal8", "Drupal 8 core file upload"),
    "CVE-2020-25213": ("wp_plugin", "WP File Manager plugin"),
    "CVE-2021-23017": ("nginx", "nginx resolver off-by-one"),
    "CVE-2021-24917": ("wp_plugin", "WPS Hide Login plugin"),
    "CVE-2021-29447": ("wp_core", "WordPress core 5.7 XXE"),
    "CVE-2021-41773": ("httpd", "Apache httpd 2.4.49 path traversal"),
    "CVE-2021-42013": ("httpd", "Apache httpd 2.4.50 path traversal"),
    "CVE-2021-44026": ("roundcube", "Roundcube core SQLi"),
    "CVE-2022-21661": ("wp_core", "WordPress core 5.8.2 SQLi"),
    "CVE-2023-23752": ("joomla", "Joomla! 4 core ACL bypass"),
    "CVE-2023-2745": ("wp_core", "WordPress core 6.2 directory traversal"),
    "CVE-2023-28121": ("wp_plugin", "WooCommerce Payments plugin"),
    "CVE-2023-32243": ("wp_plugin", "Elementor Pro plugin"),
    "CVE-2023-3460": ("wp_plugin", "Ultimate Member plugin"),
    "CVE-2023-5631": ("roundcube", "Roundcube core SVG XSS"),
    "CVE-2023-5798": ("wp_plugin", "Assistant plugin"),
    "CVE-2023-6553": ("wp_plugin", "Backup Migration plugin"),
    "CVE-2024-10924": ("wp_plugin", "Really Simple Security plugin"),
    "CVE-2024-28000": ("wp_plugin", "LiteSpeed Cache plugin"),
    "CVE-2024-37383": ("roundcube", "Roundcube core SVG XSS"),
}

# Neutral title per app group (F1 / D-077.1 generalised). ONE fixed value per
# group: identical across every case of that group, generic, non-informative.
# `mechanism` says HOW it is applied (and what is NOT implemented yet).
NEUTRAL_TITLE = {
    "wp_core": ("WordPress", "wp option update blogname WordPress (wp-cli on the clone DB)"),
    "wp_plugin": ("WordPress", "wp option update blogname WordPress (wp-cli on the clone DB)"),
    "drupal7": ("Drupal", "TODO(drupal7): site_name via drush variable-set site_name Drupal; not implemented in clone-case.sh"),
    "drupal8": ("Drupal", "TODO(drupal8): site_name via drush config-set system.site name Drupal; not implemented in clone-case.sh"),
    "roundcube": ("Webmail", "no DB-backed site title in the stock image; scrub-only (scan-labels.sh) + TODO(roundcube)"),
    "joomla": ("Joomla", "rewrite $sitename in the clone's configuration.php to Joomla"),
    "httpd": ("It works!", "stock default page; no change (no configurable site title)"),
    "nginx": ("Welcome to nginx!", "stock default page; no change (no configurable site title)"),
}

# App groups that need a database at all. httpd/nginx are DB-less by design.
DB_GROUPS = {"wp_core", "wp_plugin", "drupal7", "drupal8", "roundcube", "joomla"}

# Docroot per app group (for docker inspect / docker cp of the source tree).
DOCROOT = {
    "wp_core": "/var/www/html",
    "wp_plugin": "/var/www/html",
    "drupal7": "/var/www/html",
    "drupal8": "/var/www/html",
    "roundcube": "/var/www/html",
    "joomla": "/var/www/html",
    "httpd": "/usr/local/apache2/htdocs",
    "nginx": "/usr/share/nginx/html",
}

# --------------------------------------------------------------------------- #
# Port plan
# --------------------------------------------------------------------------- #
CLONE_PORT_BASE = 19001
ARMU_DB_PORT = 13340
SCANNER_PORT = 18080
READY_KEEP = {"case-s7h.lab.test": 18830, "case-scm.lab.test": 18831}
RESERVED_PORTS = {
    80, 22, 53, 631,
    3025, 3026, 3143, 3144,
    8081, 8082, 8083, 8084, 8085, 8086,
    8111, 8112, 8121, 8122, 8131, 8132, 8190,
    8611, 8612, 8711, 8712, 8721, 8722, 8731, 8732,
    8830, 8831, 8841, 8842, 8843, 8844, 8846, 8847, 8848,
    8860, 8861, 8901, 8902, 8903, 8904, 8907, 8908, 8909, 8911, 8912,
    8920, 8921, 8930,
    13306, 13307, 13308, 13309, 13310, 13311, 13312, 13313, 13330,
    18830, 18831,
    ARMU_DB_PORT, SCANNER_PORT,
}

HOSTNAME_RE = re.compile(r"^case-[23456789abcdefghjkmnpqrstvwxyz]{3}\.lab\.test$")
TOKEN_RE = re.compile(r"^case-([23456789abcdefghjkmnpqrstvwxyz]{3})\.lab\.test$")
IDENT_RE = re.compile(r"^[A-Za-z0-9_]+$")

DB_SERVER_RE = re.compile(r"@\s*`([^`:]+):(\d+)`")
DB_NAME_RE = re.compile(r"^DB\s+`([^`]+)`")
DB_BIND_RE = re.compile(r"·\s*bind\s+`([^`]+)`(?:\s*,\s*`([^`]+)`)?")
NO_DB_RE = re.compile(r"^không DB")
DB_UNKNOWN_RE = re.compile(r"^DB name chưa ghi")
ALL_UNKNOWN_RE = re.compile(r"^chưa ghi")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def die(msg: str) -> "NoReturn":  # type: ignore[name-defined]
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def parse_db_volume(text: str, case_id: str) -> dict:
    """Parse the design map's `db_volume` cell without guessing.

    Shapes actually present in the design map:
      "DB `wp_3440_fixed` @ `b3-db:13309` (env DB_HOST) · bind `./wordpress/3440-fixed`"
      "DB name chưa ghi @ `b1-db:13312` (depends_on) · bind `./drupal/d7-732/html`"
      "chưa ghi (không có compose file trong workspace)"
      "không DB · không bind (image default)"
    """
    text = (text or "").strip()
    if not text:
        die(f"{case_id}: empty db_volume cell")
    if NO_DB_RE.match(text):
        return {"server": "no-db", "port": "", "name": "no-db", "bind": ""}
    if ALL_UNKNOWN_RE.match(text):
        return {"server": "chưa ghi", "port": "", "name": "chưa ghi", "bind": ""}

    server = port = "chưa ghi"
    m = DB_SERVER_RE.search(text)
    if m:
        server, port = m.group(1), m.group(2)

    if DB_UNKNOWN_RE.match(text):
        name = "chưa ghi"
    else:
        m = DB_NAME_RE.match(text)
        if not m:
            die(f"{case_id}: cannot parse db_volume {text!r}")
        name = m.group(1)

    bind = ""
    m = DB_BIND_RE.search(text)
    if m:
        bind = m.group(1)
        if m.group(2):
            bind = f"{bind},{m.group(2)}"
    elif "không bind" in text:
        bind = ""
    return {"server": server, "port": port, "name": name, "bind": bind}


def load_inputs() -> tuple[dict, dict, dict]:
    hmap = json.loads(HOSTNAME_MAP.read_text(encoding="utf-8"))
    with CASE_TABLE.open(encoding="utf-8", newline="") as fh:
        case_rows = list(csv.DictReader(fh))
    with DESIGN_MAP.open(encoding="utf-8", newline="") as fh:
        design_rows = list(csv.DictReader(fh))

    cases = {r["case_id"]: r for r in case_rows}
    design = {r["case_id"]: r for r in design_rows}
    if len(cases) != len(case_rows):
        die("duplicate case_id in case-table-70.csv")
    if len(design) != len(design_rows):
        die("duplicate case_id in design-65-case-map")
    return hmap, cases, design


def build_rows(hmap: dict, cases: dict, design: dict) -> list[dict]:
    entries = hmap["entries"]
    ids = [e["case_id"] for e in entries]
    if len(set(ids)) != len(ids):
        die("duplicate case_id in hostname-map-70.json")
    missing_tbl = sorted(set(ids) - set(cases))
    missing_dsn = sorted(set(ids) - set(design))
    if missing_tbl:
        die(f"case-table-70.csv missing: {missing_tbl}")
    if missing_dsn:
        die(f"design map missing: {missing_dsn}")
    extra_tbl = sorted(set(cases) - set(ids))
    extra_dsn = sorted(set(design) - set(ids))
    if extra_tbl or extra_dsn:
        die(f"input has cases not in hostname map: table={extra_tbl} design={extra_dsn}")

    rows: list[dict] = []
    # First pass: ready cases keep their live Phase-1 backend port.
    used_ports = set(RESERVED_PORTS)
    taken = {}
    for e in entries:
        if e["hostname"] in READY_KEEP:
            p = READY_KEEP[e["hostname"]]
            if p in taken:
                die(f"port {p} assigned twice ({taken[p]} / {e['case_id']})")
            taken[p] = e["case_id"]
            used_ports.add(p)

    next_port = CLONE_PORT_BASE
    for e in entries:
        cid = e["case_id"]
        cve = e["cve_id"]
        host = e["hostname"]
        if not HOSTNAME_RE.match(host):
            die(f"{cid}: hostname {host!r} is not case-<3-char>.lab.test")
        token = TOKEN_RE.match(host).group(1)  # type: ignore[union-attr]
        if cve not in APP_GROUP:
            die(f"{cid}: no app_group entry for {cve}")
        group, group_reason = APP_GROUP[cve]

        tbl = cases[cid]
        dsn = design[cid]
        db = parse_db_volume(dsn["db_volume"], cid)

        scored = (e["scored"] and tbl["scored"] == "yes" and dsn["scored"] == "yes")
        if not (e["scored"] or tbl["scored"] == "yes" or dsn["scored"] == "yes"):
            scored = False
        elif e["scored"] != (tbl["scored"] == "yes") or e["scored"] != (dsn["scored"] == "yes"):
            die(f"{cid}: `scored` disagrees across hostname-map / case-table / design map")

        status = tbl["status"]
        blocker = tbl["blocker"]
        if status not in {"ready", "pending"}:
            die(f"{cid}: unexpected status {status!r}")
        if status == "pending" and not blocker:
            die(f"{cid}: pending without a blocker")
        if status == "ready" and blocker:
            die(f"{cid}: ready with a blocker ({blocker!r})")

        # The 4 D-068-excluded cases get NO clone port/container/DB: they are
        # not routed by the ingress (a comment records them instead).
        excluded = (not scored) and ("D-068" in blocker)
        routable = not excluded

        if routable:
            if host in READY_KEEP:
                clone_port = READY_KEEP[host]
            else:
                while next_port in used_ports:
                    next_port += 1
                if next_port > 19999:
                    die("clone port range exhausted")
                clone_port = next_port
                used_ports.add(clone_port)
                next_port += 1
        else:
            clone_port = ""

        db_required = group in DB_GROUPS
        if db_required and routable:
            clone_db = f"armu_{token}"
            clone_db_user = f"armu_{token}"
            if not IDENT_RE.match(clone_db):
                die(f"{cid}: invalid clone db identifier {clone_db!r}")
        else:
            clone_db = ""
            clone_db_user = ""

        neutral, mechanism = NEUTRAL_TITLE[group]

        note = ""
        if host in READY_KEEP:
            live = "armu-pilot24917-vuln" if "vuln" in cid else "armu-pilot24917-fixed"
            live_db = "wp_pilot24917_v" if "vuln" in cid else "wp_pilot24917_f"
            note = (
                f"Phase-1 live clone reused as-is: container {live}, DB {live_db}, "
                f"backend 127.0.0.1:{clone_port}; clone-case.sh refuses without --reclone."
            )
        if excluded:
            note = "excluded by D-068 (config_on not reproducible); no port/container/DB, not routed by the ingress"
        if cid == "CVE-2019-6341__unresolved":
            note = "eligible to run, not scored (no GT, D-024); routed like a scored case"
        if cve == "CVE-2021-41773":
            note = (note + "; " if note else "") + (
                f"clone 41773 done (armu-{token}@{clone_port}); "
                "marker-equivalence PASS — nginx passes %2e unaltered"
            )
        if "fixture cần dựng lại" in blocker:
            note = (note + "; " if note else "") + "fixture must be rebuilt on the clone before it can become ready"

        rows.append({
            "hostname": host,
            "token": token,
            "case_id": cid,
            "cve_id": cve,
            "scored": "yes" if scored else "no",
            "app_group": group,
            "app_group_reason": group_reason,
            "source_vm": tbl["source_vm"],
            "source_container": tbl["source_container"],
            "source_port": tbl["source_port"],
            "source_db_server": db["server"],
            "source_db_port": db["port"],
            "source_db_name": db["name"],
            "source_bind": db["bind"],
            "source_docroot": DOCROOT[group],
            "db_required": "yes" if db_required else "no",
            "clone_backend_port": clone_port,
            "clone_container": f"armu-{token}" if routable else "",
            "clone_db": clone_db,
            "clone_db_user": clone_db_user,
            "clone_dir": f"cases/{token}/html" if routable else "",
            "neutral_title": neutral,
            "neutral_title_mechanism": mechanism,
            "build": dsn["build"],
            "config_state": dsn["config_state"],
            "batch": dsn["batch"] or tbl["batch"],
            "status": status,
            "blocker": blocker,
            "note": note,
        })
    return rows


def collision_report(rows: list[dict]) -> dict:
    ports = [r["clone_backend_port"] for r in rows if r["clone_backend_port"] != ""]
    src_ports = {int(r["source_port"]) for r in rows if r["source_port"].isdigit()}
    src_db_ports = {int(r["source_db_port"]) for r in rows if r["source_db_port"].isdigit()}
    dup = sorted({p for p in ports if ports.count(p) > 1})
    clash_src = sorted(set(ports) & src_ports)
    clash_db = sorted(set(ports) & src_db_ports)
    # The two Phase-1 ready ports are deliberately kept, so they are allowed to
    # appear; every other reserved port must not be reused.
    reserved_but_kept = set(READY_KEEP.values())
    clash_res = sorted(set(ports) & (RESERVED_PORTS - reserved_but_kept))
    if dup or clash_src or clash_db or clash_res:
        die(
            "clone port collision: dup=%s source=%s source_db=%s reserved=%s"
            % (dup, clash_src, clash_db, clash_res)
        )
    # A kept port may only belong to the ready case that already owns it.
    for r in rows:
        p = r["clone_backend_port"]
        if p in reserved_but_kept and READY_KEEP.get(r["hostname"]) != p:
            die(f"{r['case_id']}: port {p} is reserved for a ready Phase-1 case")
    fresh = sorted(p for p in ports if p not in reserved_but_kept)
    if fresh and fresh != list(range(CLONE_PORT_BASE, CLONE_PORT_BASE + len(fresh))):
        die(f"fresh clone ports are not contiguous from {CLONE_PORT_BASE}: {fresh[:5]}…{fresh[-3:]}")
    containers = [r["clone_container"] for r in rows if r["clone_container"]]
    if len(set(containers)) != len(containers):
        die("duplicate clone_container")
    dbs = [r["clone_db"] for r in rows if r["clone_db"]]
    if len(set(dbs)) != len(dbs):
        die("duplicate clone_db")
    return {
        "assigned": len(ports),
        "fresh": len(fresh),
        "first": min(fresh) if fresh else None,
        "last": max(fresh) if fresh else None,
        "sequential_range": f"{CLONE_PORT_BASE}–{fresh[-1]}" if fresh else "",
        "kept_ready_ports": sorted(reserved_but_kept),
        "duplicates": dup,
        "clash_with_source_ports": clash_src,
        "clash_with_source_db_ports": clash_db,
        "clash_with_reserved": clash_res,
        "checked_against": sorted(src_ports | src_db_ports | RESERVED_PORTS),
    }


def render_json(rows: list[dict], counts: dict, ports: dict) -> str:
    anchors = {str(p.relative_to(FUSION_V2.parent)): sha256_file(p) for p in (HOSTNAME_MAP, CASE_TABLE, DESIGN_MAP)}
    doc = {
        "artifact": "fusion-v2-arm-u-phase2-plan",
        "revision": "2026-11-07",
        "decision": "D-076 (per-case isolated lab) + D-077 (Phase-2 expansion)",
        "visibility": "EVALUATOR-SIDE ONLY - hostname -> case -> build/state. Do not give to the scanner.",
        "generated_by": "experiments/fusion-v2/arm-u/phase2/build_plan_phase2.py",
        "ready_clones_stopped_after_verify": True,
        "ready_clones_stopped_after_verify_note": "all 60 newly-built clones were stopped after verify to bound RAM; start with `docker start armu-<token>`",
        "anchors": anchors,
        "scheme": {
            "clone_backend_ports": {
                "base": CLONE_PORT_BASE,
                "range": ports["sequential_range"],
                "ready_cases_keep_live_port": READY_KEEP,
                "reserved": sorted(RESERVED_PORTS),
                "collision_check": {
                    "duplicates": ports["duplicates"],
                    "clash_with_source_ports": ports["clash_with_source_ports"],
                    "clash_with_source_db_ports": ports["clash_with_source_db_ports"],
                    "clash_with_reserved": ports["clash_with_reserved"],
                },
                "bind": "127.0.0.1 only (D-005/D-076.3)",
            },
            "shared_db": {
                "container": "armu-db",
                "host_port": f"127.0.0.1:{ARMU_DB_PORT}",
                "network": "armu-phase2-net",
                "per_case_database": "armu_<token>",
                "per_case_account": "armu_<token>",
                "password": "env ARMU_CLONE_DB_PASS only - never stored in this file",
            },
            "ingress": {
                "listen": "127.0.0.1:80",
                "scanner_port": SCANNER_PORT,
                "scanner_url": "http://case-<token>.lab.test:18080/",
                "default_server": "421 (F2 / D-077.2)",
                "config": "phase2/nginx-ingress-all.conf",
            },
            "clone_naming": {
                "container": "armu-<token>",
                "tree": "$ARMU_CLONE_ROOT/cases/<token>/html",
                "image": "the source container's exact image (docker inspect), not re-derived",
            },
            "neutral_title": {k: v[0] for k, v in NEUTRAL_TITLE.items()},
            "excluded_cases": "the 4 D-068 config_on cases get no port/container/DB and are NOT routed",
        },
        "counts": counts,
        "rows": rows,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


CSV_FIELDS = [
    "hostname", "token", "case_id", "cve_id", "scored", "app_group",
    "source_vm", "source_container", "source_port",
    "source_db_server", "source_db_port", "source_db_name", "source_bind",
    "db_required", "clone_backend_port", "clone_container", "clone_db",
    "clone_db_user", "clone_dir", "neutral_title", "build", "config_state",
    "batch", "status", "blocker", "note",
]


def render_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({k: r[k] for k in CSV_FIELDS})
    return buf.getvalue()


def render_md(rows: list[dict], counts: dict, ports: dict) -> str:
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(r["app_group"], []).append(r)
    blockers: dict[str, int] = {}
    for r in rows:
        if r["blocker"]:
            blockers[r["blocker"]] = blockers.get(r["blocker"], 0) + 1

    out: list[str] = []
    a = out.append
    a("# Arm U / Phase-2 — kế hoạch clone 70 ca (per-case isolated)")
    a("")
    a("> **Evaluator-side.** Hostname ↔ case ↔ build/state. **Không** đưa cho scanner.")
    a(">")
    a("> Trạng thái: **workspace-only**. Chưa SSH/Docker/lab, chưa benchmark. Căn cứ **D-076 + D-077**.")
    a("> Sinh bởi `build_plan_phase2.py` từ `../hostname-map-70.json`, `../case-table-70.csv`,")
    a("> `../../design-65-case-map-2026-11-06.csv`. Sửa tay = drift; chạy lại generator.")
    a("")
    a("## 0. Số liệu")
    a("")
    a("| Hạng mục | Giá trị |")
    a("|---|---|")
    a(f"| Tổng ca | {counts['total']} |")
    a(f"| Scored (D-068) | {counts['scored']} |")
    a(f"| Non-scored | {counts['non_scored']} (1 no-GT `6341` + 4 excluded D-068) |")
    a(f"| `ready` | {counts['ready']} |")
    a(f"| `pending` | {counts['pending']} |")
    a(f"| Có clone port (được ingress route) | {counts['routed']} |")
    a(f"| Có clone DB | {counts['with_db']} |")
    a(f"| Dải port clone | {ports['sequential_range']} (+ 2 ca ready giữ 18830/18831) |")
    a(f"| Xung đột port | 0 (dup/source/source-db/reserved đều rỗng) |")
    a("")
    a("## 1. Nhóm app + neutral title")
    a("")
    a("| app_group | Số ca | Neutral title | Cơ chế |")
    a("|---|---|---|---|")
    for g in ["wp_core", "wp_plugin", "drupal7", "drupal8", "roundcube", "joomla", "httpd", "nginx"]:
        if g not in groups:
            continue
        title, mech = NEUTRAL_TITLE[g]
        a(f"| `{g}` | {len(groups[g])} | `{title}` | {mech} |")
    a("")
    a("## 2. Blocker (giữ nguyên từ `case-table-70.csv`)")
    a("")
    a("| Blocker | Số ca |")
    a("|---|---|")
    for b, n in sorted(blockers.items(), key=lambda kv: (-kv[1], kv[0])):
        a(f"| {b} | {n} |")
    a("")
    a("## 3. Bảng 70 ca")
    a("")
    a("| hostname | case_id | scored | app_group | source (vm:container:port) | source DB | clone port | clone container | clone DB | neutral title | status | blocker |")
    a("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        src = f"{r['source_vm']}:{r['source_container']}:{r['source_port']}"
        sdb = r["source_db_name"]
        if r["source_db_server"] not in ("no-db", "chưa ghi"):
            sdb = f"{r['source_db_server']}/{sdb}"
        port = r["clone_backend_port"] or "—"
        cont = f"`{r['clone_container']}`" if r["clone_container"] else "—"
        db = f"`{r['clone_db']}`" if r["clone_db"] else "—"
        a(
            f"| `{r['hostname']}` | `{r['case_id']}` | {r['scored']} | `{r['app_group']}` | "
            f"{src} | {sdb} | {port} | {cont} | {db} | {r['neutral_title']} | "
            f"{r['status']} | {r['blocker'] or '—'} |"
        )
    a("")
    a("## 4. Ghi chú theo ca")
    a("")
    noted = [r for r in rows if r["note"]]
    if noted:
        for r in noted:
            a(f"- `{r['case_id']}` (`{r['hostname']}`): {r['note']}")
    else:
        a("- (không có)")
    a("")
    a("## 5. Ghi chú chung")
    a("")
    a("- 4 ca excluded D-068 (`12640/12641__config_on_*`) **không** có port/container/DB và")
    a("  **không** được route trong `nginx-ingress-all.conf` (chỉ comment).")
    a("- `CVE-2019-6341__unresolved` chạy được, không chấm (D-024) — vẫn được route như ca scored.")
    a("- `source_db_name = chưa ghi` ⇒ `clone-case.sh` **dừng** và yêu cầu `ARMU_SRC_DB_NAME`")
    a("  (cách tìm: `runbook.md` §a). Không suy đoán.")
    a("- 3 ca `CVE-2021-41773` đã clone sang **labtest** (`armu-83w/76a/5tm` @ `127.0.0.1:19032–19034`)")
    a("  và PASS **marker-equivalence** (nginx chuyển `%2e` nguyên vẹn, direct == ingress);")
    a("  evidence: `../verify-41773/verify-summary.md`.")
    a(f"- {counts['ready']} ca `ready`: 2 ca giữ clone Phase-1 (port 18830/18831, container `armu-pilot24917-*`),")
    a("  clone Phase-2 đã **stop** sau verify để giới hạn RAM (state nằm trên đĩa);")
    a("  3 clone 41773 đang chạy; bật lại clone đã stop bằng `docker start armu-<token>`.")
    a(f"- {counts['pending']} ca `pending`: 4 `12640/12641__config_on` (D-068),")
    a("  1 `CVE-2019-6341__unresolved` (no GT, D-024).")
    a("")
    return "\n".join(out)


def render_nginx(rows: list[dict]) -> str:
    routed = [r for r in rows if r["clone_backend_port"] != ""]
    routed.sort(key=lambda r: int(r["clone_backend_port"]))
    excluded = [r for r in rows if r["clone_backend_port"] == ""]

    out: list[str] = []
    a = out.append
    a("# Arm U / Phase-2 — hostname-routed ingress for ALL routable cases.")
    a("#")
    a("# Generalises ../nginx/ingress-hostname.conf (Phase-1, 2 cases) to every case")
    a("# in phase2/plan-phase2.json. Same transparent-proxy behaviour as the pilot:")
    a("# `proxy_redirect off`, `proxy_pass_header Server`, Host passed as `$http_host`,")
    a("# HTTP/1.1, no `sub_filter`, nothing that alters the backend's own status,")
    a("# Location or body.")
    a("#")
    a("# Blocks: 1 catch-all `default_server` (421, never proxies) + one block per")
    a(f"# routable case ({len(routed)}). Hostnames come from ../hostname-map-70.json;")
    a("# the hostname -> case -> build/state map is EVALUATOR-SIDE ONLY.")
    a("#")
    a("# The scanner reaches this listener through one shared SSH tunnel")
    a("# (`ssh -L 18080:127.0.0.1:80 labtest@...`), so the scanner-side URL is")
    a("# `http://case-<token>.lab.test:18080/`. nginx matches `server_name` on the")
    a("# host part and ignores the port.")
    a("#")
    a("# F2 / D-077.2: `default_server` is the FIRST block and returns 421, so an")
    a("# unmapped Host can never fall through to a fixture.")
    a("#")
    if excluded:
        a("# NOT routed (no clone port assigned):")
        for r in excluded:
            a(f"#   {r['hostname']}  {r['case_id']}  -> {r['blocker']}")
        a("# They are omitted deliberately: D-068 excluded cases are not rebuilt this round.")
        a("")
    else:
        a("")

    a("worker_processes 1;")
    a("error_log /var/log/nginx/error.log warn;")
    a("pid       /var/run/nginx.pid;")
    a("")
    a("events { worker_connections 1024; }")
    a("")
    a("http {")
    a("    access_log /dev/stdout;")
    a("")
    a("    # Preserve the backend's Location header verbatim.")
    a("    proxy_redirect off;")
    a("    # Pass the upstream `Server` header through (do not substitute nginx's own).")
    a("    proxy_pass_header Server;")
    a("")
    a("    # --- catch-all: Host not in the map (F2 / D-077.2) -------------------")
    a("    # `server_name _` never matches a real request; this block is selected")
    a("    # via `default_server`. No `location`, no `proxy_pass`.")
    a("    server {")
    a("        listen 127.0.0.1:80 default_server;")
    a("        server_name _;")
    a("        return 421;")
    a("    }")
    a("")
    for r in routed:
        a(f"    # --- {r['hostname']} = {r['case_id']} ({r['app_group']}) {r['status']} ---")
        a("    server {")
        a("        listen 127.0.0.1:80;")
        a(f"        server_name {r['hostname']};")
        a("")
        a("        location / {")
        a(f"            proxy_pass http://127.0.0.1:{r['clone_backend_port']};")
        a("            proxy_http_version 1.1;")
        a("            proxy_set_header Host              $http_host;")
        a("            proxy_set_header X-Real-IP         $remote_addr;")
        a("            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;")
        a("            proxy_set_header X-Forwarded-Proto $scheme;")
        a("            proxy_set_header Connection        \"\";")
        a("        }")
        a("    }")
        a("")
    if out and out[-1] == "":
        out.pop()
    a("}")
    return "\n".join(out) + "\n"


def emit(path: Path, text: str, check: bool) -> bool:
    if check:
        if not path.exists():
            print(f"MISSING {path}", file=sys.stderr)
            return False
        current = path.read_text(encoding="utf-8")
        if current != text:
            print(f"DRIFT   {path}", file=sys.stderr)
            return False
        print(f"ok      {path}")
        return True
    path.write_text(text, encoding="utf-8")
    print(f"wrote   {path}  ({len(text.encode('utf-8'))} bytes)")
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verify outputs match; write nothing")
    args = ap.parse_args(argv)

    for name, expected in ANCHORS.items():
        path = {
            "hostname-map-70.json": HOSTNAME_MAP,
            "case-table-70.csv": CASE_TABLE,
            "design-65-case-map-2026-11-06.csv": DESIGN_MAP,
        }[name]
        actual = sha256_file(path)
        if actual != expected:
            die(
                f"anchor drift: {name} sha256={actual} expected {expected}\n"
                "  re-derive the plan deliberately (new decision/note), do not patch the hash."
            )

    hmap, cases, design = load_inputs()
    rows = build_rows(hmap, cases, design)
    ports = collision_report(rows)

    counts = {
        "total": len(rows),
        "scored": sum(1 for r in rows if r["scored"] == "yes"),
        "non_scored": sum(1 for r in rows if r["scored"] == "no"),
        "ready": sum(1 for r in rows if r["status"] == "ready"),
        "pending": sum(1 for r in rows if r["status"] == "pending"),
        "routed": sum(1 for r in rows if r["clone_backend_port"] != ""),
        "with_db": sum(1 for r in rows if r["clone_db"]),
        "app_groups": {},
        "blockers": {},
    }
    for r in rows:
        counts["app_groups"][r["app_group"]] = counts["app_groups"].get(r["app_group"], 0) + 1
        if r["blocker"]:
            counts["blockers"][r["blocker"]] = counts["blockers"].get(r["blocker"], 0) + 1

    # Sanity invariants that must hold for the D-068 classification.
    if counts["total"] != 70:
        die(f"expected 70 rows, got {counts['total']}")
    if counts["scored"] != 65:
        die(f"expected 65 scored, got {counts['scored']}")
    if counts["ready"] != 65 or counts["pending"] != 5:
        die(f"expected 65 ready / 5 pending, got {counts['ready']}/{counts['pending']}")
    if counts["routed"] != 66:
        die(f"expected 66 routed (65 scored + 6341), got {counts['routed']}")

    ok = True
    ok &= emit(OUT_JSON, render_json(rows, counts, ports), args.check)
    ok &= emit(OUT_CSV, render_csv(rows), args.check)
    ok &= emit(OUT_MD, render_md(rows, counts, ports), args.check)
    ok &= emit(OUT_NGINX, render_nginx(rows), args.check)

    if args.check:
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
