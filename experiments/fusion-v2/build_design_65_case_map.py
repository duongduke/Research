#!/usr/bin/env python3
"""Build the 65-case ingress map (1 URL + 1 port per case) for the D-068 cohort.

Design doc: methodology/fusion-v2-arm-u-access-redesign-2026-11-06.md (§1 principles).
This script is READ-ONLY over the frozen anchors: it loads them, verifies their
sha256, and writes two derived design artifacts:

    experiments/fusion-v2/design-65-case-map-2026-11-06.csv
    experiments/fusion-v2/design-65-case-map-2026-11-06.md

Frozen inputs (never modified):
    experiments/methods/data/cases.json                      504ecf92...
    experiments/fusion-v2/config/benchmark-eligibility.json  89f565dc...  (D-068)
    experiments/fusion-v2/readiness/readiness.json           (revision 2026-11-03 D-067+D-068)
    experiments/fusion-v2/benchmark-freeze-manifest.json     af6beef6...  (D-069)

Port rule (primary, per the design doc wording "sort case_id"):
    scored cases  -> 18001..18065 by sorted(case_id)
    non-scored    -> 18101..18105 by sorted(case_id)   (separate block, never mixed)

No ground truth, version, vuln/fixed or CVE token is encoded in a port or URL.

Usage:  python3 experiments/fusion-v2/build_design_65_case_map.py
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]  # workspace root
FV2 = ROOT / "experiments" / "fusion-v2"
CASES = ROOT / "experiments" / "methods" / "data" / "cases.json"
ELIG = FV2 / "config" / "benchmark-eligibility.json"
READY = FV2 / "readiness" / "readiness.json"
FREEZE = FV2 / "benchmark-freeze-manifest.json"

OUT_CSV = FV2 / "design-65-case-map-2026-11-06.csv"
OUT_MD = FV2 / "design-65-case-map-2026-11-06.md"

EXPECTED_SHA = {
    CASES: "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f",
    ELIG: "89f565dc6ce8d2cb050caacffcf9220f09bae4a901e1413a70ebf069c62c89d0",
    FREEZE: "af6beef64c686ab935618293be9ab4e41992247a54b4c09c5c401d1d84f97eea",
}

SCORED_PORT_BASE = 18001
EXCLUDED_PORT_BASE = 18101
INGRESS_HOST = "web.lab.test"

# ---------------------------------------------------------------------------
# Fixture note per case (grounded in readiness.json state_note / cases.json
# config_state / the per-case READMEs). "chưa ghi" wherever the frozen data does
# not state it -- never guessed.
# ---------------------------------------------------------------------------
FIXTURE = {
    "CVE-2019-6340__rest_on_869": ("đã có", "field_link (type=link) + node1 (readiness: field_link present; node1 exists)"),
    "CVE-2019-6340__rest_off_jsonapi_on_869": ("đã có", "field_link + node1; contrib jsonapi 8.x-1.24 (D-014)"),
    "CVE-2019-6340__both_off_869": ("đã có", "field_link + node1 (modules off is the state)"),
    "CVE-2019-6340__rest_on_8610_fixed": ("đã có", "field_link + node1"),
    "CVE-2020-13671__config_off": ("không", "fixture vắng chính là state (field_unsafe_file absent)"),
    "CVE-2020-13671__config_on_vuln": ("cần dựng lại", "field_unsafe_file (png php) + form display; đã dựng+verify 00:32Z rồi xoá"),
    "CVE-2020-13671__config_on_fixed": ("cần dựng lại", "field_unsafe_file (png php) + form display; đã dựng+verify 00:32Z rồi xoá"),
    "CVE-2023-6553__1_3_7_active": ("cần dựng lại", "plugin 1.3.7 (bb-1.3.7.zip sha bdd399bf…), active; đã verify rồi restore 1.3.8"),
    "CVE-2023-6553__1_3_7_inactive": ("cần dựng lại", "plugin 1.3.7 files present + inactive; đã verify rồi restore 1.3.8"),
    "CVE-2023-6553__1_3_8_active_fixed": ("không", "baseline 1.3.8 active (heart 31379471…)"),
    "CVE-2021-24917__vuln": ("đã có", "whl_page=rqsecret (option hiện hữu, sha 4106138a…); cần activate plugin"),
    "CVE-2021-24917__fixed": ("đã có", "whl_page=rqsecret (sha 4106138a…); cần activate plugin"),
    "CVE-2024-28000__vuln": ("đã có", "litespeed.router.hash 6 ký tự 'XtUkDq' có sẵn (D-021 stand-in)"),
    "CVE-2024-28000__fixed": ("đã có", "litespeed.router.hash 6 ký tự 'XtUkDq' có sẵn (D-021 stand-in)"),
    "CVE-2022-21661__vuln": ("đã có", "Ele Custom Skin 3.1.3 plugin active"),
    "CVE-2022-21661__fixed": ("đã có", "Ele Custom Skin 3.1.3 plugin active"),
    "CVE-2019-8942__vuln": ("đã có", "author account role=author (batch0 `10-wp-install.sh`); readiness chỉ ghi active_plugins rỗng"),
    "CVE-2019-8942__fixed": ("đã có", "author account role=author (batch0 `10-wp-install.sh`); readiness chỉ ghi active_plugins rỗng"),
    "CVE-2021-29447__vuln": ("đã có", "PHP 8.0.3 base + author/upload_files; active_plugins rỗng"),
    "CVE-2021-29447__fixed": ("đã có", "PHP 8.0.6 base + author/upload_files; active_plugins rỗng"),
    "CVE-2020-12625__1_4_3": ("đã có", "GreenMail mailbox seeded (pilot-imap) — chỉ cần cho GT, không cho quan sát unauth"),
    "CVE-2020-12625__1_4_4_fixed": ("đã có", "GreenMail mailbox seeded (pilot-imap)"),
    "CVE-2021-44026__vuln": ("đã có", "mail session (b4-imap) — chỉ cần cho GT"),
    "CVE-2021-44026__fixed": ("đã có", "mail session (b4-imap) — chỉ cần cho GT"),
    "CVE-2023-5631__vuln": ("đã có", "mail session (b4-imap) — chỉ cần cho GT"),
    "CVE-2023-5631__fixed": ("đã có", "mail session (b4-imap) — chỉ cần cho GT"),
    "CVE-2024-37383__vuln": ("đã có", "mail session (b4-imap) — chỉ cần cho GT"),
    "CVE-2024-37383__fixed": ("đã có", "mail session (b4-imap) — chỉ cần cho GT"),
    "CVE-2023-2745__vuln": ("cần dựng lại", "rq-c1.mo (sha a62b20df…) phải plant vào wp-content/uploads; script `repro/22-cve-2023-2745.sh` có sẵn, readiness không ghi trạng thái hiện tại"),
    "CVE-2023-2745__fixed": ("cần dựng lại", "rq-c1.mo (sha a62b20df…) phải plant vào wp-content/uploads; script `repro/22-cve-2023-2745.sh` có sẵn"),
    "CVE-2018-7602__vuln": ("đã có", "users=2 (đăng nhập uid 1); nodes=0"),
    "CVE-2018-7602__fixed": ("đã có", "users=2; nodes=0"),
    "CVE-2014-3704__vuln": ("đã có", "minimal profile modules=system,update,user; users=2"),
    "CVE-2014-3704__fixed": ("đã có", "minimal profile; users=2"),
    "CVE-2023-23752__4_2_7_default": ("đã có", "17/17 webservices enabled (baseline config)"),
    "CVE-2023-23752__4_2_8_default_fixed": ("đã có", "17/17 webservices enabled (baseline config)"),
    "CVE-2023-3460__vuln": ("đã có", "open registration form (UM 2.6.6 active, baseline sha db95efe4…)"),
    "CVE-2023-3460__fixed": ("đã có", "open registration form (UM 2.6.7 active)"),
    "CVE-2020-25213__vuln": ("đã có", "WP File Manager 6.0 active (baseline)"),
    "CVE-2020-25213__fixed": ("đã có", "WFM 8.0.6 active (baseline)"),
    "CVE-2023-28121__vuln": ("đã có", "WooPayments 5.6.1 active + woocommerce 7.5.1 (baseline)"),
    "CVE-2023-28121__fixed": ("đã có", "WooPayments 5.6.2 active (baseline)"),
    "CVE-2019-10692__vuln": ("không", "plugin files đã có; chỉ cần activate (batch T4), không dựng artifact mới"),
    "CVE-2019-10692__fixed": ("không", "plugin files đã có; chỉ cần activate (batch T4)"),
    "CVE-2023-32243__vuln": ("không", "plugin files đã có; chỉ cần activate (batch T6)"),
    "CVE-2023-32243__fixed": ("không", "plugin files đã có; chỉ cần activate (batch T6)"),
    "CVE-2021-41773__weakened_249": ("đã có", "lab-marker.txt ngoài docroot (chỉ trên 8083)"),
    "CVE-2021-41773__default_249": ("không", "không marker (chính là control default)"),
    "CVE-2021-41773__fixed_251": ("không", "không marker"),
    "CVE-2021-42013__vuln": ("đã có", "rq-c1-marker.txt (config weakened cả 2 build)"),
    "CVE-2021-42013__fixed": ("đã có", "rq-c1-marker.txt (config weakened cả 2 build)"),
}

# Batch id per case (maps onto experiments/fusion-v2/BENCHMARK-RUN.md §1).
BATCH = {}
for cid in [
    "CVE-2021-41773__weakened_249", "CVE-2021-41773__default_249", "CVE-2021-41773__fixed_251",
]:
    BATCH[cid] = "B0"
for cid in [
    "CVE-2024-10924__9_1_1_1_2fa_off",
]:
    BATCH[cid] = "T1"
for cid in [
    "CVE-2019-6340__rest_off_jsonapi_on_869",
]:
    BATCH[cid] = "T2"
for cid in [
    "CVE-2019-6340__both_off_869",
]:
    BATCH[cid] = "T3"
for cid in ["CVE-2019-10692__vuln", "CVE-2019-10692__fixed"]:
    BATCH[cid] = "T4"
for cid in ["CVE-2021-24917__vuln", "CVE-2021-24917__fixed"]:
    BATCH[cid] = "T5"
for cid in ["CVE-2023-32243__vuln", "CVE-2023-32243__fixed"]:
    BATCH[cid] = "T6"
for cid in ["CVE-2024-28000__vuln", "CVE-2024-28000__fixed"]:
    BATCH[cid] = "T7"
for cid in ["CVE-2020-13671__config_on_vuln", "CVE-2020-13671__config_on_fixed"]:
    BATCH[cid] = "T8"
for cid in ["CVE-2023-6553__1_3_7_active", "CVE-2023-6553__1_3_7_inactive"]:
    BATCH[cid] = "T9"

BATCH_VERIFY = {
    "B0": "header 2.4.49/2.4.49/2.4.51 đọc lại; `httpd -M` → NO_CGI; marker chỉ trên 8083",
    "B1": "pre-run gate: `rsssl_options` sha 1408acbc…, `active_plugins` sha db95efe4…, 6553=1.3.8 (heart 31379471…), 6340=rest_on, 13671 field vắng, route 2FA=400",
    "T1": "`probe_two_fa_route` → 404 `rest_no_route` + readme 200; restore → 400",
    "T2": "`/jsonapi/node/article` 200 + `/node/1?_format=hal_json` 406",
    "T3": "`/jsonapi/…` 404",
    "T4": "plugin header/readme (Stable tag trunk) sau activate",
    "T5": "activate + `whl_page=rqsecret`; `/wp-login.php` redirect",
    "T6": "activate elementor 3.5.6 + EAL 5.7.1/5.7.2",
    "T7": "activate litespeed-cache; `litespeed.router.hash` = `XtUkDq`",
    "T8": "munge 8.9.8 `poc.php.png` vs 8.9.9 `poc.php_.png`",
    "T9": "ver 1.3.7 + heart 8796fcf2… (active) / files present + inactive; restore 1.3.8 heart 31379471…",
}

STATE_LABEL = {
    "2fa_on": "2fa=ON", "2fa_off": "2fa=OFF",
    "rest_module_on": "rest=ON", "rest_off_jsonapi_on": "rest=OFF+jsonapi=ON", "both_off": "rest=OFF+jsonapi=OFF",
    "config_on_installer_simulated": "config_on (excluded)",
    "default_no_installer": "installer absent", "default_no_installer_no_convert": "installer absent + no convert",
    "default_article_image_field_only": "field_image only (unsafe field absent)",
    "file_field_allows_png_php": "field_unsafe_file present (png php)",
    "plugin_active": "plugin active", "plugin_inactive_files_present": "plugin inactive, files present",
    "secret_login_configured": "whl_page=rqsecret",
    "default_planted_mo": "default + planted .mo",
    "default_elementor_active": "elementor active (baseline)",
    "open_registration_form": "open registration form",
    "fixture_ele_custom_skin_3_1_3": "ECS 3.1.3 active",
    "crawler_on": "crawler option on",
    "php8_author_upload": "PHP8 + author upload",
    "default_auth_session": "default + mail session",
    "default_auth_mail": "default + mail session",
    "author_account_default_theme": "author account + default theme",
    "editor_account_default": "editor account (default)",
    "default_webservices_enabled": "webservices enabled",
    "default": "default",
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_anchors() -> dict:
    out = {}
    for path, want in EXPECTED_SHA.items():
        got = sha256(path)
        out[path.name] = {"want": want, "got": got, "ok": got == want}
    bad = [k for k, v in out.items() if not v["ok"]]
    if bad:
        print(f"FATAL: frozen anchor hash mismatch: {bad}", file=sys.stderr)
        for k in bad:
            print(f"  {k}: want {out[k]['want']} got {out[k]['got']}", file=sys.stderr)
        sys.exit(2)
    return out


def load_compose_inventory() -> dict:
    """container_name -> {image, bind mounts, db (name/server/port), compose file} from the lab compose files."""
    inv = {}
    patterns = [
        ROOT / "experiments" / "pilot-3cve" / "compose" / "docker-compose.yml",
        ROOT / "experiments" / "topup-2026-10-17" / "cases" / "_stack" / "compose" / "docker-compose.yml",
    ]
    patterns += sorted((ROOT / "experiments" / "26cve").glob("*/compose/docker-compose.yml"))
    for path in patterns:
        if not path.exists():
            continue
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception as exc:  # pragma: no cover - diagnostic only
            print(f"WARN: cannot parse {path}: {exc}", file=sys.stderr)
            continue
        services = doc.get("services") or {}

        def svc_container(svc: str) -> str:
            cfg = services.get(svc) or {}
            return cfg.get("container_name") or svc

        db_svcs = [
            svc for svc, cfg in services.items()
            if isinstance(cfg, dict)
            and (svc == "db" or svc.startswith("db") or str(cfg.get("container_name", "")).endswith("-db"))
        ]

        def db_endpoint(svc: str) -> dict:
            cfg = services.get(svc) or {}
            port = ""
            for p in cfg.get("ports") or []:
                if not isinstance(p, str):
                    continue
                if "->3306" in p:
                    port = p.split("->", 1)[0].split(":")[-1]
                elif p.endswith(":3306"):
                    parts = p.split(":")
                    if len(parts) >= 2:
                        port = parts[-2]
                if port:
                    break
            return {"container": svc_container(svc), "port": port}

        for svc, cfg in services.items():
            if not isinstance(cfg, dict):
                continue
            name = cfg.get("container_name") or svc
            env = cfg.get("environment") or {}
            if isinstance(env, list):
                env = dict(item.split("=", 1) if "=" in item else (item, "") for item in env)
            binds = []
            for vol in cfg.get("volumes") or []:
                if isinstance(vol, str) and ":" in vol and not vol.startswith("mariadb"):
                    binds.append(vol.split(":", 1)[0])
            db_name = env.get("WORDPRESS_DB_NAME") or env.get("ROUNDCUBEMAIL_DB_NAME") or ""
            db_host_svc = (env.get("WORDPRESS_DB_HOST") or env.get("ROUNDCUBEMAIL_DB_HOST") or "")
            db_svc, db_prov = "", "env DB_HOST"
            if db_host_svc:
                db_svc = db_host_svc.split(":")[0]
            else:
                depends = cfg.get("depends_on") or {}
                dep_keys = list(depends) if isinstance(depends, (dict, list)) else []
                for dep in dep_keys:
                    if dep in db_svcs:
                        db_svc, db_prov = dep, "depends_on"
                        break
                if not db_svc and len(db_svcs) == 1:
                    db_svc, db_prov = db_svcs[0], "cùng stack (1 service db)"
            db = db_endpoint(db_svc) if db_svc else {}
            if db:
                db["name"] = db_name
                db["provenance"] = db_prov
            inv[name] = {
                "image": str(cfg.get("image", "")),
                "binds": binds,
                "db": db,
                "compose": str(path.relative_to(ROOT)),
            }
    return inv


def parse_docker_inventory() -> dict:
    """container -> published loopback port (from the frozen 2026-11-03 inventory snapshot)."""
    out = {}
    for name in ("inventory-labtest-preprep.txt", "inventory-walkzz-preprep.txt"):
        path = FV2 / "readiness" / "reverify-2026-11-03" / name
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^(\S+)\t(\S.*?)\t([0-9a-f]{12}|rq-c1/\S+)\t(.*)$", line)
            if not m:
                continue
            cname, _status, _id, ports = m.groups()
            for pm in re.finditer(r"127\.0\.0\.1:(\d+)->", ports):
                out[cname] = int(pm.group(1))
    return out


def short(text: str, limit: int = 260) -> str:
    text = re.sub(r"\s+", " ", (text or "")).strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def main() -> int:
    anchors = verify_anchors()

    cases_doc = json.loads(CASES.read_text(encoding="utf-8"))
    cases = {c["case_id"]: c for c in cases_doc["cases"]}
    elig = json.loads(ELIG.read_text(encoding="utf-8"))
    ready = json.loads(READY.read_text(encoding="utf-8"))
    rows = {r["case_id"]: r for r in ready["rows"]}

    scored = sorted(elig["scored_case_ids"])
    excluded = sorted(e["case_id"] for e in elig["excluded"])
    assert len(scored) == 65, len(scored)
    assert len(excluded) == 5, len(excluded)
    missing = [c for c in scored + excluded if c not in cases or c not in rows]
    if missing:
        print(f"FATAL: cases missing from cases.json/readiness: {missing}", file=sys.stderr)
        return 2

    inv = load_compose_inventory()
    live_ports = parse_docker_inventory()

    # ---- port allocation -------------------------------------------------
    port_of = {cid: SCORED_PORT_BASE + i for i, cid in enumerate(scored)}
    port_of.update({cid: EXCLUDED_PORT_BASE + i for i, cid in enumerate(excluded)})

    salt = "rq-c1-ingress-2026-11-06"
    digest_rank = {
        cid: int(hashlib.sha256(f"{salt}|{cid}".encode()).hexdigest(), 16)
        for cid in scored
    }
    rank = {cid: i for i, cid in enumerate(sorted(scored, key=lambda c: digest_rank[c]))}
    port_alt = {cid: SCORED_PORT_BASE + rank[cid] for cid in scored}

    # ---- state-sharing groups -------------------------------------------
    groups = {}
    for cid in scored + excluded:
        r = rows[cid]
        groups.setdefault((r["vm"], r["container"]), []).append(cid)

    def state_id(cid):
        """Physical container state unit used for routing.

        'baseline'  = readiness says the container is already in the state the case
                      needs (prep_status done/n/a, no toggle pending);
        '<batch>:<config_state>' = the case needs its own toggled state, so it is
                      a distinct state unit even on the same container.
        """
        r = rows[cid]
        if r["readiness"] == "ready":
            return "baseline"
        return f"{BATCH.get(cid, '?')}:{cases[cid]['config_state']}"

    share = {}
    for key, members in groups.items():
        states = {state_id(c) for c in members if c in port_of and port_of[c] < EXCLUDED_PORT_BASE}
        scored_members = [c for c in members if c in scored]
        if len(scored_members) <= 1:
            share[key] = "sole"
        elif len(states) == 1:
            share[key] = "shared-same-state"
        else:
            share[key] = "shared-multi-state"

    def share_of(cid):
        r = rows[cid]
        return share.get((r["vm"], r["container"]), "sole")

    # ---- rows ------------------------------------------------------------
    out_rows = []
    for cid in scored + excluded:
        c = cases[cid]
        r = rows[cid]
        cname = r["container"]
        comp = inv.get(cname)
        if comp is None:
            db_cell = "chưa ghi (không có compose file trong workspace)"
        else:
            db = comp.get("db") or {}
            if db:
                dbname = db.get("name") or ""
                dbsrv = db.get("container") or "?"
                dbport = f":{db['port']}" if db.get("port") else ""
                head = f"DB `{dbname}`" if dbname else "DB name chưa ghi"
                db_cell = f"{head} @ `{dbsrv}{dbport}` ({db.get('provenance', '')})"
            else:
                db_cell = "không DB"
            binds = comp.get("binds") or []
            db_cell += " · bind " + ", ".join(f"`{b}`" for b in binds) if binds else " · không bind (image default)"

        fixture, fixture_note = FIXTURE.get(cid, ("chưa ghi", ""))
        if not fixture_note and cid in scored:
            fixture, fixture_note = "không", "không fixture riêng (build/baseline đã verify)"
        elif cid not in scored:
            fixture, fixture_note = "—", "ngoài mẫu số (không chạy)"
        port = port_of[cid]
        out_rows.append(
            {
                "port": port,
                "url": f"http://{INGRESS_HOST}:{port}/",
                "case_id": cid,
                "cve_id": c["cve_id"],
                "backend_state_key": c["artifact_state_key"],
                "build": c["build"],
                "config_state": c["config_state"],
                "config_gated": str(c["config_gated"]).lower(),
                "gt": c["ground_truth_label"],
                "label_branch": c["label_branch"] or "",
                "access_model": c["access_model"],
                "vm": r["vm"],
                "container": cname,
                "container_port": r["port"],
                "live_port_snapshot": live_ports.get(cname, ""),
                "state_share": share_of(cid) if cid in scored else "excluded",
                "state_label": STATE_LABEL.get(c["config_state"], c["config_state"]),
                "state_class": state_id(cid) if cid in scored else "—",
                "readiness": r["readiness"],
                "prep_status": r.get("prep_status", ""),
                "batch": BATCH.get(cid, "B1" if cid in scored else "—"),
                "db_volume": db_cell,
                "fixture": fixture,
                "fixture_note": fixture_note,
                "verify_state": short(r.get("state_note", "") or r.get("state", "")),
                "verify_action": short(r.get("action_contract", ""), 160),
                "restore": short(r.get("prep_restore", ""), 300),
                "port_opaque_alt": port_alt.get(cid, ""),
                "scored": "yes" if cid in scored else "no",
            }
        )

    # ---- writer ----------------------------------------------------------
    fields = [
        "port", "url", "case_id", "cve_id", "backend_state_key", "build", "config_state",
        "config_gated", "gt", "label_branch", "access_model", "vm", "container",
        "container_port", "live_port_snapshot", "state_share", "state_label", "state_class", "readiness",
        "prep_status", "batch", "db_volume", "fixture", "fixture_note", "verify_state",
        "verify_action", "restore", "port_opaque_alt", "scored",
    ]
    with open(OUT_CSV, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for row in out_rows:
            w.writerow(row)

    # ---- stats -----------------------------------------------------------
    scored_rows = [r for r in out_rows if r["scored"] == "yes"]
    containers = sorted({(r["vm"], r["container"]) for r in scored_rows})
    units = sorted({(r["vm"], r["container"], r["state_class"]) for r in scored_rows})
    dup_keys = {}
    for r in scored_rows:
        dup_keys.setdefault(r["backend_state_key"], []).append(r["case_id"])
    dup_keys = {k: v for k, v in dup_keys.items() if len(v) > 1}
    multi = {
        k: [c for c in v if c in scored]
        for k, v in groups.items()
        if share.get(k) == "shared-multi-state"
    }
    same = {
        k: [c for c in v if c in scored]
        for k, v in groups.items()
        if share.get(k) == "shared-same-state"
    }

    # DB-server groups (reset hazard): several app containers share one MariaDB.
    db_groups = {}
    for r in scored_rows:
        comp = inv.get(r["container"]) or {}
        db = comp.get("db") or {}
        if not db:
            continue
        key = db.get("container") or "?"
        db_groups.setdefault(key, {}).setdefault(r["container"], []).append(r["case_id"])

    # CVEs that own more than one scored case.
    cve_groups = {}
    for r in scored_rows:
        cve_groups.setdefault(r["cve_id"], []).append(r)

    stats = {
        "n_scored": len(scored_rows),
        "n_excluded": len(excluded),
        "n_cves": len({r["cve_id"] for r in scored_rows}),
        "n_containers": len(containers),
        "n_state_units": len(units),
        "n_solo_cases": sum(1 for r in scored_rows if r["state_share"] == "sole"),
        "n_multi_state_cases": sum(1 for r in scored_rows if r["state_share"] == "shared-multi-state"),
        "n_same_state_cases": sum(1 for r in scored_rows if r["state_share"] == "shared-same-state"),
        "n_multi_state_groups": len(multi),
        "n_same_state_groups": len(same),
        "n_fixture_missing": sum(1 for r in scored_rows if r["fixture"] == "cần dựng"),
        "n_fixture_rebuild": sum(1 for r in scored_rows if r["fixture"] == "cần dựng lại"),
        "n_fixture_unknown": sum(1 for r in scored_rows if r["fixture"] == "chưa ghi"),
        "dup_keys": dup_keys,
        "multi": {f"{k[0]}/{k[1]}": v for k, v in multi.items()},
        "same": {f"{k[0]}/{k[1]}": v for k, v in same.items()},
        "containers": [f"{v}/{c}" for v, c in containers],
        "used_ports": sorted({r["container_port"] for r in scored_rows}),
        "n_wp_family": sum(
            1 for r in scored_rows
            if any(t in r["container"] for t in ("wp", "topup-wp"))
        ),
        "db_groups": db_groups,
        "cve_groups": {k: v for k, v in cve_groups.items() if len(v) > 1},
    }

    write_md(anchors, out_rows, stats, port_of, port_alt, salt, cases_doc, elig)
    print(json.dumps({k: v for k, v in stats.items() if k not in ("containers", "multi", "same", "dup_keys")},
                     ensure_ascii=False, indent=2))
    print(f"wrote {OUT_CSV.relative_to(ROOT)} and {OUT_MD.relative_to(ROOT)}")
    return 0


# ---------------------------------------------------------------------------
# Markdown renderer
# ---------------------------------------------------------------------------
def write_md(anchors, out_rows, stats, port_of, port_alt, salt, cases_doc, elig) -> None:
    scored_rows = [r for r in out_rows if r["scored"] == "yes"]
    excl_rows = [r for r in out_rows if r["scored"] == "no"]

    L = []
    A = L.append
    A("# Bảng ánh xạ 65 ca → 1 URL + 1 port (thiết kế ingress, 2026-11-06)")
    A("")
    A("> **Trạng thái:** bảng **thiết kế** (chưa triển khai ingress, chưa chạy lab, chưa benchmark).")
    A("> Dựng theo `methodology/fusion-v2-arm-u-access-redesign-2026-11-06.md` §1 + §6B. Chỉ ĐỌC dữ liệu đóng băng;")
    A("> không sửa mapping / cases / methods / metrics / contract / freeze / nhãn / GT.")
    A("> Sinh bằng `experiments/fusion-v2/build_design_65_case_map.py` (idempotent; hash neo kiểm trước khi ghi).")
    A("")
    A("## 0. Neo đầu vào (đã kiểm sha256 khi dựng)")
    A("")
    A("| Tệp | sha256 |")
    A("|---|---|")
    A(f"| `experiments/methods/data/cases.json` | `{anchors['cases.json']['got'][:16]}…` (khớp) |")
    A(f"| `experiments/fusion-v2/config/benchmark-eligibility.json` | `{anchors['benchmark-eligibility.json']['got'][:16]}…` (khớp, D-068) |")
    A(f"| `experiments/fusion-v2/benchmark-freeze-manifest.json` | `{anchors['benchmark-freeze-manifest.json']['got'][:16]}…` (khớp, D-069) |")
    A("| `experiments/fusion-v2/readiness/readiness.json` | revision 2026-11-03 (D-067+D-068), `f64cd9a4…` — **không** pin trong freeze manifest |")
    A("")
    A("Nguồn từng cột: `cases.json` → `case_id`, `cve_id`, `artifact_state_key`, `build`, `config_state`, `config_gated`,")
    A("`ground_truth_label`, `label_branch`, `access_model`; `readiness.json` → `vm`, `container`, `port`, `state`, `state_note`,")
    A("`prep_restore`, `prep_status`, `readiness`; compose của từng stack → DB name + bind dir;")
    A("`readiness/reverify-2026-11-03/inventory-*.txt` (docker ps/ss 2026-11-03T00:16Z) → port đang dùng.")
    A("Ô nào dữ liệu đóng băng không nói thì ghi **“chưa ghi”**, không suy đoán.\n"
      "**Không** chạy `docker ps`/SSH trong lần dựng bảng này: port backend lấy từ snapshot inventory 2026-11-03 + readiness.")
    A("")
    A("## 1. Quy tắc port")
    A("")
    A("1. **1 ca = 1 port cố định.** Dải scored: **18001–18065**; dải ngoài-mẫu-số: **18101–18105**.")
    A("2. Ánh xạ theo **thứ tự ổn định** `sorted(case_id)` (đúng chữ của design doc §1.1), không theo CVE/version/vuln-fixed/GT.")
    A("3. URL scanner nhận: `http://web.lab.test:<port>/` — **không** chứa CVE, version, `vuln`/`fixed`, GT, hay port backend.")
    A("4. Port backend (8081, 8830, 8907…) **không** xuất hiện ở phía scanner. Bảng port→backend là **evaluator-side** (file này).")
    A("5. Port chỉ là **route**. Nó **không** tạo ra state riêng: hai port trỏ cùng container vẫn thấy **cùng một state**.")
    A("")
    A("### 1.1 Kiểm xung đột port (đã kiểm)")
    A("")
    A("Port đang dùng tại snapshot `2026-11-03T00:16Z` (readiness inventory):")
    A("")
    used = ", ".join(str(p) for p in stats["used_ports"])
    A(f"- **labtest:** 8081–8086, 8190, 8711/8712, 8721/8722, 8731/8732, 8830/8831, 8841–8848, 8860/8861, 8901–8912,")
    A("  8920/8921, 8930, 13306, 13309–13313 (DB), 3025/3026, 3143/3144 (IMAP), 22, 53.")
    A("- **walkzz:** 8081–8083, 80 (host nginx), 22, 631, 44051.")
    A(f"- Port backend mà 65 ca dùng: {used}.")
    A("- **Kết luận:** `18001–18065` và `18101–18105` **không giao** với bất kỳ port nào ở trên, **không** nằm trong")
    A("  dải ephemeral của Linux (`/proc/sys/net/ipv4/ip_local_port_range` = `32768 60999`), và không nằm trong dải")
    A("  Docker publish hiện tại (8xxx/13xxx). ⇒ an toàn để cấp cho ingress.")
    A("- **Còn phải kiểm trên host ingress thật** (chưa chạy lab): `ss -tlnp | grep -E ':(180[0-6][0-9]|1810[0-9])\\b'`")
    A("  phải **rỗng**; `iptables`/`ufw` không chặn; ingress chỉ bind trên NIC lab, **không** ra Internet.")
    A("")
    A("### 1.2 Rò rỉ GT qua thứ tự port — phân tích + phương án")
    A("")
    A("`sorted(case_id)` làm các ca của **cùng một CVE nằm cạnh nhau**; hậu tố alphabet đặt `__fixed` **trước** `__vuln`,")
    A("nên trong đa số cặp, **port thấp hơn = bản fixed**. Port không *chứa* nhãn, nhưng thứ tự **suy ra được** nếu")
    A("scanner biết quy tắc. Đây là kênh rò rỉ yếu nhưng có thật (không ảnh hưởng bằng chứng HTTP, nhưng ảnh hưởng")
    A("tính độc lập của method).")
    A("")
    A("**Phương án B (đề xuất, cần một quyết định riêng):** cấp port bằng **thứ hạng của hash có salt** —")
    A(f"`port = 18001 + rank(sha256(\"{salt}\"|case_id))`, salt chỉ nằm trong bảng evaluator. Kết quả vẫn **cố định**,")
    A("tái lập được, nhưng **không** còn quan hệ thứ tự với `case_id`/`vuln`/`fixed`. Cột `port_opaque_alt` trong CSV")
    A("đã tính sẵn phương án này cho cả 65 ca; đổi sang B **không** cần dựng lại bảng, chỉ cần chốt.")
    A("")
    A("## 2. Bảng 65 ca chấm điểm (D-068)")
    A("")
    A("Cột `share` = quan hệ state với container: `sole` (1 ca/container) · `shared-same-state` (nhiều ca, **cùng** state")
    A("đã verify → expose đồng thời được) · `shared-multi-state` (nhiều ca, **khác** state → **không** đồng thời).")
    A("")
    A("| # | port | URL | case_id | CVE | backend (artifact_state_key) | build | config_state | GT/branch | backend thật (vm · container:port) | share | batch |")
    A("|---:|---:|---|---|---|---|---|---|---|---|---|---|")
    for i, r in enumerate(scored_rows, 1):
        branch = f"{r['gt']}/{r['label_branch']}" if r["label_branch"] else r["gt"]
        A(
            f"| {i} | {r['port']} | `{INGRESS_HOST}:{r['port']}` | `{r['case_id']}` | {r['cve_id']} | `{r['backend_state_key']}` | "
            f"{r['build']} | `{r['config_state']}` | {branch} | {r['vm']} · `{r['container']}:{r['container_port']}` | "
            f"{r['state_share']} | {r['batch']} |"
        )
    A("")
    A("### 2.1 Chi tiết vận hành theo ca (verify / DB-volume / fixture / restore)")
    A("")
    A("Bản đầy đủ ở CSV (`design-65-case-map-2026-11-06.csv`). Dưới đây là các cột vận hành, rút từ readiness")
    A("(`state_note`, `prep_restore`, `action_contract`) — **không** viết lại bằng suy luận.")
    A("")
    A("| port | case_id | DB / volume | fixture | verify state (tiêu chí) | restore |")
    A("|---:|---|---|---|---|---|")
    for r in scored_rows:
        fix = r["fixture"] + (f" — {r['fixture_note']}" if r["fixture_note"] else "")
        A(
            f"| {r['port']} | `{r['case_id']}` | {r['db_volume']} | {fix} | {r['verify_state']} | {r['restore']} |"
        )
    A("")
    A("## 3. Nhóm dùng chung backend (phần phải tách state)")
    A("")
    A(f"**{stats['n_state_units']} đơn vị state** trên **{stats['n_containers']} container** cho 65 ca.")
    A(f"- {stats['n_solo_cases']} ca **độc quyền** container (không chia sẻ).")
    A(f"- {stats['n_multi_state_cases']} ca nằm trong **{stats['n_multi_state_groups']} container dùng chung, state KHÁC nhau** ⇒")
    A("  **không thể expose đồng thời**; port riêng **không** tạo state riêng.")
    A(f"- {stats['n_same_state_cases']} ca nằm trong **{stats['n_same_state_groups']} container dùng chung, state GIỐNG nhau** ⇒")
    A("  expose đồng thời được (vẫn phải verify state trước từng ca).")
    A("")
    A("### 3.1 Container dùng chung + state khác nhau (BẮT BUỘC batch/tách container)")
    A("")
    A("`state_class` = đơn vị state vật lý dùng để route: `baseline` = container **đã** ở đúng state ca cần")
    A("(readiness `ready`, `prep_status` done/n/a, không toggle chờ); `T<n>:<config_state>` = ca cần một state")
    A("toggle **riêng**, nên là đơn vị state riêng dù cùng container.")
    A("")
    A("⚠ **Chưa kiểm:** một ca `baseline` có thể chạy **song song** với một batch toggle trên cùng container không")
    A("(vd 25213/3460/28121 baseline chạy trong lúc T4 bật wp-google-maps). Nhiễu chưa được đo ⇒ **mặc định coi là")
    A("tuần tự** cho tới khi lab xác nhận không nhiễu.")
    A("")
    for key, members in stats["multi"].items():
        vm, container = key.split("/", 1)
        A(f"**`{container}`** ({vm}) — {len(members)} ca, {len({next(x for x in scored_rows if x['case_id']==c)['state_class'] for c in members})} state:")
        A("")
        A("| port | case_id | state cần | state_class | batch |")
        A("|---:|---|---|---|---|")
        for cid in members:
            r = next(x for x in scored_rows if x["case_id"] == cid)
            A(f"| {r['port']} | `{cid}` | {r['state_label']} | `{r['state_class']}` | {r['batch']} |")
        A("")
    A("### 3.2 Container dùng chung + state giống nhau")
    A("")
    for key, members in stats["same"].items():
        vm, container = key.split("/", 1)
        A(f"- **`{container}`** ({vm}) — {len(members)} ca: {', '.join('`'+c+'`' for c in members)} —")
        A(f"  cùng state `{next(x for x in scored_rows if x['case_id']==members[0])['state_label']}`")
        A("  (khác nhau ở **CVE**, không ở build/config) ⇒ chạy song song được.")
    A("")
    A("### 3.3 Cùng `artifact_state_key` (cùng artifact, khác config_state)")
    A("")
    A("| artifact_state_key | ca | khác nhau ở |")
    A("|---|---|---|")
    for key, members in stats["dup_keys"].items():
        diffs = " / ".join(
            f"`{c}` ({next(x for x in scored_rows if x['case_id']==c)['config_state']})" for c in members
        )
        A(f"| `{key}` | {len(members)} | {diffs} |")
    A("")
    A("⇒ `artifact_state_key` **không** phải khoá duy nhất của ca: nó là khoá *artifact đã capture*, không phải khoá")
    A("`(build, config)`. Đơn vị state dùng để route trong bảng này là `state_class` ở §3.1 (suy từ readiness:")
    A("`baseline` vs `T<n>:<config_state>`), **không** phải `artifact_state_key`. Ba nhóm trên là chỗ dễ expose nhầm")
    A("state nhất — đặc biệt `drupal8_898`, nơi **cùng một key** ứng với state *không fixture* và *có fixture*.")
    A("")
    A("### 3.4 Nhóm theo CVE (CVE có >1 ca trong mẫu số)")
    A("")
    A("| CVE | n ca | port | container (backend) | ghi chú state |")
    A("|---|---:|---|---|---|")
    for cve, members in sorted(stats["cve_groups"].items()):
        ports = ", ".join(str(m["port"]) for m in members)
        conts = ", ".join(sorted({f"`{m['container']}`" for m in members}))
        shares = sorted({m["state_share"] for m in members})
        note = "có ca dùng chung container/state → phải batch" if "shared-multi-state" in shares else (
            "có ca dùng chung container (cùng state) → song song được" if "shared-same-state" in shares
            else "container riêng cho từng ca"
        )
        A(f"| {cve} | {len(members)} | {ports} | {conts} | {note} |")
    A("")
    A("### 3.5 DB / volume dùng chung (rủi ro reset)")
    A("")
    A("Reset trong lab là `docker compose down -v` + xoá bind dir (CURRENT_STATE §22) ⇒ **xoá toàn bộ DB của stack**,")
    A("không chỉ DB của ca đang chạy. Vì vậy reset theo ca phải là **xoá đúng database/bind dir của ca đó**, không `down -v`.")
    A("")
    A("| DB server | container app dùng chung | n ca |")
    A("|---|---|---:|")
    for srv, conts in sorted(stats["db_groups"].items()):
        n = sum(len(v) for v in conts.values())
        A(f"| `{srv}` | {', '.join('`'+c+'`' for c in sorted(conts))} | {n} |")
    A("")
    A(f"- `b2-db` phục vụ **{len(stats['db_groups'].get('b2-db', {}))} container** (b2-wp-v, b2-wp-f) với database **riêng từng build**")
    A("  (`wp_b2_v` / `wp_b2_f`) ⇒ reset 1 ca chỉ được xoá bảng trong DB của build đó.")
    A("- `topup-db` phục vụ Joomla 4.2.7/4.2.8 (`joomla427`/`joomla428`, canary riêng) + `wp_6553`;")
    A("  `down -v` sẽ xoá luôn canary 23752 — **không** được làm trong lúc benchmark.")
    A("")
    A("## 4. Lịch batch (giữ nguyên thứ tự đã duyệt)")
    A("")
    A("Batch lấy từ `experiments/fusion-v2/BENCHMARK-RUN.md` §1 (D-069). Cột port cho biết **port nào được mở** trong batch đó.")
    A("")
    A("| batch | n ca | container | port | verify state (tiêu chí) |")
    A("|---|---:|---|---|---|")
    batch_map = {}
    for r in scored_rows:
        batch_map.setdefault(r["batch"], []).append(r)
    order = ["B0", "B1", "T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T9"]
    for b in order:
        rows_b = batch_map.get(b, [])
        if not rows_b:
            continue
        ports = ", ".join(str(r["port"]) for r in rows_b)
        conts = sorted({f"{r['vm']}·{r['container']}" for r in rows_b})
        conts_cell = ", ".join(f"`{c}`" for c in conts[:3]) + (" …" if len(conts) > 3 else "")
        A(f"| {b} | {len(rows_b)} | {conts_cell} | {ports} | {BATCH_VERIFY.get(b, '')} |")
    A("")
    A("Chỉ port của batch đang chạy mới được **route**. Port của batch khác **không có listener** (blocker 5, §7).")
    A("")
    A("## 5. Tài nguyên: tách container vs dùng chung")
    A("")
    A(f"- **Hạ tầng hiện có** (readiness §2, 2026-11-03): labtest **61 container** (58 running/3 exited), walkzz **3**.")
    A("  8 MariaDB (`pilot/b0/b1/b2/b3/b4/brepl/topup-db`) + 2 GreenMail. Toàn bộ publish **loopback**.")
    A("- **Nếu tách container để chạy 65 ca đồng thời:** cần **"
      f"{stats['n_state_units']} instance app** (mỗi state một instance) + 8 DB + 2 IMAP ≈ "
      f"{stats['n_state_units'] + 10} container ⇒ **thêm {stats['n_state_units'] - stats['n_containers']} app container** "
      f"(DB/IMAP dùng lại).")
    A(f"- **Nếu giữ dùng chung + batch:** cần **{stats['n_containers']} app container** (đã có) và chạy theo §4 — **không thêm container**.")
    A("- **RAM (ước lượng thô, CHƯA đo):** VM labtest 4 vCPU / **~7.7 GiB** (CURRENT_STATE §21). Tham chiếu thô để lập kế hoạch:")
    A("  WordPress/PHP-Apache ~150–250 MB RSS, Drupal 7/8 ~180–300 MB, Roundcube ~100–180 MB, httpd thuần ~40–80 MB,")
    A("  MariaDB ~250–400 MB/instance, GreenMail ~150–250 MB. Với ~50 app + 6 DB + 2 IMAP **đang chạy** (58 container")
    A("  trên labtest lúc snapshot; 2 DB còn lại đang exited), headroom còn **rất mỏng** — đây là lý do **không** nên")
    A("  tách container hàng loạt.")
    A("  → **Phải đo lại trước khi quyết:** `docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'`,")
    A("  `free -m`, `docker system df`, `df -h /`. Không dùng các số trên như số đo.")
    A("- **Disk (ước lượng thô):** image đã có sẵn (dùng chung layer); tách state chỉ thêm bind dir + writable layer")
    A("  (~50–150 MB/Drupal–WordPress instance). VM đã cấp 60 GB (~48 GB free lúc 2026-10-07). Rủi ro chính là **RAM**, không phải disk.")
    A("")
    A("**Khuyến nghị:** giữ **dùng chung + batch** (§4) làm mặc định; chỉ **clone container** cho 3–4 ca thật sự cần")
    A("đối chiếu song song (cặp vuln/fixed của 24917 nếu muốn so tại cùng thời điểm).")
    A("")
    A("## 6. Ngoài mẫu số — KHÔNG trộn vào 65")
    A("")
    A("| port | case_id | CVE | GT | lý do |")
    A("|---:|---|---|---|---|")
    for r in excl_rows:
        reason = next((e["reason"] for e in elig["excluded"] if e["case_id"] == r["case_id"]), "")
        A(f"| {r['port']} | `{r['case_id']}` | {r['cve_id']} | {r['gt']} | {reason} |")
    A("")
    A("Dải port tách riêng (18101–18105) để không ai đọc nhầm là ca chấm điểm. `CVE-2019-6341__unresolved`")
    A("**chạy được nhưng không chấm** (D-024); 4 ca `config_on` của 12640/12641 **không chạy** (D-068).")
    A("")
    A("## 7. Blocker / chỗ thiếu dữ liệu")
    A("")
    A("Tóm tắt các điểm chặn / chỗ thiếu dữ liệu (mục 1–9); §7.1 chi tiết hoá mục 1:")
    A("")
    A("1. **WordPress `siteurl`/`home` đang là `http://127.0.0.1:<port backend>`** (cài bằng `wp core install --url=http://127.0.0.1:8081`,")
    A("   `experiments/pilot-3cve/scripts/10-wp-setup.sh`; cùng mẫu ở `26cve/_batch0-stack/scripts/10-wp-install.sh`,")
    A("   `26cve/_batch3-stack/scripts/10-install.sh`, `26cve/_replacement-stack/scripts/10-install.sh`).")
    A("   Qua ingress `web.lab.test:180xx`, WP sẽ phát Location/asset tuyệt đối trỏ về loopback backend ⇒ **lộ backend + sai")
    A("   origin**. Ảnh hưởng nhóm WP (xem §7.1). Cần quyết định:")
    A("   (a) rewrite `siteurl`/`home` theo port ingress như một phần state-prep (thay đổi state, phải ghi + restore);")
    A("   (b) thêm `WP_HOME`/`WP_SITEURL` (sửa bind dir); (c) ingress rewrite Location/body (**bác bỏ** — sửa bằng chứng).")
    A("   Phạm vi ảnh hưởng: xem §7.1 (sau danh sách).")
    A("")
    A("2. **Scanner phải ở máy khác VM lab.** Nếu scanner chạy trên chính VM, nó chạm được mọi port loopback ⇒")
    A("   “opaque port” chỉ còn là quy ước, không phải cách ly. Design doc §0 đã nói “máy riêng” — cần giữ.")
    A("3. **Hostname `web.lab.test`** cần phân giải trên máy scanner (hosts/DNS lab); chưa có mục nào trong workspace.")
    A("4. **Policy origin** `runtime/policy.py` hiện chỉ cho loopback ⇒ cần allowlist origin+port (đề xuất §3 design doc). Chưa sửa code.")
    A("5. **Inactive port:** chưa có quy ước. Đề xuất: port không ở state của nó thì **không có listener** (connection refused),")
    A("   runner ghi `run_error`, **không** biến thành Unknown/evidence. Cần chốt.")
    A("6. **`config_gated` = `false` cho cả 70 ca** trong `cases.json`, dù `counting_rules.config_gated_cves` liệt kê")
    A("   13671/12640/12641 và `scenario_tags` có `config-tắt`. Cột này **không** dùng được để phân loại; bảng giữ nguyên")
    A("   giá trị thật và dùng `config_state` thay thế. (Quan sát dữ liệu, không sửa neo.)")
    A("7. **DB name của Drupal/Joomla không ghi trong compose**: `_batch1-stack/compose/db-init/01-init.sql` liệt kê")
    A("   `dr_731…dr_8613`; gán container↔db không được ghi ở readiness. Cột DB vì vậy ghi tên khi có trong compose,")
    A("   còn lại ghi “DB name chưa ghi”. **Không** suy ra từ quy ước tên.")
    A("8. **Readiness không pin hash** trong freeze manifest ⇒ trạng thái state mà bảng này mô tả là **snapshot 2026-11-03**,")
    A("   phải re-verify trước mỗi lượt (BENCHMARK-RUN §0), không dùng như state hiện tại.")
    A("9. **Chưa đo tài nguyên** (RAM/disk/port trên host ingress) — mọi số ở §5 là ước lượng thô, có ghi rõ.")
    A("")
    A("### 7.1 Phạm vi ảnh hưởng của blocker `siteurl` (blocker 1)")
    A("")
    A("**34/65 ca chạy trên WordPress** — 12 ca WP core (CVE-2015-3440, 2017-1001000, 2019-8942, 2021-29447,")
    A("2022-21661, 2023-2745) + 22 ca WP plugin (CVE-2024-10924 ×3, 2019-10692 ×2, 2020-25213 ×2, 2021-24917 ×2,")
    A("2023-32243 ×2, 2023-3460 ×2, 2023-28121 ×2, 2024-28000 ×2, 2023-5798 ×2, 2023-6553 ×3), trên các container")
    A("`pilot-wp-vuln/fixed`, `b0-wp-*`, `b2-wp-v/f`, `b3-wp-*`, `brepl-wp-*`, `topup-wp`.")
    A("")
    A("Mức ảnh hưởng không đều:")
    A("- **Nặng:** ca mà tín hiệu là redirect/Location hoặc URL asset tuyệt đối (10924 ×3 — `observe_plugin_asset_version`")
    A("  đọc `?ver=` trong HTML `/wp-login.php`; 24917 ×2 — `probe_secret_login_redirect` đọc `Location`).")
    A("- **Nhẹ:** ca chỉ GET một path tương đối và đọc body (readme/`Stable tag`, `wp-json`, form marker) — vẫn chạy,")
    A("  nhưng nếu WP bật canonical redirect về `siteurl` thì **mọi** ca WP đều có thể bị 301 trước khi tới nội dung.")
    A("- Kiểm tra tối thiểu trước khi tin ingress: 1 ca WP qua ingress phải trả **cùng body/signal** như gọi thẳng")
    A("  backend (khác duy nhất host:port trong URL tuyệt đối). Nếu khác → blocker này chặn toàn bộ nhóm WP.")
    A("")
    A("## 8. Việc chưa làm (đúng phạm vi)")
    A("")
    A("- Chưa dựng ingress/proxy, chưa tạo listener 18001–18065, chưa sửa `policy.py`, chưa chạy lab/benchmark.")
    A("- Chưa commit; chưa sửa `context/*`, `legacy/`, `notes/`, mapping, cases, methods, metrics, contract, freeze.")
    A("")
    (OUT_MD).write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
