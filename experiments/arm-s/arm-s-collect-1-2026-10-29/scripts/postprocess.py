#!/usr/bin/env python3
"""Post-process the Arm S collection run into spec-compatible records/derived/manifest.

Inputs : records/  records-walkzz/  scripts/rows.json  scripts/rows-supp.json
Outputs: meta.json inside every record dir, derived/<fact_id>.json, manifest.json,
         MANIFEST.md, RECORDS.md

Status rules follow the frozen spec D-055 §2.1: `value` / `negative` / `unavailable` /
`ambiguous` / `state_mismatch`. Status is never derived from the case label, PoC verdict,
marker or case name; it is derived from the read and its documented gate.
"""
import hashlib
import json
import os
import re
import glob

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS = os.path.abspath(os.path.join(RUN, "../../.."))

MAPPING_SHA = "02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3"
CASES_SHA = "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f"
SPEC_SHA = "de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540"


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def read(p):
    with open(p, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def split_key(dirname):
    m = re.match(r"(.*)__(\d{8}T\d{6}Z)$", dirname)
    return (m.group(1), m.group(2)) if m else (dirname, None)


# ---------------------------------------------------------------- rows metadata
rows_meta = {}
for f in ("rows.json", "rows-supp.json"):
    p = os.path.join(RUN, "scripts", f)
    if os.path.exists(p):
        for r in json.load(open(p)):
            rows_meta[r["key"]] = r

# ST / local keys (not in rows.json)
ST_KEYS = {}
for k in ("ST_before__ss__standalone", "ST_after_start__ss__standalone",
          "ST_after_stop__ss__standalone", "ST_after_stop__states__standalone"):
    ST_KEYS[k] = dict(channel="deployment-definition", phase="standalone",
                      supports="run-level loopback/state snapshot", kind="host_state")
for c in ("rq-c1-apache49-lab", "rq-c1-apache49", "rq-c1-apache51",
          "b1-httpd-2450", "b1-httpd-2451"):
    ST_KEYS[f"ST_before__inspect__{c}"] = dict(channel="deployment-definition", phase="standalone",
                                               supports="instance identity before start (ST gate)", kind="inspect")
    ST_KEYS[f"ST_before__cgi_gate__{c}"] = dict(channel="server-read", phase="standalone",
                                                supports="CGI gate before start: no cgi directives in the loaded httpd.conf", kind="cgi_gate")
    for kk, kind, sup in (("apache_version_lower_v", "st_httpd_v", "httpd -v of the running container (C-01a binary version)"),
                          ("httpd_V", "st_httpd_config", "httpd -V: SERVER_CONFIG_FILE of the running server"),
                          ("exe", "st_exe", "binary serving the instance (pid1 exe) + sha256"),
                          ("httpd_t", "st_configtest", "httpd -t: config syntax valid (server loads it)"),
                          ("httpd_M_cgi", "st_cgi_module", "loaded module list: no CGI module"),
                          ("httpd_conf", "st_config_dump", "verbatim httpd.conf of the served config file"),
                          ("dirroot", "st_dirroot", "<Directory /> authorization block (effective config)")):
        ST_KEYS[f"ST_read__{kk}__{c}"] = dict(channel="server-read", phase="standalone",
                                              supports=sup, kind=kind)
ST_KEYS["ST_read__outside_docroot_file__rq-c1-apache49-lab"] = dict(
    channel="server-read", phase="standalone", kind="outside_file",
    supports="deployment leg of p_file_outside_docroot: file exists outside DocumentRoot with sha256 (knowledge leg = scenario assumption, not read)")

for k in ("run__loopback_after_all__standalone", "run__container_states_after_all__standalone",
          "run__guard_config_check__standalone"):
    ST_KEYS[k] = dict(channel="deployment-definition", phase="standalone", kind="host_state",
                      supports="run-level post-collection state/loopback/guard check")

LOCAL_KEYS = {}
LOCAL_CASE = {
    "CVE-2017-1001000__vuln__p_rest_reachable__artifact_gate__standalone": ("CVE-2017-1001000__vuln", ["CVE-2017-1001000__vuln.p_rest_reachable"]),
    "CVE-2017-1001000__fixed__p_rest_reachable__artifact_gate__standalone": ("CVE-2017-1001000__fixed", ["CVE-2017-1001000__fixed.p_rest_reachable"]),
    "CVE-2023-3460__vuln__p_open_registration_form__artifact_gate__standalone": ("CVE-2023-3460__vuln", ["CVE-2023-3460__vuln.p_open_registration_form"]),
    "CVE-2023-3460__fixed__p_open_registration_form__artifact_gate__standalone": ("CVE-2023-3460__fixed", ["CVE-2023-3460__fixed.p_open_registration_form"]),
    "CVE-2023-6553__1_3_7_active__state_gate__standalone": ("CVE-2023-6553__1_3_7_active", ["CVE-2023-6553__1_3_7_active.p_plugin_files_present", "CVE-2023-6553__1_3_7_active.version"]),
    "CVE-2023-6553__1_3_7_inactive__state_gate__standalone": ("CVE-2023-6553__1_3_7_inactive", ["CVE-2023-6553__1_3_7_inactive.p_plugin_files_present", "CVE-2023-6553__1_3_7_inactive.version"]),
    "CVE-2020-12625__1_4_3__version_reuse_source__standalone": ("CVE-2020-12625__1_4_3", ["CVE-2020-12625__1_4_3.version"]),
    "CVE-2020-12640__config_off__preflight_records__standalone": ("CVE-2020-12641__config_off", ["CVE-2020-12641__config_off.p_installer_public"]),
}
for k, kind, sup in (
    ("CVE-2017-1001000__vuln__p_rest_reachable__artifact_gate__standalone", "reuse_http_capture", "reused HTTP capture bytes/hash + body contains 'routes'"),
    ("CVE-2017-1001000__fixed__p_rest_reachable__artifact_gate__standalone", "reuse_http_capture", "reused HTTP capture bytes/hash + body contains 'routes'"),
    ("CVE-2023-3460__vuln__p_open_registration_form__artifact_gate__standalone", "reuse_http_capture", "reused HTTP capture: status + um-form/user_login-7/_wpnonce markers"),
    ("CVE-2023-3460__fixed__p_open_registration_form__artifact_gate__standalone", "reuse_http_capture", "reused HTTP capture: status + um-form/user_login-7/_wpnonce markers"),
    ("CVE-2023-6553__1_3_7_active__state_gate__standalone", "reuse_state_gate", "state claim of the reused 1.3.7 record vs the current tree"),
    ("CVE-2023-6553__1_3_7_inactive__state_gate__standalone", "reuse_state_gate", "no separate 1.3.7-inactive capture exists (D-037 artifact_state_note)"),
    ("CVE-2020-12625__1_4_3__version_reuse_source__standalone", "reuse_source_hash", "hash of the historical version-observation artifact (CHANGELOG leg)"),
    ("CVE-2020-12640__config_off__preflight_records__standalone", "preflight_index", "list + manifest hash of the reused 12640 config_off preflight records"),
):
    _c, _f = LOCAL_CASE.get(k, (None, []))
    LOCAL_KEYS[k] = dict(channel="http" if "rest_reachable" in k or "open_registration" in k else "server-read",
                         phase="standalone", supports=sup, kind=kind, case_id=_c, fact_ids=_f)

ALL_META = {}
ALL_META.update(rows_meta)
ALL_META.update(ST_KEYS)
ALL_META.update(LOCAL_KEYS)


# ---------------------------------------------------------------- parsers
def p_wp_header(text):
    for line in text.splitlines()[:40]:
        m = re.match(r"^[\s*/#]*Version:\s*(\S+)\s*$", line)
        if m:
            return m.group(1)
    return None


def p_wp_core(text):
    m = re.search(r"\$wp_version\s*=\s*'([^']+)'", text)
    return m.group(1) if m else None


def p_d8(text):
    m = re.search(r"const VERSION = '([^']+)'", text)
    return m.group(1) if m else None


def p_d7(text):
    m = re.search(r"define\('VERSION',\s*'([^']+)'\)", text)
    return m.group(1) if m else None


def p_rc(text):
    m = re.search(r"define\('RCMAIL_VERSION',\s*'([^']+)'\)", text)
    return m.group(1) if m else None


def p_joomla(text):
    m = re.search(r"<version>([^<]+)</version>", text)
    return m.group(1) if m else None


def p_nginx_v(text):
    m = re.search(r"nginx/([0-9.]+)", text)
    return m.group(1) if m else None


def p_dpkg(text):
    m = re.search(r"nginx\s+(\S+)\s+(\S+)", text)
    return {"pkg_version": m.group(1), "arch": m.group(2)} if m else None


def p_dbcol(text):
    parts = text.strip().split("\t")
    if len(parts) == 2:
        return {"data_type": parts[0], "char_max_len": int(parts[1])}
    return None


def p_core_extension(text):
    mods = re.findall(r's:\d+:"([a-z0-9_]+)";i:-?\d+;', text)
    # config serialization: module map keys appear as s:N:"name";i:weight;
    return sorted(set(mods))


def p_roles(text):
    return text.strip()


def p_active_plugins(text):
    return re.findall(r'"([^"]+\.php)"', text)


def status_from_rc(rc, kind, value):
    """Default gate: rc==0 and a parsed value -> value; rc!=0 -> unavailable unless the
    command's own semantics make rc!=0 a valid negative."""
    if value is not None:
        return "value", None
    if rc != 0:
        return "unavailable", "tool_error (rc!=0, see stderr)"
    return "ambiguous", "rc=0 but no value could be parsed"


# ---------------------------------------------------------------- collect records
records = {}
for sub in ("records", "records-walkzz"):
    base = os.path.join(RUN, sub)
    if not os.path.isdir(base):
        continue
    for d in sorted(os.listdir(base)):
        p = os.path.join(base, d)
        if not os.path.isdir(p):
            continue
        key, ts = split_key(d)
        rec = dict(dirname=d, path=p, key=key, ts=ts, host=("walkzz" if sub == "records-walkzz" else "labtest"),
                   cmd=read(os.path.join(p, "cmd.txt")) if os.path.exists(os.path.join(p, "cmd.txt")) else "",
                   stdout=read(os.path.join(p, "stdout.txt")) if os.path.exists(os.path.join(p, "stdout.txt")) else "",
                   stderr=read(os.path.join(p, "stderr.txt")) if os.path.exists(os.path.join(p, "stderr.txt")) else "",
                   rc=int(read(os.path.join(p, "rc.txt")).strip() or -1) if os.path.exists(os.path.join(p, "rc.txt")) else -1,
                   utc_start=read(os.path.join(p, "utc_start.txt")).strip() if os.path.exists(os.path.join(p, "utc_start.txt")) else None,
                   utc_end=read(os.path.join(p, "utc_end.txt")).strip() if os.path.exists(os.path.join(p, "utc_end.txt")) else None)
        if key in records:
            # case-insensitive collision safety: keep both, suffix key
            rec["key"] = key + "#" + d.split("__")[-1].rstrip("Z")[-4:]
        records[rec["key"]] = rec

# instance tree info from inspect records
instances = {}
for k, r in records.items():
    if r["key"].startswith("ST_before__inspect__") or k.endswith("__tree_inspect__standalone"):
        try:
            parts = r["stdout"].strip().split("|")
            cid, img, status = parts[0], parts[1], parts[2]
            mounts = json.loads(parts[3]) if len(parts) > 3 else []
            ports = json.loads(parts[4]) if len(parts) > 4 else {}
            name = k.replace("ST_before__inspect__", "").replace("__tree_inspect__standalone", "")
            instances[name] = dict(container_id=cid, image=img, status=status, mounts=mounts, ports=ports,
                                   served_docroot="/var/www/html", tree_record=r["dirname"],
                                   state_phase=("running" if status == "running" else "stopped/filesystem_snapshot"))
        except Exception:
            pass
for k, r in records.items():
    if k.endswith("__tree_realpath__standalone"):
        name = k.replace("__tree_realpath__standalone", "")
        if name in instances and r["stdout"].strip():
            instances[name]["realpath"] = r["stdout"].strip()

# ---------------------------------------------------------------- per-kind evaluation
def evaluate(r, meta):
    kind = meta.get("kind")
    rc, out, err = r["rc"], r["stdout"], r["stderr"]
    if kind == "inspect":
        return "value", None, {"raw": out.strip()}
    if kind in ("realpath",):
        return status_from_rc(rc, kind, out.strip() or None) + ({"realpath": out.strip()},)
    if kind == "tools":
        tools = dict(l.split("=", 1) for l in out.strip().splitlines() if "=" in l)
        return "value", None, {"tools": tools}
    if kind == "wp_core":
        v = p_wp_core(out)
        return status_from_rc(rc, kind, v) + ({"version_raw": v, "source_line": out.strip()},)
    if kind == "wp_plugin_header":
        v = p_wp_header(out)
        return status_from_rc(rc, kind, v) + ({"version_raw": v, "header_block": out},)
    if kind == "d8_version":
        v = p_d8(out)
        return status_from_rc(rc, kind, v) + ({"version_raw": v, "source_line": out.strip()},)
    if kind == "d7_version":
        v = p_d7(out)
        return status_from_rc(rc, kind, v) + ({"version_raw": v, "source_line": out.strip()},)
    if kind == "rc_version":
        v = p_rc(out)
        return status_from_rc(rc, kind, v) + ({"version_raw": v, "source_line": out.strip()},)
    if kind == "joomla_version":
        v = p_joomla(out)
        return status_from_rc(rc, kind, v) + ({"version_raw": v, "source": out.strip()},)
    if kind == "nginx_v":
        v = p_nginx_v(out) or p_nginx_v(err)
        return status_from_rc(rc, kind, v) + ({"version_raw": v, "source_line": out.strip()},)
    if kind == "dpkg":
        v = p_dpkg(out)
        return status_from_rc(rc, kind, v) + (v or {},)
    if kind == "nginx_linkage":
        lines = out.strip().splitlines()
        return "value", None, {"raw": out.strip(), "lines": len(lines)}
    if kind == "db_column":
        v = p_dbcol(out)
        return status_from_rc(rc, kind, v) + (v or {},)
    if kind == "drupal_core_extension":
        mods = p_core_extension(out)
        return status_from_rc(rc, kind, mods or None) + ({"enabled_modules": mods},)
    if kind == "wp_option":
        v = out.strip()
        return status_from_rc(rc, kind, v or None) + ({"raw": v},)
    if kind == "wp_state_gate":
        ap = p_active_plugins(out)
        return status_from_rc(rc, kind, out.strip() or None) + ({"active_plugins": ap, "raw": out.strip()},)
    if kind == "plugin_files":
        present = "/backup-heart.php" in out
        m = re.search(r"^([0-9a-f]{64})\s", out, re.M)
        tag = re.search(r"Stable tag:\s*(\S+)", out)
        return "value", None, {"present": present, "sha256": m.group(1) if m else None,
                               "readme_stable_tag": tag.group(1) if tag else None}
    if kind == "mo_file":
        present = "rq.mo" in out and "No such file" not in out
        sh = re.search(r"^([0-9a-f]{64})\s", out, re.M)
        magic = re.search(r"^\s*((?:[0-9a-f]{2} ){3}[0-9a-f]{2})", out, re.M)
        parse_ok = "GNU message catalog" in out
        tool_missing = "TOOL_MISSING_msgunfmt" in out
        return "value", None, {"present": present, "sha256": sh.group(1) if sh else None,
                               "mo_magic": magic.group(1).strip() if magic else None,
                               "file_parse": parse_ok, "msgunfmt": "tool_missing" if tool_missing else "present"}
    if kind == "drupal_routes_enum":
        cnt = re.search(r"COUNT=(\d+)", out)
        names = [l.split(" ")[0] for l in out.splitlines() if l.startswith("jsonapi")]
        ok = "ENUM_DONE" in out
        st = "value" if ok and cnt else "unavailable"
        return st, (None if st == "value" else "route enumeration did not complete"), {"route_count": int(cnt.group(1)) if cnt else None,
                                                                                    "jsonapi_routes": names, "enumerated": ok}
    if kind == "drupal_routes":
        cnt = re.search(r"COUNT=(\d+)", out)
        names = [l.split(" ")[0] for l in out.splitlines() if l.startswith("jsonapi")]
        ok = "ENUM_DONE" in out
        st = "value" if ok and cnt else "unavailable"
        return st, (None if st == "value" else "route enumeration did not complete"), {
            "route_count": int(cnt.group(1)) if cnt else None, "jsonapi_routes": names, "enumerated": ok}
    if kind == "drupal_jsonapi_settings":
        if "does not exist" in err:
            return "negative", "config entity jsonapi.settings does not exist", {"raw": err.strip()}
        return status_from_rc(rc, kind, out.strip() or None) + ({"raw": out.strip()},)
    if kind == "drupal_field":
        storage, _, instance = out.partition("---")
        ftype = re.search(r"^type:\s*(\S+)", storage, re.M)
        bundle = re.search(r"^bundle:\s*(\S+)", instance, re.M)
        name = re.search(r"^field_name:\s*(\S+)", storage, re.M)
        v = ftype.group(1) if ftype else None
        return status_from_rc(rc, kind, v) + ({"field_name": name.group(1) if name else None,
                                              "field_type": v, "bundle": bundle.group(1) if bundle else None,
                                              "storage_yaml": storage.strip(), "instance_yaml": instance.strip()},)
    if kind == "drupal_roles":
        return status_from_rc(rc, kind, out.strip() or None) + ({"raw": out.strip()},)
    if kind == "drupal_roleperms":
        perms = re.findall(r"^\s*-\s*'?([a-z0-9 :_]+)'?\s*$", out, re.M)
        return status_from_rc(rc, kind, out.strip() or None) + ({"permissions": perms, "raw": out.strip()},)
    if kind == "state_presence":
        return "value", None, {"raw": out.strip(), "present": [l for l in out.splitlines() if l and not l.startswith("---")]}
    if kind == "tool_gate":
        missing = "TOOL_MISSING" in out
        running = "is not running" not in err
        if not running:
            return "unavailable", "instance_not_running (container is stopped; wp-cli read cannot run)", {"stderr": err.strip()}
        return ("unavailable" if missing else "value"), ("tool_missing: wp" if missing else None), {"raw": out.strip()}
    if kind == "state_gate_host":
        return "value", None, {"raw": out.strip()}
    if kind == "c13_lineage":
        return "value", None, {"raw": out.strip()}
    if kind == "cgi_gate":
        return "value", None, {"no_cgi": "NO_CGI_DIRECTIVES" in out, "raw": out.strip()}
    if kind == "st_httpd_v":
        v = re.search(r"Apache/([0-9.]+)", out)
        return status_from_rc(rc, kind, v.group(1) if v else None) + ({"version_raw": v.group(1) if v else None, "raw": out.strip()},)
    if kind == "st_httpd_config":
        m = re.search(r"SERVER_CONFIG_FILE=\"([^\"]+)\"", out)
        return status_from_rc(rc, kind, m.group(1) if m else None) + ({"server_config_file": m.group(1) if m else None, "raw": out.strip()},)
    if kind == "st_exe":
        m = re.search(r"^([0-9a-f]{64})\s", out, re.M)
        return "value", None, {"binary_sha256": m.group(1) if m else None, "raw": out.strip()}
    if kind == "st_configtest":
        return ("value" if rc == 0 else "unavailable"), (None if rc == 0 else "config test failed"), {"raw": out.strip(), "stderr": err.strip()}
    if kind == "st_cgi_module":
        return "value", None, {"no_cgi": "NO_CGI_MODULE" in out, "raw": out.strip()}
    if kind == "st_config_dump":
        return "value", None, {"httpd_conf": out}
    if kind == "st_dirroot":
        gr = "Require all granted" in out
        return "value", None, {"directory_root_require_all_granted": gr, "raw": out.strip()}
    if kind == "outside_file":
        m = re.search(r"^([0-9a-f]{64})\s", out, re.M)
        present = "lab-marker.txt" in out and "No such file" not in out
        return "value", None, {"path": "/usr/local/apache2/lab-marker.txt", "present": present,
                               "sha256": m.group(1) if m else None, "raw": out.strip()}
    if kind == "host_state":
        return "value", None, {"raw": out}
    if kind == "reuse_http_capture":
        status = re.search(r"^HTTP/[0-9.]+ (\d{3})", out, re.M)
        m = re.search(r"^([0-9a-f]{64})\s", out, re.M)
        return "value", None, {"artifact_sha256": m.group(1) if m else None,
                               "http_status": int(status.group(1)) if status else None,
                               "raw": out.strip()}
    if kind == "reuse_state_gate":
        if not out.strip():
            return "unavailable", "artifact/citation not found", {"stderr": err.strip()}
        return "value", ("citation content read; rc=%d of the last command in the local pipeline is not a fact status" % rc), {"raw": out.strip()}
    if kind == "reuse_source_hash":
        m = re.search(r"^([0-9a-f]{64})\s", out, re.M)
        return "value", None, {"artifact_sha256": m.group(1) if m else None, "raw": out.strip()}
    if kind == "preflight_index":
        return "value", None, {"records": [l for l in out.splitlines() if l and l != "---"], "raw": out.strip()}
    return "unavailable", "no evaluator for kind " + str(kind), {"raw": out.strip()[:400]}


# ---------------------------------------------------------------- write meta
summary = {}
for k, r in sorted(records.items()):
    meta = ALL_META.get(k) or ALL_META.get(k.split("#")[0])
    if meta is None and "__version__stoppedfs" in k:
        meta = ALL_META.get(k.replace("__version__stoppedfs", "__version__stopped/filesystem_snapshot"))
    if not meta:
        meta = dict(kind="unknown", channel="server-read", phase="standalone", supports="(unclassified record)")
    st, reason, val = evaluate(r, meta)
    inst_name = None
    if meta.get("instance"):
        inst_name = meta["instance"]
    elif k.startswith("ST_read__") or k.startswith("ST_before__inspect__"):
        inst_name = k.split("__")[-1]
    inst = instances.get(inst_name) if inst_name else None
    m = {
        "record_id": r["dirname"],
        "fact_ids": meta.get("fact_ids", []),
        "case_id": meta.get("case_id"),
        "instance": ({"container": inst_name,
                      "container_id": inst.get("container_id") if inst else None,
                      "image_digest": inst.get("image") if inst else None,
                      "status_at_read": inst.get("status") if inst else None,
                      "ports": inst.get("ports") if inst else None,
                      "docroot_served": inst.get("served_docroot") if inst else None,
                      "realpath": inst.get("realpath") if inst else None,
                      "mounts": inst.get("mounts") if inst else None,
                      "tree_record": inst.get("tree_record") if inst else None} if inst_name else None),
        "channel": meta.get("channel"),
        "phase": r.get("phase") or meta.get("phase"),
        "utc_start": r["utc_start"], "utc_end": r["utc_end"],
        "executed_on": ("workspace" if "WORKSPACE" in r["cmd"] else ("walkzz@192.168.153.136" if r["host"] == "walkzz" else "labtest@192.168.153.141")),
        "tool": {"name": meta.get("kind")},
        "status": st, "status_reason": reason,
        "state_effect": ("observed (bootstrap cache write only; see GUARD.md)"
                         if meta.get("kind") in ("drupal_routes", "drupal_routes_enum", "drupal_jsonapi_settings", "drupal_field", "drupal_roleperms")
                         else ("none (read-only)" if "STATE" not in r["cmd"] else "observed")),
        "supports": meta.get("supports"),
        "value": val,
        "limitations": [],
        "mapping_sha256": MAPPING_SHA, "cases_sha256": CASES_SHA, "spec_sha256": SPEC_SHA,
    }
    if meta.get("kind") == "tool_gate" and st == "unavailable":
        m["limitations"].append("wp-cli absent in the app image; no package was installed (spec 2.1 tool-presence gate)")
    if meta.get("kind") == "mo_file":
        m["limitations"].append("msgunfmt absent on the lab host and in the image; parse evidence = `file` MO structure + magic bytes; no package installed")
    with open(os.path.join(r["path"], "meta.json"), "w") as fh:
        json.dump(m, fh, indent=1, sort_keys=True)
    summary[k] = (st, reason, meta.get("kind"))

json.dump(summary, open(os.path.join(RUN, "discovery", "record-status.json"), "w"), indent=1)
print(f"records={len(records)}")
from collections import Counter
print(Counter(v[0] for v in summary.values()))
