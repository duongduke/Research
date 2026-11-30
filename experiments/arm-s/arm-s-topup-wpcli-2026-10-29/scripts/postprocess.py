#!/usr/bin/env python3
"""Post-process the top-up records into spec §2 meta.json, derived fact files, and a manifest.

Runs in the workspace (records were copied from the VM). Writes:
  records/<record_id>/meta.json      spec §2 fields
  derived/<fact_id>.json             one per case fact
  derived/supporting/*.json          tool/runtime/DB-guard evidence (no fact value)
  manifest.json / MANIFEST.md        bytes + sha256 for every artifact file
  ROWS-LEDGER.json                   the eight rows with status + provenance
"""
import hashlib
import json
import os

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAPPING = "02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3"
CASES_SHA = "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f"
SPEC_SHA = "de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540"
WPCLI_SHA = "bbf096bccc6b1f3f1437e75e3254f0dcda879e924bbea403dff3cfb251d4e468"

INST = {
    "CVE-2019-8942__vuln": dict(container="b0-wp-8942-vuln", port=None,
                                image_digest="sha256:871ae0ebe72e7eef309bf2b2b9a33ddaba19410a0b3b487b83a7b0252681659a",
                                docroot="/var/www/html", mount="/home/labtest/batch0-lab/wordpress/8942-vuln", php="7.2.13", db="wp_8942_vuln"),
    "CVE-2019-8942__fixed": dict(container="b0-wp-8942-fixed", port=None,
                                 image_digest="sha256:33da10a3c3fbf52a815612c9a3688d020b4c3ebcd5c6dff4dbe9ae55bed6cd5b",
                                 docroot="/var/www/html", mount="/home/labtest/batch0-lab/wordpress/8942-fixed", php="7.2.13", db="wp_8942_fixed"),
    "CVE-2021-29447__vuln": dict(container="b0-wp-29447-vuln", port=None,
                                 image_digest="sha256:0632e5687c1365d635e38a850456349972b3f8e8f039a98f6453e3115340b131",
                                 docroot="/var/www/html", mount="/home/labtest/batch0-lab/wordpress/29447-vuln", php="8.0.3", db="wp_29447_vuln"),
    "CVE-2021-29447__fixed": dict(container="b0-wp-29447-fixed", port=None,
                                  image_digest="sha256:fb3de10a201997be88ef562fe470552334acef18ca92a01873cdd0ee821aa014",
                                  docroot="/var/www/html", mount="/home/labtest/batch0-lab/wordpress/29447-fixed", php="8.0.6", db="wp_29447_fixed"),
    "CVE-2023-5798__vuln": dict(container="brepl-wp-vuln", port=None,
                                image_digest="sha256:43693c77589bcad6f6babe86fa14728a19224445ff883c4dbf8660d260dd547b",
                                docroot="/var/www/html", mount="/home/labtest/brepl-lab/wordpress/vuln", php="8.2.27", db="wp_assist_vuln"),
    "CVE-2023-5798__fixed": dict(container="brepl-wp-fixed", port=None,
                                 image_digest="sha256:43693c77589bcad6f6babe86fa14728a19224445ff883c4dbf8660d260dd547b",
                                 docroot="/var/www/html", mount="/home/labtest/brepl-lab/wordpress/fixed", php="8.2.27", db="wp_assist_fixed"),
    "CVE-2019-10692__vuln": dict(container="b2-wp-v", port="127.0.0.1:8830",
                                 image_digest="sha256:7e46cf3373751b6d62b7a0fc3a7d6686f641a34a2a0eb18947da5375c55fd009",
                                 docroot="/var/www/html", mount="/home/labtest/batch2-lab/wordpress/v", php="7.4.33", db="wp_b2_v"),
    "CVE-2019-10692__fixed": dict(container="b2-wp-f", port="127.0.0.1:8831",
                                  image_digest="sha256:7e46cf3373751b6d62b7a0fc3a7d6686f641a34a2a0eb18947da5375c55fd009",
                                  docroot="/var/www/html", mount="/home/labtest/batch2-lab/wordpress/f", php="7.4.33", db="wp_b2_f"),
}

FACT = {
    "CVE-2019-8942__vuln": "p_upload_capable_author",
    "CVE-2019-8942__fixed": "p_upload_capable_author",
    "CVE-2021-29447__vuln": "p_author_upload",
    "CVE-2021-29447__fixed": "p_author_upload",
    "CVE-2023-5798__vuln": "p_editor_role",
    "CVE-2023-5798__fixed": "p_editor_role",
    "CVE-2019-10692__vuln": "p_markers_route_registered",
    "CVE-2019-10692__fixed": "p_markers_route_registered",
}

DB_GUARD = {
    "CVE-2019-8942__vuln": ("b0-db", ["wp_8942_vuln", "wp_8942_fixed", "wp_29447_vuln", "wp_29447_fixed"]),
    "CVE-2023-5798__vuln": ("brepl-db", ["wp_assist_vuln", "wp_assist_fixed"]),
    "CVE-2019-10692__vuln": ("b2-db", ["wp_b2_v", "wp_b2_f"]),
}


IDX = {}


def _index():
    rd = os.path.join(RUN, "records")
    for d in os.listdir(rd):
        if not os.path.isdir(os.path.join(rd, d)):
            continue
        parts = d.split("__")
        # <case>__<group...>__<phase>__<utc>
        case = None
        for c in sorted(INST, key=len, reverse=True):
            if d.startswith(c + "__"):
                case = c
                break
        if case:
            rest = d[len(case) + 2:]
            rparts = rest.split("__")
            sub = "__".join(rparts[:-2])
            IDX[(case, sub)] = d
        else:
            IDX[(parts[0], "__".join(parts[1:-2]))] = d


def rid_of(case, sub):
    return IDX[(case, sub)]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rel(p):
    return os.path.relpath(p, RUN)


rec_dir = os.path.join(RUN, "records")
records = sorted(d for d in os.listdir(rec_dir) if os.path.isdir(os.path.join(rec_dir, d)))

TOOL = {"name": "wp-cli", "version": "2.7.1", "sha256": WPCLI_SHA,
        "source": "https://github.com/wp-cli/wp-cli/releases/download/v2.7.1/wp-cli-2.7.1.phar",
        "bytes": 6729511, "sha512_official_verified": True}


def case_of(rid):
    for c in sorted(INST, key=len, reverse=True):
        if rid.startswith(c + "__"):
            return c
    return None


def instance_block(case):
    i = INST[case]
    return dict(container=i["container"], port=i["port"], image_digest=i["image_digest"],
                php_runtime=i["php"], db=i["db"],
                tree=dict(container=i["container"], docroot_served=i["docroot"],
                          realpath=i["mount"], mount_source=i["mount"]))


_index()
meta_rows = []
for rid in records:
    d = os.path.join(rec_dir, rid)
    rec = json.load(open(os.path.join(d, "record.json")))
    case = case_of(rid)
    sub = rid[len(case) + 2:].split("__")[0] if case else rid.split("__")[0]
    meta = dict(record_id=rid, case_id=case, fact_ids=[], channel="server-read",
                phase="standalone", utc_start=rec["utc_start"], utc_end=rec["utc_end"],
                tool=TOOL, state_effect=rec.get("state_effect") or "none (read-only)",
                mapping_sha256=MAPPING, cases_sha256=CASES_SHA, spec_sha256=SPEC_SHA,
                helps=rec.get("note"))
    if case:
        meta["instance"] = instance_block(case)
        meta["component"] = dict(name="wordpress", path="/var/www/html/wp-includes/version.php",
                                 tree=instance_block(case)["tree"])
    if case and sub in ("user_id", "user_roles", "cap_list", "user_can_eval"):
        meta["fact_ids"] = [f"{case}.{FACT[case]}"]
        meta["status"] = "value"
        meta["status_reason"] = None
        meta["supports"] = {
            "user_id": "actor uid for the allowlisted login; identity component of the capability read",
            "user_roles": "actor role assignment at the recorded state",
            "cap_list": "role capability configuration only; not an effective grant for the actor",
            "user_can_eval": "effective grant of the named capability for the actor uid, evaluated by WP at this state",
        }[sub]
        meta["limitations"] = (["collector read: user_can is evaluated with the collector's WP bootstrap; "
                                "the actor session itself is a scenario assumption, not shown here"]
                               if sub == "user_can_eval" else
                               ["role config can be changed by plugins at runtime; only the named actor is read"])
    elif case and sub == "rest_routes":
        meta["fact_ids"] = [f"{case}.{FACT[case]}"]
        meta["status"] = "state_mismatch"
        meta["status_reason"] = ("route table read completed (routes_total=590) with wpgmza_route_count=0, but the "
                                 "case state requires wp-google-maps loaded; the plugin is inactive in this instance, "
                                 "so this observation is NOT the case predicate")
        meta["supports"] = "route table enumerated after full bootstrap on the recorded state; proves absence only for the observed (plugin-inactive) state"
        meta["limitations"] = ["plugin inactive: no activation was performed (D-062 forbids auto-activating 10692)",
                               "route absence here does not answer the case state (plugin active)"]
    elif case and sub in ("wp_core_version", "permalink", "active_plugins", "plugin_list", "plugin_version"):
        meta["status"] = "value"
        meta["status_reason"] = None
        meta["supports"] = {
            "wp_core_version": "core version at this runtime (state cross-check)",
            "permalink": "permalink_structure option; rest_route style is a component of route reachability, not the route table",
            "active_plugins": "component evidence only: the plugins WP loads; not the route predicate",
            "plugin_list": "plugin activation state used for the 10692 state gate",
            "plugin_version": "component version through WP-CLI, cross-check of the C-01a header read",
        }[sub]
        meta["limitations"] = ["component evidence; does not by itself decide the route predicate"]
    else:
        # guard / tool / runtime / state records
        meta["status"] = "value"
        meta["status_reason"] = None
        meta["supports"] = rec.get("note") or "instrumentation/guard record"
        meta["limitations"] = []
    with open(os.path.join(d, "meta.json"), "w") as fh:
        json.dump(meta, fh, indent=1, sort_keys=True)
    meta_rows.append(meta)

# ---------------------------------------------------------------- derived facts
def rec_path(rid, name="stdout.txt"):
    return os.path.join(rec_dir, rid, name)


def read(rid, name="stdout.txt"):
    return open(rec_path(rid, name), encoding="utf-8", errors="replace").read().strip()


def j(rid):
    return json.loads(read(rid))


ACTOR_READS = {
    "CVE-2019-8942__vuln": dict(caps=["upload_files", "edit_posts"], actor="author"),
    "CVE-2019-8942__fixed": dict(caps=["upload_files", "edit_posts"], actor="author"),
    "CVE-2021-29447__vuln": dict(caps=["upload_files"], actor="author"),
    "CVE-2021-29447__fixed": dict(caps=["upload_files"], actor="author"),
    "CVE-2023-5798__vuln": dict(caps=["edit_others_posts"], actor="editor"),
    "CVE-2023-5798__fixed": dict(caps=["edit_others_posts"], actor="editor"),
}

derived_dir = os.path.join(RUN, "derived")
os.makedirs(os.path.join(derived_dir, "supporting"), exist_ok=True)

for case, spec in ACTOR_READS.items():
    rid = lambda s: rid_of(case, s)
    ev = read(rid("user_can_eval"))
    caps = {}
    for line in ev.splitlines():
        if line.startswith("cap="):
            _, rest = line.split("=", 1)
            name, granted = rest.split(" granted=")
            caps[name] = granted == "true"
    uid = int([l.split("=")[1] for l in ev.splitlines() if l.startswith("uid=")][0])
    roles = [l.split("=")[1] for l in ev.splitlines() if l.startswith("roles=")][0].split(",")
    out = dict(
        fact_id=f"{case}.{FACT[case]}", case_id=case,
        value=dict(actor=spec["actor"], uid=uid, roles=roles, capabilities=caps,
                   granted=all(caps.values())),
        value_type="bool_with_actor",
        source_record=[rid("user_can_eval"), rid("user_id"), rid("user_roles"), rid("cap_list")],
        transform=("parse 'uid=', 'roles=', 'cap=<cap> granted=<bool>' lines from wp eval output; "
                   "granted = every listed capability is true for that uid"),
        sha256_source=sha256(rec_path(rid("user_can_eval"))),
        status="value",
        status_reason=None,
        channel="server-read",
        supports=("effective grant of the predicate capabilities for the actor uid on this state, "
                  "read with the collector's admin bootstrap; actor session is not part of this record"),
        limitations=["role config (cap_list) is configuration; only user_can is the effective grant",
                     "plugin filters active on the instance are included by user_can; plugin list not read for 8942/29447 (no plugin active in the stored option)"],
        wp_cli=TOOL["version"], php=INST[case]["php"], image_digest=INST[case]["image_digest"],
        mapping_sha256=MAPPING,
    )
    json.dump(out, open(os.path.join(derived_dir, f"{case}.{FACT[case]}.json"), "w"), indent=1, sort_keys=True)

for case in ("CVE-2019-10692__vuln", "CVE-2019-10692__fixed"):
    rid = lambda s: rid_of(case, s)
    routes = read(rid("rest_routes"))
    total = int([l.split("=")[1] for l in routes.splitlines() if l.startswith("routes_total=")][0])
    nz = int([l.split("=")[1] for l in routes.splitlines() if l.startswith("wpgmza_route_count=")][0])
    plugins = j(rid("plugin_list"))
    g = [p for p in plugins if p["name"] == "wp-google-maps"]
    active = bool(g and g[0]["status"] == "active")
    out = dict(
        fact_id=f"{case}.{FACT[case]}", case_id=case,
        value=dict(route_present=False, route_namespace="wpgmza/v1", route_id=None, methods=None,
                   routes_total=total, wpgmza_route_count=nz,
                   observed_plugin_state=("active" if active else "inactive"),
                   observed_plugin_version=(g[0]["version"] if g else None),
                   case_state_required="wp-google-maps loaded (active) at the case build"),
        value_type="route_presence",
        source_record=[rid("rest_routes"), rid("plugin_list"), rid("plugin_version"), rid("active_plugins")],
        transform=("count rest_get_server()->get_routes() and count route names with prefix 'wpgmza'; "
                   "plugin state from wp plugin list"),
        sha256_source=sha256(rec_path(rid("rest_routes"))),
        status="state_mismatch",
        status_reason=("route table read succeeded (non-empty, 590 routes) but the plugin is inactive, so the "
                       "observed absence is an observation of a non-case state; no activation was performed"),
        channel="server-read",
        supports="route table membership in the observed state only; it does not answer the case predicate",
        limitations=["10692 plugin inactive by design of this run: no auto-activation (D-062 rule 4)",
                     "route absence in the wrong state is not a False for the case"],
        wp_cli=TOOL["version"], php="7.4.33", image_digest=INST[case]["image_digest"],
        mapping_sha256=MAPPING,
    )
    json.dump(out, open(os.path.join(derived_dir, f"{case}.{FACT[case]}.json"), "w"), indent=1, sort_keys=True)

# supporting evidence (tool + guard)
sup = dict(
    tool=TOOL,
    runtime_checks={c: dict(image_digest=INST[c]["image_digest"], php=INST[c]["php"],
                            record=(IDX[(c, "tool_runtime")] if (c, "tool_runtime") in IDX else
                                    [IDX[(x, "tool_runtime")] for x in INST
                                     if (x, "tool_runtime") in IDX and x != c
                                     and INST[x]["image_digest"] == INST[c]["image_digest"]][0]),
                            record_owner=(c if (c, "tool_runtime") in IDX else
                                          [x for x in INST if (x, "tool_runtime") in IDX and x != c
                                           and INST[x]["image_digest"] == INST[c]["image_digest"]][0]))
                    for c in INST},
    note="one WP-CLI release (2.7.1) verified against every target PHP runtime: 7.2.13, 8.0.3, 8.0.6, 8.2.27, 7.4.33",
)
json.dump(sup, open(os.path.join(derived_dir, "supporting", "tool-and-runtime.json"), "w"), indent=1, sort_keys=True)

for label, (dbc, dbs) in DB_GUARD.items():
    pre_rid = rid_of(label, "db_option_checksum_pre")
    post_rid = rid_of(label, "db_option_checksum_post")
    ver_rid = rid_of(label, "db_option_checksum_restored") if label.startswith("CVE-2019-10692") \
        else rid_of(label, "db_restore_verify")
    diffs = {}
    for d_ in dbs:
        p = os.path.join(derived_dir, "db-diff", f"{d_}.options-diff.json")
        if os.path.exists(p):
            diffs[d_] = json.load(open(p))
    json.dump(dict(db_container=dbc, databases=dbs,
                   checksum_pre=read(pre_rid), checksum_post=read(post_rid),
                   checksum_after_restore=read(ver_rid),
                   restore_exact=(read(pre_rid) == read(ver_rid)),
                   option_diffs=diffs,
                   records=dict(pre=pre_rid, post=post_rid, verify=ver_rid)),
              open(os.path.join(derived_dir, "supporting", f"db-guard-{label}.json"), "w"),
              indent=1, sort_keys=True)

# ------------------------------------------------------------------- manifest
files = []
for root, _dirs, names in os.walk(RUN):
    for n in names:
        p = os.path.join(root, n)
        if os.path.basename(p) in ("manifest.json", "MANIFEST.md"):
            continue
        files.append(p)
files.sort()
entries = [dict(path=rel(p), bytes=os.path.getsize(p), sha256=sha256(p)) for p in files]
json.dump(dict(run_id="arm-s-topup-wpcli-2026-10-29", generated_utc="2026-10-29T17:05:00Z",
               files=entries), open(os.path.join(RUN, "manifest.json"), "w"), indent=1)

lines = ["# MANIFEST — arm-s-topup-wpcli-2026-10-29", "",
         f"Files: {len(entries)}. Each line: bytes, sha256, path.", "",
         "```"]
for e in entries:
    lines.append(f"{e['bytes']:>10}  {e['sha256']}  {e['path']}")
lines.append("```")
open(os.path.join(RUN, "MANIFEST.md"), "w").write("\n".join(lines) + "\n")

# ----------------------------------------------------------------- rows ledger
ROWS = {"CVE-2019-10692__vuln": "C1", "CVE-2019-10692__fixed": "C2",
        "CVE-2019-8942__vuln": "C20", "CVE-2019-8942__fixed": "C21",
        "CVE-2021-29447__vuln": "C22", "CVE-2021-29447__fixed": "C23",
        "CVE-2023-5798__vuln": "C24", "CVE-2023-5798__fixed": "C25"}
ledger = []
for case in ("CVE-2019-10692__vuln", "CVE-2019-10692__fixed", "CVE-2019-8942__vuln", "CVE-2019-8942__fixed",
             "CVE-2021-29447__vuln", "CVE-2021-29447__fixed", "CVE-2023-5798__vuln", "CVE-2023-5798__fixed"):
    dpath = os.path.join(derived_dir, f"{case}.{FACT[case]}.json")
    dv = json.load(open(dpath))
    ledger.append(dict(row=ROWS[case], fact_id=dv["fact_id"], case_id=case, fact=FACT[case],
                       status=dv["status"], status_reason=dv["status_reason"],
                       value=dv["value"], derived=rel(dpath),
                       source_records=dv["source_record"],
                       wp_cli=TOOL["version"], php=INST[case]["php"],
                       image_digest=INST[case]["image_digest"],
                       mapping_sha256=MAPPING, cases_sha256=CASES_SHA, spec_sha256=SPEC_SHA))
json.dump(ledger, open(os.path.join(RUN, "ROWS-LEDGER.json"), "w"), indent=1, sort_keys=True)

print("records:", len(records), "files:", len(entries), "derived:", len(ledger))
