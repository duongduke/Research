#!/usr/bin/env python3
"""Phase B row spec: DB start guard, capability reads (C20-C25), route reads (C1/C2)."""
import json
import os
import sys

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHAR_VM = "/tmp/opencode/topup-wpcli/wp-cli-2.7.1.phar"
TS = "20261029T1645Z"

CASES = {
    "C20": dict(case="CVE-2019-8942__vuln", tree="/home/labtest/batch0-lab/wordpress/8942-vuln",
                image="sha256:871ae0ebe72e7eef309bf2b2b9a33ddaba19410a0b3b487b83a7b0252681659a",
                net="batch0-net", dbname="wp_8942_vuln", env=None, actor="author",
                caps=["upload_files", "edit_posts"], role="author", fact="p_upload_capable_author"),
    "C21": dict(case="CVE-2019-8942__fixed", tree="/home/labtest/batch0-lab/wordpress/8942-fixed",
                image="sha256:33da10a3c3fbf52a815612c9a3688d020b4c3ebcd5c6dff4dbe9ae55bed6cd5b",
                net="batch0-net", dbname="wp_8942_fixed", env=None, actor="author",
                caps=["upload_files", "edit_posts"], role="author", fact="p_upload_capable_author"),
    "C22": dict(case="CVE-2021-29447__vuln", tree="/home/labtest/batch0-lab/wordpress/29447-vuln",
                image="sha256:0632e5687c1365d635e38a850456349972b3f8e8f039a98f6453e3115340b131",
                net="batch0-net", dbname="wp_29447_vuln",
                env="/tmp/opencode/topup-wpcli/env-29447-vuln.env", actor="author",
                caps=["upload_files"], role="author", fact="p_author_upload"),
    "C23": dict(case="CVE-2021-29447__fixed", tree="/home/labtest/batch0-lab/wordpress/29447-fixed",
                image="sha256:fb3de10a201997be88ef562fe470552334acef18ca92a01873cdd0ee821aa014",
                net="batch0-net", dbname="wp_29447_fixed",
                env="/tmp/opencode/topup-wpcli/env-29447-fixed.env", actor="author",
                caps=["upload_files"], role="author", fact="p_author_upload"),
    "C24": dict(case="CVE-2023-5798__vuln", tree="/home/labtest/brepl-lab/wordpress/vuln",
                image="sha256:43693c77589bcad6f6babe86fa14728a19224445ff883c4dbf8660d260dd547b",
                net="brepl-net", dbname="wp_assist_vuln",
                env="/tmp/opencode/topup-wpcli/env-brepl-vuln.env", actor="editor",
                caps=["edit_others_posts"], role="editor", fact="p_editor_role"),
    "C25": dict(case="CVE-2023-5798__fixed", tree="/home/labtest/brepl-lab/wordpress/fixed",
                image="sha256:43693c77589bcad6f6babe86fa14728a19224445ff883c4dbf8660d260dd547b",
                net="brepl-net", dbname="wp_assist_fixed",
                env="/tmp/opencode/topup-wpcli/env-brepl-fixed.env", actor="editor",
                caps=["edit_others_posts"], role="editor", fact="p_editor_role"),
    "C1": dict(case="CVE-2019-10692__vuln", tree="/home/labtest/batch2-lab/wordpress/v",
               image="sha256:7e46cf3373751b6d62b7a0fc3a7d6686f641a34a2a0eb18947da5375c55fd009",
               net="b2-net", dbname="wp_b2_v",
               env="/tmp/opencode/topup-wpcli/env-b2-v.env", actor=None, caps=[], role=None,
               fact="p_markers_route_registered"),
    "C2": dict(case="CVE-2019-10692__fixed", tree="/home/labtest/batch2-lab/wordpress/f",
               image="sha256:7e46cf3373751b6d62b7a0fc3a7d6686f641a34a2a0eb18947da5375c55fd009",
               net="b2-net", dbname="wp_b2_f",
               env="/tmp/opencode/topup-wpcli/env-b2-f.env", actor=None, caps=[], role=None,
               fact="p_markers_route_registered"),
}


def helper(key, suffix, args, note=None, timeout=300):
    c = CASES[key]
    return dict(kind="helper", record_id=f"{c['case']}__{suffix}__standalone__{TS}",
                helper=dict(image=c["image"], name="rq-topup-" + key.lower() + "-" + suffix.replace("_", "-"),
                            network=c["net"], user="33",
                            mounts=[f"{c['tree']}:/var/www/html:ro", f"{PHAR_VM}:/opt/wp-cli.phar:ro"],
                            env_file=c["env"], args=args),
                timeout=timeout, note=note)


def host(rid, argv, note=None, state_effect=None, timeout=600):
    return dict(kind="host", argv=argv, timeout=timeout, note=note,
                state_effect=state_effect, record_id=rid)


def dbq(db, sql):
    return ["docker", "exec", db, "sh", "-c",
            "MYSQL_PWD=\"$MARIADB_ROOT_PASSWORD\" mariadb -uroot -N -e '" + sql + "'"]


def guard_rows(cluster, dbc, dbs, ts):
    label = {"b0": "CVE-2019-8942__vuln", "brepl": "CVE-2023-5798__vuln", "route": "CVE-2019-10692__vuln"}[cluster]
    rows = []
    rows.append(host(f"{label}__db_state_before__standalone__{ts}",
                     ["sh", "-c",
                      'docker inspect -f "name={{.Name}} state={{.State.Status}} started={{.State.StartedAt}} restart={{json .HostConfig.RestartPolicy}} ports={{json .NetworkSettings.Ports}}" ' + dbc +
                      '; docker ps -a --format "{{.Names}}|{{.Status}}" | grep -E "^(b0-|brepl-|b2-)"'],
                     note="container state before the minimal DB start; app containers are NOT started"))
    if cluster != "route":
        rows.append(host(f"{label}__db_start__standalone__{ts}", ["docker", "start", dbc],
                         note="minimal start of the existing DB container only (D-062 rule 5); no new DB, no recreate",
                         state_effect=f"started {dbc} (was exited); restore = docker stop {dbc}"))
        rows.append(host(f"{label}__db_health__standalone__{ts}",
                         ["sh", "-c",
                          'for i in $(seq 1 60); do s=$(docker inspect -f "{{.State.Health.Status}}" ' + dbc + '); echo "try=$i health=$s"; '
                          '[ "$s" = healthy ] && exit 0; sleep 2; done; exit 3'],
                         note="wait for the existing healthcheck only; no manual readiness poke"))
    rows.append(host(f"{label}__db_inventory__standalone__{ts}", dbq(dbc, "show databases"),
                     note="databases present (no database created by this run)"))

    dump_cmds = ["mkdir -p /home/labtest/rq-topup-wpcli/prep/db"]
    for d in dbs:
        inner = ('MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mysqldump -uroot --single-transaction '
                 '--routines --triggers --databases ' + d)
        dump_cmds.append("docker exec " + dbc + " sh -c '" + inner + "' > /home/labtest/rq-topup-wpcli/prep/db/" + d + ".sql")
    for d in dbs:
        dump_cmds.append('echo -n "' + d + ' "; wc -c < /home/labtest/rq-topup-wpcli/prep/db/' + d + '.sql; sha256sum /home/labtest/rq-topup-wpcli/prep/db/' + d + '.sql')
    rows.append(host(f"{label}__db_dump_pre__standalone__{ts}", ["sh", "-c", " ; ".join(dump_cmds)],
                     note="recovery dumps taken BEFORE any WP bootstrap read; DB password expanded inside the container, never in argv",
                     timeout=900))

    chk_cmds = []
    for d in dbs:
        sql = ("select count(*) from " + d + ".wp_options; "
               "checksum table " + d + ".wp_options; "
               "select count(*) from " + d + ".wp_users; "
               "checksum table " + d + ".wp_users")
        inner = 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot -N -e "' + sql + '"'
        chk_cmds.append('echo "-- ' + d + '"')
        chk_cmds.append("docker exec " + dbc + " sh -c '" + inner + "'")
    rows.append(host(f"{label}__db_option_checksum_pre__standalone__{ts}", ["sh", "-c", " ; ".join(chk_cmds)],
                     note="option/user table row counts + CHECKSUM TABLE before the bootstrap reads"))
    return rows


CLUSTER = sys.argv[1] if len(sys.argv) > 1 else "all"
rows = []
if CLUSTER in ("b0", "all"):
    rows += guard_rows("b0", "b0-db", ["wp_8942_vuln", "wp_8942_fixed", "wp_29447_vuln", "wp_29447_fixed"], TS)
if CLUSTER in ("brepl", "all"):
    rows += guard_rows("brepl", "brepl-db", ["wp_assist_vuln", "wp_assist_fixed"], TS)
if CLUSTER == "route":
    rows += guard_rows("route", "b2-db", ["wp_b2_v", "wp_b2_f"], TS)

if CLUSTER in ("b0", "brepl", "all"):
    for key in ("C20", "C21", "C22", "C23", "C24", "C25"):
        c = CASES[key]
        rows.append(helper(key, "wp_core_version", ["core", "version", "--allow-root"],
                           note="core version through the same runtime (state cross-check)"))
        rows.append(helper(key, "user_id", ["user", "get", c["actor"], "--field=ID", "--allow-root"],
                           note="actor uid (allowlisted field)"))
        rows.append(helper(key, "user_roles", ["user", "get", c["actor"], "--field=roles", "--allow-root"],
                           note="actor roles (allowlisted field)"))
        rows.append(helper(key, "cap_list", ["cap", "list", c["role"], "--allow-root"],
                           note="role capability configuration (config, not an effective grant for the actor)"))
        code = (f"$u=get_user_by('login','{c['actor']}');"
                f"if(!$u){{echo \"ACTOR_NOT_FOUND\\n\";return;}}"
                f"echo 'uid='.$u->ID.\"\\n\";"
                f"echo 'roles='.implode(',',(array)$u->roles).\"\\n\";"
                + "".join([f"echo 'cap={x} granted='.var_export(user_can($u->ID,'{x}'),true).\"\\n\";" for x in c["caps"]]))
        rows.append(helper(key, "user_can_eval", ["eval", code, "--allow-root"],
                           note="effective grant for the actor uid via user_can; collector reads ACL, does not act as the actor"))

if CLUSTER in ("route", "all"):
    for key in ("C1", "C2"):
        code = ("$s=rest_get_server();$rs=$s->get_routes();"
                "echo 'routes_total='.count($rs).\"\\n\";"
                "$n=0;foreach($rs as $r=>$h){if(strpos($r,'wpgmza')===0){$n++;echo 'route='.$r.\"\\n\";}}"
                "echo 'wpgmza_route_count='.$n.\"\\n\";")
        rows.append(helper(key, "rest_routes", ["eval", code, "--allow-root"],
                           note="route table enumerated after full bootstrap (C-02); the plugin state is whatever the instance has, no activation"))
        rows.append(helper(key, "permalink", ["option", "get", "permalink_structure", "--allow-root"]))
        rows.append(helper(key, "active_plugins", ["option", "get", "active_plugins", "--format=json", "--allow-root"],
                           note="component evidence only, not the route predicate"))
        rows.append(helper(key, "plugin_list", ["plugin", "list", "--format=json", "--allow-root"],
                           note="plugin state (active/inactive) for the 10692 state gate"))
        rows.append(helper(key, "plugin_version", ["plugin", "get", "wp-google-maps", "--field=version", "--allow-root"],
                           note="component identity through WP-CLI (cross-check of the C-01a header read)"))

out = os.path.join(RUN, "scripts", f"rows-phaseB-{CLUSTER}.json")
with open(out, "w") as fh:
    json.dump(rows, fh, indent=1)
print(out, len(rows))
