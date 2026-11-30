#!/usr/bin/env python3
"""Phase C rows: post-read DB checksums, wp_options diff dump, and restore-stop of the DB."""
import json
import os
import sys

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TS = "20261029T1645Z"

LABELS = {
    "b0": ("CVE-2019-8942__vuln", "b0-db", ["wp_8942_vuln", "wp_8942_fixed", "wp_29447_vuln", "wp_29447_fixed"]),
    "brepl": ("CVE-2023-5798__vuln", "brepl-db", ["wp_assist_vuln", "wp_assist_fixed"]),
    "route": ("CVE-2019-10692__vuln", "b2-db", ["wp_b2_v", "wp_b2_f"]),
}


def host(rid, argv, note=None, state_effect=None, timeout=600):
    return dict(kind="host", argv=argv, timeout=timeout, note=note,
                state_effect=state_effect, record_id=rid)


def checksum_cmd(dbc, dbs, label):
    cmds = []
    for d in dbs:
        sql = ("select count(*) from " + d + ".wp_options; checksum table " + d + ".wp_options; "
               "select count(*) from " + d + ".wp_users; checksum table " + d + ".wp_users")
        inner = 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot -N -e "' + sql + '"'
        cmds.append('echo "-- ' + d + '"')
        cmds.append("docker exec " + dbc + " sh -c '" + inner + "'")
    return ["sh", "-c", " ; ".join(cmds)]


def options_dump_cmd(dbc, dbs):
    cmds = ["mkdir -p /home/labtest/rq-topup-wpcli/prep/db"]
    for d in dbs:
        inner = ('MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mysqldump -uroot --single-transaction '
                 '--no-create-info --skip-extended-insert --skip-comments ' + d + ' wp_options')
        cmds.append("docker exec " + dbc + " sh -c '" + inner + "' > /home/labtest/rq-topup-wpcli/prep/db/" + d + ".options.post.sql")
        cmds.append('echo -n "' + d + ' "; wc -l < /home/labtest/rq-topup-wpcli/prep/db/' + d + '.options.post.sql; sha256sum /home/labtest/rq-topup-wpcli/prep/db/' + d + '.options.post.sql')
    return ["sh", "-c", " ; ".join(cmds)]


cluster = sys.argv[1]
label, dbc, dbs = LABELS[cluster]
rows = []
rows.append(host(f"{label}__db_option_checksum_post__standalone__{TS}", checksum_cmd(dbc, dbs, label),
                 note="same counts/checksums after all reads of this cluster"))
rows.append(host(f"{label}__db_options_dump_post__standalone__{TS}", options_dump_cmd(dbc, dbs),
                 note="wp_options row-level dump after the reads, for a line diff against the pre dump"))
if cluster != "route":
    rows.append(host(f"{label}__db_stop__standalone__{TS}", ["docker", "stop", dbc],
                     note="restore: stop the DB container this run started (it was exited before)",
                     state_effect=f"stopped {dbc} (back to the pre-run exited state)"))

out = os.path.join(RUN, "scripts", f"rows-phaseC-{cluster}.json")
with open(out, "w") as fh:
    json.dump(rows, fh, indent=1)
print(out, len(rows))
