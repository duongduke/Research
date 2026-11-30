#!/usr/bin/env python3
"""Phase D rows: restore each DB from the pre-read dump and verify the pre-state checksums."""
import json
import os
import sys

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TS = "20261029T1645Z"

LABELS = {
    "b0": ("CVE-2019-8942__vuln", "b0-db", ["wp_8942_vuln", "wp_8942_fixed", "wp_29447_vuln", "wp_29447_fixed"]),
    "brepl": ("CVE-2023-5798__vuln", "brepl-db", ["wp_assist_vuln", "wp_assist_fixed"]),
}


def host(rid, argv, note=None, state_effect=None, timeout=600):
    return dict(kind="host", argv=argv, timeout=timeout, note=note,
                state_effect=state_effect, record_id=rid)


cluster = sys.argv[1]
label, dbc, dbs = LABELS[cluster]
rows = []
rows.append(host(f"{label}__db_restore_start__standalone__{TS}", ["docker", "start", dbc],
                 note="second minimal start only to load the pre-read dump back",
                 state_effect=f"started {dbc} for restore; stopped again at the end of this phase"))
rows.append(host(f"{label}__db_restore_health__standalone__{TS}",
                 ["sh", "-c",
                  'for i in $(seq 1 60); do s=$(docker inspect -f "{{.State.Health.Status}}" ' + dbc + '); echo "try=$i health=$s"; '
                  '[ "$s" = healthy ] && exit 0; sleep 2; done; exit 3'],
                 note="wait for the existing healthcheck before loading the dump"))
load_cmds = []
for d in dbs:
    load_cmds.append('docker exec -i ' + dbc + ' sh -c \'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot\' < /home/labtest/rq-topup-wpcli/prep/db/' + d + '.sql; echo "' + d + ' load_rc=$?"')
rows.append(host(f"{label}__db_restore_load__standalone__{TS}", ["sh", "-c", " ; ".join(load_cmds)],
                 note="restore each database from the dump taken before the reads (exact pre-run content)",
                 state_effect="DB tables rewritten from prep/db/<db>.sql (pre-read dump)", timeout=900))
chk = []
for d in dbs:
    sql = ("select count(*) from " + d + ".wp_options; checksum table " + d + ".wp_options; "
           "select count(*) from " + d + ".wp_users; checksum table " + d + ".wp_users")
    inner = 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot -N -e "' + sql + '"'
    chk.append('echo "-- ' + d + '"')
    chk.append("docker exec " + dbc + " sh -c '" + inner + "'")
rows.append(host(f"{label}__db_restore_verify__standalone__{TS}", ["sh", "-c", " ; ".join(chk)],
                 note="must equal the PRE checksums recorded before the reads"))
rows.append(host(f"{label}__db_restore_stop__standalone__{TS}", ["docker", "stop", dbc],
                 note="final restore of container state: the DB was exited before this run",
                 state_effect=f"stopped {dbc} (back to pre-run exited state)"))

out = os.path.join(RUN, "scripts", f"rows-phaseD-{cluster}.json")
with open(out, "w") as fh:
    json.dump(rows, fh, indent=1)
print(out, len(rows))
