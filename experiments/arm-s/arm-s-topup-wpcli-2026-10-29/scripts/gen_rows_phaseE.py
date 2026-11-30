#!/usr/bin/env python3
"""Phase E rows: table-scoped wp_options restore on the live b2 DB + verification."""
import json
import os

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TS = "20261029T1645Z"
DBS = ("wp_b2_v", "wp_b2_f")

restore_inner = ('for d in wp_b2_v wp_b2_f; do docker exec -i b2-db sh -c '
                 "'MYSQL_PWD=\"$MARIADB_ROOT_PASSWORD\" mariadb -uroot' < "
                 "/home/labtest/rq-topup-wpcli/prep/db/$d.options.pre.sql; "
                 'echo "$d restore_rc=$?"; done')

chk = []
for d in DBS:
    sql = (f"select count(*) from {d}.wp_options; checksum table {d}.wp_options; "
           f"select count(*) from {d}.wp_users; checksum table {d}.wp_users")
    inner = 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot -N -e "' + sql + '"'
    chk.append('echo "-- ' + d + '"')
    chk.append("docker exec b2-db sh -c '" + inner + "'")

rows = [
    dict(kind="host", record_id=f"CVE-2019-10692__vuln__db_options_restore__standalone__{TS}",
         timeout=600,
         note=("restore ONLY wp_options on the live b2 DB from the pre-read table block; "
               "the b2 app containers stay running (never stopped by this run)"),
         state_effect="wp_options table of wp_b2_v/wp_b2_f rewritten from the pre-read dump",
         argv=["sh", "-c", restore_inner]),
    dict(kind="host", record_id=f"CVE-2019-10692__vuln__db_option_checksum_restored__standalone__{TS}",
         timeout=300,
         note="must equal the PRE checksums recorded before the route reads",
         argv=["sh", "-c", " ; ".join(chk)]),
]
out = os.path.join(RUN, "scripts", "rows-phaseE-route.json")
json.dump(rows, open(out, "w"), indent=1)
print("wrote", out, len(rows))
