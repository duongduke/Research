#!/usr/bin/env python3
"""Phase F rows: final container/port state and removal of the run-owned credential files."""
import json
import os

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TS = "20261029T1645Z"

rows = [
    dict(kind="host", record_id=f"topup__final_state__standalone__{TS}", timeout=300,
         note="container + listener state after the run; helper containers must be gone",
         argv=["sh", "-c",
               'docker ps -a --format "{{.Names}}|{{.Status}}|{{.Image}}" | grep -E "^(b0-|brepl-|b2-|rq-topup-)" ; '
               'echo "--- helper containers left:"; docker ps -a --filter name=rq-topup- --format "{{.Names}}" | wc -l ; '
               'echo "--- ss -tlnp (loopback listeners)"; ss -tlnp | grep -E "127\\.0\\.0\\.1|\\[::\\]" | awk \'{print $1, $4}\'']),
    dict(kind="host", record_id=f"topup__cleanup_env__standalone__{TS}", timeout=120,
         note="delete the run-owned helper env files (they contained the target DB password); "
              "records and recovery dumps stay on the VM at /home/labtest/rq-topup-wpcli and in the workspace",
         state_effect="removed /tmp/opencode/topup-wpcli/env-*.env",
         argv=["sh", "-c",
               "rm -f /tmp/opencode/topup-wpcli/env-*.env; "
               "echo -n 'env files left: '; ls /tmp/opencode/topup-wpcli/env-*.env 2>/dev/null | wc -l; "
               "echo -n 'phar files left: '; ls -1 /tmp/opencode/topup-wpcli/*.phar | wc -l; "
               "sha256sum /tmp/opencode/topup-wpcli/wp-cli-2.7.1.phar"]),
]
out = os.path.join(RUN, "scripts", "rows-phaseF.json")
json.dump(rows, open(out, "w"), indent=1)
print("wrote", out, len(rows))
