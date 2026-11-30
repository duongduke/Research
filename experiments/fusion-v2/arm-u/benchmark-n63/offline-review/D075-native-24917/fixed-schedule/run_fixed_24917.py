#!/usr/bin/env python3
"""Fixed-schedule nuclei 24917 round (D-075 pilot, proof-of-dispatch only).

Calls the FROZEN runtime.nuclei_runner.SubprocessNucleiRunner with the pinned
binary + pinned YAML + one approved ingress origin. No code file is edited; this
script only instantiates the runner the assess path uses. Output is a separate
round from the planner-choice assess runs.
"""
import json, os, sys
from pathlib import Path

REPO = Path("/home/walkzz/armu/experiments/fusion-v2")
sys.path.insert(0, str(REPO))

host = sys.argv[1].strip().lower()
out = Path(sys.argv[2]).resolve()
run_id = sys.argv[3]
origin = f"http://{host}:18080"
os.environ["FUSION_V2_INGRESS_ORIGINS"] = origin
os.environ.setdefault("no_proxy", "*"); os.environ.setdefault("NO_PROXY", "*")

import runtime.nuclei_runner as nr

nr.LOOPBACK_HOSTS = tuple(nr.LOOPBACK_HOSTS) + (host,)
runner = nr.SubprocessNucleiRunner(
    binary=Path("/home/walkzz/nuclei-pinned/nuclei"),
    template_path=nr.DEFAULT_TEMPLATE_PATH,
    workdir=out, run_id=run_id, allowed_origin=origin, timeout=60,
)
res = runner.run(target_url=origin + "/", template_id="CVE-2021-24917",
                 assessment_id="fixed-schedule")
print(json.dumps(res, indent=1, default=str))
