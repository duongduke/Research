#!/usr/bin/env python3
"""Generate the VM-side row specs for the WP-CLI top-up run (local, workspace side).

Writes scripts/rows-phaseA.json (discovery + tool pin),
scripts/rows-phaseB-<cluster>.json (DB guard + reads) into the run directory.
"""
import json
import os

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHAR_VM = "/tmp/opencode/topup-wpcli/wp-cli-2.7.1.phar"

CASES = {
    "C20": dict(case="CVE-2019-8942__vuln", ctr="b0-wp-8942-vuln", tree="/home/labtest/batch0-lab/wordpress/8942-vuln",
                image="sha256:871ae0ebe72e7eef309bf2b2b9a33ddaba19410a0b3b487b83a7b0252681659a",
                php="7.2.13", net="batch0-net", db="b0-db", dbname="wp_8942_vuln", env=None, actor="author",
                caps=["upload_files", "edit_posts"]),
    "C21": dict(case="CVE-2019-8942__fixed", ctr="b0-wp-8942-fixed", tree="/home/labtest/batch0-lab/wordpress/8942-fixed",
                image="sha256:33da10a3c3fbf52a815612c9a3688d020b4c3ebcd5c6dff4dbe9ae55bed6cd5b",
                php="7.2.13", net="batch0-net", db="b0-db", dbname="wp_8942_fixed", env=None, actor="author",
                caps=["upload_files", "edit_posts"]),
    "C22": dict(case="CVE-2021-29447__vuln", ctr="b0-wp-29447-vuln", tree="/home/labtest/batch0-lab/wordpress/29447-vuln",
                image="sha256:0632e5687c1365d635e38a850456349972b3f8e8f039a98f6453e3115340b131",
                php="8.0.3", net="batch0-net", db="b0-db", dbname="wp_29447_vuln",
                env="/tmp/opencode/topup-wpcli/env-29447-vuln.env", actor="author", caps=["upload_files"]),
    "C23": dict(case="CVE-2021-29447__fixed", ctr="b0-wp-29447-fixed", tree="/home/labtest/batch0-lab/wordpress/29447-fixed",
                image="sha256:fb3de10a201997be88ef562fe470552334acef18ca92a01873cdd0ee821aa014",
                php="8.0.6", net="batch0-net", db="b0-db", dbname="wp_29447_fixed",
                env="/tmp/opencode/topup-wpcli/env-29447-fixed.env", actor="author", caps=["upload_files"]),
    "C24": dict(case="CVE-2023-5798__vuln", ctr="brepl-wp-vuln", tree="/home/labtest/brepl-lab/wordpress/vuln",
                image="sha256:43693c77589bcad6f6babe86fa14728a19224445ff883c4dbf8660d260dd547b",
                php="8.2.27", net="brepl-net", db="brepl-db", dbname="wp_assist_vuln",
                env="/tmp/opencode/topup-wpcli/env-brepl-vuln.env", actor="editor", caps=["edit_others_posts"]),
    "C25": dict(case="CVE-2023-5798__fixed", ctr="brepl-wp-fixed", tree="/home/labtest/brepl-lab/wordpress/fixed",
                image="sha256:43693c77589bcad6f6babe86fa14728a19224445ff883c4dbf8660d260dd547b",
                php="8.2.27", net="brepl-net", db="brepl-db", dbname="wp_assist_fixed",
                env="/tmp/opencode/topup-wpcli/env-brepl-fixed.env", actor="editor", caps=["edit_others_posts"]),
    "C1": dict(case="CVE-2019-10692__vuln", ctr="b2-wp-v", tree="/home/labtest/batch2-lab/wordpress/v",
               image="sha256:7e46cf3373751b6d62b7a0fc3a7d6686f641a34a2a0eb18947da5375c55fd009",
               php="7.4.33", net="b2-net", db="b2-db", dbname="wp_b2_v",
               env="/tmp/opencode/topup-wpcli/env-b2-v.env", actor=None, caps=[]),
    "C2": dict(case="CVE-2019-10692__fixed", ctr="b2-wp-f", tree="/home/labtest/batch2-lab/wordpress/f",
               image="sha256:7e46cf3373751b6d62b7a0fc3a7d6686f641a34a2a0eb18947da5375c55fd009",
               php="7.4.33", net="b2-net", db="b2-db", dbname="wp_b2_f",
               env="/tmp/opencode/topup-wpcli/env-b2-f.env", actor=None, caps=[]),
}


def helper(case_key, suffix, args, timeout=300, note=None, mounts_extra=()):
    c = CASES[case_key]
    mounts = [f"{c['tree']}:/var/www/html:ro", f"{PHAR_VM}:/opt/wp-cli.phar:ro"] + list(mounts_extra)
    name = "rq-topup-" + case_key.lower() + "-" + suffix
    return dict(kind="helper",
                record_id=None,
                helper=dict(image=c["image"], name=name, network=c["net"], user="33",
                            mounts=mounts, env_file=c["env"], args=args),
                timeout=timeout, note=note)


def host(argv, timeout=300, note=None, state_effect=None, record_id=None):
    return dict(kind="host", argv=argv, timeout=timeout, note=note,
                state_effect=state_effect, record_id=record_id)


def state_gate(name, containers, note):
    inner = "; ".join([
        "for c in %s; do echo \"## $c\"; docker inspect -f "
        "'{{.Id}}|{{.Image}}|{{.State.Status}}|{{.Created}}|{{json .Mounts}}|{{json .NetworkSettings.Ports}}|{{json .NetworkSettings.Networks}}' $c; echo; done"
        % " ".join(containers)
    ])
    return host(["sh", "-c", inner], note=note)


phaseA = []

# --- A1..A4 state gates (read-only inspect; stopped containers included) -------
phaseA.append(dict(state_gate("x", ["b2-wp-v", "b2-wp-f", "b2-db"], None),
                   record_id="CVE-2019-10692__state_gate__standalone__20261029T1630Z",
                   note="inspect app pair + DB for C1/C2 (app instances running; plugin state read separately)"))
phaseA.append(dict(state_gate("x", ["b0-wp-8942-vuln", "b0-wp-8942-fixed", "b0-db"], None),
                   record_id="CVE-2019-8942__state_gate__standalone__20261029T1630Z",
                   note="inspect app pair + DB for C20/C21 (both app containers exited at read time)"))
phaseA.append(dict(state_gate("x", ["b0-wp-29447-vuln", "b0-wp-29447-fixed", "b0-db"], None),
                   record_id="CVE-2021-29447__state_gate__standalone__20261029T1630Z",
                   note="inspect app pair + DB for C22/C23 (both app containers exited at read time)"))
phaseA.append(dict(state_gate("x", ["brepl-wp-vuln", "brepl-wp-fixed", "brepl-db"], None),
                   record_id="CVE-2023-5798__state_gate__standalone__20261029T1630Z",
                   note="inspect app pair + DB for C24/C25 (both app containers exited at read time)"))

# --- A5 tree identity (host-side, read-only) ----------------------------------
tree_cmd = r'''
for d in /home/labtest/batch0-lab/wordpress/8942-vuln /home/labtest/batch0-lab/wordpress/8942-fixed \
         /home/labtest/batch0-lab/wordpress/29447-vuln /home/labtest/batch0-lab/wordpress/29447-fixed \
         /home/labtest/brepl-lab/wordpress/vuln /home/labtest/brepl-lab/wordpress/fixed \
         /home/labtest/batch2-lab/wordpress/v /home/labtest/batch2-lab/wordpress/f; do
  echo "## $d"
  echo -n "realpath: "; readlink -f "$d"
  echo -n "core: "; grep -m1 "\$wp_version =" "$d/wp-includes/version.php"
  echo -n "db_name: "; grep -m1 "DB_NAME" "$d/wp-config.php" | sed -E "s/.*DB_NAME.,[[:space:]]*//"
  echo -n "prefix: "; grep -m1 "table_prefix" "$d/wp-config.php" | sed -E "s/.*=[[:space:]]*//"
  echo -n "db_host: "; grep -m1 "DB_HOST" "$d/wp-config.php" | sed -E "s/.*DB_HOST.,[[:space:]]*//"
  for p in "$d"/wp-content/plugins/*/; do
    slug=$(basename "$p")
    main=$(grep -rl -m1 "^[[:space:]]*\*[[:space:]]*Plugin Name:" "$p" 2>/dev/null | head -1)
    if [ -n "$main" ]; then
      ver=$(head -40 "$main" | grep -m1 -E "^[[:space:]]*\*[[:space:]]*Version:" | sed -E "s/.*Version:[[:space:]]*//")
      echo "plugin: $slug main=$(realpath --relative-to="$d" "$main") version=$ver"
    else
      echo "plugin: $slug main=NOT_FOUND"
    fi
  done
  ls -la "$d/wp-content/plugins/wp-google-maps" >/dev/null 2>&1 && echo "note: wp-google-maps dir present"
done
'''
phaseA.append(host(["sh", "-c", tree_cmd],
                   record_id="topup__tree_identity__standalone__20261029T1630Z",
                   note="C-01a component identity read from the bind-mounted trees on the host; db password not printed"))

# --- A6 tool pin --------------------------------------------------------------
phaseA.append(host(["sh", "-c",
                    "cd /tmp/opencode/topup-wpcli && ls -l wp-cli-2.7.1.phar wp-cli-2.10.0.phar && "
                    "sha256sum wp-cli-2.7.1.phar wp-cli-2.10.0.phar && sha512sum wp-cli-2.7.1.phar wp-cli-2.10.0.phar"],
                   record_id="topup__tool_pin__standalone__20261029T1630Z",
                   note="PHAR bytes on the VM (identical files copied from the workspace store after official sha512 check)"))

runtime_imgs = [
    ("C20", "871ae0ebe72e"), ("C21", "33da10a3c3fb"), ("C22", "0632e5687c13"),
    ("C23", "fb3de10a2019"), ("C24", "43693c77589b"), ("C1", "7e46cf337375"),
]
for key, short in runtime_imgs:
    phaseA.append(host(["docker", "run", "--rm", "--entrypoint", "php", short, "-v"],
                       record_id=f"{CASES[key]['case']}__runtime_phpv__standalone__20261029T1630Z",
                       note="php -v and extension list from the exact app image digest (no mount, no network)"))


def wp_info(key, short):
    h = helper(key, "wpinfo", ["--info", "--allow-root"], note="wp --info before any bootstrap")
    h["helper"]["image"] = short
    h["helper"]["env_file"] = None
    h["record_id"] = f"{CASES[key]['case']}__tool_runtime__standalone__20261029T1630Z"
    return h


for key, short in runtime_imgs:
    phaseA.append(wp_info(key, short))

with open(os.path.join(RUN, "scripts", "rows-phaseA.json"), "w") as fh:
    json.dump(phaseA, fh, indent=1)
print("phaseA rows:", len(phaseA))
