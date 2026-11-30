#!/usr/bin/env python3
"""D-107 restore step — delete the probe's comment and verify the clone is clean.

The D-107 probe (`CVE-2015-3440` ``probe_comment_content_full``) posts **one**
comment carrying the marker payload ``D107COLUMNPROBE…TAILEND``.  The scanner
cannot delete it (Arm U is unauthenticated and the comment is pending, so there is
no HTTP delete path); the restore is an evaluator-side lab step (D-092 §7:
snapshot → probe → cleanup → verify).  This tool performs exactly that cleanup:

1. ``--read``   — read the stored row **before** deleting it: ``LENGTH``, the tail
   marker and ``comment_approved``.  This is the definitive "stored in full" read
   (``runtime.state_changing.stored_in_full``); the HTTP 302 alone is only an
   acceptance signal.
2. ``--delete`` — ``DELETE FROM <prefix>comments WHERE comment_content LIKE
   '<marker>%'`` — exactly the rows this probe created.
3. ``--verify`` — ``SELECT COUNT(*)`` must be ``0`` before the clone is reused.

Nothing runs unless ``--execute`` is given: by default the tool prints the SQL and
the exact argv (a dry run), so the operator can review it first.  The DB password
is **never** on a command line: ``docker exec -e <NAME>`` forwards the host
variable into the container and ``mariadb`` reads ``MYSQL_PWD`` from its own
environment (the Arm-S ground-truth convention).

Example (lab host, evaluator side)::

    python3 tools/restore_state_change.py \
        --container b3-db --db wp_3440_vuln --user root \
        --password-env MARIADB_ROOT_PASSWORD --read --delete --verify --execute

Exit codes: ``0`` ok, ``3`` the verify read is not clean, ``4`` usage/tool error.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

FUSION_ROOT = Path(__file__).resolve().parents[1]
if str(FUSION_ROOT) not in sys.path:
    sys.path.insert(0, str(FUSION_ROOT))

from runtime.state_changing import (  # noqa: E402
    CHECK_ID,
    CVE_ID,
    delete_sql,
    mariadb_argv,
    read_sql,
    restore_descriptor,
    stored_in_full,
    verify_sql,
)

__all__ = ["build_plan", "execute_plan", "parse_rows"]


def build_plan(*, container: str, db: str, user: str, password_env: str,
               table_prefix: str = "wp_", docker: str = "docker") -> dict:
    """The three statements and their argv, without running anything."""
    restore = restore_descriptor(CVE_ID, CHECK_ID, table_prefix=table_prefix)
    if not restore:
        raise SystemExit("no restore descriptor for the D-107 probe")
    statements = {
        "read": read_sql(restore),
        "delete": delete_sql(restore),
        "verify": verify_sql(restore),
    }
    return {
        "restore": restore,
        "db": db,
        "statements": statements,
        "argv": {
            name: mariadb_argv(container=container, user=user, sql=sql,
                               password_env=password_env, docker=docker)
            for name, sql in statements.items()
        },
    }


def parse_rows(stdout: str) -> list:
    """``mariadb -N`` output -> rows of tab-separated fields (empty lines dropped)."""
    rows = []
    for line in (stdout or "").splitlines():
        line = line.rstrip("\r")
        if line.strip() == "":
            continue
        rows.append(line.split("\t"))
    return rows


def execute_plan(plan: dict, *, db: str, steps: list, timeout: float = 30.0) -> dict:
    """Run the requested statements; returns ``{step: {rc, stdout, rows, verdict}}``."""
    out = {}
    for step in steps:
        argv = list(plan["argv"][step])
        # ``mariadb -N`` needs the database: append it before ``-e`` so the
        # statement runs against the clone's own schema.
        insert_at = argv.index("-N") + 1
        argv[insert_at:insert_at] = [db]
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        rows = parse_rows(proc.stdout)
        entry = {"step": step, "rc": proc.returncode, "rows": rows,
                 "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()[-400:]}
        if step == "read":
            if proc.returncode != 0:
                entry["verdict"] = {
                    "value": None,
                    "reason": f"the read failed (rc={proc.returncode}); no verdict",
                }
            else:
                first = rows[0] if rows else []
                entry["verdict"] = stored_in_full(
                    first[1] if len(first) > 1 else None,
                    first[2] if len(first) > 2 else None,
                )
        elif step == "verify":
            count = (int(rows[0][0]) if rows and rows[0] and rows[0][0].isdigit()
                     else None)
            entry["count"] = count
            if proc.returncode != 0:
                entry["verdict"] = {
                    "value": None,
                    "reason": f"the verify read failed (rc={proc.returncode})",
                }
            else:
                entry["verdict"] = {
                    "value": (count == 0) if count is not None else None,
                    "reason": ("no marker comment remains" if count == 0
                               else f"{count} marker comment(s) still present"),
                }
        out[step] = entry
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--container", required=True, help="DB container name (e.g. b3-db)")
    parser.add_argument("--db", required=True, help="clone database name (e.g. wp_3440_vuln)")
    parser.add_argument("--user", default="root", help="DB user (default root)")
    parser.add_argument("--password-env", default="MARIADB_ROOT_PASSWORD",
                        help="host env var holding the DB password (never printed)")
    parser.add_argument("--table-prefix", default="wp_", help="table prefix (default wp_)")
    parser.add_argument("--docker", default="docker", help="docker binary")
    parser.add_argument("--read", action="store_true",
                        help="read the stored row first (the 'stored in full' evidence)")
    parser.add_argument("--delete", action="store_true", help="delete the marker comment(s)")
    parser.add_argument("--verify", action="store_true", help="verify 0 marker rows remain")
    parser.add_argument("--execute", action="store_true",
                        help="actually run the statements (default: print them)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    steps = [name for name in ("read", "delete", "verify")
             if getattr(args, name)]
    if not steps:
        steps = ["read", "delete", "verify"]
    plan = build_plan(container=args.container, db=args.db, user=args.user,
                      password_env=args.password_env, table_prefix=args.table_prefix,
                      docker=args.docker)
    if not args.execute:
        payload = {"dry_run": True, "db": args.db, "steps": steps,
                   "statements": {name: plan["statements"][name] for name in steps},
                   "argv": {name: plan["argv"][name] for name in steps},
                   "restore": plan["restore"]}
        print(json.dumps(payload, indent=1, ensure_ascii=False))
        return 0

    result = execute_plan(plan, db=args.db, steps=steps)
    if args.json:
        print(json.dumps(result, indent=1, ensure_ascii=False))
    else:
        for step in steps:
            entry = result[step]
            print(f"[{step}] rc={entry['rc']} rows={entry['rows']} "
                  f"verdict={entry.get('verdict')}")
            if entry["stderr"]:
                print(f"  stderr: {entry['stderr']}")
    failures = [name for name, entry in result.items() if entry["rc"] != 0]
    if failures:
        return 4
    verify = result.get("verify") or {}
    if verify and (verify.get("verdict") or {}).get("value") is False:
        return 3
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
