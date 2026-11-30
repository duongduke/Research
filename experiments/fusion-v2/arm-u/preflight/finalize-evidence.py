#!/usr/bin/env python3
"""Arm U / D-079.1 — finalise the preflight evidence (workspace side).

Inputs (both produced by the lab run on labtest):
  * preflight-evidence.draft.json — written by ops/preflight-run.sh (every ok:false)
  * ../ops/preflight-plan.json    — the 47 manual items + `expect`

Output:
  * preflight-evidence.json       — final, with `ok` decided per item + `blocker`
  * summary.md                    — token -> item -> check_type -> observed -> expect -> ok

Decision rule (per PREFLIGHT.md §3):
  * concrete `expect`  -> ok = (observed == expect), byte-for-byte after the runner's
    normalisation (trailing whitespace stripped per line);
  * `expect: null` (the 8 Roundcube items) -> ok only if the effective wiring matches
    the case dossier (db=armu_<token>, imap=imap:3143, smtp=imap:3025) AND imap_tcp=1.

`observed` is copied verbatim from the draft; the `ok` flag is never inferred from a
command's exit code alone.  `blocker` explains every ok:false item.

Run:  python3 finalize-evidence.py
"""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
OPS = HERE.parent / "ops"

BLOCKERS = {
    "9k3::version": (
        "no clone: container armu-9k3 and DB armu_9k3 do not exist. Case 9k3 "
        "(CVE-2019-6341__unresolved) is status=pending / 'no GT (D-024)' in "
        "plan-phase2 and was never cloned; it is NOT one of the 65 scored cases."
    ),
    "9k3::config": (
        "no clone: DB armu_9k3 does not exist (case 9k3 = CVE-2019-6341__unresolved, "
        "pending/no-GT, never cloned; not one of the 65 scored cases)."
    ),
    "38d::config": (
        "plan command targets field.storage.node.*, but the fixture lives on the field "
        "instance: field.field.node.article.field_unsafe_file.settings.file_extensions="
        "'png php' (verified). State is correct; the plan/gate command must be fixed "
        "before fold-in. See supplementary-drupal-field-config.txt."
    ),
    "mcv::config": (
        "plan command targets field.storage.node.*, but the fixture lives on the field "
        "instance: field.field.node.article.field_unsafe_file.settings.file_extensions="
        "'png php' (verified). State is correct; the plan/gate command must be fixed "
        "before fold-in. See supplementary-drupal-field-config.txt."
    ),
    "584::config": (
        "litespeed-cache 6.3.0.1 installed but NOT active (active_plugins lacks it) and "
        "litespeed.conf.crawler is empty (off). Clone DB is a faithful dump of the b2 "
        "source DB, which is itself in this post-repro state. crawler_on case state is "
        "NOT present. State not modified. Blocker per PREFLIGHT.md §1 (D-079.4)."
    ),
    "wvn::config": (
        "litespeed-cache 6.4 installed but NOT active (active_plugins lacks it) and "
        "litespeed.conf.crawler is empty (off). Clone DB is a faithful dump of the b2 "
        "source DB, which is itself in this post-repro state. crawler_on case state is "
        "NOT present. State not modified. Blocker per PREFLIGHT.md §1 (D-079.4)."
    ),
    "285::config": (
        "wp-file-manager 6.0 installed but inactive; plan expects active. The 25213 "
        "dossier's P2 is 'connector.minimal.php reachable (file exists)', which does not "
        "require activation -> researcher decision (activate plugin vs relax expect)."
    ),
    "m3s::config": (
        "wp-file-manager 8.0.6 installed but inactive; plan expects active. Same 25213 "
        "P2 note as 285::config -> researcher decision."
    ),
    "ay4::config": (
        "elementor 3.5.6 + essential-addons-for-elementor-lite 5.7.2 installed but both "
        "inactive; the 32243 dossier P2 requires Elementor active (and EA active for the "
        "endpoint) -> real case-state blocker."
    ),
    "kwf::config": (
        "elementor 3.5.6 + essential-addons-for-elementor-lite 5.7.1 installed but both "
        "inactive; the 32243 dossier P2 requires Elementor active (and EA active for the "
        "endpoint) -> real case-state blocker."
    ),
}

ROUNDCUBE_TOKENS = ["8a9", "a4g", "c4e", "e5d", "g6p", "nnc", "s75", "v5c"]
for _t in ROUNDCUBE_TOKENS:
    BLOCKERS[f"{_t}::config"] = (
        "imap_tcp=0: host 'imap' does not resolve on armu-phase2-net (GreenMail "
        "b4-imap/pilot-imap are attached only to b4-net/pilot-net). Effective wiring "
        f"matches the dossier (db=armu_{_t}, imap=imap:3143, smtp=imap:3025) but the "
        "mail backend is unreachable. Blocker per PREFLIGHT.md §2. See "
        "supplementary-roundcube-reachability.txt."
    )


def norm(value) -> str:
    text = "" if value is None else str(value)
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def main() -> int:
    draft = json.loads((HERE / "preflight-evidence.draft.json").read_text(encoding="utf-8"))
    plan = json.loads((OPS / "preflight-plan.json").read_text(encoding="utf-8"))
    entries = {e["evidence_key"]: e for e in plan["entries"]}

    final = {}
    for key, ev in draft.items():
        entry = entries[key]
        expect = entry.get("expect")
        observed = ev["observed"]
        if expect is None:
            # Roundcube: wiring must match the dossier AND the IMAP backend must be reachable.
            want = f"db=armu_{entry['token']} imap=imap:3143 smtp=imap:3025 imap_tcp=1"
            ok = norm(observed) == want
        else:
            ok = norm(observed) == norm(expect)
        rec = {
            "observed": observed,
            "expect": expect,
            "ok": ok,
            "evidence_ref": ev["evidence_ref"],
            "check_type": ev["check_type"],
            "case_id": entry["case_id"],
            "item": entry["item"],
            "command": ev["command"],
            "rc": ev["rc"],
            "collected_at_utc": ev["collected_at_utc"],
        }
        if not ok:
            rec["blocker"] = BLOCKERS.get(
                key, "observed value does not match the plan's expect"
            )
        final[key] = rec

    missing = set(entries) - set(final)
    extra = set(final) - set(entries)
    if missing or extra:
        raise SystemExit(f"ERROR: plan/evidence mismatch missing={sorted(missing)} extra={sorted(extra)}")

    out = HERE / "preflight-evidence.json"
    out.write_text(json.dumps(final, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    ok_n = sum(1 for v in final.values() if v["ok"])
    rows = []
    for key in sorted(final, key=lambda k: (final[k]["case_id"], final[k]["item"])):
        rec = final[key]
        tok, item = key.split("::")
        obs = " / ".join(rec["observed"].splitlines()) or "(empty)"
        exp = "null (dossier)" if rec["expect"] is None else " / ".join(str(rec["expect"]).splitlines())
        status = "ok" if rec["ok"] else "**NOT OK**"
        blk = rec.get("blocker", "")
        rows.append(f"| `{tok}` | {item} | {rec['check_type']} | {obs} | {exp} | {status} | {blk} |")

    summary = f"""# Arm U / D-079.1 preflight — evidence summary

> **EVALUATOR-SIDE ONLY.** SSH / `docker exec` / DB reads on the labtest clones.
> Nothing here (hostnames, clone names, DB names, build/state) may be given to the
> scanner (D-076/D-079). No benchmark was run.

- Date: 2026-11-07 · host `labtest` · loopback only · source fixtures untouched
- Items: **{len(final)}** (14 version + 33 config) · **ok {ok_n}** · **not-ok {len(final) - ok_n}**
- Method: `ops/preflight-run.sh` per `check_type`; `ok` decided by
  `finalize-evidence.py` (observed == plan `expect`; for the 8 `expect:null`
  Roundcube items the dossier wiring **and** `imap_tcp=1` are required).
- Raw per-item evidence: `arm-u/preflight/<token>-<item>.txt`;
  machine-readable map: `arm-u/preflight/preflight-evidence.json`
  (draft from the runner kept as `preflight-evidence.draft.json`).

## Priority — CVE-2024-28000 (`wvn`, `584`)

`wp option` / DB read returned **`plugin=inactive crawler=0` on both clones**
(expect `plugin=active crawler=1`) → **both items NOT OK, blocker for D-079.4**.

- `litespeed-cache` is installed (6.3.0.1 on `584`, 6.4 on `wvn`) but is **not in
  `active_plugins`**; `litespeed.conf.crawler` exists with an **empty value**
  (`''` ⇒ off by the check's own truth table). `litespeed.router.hash=XtUkDq`
  is left over from the original reproduction.
- The clone DB is a full `mariadb-dump` of the b2 source DB; the **source stack
  itself is in this post-repro state** (same `active_plugins`, same empty crawler).
  So this is not a clone-only divergence.
- State was **not modified** (no `wp plugin activate`, no crawler option write).

## Blockers ({len(final) - ok_n} items)

| items | cause |
|---|---|
| `584::config`, `wvn::config` | LiteSpeed plugin inactive + crawler option off (above) |
| `8a9/a4g/c4e/e5d/g6p/nnc/s75/v5c::config` | `imap_tcp=0` — host `imap` not resolvable on `armu-phase2-net`; GreenMail `b4-imap`/`pilot-imap` live only on `b4-net`/`pilot-net` |
| `285::config`, `m3s::config` | `wp-file-manager` installed but inactive (plan expects active) |
| `ay4::config`, `kwf::config` | Elementor + Essential Addons installed but inactive (32243 P2 requires Elementor active) |
| `38d::config`, `mcv::config` | **plan-command defect**, not a state defect: `field.storage.node.*` does not hold the extension list; `field.field.node.article.field_unsafe_file.settings.file_extensions='png php'` is present and correct |
| `9k3::version`, `9k3::config` | no clone at all (`armu-9k3` / `armu_9k3` absent) — case is `pending`/no-GT, not one of the 65 scored |

## Additional observations (not plan items, for the researcher)

- Every clone derived from the b2 stack shares one `active_plugins` list
  (`ultimate-member`, `woocommerce-payments`, `woocommerce`). Consequences beyond
  the gated items: `w33`/`w8p` (CVE-2019-10692, `wp-google-maps`) also have the
  plugin **inactive**, while the 10692 dossier's P2 says "plugin active" — that
  state is **not gated** by any preflight item. `3sd`/`xfw` (Ultimate Member) and
  `2sv`/`ezf` (WooCommerce Payments) do have their plugin active.
- `topup-*` clones (`amh`/`s8k`/`24w`) and `brepl-*` (`gqv`/`mvz`) match their
  declared plugin states.

## Reproduce

```bash
# on labtest, from the workspace ops/ directory (copied to ~/armu-phase2/ops)
set -a; . ~/armu-phase2/lab.env; set +a
export ARMU_CLONE_ROOT=$HOME/armu-phase2
export ARMU_INGRESS_CONF=$HOME/armu-phase2/nginx-ingress-all.conf
# start only the clones needed by exec-based checks (DB/CLI groups do not need the app container)
for t in 38d 7fq 9j6 bpv dnw epb gc9 mcv tp8 xem 4ss 4ta 8a9 a4g c4e e5d g6p nnc s75 v5c; do
  ./case-gate.sh "$t" start; done
./preflight-run.sh --priority
./preflight-run.sh --only docker_exec_version,dpkg_version,file_sha
./preflight-run.sh --only roundcube_config,db_query,drupal_field_config
./preflight-run.sh --only wpcli_plugin_list,wpcli_plugin_header,wpcli_user_role
```

`preflight-run.sh` never writes `ok:true`; the final flags come from
`finalize-evidence.py` (this directory). No `gate-spec.json` change and no
`resolve-manual.py` run were performed.

## Per-item table

| token | item | check_type | observed | expect | ok | blocker |
|---|---|---|---|---|---|---|
{chr(10).join(rows)}
"""
    (HERE / "summary.md").write_text(summary, encoding="utf-8")

    print(f"wrote {out}")
    print(f"wrote {HERE / 'summary.md'}")
    print(f"items {len(final)}  ok {ok_n}  not-ok {len(final) - ok_n}")
    for k in sorted(final):
        if not final[k]["ok"]:
            print(f"  NOT-OK {k}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
