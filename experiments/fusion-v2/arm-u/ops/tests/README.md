# `ops/tests/` — local smoke tests (no VM, no Docker, no network)

`smoke.sh` exercises `../case-ops.sh` and `../scan-labels.sh` against stubbed
`docker` / `curl`, so the F1–F3 behaviour can be checked in the workspace:

```bash
bash experiments/fusion-v2/arm-u/ops/tests/smoke.sh
```

It covers:

- `restore` from a dirty state → ready state (ingress URL, plugin active at the
  expected version, `whl_page=rqsecret`, neutral `blogname`), idempotency, and
  the loud sibling-change failure;
- `teardown` → backend-loopback URL + sibling unchanged;
- `verify` → PASS on a ready state, FAIL on `B2 v` / `B2 f` in the home/RSS
  `<title>` or a wrong `blogname`, and exit 3 on an unknown token;
- `scan-labels.sh` → clean PASS, body/feed/title hits, 421 handling, and the
  `ARMU_SCAN_PATTERNS` override.

The stubs are test-only:

| File | Role |
|---|---|
| `stub-docker.sh` | emulates `docker inspect/compose/run` + the few `wp` subcommands |
| `stub-curl.sh` | canned 24917 home / feed / readme / login / options.php responses |

This does **not** replace running `case-ops.sh verify` + `scan-labels.sh` on
`labtest`; it only catches logic regressions in the workspace.

## `case-gate.sh` smoke tests

```bash
bash experiments/fusion-v2/arm-u/ops/tests/smoke-gate.sh       # HTTP check kinds (86 checks)
bash experiments/fusion-v2/arm-u/ops/tests/smoke-evaluator.sh  # evaluator kind + resolve-manual (26 checks)
```

`smoke-gate.sh` uses `stub-gate-docker.sh` / `stub-gate-curl.sh` and exercises
`start|stop|verify|restore|gate` plus the failure paths. It runs against a
fixture copy of `gate-spec.json` in which any D-079.1 `evaluator` gate is
reverted to its pre-resolution `manual` shape, because the docker stub does not
emulate evaluator-side `docker exec` / DB commands (those gates are covered by
`smoke-evaluator.sh` with a synthetic spec). `smoke-evaluator.sh`
checks the D-079.1 `evaluator` check-kind (PASS / wrong value / command error /
null expect / manual still blocks `gate`) and `resolve-manual.py` (converts only
`ok:true`, leaves unverified and conflicted items `manual`, byte-idempotent,
ignores unknown evidence keys). It also checks that `build_gate_spec.py --check`
accepts a resolved `evaluator` gate and rejects one without a confirmed
`expect`.
