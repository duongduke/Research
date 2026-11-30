# NOTE — D-107 loopback resolution + the 6340 trusted control pair (2026-11-24)

> Engineer record. **Offline only**: no lab, no API, no nuclei, no benchmark, **no
> commit**, **no mapping/live-contract change** (still `5c9291c5…` / `12f1746f…`), and
> nothing under `config/observation-surfaces/` or the accept-header loader (a parallel
> session owns those).  Two fixes that unblock the two CVEs the targeted re-measure
> (`offline-review/TARGETED-MEASURE-D107-D106-2026-11-23.md` §7) left stuck.

---

## Fix 1 — the loopback admission resolves the hostname (3440)

### Why it was refused

`D-107` says the state-changing comment probe is loopback-only.  The check compared the
**hostname string** to `127.0.0.1`/`localhost`/`::1`, but every Arm-U case is reached
through the ingress hostname `case-<token>.lab.test:18080`, which is mapped to
`127.0.0.1` in the scanner's `/etc/hosts` (the SSH forward).  The probe was therefore
refused with `state_change_not_allowed: origin_not_loopback` on all four 6340 cases and
on `dkg`/`8r5` — a *correct rule* applied to the wrong object (the name, not its address).

### What changed (`runtime/state_changing.py`)

* **`loopback_origin(url, *, resolver=None) -> dict`** — the auditable origin decision:
  `{"ok", "reason", "host", "port", "resolved_ips", "basis"}` with
  `reason ∈ {ok, invalid_url, origin_unresolved, origin_not_loopback}` and
  `basis ∈ {literal, resolved-loopback, None}`.
  - an **IP literal** is decided without a lookup (`127.0.0.1` / `::1` admitted,
    any other literal refused — `basis: literal`, no DNS call);
  - a **hostname** is resolved with `socket.getaddrinfo(host, port, SOCK_STREAM)` and
    admitted only when **every** returned address is loopback
    (`ipaddress.is_loopback`, plus IPv4-mapped `::ffff:127.0.0.1`);
  - a **non-resolving** name (or an empty answer) is `origin_unresolved`;
  - a **mixed** answer (`127.0.0.1` + `10.x`) is refused: "one of the answers is
    loopback" is exactly the rebinding shape, so the rule is *all* or nothing.
* **`RESOLVER`** — a module-level seam (default `_system_resolve`) so tests are
  deterministic and never touch real DNS.  A resolver must return every address and
  raise on failure (a partial answer is not acceptable for an admission decision).
* **`state_changing_probe_authorizes(..., detail=None, resolver=None)`** — unchanged
  `(ok, reason)` signature, fills the origin record into `detail`, and returns the
  precise reason (`origin_not_loopback` / `origin_unresolved`).  Reason list extended
  (`origin_unresolved` added).
* Admission is still **exact**: CVE + check + method + path + wire-body sha256 +
  loopback-resolved origin.  The D-076 ingress allowlist is still required by
  `validate_check_request` (unchanged) — Fix 1 only decides the *loopback* question.

### What is recorded (`adapters/live.py`)

The adapter passes a `detail` dict and records the decision in the
**evaluator-side provenance**: `provenance.json → state_changes.entries[].origin_admission
= {host, port, resolved_ips, basis, reason}`.  A refusal records the same block on the
`failures[]` entry, so an `origin_not_loopback`/`origin_unresolved` decision is auditable
too.  The model-visible observation record is unchanged (still only
`state_changing` + `restore_required`): the ingress hostname/resolution is lab detail.

### Residual risk (recorded, not hidden)

The admission resolves the name **at admission time**; the transport resolves it again
when it connects (this is not IP pinning).  In the lab the mapping is a static
`/etc/hosts` entry (deterministic), so the window is theoretical; a hardened variant
would pin the resolved address into the transport.  Not done here — it would change the
transport contract.

---

## Fix 2 — the trusted control pair for CVE-2019-6340 (6340)

### What was missing and what was captured

D-106's generated `state` check (`GET /jsonapi/node/article` + `Accept:
application/vnd.api+json`) reached the gate and stopped at
`fixture_positive`/`fixture_control` — *"no match fixture declared"* — because
`config/validation-controls/` had no `CVE-2019-6340.json` (the registry held only its
README).  The lab captured the discriminating pair on the non-scored clone
`d106-drupal869-dev` (loopback `127.0.0.1:19120`, `drush pm-enable`/`pm-uninstall
jsonapi`, reverted; `core.extension` hash identical before/after):

| side | request | result |
|---|---|---|
| `positive` | `GET /jsonapi/node/article`, `Accept: application/vnd.api+json`, unauth | **200** + JSON:API document (`data` + `links` + `jsonapi`, `n_data=2`), 4832 B |
| `negative` | the same request, module uninstalled | **404** + ordinary Drupal HTML page (no JSON), 8236 B |

### Registered artifacts (`config/validation-controls/`)

* `CVE-2019-6340.json` (`178c3dcb…`) — `schema: fusion-v2/draft-control-set-1`,
  `claim_kind: state`, `packet_kind: development-capture`, `controls: {positive,
  negative}`; both `kind: capture`, `test_double: false`, a provenance block
  (`collected_from`, `collected_at_utc` 04:58:03Z / 04:58:07Z,
  `independent_expected`, the lab dir + the lab `body`/`headers` sha256) and a
  completeness block.  The declared request is the candidate's effective request
  (`GET`, `/jsonapi/node/article`, no query, no body, `Accept:
  application/vnd.api+json` — a media type, not a credential).
* `captures/CVE-2019-6340/positive-…raw.txt` (`602cce68…`) and
  `negative-…raw.txt` (`fb723749…`) — the lab's `response.head` concatenated
  **verbatim** with its `response.body` (CRLF headers, blank line, body).  A test
  re-reads the lab files and asserts byte equality, so the stored captures cannot
  drift from the cited evidence.
* `README.md` — the "EMPTY, on purpose" state section replaced with the one registered
  pair (the rule itself is unchanged).

The independent expectation is what makes this a *trusted* control rather than a
capture of our own draft: the module state was read with `pm-info jsonapi` and the
`core.extension` row hash (before/after), the response shape with an independent
token scan of the whole body (`token_checked`: `"data"`×11 / `"links"`×14 /
`top_keys=data,jsonapi,links` vs `0/0/valid_json=no`), before any generated check
existed.

### What it changes at the gate

`find_control_set("CVE-2019-6340")` is found, so `draft_template` injects
`rq_c1.controls` and `gate_draft` runs the **claim-type oracle** instead of the legacy
fixture pair:

| check | result |
|---|---|
| `controls_claim_kind` | ok — `state`: positive/negative = condition present/absent |
| `claim_condition_state` | ok — positive (200 + `data`) recognised, negative (404) not |
| `fixture_positive`/`fixture_control` | **not evaluated at all** (the pre-fix failure is gone) |
| verdict | **`passed`** |
| attestation | `trusted: true`, `scope: "attested"`, `control_kinds: ["capture"]`, control-set hash bound |

`evaluate_draft_for_plan` (the coordinator's call) returns `attested: true` for the same
draft, i.e. the generated candidate is no longer `validation_rejected/missing_fixture`.
Nothing else moves: the draft still needs its own admission/native scope before any
dispatch, and the control proves the deployment **state**, never the CVE label.

Scope note: the pair is on `/jsonapi/node/article` — the route the lab measured as
readable unauthenticated.  The bare `/jsonapi` entry point answers 406 unauth and 200
only with credentials, so it is **not** the control and not the surface.

---

## Files changed (this round)

| file | sha256 |
|---|---|
| `runtime/state_changing.py` (loopback resolution + audit + reason) | `32941645…` |
| `adapters/live.py` (origin admission recorded on the state-change entry/failure) | `80d9c679…` |
| `config/validation-controls/CVE-2019-6340.json` (**new**) | `178c3dcb…` |
| `config/validation-controls/captures/CVE-2019-6340/positive-…raw.txt` (**new**) | `602cce68…` |
| `config/validation-controls/captures/CVE-2019-6340/negative-…raw.txt` (**new**) | `fb723749…` |
| `config/validation-controls/README.md` (state section) | `d9d141fa…` |
| `tests/test_phase50_3440_content_column.py` (9 resolver/admission tests) | `cdfbd7f7…` |
| `tests/test_phase51_d106_control_pair.py` (**new**, 11 tests) | `09ac2a77…` |

Mapping (`5c9291c5…`) and the live contract (`12f1746f…`) are **unchanged**.

## Tests

* `test_phase50…` — **44 passed** (35 + 9): a hostname resolving to `127.0.0.1` is
  admitted with the resolved IP and `basis: resolved-loopback`; a non-loopback
  resolution, a mixed resolution and a non-resolving name are refused
  (`origin_not_loopback` / `origin_unresolved`); `::1` and `::ffff:127.0.0.1` are
  loopback; a non-loopback *literal* is refused without a lookup; and the adapter-level
  test reproduces the campaign topology (`case-dkg.lab.test:18080` + the D-076
  allowlist) end to end, recording `resolved_ips: ["127.0.0.1"]`, plus the refusal path
  with the resolved address on the failure entry.
* `test_phase51…` — **11 passed**: registry found/pinned, captures are the lab
  `head+body` verbatim with the cited lab hashes, the declared request is the effective
  request incl. `Accept`, the gate passes with the oracle (positive 200 + `data`
  recognised, negative 404 not, trusted/attested, `["capture"]`), the pre-fix
  `missing_fixture` shape reproduced without the registry, the pair discriminates (a
  check that also fires on the 404 is rejected), a control captured for another request
  is rejected, and a tampered capture fails its hash pin.
* Full suite (**2026-11-24, 607 s**): **1063 passed / 3 failed** — the 3 known pin-drift
tests (`test_phase27` manifest hashes, `test_phase29` 1d code pins, `test_phase29` 2g
builder reproducible).  No functional failure.  The d099 manifest also pins
`config/validation-controls/README.md` as a provenance input, so the next revision must
re-pin that doc plus `state_changing.py`/`adapters/live.py` and add the new control files.

## Open / next

1. **Scanner sync** before the next measured run: `runtime/state_changing.py`,
   `adapters/live.py`, the whole `config/validation-controls/` tree (JSON + captures +
   README) — the campaign passes no `--validation-controls-dir`, so the registry default
   is used.
2. **Re-measure** `dkg`/`8r5` (3440) and `dnw`/`7fq`/`gc9`/`9j6` (6340) under `v2-on`:
   3440 should now dispatch the comment probe (admitted via the resolved origin) and
   restore; 6340's draft should pass the gate and reach admission — whether it is
   admitted/dispatched then depends on the native scope, and whether the verdict moves
   is a measurement.
3. **Manifest**: d099 still describes the pre-D-107 code/mapping; the next revision must
   re-pin `state_changing.py`, `adapters/live.py` and add the validation-controls files
   to the provenance inputs.
4. The 3440 restore must still run **between profiles** (a leftover marker comment makes
   the next POST a duplicate/flood 500) — unchanged from D-107.
