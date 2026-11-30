# NOTE — D-107: bounded state-changing comment probe for `p_content_column_is_text_64k` (2026-11-23)

> Engineer record. **Offline only**: no lab, no API, no nuclei, no benchmark, **no
> commit**. Implements **D-107 (ACCEPTED 2026-11-23)** — design + code + mapping
> amendment + live contract + restore tooling + tests. The lab has **not** captured
> this probe yet, so the mapping status stays `pending` (G7 keeps the claim Unknown).

Files touched (all offline): `runtime/state_changing.py` (new),
`adapters/live.py`, `cli.py`, `runtime/policy.py` (docstring pin only),
`adapters/knowledge.py` (mapping pin), `config/evidence-contracts-live.json` (+ new
`config/evidence-contracts-live-v5.json` history copy),
`notes/collector-mapping-30cve.md` (+ new archive),
`tools/restore_state_change.py` (new), `tests/test_phase50_3440_content_column.py`
(new), `tests/test_phase48_mapping_amendment.py`, `tests/test_phase14_…`,
`tests/test_phase13/9/15/16/17/18/19/20/28/39/47` (pin/version updates),
`experiments/methods/{harness,build_inputs}.py` and the campaign builder (mapping pin).

---

## 1. Design — what can actually be observed, and what was chosen

### 1.1 What the artefacts say

* Mapping (D-105 revision): `p_content_column_is_text_64k` = "comment_content là MySQL
  TEXT (cắt 64 KB)", `kind: precondition`, inside
  `path_comment_stored_xss.all_of = [p_comments_open_on_post, p_content_column_is_text_64k]`,
  and `observable: false` / `note: "schema/DB = ground truth; không có tín hiệu HTTP trước PoC"`.
* Case README (`experiments/26cve/CVE-2015-3440/README.md`): the **reproduction** posts a
  ~70 KB comment, **approves it via wp-cli** (ground-truth step), then renders the page in
  headless Chromium; DB state `len=65535` on the vulnerable build, absent on the fixed build
  (the fixed build answers HTTP 500 and stores nothing).
* Arm-S ground truth (`experiments/arm-s/arm-s-collect-1-2026-10-29/records/CVE-2015-3440__*/p_content_column_is_text_64k`):
  `information_schema` says `text` / `65535` on **both** the vulnerable and the fixed
  deployment. So this condition is a *deployment-schema* fact, true on both sides of the
  case pair; the label difference comes from the 4.2.1 fix, not from the column.

### 1.2 The WP 4.2 moderation reality (why the obvious reads do not work)

A first-time unauthenticated commenter is **pending** under the WordPress defaults
(`comment_whitelist = 1`, `comment_moderation`), so:

* the post page does **not** render the comment for an unauthenticated observer, and
  WP has no "view your own pending comment" route for an anonymous commenter;
* there is **no** follow-up GET that reads the stored `comment_content` back;
* the "awaiting moderation" notice is not a guaranteed unauth response either.

So "stored in full" **cannot be read over HTTP** in the cohort's default state. That is
exactly the "moderation-pending" limitation D-107 asked to record honestly.

### 1.3 Chosen read (Option: insert-acceptance + evaluator-side DB read)

| layer | evidence | who sees it |
|---|---|---|
| scanner (HTTP) | `POST /wp-comments-post.php` with a **312-char** benign payload (marker prefix `D107COLUMNPROBE`, 290 filler, tail `TAILEND`). `302` + `Location: …#comment-<id>` ⇒ the row was **inserted** without a data-too-long error. Under a strict-mode MySQL/MariaDB a 255-byte `VARCHAR` refuses that payload, so acceptance rules the 255-byte column out. | worker gets the redacted excerpt; the claim stays `Unknown` while `validation.status=pending` |
| evaluator (DB) | `SELECT comment_ID, LENGTH(comment_content), RIGHT(comment_content,7), comment_approved` on the marker row: `LENGTH=312` **and** tail `TAILEND` ⇒ **stored in full** (`runtime/state_changing.py::stored_in_full`) | restore/verify step only; never in a model payload |

`false_when` is the **only specific refusal signal**: a `5xx` whose body names
`Data too long for column`. Everything else (comments closed, duplicate, flood, generic
`wp_die`, a theme-rendered notice, an off-origin redirect) is `ambiguity_when` → `Unknown`.

### 1.4 Honest limits (for the researcher + lab)

1. **Acceptance ≠ read-back.** A *non-strict* `VARCHAR(255)` would silently truncate and
   still answer `302`; the probe would then wrongly claim "not a 255-byte column". The DB
   read in the same restore step is what makes the capture decisive, and it is what the
   promotion decision must cite (D-105 protocol).
2. **TEXT vs MEDIUMTEXT/LONGTEXT is not distinguished.** The probe establishes "the column
   accepts a >255-char payload in full", which is the counter-state D-107 names; it does not
   measure the 65 535-byte cap itself.
3. **Strict-mode premise.** The inference assumes the cohort DB refuses an over-long
   `VARCHAR` (MariaDB 10.11 default `STRICT_TRANS_TABLES`). The case README notes the DB
   *truncated* a `TEXT` overflow with a warning in this stack — so the lab should verify the
   premise with a control column (`ALTER TABLE … comment_content VARCHAR(255)` on a
   throw-away clone) rather than assume it.
4. **`#comment-<id>` in the Location is a WP-version assumption** (WP 4.2 `get_comment_link`
   + `#comment-<id>`). The lab capture must confirm it; if 4.2 omits the fragment the
   `true_when` needs an amendment (the `302` alone is not enough).
5. **Flood/duplicate window (15 s).** A leftover marker comment turns the next POST into a
   duplicate/flood `500` — a false negative. The restore must run **between profiles**, not
   only between campaigns.
6. **Post dependency.** `comment_post_ID=1` must be a published post with comments open —
   the same post `probe_comment_form` (D-105) observes. If comments are closed the POST
   answers a generic `5xx` (ambiguous by design).

---

## 2. Implementation

### 2.1 `runtime/state_changing.py` (new, pure functions)

* payload/body single source of truth: `PAYLOAD` (312 chars), `BODY` (406 bytes),
  `WIRE_BODY_SHA256 = 2d8b0246…`, `TABLE_NAME`;
* `STATE_CHANGING_PROBE_ALLOWANCE` — **one** entry, `CVE-2015-3440` ×
  `probe_comment_content_full`: method/path, `body_sha256`, `body_bytes`,
  `loopback_only: true`, `state_changing: true`, `max_requests: 1`, and the `restore`
  descriptor (marker/tail/table/`delete_sql`/`verify_sql`/`read_sql`/`expected_after`);
* `state_changing_probe_authorizes(...)` — exact method, exact path, **wire-body sha256**
  and a loopback origin (the D-076 ingress allowlist is *not* enough for a state change);
  returns `(ok, reason)` with `no_allowance` / `not_state_changing` /
  `method_not_allowed` / `path_not_allowed` / `body_not_allowed` / `origin_not_loopback`;
* `read_state_change_response(status, body, location)` — the scanner-side read
  (`True` / `False` / `None` + the reason and `basis`);
* `stored_in_full(length, tail)` — the evaluator-side read; rejects a 255-byte cut, a
  shorter truncation, a missing/mismatched tail and an over-long anomaly;
* `delete_sql` / `verify_sql` / `read_sql` / `mariadb_argv` — identifier-validated SQL and
  a `docker exec -e <NAME> … mariadb` argv where the password is **never** in argv.

### 2.2 `adapters/live.py`

* **Admission before the socket** (inside `lookup`, before `validate_check_request`):
  a mapping probe with `request.state_changing: true` must have a D-107 allowance, must
  match it byte-for-byte, and may be **attempted once** per `(assessment, check)` — the
  bound is the attempt, so a transport failure (which may still have posted the comment)
  cannot be retried; otherwise the adapter returns `unavailable` with
  `state_change_not_allowed: <reason>` / `state_change_already_executed` and records a
  `policy` failure. A mapping flag with **no** allowance fails closed
  (`state_change_not_allowed: the frozen mapping declares this probe state-changing but no
  D-107 allowance pins its exact request`).
* **Record vs provenance split** (leakage): the model-visible observation record carries
  only `state_changing: true` + `restore_required: true`; the restore descriptor (table,
  marker, SQL — i.e. the schema the probe tests) and the `deterministic_read` stay in
  `_provenance` / `provenance.json`, i.e. evaluator-side. The per-condition record shape is
  unchanged for every other probe (`**{}`).
* `provenance()["state_changes"]` — `{n, entries[], restore_required, restore[], note}`.
* `redirect: evidence` (live contract v6) means the `302` + `Location` is the final
  observation (not followed), which is what makes the `true_when` reachable.

### 2.3 `cli.py`

* the assess report gained `state_changes` (copied from the adapter provenance) so no run
  can be read as "nothing to restore";
* **bug found while wiring it:** the provenance block did
  `list(getattr(adapter, "failures", lambda: [])())` — `LiveAdapter.failures` is a **list
  attribute**, so the call raised `TypeError` and the entire `provenance.json` adapter
  block (provenance + failures + tool records) has been silently `{}` for every
  recon-only run. Replaced by a tiny `_records()` helper that accepts a list *or* a method
  (the WPScan routing adapter's is a method). This is a reporting fix only; it does not
  change any verdict and it explains why earlier tools-off `provenance.json` files were
  empty.

### 2.4 `tools/restore_state_change.py` (new, lab-side)

```
python3 tools/restore_state_change.py --container <db-container> --db <clone-db> \
    --user root --password-env MARIADB_ROOT_PASSWORD --read --delete --verify --execute
```

* dry run by default (prints the SQL + the exact argv);
* `--read` (before the delete) is the "stored in full" capture: `LENGTH`, tail,
  `comment_approved` → `stored_in_full` verdict;
* `--delete` runs `DELETE FROM wp_comments WHERE comment_content LIKE 'D107COLUMNPROBE%'`;
* `--verify` runs `SELECT COUNT(*) …` and must be `0`; exit `3` if not, `4` on a tool error;
* `docker exec -e NAME` forwards the host password variable; no secret on a command line.

**Lab runbook (per profile, before the clone is reused):**
1. `state_tool.py snapshot` (existing campaign step) — unchanged;
2. run the assessment (the probe posts one comment; the report records
   `state_changes.restore_required=true` and the exact cleanup);
3. `tools/restore_state_change.py --read --delete --verify --execute` — capture the DB
   "stored in full" row **and** delete it;
4. `state_tool.py verify` (existing) — the clone equals its snapshot;
5. the restore-ledger row must be `restore_ok=true`. A `verify` count `> 0` means the clone
   must not be reused.

The current `state_tool.py` snapshot/cleanup/verify covers users/passwords/options/files —
**not** comments — which is why step 3 is needed for this probe and must be recorded
separately from the campaign's generic cleanup.

---

## 3. Mapping amendment (D-105 protocol)

* **Leaves changed** (proof in `tests/test_phase50…`): `CVE-2015-3440` →
  `reference.conditions.p_content_column_is_text_64k.observable` `false`→`true` and its
  `note`; **+1 new probe block** `probe_comment_content_full`; the preamble gets a D-107
  block. Nothing else in the 32-CVE mapping differs from the D-105 archive (the structured
  diff is confined to those leaves).
* The other two 3440 probes (`observe_wp_generator`, `probe_comment_form`) are
  **byte-identical** to the D-105 archive (`request`, `interpret`, `validation`).
* `p_content_column_is_text_64k` remains `kind: precondition` inside
  `path_comment_stored_xss.all_of` — **no conclusion-rule change**.
* Status counts: `verified` unchanged, `pending +1` (the new probe has **no** capture yet).
* **Hash chain:** `02eede51…` (D-047 archive) → `611bfb87…` (D-105, now archived at
  `notes/archive/collector-mapping-30cve-D105-611bfb87-superseded-2026-11-23.md`) →
  **`f1524b379484cabfd7c07231b91e8de0169551d9c5bcf04ee78f1378057c96b2`** (live).
* Re-pinned: `adapters/knowledge.py::MAPPING_SHA256`, `experiments/methods/harness.py`,
  `experiments/methods/build_inputs.py`, `arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py`,
  and the mapping-sha pins in tests phase9/13/14/15/16/17/18/19/20/28/39/47/48.

## 4. Live contract v6

* `config/evidence-contracts-live.json` → `fusion-v2/evidence-contracts-live-6`,
  **14 checks**, sha **`12f1746fa843c9bb9aded45a546046614ef1677b72597153c0b655f8cbf1f94c`**;
  the v5 bytes are kept at `config/evidence-contracts-live-v5.json` (`bf2ddee0…`).
* The one added check is `probe_comment_content_full`
  (`assertion: p_content_column_is_text_64k`, `redirect: evidence`,
  `body_required: true`, `otherwise: Unknown`):
  * `true_when`: `(?s)HTTP/1\.[01]\s+30[12378]\b.*?^Location:\s*\S*#comment-\d+`
  * `false_when`: `(?s)HTTP/1\.[01]\s+5\d\d\b.*?Data too long for column`
  * `ambiguity_when`: `(?s)HTTP/1\.[01]\s+(?:200|401|403|404|5\d\d)\b`
* Every other check is byte-identical to v5; `request_overrides`/`probe_additions`
  unchanged. Live-contract sha re-pinned in tests phase15/16/17/18/19/20/28 (+ the
  builder constant), version/n_checks in phase9/13/14.

## 5. Tests

`tests/test_phase50_3440_content_column.py` — **34 passed** (offline). Coverage:
mapping archives/pins/preamble, condition `observable:true`, probe request == the module's
single source of truth (`body` bytes + `wire_body_sha256`), other 3440 probes byte-identical,
structured diff confined, status counts (+1 pending, verified unchanged), only the one
condition became observable; live contract v6 + matcher (inserted / refused / ambiguous);
HTTP read unit tests; DB matcher (accepts 312+tail, rejects the 255 cut / short / wrong tail /
absent); admission matrix (other CVE, other check, wrong method/path/body, non-loopback,
no-allowance fail-closed, second execution refused, tampered contract refused, path allowlist
3440-only); end-to-end assess report carrying `state_changes` + restore and the claim held
`Unknown` by the G7 gate; restore-tool SQL/argv/identifier checks and a simulated
read/delete/verify run (clean and unclean).

Full suite: see the session report (the 3 known pin-drift tests are expected to move again
because the runtime code, mapping and live contract changed in this round).

## 6. Open for the researcher / lab

1. **Lab capture then promotion (D-105 protocol):** (a) `302`+`Location #comment-<id>`,
   (b) DB row `LENGTH=312` + tail `TAILEND`, (c) restore clean, on a non-scored clone; then
   flip `probe_comment_content_full.validation.status` `pending`→`verified` with the
   capture + control ids (new mapping sha) — only then can `P_i` of `path_comment_stored_xss`
   become True on `dkg`.
2. **Strict-mode control (for the lab):** confirm on a throw-away clone that a `VARCHAR(255)`
   column refuses the 312-char payload (the probe's whole inference rests on it); record the
   observed error.
3. **Location format:** confirm WP 4.2 emits `#comment-<id>` in the redirect (otherwise the
   `true_when` needs an amendment).
4. **`state_tool.py` comment hooks:** the campaign tool does not snapshot/verify comments;
   until it does, the D-107 cleanup is the separate tool above and must be part of the
   restore ledger for the `dkg`/`8r5` rows.
5. **Scanner sync** for the next measured run: `runtime/state_changing.py`,
   `adapters/live.py`, `cli.py`, `config/evidence-contracts-live.json` (+ its `-v5` history
   copy), `tools/restore_state_change.py`, the new mapping + archive, and the re-pinned
   `adapters/knowledge.py` / `experiments/methods/{harness,build_inputs}.py`.
6. No decision text was edited; D-107's implementation detail (which read) is recorded here
   for sign-off.

---

## 7. Promotion (same day, after the lab control) — `pending` → `verified`

The lab captured the control in `arm-u/benchmark-n63/offline-review/controls-d107-3440/`
(21 files, `sha256sum -c SHA256SUMS` OK; non-scored clone `d105-wp420-dev`, loopback
`127.0.0.1:19110`, **one** POST, clone restored). The four facts the promotion rests on:

| # | Fact | Capture |
|---|---|---|
| 1 | `POST` with the frozen bytes (sha `2d8b0246…`) → **HTTP 302** + `Location: …?p=1#comment-3`, not followed | `captures/02-wire-body.txt`, `captures/03-post-response.raw`, `captures/04-http-read.txt` |
| 2 | DB marker row `comment_ID=3, LENGTH=312, RIGHT(...,7)=TAILEND, comment_approved=0` ⇒ **stored in full** | `captures/05-db-read.txt` |
| 3 | Counter-state: same payload into `VARCHAR(255)` under `STRICT_TRANS_TABLES` → `ERROR 1406 Data too long`; into `TEXT` → 312/`TAILEND`; **non-strict** `VARCHAR(255)` → silent 255-byte truncation **and still 302** (the documented limit) | `captures/06-strict-mode-control.txt` |
| 4 | Restore: marker rows 1→0, comments 3→2 (IDs 1,2 intact), post 1 still `comment_status=open` | `captures/07-restore.txt`, `captures/08-postflight.txt` |

`captures/09-runtime-verdict.txt` replays the capture through the frozen workspace code:
admission `(True, "ok")`, `read_state_change_response` → `True/#comment-3`,
`stored_in_full(312,'TAILEND')` → `True`, `(255,…)`/`(312,'AAAAAAA')` → `False`, and the
live-contract v6 matcher → `true_match=true` ⇒ `p_content_column_is_text_64k = True`.

**Mapping amendment (D-105 protocol).** `notes/collector-mapping-30cve.md`
`f1524b37…` → **`5c9291c5bd282c1cd89420306a1ddc2917e05c7680a33be935d603d7cd15b2e2`**.
The superseded bytes are archived byte-identically at
`notes/archive/collector-mapping-30cve-D107-pending-f1524b37-superseded-2026-11-23.md`.
The change is confined to the one `validation` block of `probe_comment_content_full`
(`status`, `control_state_ids`, `artifact_refs`, `note`); `request`/`interpret`/
`true_when`/`false_when`/`ambiguity_when`/`maps_to`/`observable`, every other probe,
`paths.all_of` and the conclusion rule are untouched (proven by
`tests/test_phase50_3440_content_column.py`). Cohort status counts: `verified 30→31`,
`pending 27→26`, `needs_control 4` unchanged.

**Pins moved:** `adapters/knowledge.py`, `experiments/methods/{harness,build_inputs}.py`,
the campaign builder, and the mapping-sha pins in tests phase9/13/14/15/16/17/18/19/20/
28/39/47/48/50 (plus the short-hash docstrings in `adapters/live.py`, `post_pins.py`,
`runtime/observation_goal.py`, `policy.py` and tests phase13/18/19).

**Baseline guard.** `arm-u/benchmark-n63/baseline-recollect/recipe.py` now refuses the
probe **by name** (`STATE_CHANGING_OUT_OF_BASELINE` → `state_changing_out_of_scope`), so
the D-088 GET/HEAD baseline cannot plan a mutating POST even if an extractor spec is
added later. Recipe totals are unchanged (51 planned / 73 not-run).

**Behaviour after promotion (offline check).** In the phase-50 end-to-end run the claim
for `p_content_column_is_text_64k` is now `accepted / True` from the live-contract matcher
(the G7 gate is open), and the remaining undecided precondition in that synthetic run is
`p_comments_open_on_post` (prose-only probe, no executable contract in the mock) — so the
verdict stays `Unknown` there for an unrelated reason. On the real `dkg` case both
preconditions can now be True only if the comment-form probe also yields an accepted
`True`; that is a measurement, not a claim of this round.

**Still not established** (unchanged by the promotion): TEXT vs MEDIUMTEXT/LONGTEXT; a
non-strict DB would make the 302 alone ambiguous (the DB read is the decisive layer).
