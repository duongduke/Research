# NOTE — D-106 funnel misreport fix + CVE-2015-3440 bounded excerpt budget (2026-11-23)

> Engineer record. **Offline only**: no lab, no API, no nuclei binary, no benchmark,
> **no commit**, **no mapping edit**, no manifest build. Input: the D-105/D-106
> targeted measure (`arm-u/benchmark-n63/offline-review/TARGETED-MEASURE-D105-D106-2026-11-23.md`,
> §4.1 defect 1 and §5.1 blocker).

Two fixes, four code files, one new config file, one new test module (`tests/test_phase49_…`, 16 tests).

---

## 1. Fix 1 — `generation_funnel` contradicted `draft_research` (clear bug)

### Root cause (confirmed, not inferred)

| place | fact |
|---|---|
| `runtime/coordinator.py:243` | `self.nuclei_plan = dict(nuclei_plan)` — a **shallow copy**; every `plan[...] = …` write after construction lands on the coordinator's copy only. |
| `runtime/coordinator.py:1535` (+1589/1888/1965) | `_maybe_research_template` writes `plan["generation_trigger"]` (and `plan["condition_draft"]`) on that copy. |
| `cli.py:2408` (pre-fix) | `build_generation_funnel(plan=nuclei_plan, …)` used the **pre-run** dict handed to the constructor, which never receives the key. |
| `runtime/generation_funnel.py` | `approved_branch = status == "approved" and plan["generation_trigger"].branch == "approved-pending-condition"` → without the key: `applies=False`, `terminal_state=not_applicable`. |

`draft_research` (in the same report) comes from the ledger record, so it was
correct — hence the contradiction: `applies=false / not_applicable` next to
`model-research-condition` + `drafted` (4/4 CVE-2019-6340 cases).

Reproduced end-to-end offline before the fix (mock providers + `FakeTransport`,
`CVE-2019-6340__rest_on_869`): funnel `applies=false`, `terminal_state=not_applicable`,
`detail.branch=null`, while `draft_research.state=drafted`. After the fix the same run
reports `applies=true`, `terminal_state=validation_rejected`, `reason_tag=missing_fixture`
(the offline gate still needs the control pair — expected).

### Changes

1. **`cli.py`** (after the `coordinator.run()` try/except, before the report blocks):
   `nuclei_plan = coordinator.nuclei_plan or nuclei_plan`. Every post-run report block
   (funnel, `nuclei_catalog`, `tools.nuclei.candidate`) now describes the plan the run
   actually used. `_assess_candidate_pins` stays pre-run (it feeds the runner binding).
2. **`runtime/generation_funnel.py`** — three changes:
   - the trigger is resolved from `plan["generation_trigger"]` **or**, when the plan has
     no key, from the trigger the coordinator echoes on `draft_research`
     (`detail.generation_trigger_source` = `plan` | `draft_research`). One report can no
     longer say "the branch ran" and "not_applicable" at once, whatever plan a caller
     passes.
   - on the `approved` branch the **admission** is read from `plan["condition_draft"]`
     (the generated candidate's own record), never from `trace["admission"]` /
     `plan["admission"]` (the pinned template's).
   - on the `approved` branch the **dispatch/claim** inputs are scoped to the condition
     candidate's check id (`condition_draft.scheduled_check` → `draft_research.scheduled_check`
     → `trace.draft.check_id`); `scheduled`/`called`/`planner_chose` events of the pinned
     template (`nuclei_2019_6340`, which D-106 deliberately keeps scheduled) are not
     credited to the draft. `draft_execution` reason likewise comes from `condition_draft`.
3. `missing` branch (catalog status `missing`): **unchanged** — no new `detail` key, same
   stages; the fallback only fires when a trigger record exists.

### Scope note (found while fixing, recorded not changed)

`draft_research.state` is `drafted` even when the gate rejects (it means "a document was
emitted", not "validated"). `generation_funnel.detail.generation_trigger.state` stays
`null` in that path because the coordinator only writes `state` on the
published/not-published branches (coordinator.py:1888/1965). Not touched — it is the same
record the aggregator already reads, and changing it would alter a second trace field.

---

## 2. Fix 2 — CVE-2015-3440 `probe_comment_form`: the token was outside the view

### Why the token is beyond the cap (measured)

* `probe_comment_form` (`CVE-2015-3440`) is a **prose-only** mapping probe: the frozen
  mapping's `interpret.true_when` is Vietnamese text quoting `'commentform'` /
  `textarea[name=comment]`; there is **no** executable contract for it (not in
  `config/evidence-contracts-live.json`'s 13 `checks`), so `_anchor_patterns()` returns
  nothing and `_signal_windows()` cannot place a window. The view is the 8,000-char head.
* D-105 control capture (`controls-d105/captures/CVE-2015-3440/01-comments-open/response.body`,
  81,417 B): `commentform` at **byte 78,574**, `name="comment"` at 79,479, `<div id="respond">`
  at 78,249, `</body>` at 81,401. The comment area starts at `<article` 9,002 /
  `<div id="comments">` 9,901 — i.e. right after the head cut, the form itself only at the
  end of the page. Closed control: 78,769 B, 0 hits for both tokens over the whole body.
* The runtime raw artifact of the measured `dkg` case was 82,092 B — same shape.

So the cap alone was not the only gatekeeper: the *design's* remedy for "signal past the
head" is the contract-anchor window (D-070 §2a), and a prose probe has no anchor to hang it
on. That is the actual defect for this check.

### Fix chosen (Option A: bounded per-probe override, **not** a global raise)

* New `config/excerpt-budgets.json` (`fusion-v2/excerpt-budgets-1`,
  sha256 `5f4fcb2d…` at this revision) declares exactly **one** entry:
  `CVE-2015-3440` + `probe_comment_form` → **96,000** chars, with the measured rationale
  (81,417 / 78,769 / 82,092 B; +~17 % margin).
* `adapters/live.py`:
  - `load_excerpt_budgets()` — schema-pinned, **widening only** (`>= DEFAULT_MAX_CHARS`),
    hard ceiling `MAX_EXCERPT_CHARS_CEILING = 262,144`, mandatory rationale, no unknown
    keys, no duplicates; a missing file means **no overrides** (`loaded:false`).
  - `LiveAdapter(..., excerpt_budgets=…, excerpt_budgets_meta=…)` +
    `excerpt_max_chars(cve_id, check_id)` (exact `(cve, check)` lookup) +
    `_excerpt(..., max_chars=…)` (per-view budget; anchor-window machinery unchanged).
  - Provenance: `max_chars` in `excerpt_meta`, `excerpt_max_chars` on every condition
    record and every `excerpt_provenance()` entry, and an `excerpt_budgets` block in the
    adapter's `provenance()` (default, n_overrides, entries, file sha256).
* `cli.py`: `_assess_adapters` (the per-case `assess` path the campaign runner uses) and
  the batch `live` path load the file and pass it to the adapter. Demo path keeps the
  default.
* Global default is untouched: `DEFAULT_MAX_CHARS = 8000`, `MAX_MATCH_WINDOWS = 8`,
  `MAX_WINDOW_BYTES = 12000`, coverage-gap semantics unchanged.

Verified offline with the committed D-105 captures: with the declaration the open capture
yields an 81,462-char view (`truncated=false`, contains `commentform` and `name="comment"`);
the closed capture is fully visible too (`truncated=false`, no token → a *real* absence,
"Comments are closed" present); with the declaration removed the same request is the
historical 8,000-char truncated head; another probe of the same CVE and the same probe id
on another CVE keep 8,000.

### What this does NOT fix (deliberately out of scope)

* `p_content_column_is_text_64k` is `observable: false` in the frozen **mapping**
  (`path_comment_stored_xss.all_of = [p_comments_open_on_post, p_content_column_is_text_64k]`),
  so even a decisive `True` from the comment-form probe leaves `P_i = Unknown` and the
  verdict `Unknown` on `dkg`. The mapping was **not** touched — that is a separate mapping
  decision for the researcher.
* The change *does* change the evidence view / model input for `CVE-2015-3440` (`dkg`,
  `8r5`): the next measured number for those cases supersedes the d099 figure. It is
  therefore an **implementation of a view change**, recorded here for sign-off + a
  re-measure; no decision entry was written and no benchmark was run.

### Alternative considered and rejected (recorded)

Deriving *anchor hints* from the mapping prose (quoted literals) would add ~2.4 KB instead
of ~81 KB, but it is a new heuristic in the evidence path that would re-place windows for
**every** prose probe across the 32-CVE mapping (blast radius = all live cases, and the
anchor would then silently influence what the worker sees). The bounded per-probe override
touches exactly one `(cve, check)` pair and adds the real bytes of that page.

---

## 3. Pins / bookkeeping for the next freeze (NOT done here)

Files whose bytes changed (**new sha256 at this revision**; re-pin when the next manifest
revision is built):

| file | d099 pin | now |
|---|---|---|
| `experiments/fusion-v2/cli.py` | `cd230681…` | `461c30cd…` |
| `experiments/fusion-v2/adapters/live.py` | `3a2112e6…` | `d3f8227f…` |
| `experiments/fusion-v2/runtime/generation_funnel.py` | `0996bfd7…` | `b7441780…` |
| `experiments/fusion-v2/config/excerpt-budgets.json` | — (new) | `5f4fcb2d…` |

New test module `tests/test_phase49_funnel_and_excerpt_fixes.py`
(`b29a0752…`) adds 16 tests to the test pin map. The remaining d099 code drift
(`adapters/knowledge.py`, `runtime/coordinator.py`, `runtime/observation_goal.py`,
`runtime/policy.py`, `runtime/template_research.py`) is the earlier D-105/D-106
amendment, not this round — 8 of 67 code files now differ from d099 in total.

Also required for the next freeze: the campaign builder
`build_freeze_manifest_n63_campaign.py` pins config files individually and must add
`config/excerpt-budgets.json` to its provenance inputs (not edited here — editing it now
would move a builder pin that the d099 manifest records, and no manifest is built in this
round). Its `LIVE_CONTRACT_SHA256` (`bf2ddee0…`) and `MAPPING_SHA256` (`611bfb87…`) are
**unchanged** by this work: the live contract file and the frozen mapping were not touched.

`experiments/methods/harness.py` (Arm-S baseline) pins the mapping/snapshot/nuclei, not the
runtime code — unaffected.

Scanner sync for the next measured run must include: `cli.py`, `adapters/live.py`,
`runtime/generation_funnel.py`, `config/excerpt-budgets.json`
(the D-105/D-106 round already had to sync 17 files; a missing one aborts before any
request, as recorded in the targeted measure §1).

Scanner sync for the next measured run must include: `cli.py`, `adapters/live.py`,
`runtime/generation_funnel.py`, `config/excerpt-budgets.json`
(the D-105/D-106 round already had to sync 17 files; a missing one aborts before any
request, as recorded in the targeted measure §1).

## 4. Test result

`tests/test_phase49_funnel_and_excerpt_fixes.py` — **16 passed** (offline; mock providers,
`FakeTransport`, the committed D-105 captures, `tmp_path`).

Covers: the measured 6340 shape (`applies:true` + branch + model_called/draft_emitted,
terminal consistent with the gate); the pre-run-plan fallback
(`generation_trigger_source=draft_research`); an admitted+dispatched candidate reporting
`admitted`/`executed`/`claim_accepted`; the pinned template's schedule/claim **not**
credited to the draft (`terminal=not_dispatched`); the declared budget (bounds, rationale,
sha); the open capture visible + the closed capture visible (real absence); every other
probe unchanged; no declaration ⇒ unchanged 8,000-char view; loader rejects
narrowing/oversized/duplicate/unknown-key/wrong-schema; missing file = no overrides.

Full suite (**2026-11-23, 691 s**): **1006 passed / 3 failed**, and the 3 are exactly the
known pin-drift tests — `test_phase27::test_campaign_manifest_hashes_still_match_the_workspace`,
`test_phase29::test_1d_every_pinned_code_file_still_exists_and_hashes_to_its_pin`,
`test_phase29::test_2g_manifest_is_reproducible_from_its_builder` — because the runtime code
they pin against the d099 manifest changed (8/67 code files: 5 from the D-105/D-106
amendment + the 3 in this round, plus the new test module). No functional failure.
