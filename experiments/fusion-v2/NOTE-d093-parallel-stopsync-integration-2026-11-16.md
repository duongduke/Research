# D-093 — parallel initial branches + stop/impact sync + integration fixes (offline)

Date: 2026-11-16. Scope: implementation + offline verification only. **No lab, no
scanner binary, no model call, no benchmark, no commit.** Authority: D-093 +
`methodology/fusion-v2-agentic-flow-2026-11-06.md` §2/§5/§7 +
`reviews/Ra_soat_D091_rerun_41773_va_loi_tich_hop_v2_2026-11-16.md`.

## A. True parallel initial branches

`runtime/coordinator.py` gained `scheduler_mode`:

* `parallel` (used by `cli.py` `assess` via `SCHEDULER_PARALLEL`) starts the
  **Nuclei** branch in a `ThreadPoolExecutor(max_workers=1)` and runs the
  **Recon** planner loop in the main thread at the same time.
* `sequential` is the historical one-task-per-round loop and remains the
  `Coordinator` default, so replay/evidence/smoke callers keep the fix-v1
  ledger. Its `nuclei_branch` trace record says `dispatch="sequential"` and the
  scheduler report says `runtimes_overlap=false`.
* The pinned/approved template (and an explicitly supplied fixture draft) is
  turned into a Task and recorded *before* the branch starts, so the task order
  is deterministic; the branch then executes it without consulting the planner.
* A **model** draft runs research → draft → gate → admission → binary **inside
  the Nuclei branch** and never blocks Recon.
* Each branch result goes observation → worker → verifier → ledger in its own
  thread; the ledger is `RLock`-guarded and the contract publication is locked,
  so out-of-order arrivals are consistent.
* A state-changing request (POST/PUT/PATCH/DELETE) is serialized as **one
  operation** under `_state_lock`; a concurrently arriving Recon observation
  only waits for that operation. The dependency and reason are recorded in
  `scheduler.coordination`.
* Identical request signatures are monitored across branches
  (`scheduler.request_dedupe`): the same check/assertion is never re-run; an
  identical URL read by a *different* check/contract is kept as its own read
  (the verifier still marks the shared raw as one source).

The trace exposes `scheduler.mode`, per-branch start/finish timestamps,
`runtimes_overlap`, `coordination` and `request_dedupe`. The parallel path never
finalizes while the Nuclei branch is running; Recon results and the Nuclei result
are reconciled in one ledger before `_finalize`.

## B. Stop-condition + prompt/skill sync with D-092

* `Coordinator._decisive_candidates` now treats an `impact_confirmed` candidate
  as decisive on its own (D-093 §C). Previously only identity assertions and
  B∧P conditions counted, so a planner could stop past the useful
  10692/7600/28121 impact checks.
* `_conclusion_state` (fed to the planner) now reports `impact_confirmed`
  (decided/value/acceptance) and both `conclusion_paths`.
* `COORDINATOR_SYSTEM`, `skills/common.md` and `skills/coordinator.md` now state
  the two Applicable paths (inferred B∧P_i; confirmed impact with version
  possibly Unknown) and that identity does not gate the confirmed path.
* `planner-stop-error` is still written when a planner insists on stopping after
  the bounded feedback; the feedback note names both paths.

## C. Integration fixes

1. **6553 multi-request raw binding.** `parse_rr_exchanges` splits one
   `rr/http/*.txt` file on its request markers; each exchange has its own
   section hash/offset. `bind_requests_to_dumps` binds request→exchange and the
   JSONL match is paired with the exchange of its **own** method/path (the
   `backup-heart.php` match can no longer be checked against `readme.txt`).
   Unparsable exchanges are kept in `dump_errors`; no side-effecting request is
   re-sent. Launch/exit/parse/match are separate facts in `last_attempt`.
2. **28000 version branch.** A pinned-stock template's named `version`
   extractor, when its block matched, is routed by the adapter to a separate
   `p_version_observed` record (`version_channels`) with its own raw ref,
   request line and branch contract. Only the privesc branch remains
   `impact_confirmed`. The worker/verifier honour the record-level
   `interpretation` contract, so version evidence reaches B and never impact.
3. **25213 upload witness.** `runtime/profiles.py` records that
   `added:[]` + `errUploadFile/poc.txt/errPerm` is **not** an upload-success
   witness. A success-witness profile exists but is **OFF by default**
   (`FUSION_V2_UPLOAD_SUCCESS_PROFILE`); it can only make a claim stricter. The
   historical stock baseline and its result are unchanged.

## D. Tests

`tests/test_phase34_d093_parallel_and_stopsync.py` (13 tests) proves: real
runtime overlap (barrier + timestamps), a slow branch not blocking the other,
out-of-order arrival/reconciliation, `impact_confirmed` being decisive, kept
no-match/tool-error/rejected claim/contradiction, and the full trace stage
sequence with a launched-but-unparsable binary counted as `nuclei_called=true`.
The three integration fixes have their own tests in the same file.

Full offline suite: **814 passed** (baseline 801 + 13 new; four D-093 updates to
existing trace/mode tests: phase 17/20/21/22/33). The new D-093 freeze manifest
`arm-u/benchmark-n63/freeze-manifest-n63-campaign-d093-2026-11-16.json` is
generated by the existing builder; the D-087/D-089 manifest is left untouched.

## Assumptions / limits

* No native smoke was run in this round (D-093 §5 also asks for a small smoke in
  the approved lab scope; that remains lab work).
* "Identical request" is the effective contract request (method/path/body
  hash); adapter-added transport headers are not part of it.
* The version channel is keyed on a template extractor whose **name** contains
  `version` and whose regex is accepted by the pinned-stock gate; a template
  without such an extractor produces no version channel.
* A JSONL match/raw disagreement still degrades the claim to Unknown (addendum
  A3); nothing was relaxed to make a test pass.
