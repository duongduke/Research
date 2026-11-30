# NOTE — D-087: real `--generation off` + generation funnel (2026-11-12)

Phạm vi: D-087 §2 (cờ generation thật) + §4 (funnel report). Offline/unit only — **không**
chạy lab, benchmark, model, binary hay socket; không đổi GT/mapping/methods/metrics; không
sửa catalog data, template/binary pin, `DRAFTER_SYSTEM` (D-086) hay artifact frozen.

## 1. Cờ `--generation {on,off}` (default `on`)

- `cli.py`: thêm `assess --generation`; `_assess_generation_enabled(args)` (default `on`).
- Thread: `_run_assess`
  → `_assess_providers(..., generation_enabled=)` (off: **không** build drafter, mock lẫn deepseek)
  → `build_nuclei_plan(..., generation_enabled=)`
  → `Coordinator(..., generation_enabled=)`.
- Gate thật nằm ở **2 chỗ, trước khi drafter tồn tại/được gọi**:
  1. `runtime/nuclei_catalog.build_nuclei_plan`: entry `missing` + off ⇒
     `draft_research.required = False`, `state = "skipped"`, `draft_execution.state = "not-scheduled"`,
     `draft.gate.verdict = "not-scheduled"`, `plan.generation.enabled = False`. Không có
     `required=True`; không có nhánh nào chờ key.
  2. `runtime/coordinator._maybe_research_template`: `self.generation_enabled` được kiểm **đầu tiên**
     (trước `nuclei_enabled()` và trước `draft_template`), record `state="skipped"`,
     `generation_disabled=True`, `model_called=False`, `provider_available=<bool>`.
     Off **không** phải `pending`, không phải lỗi generation.
- Source stage khi off: `coordinator._source_sufficiency()` gọi `collect_sources` (chỉ đọc snapshot
  công khai, không provider/không request) để funnel vẫn báo `sufficient_sources` /
  `insufficient_sources`; lỗi đọc được ghi `source_error`, không làm fail run.
- Default `on`: mọi dict/record của đường cũ giữ nguyên; test cũ (601) pass không sửa.

## 2. `generation_funnel` (D-087 §4)

- `runtime/generation_funnel.py` — hàm thuần từ record đã có:
  `build_generation_funnel(cve_id, catalog_status, generation_enabled, plan, draft_research,
  nuclei_trace, steps)`.
- Report `assess-report.json` có thêm 2 key:
  - `generation`: `{enabled, flag, policy, role, discriminator, drafter_reason}`;
  - `generation_funnel`: `{schema:"fusion-v2/generation-funnel-1", cve_id, catalog_status, applies,
    generation_enabled, stages{...}, sequence[], terminal_state, reason_tag, reason_tags[], reason,
    detail{...}}`.
- `stages` giữ **đúng tên ổn định**: `missing, sufficient_sources, insufficient_sources, model_called,
  generation_disabled, output_valid, provider_error, grammar_error, gate_passed, gate_rejected,
  admitted, admission_rejected, binary_dispatched, not_dispatched, claim_accepted, claim_rejected,
  claim_unknown`. `sequence[]` ghi stage group → terminal đã đạt.
- Reason tags (không phải stage): `missing_fixture`, `scope_block`, `planner_skip`; `reason_tag` là
  tag giải thích terminal `gate_rejected`/`not_dispatched`, `reason_tags[]` là tất cả tag quan sát được.
- Phân biệt rõ: `generation_disabled` **chỉ** từ cờ off; key/model thiếu ⇒ `provider_error`
  (`detail.provider_error_kind="not_configured"`); output sai schema/parse ⇒ `grammar_error`;
  thiếu nguồn ⇒ `insufficient_sources`. CVE không `missing` ⇒ `applies=false`,
  `terminal_state="not_applicable"`.
- **Không** đổi field cũ của trace/record. `nuclei_called` vẫn chỉ true khi binary thật chạy;
  draft chạy qua HTTP adapter là `dispatched=true` nhưng `binary_dispatched=false`.

## 3. Aggregator

- `runtime/generation_funnel.aggregate_funnels(funnels, cohort_label=)` — đếm terminal/stage/tag
  theo từng CVE + toàn cohort; **mọi** terminal key luôn hiện (0 nếu chưa đạt).
- Script offline: `arm-u/benchmark-n63/offline-review/aggregate_generation_funnel.py`
  (`--runs`, `--out`, `--tsv`, `--cohort`, `--dry-run`). Chỉ đọc `assess-report.json`; báo cáo
  thiếu `generation_funnel` được liệt kê (`reports_without_funnel`), report hỏng vào
  `invalid_reports`, không bị đếm thành 0.

## 4. Test

`tests/test_phase26_d087_generation_off.py` (9 test, offline):
off + env key/model **có mặt** + drafter tripwire + `drafter_provider`/`draft_template` monkeypatch
raise ⇒ drafter không được gọi, branch `skipped`/`not-scheduled`, `nuclei_called=false`;
`_assess_providers` off không build drafter; control on vẫn draft→gate→schedule; funnel
phân biệt disabled/provider_error/insufficient_sources/grammar_error + reason tags; aggregator + script.
Kết quả: `pytest tests/ -q` → **610 passed** (601 cũ + 9 mới).

## 5. Chưa làm (theo đúng yêu cầu)

- Chưa freeze catalog / chưa đổi hash catalog (task sau).
- Chưa chạy campaign, chưa đo funnel trên run thật.
- Ba config `v2-off` / `v2-on-nogen` / `v2-on` của D-087 là cấu hình chạy, không phải kết quả.
