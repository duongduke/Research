# D-082 — hoàn thiện luồng D-075: bàn giao engineer (offline)

Ngày 2026-11-11. Phạm vi: 6 nhiệm vụ của `offline-review/D075-FLOW-COMPLETION-SPEC-2026-11-11.md`
(D-082 ACCEPTED). **Offline hoàn toàn**: không VM/SSH, không benchmark N=63, không commit,
không gọi DeepSeek thật (provider mock), **không chạy binary nuclei/WPScan**.
Không sửa file frozen; 6/6 neo kiểm lại sau khi sửa:

| neo | sha256 |
|---|---|
| mapping D-030…D-047 | `02eede51…` (khớp) |
| replay contract | `d4f691c4…` (khớp) |
| live contract v5 | `bf2ddee0…` (khớp) |
| nuclei overlay | `27029d9e…` (khớp) |
| template pin 24917 | `284256…` (khớp) |
| freeze D-080 | `0728dc9e…` (khớp) |

Không đổi GT/nhãn/mapping/methods/metrics; không tạo kết quả recall/precision mới.

---

## 1. Bảng bàn giao: thiết kế → đã triển khai → bằng chứng kiểm → phần còn thiếu

| # | Thiết kế (D-082 / spec) | Đã triển khai | Bằng chứng kiểm (test) | Còn thiếu / giới hạn |
|---|---|---|---|---|
| 1 | Capture native `scm` (no-match) đi adapter → worker → verifier → ledger; claim nuclei = **Unknown**, ghi `nuclei_no_match`; ghi rõ là **replay** | `NativeCaptureNucleiRunner` đọc đúng bundle đã lưu (`nuclei.jsonl` rỗng + `rr/http/*.txt` + pin từ `case-<token>.json`); dùng lại toàn bộ parse/redact/raw-manifest của fixture runner; `evidence_source="nuclei-native-capture"` | `test_native_scm_capture_replay_keeps_the_nuclei_claim_unknown`, `test_native_s7h_capture_replay_matches_and_reaches_applicable`, `test_native_capture_pins_are_enforced` | Đây là **replay** capture đã lưu, không phải lượt native end-to-end mới; không chạy binary |
| 2 | Catalog `missing` → coordinator mở task nghiên cứu+soạn (model), tách khỏi quan sát target; nguồn công khai đã lưu; provenance đầy đủ; không dùng GT/verdict; thiếu nguồn ⇒ pending | `runtime/template_research.py`: `collect_sources` (advisory/NVD/CPE + README đã lọc nhãn) → `build_drafter_messages` → `parse_drafter_output` (YAML/JSON an toàn) → `draft_template` (ghi YAML + **projection** nuclei chỉ `id/info/http`); coordinator gọi trong `_maybe_research_template` (không request, không observation); `config/template-drafts/` chỉ load khi `--draft-fixture-dir` | `test_model_authored_draft_passes_the_gate_and_becomes_a_candidate`, `test_the_model_cannot_supply_its_own_fixtures`, `test_drafter_prompt_carries_no_ground_truth_material`, `test_missing_branch_pending_when_the_runtime_finds_no_advisory_source`, `test_missing_branch_pending_when_the_model_reports_no_in_scope_check`, `test_missing_branch_pending_without_a_drafter_provider`, `test_a_missing_entry_needs_the_model_branch_unless_a_fixture_is_supplied` | Draft trong test do **mock** sinh (`mock-drafter`), không phải model thật; provider DeepSeek cho role `drafter` đã nối nhưng **chưa gọi mạng**. Chưa có capture positive/control cho CVE mới ⇒ gate vẫn `pending` ở fixture (đúng thiết kế) |
| 3 | Runner tổng quát (bỏ hard-code 24917) + gate thực thi trước live; gate offline **không** tự cấp quyền live; payload/CGI/RCE/sửa mapping ⇒ pending + điểm vượt; 4 loại bằng chứng trong trace | `FixtureNucleiRunner`/`SubprocessNucleiRunner` nhận `template_path`/`template_sha256`/`template_id` theo candidate (default = pin 24917); `runtime/nuclei_execution.py::gate_execution` (9–11 check + argv policy + request allowlist + `live_scope`); trace ghi `template_origin` + `evidence_types` ∈ {`template`, `derived-probe`, `fixture`, `binary`} | `test_subprocess_runner_accepts_a_per_candidate_template`, `test_default_24917_runner_keeps_the_repository_pin`, `test_execution_gate_approves_an_eligible_draft_but_never_grants_live`, 5 test `test_execution_gate_refuses_every_out_of_scope_candidate`, `test_execution_gate_rejects_a_non_loopback_target`, `test_execution_gate_rejects_a_path_outside_the_run_allowlist` | `live_authorized` chỉ `True` khi caller truyền `live_scope_approved=True` (D-049/D-074) — trong mọi đường assess hiện tại luôn `False`; chưa có lượt chạy binary |
| 4 | Recon và nhánh catalog-Nuclei khởi tạo độc lập; verifier xử lý từng kết quả; WPScan candidate chỉ từ contract thật đã nối | Plan + lookup dựng một lần trước vòng planner (`nuclei_branch` record: `initialised_independently`, `parallel_initialisation`, `dispatch="sequential"`); verifier chạy ngay sau từng observation; `wpscan_candidate_capability` đòi `wpscan_*` trong checks/probe_additions + sản phẩm WP plugin + assertion còn thiếu; report tách `eligibility` (metadata) khỏi `dispatch` (khả năng thật) | `test_catalog_branch_is_initialised_independently_of_recon`, `test_wpscan_candidate_requires_a_wired_contract`, `test_report_marks_the_eligibility_field_as_non_dispatch`, assert verifier-từng-bước trong test model draft | **Không** thực thi song song: chỉ khởi tạo độc lập rồi dispatch tuần tự (đã ghi rõ trong record + report) |
| 5 | Bỏ default “case đầu alphabet”; URL+CVE là input; case-id chỉ chọn evaluator/fixture | `_assess_case_id(..., url=...)` trả `(case_id, source)`; không có `--case-id` ⇒ dựng view sản phẩm từ `CVEKnowledge.product_scope` (CPE công khai) + đăng ký case tổng hợp `input-<hash>` trong bridge (in-memory); `case_metadata_source` vào report + manifest | `test_no_case_id_never_borrows_a_benchmark_case`, `test_explicit_case_id_is_still_the_evaluator_selector`, `test_assess_case_id_returns_a_source_and_rejects_a_case_from_another_cve`, `test_synthetic_case_view_comes_from_public_knowledge`, `test_cli_assess_with_url_and_cve_only_assigns_no_benchmark_case` | Với case tổng hợp + `--transport fake` + tools on, fixture runner không có scan cho id đó ⇒ `tool_error` (giới hạn đường fixture, không phải lỗi verdict) |
| 6 | Offline test 6 nhánh + giữ mọi attempt lỗi/retry; bàn giao bảng | `tests/test_phase22_d082_flow_completion.py` (36 test) phủ `approved` / `missing`-sinh-được / `missing`-pending (3 kiểu) / `out_of_scope` / `no_match` / `tool_error` | Xem mục 7; `tool_error` giữ observation trong `ledger.jsonl` | Không xoá attempt nào; chưa có retry thật của binary trong lượt offline |

---

## 2. Nhiệm vụ 1 — khép no-match bằng capture native `scm` (replay)

Capture gốc: `arm-u/benchmark-n63/offline-review/D075-native-24917/fixed-schedule/case-scm/…
/attempt-01/` — `nuclei.jsonl` **0 byte** (no match) + `rr/http/…CVE_2021_24917.txt`
(`GET /wp-admin/options.php` → `302 Found`, `Location: …/?404`).

Đường chạy trong test (REPLAY, không binary):

```
NativeCaptureNucleiRunner (pin 284256…/c49588…)
  → NucleiReplayAdapter.lookup
  → Executor (observation, execution_status="ok")
  → worker (mock-contract-interpreter) → claim Unknown
  → verifier accepted (abstention)
  → ledger: nuclei_fixture_run + nuclei_called(dispatched=true, called=false)
            + nuclei_no_match(value=Unknown)
```

Kết quả đo: claim `p_secret_login_configured = Unknown` **accepted**; `nuclei_no_match`
có đúng check/Unknown; verdict `Not Applicable` đến từ `B=False` (version 1.9.1 của recon),
**không** phải từ “matcher nói False”. `nuclei_called=false` vì không chạy binary.
Control dương: capture `case-s7h` → matcher match → claim `True` → `Applicable`.

Ghi chú trong test + docstring nói rõ: **REPLAY capture đã lưu**, KHÔNG phải lượt native
end-to-end mới; file `case-scm.json` (matcher_status ghi sẵn) **không** được tin — runner đọc
lại `nuclei.jsonl` + raw dump và tự đối chiếu.

## 3. Nhiệm vụ 2 — nhánh thiếu template thật (model sinh YAML)

`runtime/template_research.py` (mới):

1. `collect_sources(cve_id)` chỉ đọc **nguồn công khai đã lưu**: `data/public-snapshot*/<CVE>/
   {advisory.*, nvd.json, cpe.json}` và `experiments/26cve/<CVE>/README.md` (đã lọc). Không mở
   `cases.json`, không dùng registry/label. Advisory fetch lỗi + chỉ có fallback changelog ⇒
   nguồn **không đủ** ⇒ pending.
2. Prompt (system + 1 JSON) mang: advisory text (đã strip HTML), mô tả NVD, affected/CPE,
   danh sách condition id + path membership (public mapping view), schema đầu ra, policy
   cấm (body/POST/credential/CGI/dynamic sink/payload/fixture tự khai/GT).
3. `parse_drafter_output` chỉ nhận: JSON envelope `{yaml: …}` hoặc `{state:"pending", reason}`,
   hoặc YAML (fenced/plain); còn lại ⇒ `DraftResearchError` ⇒ pending có lý do.
4. **Fixture do evaluator cấp**: block `fixtures` do model trả về bị **xoá**; registry offline
   (`config/template-drafts/fixture-registry.json`) mới có quyền điền positive/control.
   Model không thể trỏ gate vào file nó tự chọn.
5. File sinh ra nằm trong **run dir**: `<out>/drafts/draft-<CVE>.yaml` (đầy đủ, có `rq_c1`) và
   `<out>/drafts/template-<CVE>.yaml` (**projection** nuclei: chỉ `id/info/http`, dùng làm
   `-t` + sha pin cho runner). Không ghi vào `config/template-drafts/`.

Provenance được ghi trong ledger event `draft_research`/`draft_generated` và trong
`report["draft_research"]`:

| field | nghĩa |
|---|---|
| `provider` / `model` / `not_a_real_model` | mock hay model thật |
| `prompt_sha256`, `prompt_chars` | hash prompt hiệu dụng (không lưu nội dung nhạy cảm) |
| `source_artifacts[]` | path + sha256 + bytes của từng nguồn đã đọc |
| `source_missing[]`, `source_sufficient` | nguồn thiếu/đủ và lý do |
| `yaml_sha256`, `template_sha256`, `template_id` | hash artifact + projection |
| `request` (method/path/headers), `matcher`, `assertion`, `assertion_kind` | “request hiệu dụng” + claim mà matcher hỗ trợ |
| `written.draft` / `written.template` | artifact + sha256 |
| `target_contacted=false`, `observation_created=false` | đây là task nghiên cứu, không phải quan sát target |

Ba trạng thái pending (đều có lý do cụ thể): runtime thấy thiếu advisory/range; model trả
`state=pending` (không có phép kiểm trong scope); không có provider `drafter` (message nêu
đúng biến môi trường thiếu, không fallback).

## 4. Nhiệm vụ 3 — runner tổng quát + gate thực thi

- `FixtureNucleiRunner` / `SubprocessNucleiRunner` nhận `template_id` / `template_sha256` /
  `template_path` **theo candidate**; default giữ nguyên đường 24917 (`TEMPLATE_ID`,
  `284256…`, binary `c49588…`). Fixture runner chỉ tái tạo matcher 24917 khi template là
  24917; template khác ghi `raw-cross-check:unavailable(<id>)` (không đoán).
- `gate_execution(kind=approved|draft)` chạy: `yaml_schema`, `cve_product`,
  `request_read_only`, `auth_scope` (D-067 unauth), `matcher_read_only`,
  `assertion_mapping`, `fixture_positive`, `fixture_control`, `request_policy` (argv thật:
  `-t` bắt buộc, không `-follow-redirects`, không `-proxy/-config`, origin loopback khớp),
  `request_allowlist` (không được mở rộng path của run), `target_origin`,
  `live_scope`.
- `verdict="approved"` chỉ nghĩa **ứng viên hợp lệ**. `live_authorized` chỉ True khi
  caller truyền `live_scope_approved=True` **và** transport `http`; mọi đường `assess`
  truyền `False`, nên gate offline không bao giờ tự cấp quyền chạy binary.
- Điểm chặn live được nêu chính xác: `request_read_only` (POST/body, `cgi-bin`, query
  động, header credential), `auth_scope` (auth(Editor+) ngoài D-067), `assertion_mapping`
  (assertion không nằm trên path ⇒ muốn dùng phải sửa mapping), `request_allowlist`
  (path ngoài allowlist ⇒ mở scope), `target_origin` (không loopback), `live_scope`
  (thiếu quyết định lab-scope D-049/D-074).
- Trace tách 4 loại bằng chứng: draft model → `template` + `derived-probe` (+ `fixture` khi
  transport fake); saved-scan → `fixture`; binary → `binary`; `template_origin` ∈
  `pinned|model`.

## 5. Nhiệm vụ 4 — điều phối

- Catalog lookup + plan + (nếu `missing`) nhánh nghiên cứu được dựng **trước** vòng planner,
  không phụ thuộc recon ⇒ record `nuclei_branch` với `initialised_independently=true`,
  `parallel_initialisation=true`, `dispatch="sequential"` và note nói rõ **không** phải
  thực thi song song (một task mỗi vòng).
- Verifier xử lý ngay khi observation đến (test assert mỗi step có claim + verifier).
- WPScan: `wpscan_candidate_capability` = sản phẩm WP plugin ∧ assertion `p_version_observed`
  còn thiếu ∧ có `wpscan_*` **thật** trong checks/probe_additions. Report tách
  `tools.wpscan.eligibility` (metadata tĩnh, **không** dùng để dispatch) khỏi
  `tools.wpscan.dispatch`; `decided_assertions` lấy từ ledger sau lượt chạy.

## 6. Nhiệm vụ 5 — hai input URL + CVE

- `_assess_case_id` trả `(case_id, source)`: có `--case-id` → `benchmark-case`; không có →
  `synthetic-url-cve`. Case tổng hợp `input-<sha256(cve|origin)>` được đăng ký **in-memory**
  trong `OpaqueBridge` từ `CVEKnowledge.product_scope` (CPE vendor:product công khai).
- Không còn “case đầu alphabet” ⇒ không còn cảnh `--url X --cve CVE-…` bị gán nhầm
  `…__fixed`. `case_metadata_source` + `case_id` vào `assess-report.json` và `manifest.json`.
- Case id (khi có) chỉ chọn evaluator/fixture replay; nó không quyết định deployment.

## 7. Kiểm thử

- `python3 -m pytest -q` trong `experiments/fusion-v2`: **537 passed** = 501 test cũ (không
  đổi kỳ vọng verdict/nhãn/claim) + **36 test mới** `tests/test_phase22_d082_flow_completion.py`.
- Chỉnh sửa duy nhất ở test cũ: `tests/test_phase20…` / `tests/test_phase21…` thêm
  `draft_fixture_dir` + `drafts_dir=DRAFTS_DIR` (fixture seam mới của D-082 §2). Kỳ vọng
  verdict/claim/trace của chúng giữ nguyên; 30/30 test hai file này vẫn pass.
- Sáu nhánh được kiểm: `approved` (native s7h + fixture V12), `missing`-sinh-được,
  `missing`-pending (3 kiểu), `out_of_scope`, `no_match` (native scm), `tool_error`.
- Gate: 1 test “đủ điều kiện nhưng không cấp live” + 5 mutant out-of-scope + non-loopback +
  allowlist. Runner: 1 test per-candidate template + 1 test pin mặc định 24917.
- Input: 5 test (kể cả `cli.main(["assess", …])` không case-id).

## 8. File tạo / sửa

Tạo mới:

| file | nội dung |
|---|---|
| `runtime/template_research.py` | thu nguồn công khai, prompt, parse an toàn, draft + projection, provenance, `MockTemplateDrafter`, `drafter_provider` |
| `runtime/nuclei_execution.py` | gate thực thi (offline), 4 evidence kind, `live_scope` |
| `config/template-drafts/fixture-registry.json` | registry positive/control (fixture offline) |
| `tests/test_phase22_d082_flow_completion.py` | 36 test |
| `offline-review/D075-FLOW-COMPLETION-2026-11-11.md` | báo cáo này |

Sửa (không đụng file frozen):

| file | thay đổi |
|---|---|
| `runtime/nuclei_runner.py` | pin theo candidate; `NativeCaptureNucleiRunner`; `evidence_source`; cross-check matcher chỉ cho 24917 |
| `runtime/nuclei_catalog.py` | draft dir chỉ khi được truyền; `draft_research` plan; `execution` gate; `template_origin` |
| `runtime/template_draft.py` | addition mang `extract`/`version_from`; docstring 2 producer |
| `runtime/coordinator.py` | bước nghiên cứu+soạn (không target contact), publish contract in-memory, `template_origin`/`evidence_types`, `nuclei_branch`, `nuclei_runner_error`, ghi mọi attempt |
| `runtime/assess.py` | view `branch`/`draft_research`/`draft_generated`/`execution_gate`/`runner_error`; WPScan capability |
| `adapters/nuclei.py` | `source = evidence_source` |
| `adapters/benchmark.py` | `register_synthetic_case` / `is_synthetic` |
| `provider/deepseek.py` | `key_env` override (role `drafter` ngoài 5 role method) |
| `provider/interpreter.py` | fallback dùng contract trong payload + chuẩn hoá pattern dạng string |
| `cli.py` | provider `drafter`; `_assess_case_id` tách input/case; `--draft-fixture-dir`/`--draft-sources-root`; report fields; help |
| `config/template-drafts/README.md` | đánh dấu fixture-only + gate 2 tầng |
| `tests/test_phase20…`, `tests/test_phase21…` | fixture seam tường minh |

## 9. Giới hạn trung thực / phần chưa làm

1. **Không có model thật.** Toàn bộ test dùng `MockTemplateDrafter` (`provider="mock-drafter"`,
   `not_a_real_model=true`). `drafter_provider()` đã nối DeepSeek bằng key/model riêng
   (`FUSION_V2_DEEPSEEK_DRAFTER_API_KEY`, `FUSION_V2_DRAFTER_MODEL`) nhưng **chưa gọi mạng**;
   chất lượng YAML do model thật sinh chưa được đo. Role `drafter` **không** nằm trong bộ 5
   role method nên không có `skills/drafter.md`; ràng buộc của nó nằm trong system prompt
   (`DRAFTER_SYSTEM`) và trong gate, không phải trong `agents.example.yaml`.
2. **Không chạy binary.** Khép no-match là **replay** capture native đã lưu. “Binary chạy →
   no-match → Unknown → NA-a” nay đã đi đủ adapter/worker/verifier/ledger, nhưng vẫn là dữ
   liệu cũ; chưa có lượt native mới.
3. **“Song song” = khởi tạo độc lập, dispatch tuần tự.** Không có concurrency thật (theo
   hướng dẫn không over-engineer).
4. **Task nghiên cứu không phải `Task` record.** `schemas.ROLES` cố định 5 role method, nên
   bước soạn template ghi ledger event `draft_research`/`draft_generated` với
   `observation_created=false` thay vì một Task; planner cũng không “chọn” bước này.
5. **Fixture do evaluator cấp.** Một CVE mới chưa có capture positive/control sẽ dừng ở
   `fixture_positive`/`fixture_control` → pending. Đây là chủ ý (không tự tạo fixture).
6. **Fixtures chỉ để validate**: `uses_target_evidence=false`; không vào verdict.
7. **Case tổng hợp + fixture runner**: nếu chạy `--transport fake --tools on` cho input
   URL+CVE không case, runner fixture không có scan ⇒ `tool_error` (đúng là “không có
   fixture”, không phải suy đoán trạng thái).
8. Không chạy lại N=63; không đo recall/lợi ích tool; không đổi mapping/GT/metrics.
9. Gate H vẫn là việc riêng; không nạp trong lượt này.
