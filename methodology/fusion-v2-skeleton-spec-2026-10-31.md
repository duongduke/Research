# Fusion v2 — Skeleton offline: spec cho engineer (đợt 1, chưa cần key/live)

Ngày: **31/10/2026**. Trạng thái: **PROPOSED** (D-063). Đây là spec để **engineer** dựng skeleton code;
researcher đã chốt các quyết định thiết kế dưới đây.

> **Ràng buộc cứng:** (1) KHÔNG gọi DeepSeek key thật, KHÔNG chạy scanner/live/SSH/VM, KHÔNG sửa state. (2) Giữ nguyên
> mapping `02eede51…`, `cases.json`, snapshot, raw, GT, kết quả lịch sử (V1…V13, nuclei V10/V11/V12). (3) **KHÔNG hard-code
> các interpretation vào adapter** — interpretation nạp từ catalog/`CVEKnowledge` (data), không viết cứng luật trong code
> (đặc biệt KHÔNG viết "matched→B∧P", KHÔNG tự nâng `pending`→`verified`, KHÔNG 403/404→False). (4) D-063 vẫn PROPOSED.

Nguồn thiết kế: `methodology/fusion-v2-agent-system-2026-10-31.md` (§6 data contract, §7 loop+stop, §9 cấu trúc, §12 test),
`methodology/fusion-v2-action-catalog-2026-10-31.md` (§1 check inventory, §3 coordinator, §6 pilot).

---

## 1. Cây thư mục (tạo mới, không đụng gì khác)

```text
experiments/fusion-v2/
  README.md
  config/agents.example.yaml        # 5 role: key_env/model_env/skill; provider=deepseek; KHÔNG chứa key
  .env.example                      # 5 biến rỗng
  schemas/__init__.py               # dataclasses: request, task, observation, claim, decision, knowledge
  provider/__init__.py
  provider/base.py                  # Provider protocol + MockProvider (deterministic)
  provider/deepseek.py              # DeepseekProvider = STUB (resolve key, chưa gọi API; raise nếu thiếu cấu hình)
  runtime/__init__.py
  runtime/ledger.py                 # append-only: assertions/tasks/observations/claims + version/lineage
  runtime/policy.py                 # scope check + redact (pure functions)
  runtime/executor.py               # validate task -> adapter stub -> observation (KHÔNG network trong offline)
  runtime/coordinator.py            # loop plan/dispatch/recheck/stop (Provider = mock ở offline)
  rules/__init__.py
  rules/claims.py                   # acceptance: schema/hash/scope/G7 -> accepted/partial/rejected/pending
  rules/conclusion.py               # B/P_i -> verdict (REUSE methods.py, không viết lại luật)
  adapters/__init__.py
  adapters/knowledge.py             # nạp CVEKnowledge từ mapping+snapshot (đọc, frozen) -> public view (bỏ label/branch/fixture)
  adapters/replay.py                # adapter replay: đọc observations.json đã đóng băng thay vì gọi tool live
  adapters/benchmark.py             # opaque-ID bridge (stub; evaluator-side join GT — chưa nối)
  cli.py                            # validate-config | offline-replay | (assess = stub)
  tests/                            # các test nhóm §12 (subset offline)
  runs/                             # output run: ledger dump + decisions (tạo khi chạy, gitignore raw)
```

## 2. Schema (dataclasses + to_dict/from_dict + validate)

Đủ 7 đối tượng §6 tài liệu gốc + 1:

- `AssessmentRequest`: `assessment_id` (opaque), `target_id` (opaque), `target_url`, `allowed_origins`, `allowed_paths`,
  `access_model` ∈ {U,S}, `actor_scope`, `candidate_cves`, `action_catalog_version`.
- `TargetProfile`: `component_hypotheses`, `version_observations`, `endpoints`, `auth_context`, `evidence_refs`, `timestamp`.
- `CVEKnowledge`: `cve_id`, `product_scope`, `ranges_by_source`, `paths` (mỗi path: `id`, `all_of[]`), `conditions` (id→{kind,observable}),
  `source_refs`/`hash`, `interpretation_contracts`.
- `Task`: `task_id`, `role`, `assertions[]`, `check_id`, `params`, `discriminating_question`, `why_useful`, `fingerprint`.
- `Observation`: `task_id`, `target/component/cve/actor/time`, `tool`+`version`, `execution_status`, `artifact_refs`+`hash`, `acquisition_mode`.
- `Claim`: `assertion_id`, `value` ∈ {True,False,Unknown}, `evidence_refs`, `source_group`, `scope`, `acceptance` ∈ {accepted,partial,rejected,pending}, `reason`.
- `Decision`: `assessment_id`, `cve_id`, `B`, `P_i[]`, `prediction` ∈ {Applicable,Not Applicable,Unknown}, `decisive_evidence`, `unresolved_claims`, `stop_reason`, `run_status`.

Quy tắc validate quan trọng: **parse được JSON/schema ≠ ngữ nghĩa đúng**; claim chỉ `accepted` khi đủ evidence ref + hash khớp + scope khớp + không vi phạm G7.

## 3. Provider

- `Provider.complete(messages, tools=None, json_mode=False) -> str` (text hoặc JSON string).
- `MockProvider`: trả canned responses **theo role + context** (deterministic, không mạng, không key). Đủ để chạy offline-replay:
  coordinator mock trả kế hoạch/task; worker mock trả claim; verifier mock trả verdict. Nội dung canned do engineer tự soạn **nhưng chỉ để chạy pipeline**, không được coi là kết quả đánh giá.
- `DeepseekProvider`: resolve `FUSION_V2_DEEPSEEK_<ROLE>_API_KEY` đúng role; **cấm** fallback sang role khác / `DEEPSEEK_API_KEY` / OpenAI / credential Codex-OpenCode; **cấm** in giá trị key; **chưa gọi API** (raise `ProviderNotConfigured` nếu thiếu key — đây là hành vi đúng ở phase này).

## 4. Ledger (append-only)

- Mỗi assertion (B hoặc từng condition p_ij) có: `assertion_id`, `value` hiện tại, `evidence[]`, `scope`, `source_group`, `lineage`.
- Append-only: không ghi đè raw/claim cũ; re-interpretation tạo bản mới có `supersedes` + lý do.
- `fingerprint(task)` = sha256 của (role, check_id, params, target_state, scope). Ledger lưu tập fingerprint đã chạy.

## 5. Policy / scope (pure functions)

- `validate_request(url, allowed_origins, allowed_paths) -> ok|reason`: kiểm origin + path **trước** request; redirect phải kiểm
  `Location` theo từng hop trước khi theo (không chỉ kiểm URL cuối). Ở offline chỉ là hàm thuần (không network), nhưng phải đúng ngữ nghĩa để đợt live dùng.
- `redact(text)`: xoá `Authorization`, `*API_KEY*`, giá trị secret khỏi mọi thứ gửi vào provider và mọi log.
- Opaque ID: runtime chỉ nhận `assessment_id`/artifact ID; bảng nối → case_id thật nằm ở `adapters/benchmark.py` (evaluator), không lộ vào model.

## 6. Conclusion (REUSE, không viết lại luật)

- `rules/conclusion.py` **import `_conclude_level2` (hoặc `fusion`/`advisory_observed`) từ `experiments/methods/methods.py`** và dùng
  đúng branch logic (B=True∧∃P_i=True → Applicable; B=False → NA-a; identified+scope+all-false → NA-b; else Unknown).
- KHÔNG viết một verdict rule mới. Nếu buộc phải tách hàm thuần thì phải có test cross-check **byte-identical** với methods.py
  trên các case pilot khi cùng (B, preds).
- G7: predicate chỉ True/False khi probe `validation.status == verified`; `pending`/`needs_control`/`observable:false` → Unknown.

## 7. Coordinator loop + anti-loop

1. nạp `AssessmentRequest` + `CVEKnowledge` (offline từ mapping/snapshot).
2. khởi tạo ledger assertions (B + từng p_ij).
3. loop: coordinator (mock) đề xuất `Task` → policy.validate → executor chạy adapter (replay) → `Observation` → worker (mock) `Claim` →
   `rules/claims.accept` → cập nhật ledger → `rules/conclusion` thử → coordinator hỏi "đủ? / còn action hữu ích?".
4. Dừng khi: (a) đủ căn cứ + không còn mâu thuẫn ảnh hưởng nhánh; (b) không còn action được phép; (c) hết action liên quan → Unknown + liệt kê thiếu; (d) loop/no-progress (fingerprint lặp không tạo claim accepted mới).
- Anti-loop: từ chối task có fingerprint đã chạy mà không có accepted claim mới; báo `no-progress`.

## 8. Adapters (stub/replay ở phase này)

- `knowledge.py`: đọc `notes/collector-mapping-30cve.md` (hash `02eede51…`) + `data/public-snapshot*/` → `CVEKnowledge`; **public view loại** label/branch/`development_use`/fixture description/container name. Không sửa mapping/snapshot.
- `replay.py`: đọc `experiments/methods/data/observations.json` (đã đóng băng) làm nguồn evidence cho offline-replay; ghi rõ `acquisition_mode=replay`. KHÔNG coi replay là thu thập live.
- `benchmark.py`: stub chứa bảng opaque-ID → case_id (evaluator-side), chưa join GT (để phase sau).

## 9. CLI + tests

- `cli.py validate-config`: không mạng; kiểm 5 role key (rỗng ở mock), không fallback, không secret trong config, catalog/schema parse được.
- `cli.py offline-replay --cases <pilot ids>`: chạy loop với MockProvider trên các case pilot (mặc định 10 case §6 catalog), xuất ledger + decisions vào `runs/<run_id>/`. Không tính metric (đó là phase benchmark).
- Tests (subset §12): schema (JSON sai/ref bịa → không accepted); conclusion cross-check vs methods.py (pilot, byte-identical); negative evidence (no-match/tool-error → Unknown, không NA); scope (request ngoài allowlist bị chặn; secret bị redact); anti-loop (fingerprint lặp → no-progress); provider (5 role phân biệt, không fallback).

## 10. Định nghĩa xong (Definition of Done)

- Chạy `cli.py validate-config` và `cli.py offline-replay` không cần key, không mạng.
- `pytest tests/` xanh (các test nhóm §12 subset).
- Mapping `02eede51…` / `cases.json` / snapshot / nuclei / kết quả lịch sử **không đổi** (hash trước/sau khớp).
- Không có khóa thật, không có call mạng, không có hard-code interpretation sai trong adapter.
