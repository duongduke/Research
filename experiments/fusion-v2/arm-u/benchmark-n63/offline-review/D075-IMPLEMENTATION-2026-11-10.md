# D-075 (offline) — triển khai catalog → scheduler → nhánh soạn template

Ngày 2026-11-10. Phạm vi: mốc **offline D-075** qua `cli.py assess`. Không VM/SSH,
không benchmark, không commit, không gọi DeepSeek thật (`--provider mock`), không
chạy binary nuclei thật lên mạng (fixture/offline runner). Không sửa file frozen:
mapping `02eede51…`, contract v5 `bf2ddee0…`, replay `d4f691c4…`, nuclei overlay
`27029d9e…`, template pin `284256…`, freeze D-080 `0728dc9e…`.

## 1. Artifact đã tạo

| file | nội dung |
|---|---|
| `config/nuclei-template-catalog.json` | catalog 32 CVE (chưa frozen), sha256 `394a2b9c8bd18cb264a4bdae18a1f7db6d5978212f2df79b1265601e116a5a73` |
| `runtime/nuclei_catalog.py` | `load_catalog` / `lookup` / `classify` / `build_nuclei_plan` (3 nhánh) |
| `runtime/template_draft.py` | parse YAML + capture, matcher DSL subset an toàn, gate 8 bước, contract in-memory |
| `config/template-drafts/CVE-2017-1001000.yaml` | draft version-check (gate **passed**), sha256 `5e668c75…` |
| `config/template-drafts/CVE-2023-5798.yaml` | draft SSRF auth-gated (gate **pending**), sha256 `f322eaec…` |
| `config/template-drafts/fixtures/*.txt` | 2 capture D-080 copy byte-identical (positive + control), sha256 trong YAML |
| `config/template-drafts/README.md` | index draft + nguồn + hash + gate |
| `runtime/coordinator.py` | `nuclei_plan` (mặc định `None`): ghi `catalog_lookup`, `draft`, `nuclei_scheduled`, `nuclei_called`, `nuclei_out_of_scope`, `nuclei_missing`, `nuclei_no_match` |
| `runtime/assess.py` | `nuclei_trace(records, assessment_id)` → view `lookup → draft → gate → scheduled → called → no_match` |
| `cli.py` | `_run_assess` dựng plan, merge draft contract **trong bộ nhớ**, thêm `report["nuclei_trace"]` + `contracts.draft_overlay` |
| `tests/test_phase20_d075_catalog_scheduler.py` | 18 test mới (offline) |

Không đổi public API `cli.py`; không thêm flag mới. `Coordinator` nhận thêm tham số
tuỳ chọn `nuclei_plan` (mặc định `None`), nên mọi đường replay/evidence/smoke/
`run_case` giữ nguyên hành vi.

## 2. Catalog (đếm thực tế)

| status | số | ghi chú |
|---|---:|---|
| `approved` | 1 | `CVE-2021-24917` → `nuclei_24917`, `p_secret_login_configured` |
| `out_of_scope` | 18 | 3 lý do phi-exploit (23752 trùng recon, 28000 chỉ version, 6553 sink ngoài path) + 15 exploit/payload (D-008) |
| `missing` | 13 | không có template trong bộ 19 đã pin → nhánh soạn |

`entries` khớp đúng tập CVE của `experiments/methods/data/cases.json` (32/32).
Module validate: status hợp lệ, approved đủ `template_id/assertion/contract_check_id`,
out_of_scope phải có `reason`, missing phải `template_id=null`.

## 3. `nuclei_scheduled` vs `nuclei_called` (tách riêng)

- **Scheduled** được ghi ở đầu lượt từ plan: `approved` chỉ scheduled khi (a)
  `FUSION_V2_ENABLE_NUCLEI` bật và (b) overlay nạp thật sự có `probe_additions[cve][nuclei_*]`.
  Candidate **không** được tạo bởi catalog — vẫn do `coordinator._probe_additions`
  như spec §2. Draft đã qua gate mới scheduled.
- **Called** được ghi tại dispatch: `nuclei_called=true` khi task `nuclei_*`/`draft_*`
  được chọn và observation có `execution_status="ok"`. Nếu plan đã scheduled mà
  planner không chọn (hoặc chọn task khác), `_finalize` ghi `nuclei_called=false`
  kèm lý do. Vì vậy "đã lên lịch" ≠ "tool thực sự chạy".
- `nuclei_no_match` chỉ ghi khi template **đã chạy** mà `true_when` không đúng
  (nuclei `observed=false`, hoặc claim `Unknown` do "no true_when/false_when" /
  "ambiguity_when"). Claim vẫn `Unknown`, không bao giờ `False`.

## 4. Hai draft demo — gate verdict

### 4.1 `CVE-2017-1001000.yaml` — **passed** (8/8)

- Nguồn: `experiments/26cve/CVE-2017-1001000/README.md` (NVD; Sucuri 2017-02-01;
  commit `e357195c…` cho bản vá 4.7.2) + `experiments/26cve/_batch3-stack/artifacts/http-observations.txt`
  (`## 8711` generator `WordPress 4.7.1`, `## 8712` `WordPress 4.7.2`).
- Request: `GET /` (unauth, read-only). Matcher: `status == 200 &&
  contains(body, 'content="WordPress 4.7.1"')` → `p_version_observed` (kind
  `version` ⇒ chỉ đóng góp `B`).
- Fixture: positive = capture thật của `CVE-2017-1001000__vuln` (q7r, WP 4.7.1);
  control = capture thật của `CVE-2017-1001000__fixed` (vrs, WP 4.7.2). Cả hai là
  copy byte-identical từ run D-080, hash khai báo trong YAML và được gate kiểm lại.
- Kết quả gate: `yaml_schema`, `cve_product`, `request_read_only`, `auth_scope`,
  `matcher_read_only`, `assertion_mapping`, `fixture_positive`, `fixture_control`
  đều `ok`.

### 4.2 `CVE-2023-5798.yaml` — **pending** (5 lý do)

- Nguồn: `experiments/26cve/CVE-2023-5798/README.md` (WPScan `bbb4c98c…`; affected
  `< 1.4.4`; sink `ImageProxy.php`; access = Editor+; version **không** quan sát
  được unauth).
- Gate từ chối: `request_read_only` (query `url=`/`fl_asst_image_proxy`, request
  class `impact_probe`), `auth_scope` (`auth(Editor+)` ngoài D-067), `assertion_mapping`
  (`p_proxy_unvalidated` không nằm trên `paths.all_of`), `fixture_positive` và
  `fixture_control` (không có capture unauth). Không crash; không dispatch.

## 5. Kết quả chạy trên 2 nhánh (mock + fake transport)

| nhánh | ca | kết quả đo được |
|---|---|---|
| A approved | `CVE-2021-24917__vuln` | `nuclei_scheduled=true`, `nuclei_called=true`, `nuclei_24917` chạy, verdict **Applicable** |
| A approved | `CVE-2021-24917__fixed` | `nuclei_24917` chạy **no-match** (`nuclei_no_match`), claim `Unknown` (không `False`), verdict **Not Applicable** (NA-a từ `B=False`) |
| B missing + valid draft | `CVE-2017-1001000__vuln` | gate passed → `draft_2017_1001000_version` chạy → claim `p_version_observed=True` (4.7.1) → `B=True`, path `p_rest_reachable=True` → **Applicable** |
| B missing + pending | `CVE-2023-5798__vuln` | gate `pending` + 5 lý do, `nuclei_scheduled=false`, không task draft, run không lỗi |
| out_of_scope | `CVE-2018-7600__vuln` | `nuclei_out_of_scope` + reason, `nuclei_scheduled=false`, không `nuclei_*`/`draft_*` trong `tool_sequence` |
| no_match | `CVE-2021-24917__fixed` | như trên (claim `Unknown`, không `False`) |

## 6. Báo cáo tách bạch (theo spec §4)

**(i) Mức triển khai scheduler.** Catalog + lookup + plan + trace **đã chạy** trên
đường `assess` offline. Dispatch thật sự đã xảy ra ở branch A (fixture nuclei V12)
và branch B (draft probe qua transport, replay capture). "Scheduled" và "called"
là hai record riêng và đã được kiểm bằng test (kể cả trường hợp scheduled nhưng
planner không chọn → `nuclei_called=false`).

**(ii) Mức bằng chứng tăng thêm: CHƯA ĐO Ở MỐC NÀY.** Không có recall/precision,
không có so sánh với D-080. Mốc này chỉ chứng minh cơ chế chạy đúng; không đưa ra
nhận định nào về lợi ích bằng chứng của tool. Việc đo là lượt riêng.

## 7. Giới hạn / giả định

1. **Draft là data-driven, không LLM.** Hai YAML do người soạn từ advisory/patch
   đã lưu; mốc này không có bước sinh template bằng model.
2. **"Offline runner" = replay capture qua transport.** Draft check được thực thi
   như một probe HTTP read-only bình thường (`GET /`) qua `FakeTransport`; trong
   demo offline, transport phát lại đúng capture D-080. Không binary nuclei nào được
   gọi; không socket. Đây là lựa chọn triển khai: gate kiểm template trên fixture,
   còn quan sát target là response của chính assessment.
3. **Chỉ có 2 draft** (một passed, một pending). 11 CVE `missing` còn lại chưa có
   draft → nhánh soạn ghi "no draft artifact" và giữ pending.
4. **Catalog chưa frozen** (đúng spec §1); hash được ghi trong mọi trace/report để
   có thể neo sau này nếu researcher quyết định freeze.
5. **Draft `draft_*` chạy với role `recon`** (không phải `nuclei`) để không bị
   adapter định tuyến sang runner nuclei đã pin cho template 24917. Trace ghi rõ
   `runner="draft-probe (offline gate + transport)"`; `nuclei_called` vẫn áp dụng
   cho cả `nuclei_*` và `draft_*`.
6. Fixture đối chứng **không** vào verdict: gate đặt `uses_target_evidence=false`,
   và chỉ response của target được ghi thành observation/raw trong run dir.

## 8. Test

`python3 -m pytest -q` (trong `experiments/fusion-v2`): **489 passed** = 471 test cũ
(không đổi kỳ vọng) + **18 test mới** `tests/test_phase20_d075_catalog_scheduler.py`.
Test mới gồm: anchor frozen, catalog 32/1-18-13, lookup/classify, branch A (vuln/fixed),
no_match Unknown, scheduled≠called, tools-off, branch B passed, control capture,
branch B pending, out_of_scope, và 5 test gate (state-change, matcher quá rộng bị
control bắt, fixture bị sửa hash, version matcher claim precondition, evaluator an toàn).
