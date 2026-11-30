# D-075 (offline) — catalog nuclei theo CVE + scheduler + nhánh soạn template

Ngày 2026-11-10. Mốc offline D-075 (qua `cli.py assess`). Kế thừa `methodology/fusion-v2-agentic-flow-2026-11-06.md` §1–§5.
Đây là thiết kế cơ chế **tra catalog → lên lịch → soạn nháp → gate → dispatch → verifier → verdict** cho hai nhánh
(approved-template và missing-template). KHÔNG đo recall ở mốc này (đo ở lượt riêng). KHÔNG đổi mapping `02eede51…`,
contract v5 `bf2ddee0…`, template pin, freeze D-080. D-080 là mốc đối chiếu.

## 1. Catalog (dữ liệu + tra cứu 3 nhánh)

Dữ liệu: `config/nuclei-template-catalog.json` (mới, chưa frozen). Mỗi CVE trong 32-CVE cohort → một entry:

```json
{ "status": "approved" | "out_of_scope" | "missing",
  "template_id": "CVE-...." | null,
  "assertion": "<condition_id mà matcher chứng minh>" | null,
  "contract_check_id": "nuclei_..." | null,
  "reason": "<lý do khi out_of_scope>" }
```

**Phân loại 32 CVE (đã rà, nguồn `offline-review/TEMPLATE-CANDIDATE-REVIEW-2026-11-10.md`):**

- **approved** (1): `CVE-2021-24917` → `nuclei_24917`, assertion `p_secret_login_configured` (đã wire overlay).
- **out_of_scope** (18):
  - `CVE-2023-23752` — trùng bề mặt recon `probe_config_application_public`.
  - `CVE-2024-28000` — chỉ đọc version (B), không chạm precondition.
  - `CVE-2023-6553` — sink version-discriminating → `p_sink_unsanitised_include` (ngoài path).
  - 15 exploit/payload (D-008 no-exploitation): `3704, 7600, 7602, 10692, 6340, 12641, 25213, 41773, 42013, 21661, 2745, 28121, 32243, 3460, 10924`.
- **missing** (13): `2015-3440, 2017-1001000, 2019-6341, 2019-8942, 2020-12625, 2020-12640, 2020-13671, 2021-23017, 2021-29447, 2021-44026, 2023-5631, 2023-5798, 2024-37383`.

Tra cứu: `nuclei_catalog.lookup(cve_id)` → entry. Coordinator gọi ở đầu lượt và ghi kết quả vào ledger/trace
(record `catalog_lookup` + `nuclei_out_of_scope`/`nuclei_missing`/`nuclei_scheduled`).

## 2. Scheduler (nhánh approved + ghi tool thực sự gọi)

- Khi `status=approved` và overlay có contract `nuclei_*` tương ứng + `FUSION_V2_ENABLE_NUCLEI` bật ⇒ candidate `nuclei_*`
  vào danh sách planner (đường hiện tại `coordinator._probe_additions` giữ nguyên làm nguồn contract).
- Ghi **riêng** trong trace: `nuclei_scheduled=true`, và sau dispatch ghi `nuclei_called=true/false` (tool có thực sự chạy
  hay planner chọn recon khác). Đây là cột phân biệt "đã lên lịch" vs "thực sự gọi".
- Khi `status=out_of_scope` ⇒ ghi `nuclei_out_of_scope` + reason, KHÔNG tạo candidate, KHÔNG tự soạn lại hành động bị chặn.

## 3. Nhánh soạn template (missing) — offline

Khi `status=missing`, kích hoạt nhánh soạn (offline, không LLM ở mốc này — draft là artifact do người soạn):

1. **Soạn** YAML nháp từ advisory/patch đã lưu (`data/public-snapshot/<CVE>/`, hoặc `experiments/26cve/<CVE>/`). Ghi:
   request (method/path/header), matcher (dsl/word/status), `match → assertion` (nêu matcher chứng minh điều kiện nào:
   version/state/impact), nguồn + trích dẫn, hash YAML.
2. **Gate** kiểm: schema YAML; CVE/product khớp; request hiệu dụng theo allowlist (loopback/unauth/read-only, không
   exploit/CGI/state-change); matcher đọc-only; ánh xạ claim đúng contract. Kiểm trên **fixture dương + đối chứng**
   (capture/fixture tách khỏi target).
3. **Quyết định:** qua gate → chạy bằng **runner offline** (subprocess nuclei pin, fixture offline, hoặc replay capture);
   chưa qua gate → giữ `pending` + ghi lý do (vd: auth-gated ngoài D-067, hoặc signal trùng recon).
4. **no_match:** template đã chạy nhưng matcher không khớp → claim `Unknown` (one-sided), KHÔNG tự kích hoạt soạn lại.

Ghi chú an toàn (thừa kế §3 D-075): LLM không được cấp template vào allowlist; bằng chứng từ fixture đối chứng chỉ để
kiểm template, KHÔNG đưa vào verdict target.

## 4. Trace + tiêu chí mốc

Trace `lookup → draft → gate → dispatch → verifier → verdict` mở rộng `assess.py::assessment_steps` thêm các record:
`catalog_lookup` (status/template_id/assertion/reason), `draft` (hash, match→assertion, gate verdict), `nuclei_scheduled`/
`nuclei_called`/`nuclei_out_of_scope`/`nuclei_no_match`.

**Tiêu chí mốc (không phải recall):** hai nhánh chạy đúng trên fixture —
- Nhánh A (approved): `CVE-2021-24917` → `nuclei_24917` được lên lịch + dispatch + verifier → verdict (vuln Applicable / fixed NA).
- Nhánh B (missing): một CVE thiếu template → draft → gate → (chạy offline **hoặc** `pending` + lý do) — cơ chế đúng, kể cả khi pending.
- Case phụ: `out_of_scope` (7600) → ghi lý do bỏ qua; `no_match` (24917 fixed) → Unknown đúng one-sided.

**Báo cáo tách bạch:** (i) mức triển khai scheduler (catalog+dispatch đã chạy, tool có thực sự gọi); (ii) mức bằng chứng
tăng thêm (chưa đo ở mốc này — ghi rõ là chưa đo, không nhận định trước).

## 5. Ràng buộc

- Offline: `--transport fake` + `--provider mock` cho demo; runner offline dùng fixture/capture, KHÔNG gọi binary thật lên mạng.
- KHÔNG đổi mapping/contract/template pin/freeze D-080; KHÔNG commit. Neo nguyên vẹn.
- D-081 đã khép (root cause plugin, `HANDOVER-FINAL` §5 hai đính chính); gate H theo dõi việc riêng (TODO).
