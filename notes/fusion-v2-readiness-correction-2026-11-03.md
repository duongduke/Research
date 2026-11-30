# Fusion v2 — Hiệu chỉnh readiness (2026-11-03, D-067)

Ngày: **2026-11-03**. Trạng thái: hiệu chỉnh diễn giải cho `experiments/fusion-v2/readiness/readiness-table-2026-11-03.md` (bản lab 2026-11-03) — **sửa các nhận định sai, KHÔNG đổi GT/metric/lịch sử**. Liên quan **D-067 (scope unauth-only, ACCEPTED)**.

> Quy ước: **[fact]** = đã ghi/đo; **[correction]** = sửa nhận định cũ; **[proposal]** = để duyệt.

---

## 1. Scope (D-067)

**[fact]** D-067 (ACCEPTED): chỉ làm **unauth**. Không triển khai/khảo sát/giữ nhánh authenticated làm điểm chờ. Scope này **không loại case khỏi cohort, không đổi GT**; mỗi case được đánh giá bằng bằng chứng unauth + luật B/identity/path hiện hành.

## 2. Attacker/victim role ≠ observation rights

**[correction]** Nhận định cũ "23 case auth-only → Unknown" là **sai khái niệm**. CVE cần actor có quyền (editor/admin/victim-click) **không** đồng nghĩa method không quan sát được gì. Method (bộ thu live) quan sát **HTTP unauth** — nó vẫn có thể thu:
- **identity** (product) và **B** (version) qua probe unauth: readme.txt, generator meta, `Server`/`X-Generator`/manifest header, asset `?ver=`, joomla.xml…
- **một số precondition** qua route/asset/readme unauth (plugin present, route registered, form marker, file reachable).

Chỉ **precondition gắn credential/session** (role, session, capability) mới không quan sát được unauth → riêng **condition đó** Unknown, **không** kéo cả case thành Unknown. Verdict phụ thuộc B + từng path, không phụ thuộc "CVE có cần auth không".

## 3. Re-evaluate evidence theo B / identity / từng path

**[correction]** Thay cột `evidence_observable: full/partial/none` (đang gộp theo "auth → Unknown") bằng đánh giá theo 3 trục độc lập:

- **`b_observable`**: có probe unauth `verified` map vào identity condition (`p_version_observed`/`p_product_*`, `IDENTITY_CONDITION_RE`) cho CVE này không → B/identity quyết được (True) hay không.
- **`path_*_observable`**: với từng `path.all_of`, liệt kê condition nào có probe unauth verified (→ quyết True/False) vs `observable:false`/auth-gated/`pending` (→ condition đó Unknown).
- **`verdict_capability`** (tập verdict KHẢ DĨ, không phải "sẽ Unknown"): NA-a khả dĩ nếu B quan sát được (version ∉ range); NA-b khả dĩ nếu identity quan sát được ∧ mọi path False quan sát được; Applicable khả dĩ nếu B quan sát được ∧ ≥1 path all-True quan sát được; Unknown là kết quả khi B Unknown ∧ không phải NA-b (thiếu bằng chứng).

**[correction]** Bỏ câu "39 case env-ready sẽ Unknown dù chạy hoàn hảo" — đây là suy luận chưa đúng; số thật phải đo theo `verdict_capability` từng case sau khi prep/contract hoàn tất.

## 4. Container running/port reachable ≠ build + state đã xác minh

**[correction]** Tách 2 mức:
- `container_running` + `port_reachable` (loopback) = hạ tầng lên (đo `docker ps`/`ss`).
- `build_verified` + `state_verified` = build/state ứng dụng **được đọc lại sau reboot** (plugin/2FA/route/module/field/crawler/installer), không suy từ "container Up" (reboot ~23:39:51Z ngày 03-11 ⇒ `restart: unless-stopped` tự bật, state in-container CHƯA được re-verify).

**Bắt buộc re-verify state sau reboot TRƯỚC prep** (đọc option/route/header thật, ghi timestamp), không coi pin/artifact ngày cũ là "đang đúng".

## 5. Sửa mô tả V12

**[correction]** `nuclei_scan_v12.json` có **70 case record** (mỗi case một record, như V10/V11). "11 scan / 4 CVE" chỉ là **đợt bổ sung D-050** (delta V11→V12: 11 record sửa/state-corrected trên 4 CVE), KHÔNG phải toàn bộ input V12. Cột `equiv_V12_V13` phải ghi theo đúng nghĩa này (V12 = 70 record đầy đủ; 11/4 CVE là phần sửa).

## 6. Việc tiếp theo

- Engineer: re-derive `b_observable`/`path_*_observable`/`verdict_capability` cho 70 case từ mapping + contract (KHÔNG dùng "auth → Unknown"); hoàn thiện contract/probe unauth hợp lệ + version + controls; bridge `raw_prediction`/`scored_prediction` + final mode.
- Lab: re-verify state sau reboot; prep có giới hạn (start/toggle/6553/12640/12641) có snapshot/rollback + restore + loopback + CGI-gate; gate thiếu → pending, không mở scope.
