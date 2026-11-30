# Kế hoạch Giai đoạn 4 — Authenticated observation (7602/8942/29447/6340)

> **Status: PROPOSED — scope đã chốt với user 2026-11-25 (chưa ACCEPTED).**
> Chưa có lệnh chạy. Mọi thay đổi methodology cần decision mới (D-110/D-111/D-112).
> N=63 unauth `.3793` vẫn là neo chính; auth là arm đánh giá riêng.

## 0. Vấn đề

D-067 (ACCEPTED) giới hạn Fusion v2 ở **unauth only**. Bốn CVE auth (7602/8942/29447/6340)
kẹt `Unknown` vì precondition chỉ quan sát được khi có session — 5 ca Applicable trong 18 ca
chưa thu hồi (11/29 = .3793). GĐ4 = mở access-model arm **authenticated observation** (đúng
tinh thần D-040 "two access models"), không thay thế N=63 unauth.

## 1. Scope đã chốt (user 2026-11-25)

1. **Cơ chế credential = cấp sẵn** (lab provisioning account/role + session; scanner chỉ gắn
   header/cookie theo reference tên trong store gitignored — đúng chú thích R4). Scanner **không
   tự login**, không tự tạo account.
2. **Phạm vi = đúng 4 CVE** (7602/8942/29447/6340). 5798/44026/12625 **ngoài phạm vi** (bàn riêng sau).
3. **Mở D-112 (phi-auth)** cho 8942 (`p_image_editor_and_self_fetch`) và 7602 (`p_core_version_lt_759`
   / version D7) — nhưng là **điều tra có giới hạn, fail-closed** (§4).
4. **6340 impact = cho phép** derived template với basic_auth admin (RCE `system("id")` đã duyệt
   D-092/D-103) trên loopback, sửa path `POST /node` (D-109 phát hiện `POST /node/1` sai).

## 2. Decision cần chốt (tất cả PROPOSED, chờ sign-off)

- **D-110 — Revise D-067 (hẹp).** Cho phép scanner dùng credential/session **cấp sẵn ngoài
  collector** để quan sát precondition auth. Điều kiện: (a) lab provisioning (account/role/cách
  chuẩn bị ghi rõ — R4); (b) store gitignored, scanner chỉ nhận reference theo tên, secret không
  vào model context (D-063 §4); (c) loopback-only + ingress D-076; (d) tách GĐ4-A (read-only
  inferred) vs GĐ4-B (impact confirmed, chỉ 6340); (e) báo paired riêng, không ghi đè N=63.
- **D-111 — Auth probe set + credential resolver + allowance + 6340 impact template fix.**
  Chi tiết §3–§4. RCE mới **chỉ** `system("id")` cho 6340; cấm `/bin/sh`/CGI/lệnh tuỳ ý.
- **D-112 — Điều tra phi-auth (8942/7602), fail-closed.** §4. Nếu không tìm được tín hiệu HTTP
  in-scope + control phân biệt ⇒ giữ `observable:false` + Unknown trung thực (như D-102). **Không
  bịa probe.**

## 3. Cơ chế runtime

- **Credential resolver** `config/auth-secrets.json` (gitignored): `role → {kind: basic|cookie,
  ref_name}`. `adapters/live.py` gắn `Authorization` (Drupal) hoặc `Cookie` (WP) theo reference;
  provenance chỉ ghi `auth:{role,kind,ref_name}` — không ghi giá trị.
- **Contract auth** thêm trường `auth:{role}` — đặt trong **live contract vN** (như D-064/D-065),
  **không** sửa frozen mapping `5c611094…`.
- **Admission**: probe auth chỉ chạy khi loopback + role có trong store + CVE được phép. GET
  read-only đi allowlist đọc; POST state-changing (chỉ 6340) đi `STATE_CHANGING_PROBE_ALLOWANCE`
  mở rộng + D-092 §7 restore (snapshot→cleanup→verify).
- **Tách GĐ4-A vs GĐ4-B**: A = read-only capability (inferred); B = impact `system("id")` (confirmed).

## 4. Thiết kế probe từng ca

1. **29447 `probe_author_upload`** (GĐ4-A, sạch nhất): `GET /wp-json/wp/v2/users/me?context=edit`
   + Cookie author. `true_when`: `"upload_files":true`; `false_when`: 200 + `false` (subscriber)
   hoặc 401; `ambiguity_when`: REST tắt/404/403 khác. Control: author / subscriber / unauth
   (3 cực, clone dev non-scored). → mở `p_author_upload` (protocol D-105). **B=True sẵn** ⇒ +1 TP.
2. **8942 `probe_upload_capable_author`** (GĐ4-A): cùng probe 29447 (author + upload/edit).
   **Còn kẹt** `p_image_editor_and_self_fetch` → thuộc **D-112**:
   - Điều tra: GD/Imagick presence + theme dir writable + self-fetch là **server facts**. Ứng viên
     tín hiệu: authenticated Site Health/`site-health.php` (GD/Imagick + dir writable), nhưng
     self-fetch SSRF khó quan sát không-khai-thác. **Fail-closed**: nếu không có tín hiệu phân biệt
     được + control hợp lệ ⇒ giữ `observable:false` + Unknown.
3. **7602 `probe_authenticated_session`** (GĐ4-A): `GET /user/1/cancel` + Cookie (uid 1).
   `true_when`: 200 + form confirm (`form_build_id`); `false_when`: 403/redirect login.
   **Còn kẹt version D7** (`p_core_version_lt_759`) → thuộc **D-112**:
   - Điều tra candidate: `GET /CHANGELOG.txt` (D7 liệt kê "Drupal 7.xx" — cần lab verify 7.58 vs
     7.59), `/misc/drupal.js`, `UPDATE.php`. **Fail-closed** nếu không phân biệt được ⇒ Unknown.
4. **6340 impact** (GĐ4-B): derived template sửa lại: `POST /node?_format=hal_json` (KHÔNG
   `/node/1`), `Content-Type: application/hal+json`, `Authorization: Basic <admin>`, deserialize
   → `system("id")`, matcher `uid=`. Control: 8.6.9 on (match) / 8.6.10 on (no-match) / both-off
   (no-match). Lab pilot §23 đã reproduce trên 8.6.9 REST on ⇒ request shape đã biết; D-109 chỉ
   sai path + thiếu auth + type link. → +2 TP qua impact_confirmed (D-072 path b, version-indep).

**Trần yield**: 29447 (+1 chắc) · 6340 (+2 nếu path đúng) · 8942 (+1 nếu D-112 tìm được tín hiệu) ·
7602 (+1 nếu D-112 tìm được version) = **tối đa +5 TP**; kỳ vọng thực tế **+1…+3**.
Fixed counterparts: 29447/8942 đã TN; 7602/6340 fixed vẫn Unknown (không ép).

## 5. Phân pha

- **P0 — Chốt decision**: D-110/D-111/D-112 (user sign-off) → ghi DECISIONS + TODO + CURRENT_STATE.
- **P1 — Offline impl + test** (engineer): credential resolver, auth probe contract vN, allowance,
  derived 6340 sửa path + auth, restore 6340. Pytest + mutation; repoint 3 pin-drift.
- **P2 — Lab control capture** (lab): 29447 author/subscriber/unauth; 6340 basic_auth on/off/fixed;
  D-112 candidate signals 8942/7602.
- **P3 — Promote** (protocol D-105): flip `observable` + `pending→verified` cho probe có control
  phân biệt; archive mapping byte-identical; re-pin.
- **P4 — Targeted re-measure** (v2-on, loopback, gate→assess→restore): xác nhận verdict đổi 29447
  +1, 6340 +2, 8942/7602 nếu D-112 xanh. KHÔNG benchmark.
- **P5 — Freeze revision d10x** + **full re-run**: paired auth vs unauth, bảng riêng.
- **P6 — Diễn giải + report**: recall mới, tách inferred/confirmed, auth là arm riêng.

## 6. Ranh giới an toàn (không đổi)

Loopback-only; ingress D-076; store gitignored; không tự login/account escalation; RCE chỉ
`system("id")` cho 6340 (đã duyệt); cấm `/bin/sh`/CGI exec/lệnh tuỳ ý; D-092 §7 restore cho mọi
state-changing; 0 credential vào model context; 0 marker row ngoài loopback.

## 7. Threats to validity (ghi trước)

- **Construct**: auth đổi access model → phải paired-by-case (cùng input, khác credential), không
  so trực tiếp với unauth.
- **Internal**: role qua reference name → dùng opaque id, không rò nhãn GT vào model.
- **External**: n=4 CVE auth, n=1 control/case — không tổng quát hoá.
- **Conclusion**: 8942/7602 fail-closed nếu D-112 không tìm được tín hiệu — không ép verdict.

## 8. Điểm đã chốt (user 2026-11-25)

- Cơ chế = cấp sẵn (không tự login) ✅ · Phạm vi = 4 CVE ✅ · D-112 mở phi-auth ✅ · 6340 impact cho phép ✅
- **Còn chờ**: user "oke" toàn plan → tôi ghi D-110/D-111/D-112 (ACCEPTED), cập nhật DECISIONS/TODO/
  CURRENT_STATE, rồi ủy thác engineer P1 (offline) + lab P2 (control capture).
