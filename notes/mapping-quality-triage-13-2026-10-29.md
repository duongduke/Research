# Triage 13 ứng viên ngữ nghĩa mapping (bounded review) — 2026-10-29

> Ngày 29/10/2026. Ghi tại **D-054 (PROPOSED)**. Đây là **phân loại có triage**, KHÔNG phải
> "13 bug cần sửa đồng loạt", KHÔNG phải lệnh sửa mapping. Chỉ những sửa nghĩa/rule/probe
> **được xác nhận + duyệt** mới cần decision + amendment + re-freeze. Nguồn: review
> `Ra_soat_audit_Arm_S_v2_va_chot_huong_spec_2026-10-29.md` §4; audit v2 §8.

## Các nhóm phân loại

- **P — điều tra ưu tiên** (quyết định có cần amendment hay không, chưa kết luận sửa).
- **C — suy luận sai đã xác nhận → amendment** (chưa có mục nào xác nhận trong lượt này).
- **S — thiếu read/interpretation contract cho Arm S** (bổ sung vào spec, không phải bug của U).
- **I — quy tắc có chủ đích** (giữ nguyên, chỉ cần giải thích trong luận/spec).
- **D — áp phân biệt D-053** (giữ nghĩa/giá trị trong diff tối thiểu; không phải lỗi mới).
- **H — chưa đủ bằng chứng** (giữ nguyên, không tự thêm/sửa predicate).

## Bảng triage (13 mục, theo §8 audit v2)

| # | Mục | Nhóm | Xử lý |
|---|---|---|---|
| 1 | 41773 `p_file_outside_docroot` gộp file tồn tại + attacker biết đường dẫn | **D** | Áp phân biệt D-053: tách vế deployment (đọc được) khỏi vế knowledge (khai báo kịch bản). Không đổi nghĩa/giá trị trong diff tối thiểu. |
| 2 | 23752 `p_config_object_readable` trộn config + ACL/impact | **P** | Ưu tiên biên thao tác đã mở ở D-051. Disclosure quan sát trực tiếp ≠ đọc nhãn ≠ suy từ PoC verdict. Không thay bằng "config present". |
| 3 | 21661 `p_fixture_route_unauth` (HTTP 500 → route) | **P** | Rà tính đặc hiệu của suy luận HTTP500→route. Capture body lỗi chung; stack trace nội bộ xác nhận handler nhưng không phải tín hiệu HTTP của target ngoài. Cần phân xử giới hạn/đối chứng; chưa chứng minh TP lab sai. |
| 4 | 10692 `p_markers_route_registered` (plugin active ≠ route) | **S** | Spec S phải đọc *route đăng ký*, không phải active_plugins. U hiện không suy route từ active_plugins (không observations cho probe pending) → không phải bug U. |
| 5 | 6340 `p_link_field_fixture` (exists ≠ type `link`) | **S** | Spec S đọc field type/bundle thực; không chỉ "field tồn tại". |
| 6 | 6340 `p_auth_content_creation` (quyền của ai?) | **D** | Áp D-053 + D-015: capability của actor/role được chỉ định + kịch bản authenticated. Không tự True từ collector/admin. |
| 7 | 2745 `p_crafted_mo_present` (fixture có thuộc case identity?) | **D** | Giữ dạng conditional fixture (E1/D-053). Spec ghi rõ có quan sát file .mo hợp lệ trong đúng state, không suy upload/XSS. |
| 8 | 3440 `p_content_column_is_text_64k` (không định nghĩa read schema) | **S** | Spec S: `SHOW CREATE TABLE` / kiểm kiểu cột; không dùng độ dài sau PoC. |
| 9 | 10924 1 probe HTTP → 2 predicate (không read server cho route) | **I** | Một response hỗ trợ 2 predicate KHÔNG tự là lỗi; D-034 có body/status đối chứng. Không đếm là 2 nguồn độc lập. Rà giả định đăng ký route nếu cần, không phủ nhận HTTP inference chỉ vì thiếu read server. |
| 10 | 12640/12641 `p_installer_public` (public vs present) | **S** | Spec S phân biệt "có mặt /installer/" vs "public reachable"; không suy reachable từ present. |
| 11 | 28000 `p_crawler_config_on` (hash ≠ crawler bật) | **S** | Spec S đọc config crawler thực; hash là enabler, không phải chứng minh crawler on. |
| 12 | 23017 nginx `paths.all_of: []` (backport không condition_id) | **I** | Empty conjunction là thiết kế (mapping:1170, methods.py:779); backport thuộc B/E4 (`p_build_patched_backport` kind:build). Spec S cần package revision + linkage, KHÔNG tự thêm điều kiện vào path. |
| 13 | 42013 thiếu `p_file_outside_docroot` (bất đối xứng với 41773) | **H** | Rà phạm vi tác động/tính nhất quán trước khi kết luận; bất đối xứng chưa đủ chứng minh thiếu predicate. KHÔNG tự thêm `p_file_outside_docroot`. |

## Kết luận của triage

- **Không có mục nào được xác nhận là "suy luận sai" (C) trong lượt này.** 2 mục P (23752, 21661) cần điều tra mới biết có amendment hay không.
- **5 mục S** → bổ sung read/interpretation contract vào spec bộ thu (chúng là khoảng hở đầu vào của Arm S, không tự chứng minh Arm U sai).
- **3 mục D + 2 mục I + 1 mục H** → giữ nguyên; ghi giải thích, không sửa.

## Ranh giới

- Không sửa mapping/code/nhãn/template; không thu thập; không chạy benchmark; không chốt số fact cần thu.
- Mọi amendment thật (nếu có sau điều tra P) = quyết định riêng + re-freeze + đánh giá U/S trên cùng mapping. Giữ V12 lịch sử và các hạn chế; không tuyên bố kết quả cũ invalid.
