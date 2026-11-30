# D-047 diff tối thiểu — phân loại predicate (design note)

> Ngày 29/10/2026. Ghi tại **D-053 (PROPOSED)**. Đây là note **THIẾT KẾ**, không phải lệnh
> sửa mapping. Mapping đóng băng `fb1d78ea…` giữ nguyên; mọi sửa mapping = quyết định mới
> + re-freeze + re-run. Nguồn: `reviews/Phan_loai_diff_D047_fixture_actor_2026-10-29.md`.

## 1. Diff tối thiểu — chỉ loại 6 predicate nhóm A

Bỏ khỏi `paths.all_of` (exploitation-side, mức 3 — đúng danh sách D-047 + tương đương):

| CVE | Predicate loại | Fact theo case |
|---|---|---:|
| 2020-12625 | `p_browser_executes` | 2 |
| 2019-6341 | `p_browser_executes_stored_file` | 1 |
| 2023-5631 | `p_browser_renders_use_data_uri` | 2 |
| 2024-37383 | `p_victim_click` | 2 |
| 2020-12640 | `p_attacker_writes_local_php` | 3 |
| 2021-29447 | `p_oob_attacker_reachable` | 2 |

Tổng: **6 predicate / 12 fact điều kiện theo case**. Số học dự kiến: 54 → **48 cặp (CVE, condition)**;
125 → **113 fact điều kiện**; +70 version = **183 mục inventory**. Đây là **số học của diff dự kiến**,
KHÔNG phải số fact cần thu, KHÔNG phải benchmark mới. Inventory gồm cả ca Unresolved; mẫu chấm vẫn 69.

## 2. Giữ nguyên (không đổi giá trị / hợp đồng)

- **Nhóm B** (deployment config/feature/fixture): giữ toàn bộ.
- **Nhóm C** (capability của actor/role — deployment-side): giữ, nhưng kiểm quyền **có hiệu lực của
  đúng actor trong kịch bản**; không chỉ "tên role tồn tại"; không lấy quyền collector thay cho actor.
- **Nhóm D** (session/knowledge — giả định actor): giữ điều kiện trong diff tối thiểu; **KHÔNG auto-True**
  từ tài khoản tồn tại / dữ liệu collector đọc được / credential của collector. Chưa đủ căn cứ → Unknown.
- **E1 — `p_crafted_mo_present` (2745)**: GIỮ dạng **conditional fixture** của kịch bản lab. Cần bằng chứng
  file `.mo` hợp lệ thực sự tồn tại trong đúng trạng thái. KHÔNG suy attacker có upload/plant hay đã đạt XSS
  (Wordfence tách "traversal / nạp file dịch" khỏi chuỗi XSS cần đưa được file dịch lên site).
- **E2 — `p_file_outside_docroot` (41773)**: GIỮ; tách "file tồn tại" (deployment) khỏi "attacker biết đường
  dẫn" (knowledge phải được **khai báo trong kịch bản**, không gọi là "giả định mềm" rồi bỏ qua). Vắng marker
  lab KHÔNG chứng minh mọi file ngoài docroot vắng/không đọc được.
- **E3 — `p_auth_content_creation` (6340)**: GIỮ **capability của actor/role được chỉ định** + giữ kịch bản
  authenticated (D-015). "Tồn tại một role có quyền" hoặc collector admin **KHÔNG đủ** để predicate True.

## 3. Hệ quả (đã xác nhận)

- **B=False → NotApplicable nhánh a** dù browser predicate Unknown ⇒ loại nhóm A KHÔNG làm fixed-build thành
  Unknown; chỉ affected-build mới phụ thuộc phần còn lại của path.
- **6341 vẫn Unresolved**, nằm ngoài 69 ca chấm; sửa path không thay ground truth.

## 4. Ranh giới note này

- Không sửa mapping/code/nhãn/template; không thu thập; không chạy benchmark.
- Phần **thực thi amendment là bước RIÊNG** sau này: đóng băng mapping mới → **Arm U (mapping mới) diff với
  Arm U cũ** (kiểm prediction-neutral, không mặc định đã đúng) → **Arm S** (cùng mapping mới + facts đã xác minh).
- D-052/D-053 vẫn PROPOSED; TA framing (D-040) + biên Fusion (D-051) vẫn mở.
