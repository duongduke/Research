# Fusion v2 — WPScan coverage survey (specialist role, offline)

Ngày: **01/11/2026**. Trạng thái: **PROPOSED / khảo sát quyết định** (D-063). Chưa chạy target, chưa tích hợp tool — chỉ để trả lời "specialist (WPScan) có thêm bằng chứng đáng kể so với recon + Nuclei cho 16 CVE WordPress không?"

> Nguồn: mapping `02eede51…`, `experiments/methods/NOTE-nuclei-coverage-2026-10-27.md`, snapshot/patch. Không gọi mạng, không chạy WPScan, không đụng target.

## 1. Corpus WordPress (16 CVE)

- **Core (6):** 2015-3440, 2017-1001000, 2019-8942, 2021-29447, 2022-21661, 2023-2745.
- **Plugin (10):** 2019-10692, 2020-25213, 2021-24917, 2023-28121, 2023-32243, 2023-3460, 2023-5798, 2023-6553, 2024-10924, 2024-28000.

## 2. Bảng per-group: WPScan thêm gì so với recon + Nuclei

Ký hiệu: **recon** = probe đã có trong mapping (`recon_wp_generator`, `recon_plugin_readme_version`, `recon_php_header`, asset, route, users). **Nuclei** = template đã pin (`✔` runnable / `✘` exploit-shaped withheld / `—` không có).

| Nhóm (CVE) | B/P hiện có từ recon | Nuclei | WPScan có thể thêm | API/credential cần | Trùng nguồn / giới hạn |
|---|---|---|---|---|---|
| Core version B (3440, 1001000, 8942, 29447, 21661, 2745) | `recon_wp_generator` (meta generator) — verified | 21661 ✔, 2745 ✔; còn lại — | **≈ không thêm**: WPScan đọc cùng meta generator / readme.html / RSS → same-source | không cần API (detection miễn phí) | same-range (generator); WPScan version bị fool nếu generator ẩn |
| Core precondition P (comments-open 3440; php8 29447; author-role 8942/29447; trigger-plugin 21661; mo-present 2745) | 3440 `probe_comment_form` pending; 29447 `recon_php_header` v; author role `needs_control` | — | **không thêm**: WPScan không có check đặc hiệu cho các precondition này | — | role/PHP8/plugin-fixture không phải "scan finding" |
| Plugin version B (10692, 25213, 24917, 28121, 32243, 3460, 6553, 10924, 28000) | `recon_plugin_readme_version` (readme Stable tag): v 24917/3460/6553/10924; pending 10692/25213/28121/32243/28000 | 10692 ✔, 24917 ✔, 6553 ✔; còn lại ✘/— | **thêm nhẹ, 1 ca thật**: 10692 readme `Stable tag: trunk`, version ở changelog head → WPScan có thể đọc changelog/asset → lấp gap D-042 "10692 changelog-version". Các ca readme bị chặn (25213/28000) WPScan cũng dùng readme → cùng bị chặn | không cần API (detection miễn phí) | same-readme với recon; fallback changelog là tín hiệu mới chỉ cho 10692 |
| Plugin active/installed P (28121 `p_woocommerce_active`, 32243 `p_elementor_active`) | asset presence (mapping ghi "observable, không artifact") | ✘ | **thêm nhẹ**: WPScan active-detection (route/asset enqueue) ≈ asset probe đã có → overlap | không cần API | overlap recon asset |
| Known user/admin P (28121 `p_known_admin_id`, 32243 `p_known_username`) | `probe_users_route` (`/wp-json/wp/v2/users`) pending | ✘ | **overlap**: WPScan user enum (`?author=N`, REST users) trùng `probe_users_route` | không cần API | same-response |
| Registration open P (3460 `p_open_registration_form`) | `probe_um_register_form` verified | ✘ | **overlap**: WPScan không check UM form cụ thể bằng probe đã có | — | — |
| 2FA gate / route P (10924) | `probe_two_fa_route` verified | ✘ | **không thêm** | — | — |
| reachability P (6553 `p_plugin_files_present`) | `probe_direct_file_reachable` verified | ✔ | **không thêm** | — | — |
| Reference (affected range / fixed) | snapshot advisory/CPE + `patch_ranges` (32/32) | — | **wpvulndb lookup = advisory aggregator** → trùng snapshot/advisory, KHÔNG phải quan sát target, không độc lập | cần **WPVulnDB API token** (free tier, rate-limit) | same-range với advisory/NVD |

## 3. Yêu cầu API/credential (tóm tắt)

- **Version/plugin detection (miễn phí):** không cần API token, chạy passive unauth — nhưng đây chính là phần overlap với recon.
- **wpvulndb vulnerability lookup:** cần **WPVulnDB API token** (miễn phí, giới hạn rate) hoặc DB local. Đây là *reference*, không phải observation; dùng nó làm "kênh advisory thứ hai" không tăng tính độc lập.
- **Authenticated checks:** không liên quan — Arm U pilot là unauth.

## 4. Kết luận (khuyến nghị cho specialist role)

- **Giá trị thêm của WPScan trên corpus này là THẤP, gần như overlap với recon** (cùng đọc readme.txt / generator meta) + một kênh advisory trùng snapshot (wpvulndb).
- **Điểm thêm duy nhất có thật:** 10692 version qua changelog head (gap D-042) — WPScan fallback có thể lấp; nhưng đó là 1 ca, có thể xử bằng một probe `recon_plugin_changelog_version` thay vì nguyên bộ WPScan.
- **Không tích hợp WPScan chỉ để đủ số agent.** Giữ `specialist` là interface rỗng. Nếu một ca cụ thể lộ gap readme-bị-chặn mà WPScan có tín hiệu khác (chưa thấy trong 16 ca), làm một check mục tiêu riêng thay vì bật nguyên tool.
- Phạm vi khảo sát này chỉ cho 16 CVE WordPress hiện tại; nếu mở rộng mẫu (60→90→100) có nhiều plugin hơn thì đánh giá lại coverage WPScan khi đó.
