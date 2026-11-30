# Chốt helper WordPress và rà soát đợt thu Arm S đầu tiên

Ngày: 29/10/2026. Quyết định **D-062**. Review read-only bundle `experiments/arm-s/arm-s-collect-1-2026-10-29/`, ledger, guard và matrix; chưa kết nối lab hoặc thực thi bổ sung.

## Chọn bước tiếp theo

**Ưu tiên helper được pin, không cài WP-CLI vào app image.** Duyệt thu bổ sung cho các hàng WP C1/C2/C20–C25 trong phạm vi công cụ, state hợp lệ và guard bên dưới. Helper chỉ gỡ thiếu công cụ; không bảo đảm tám hàng thành công. C1/C2 còn plugin inactive; sáu hàng capability còn DB/app stopped. Không biến các chặn độc lập thành cùng một lỗi wp-cli.

Song song chuẩn bị phương án phục hồi state thiếu theo đúng ca lịch sử, không triển khai tất cả ngay. 6340 chỉ thiếu hai cấu hình8.6.9, không thiếu fixed8.6.10; 6553 cần đúng1.3.7 active/inactive;10692 cần activation prep riêng.12641 vẫn cần recipe/state/GT riêng. Không giữ mismatch vĩnh viễn chỉ vì lần thu đầu chưa deploy, cũng không sửa nhãn hoặc dùng state khác để lấp chỗ trống.

## Đính chính số liệu theo ledger

Manifest kê1999file, kiểm lại0hash mismatch;266record.106hàng đúng là81value/3negative/8unavailable/14state_mismatch. Phân rã chính xác:

| Nhóm | Kết quả |
|---|---|
|64 hàng version trong matrix|60value;2mismatch6553;2unavailable B18/B19 của12641|
|32 reuse|26value;6mismatch, chưa phải32đã qua gate|
|14mismatch|6340 tám hàng A6/A7/C4/C5/C8/C9/C17/C18;6553 bốn A15/A16/A30/A31;10692 hai C1/C2|
|8unavailable|B18/B19 và C20–C25; **C14/C15 ngoài106hàng**, không tính vào tổng này|

81value gồm version và điều kiện, không phải81version hoặc81fact đã được nhận cho evaluation. Phần summary “6340×10” trong báo cáo run đã gộp nhầm hai hàng10692. Rest-on8.6.9 và fixed8.6.10 đều có dữ liệu; chỉ hai tổ hợp8.6.9 `rest_off_jsonapi_on`/`both_off` thiếu.

## Scope helper được duyệt để giao lab

1. **Runtime:** dùng helper từ đúng app-image digest với entrypoint công cụ, hoặc runtime đã chứng minh tương thích về PHP/extensions/config. Mount đúng cây/config và WP-CLI PHAR đã pin version/hash, ưu tiên read-only. Không tái dùng PHP8.2 cho tất cả các ca. Các pin được báo:8942 PHP7.2.13;29447 PHP8.0.3/8.0.6;5798 PHP8.2.27. WP-CLI hiện có yêu cầu tối thiểu PHP7.2.24, nên PHAR mới cũng không tự chạy được trên7.2.13. Chọn release tương thích và kiểm `php -v`/`wp --info` trước bootstrap; không nâng PHP của app để chiều công cụ. [Yêu cầu cài đặt WP-CLI](https://make.wordpress.org/cli/handbook/guides/installing/).
2. **Nguồn công cụ:** cho phép trích WP-CLI từ helper pin đã có hoặc lấy một release cố định từ nguồn chính thức, lưu version/URL/bytes/SHA256. Không latest, không cài package vào app/image, không copy công cụ vào docroot. Thiếu pin/không tương thích thì pending, không thử nâng deployment. Tiền lệ helper O1 là `wordpress:cli-php8.2@sha256:b99fac444f68b8d41b23c6496c7c036082d86a2f6a2b669217d0987a06ef775f`; đây là tiền lệ instrumentation, **không** phải runtime phù hợp cho mọi case.
3. **Context:** giữ đúng docroot/realpath/mount, site URL/multisite scope, DB/prefix/env và plugin state của actor-case. Không persist credential/DSN vào argv/log. Không dùng skip-plugins để kết luận route/capability; O1 stored-option khác phép đọc runtime này. Kiểm API/CLI context: kết quả CLI không tự là bằng chứng route HTTP hoặc quyền hiệu lực nếu plugin/filter phụ thuộc SAPI/request. Chưa nối được ngữ nghĩa thì partial/ambiguous, không False.
4. **Guard:** dùng giới hạn FS/DB/config và restore D-061 cho bootstrap, record rõ tác dụng phụ. Read-only code mount không ngăn DB writes. Với capability phải chỉ định actor UID, capability cụ thể và kết quả granted; role config/collector admin không thay actor quyền hiệu lực. Route read chỉ dùng state plugin đúng ca; **không tự activate10692** trong scope đọc này.
5. **Existing stopped resources:** cho phép start tối thiểu các app hiện có cho C20–C25 và DB hiện có mà đúng app đó phụ thuộc, sau discovery chốt ID/mount/image/network/loopback và guard/backup. Không start cả stack tuỳ ý; nếu helper đọc được đúng cây khi app stopped thì chỉ start DB cần thiết. Không thêm/recreate DB, không reset/migrate schema/version, không trigger media/upload/PoC. Trạng thái DB/process có thể đổi khi start phải ghi nhận; cleanup stop đúng ID vốn stopped do run start, không stop resource vốn chạy. Gate thiếu thì giữ hàng đó pending.
6. **Resource/cleanup:** helper dùng tên/label/run_id và manifest riêng, một helper chạy tại một thời điểm, reuse image tương thích khi hợp lệ. Không HTTP service/port mới từ helper; không privilege escalation, Docker socket, CGI, payload hoặc truy cập hệ thống ngoài lab. Chỉ DB/network của target đã cho phép. Kiểm image-declared anonymous volumes; xoá đúng resource run-owned, lưu artifact trước dọn, không prune. Không retry các106hàng đã thành công chỉ để tăng số đo; lưu lần bổ sung riêng.

Đầu ra là bằng chứng bổ sung theo fact và acceptance gate, **không benchmark/input freeze**. Không cho phép actor-contract auto-True hoặc đổi rule/nhãn/mapping.

## State repair: cần gói triển khai có giới hạn, không trộn vào helper

- **10692:** chuẩn bị exact plugin version/main file + activation diff/hooks + guard/restore về trạng thái ban đầu. Không cấp False cho ca active từ instance đang inactive.
- **6340:** hai tổ hợp8.6.9 thiếu; lập module/route/field/actor state matrix, nguồn/pin, before/after và cách rollback. Không dựng lại fixed đã có hoặc gộp mọi mismatch thành ba state thiếu.
- **6553:** ưu tiên tái dựng đúng1.3.7 active/inactive rồi thu mới; giữ mismatch run1. Kiểm cached archive/file hash và state/activation/DB tương ứng. Không downgrade cây1.3.8 đang làm fixed control hoặc dùng output1.3.8 làm version của1.3.7. Loại liên kết provenance dẫn nhầm khỏi input, không sửa/xoá raw. Chưa từ lỗi dẫn nguồn này suy rằng toàn bộ V12 vô hiệu; nếu cần, audit từng source/timestamp/scan state riêng.
- **12641:** tiếp tục pending recipe/GT; C-05v2 UI-only không tự đóng B18/B19/C14/C15 hoặc bốn pending12640 lịch sử.

Đợt này cho phép chuẩn bị các gói trên bằng đọc source/artifact; chưa duyệt activation/module/config/version mutation, new deployment/DB, PoC hoặc đổi GT. Không cần giữ phần helper đang được duyệt chờ các gói này.

## Kiểm acceptance trước khi freeze

- **A11/A12:** DB stored `whl_page` là dữ liệu thật nhưng ngoài đường đọc WP-CLI đã định, và WPS Hide Login đang inactive. Chỉ ghi stored-config component, chưa nâng thành cấu hình redirect hiệu lực. Giữ raw/limitation; không tự mở phương án SQL thành nguồn hoàn chỉnh của mọi predicate.
- **C16/C19:** actor→role và role-permission config hỗ trợ capability nhưng chưa tự đủ kết quả effective granted cho actor; kiểm lại contract trước nhận.
- **C26/C27:** magic/`file` nhận diện MO và số message là hỗ trợ, chưa tự thay output parser đầy đủ theo C-10. Có thể đọc/parse offline trên bytes khớp hash bằng parser tương đương hai byte-order và ghi msgid; không bắt cài gettext.
- **Guard Drupal:** có DB backup và kiểm config/sites-default/cache; chưa thấy đã restore DB, cache+2dòng còn được ghi. Chỉ nói phần thay đổi đã quan sát trên bề mặt đã kiểm; không gọi toàn bộ DB/FS không đổi hay exact restore. Quyền có đường phục hồi không phải bằng chứng đã phục hồi.

Không cần coi các output này là sai hoặc xoá chúng; tách raw value, thành phần partial và fact đủ ngữ nghĩa. Giữ các trường hợp chưa đủ như chưa được nhận cho evaluation, cho đến kiểm contract xong. Không đổi status/raw/manifest run1 để làm đẹp kết quả.

Lượt review này chỉ cập nhật review/scope/context. Mapping02eede51…, cases504ecf92…, D055specde3ff7e5… và V12/V13 giữ nguyên; chưa dispatch lab, SSH/VM/Docker/collector hay benchmark.
