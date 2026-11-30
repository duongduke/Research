# Rà soát audit Arm S và khuyến nghị chốt phạm vi

Ngày: 28/10/2026. Đối tượng: `notes/arm-s-facts-audit-2026-10-28.md` (DRAFT) và phần diễn giải researcher do người dùng gửi. Đây là review và đề xuất cụ thể hóa D-052, **không phê duyệt chạy lab, sửa mapping/code hay chạy benchmark**. D-052 vẫn PROPOSED; các quyết định đã chấp nhận không bị sửa.

## 1. Kết luận đề xuất cho hai câu hỏi chính

**#1 — Chấp nhận inventory có nguồn và xác minh đúng thành phần triển khai; không chấp nhận image digest đơn độc làm phiên bản ứng dụng/plugin.** Phiên bản phải đến từ metadata/tệp phiên bản/lệnh đọc của đúng thành phần trong instance hoặc snapshot tương ứng. Pin/archive/digest hỗ trợ truy xuất nguồn và phát hiện lệch trạng thái. Một chuỗi inventory bất biến, có mapping component/version đáng tin cậy và kiểm soát mọi lớp ghi/mount cũng có thể đủ, nhưng chưa được chứng minh cho lab này. Cấu hình phải có bằng chứng về trạng thái có hiệu lực; dùng lại raw capture lịch sử phù hợp được, không bắt buộc mọi fact đều thu mới.

**#3 — Thực hiện D-047 thành bước kiểm soát riêng trước khi đo Arm S.** Liệt kê chính xác các điều kiện bị loại và giữ nguyên các điều kiện còn lại; đóng băng mapping mới; kiểm chứng Arm U với mapping mới; sau đó Arm S dùng chính mapping đó. Giữ lại Arm U cũ. Đây là thứ tự logic trong đợt triển khai được duyệt sau này, không phải lệnh sửa ngay. Dự kiến prediction-neutral của D-047 cần được kiểm, không thay cho phép kiểm.

## 2. Điều đã kiểm chứng và giới hạn spot-check

- Mapping hiện tại khớp anchor `fb1d78ea…`. Đếm cấu trúc cho **54 cặp (CVE, condition)** trong union paths; nhân theo case thành **125 điều kiện**, cộng **70 phiên bản = 195**. Ma trận 70 ca tại §3.3 của audit khớp số học với bảng tổng hợp.
- Version: SR18/SRS7/DEF45; điều kiện: SR28/SRS10/DEF37/CIRC28/HTTP8/MISS7/CLIENT7. Đây là kiểm **cách đếm và nhãn phân loại đã ghi**, không chứng nhận từng bằng chứng đúng.
- Spot-check có chủ đích 12 fact đại diện, không phải mẫu ngẫu nhiên hoặc kiểm toàn bộ 195 fact. Có các đọc hợp lệ cho 10692/10924 version, 10924 2FA, 6340 version/module, 23017 revision gói và nội dung cấu hình Apache. Đồng thời phát hiện các phân loại SR chưa được nguồn hỗ trợ, nêu dưới đây. Không suy ra tỷ lệ lỗi của toàn audit từ mẫu này.

## 3. Các sửa cần làm trước khi dùng audit làm spec

### 3.1 Digest không thay phiên bản của thành phần

`experiments/26cve/_batch2-stack/compose/docker-compose.yml:25,34` dùng cùng WordPress image digest cho wp-v/wp-f; dòng 31/40 gắn hai thư mục `./wordpress/v` và `./wordpress/f` lên `/var/www/html`. Phiên bản plugin nằm trong cây mã này. Do đó một `docker inspect` xác nhận image không phân biệt được hai phiên bản plugin. Cần đọc đúng plugin/core đang được triển khai hoặc có chứng cứ tương đương cho chính cây mã đó.

Tài liệu chính thức [Docker — Bind mounts](https://docs.docker.com/engine/storage/bind-mounts/#bind-mounting-over-existing-data) xác nhận mount che nội dung có sẵn trong image. Đây là giới hạn cơ chế, đồng thời có phản ví dụ cụ thể trong workspace. `dpkg-query` đọc database gói của instance là quan sát inventory đã cài, không nên gộp với lời khai phiên bản trong compose. Vẫn cần nối đúng gói/binary/ứng dụng, đặc biệt khi ứng dụng được cài ngoài package manager.

### 3.2 Chưa được dùng 63 như số fact đã xác minh dùng được

63 = 46 SR + 17 SRS; 17 SRS không có output gốc theo chính định nghĩa của audit. Ngoài ra:

| Fact | Nguồn được audit dẫn | Vấn đề đã xác nhận |
|---|---|---|
| 41773 exact version, 3 ca gắn SR | `experiments/reproduce-cve-2021-41773/01-containers.txt` | Chỉ có image ID/digest; chưa có quan sát `httpd -v` hoặc chuỗi nối digest với phiên bản được xác minh. Audit §3.1 tự thừa nhận thiếu này. |
| 3440 `p_content_column_is_text_64k` | `experiments/26cve/CVE-2015-3440/artifacts/3440-db-state.txt` | Độ dài dữ liệu 145/65535 sau PoC không chứng minh schema/kiểu cột. Audit vừa gắn SR vừa ghi cần `SHOW CREATE TABLE`; phải phân loại lại. |
| 10924 `p_skip_onboarding_route`, 3 ca gắn SR | Transcript `reproduce-ca-A.txt` và script đọc version/options | Khối đọc server chỉ có version/2FA/user; không chứng minh route được đăng ký. Không được biến fact cấu hình thành fact route nếu chưa có phép suy luận/kiểm chứng riêng. |

Cần phân biệt: có file raw → nguồn đúng instance/state → nội dung đủ hỗ trợ đúng fact → đủ để kết luận predicate. Các bước này không đồng nhất. Tỷ lệ phụ ở §2.1 cũng cần sửa: 46/195 = 23,6%; 17/195 = 8,7%.

### 3.3 Không loại cả 24 actor fact bằng cách viện D-047

D-047 ghi rõ giữ các điều kiện **deployment-side (config/feature/actor)** và loại những điều kiện exploitation-side được nêu. Nó không yêu cầu bỏ mọi điều kiện có chữ role/auth/user. Nhãn phương án “L3 authenticated probing” trong D-047 cũng không có nghĩa mọi thao tác dùng quyền quản trị đều là chứng minh khai thác mức 3.

Phải tách: (a) role/capability, cấu hình đăng ký và chính sách truy cập đọc được ở server; (b) giả định actor có credential/session hoặc biết username/admin ID; (c) quyền của bộ thu thập. Đọc role trong DB bằng quyền bộ thu thập không cấp session cho attacker. Tài khoản tồn tại không chứng minh attacker đang sở hữu nó. Không tự chuyển các điều kiện này thành True, xóa khỏi path, hoặc bỏ qua; cần nêu threat model và khả năng quan sát cho từng predicate. Không đủ bằng chứng thì Unknown.

### 3.4 Client-side và nhãn 6341 phải diễn giải riêng

“Bốn CVE này luôn Unknown nếu chưa bỏ browser/victim” quá rộng. Khi xác định B=False, `methods.py::_conclude_level2` trả NotApplicable nhánh a dù điều kiện browser Unknown. Với bản affected, gỡ điều kiện client cũng chưa bảo đảm Applicable nếu còn điều kiện deployment-side chưa biết. **6341 vẫn Unresolved và nằm ngoài 69 ca chấm**, kể cả sau khi sửa path; không dùng sửa mapping thay cho giải quyết ground truth.

### 3.5 43 là tổng lớp theo mapping cũ, chưa phải khối lượng bắt buộc thu mới

7 MISS + 8 HTTP + 28 CIRC = 43 đúng số học. Nhưng cần tính lại sau D-047, xác định bằng chứng lịch sử tái dùng được, và chốt Arm S bổ sung hay thay hoàn toàn HTTP. Đề xuất ở đây là Arm S nhận HTTP hiện có cộng quan sát nội bộ được phép; HTTP hợp lệ vì vậy không tự biến thành dữ liệu cấm. Không suy predicate từ kết quả PoC; một capture HTTP độc lập có request/response hợp lệ có thể hỗ trợ đúng predicate theo contract đã khóa.

Không cần ép mọi predicate đều có giá trị khi affected-build đã bị loại hoặc một đường điều kiện đã được quyết định. Nếu thiết kế yêu cầu thu đủ inventory bất kể kết luận, phải ghi đó là lựa chọn bao phủ dữ liệu, không phải điều kiện bắt buộc của luật suy luận. Chưa phê duyệt con số 43/125 hay 400–550 lệnh làm phạm vi thực thi.

### 3.6 Chưa có bằng chứng live drift của 3460

Workspace có zip 2.8.x không chứng minh instance chạy 2.8.x. `_batch2-stack/releases/README.md:3` nói zip lớn nằm trên VM; `CVE-2023-3460/artifacts/3460-fixed-fixture-align-2026-10-16.txt:32,37` còn ghi HTTP readme 2.6.6/2.6.7 ở thời điểm capture. Viết “thiếu chuỗi xác minh archive/instance hiện tại”, không viết “đã phát hiện version runtime lệch”.

### 3.7 Cổng xác minh facts cần hơn hash và tên state

Hash khớp chỉ chứng minh bytes không đổi; state tự khai khớp tên ca chưa chứng minh nội dung đúng. Spec cần ít nhất: nguồn/lệnh nằm trong danh sách cho phép; instance/component đúng; trạng thái được quan sát đúng snapshot; lệnh thành công và parse được; trường dữ liệu thực sự hỗ trợ fact; phạm vi cấu hình có hiệu lực được xét; provenance/raw lưu được và không lấy kết quả PoC/nhãn. Không đạt thì Unknown với lý do. Không nâng trạng thái probe HTTP bằng fact nội bộ.

Lệnh đọc phải được tách khỏi script tái hiện có thay đổi cấu hình; không chạy nguyên `11-wp-2fa.sh`/script repro dưới tên bộ thu chỉ đọc. Tệp hoặc thư mục tồn tại không tự chứng minh endpoint public; option bật không tự chứng minh route reachable; đọc một config không mặc định là toàn bộ cấu hình có hiệu lực. Đây là vấn đề hỗ trợ ngữ nghĩa của fact, không giải quyết chỉ bằng hash.

## 4. Bước tiếp theo được đề xuất

Sửa audit DRAFT theo các điểm trên → lập diff D-047 chính xác → tính lại ma trận fact cần thiết → soạn spec bộ thu với nguồn, quyền, phép kiểm và phương án phục hồi đúng state. Giữ nguồn phiên bản và cấu hình theo cùng nguyên tắc: quan sát đúng thành phần/state, có nguồn truy ngược, không suy từ kết quả. Chỉ sau khi phạm vi được duyệt mới thu lab.

Tiếp tục giữ Nuclei V12 làm tham chiếu HTTP đã đo; không hứa recall tăng hoặc Fusion thắng. Không gọi quan sát version/config là code reachability analysis khi chưa xây phép phân tích reachability. Biên thao tác Fusion theo D-051, TA framing theo D-040 và nhãn 6341 vẫn mở.

Lượt review chỉ đọc artifact và ghi nhận nhận xét. Không SSH/Docker/VM, không thu mới, không thay code/mapping/nhãn/template, không chạy fixture hay benchmark. Bản audit gốc giữ nguyên DRAFT để researcher sửa có đối chiếu.
