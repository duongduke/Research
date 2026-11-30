# Đánh giá preflight Arm S và hướng xử lý hai ca 12640

Ngày: 29/10/2026. Review dữ liệu đã lưu; không kết nối hoặc thực thi lab. Hướng tiếp theo được ghi là **D-057 PROPOSED**, chưa duyệt một recipe triển khai mới hoặc benchmark.

## Khuyến nghị

Ưu tiên gỡ hai ca 12640 trong một nhánh có giới hạn, đồng thời chuẩn bị ma trận thu Arm S cho phần còn lại. Không cần chọn giữa chờ hai ca này và chạy ngay toàn benchmark. Preflight hiện xác minh được các phép đọc đã thử và khả năng phục hồi option; chưa xác minh toàn bộ các contract cho WordPress/Drupal/Joomla/Apache/nginx và chưa tạo đủ input Arm S.

Việc cần giao tiếp là chuẩn bị nguồn installer đúng phiên bản + recipe cô lập + đối chiếu danh tính ca, không mặc định dựng thêm DB và không chạy benchmark ngay. Thiếu dữ liệu được giữ nguyên, không loại ca khỏi mẫu chấm.

## Đối chiếu kết quả đã có

- Có 77 record: 57 server-read, 11 deployment-definition, 9 HTTP. Manifest kê 427 file và kiểm lại không có hash mismatch; hai file manifest nằm ngoài danh sách đó.
- O1 đọc stored option trên single-site: ON/fixed có `login_protection_enabled=1`, roles `['administrator']`; OFF có `0`, `[]`. H1 thực tế lần lượt 400/400 và 404. Stored option chưa tự chứng minh toàn bộ effective configuration.
- P-A có `restore_exact:true` và canonical hash khớp baseline `bb43ce8c…`, kèm phép đọc kiểm sau phục hồi. Đây là kiểm option baseline, không phải kiểm mọi tác dụng phụ có thể có của ứng dụng.
- `12640 config_off.p_installer_public` có derived **negative** hợp lệ theo bằng chứng phối hợp: thư mục/index vắng trong cây đang phục vụ, cấu hình mặc định và HTTP 404, với vhost/alias đã kiểm. Riêng HTTP 404 vẫn **ambiguous**. Không cần đổi derived thành Unknown chỉ vì record HTTP riêng lẻ chưa đủ.
- Hai ca config-on thực sự chưa đạt state. Không có clone được tạo. Dữ liệu chứng minh thiếu installer trong các cây/image đã kiểm và thiếu recipe cô lập được duyệt; chưa chứng minh DB mới là điều kiện bắt buộc chỉ để đọc UI installer, hoặc lý do đóng gói cụ thể của upstream.

Nguồn: `experiments/arm-s/arm-s-preflight-6case-2026-10-29/{README.md,RECORDS.md,MANIFEST.json,derived/,prep/P-A/,prep/P-B/BLOCKER.md,records/}`. Không sửa các artifact có manifest trong lượt review này.

## Hai điểm cần sửa trong diễn giải

**Hai ca chờ không phải hai phép thử giảm FP do cấu hình.** `config_on_vuln` có GT Applicable, kiểm ca dương/recall; `config_on_fixed` có GT NotApplicable-a, kiểm bản vá. Ca trực tiếp kiểm việc loại cảnh báo do cấu hình chặn là `config_off` (NotApplicable-b), đã thu. Vẫn nên hoàn tất bộ đối chứng, nhưng không cần dùng một lý do FP-reduction không đúng để biện minh việc này. Chưa có kết quả mới về hiệu quả Fusion hoặc lợi ích đa nguồn so với advisory_observed.

**Ca cũ mô phỏng cấu hình do installer tạo, không phải đã xác minh installer công khai.** `experiments/26cve/CVE-2020-12640/artifacts/12640-lfi.txt:5` ghi positive control “as a public installer would set”; mapping đóng băng tại `notes/collector-mapping-30cve.md:880` ghi `installer-created config simulated`. Vì vậy bổ sung installer thật là một thay đổi deployment cần ghi nhận và đối chiếu, không gọi là khôi phục nguyên trạng một endpoint đã được đo. Không dùng kết quả PoC cũ để cấp True cho `p_installer_public`.

Nếu deployment mới được dùng cho đánh giá, cần xác định quan sát U/S và GT phù hợp với state đó. Giữ V12 lịch sử; không so trực tiếp Nuclei-U trên deployment cũ với Fusion-S trên deployment mới rồi quy khác biệt cho quyền quan sát hay phương pháp. Không tự sửa mapping/nhãn để làm khớp deployment.

`PENDING` của bước thu cũng không bắt buộc prediction toàn ca là Unknown. Nếu B=False được xác minh bằng version trên đúng instance/state hợp lệ, quy tắc hiện tại vẫn có thể cho NotApplicable-a dù điều kiện chưa biết. Không dùng bản đọc từ instance sai state để tự điền ca config-on.

## Nhánh chuẩn bị D-057 được đề xuất

1. Lấy nguồn chính thức đúng release 1.4.3/1.4.4, lưu URL, version, SHA256 và file inventory. Kiểm xem có archive phù hợp đã lưu trong dự án trước khi tải. Đối chiếu installer/dependencies với cây/image hiện có; không dùng latest hoặc fixture giả lập UI.
2. Đọc source/entrypoint để chọn recipe nhỏ nhất phục vụ đúng UI trong môi trường cô lập. Chưa mặc định cần DB snapshot: installer 1.4.3 có các bước check environment/create config/test config; bằng chứng source này là gợi ý kiểm recipe, chưa phải phép thử runtime chứng minh không cần DB. Tham chiếu [installer/index.php tại tag 1.4.3](https://github.com/roundcube/roundcubemail/blob/1.4.3/installer/index.php) và [installer/check.php](https://github.com/roundcube/roundcubemail/blob/1.4.3/installer/check.php).
3. Recipe phải ghi image/source pin, tối đa hai app clone, vùng ghi và network riêng, port loopback, baseline/cleanup và nhận diện ca trước/sau. Nếu cần DB, nêu chính xác service/schema/snapshot, nguồn dữ liệu và credential riêng; đó là nội dung bổ sung cần duyệt trong scope mới, không tự nối DB gốc. Không mở quyền PoC, CGI, planted PHP/marker, payload hoặc setup POST.
4. Ghi rõ phần nào tái dựng state cũ và phần nào mới; kế hoạch làm mới quan sát U/S nếu deployment đổi. Nếu không chứng minh được tính tương đương, ghi phiên bản fixture/nhánh mới và không âm thầm thay ca lịch sử.

Song song, chuẩn bị danh mục fact của toàn benchmark: dùng lại bằng chứng đạt gate, thu phần được phép theo contract, giữ unresolved/unavailable rõ ràng. Mọi đợt thực thi ngoài sáu ca D-056 cần phạm vi lệnh/state phù hợp; không suy quyền chạy toàn bộ từ kết quả preflight.

Trước benchmark: đóng băng input/rule và projection D-047, tách hiệu ứng mapping/actor/access; cấp cùng internal version cho cpe_only/advisory_only/patch_only và cùng tập điều kiện hợp lệ cho advisory_observed/fusion. Giữ advisory_observed làm đối chứng bắt buộc cho giá trị đa nguồn. Mẫu chấm/metric D-026 và lịch sử V12 giữ nguyên.

## Sửa kỹ thuật trước đợt thu rộng

Các request lưu trong preflight dùng `curl -L --max-redirs 3 --proto-redir =http` rồi kiểm `url_effective`. Cách này giới hạn scheme/số hop nhưng **không chặn khác origin trước khi theo redirect**. Đợt này có 0 hop nên không thấy truy cập ngoài origin; không cần loại các capture hiện có vì một vi phạm chưa xảy ra. Tuy nhiên chưa thể báo cơ chế chặn same-origin đã được xác thực.

Đợt sau cần tắt tự theo redirect, hoặc xử lý từng hop: đọc Location, resolve URL và kiểm origin được phép trước request tiếp theo, có giới hạn tổng thời gian/số request. Đây là sửa lớp vận chuyển để đáp ứng scope D-056, không đổi predicate/label. Ghi đính chính riêng, không sửa raw capture hoặc manifest cũ.

## Trạng thái sau review

Mapping `fb1d78ea…`, cases `758324e7…`, spec D-055 `de3ff7e5…` kiểm hash vẫn khớp. Không chạy SSH, VM, Docker, HTTP lab, collector hoặc benchmark; không sửa code, raw data, frozen spec hay kết quả. D-057 là đề xuất chuẩn bị một phạm vi mới, không phải phê duyệt thực thi recipe/DB chưa được trình.
