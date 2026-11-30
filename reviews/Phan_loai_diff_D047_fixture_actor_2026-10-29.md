# Rà soát phân loại diff D-047: fixture, capability và giả định actor

Ngày: 29/10/2026. Đầu vào: phân loại A/B/C/D/E do researcher trình qua người dùng. Đây là **khuyến nghị chốt thiết kế**, ghi D-053 PROPOSED; không phải lệnh sửa mapping, triển khai hay chạy thí nghiệm. Mapping đã kiểm vẫn là `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb`.

## 1. Khuyến nghị cho ba mục E

| Mục | Khuyến nghị | Giới hạn bắt buộc |
|---|---|---|
| E1 — `p_crafted_mo_present` (2745) | **GIỮ**, dạng fixture có điều kiện của kịch bản lab hiện tại | Quan sát file MO hợp lệ thực sự có tại vị trí phù hợp trong snapshot. Không suy từ archive ở workspace, kết quả marker hoặc việc script đã định plant. File tồn tại không chứng minh attacker có thể upload/plant. |
| E2 — `p_file_outside_docroot` (41773) | **GIỮ**, nhưng ghi tách phần đối tượng deployment và phần knowledge trong note | Có file phù hợp ngoài DocumentRoot là sự kiện; attacker biết đường dẫn là giả định kịch bản phải ghi rõ. Không tự biến toàn predicate thành True từ việc collector thấy đường dẫn. Không dùng marker lab vắng để kết luận mọi file ngoài docroot đều vắng/không thể bị đọc. |
| E3 — `p_auth_content_creation` (6340) | **GIỮ capability**, đồng thời giữ phạm vi actor/auth của kịch bản đã chấp nhận | Kiểm quyền có hiệu lực của actor/role đã chỉ định. Không thay bằng “tồn tại một role có quyền”. D-015 và method contract đã quy định kịch bản authenticated; không bỏ ngầm hoặc lấy quyền collector thay cho actor. |

Giữ predicate không đồng nghĩa cho giá trị True, cũng không tự giải quyết cách thu. Lần sửa tối thiểu này không tách/thêm predicate hoặc thay giá trị bằng giả định mới trong bộ suy luận. Note và ma trận facts có thể tách các thành phần để nêu rõ điều gì quan sát được và điều gì thuộc threat model. Nếu sau đó muốn mã hóa giả định kịch bản thành input hoặc thay nghĩa predicate, cần chốt hợp đồng và amendment riêng, áp nhất quán cho các phương pháp/nhánh.

## 2. Cơ sở của ba kết luận

### E1 — MO có sẵn trong kịch bản không phải năng lực plant/upload

Mapping dòng 1671–1675 định nghĩa file MO hợp lệ tại đường traversal, có ghi cần upload/plant trước. `experiments/26cve/_batch3-stack/scripts/repro/22-cve-2023-2745.sh:14` thực sự dùng docker cp/chmod/chown đặt `rq-c1.mo` trước request. Đây là fixture do lab tạo, không phải bằng chứng về một đường upload của attacker.

`experiments/26cve/CVE-2023-2745/README.md` giới hạn GT ở traversal và arbitrary translation-file load. Phân tích của [Wordfence, nhóm phát hiện CVE](https://www.wordfence.com/blog/2023/05/wordpress-core-6-2-1-security-maintenance-release-what-you-need-to-know/) cũng tách khả năng nạp tệp dịch qua traversal khỏi chuỗi XSS cần đưa được tệp dịch được chuẩn bị lên site. [Thông báo WordPress 6.2.1](https://wordpress.org/news/2023/05/wordpress-6-2-1-maintenance-security-release/) xác nhận sửa lỗi traversal qua tệp dịch.

Vì vậy đề xuất giữ fixture cho benchmark có điều kiện hiện tại, không tuyên bố một triển khai bất kỳ có thể bị XSS hoặc attacker tự đặt được tệp. Bộ thu chỉ quan sát snapshot đúng trạng thái; không plant file trong bước quan sát. Việc phục hồi fixture nếu cần thuộc phạm vi chuẩn bị state được duyệt riêng.

### E2 — File, quyền truy cập và kiến thức đường dẫn là ba nội dung khác nhau

Mapping dòng 1393–1396 gộp file tồn tại và attacker biết đường dẫn. `experiments/reproduce-cve-2021-41773/02-marker-and-cgi.txt` chỉ chứng minh marker được đặt trên ca weakened. README dòng 80 nói ca default không có marker đó, nhưng nhãn âm của ca default có căn cứ Require all denied, không cần diễn giải thành không tồn tại file nào ngoài docroot.

[Advisory Apache](https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2021-41773) mô tả traversal tới file ngoài các thư mục được ánh xạ và điều kiện bảo vệ truy cập. Marker chỉ là đối tượng đối chứng trong lab. Không dùng chuỗi marker/canary, PoC thành công hoặc quyền root của collector để cung cấp phần knowledge/quyền đọc của attacker.

Không gọi phần knowledge là “giả định mềm” rồi bỏ qua khi tính predicate. Nó phải có hợp đồng kịch bản được ghi nhận; nếu chưa được cấp giả định hoặc chưa biết, không tự kết luận toàn predicate True. Không đổi nghĩa từ “file bất kỳ phù hợp” thành “đúng tệp marker phải có” chỉ để thuận tiện thu.

### E3 — Quyền hiệu lực của actor được chỉ định

Mapping dòng 563–569 AND quyền tạo nội dung vào cả path REST lẫn JSON:API. Contract dòng 573 là auth(content-creation; lab dùng HTTP Basic Auth admin). D-015 đã chấp nhận phạm vi authenticated cho Ca B. Dữ liệu Arm S cần chứng minh đúng actor/role có quyền cần thiết theo cấu hình áp dụng, không chỉ có tên role trong DB.

Tài liệu [Drupal SA-CORE-2019-003](https://www.drupal.org/sa-core-2019-003) hiện mô tả cả các đường GET và nhiều web-service module; không được dùng kịch bản Ca B để khẳng định mọi đường của CVE đều bắt buộc authenticated. Mở rộng sang đường khác hoặc sửa D-015 không nằm trong diff D-047 tối thiểu này.

## 3. Nhóm C/D và phạm vi diff tối thiểu

- **C giữ trong đường điều kiện**, hiểu là capability có hiệu lực đối với actor/role thuộc kịch bản. Vai trò tồn tại, quyền được cấu hình, quyền được gán và actor có session là các nội dung cần phân biệt. Không tự kết luận chỉ từ quyền của collector.
- **D giữ nguyên điều kiện trong lần sửa tối thiểu**, ghi rõ đây là các giả định/điều kiện về session hoặc knowledge. Không cấp credential mới, không thử đăng nhập mới, không suy attacker biết username/ID chỉ vì collector đọc DB. Nếu hợp đồng chưa cấp giả định và không có bằng chứng thích hợp, giữ Unknown; không tự đẩy D khỏi paths để tăng recall.
- B giữ theo phạm vi deployment hiện tại. Việc một predicate được giữ không chứng nhận rằng một lệnh đọc đơn lẻ đã đủ hỗ trợ nó; các predicate gộp như route/reachability/self-fetch vẫn cần kiểm đúng ngữ nghĩa ở spec bộ thu. Vấn đề biên thao tác 23752 của D-051 vẫn mở.

Đề xuất diff tối thiểu **chỉ loại sáu predicate nhóm A khỏi các paths.all_of**:

| CVE | Predicate loại | Số fact theo case hiện tại |
|---|---|---:|
| 2020-12625 | `p_browser_executes` | 2 |
| 2019-6341 | `p_browser_executes_stored_file` | 1 |
| 2023-5631 | `p_browser_renders_use_data_uri` | 2 |
| 2024-37383 | `p_victim_click` | 2 |
| 2020-12640 | `p_attacker_writes_local_php` | 3 |
| 2021-29447 | `p_oob_attacker_reachable` | 2 |

Đối chiếu A/B/C/D/E bao phủ đủ 54 cặp (CVE, condition) trong mapping hiện tại. Nếu chỉ áp phép bỏ trên, chưa split/add/đổi nghĩa điều kiện: 54→48 cặp, 125→113 fact điều kiện theo case; cộng 70 version thành **183 mục inventory**. Đây là số học của diff dự kiến, **không phải số fact còn thiếu hay số lệnh phải chạy**, không phải benchmark mới. Inventory gồm cả ca Unresolved; mẫu chấm vẫn 69.

Hai hệ quả researcher nêu đúng: B=False vẫn kết luận NotApplicable nhánh a dù browser Unknown; 6341 vẫn Unresolved và ngoài mẫu chấm. Không sửa nhãn chỉ vì sửa paths. Dự kiến prediction-neutral của Arm U phải kiểm chứng bằng bước đối chứng riêng sau khi amendment được phép thực hiện.

## 4. Bước tiếp theo đề xuất

Researcher có thể dùng review này để viết note diff chính xác và cho engineer sửa audit DRAFT, phân biệt inventory/thiếu bằng chứng/giả định actor, rồi tính lại ma trận. Trong bản note, diễn đạt E1 là conditional fixture; E2 là đối tượng deployment cộng knowledge đã khai báo; E3 là effective capability dưới authenticated scenario D-015. Không auto-True bất kỳ mục nào.

Phần thực thi amendment sẽ là bước riêng: đóng băng mapping mới → Arm U với mapping mới và diff so với Arm U cũ → Arm S với cùng mapping mới và nguồn facts đã xác minh. Cần giữ kết quả cũ, không tune sau khi nhìn delta. Lượt review này không chạy các bước đó.

Không SSH/Docker/VM, không thu mới, không sửa mapping/code/nhãn/template, không benchmark hoặc cấp quyền khai thác. Chỉ ghi review và context; D-052/D-053 vẫn đề xuất, TA framing và biên Fusion chưa được tự giải quyết.
