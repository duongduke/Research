# Rà soát thiết kế tích hợp Nuclei vào Fusion v2

**Khuyến nghị triển khai offline adapter cho 24917 trước.** Cặp capture V12 đủ để kiểm đường nhận observation và verifier trên fixture đã lưu. Giữ 23752 làm đối chứng dùng chung evidence, và tách hardening 6553 khỏi thay đổi adapter. Phạm vi đề xuất ghi tại D-073.

## Đối chiếu ba template

| Template | Kết quả kiểm và cách dùng đề xuất |
|---|---|
| 24917 | Inventory và V10 ghi plugin tắt. V12 đã khôi phục plugin active trên cả 1.9 và 1.9.1. Bản 1.9 trả 302 với Location mang marker và khớp. Bản 1.9.1 trả 302 đến `?404`, thiếu marker nên không khớp. Note V12 ghi rõ ảnh chụp state của ca dương được lấy lại ngay sau GET. Dùng raw pair này cho test offline. Ghi Location đã redact như witness disclosure, không follow. Việc diễn giải witness thành `p_secret_login_configured` vẫn qua contract và verifier. Decoy có thể đã đủ để rule hiện hành chốt một số verdict, vì vậy witness mới chưa đảm bảo TP tăng. |
| 23752 | YAML stock có hai path, còn recon dùng path `/api/index.php/…` với override `Accept: */*`. Matcher Nuclei kiểm header JSON và các key `links/attributes`; contract recon dùng dấu hiệu cấu hình riêng. Hai quan sát khác request hoặc khác capture nên ghi chung nhóm nguồn/surface nếu thích hợp. Dùng `same-response` khi trỏ cùng raw response. Giữ ca 23752 để test không đếm lặp khi dùng lại cùng raw. Native matcher hit tự nó chưa đủ cho claim đọc được JConfig. |
| 6553 | Readme matcher kiểm tên sản phẩm và HTTP 200, chưa trích version. Request POST của YAML dùng Content-Dir ngẫu nhiên, khác request benign của recon. V12 ghi phía client nhận 0 byte sau khi kết nối đóng, còn server ghi lỗi include. Record này chưa chứng minh body đã nhận đầy đủ. Tách test native signature khỏi control benign 1.3.8. Sau sửa rewritten-200, chỉ dùng witness 200 với body thực rỗng và `response_complete=true` cho claim reachability. Thiếu metadata, rewrite/nonempty, incomplete và no-match giữ Unknown. |

Nguồn kiểm gồm `experiments/methods/data/nuclei_scan_v12.json`, các capture ở `experiments/methods/nuclei/scans-v12/`, note D-050 §3.2/§3.3/§7, YAML đã pin và `experiments/fusion-v2/config/evidence-contracts-live.json`.

Với 24917, matcher stock tìm marker trên toàn bộ header block, còn kiểm tra DSL chỉ loại Location chứa `wp-login.php`. Contract adapter cần tự xác nhận status redirect và marker nằm trong Location đã parse. Frozen mapping ghi phép thử có Referer từng bị gỡ khỏi tập probe do chạm đường disclosure. Tái sử dụng raw V12 để kiểm offline giữ nguyên ranh giới đó. Phép chạy live sau này cần quyết định về thao tác disclosure này. Với 6553, JSONL match của heartbeat không chứa raw readme của lượt trước. Version chỉ có thể đi từ một artifact readme riêng có token thực sự và đủ điều kiện verifier.

## Handoff triển khai offline

1. Lưu snapshot có hash của nguồn/config hiện tại theo allowlist trước khi sửa. Ghi nhãn fix-v1 hiện tại. Giữ bí mật, target config và log ngoài snapshot.
2. Tạo adapter thử nghiệm mặc định tắt cho 24917. Dùng interface runner có thể thay bằng stub trong test. Khi chuẩn bị native runner, pin binary và đúng đường YAML cùng SHA-256, dựng argv cố định, tách config và kiểm target loopback. Verify cờ cô lập bằng help của binary đã pin trước khi dùng thật. `-id` chỉ là bộ lọc, nên cần kiểm tập template, request và đường chạy subprocess. Chặn follow redirect ở runner và kiểm bằng test. Runtime offline dùng fixture đã lưu hoặc stub.
3. Kiểm đường từ dispatch tới observation, claim, verifier và ledger. Executor hiện chọn trường cụ thể từ adapter record. Chuyển qua đủ provenance gồm template hash, request đã redact, matcher, raw ref/hash và metadata capture. Dùng raw manifest thật, namespace mới cho test, giữ state/actor/run scope và G7. Match từ fixture dương hỗ trợ đúng predicate trong phạm vi contract, no-match âm giữ Unknown. Test riêng lỗi runner, thiếu hoặc sai hash, lệch CVE/scope và dữ liệu response sai shape. Với G7 pending, lưu observation và chặn claim quyết định.
4. Dùng 23752 làm test cùng raw và dependency, kiểm status/header/body theo contract tương ứng. Với 6553, giữ task sửa rewritten-200 riêng và chỉ mở claim khi complete-empty gate qua kiểm. WPScan và bốn template SQL/traversal vẫn ở phần quyết định phạm vi riêng.

Runtime cần route adapter theo check ID đã đăng ký. `probe_additions` cấp catalog và metadata G7, còn verifier tra rule thực thi từ `checks`. Đường `no_match`/unavailable hiện bỏ raw refs khi dựng observation, vì vậy test audit cần xác nhận capture đã thu vẫn lưu được. Check ID dùng để ràng buộc provenance và dependency phải do runtime gắn từ task. Đăng ký dependency ở `source-dependencies.json:check_groups` và kiểm đường config thực sự được nạp.

## Ma trận đánh giá

Dùng bốn cấu hình mới trên một bộ case và tập capture đã cố định, với cùng rule kết luận. Evidence recon là tập con của evidence recon + Nuclei. Cả deterministic và LLM nhận cùng observations/contract tương ứng ở mỗi cột.

| Cách diễn giải | Recon | Recon + Nuclei |
|---|---|---|
| Deterministic | 1 | 2 |
| LLM | 3 | 4 |

Chênh lệch 2−1 và 4−3 đo tác động của evidence thêm trong từng cách diễn giải. Chênh lệch 3−1 và 4−2 đo tác động của cách diễn giải trên evidence cố định. Planner cần phép đo riêng vì replay này giữ cố định đường thu bằng chứng. D-069, fusion v1 và V12 dùng để đối chiếu lịch sử. Kiểm tra duplicate của 23752 dựa trên cùng artifact. Hiệu ứng trên verdict của những lần thu khác request cần đo.

`deterministic-control` là điều kiện để chạy ma trận. Có thể hoàn thành adapter offline và các test acceptance trước. Khi chuẩn bị chạy native runner trên lab cần scope và quyết định riêng.
