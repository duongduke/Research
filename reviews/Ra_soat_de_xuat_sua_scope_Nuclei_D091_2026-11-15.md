# Rà đề xuất sửa scope Nuclei / D-091 — 2026-11-15

Phạm vi: rà offline screenshot đề xuất và đối chiếu decision, catalog, dữ liệu V12, runner/conclusion. Không sửa code/catalog/decision đã nhận, không chạy lab/API/benchmark. D-091 chưa có entry trong DECISIONS tại thời điểm rà.

## Nhận định và đính chính review trước

Có lỗi viện dẫn phạm vi. D-008 quy định mức kết luận, không tự hủy ngoại lệ kiểm tra lab ở D-049/D-050. D-072 còn chấp nhận Applicable qua payload tối thiểu như một con đường bằng chứng của mức 2. Scope table N63 quy toàn bộ payload về cấm D-008 và dùng catalog Fusion v2 để thu baseline về 24917-only không tái lập baseline chính V12 đã chọn tại D-051.

Review trước đã nêu giới hạn 24917-only nhưng chưa đối chiếu đầy đủ sự mâu thuẫn này với D-049/D-051. Chấp nhận manifest khớp chỉ kiểm tính toàn vẹn cấu hình, không chứng minh cấu hình đó đúng với baseline nghiên cứu dự định.

Tuy vậy, không được suy từ đây rằng cả 18 mục out_of_scope đều đã được duyệt chạy trong v2. D-074 vẫn hạn chế profile v2 và giữ bốn SQL/traversal chờ quyết định request/evidence rule; D-081 không sửa mapping sink 6553. Cần D-091 đối chiếu và chốt rõ phiên bản/phạm vi, không đổi nghĩa lịch sử.

## Các điểm phải sửa trong đề xuất screenshot

1. **V12 là baseline tổng hợp, không chỉ 4 CVE / 11 scan.** D-049 cho phép 12 template exploit-shaped trên container lab loopback với cleanup. D-050 chỉ cập nhật 11 record của bốn CVE lên V11; các record khác kế thừa. D-051 chọn kết quả tổng hợp này cho báo cáo, không tự cấp thêm quyền chạy. Bản tái thu N63 phải xác định toàn bộ tập template/case áp dụng, không chỉ chạy 11 lượt rồi gọi là full V12.
2. **Không flip cả 18 mục thành approved.** Có 15 mục payload/exploit và ba mục có lý do khác: 23752 trùng recon, 6553 sink ngoài path, 28000 version/mixed branch. Tách template tồn tại, quyền chạy theo profile, runner hỗ trợ, loại bằng chứng, claim mapping, và bằng chứng có mới hay không. Trùng recon không phải lý do cấm Nuclei-only.
3. **Metadata runnable cũ không phải quyền hiện hành.** `nuclei_scan_v12.json` có 41773 weakened `runnable:false` nhưng `scan_status:scanned_exploit`, `matched:true`, `exploit_authorized_by:D-049`; lượt thực tế khớp LFI, không RCE. Không lấy cờ pre-D049 hoặc catalog v2 mới để phủ nhận dữ liệu V12 tổng hợp.
4. **Không đặt mục tiêu phục hồi 11 TP.** N69 lịch sử recall11/32=.34375; N63 là mẫu số khác 29 Applicable. Ingress/state/request thay đổi có thể đổi kết quả. Giữ 42013 pending-equivalence, không bật CGI hoặc chỉnh request/matcher chỉ để đạt điểm cũ.
5. **Full Fusion v2 đòi runner + evidence contract + conclusion, không chỉ candidate.** Gate native hiện giới hạn một HTTP block/request (`runtime/nuclei_matchers.py`); stock template nhiều bước cần profile riêng hỗ trợ đúng request/flow/state/restore. Phải xử lý origin ingress nhất quán và ràng buộc template/hash/actor trước chạy.
6. **Match tổng không tự chứng minh impact.** 28000 flow OR có nhánh version và nhánh tạo user/role; 6553 empty-body không xác nhận RCE. Baseline giữ luật stock `matched→Applicable`, còn v2 chỉ nhận đúng loại claim theo matcher branch/raw và contract. Version-only chỉ hỗ trợ B; reachability chỉ hỗ trợ reachability; impact đặc hiệu đã kiểm mới hỗ trợ confirmed. No-match là Unknown của phép kiểm.
7. **Con đường confirmed cần decision rõ.** Không gán tất cả precondition=True để lách rule B∧P hiện tại. Định nghĩa assertion/path/conclusion riêng, product/target binding và xử lý B Unknown hoặc B False mâu thuẫn. Validation dương/đối chứng phải tách khỏi GT/input của target, không tùy theo kết quả mong muốn.
8. **Phạm vi kết quả giữ lại.** Giữ nguyên campaign cũ và nhãn 24917-only; đánh dấu không đại diện V12/Fusion với tool đầy đủ. Năm baseline và v2-off không chịu tác động trực tiếp catalog, nhưng việc tái dùng cần regression code/input/state; finding Accept23752/readme10924 và generation thiếu fixture vẫn là vấn đề độc lập. Với v2-on chạy lại, phải tổng hợp funnel mới, không tự giữ funnel cũ.

## Khuyến nghị

Chọn hướng sửa đầy đủ (option1), triển khai theo stage: đối chiếu quyền/request → sửa catalog/runner/contract/conclusion offline và controls → freeze phiên bản mới → chạy tập cấu hình bị ảnh hưởng. Option2 chỉ mở candidate nhưng để mọi impact pending là mốc kỹ thuật, chưa phải phép đo đủ giả thuyết tích hợp tool. Không kết luận agentic vô ích từ bản tool chưa khả dụng, cũng không hứa sửa xong sẽ thắng baseline.

Nguồn chính: `context/DECISIONS.md` D-008/049/050/051/067/072/073/074/081/088; `reviews/Phe_duyet_scope_Nuclei_V12_2026-10-28.md`; `reviews/Ra_soat_lai_vai_tro_Nuclei_2026-10-29.md`; `experiments/methods/data/nuclei_scan_v12.json`; `experiments/fusion-v2/config/nuclei-template-catalog.json`; N63 scope table; `runtime/nuclei_matchers.py`; `rules/conclusion.py`.
