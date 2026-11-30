# D-075 flow completion — thiết kế (D-082): model-sinh template + runner tổng quát + input tách biệt

Ngày 2026-11-11. Hoàn thiện luồng D-075 (D-082 ACCEPTED). KHÔNG chạy lại N=63, KHÔNG đổi GT/mapping/methods/metrics,
KHÔNG mở payload/CGI/RCE. D-069/D-080 + neo giữ nguyên. Native 24917 (s7h/scm) đã khép.

## 1. Khép no-match bằng capture native scm (replay)

Capture native scm đã lưu (`D075-native-24917/fixed-schedule/case-scm/…/nuclei.jsonl` rỗng = no-match) đi qua
adapter → worker → verifier → ledger. Xác nhận claim nuclei = **Unknown** (KHÔNG False; one-sided). Ghi rõ là **replay**
(capture đã lưu), KHÔNG phải lượt native end-to-end mới.

## 2. Nhánh thiếu template thực sự (model sinh YAML)

Khi catalog = `missing`: coordinator mở **task nghiên cứu+soạn** (tách khỏi quan sát target):
- Đọc nguồn CVE công khai đã lưu (`data/public-snapshot/<CVE>/` advisory/nvd/cpe; hoặc `experiments/26cve/<CVE>/` README).
- **Model** soạn YAML Nuclei + evidence contract (match → assertion). Lưu provenance: source, model/prompt, YAML, hash,
  request hiệu dụng, matcher, claim hỗ trợ.
- **KHÔNG dùng GT/verdict lịch sử làm input sinh.** Thiếu nguồn hoặc không có phép kiểm phù hợp scope ⇒ `pending` + lý do cụ thể.
- File draft viết sẵn (`config/template-drafts/`) chỉ còn là fixture offline, KHÔNG phải đường runtime.

## 3. Nối ứng viên qua gate tới native Nuclei

- **Runner tổng quát:** `SubprocessNucleiRunner`/`FixtureNucleiRunner` nhận YAML đã pin theo từng candidate (template_path +
  template_sha256 + template_id), không còn hard-code 24917; đường 24917 giữ nguyên (default + pin `284256…`/`c49588…`).
- **Gate thực thi trước live:** schema / request / origin (loopback) / auth-scope (unauth D-067) / matcher (read-only) /
  assertion-mapping / đối chứng (fixture dương+âm). Đủ + trong scope đã duyệt ⇒ mới được chạy binary.
- **Gate offline KHÔNG tự cấp quyền live.** Payload/CGI/RCE/sửa mapping để tạo delta ⇒ `pending` + nêu chính xác điểm vượt.
- **Phân biệt 4 loại bằng chứng** trong trace: (a) template model-sinh, (b) probe HTTP dẫn xuất, (c) fixture, (d) binary nuclei thật.

## 4. Điều phối theo thiết kế D-075 §2

- Recon và nhánh catalog-Nuclei **khởi tạo độc lập**, chạy song song khi đủ điều kiện; verifier xử lý từng kết quả trước khi nhận claim.
- WPScan specialist candidate từ: đúng sản phẩm/plugin + assertion còn thiếu + **contract thật sự đã nối** (không dùng trường
  `eligibility` báo cáo làm khả năng dispatch). Không bắt buộc gọi mọi tool mọi assessment.

## 5. Hai input URL + CVE giữ nguyên

- Tách kiến thức sản phẩm/CVE khỏi metadata case đánh giá. Bỏ default "case đầu theo alphabet". Case ID chỉ phục vụ
  evaluator/fixture replay, không quyết định thông tin deployment của website nhập.

## 6. Kiểm + bàn giao

- Offline test các nhánh: approved / missing-sinh-được-ứng-viên / missing-pending / out_of_scope / no_match / tool_error.
- Bàn giao bảng: thiết kế → đã triển khai → bằng chứng kiểm → phần còn thiếu. Không đòi tăng recall để coi cơ chế đúng.
- Giữ mọi attempt lỗi/retry (không xoá). Giữ D-069/D-080 + neo. Gate H vẫn việc riêng.
