# Rà soát sụt điểm campaign N63 — 2026-11-13

Phạm vi: đối chiếu offline metrics/case IDs, raw capture, recipe, contract và đường nạp fixture. Không API/lab/benchmark, không đổi decision/code/verdict/artifact đo.

## 1. Điểm giảm không đồng nhất giữa các phương pháp

Đối chiếu `arm-u/benchmark-n63/baselines-n63-metrics.json` với `campaign-2026-11-12/baselines/metrics-campaign-2026-11-12.json`:

| Nhóm | D-080 comparator → campaign mới | Nhận định |
|---|---|---|
| cpe/advisory/patch | TP 13/12/13 giữ nguyên; mỗi hàng giảm 1 FP | 10924 2FA-off A→Unknown vì mất quan sát version; F1 tăng không phải nhờ thêm phát hiện |
| advisory_observed/fusion v1 | TP 8→5; TN lần lượt 12→11 / 13→12 | Cùng mất đúng 3 TP và 1 TN, cần phân rã nguyên nhân thu thập |
| nuclei | TP 11→1 | V12 19-template và comparator 24917-only khác scope; không phải cùng cấu hình bị hồi quy |
| Fusion v2 | TP 5→5, recall 5/29 giữ nguyên so với D-080 | Ba profile mới có cùng vector, chưa tạo delta tool/generation |

Ba TP mất của cả advisory_observed/fusion: `23752__4_2_7_default`, `6553__1_3_7_active`, `6553__1_3_7_inactive`. TN mất: `10924__9_1_1_1_2fa_off`. Không có TP/TN mới bù lại trong hai baseline này.

## 2. Thu thập request và framing chưa tương đương lịch sử

- **23752**: raw lịch sử `experiments/topup-2026-10-17/cases/CVE-2023-23752/artifacts/427/GET-api-config-application_public-true.raw.txt` gửi `Accept: */*` và nhận 200. Baseline mới thiếu Accept, nhận 406 `Could not match accept header` (raw/meta tại `campaign-2026-11-12/baselines/captures/CVE-2023-23752__4_2_7_default/`). Live v5 đã có override `Accept: */*` từ D-064; v2 mới nhận 200 và kết luận Applicable. Đây là chênh lệch recipe/effective request đã biết, không có bằng chứng để quy 406 cho nginx hoặc trần quan sát HTTP. Không bắt buộc Accept phải là application/vnd.api+json; */* đã đủ trong capture đã kiểm.
- **6553 x2**: historical benign captures có gzip/chunked và body giải nén rỗng hoàn chỉnh; capture mới identity có Content-Length 63 nhưng nhận 0, complete=false. D-089 giữ Unknown ở capture mới là đúng. Không được kết luận mọi TP cũ là lỗi chỉ từ kết quả mới; phải phân biệt client/framing/projection và tính tương đương request. D-081 đã tách vấn đề này khỏi ingress.
- **10924 2FA-off**: baseline mới chỉ đọc asset từ `/wp-login.php`, không tìm được version plugin; route 404 vẫn quan sát được. Historical version 9.1.1.1 tham chiếu section chung `wp-vuln-9.1.1.1` trong `experiments/pilot-3cve/artifacts/http-verification.txt`, kết hợp capture route off khác. Cần xác minh provenance theo state, không mặc nhiên coi cũ/mới có cùng đầu vào. v2 có readme probe độc lập 2FA, baseline recipe không có.

## 3. Các diễn giải cần giới hạn

- **Generation yield 0 admitted** là kết quả vận hành đúng của cấu hình này. Tuy nhiên `cli.py::_assess_draft_fixtures` trả dict rỗng khi thiếu `--draft-fixture-dir`; coordinator truyền None vào research; gate luôn đòi positive/control. Campaign không cấp fixture, nên admission của nhánh sinh bị chặn theo cấu hình, kể cả template tốt. Không suy từ đó rằng model không sinh được template hữu ích. 23 call, 8 draft bị missing_fixture và provider/model-decline vẫn là dữ liệu cần giữ.
- **27 baseline case never-ran** thể hiện thiếu probe verified trong mapping/recipe. Không phải chứng minh 27 site không thể quan sát từ HTTP, cũng không phải 27 case v2 không chạy request: ví dụ 25213/28000/6340 có recon task trong v2.
- **Tool không chạy** chưa đủ quy mọi case cho planner tìm đường ngắn: WPScan contract thực chỉ nối 24917; eligibility/capability không đồng nghĩa candidate hợp lệ cho CVE hiện tại. Approved 24917 còn có execution_gate pending do origin hostname không được admission nhận là loopback; chưa chứng minh pending này gây planner skip vì recon đã kết luận.
- v2 và v1 dùng cùng cohort/ingress/state nhưng **không cùng toàn bộ HTTP evidence** (Accept và readme khác). So sánh hiện tại là whole-pipeline, không cô lập thuật toán diễn giải/LLM trên cùng input.

## 4. Bước tiếp đề xuất

Giữ nguyên campaign đã đo. Làm bảng attribution request→raw→metadata→extract→verdict cho các ca delta; tách sửa correctness, recipe mismatch, thay scope, hạn chế implementation và quan sát thật. Thiết kế lần đo tiếp theo sau khi chốt tương đương request và gate fixture; không chạy lại để lấy điểm cũ, không hạ gate hay sửa GT. Chưa đủ căn cứ đóng góp thuật toán thành công, nhưng cũng chưa đủ để kết luận một hệ agentic được nối đầy đủ không có giá trị.
