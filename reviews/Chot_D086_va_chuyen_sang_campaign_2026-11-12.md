# Khép diagnostic D-086 và chuyển sang campaign mới

Ngày 2026-11-12. Review chỉ đọc artifact, chạy lại tái lập identity offline. Không API, VM, binary hoặc benchmark mới; không đổi quyết định đã chấp nhận.

## Bằng chứng xác nhận

- Đối chiếu độc lập 68/68 checksum bundle D086; draft d4534b26… và projection 9fbf0026… khớp pin. Hai lượt native cuối dùng cùng projection.
- q7r-attempt3: binary thật, JSONL/raw nhất quán, claim Nuclei p_version_observed=True/4.7.1 được nhận; recon REST hỗ trợ path; verdict Applicable.
- vrs-attempt2: binary thật, no-match, claim Nuclei Unknown; recon đọc 4.7.2 và tạo B=False/NA-a. Không lấy matcher false làm claim False.
- Đây là scripted diagnostic: raw generation cũ, lịch cố định, worker/verifier proposal bằng deterministic stand-in. Các phần gate/admission/native runner/software verifier/ledger/conclusion là code production. Không phải toàn bộ assess với model mới và planner tự do.
- Giữ đủ năm attempt, gồm lỗi harness và các lượt bổ sung trace. Các lượt cuối không phải mẫu efficacy độc lập.
- Chạy lại `reviews/repro_d085_identity_2026-11-12.py` không gọi mạng: bare 4.7.1 và Drupal 4.7.1 nay B=Unknown/identified=false; WordPress 4.7.1 B=True từ HTTP evidence. Không tái chạy pytest; 601 pass là báo cáo của agent triển khai.
- Đính chính diễn giải nhỏ: parser là nguyên nhân lỗi khóa on; tám draft khác vẫn có lỗi grammar/enum/options thực sự. Không gọi parser là nguyên nhân duy nhất của mọi pending trong D085.

## Khuyến nghị

Khép mốc diagnostic, chuyển sang freeze campaign mới. Không bắt buộc một pilot yield phải thành công trước khi được đo hiệu quả. Nếu generation là thành phần của phương pháp, đo số attempt, schema/grammar/gate/admission/native/claim ngay trong campaign theo budget định trước, giữ pending/error. Nếu chỉ chạy fixed templates thì công bố rõ nhánh generation chưa được đo.

Với mục tiêu người dùng là đo luồng có generation, khuyến nghị v2-off, v2-on-nogen và v2-on có generation, cùng bản nguồn và profile, cùng cohort N63. Thêm sáu comparator theo protocol được chấp thuận. Không dùng gen7 hoặc harness scripted làm đại diện cho on-generation trong campaign. Độ tự động và hiệu quả là hai kết quả khác nhau.

Chuẩn bị kỹ thuật trước freeze vẫn cần: cờ generation-off có hiệu lực thật (hiện tìm kiếm CLI chưa thấy một cờ riêng), recipe collection/normalization cho baseline mới qua ingress, bảng request/template/scope/restore và manifest toàn bộ source/config/skill/model. Đây là chuẩn bị lượt đo, không mở vòng nghiên cứu/pilot lặp lại.

Generation budget phải có đơn vị rõ (assessment hoặc CVE). Nếu mỗi assessment sinh riêng, báo yield theo assessment và breakdown theo CVE; không coi nhiều state cùng CVE là nghiên cứu yield trên CVE độc lập. Nếu cache theo CVE thì freeze quy tắc cache và dùng cùng artifact cho mọi state; không đổi quy tắc giữa campaign.

Sáu baseline cần output mới từ quan sát ingress theo recipe của chính phương pháp. Raw D080 hoặc prediction lịch sử chỉ là comparator replay được gắn nhãn. Nếu nuclei-only dùng phạm vi lớn hơn v2, công bố hai profile và chỉ chạy request đã được duyệt; D074 không tự cấp quyền cho mọi template trong bộ19. Pending do scope và ca chưa thực sự chạy phải có trạng thái khác nhau.

Không chọn phiên bản/candidate dựa vào việc lấy lại TP. Không sửa code/prompt/gate giữa campaign; mọi sửa cần giữ lượt cũ và mở phiên bản mới. Khuyến nghị này chưa tự cấp quyền thực thi lượt benchmark.
