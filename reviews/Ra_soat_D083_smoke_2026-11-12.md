# Rà soát smoke D-083 và hướng sửa hẹp

Ngày 2026-11-12. Review chỉ đọc artifact và tái lập offline, không gọi model/API, SSH hoặc binary thật.

## Kết quả kiểm độc lập

- 32/32 checksum trong `D083-smoke-1001000/SHA256SUMS` khớp. Hai response drafter thành công từ DeepSeek Flash đều thiếu toàn bộ contract `rq_c1`, có finish_reason=stop, không phải output bị cắt. Runtime chỉ thêm fixture do evaluator cấp.
- Cả hai report ghi candidate=false, admission=null, binary_attempt=false và nuclei_called=false; không có thư mục tools, JSONL hay raw dump Nuclei. Binary mới được kiểm hash/version trong preflight. Dòng mở đầu báo cáo ghi model thật + binary thật cần được diễn đạt lại thành model thật đã chạy, native target execution chưa xảy ra. Giữ nguyên bundle và checksum gốc.
- `vrs` giữ attempt drafter timeout rồi thành công và verifier JSON lỗi rồi thành công. Có lưu mọi attempt trong bundle được kiểm.
- Chạy lại `reviews/repro_d082_native_gate_2026-11-11.py` trên source hiện tại: các mutant thêm POST block/raw POST/native matcher sai đều pending, execution gate không cấp live, body-match của template khác 24917 giữ được token và evidence_inconsistent=false. Đây là tái lập qua callback subprocess giả, không thay cho native smoke.

## Identity được tái lập

`cli.py::_synthetic_case_view` đặt identity_family="public-snapshot". `methods.Context.e5` dùng trường family như điều kiện nhận diện, không phải nhãn provenance.

Giữ nguyên synthetic view từ CPE `wordpress:wordpress`, token wordpress và một observation verified có identity_text="WordPress 4.7.1", version="4.7.1":

| family trong view | identified | version |
|---|---|---|
| public-snapshot | false | 4.7.1 |
| rỗng | true | 4.7.1 |

Không có version family thực sự được biết thì để trống thay vì gán placeholder. Provenance đã có `_source`; public CPE chỉ mô tả sản phẩm cần tìm. Nhận diện deployment vẫn phải dựa trên observation HTTP được chấp nhận. Không lấy identity/version từ benchmark case hoặc coi việc CVE nhắc tới sản phẩm là bằng chứng website đang chạy sản phẩm đó.

## Khuyến nghị tiếp theo

1. Siết schema drafter với block `rq_c1` bắt buộc và kiểm schema đầy đủ trước khi inject fixture/admission. Cho tối đa một lượt schema-feedback repair: gửi schema errors và output trước đó cùng nguồn công khai ban đầu. Không gửi capture/GT, không sửa contract hộ model, không retry để đổi một kết quả policy/semantic pending hợp lệ thành passed. Lưu output, lỗi, prompt hash và số lượt repair/transport retry riêng. Hết lượt vẫn sai thì pending.
2. Sửa synthetic identity ở v2, giữ nguyên methods.py/mapping. Kiểm accepted product+version, thiếu identity, sai product và cả đường URL+CVE không case-id.
3. Hai assessment trước đã sinh hai YAML/hash khác nhau. Smoke mới cần sinh/repair một candidate, gate và pin nó trước khi dùng cho cặp đối chứng, hoặc ghi rõ đó là hai lượt generation độc lập; không gọi hai template khác nhau là cùng một control pair.
4. Giữ registry fixture tách khỏi thư mục draft viết tay để không vô tình bỏ qua model. Không nâng quyền request/contract để đạt smoke. Nếu planner đã đủ căn cứ và bỏ native check, ghi rõ chưa exercise đường đó; lượt cơ chế dùng lịch chẩn đoán cần được ghi riêng, không trộn vào số liệu planner tự do.

Đây là sửa implementation/config và mở smoke phiên bản riêng. Không có bằng chứng mới về recall, không thay lịch sử D-083, D-069 hoặc D-080; chưa chốt benchmark N=63.
