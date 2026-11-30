# Rà soát D-082 và cấu hình đo N=63

Ngày 2026-11-11. Chỉ đọc và tái lập offline, không gọi API, SSH hoặc binary thật. Không thay runtime hay quyết định đã chấp nhận. Con số 537 test là báo cáo từ agent triển khai; reviewer không tái chạy pytest.

## Kết luận

D-082 có triển khai mới thực sự: provider drafter đã nối tới assess/coordinator, case tổng hợp thay default alphabet, và no-match native capture được kiểm bằng replay. Chấp nhận khép kiểm no-match theo mức bằng chứng này. Mục 5.1 của cấu hình đo đã lỗi thời; không cần thêm CLI ép lịch.

Chưa đủ để bật nhánh model-sinh chạy native và gọi luồng hoàn tất. Có hai lỗi tái lập được và một đoạn nối còn thiếu. Đây là sửa implementation, không cần mở thêm vòng thiết kế phương pháp.

## F1 — Gate kiểm khối HTTP đầu, không kiểm toàn bộ YAML sẽ cấp cho Nuclei

- `runtime/template_draft.py:336` lấy `http[0]`; `gate_draft` dùng nó ở dòng 420 để kiểm request/matcher. `runtime/template_research.py:486` giữ nguyên mọi block HTTP khi xuất projection.
- Tái lập bằng draft 1001000 vốn hợp lệ, trong bộ nhớ: thêm block thứ hai POST có body, hoặc thêm raw POST vào block đầu, gate vẫn `passed` và không có lý do từ chối.
- Dùng projection thật của bản hai block với hash đúng, `gate_execution` cho `approved`, `live_authorized=true` khi truyền cờ scope vào pure gate, dù allowed_paths chỉ có `/`. Không có binary hoặc request nào được thực thi trong tái lập; assess hiện vẫn khóa draft live.
- Giới hạn tối thiểu phù hợp bản đầu là đúng một HTTP block và một request, từ chối raw và các tùy chọn chưa được kiểm. Hoặc kiểm toàn bộ request hiệu dụng. Gate phải kiểm chính YAML/hash sẽ đưa vào binary, không chỉ request khai báo riêng hoặc kết quả kiểm đã cache.

## F2 — Runner nhận template khác nhưng vẫn áp matcher và evidence view của 24917

- `runtime/nuclei_runner.py:1065` luôn gọi `_matcher_conditions`, vốn kiểm Location marker của 24917. Dòng 1077 chỉ đưa header vào excerpt.
- Tái lập qua chính `SubprocessNucleiRunner.run`, với callback subprocess giả ghi JSONL và raw response nhất quán cho template vô hại GET `/`, match `WordPress 4.7.1` trong body. Socket bị chặn. Runner trả `matcher_status=true` nhưng `evidence_inconsistent=true`, nhánh `dsl:pass,word:fail`; excerpt chỉ có status/Content-Length và mất token body.
- Test phase22 dòng 582 mới kiểm constructor/argv, chưa xác nhận semantics của `.run()` với template khác.
- Cần raw-side matcher theo template ứng viên được pin, giữ signal contract trong evidence view và liên kết raw/hash. Không tắt gate bất nhất để làm test qua. Giữ đường 24917 nguyên vẹn.
- Gate fixture cũng có điểm sai liên quan: `_fixture_check` đánh giá `rq_c1.match`, không thực thi matcher trong `http.matchers`. Thay matcher native thành status 599 nhưng giữ `rq_c1.match` cũ thì gate vẫn passed. Positive/control phải xác minh cả matcher thực tế và contract từ cùng response, bao gồm quan hệ AND/OR.

## F3 — Nhánh sinh chưa có admission và routing native trong assess

- `cli.py:2042` và dòng 2138 luôn truyền `live_scope_approved=False`. Đây là giữ quyền thực thi, không nên chỉ đổi thành True để bỏ chặn.
- `runtime/coordinator.py:1055` còn bắt buộc `draft_executable_on_transport` là fixture; `draft_*` được phân loại HTTP adapter tại dòng 834. `_assess_adapters` vẫn dựng một runner mặc định 24917 trước khi model tạo template.
- Cần admission gắn hash/profile/contract/decision và registry route theo từng candidate. Có quyền scope nhưng chưa đạt gate vẫn không tạo action. Không có quyền scope thì pending. Candidate native đã admitted phải chạy chính binary với YAML/hash đó rồi đi adapter/worker/verifier/ledger.

## Cấu hình đo cần sửa

1. No-match scm đã khép bằng replay; không hỏi lại lựa chọn ép lịch hay chỉ chấp nhận matcher.
2. Đặt `frozen=true` sẽ đổi bytes catalog và phải tính hash mới sau khi hoàn tất, không giữ hash `394a2b9c…` cho bản đã đổi.
3. Dùng raw D-080 cho baseline là một phép so replay phụ thuộc trace acquisition của D-080. Không gọi đó là chạy lại toàn bộ phương pháp. Nếu đo acquisition hiện tại, thu corpus theo recipe baseline định trước trên ingress và diễn giải bằng chính luật baseline. Không dùng claim LLM v2 làm predicate baseline. CPE/advisory/patch là nguồn công khai; HTTP target cung cấp phần identity/version mà các phương pháp cần.
4. Nuclei-only 19 template và Fusion v2 một template có phạm vi khác nhau. Lập bảng exact template × case × request × quyền đã duyệt × restore trước đo. D-074 không tự mở toàn bộ template exploit. Đối chiếu D-049/D-050 theo đúng phạm vi, ghi phần vượt phạm vi còn pending.
5. Tool on/off cùng bản và scope cho phép đo tác dụng tool trong profile đó. Nhánh sinh cần ablation bật/tắt riêng nếu muốn quy mức tăng cho generation. Một pair 1001000 chỉ kiểm cơ chế; version signal trùng recon không chứng minh tăng coverage.
6. Dispatch tuần tự đang được ghi đúng. Có thể đo bản tuần tự với giới hạn công bố, không dùng cờ `parallel_initialisation` để tuyên bố task đã chạy đồng thời. Gate H chưa bật, redaction trước commit và recompute lịch sử không phải blocker chung cho smoke của nhánh mới.

## Bằng chứng tái lập

Chạy từ workspace, không cần pytest:

```powershell
python -B reviews/repro_d082_native_gate_2026-11-11.py --out reviews/artifacts/d082-native-gate-2026-11-11.json
```

Script chỉ dùng TemporaryDirectory và callback subprocess giả, chặn socket. JSON lưu kết quả F1/F2 và control. Runtime, manifest lịch sử và raw lab không bị sửa.

Khuyến nghị bước tiếp: sửa F1/F2/F3, chuyển các tái lập thành regression qua đường thực thi, rồi chạy một smoke DeepSeek thật → model draft → admission → native Nuclei trên pair read-only nằm trong scope được duyệt. Sau đó chốt manifest đo mới. Không yêu cầu smoke phải tăng recall và không chọn lại ca theo việc có delta.
