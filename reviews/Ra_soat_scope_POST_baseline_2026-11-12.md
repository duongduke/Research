# Rà phạm vi POST và collector baseline trước freeze N63

Ngày 2026-11-12. Chỉ đọc workspace và tái lập offline; không gửi request lab/API, không chạy benchmark, không sửa code runtime hoặc quyết định.

## Câu hỏi đang gộp nhầm hai request của 21661

Baseline `probe_fixture_route` dùng body được pin tại `baseline-recollect/recipe.py::REQUEST_PINS`, lấy từ `experiments/methods/captures-v4/MANIFEST-2026-10-25.md`. Query có terms=["1"], không có SLEEP, SQL closure hoặc thao tác ghi. Mapping dòng 1633 và ghi chú validation nêu rõ POST benign, quan sát route/handler, HTTP 500 cả hai build. Nó không phải request trong Nuclei YAML 21661, vốn dùng terms=[""] và matcher SQL error.

Vì vậy không nên chọn scope dựa vào phát biểu probe baseline này là SQLi. Có thể cho đúng request benign này cùng hai request observation khác, theo allowlist/hash, trong khi vẫn cấm template SQLi/exploit thực tế. Đây là khuyến nghị cho người dùng chọn mục tự nhập, chưa tự cấp quyền chạy trong review.

| Probe | Request có thể pin cho observation |
|---|---|
| 10924 probe_two_fa_route | POST skip_onboarding đúng path/query, Content-Type JSON, body wire đúng {}; không user_id/login_nonce/cookie/auth. Không chạy luồng bypass Nuclei. |
| 6553 probe_direct_file_reachable | POST backup-heart.php, không body, đúng 18 Content-* header benign; Content-Dir thư mục plugin thật, Content-Url giữ literal http://<target>. Không filter chain/random header/upload. |
| 21661 probe_fixture_route | POST action=ecsload với body numeric benign đã pin từ capture manifest. Không gửi placeholder {…}, không thay bằng stock SQLi/timing request. |

Phạm vi phải là CVE/check/method/path/query/header/body hiệu dụng, không phải mở mọi POST. Cùng quyền cho baseline và các probe recon có sẵn của ba cấu hình v2; ngoại lệ này không mở policy GET/HEAD của template model-sinh. Đối chiếu wire serialization: baseline có body pin 21661, trong khi v5 không có request override tương ứng; không để một bên dùng body thật, bên kia gửi placeholder mà diễn giải delta như lợi ích phương pháp.

## Lỗi collector 6553 đã tái lập

Production `baseline-recollect/extract.py` đọc meta.complete nhưng chỉ truyền received_bytes vào projection; thực tế nó không kiểm complete. `projection.py::project_response_bytes` luôn phát annotation ### RESPONSE 200 (0 bytes), kể cả complete=false và Content-Length=63. Frozen extractor empty_body_200 nhận annotation đó rồi tạo predicate True.

Tái lập qua chính `extract_case` với raw + sidecar metadata trong TemporaryDirectory, socket bị chặn:

| Control | Metadata | Predicate mới hiện tại |
|---|---|---|
| complete-empty | 200, complete=true, received=0, declared=0 | True |
| incomplete | 200, complete=false, received=0, declared=63 | **True — sai căn cứ complete-empty** |

Đây là mất thông tin ở lớp projection mới, tái tạo lỗ F1/D081; không phải yêu cầu nạp gate H vào runtime. Cần sửa adapter/projection để không cấp empty-success khi framing thiếu, mâu thuẫn hoặc metadata không đủ. Giữ Unknown cùng raw/ref/reason trong những ca đó. Không sửa frozen methods.py/mapping hoặc lịch sử để giữ điểm cũ.

```powershell
python -B reviews/repro_baseline_partial_6553_2026-11-12.py --out reviews/artifacts/baseline-partial-6553-2026-11-12.json
```

Con số TP8→4 là ablation bốn ca dương và một ca âm trên dữ liệu lịch sử, không phải dự đoán hiệu quả re-collect. Quyền gửi POST không đảm bảo 6553 lấy lại TP: D081 cho thấy client identity có thể nhận thiếu 0/63 byte ở cả direct và ingress. Chọn scope theo semantics, không theo metric mong muốn.

## Ghi chú về bảng Nuclei-only

Bảng hiện bỏ 23752 vì trùng recon và 28000 vì chỉ quan sát version. Đây là lý do về ích lợi/mapping của Fusion, không tự nó là lý do an toàn để cấm scanner baseline độc lập. Nếu giữ 24917-only thì tên và kết luận phải là baseline giới hạn profile đó, không phải Nuclei tổng quát hoặc V12 đầy đủ; cần tách permission khỏi usefulness khi chốt bảng phạm vi. Review không tự mở thêm template.

Khuyến nghị trước freeze: đính chính 21661, cho allowlist observation cụ thể theo quyết định người dùng, sửa projection completeness và pin adapter mới; sau đó tiếp tục campaign đã duyệt mà không mở thêm pilot efficacy.
