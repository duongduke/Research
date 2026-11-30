# Rà D-091 đo lại: 41773 và khoảng cách Nuclei–Fusion v2 (2026-11-16)

Rà offline raw/JSONL/template, report/trace/code và controls; không API, native binary, lab hoặc đổi code/runtime/decision. Có một tái lập tổng hợp thuần offline cho sự không đồng bộ giữa stop guard và conclusion. Không tái chạy pytest; 801 pass là báo cáo implementation.

## 1. Kết luận attribution

Chưa đủ căn cứ gọi kết quả TP5 của v2 là do “ba trần thật” hoặc tuyên bố không còn lỗi implementation. Có các lỗi planner, raw binding và branch routing cụ thể. Bảng G7 mới xác nhận một số impact check đã verified và có cặp dương/đối chứng, nhưng planner vẫn không chạy chúng.

Đối chiếu 10 baseline matches với hai vector v2: chung 3 ca (24917,23752,10924-on); baseline-only 7 ca (7600,10692,25213,28121,6553-active/inactive,28000); v2-only 2 ca (1001000,3460). Vì vậy nhóm tám check pending không giải thích được việc mất những baseline matches đã có contract verified.

## 2. 41773: thay cả template/request và access path

- V12 kế thừa V11: stock hash `7f5d21b9…`, match LFI ở **GET `/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd`**, status200. Nguồn `experiments/methods/nuclei/scans-v11/CVE-2021-41773__weakened_249/nuclei.jsonl`.
- Derived mới `79f6eb38…` chỉ giữ request **GET `/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd`**, bỏ GET từng khớp cùng với POST thực thi CGI. Thêm ràng buộc status200. Vì vậy đây là profile dẫn xuất, không phải tái lập stock V12 nguyên trạng.
- Ba raw derived mới nhận400 từ nginx. Chỉ chứng minh dạng request cụ thể này bị chặn qua ingress; không chứng minh mọi phép kiểm 41773 bất khả thi qua ingress.
- GET đi qua alias `/cgi-bin/` để traversal đọc file không đồng nghĩa bật/thực thi CGI. Không nên loại GET này chỉ dựa vào tên directory. CGI/RCE POST vẫn giữ ngoài quyền hiện tại.
- D-078 từng kiểm **GET `/cgi-bin/.%2e/lab-marker.txt`** direct/ingress tương đương403/404/200, CGI tắt, nhưng cũng ghi depth2 bị400. Equivalence gắn với request cụ thể, không được suy rộng sang mọi encoding/depth.
- Chẩn đoán tiếp cần ma trận cùng clone/state, cùng exact request direct vs ingress: request GET cũ từng khớp, derived `/icons/` mới, marker request D-078. Không đổi GT hoặc bypass ingress riêng cho một phương pháp để lấy lại điểm; nếu đổi ingress phải version/common-path và kiểm equivalence lại.

## 3. Lỗi planner/skill chưa hiểu impact_confirmed

- `runtime/coordinator.py` COORDINATOR_SYSTEM vẫn nói identity là gate mọi kết luận; `skills/common.md`, `skills/coordinator.md` vẫn mô tả Applicable chỉ theo B∧P. `Coordinator._decisive_candidates` chỉ nhận identity assertion hoặc undecided path condition, bỏ `impact_confirmed`.
- `rules/conclusion.py::apply_impact_confirmed` lại cho phép accepted impact → Applicable dù version Unknown, đúng D-092. Prompt/skill/stop-validation không đồng bộ với engine.
- Trace thực của10692-vuln (`phase2-v2/*/runs/w8p/assess-report.json`) có candidate approved, live authorized, contract verified, nhưng planner dừng với lý do impact không thể giải quyết identity/B. 7600/28121 có cùng lớp lỗi; G7 không phải nguyên nhân chặn những action này.
- Tái lập `reviews/repro_d092_planner_confirmed_2026-11-16.py`: synthetic identity=false/B=None, candidate impact → decisive_count0; cùng state nếu impact được accept thì production conclusion → Applicable/confirmed. JSON `reviews/artifacts/d092-planner-confirmed-2026-11-16.json`. Đây là tái lập guard semantics, không phải actual assessment hoặc verifier success.

## 4. Lỗi ghép raw multi-request 6553

- amh/s8k ở cả hai profile có binary_attempt; sau subprocess, runner/adapter lỗi **JSONL matched-at backup-heart.php nhưng raw dump path readme.txt**. Đang đối chiếu match request thứ hai với dump request đầu.
- Chưa đến G7 hoặc claim/verifier. Không thể quy các ca này cho thiếu control hoặc trần quan sát. Cần bind chính xác request/block/matcher branch với raw (method/path/hash và artifact refs), giữ tất cả dump và không re-send request có side effect.
- `nuclei_called=false` sau parse lỗi không được diễn giải là binary chưa chạy. Báo tách launched subprocess, exit status, parse/match validation, accepted result/claim; đếm tool call phải phản ánh invocation thực.

## 5. 28000 chưa nối version branch → B

Overlay note nói block1 cấp B, nhưng check/probe chỉ khai báo impact_confirmed, extract=null, version_from=null, không thêm version assertion. Adapter không tạo version claim theo branch. Trace584 thấy impact-only và planner bỏ vì thiếu identity/version.

Cần route branch version thành claim version có product binding/raw; branch privesc có raw tác động riêng mới là impact. Không coi stock overall match là impact.

## 6. 25213 không phải upload-success witness

Response `added:[]` với warning `errUploadFile/poc.txt/errPerm` vẫn khớp matcher stock và overlay pattern. Label GT dương khiến metric tính TP, nhưng match này không chứng minh upload thành công. Cặp affected-match/fixed-no-match không sửa được sai nghĩa matcher. Giữ nguyên baseline stock cùng kết quả lịch sử; siết contract success phải là profile/decision mới, không sao chép điểm TP sang confirmed claim.

## 7. Yêu cầu thiết kế và bước tiếp

“Nuclei+LLM” không tự bảo đảm điểm cao hơn nếu LLM bỏ action, runner lỗi hoặc v2 dùng tiêu chuẩn evidence khác. Có thể đặt yêu cầu bảo toàn mọi phát hiện Nuclei **đã được xác minh hợp lệ**, với cùng template/target/state/request và tiêu chuẩn diễn giải; không được bảo đảm thắng mọi metric bằng cách union mọi stock match hoặc ép verdict theo GT.

Nếu mục tiêu là giữ coverage nền Nuclei, cần định nghĩa production policy lập lịch Nuclei cho CVE eligible độc lập recon/LLM; LLM điều phối phần bổ sung. Đây là thiết kế/phương pháp mới phải khóa trước đo, không gọi fixed schedule là planner tự chọn. Một đối chứng cùng verifier/contract giữa tool-only và tool+LLM giúp tách bộ lọc evidence khỏi giá trị LLM; baseline stock riêng vẫn giữ nguyên.

Ưu tiên: đính chính attribution → đồng bộ planner/skill/stop guard → sửa multi-request raw binding → nối version branch → kiểm offline với capture đã lưu, controls và branch thật → chẩn đoán41773 có giới hạn → freeze bản mới trước lượt native/campaign mới. Generation thiếu fixture và số27 baseline never-ran vẫn là giới hạn triển khai/validation, không phải định lý giới hạn HTTP. Không cần viết kết luận null rộng hoặc chạy lại cả cohort trước khi khép các lỗi cụ thể.
