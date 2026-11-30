# Fusion v2 · Luồng đánh giá một website và một CVE

Thiết kế đề xuất D-075. Kế thừa vòng điều phối D-063, phạm vi HTTP không xác thực D-067, cách diễn giải D-072 và phạm vi lab D-074. Hai đầu vào người dùng nhập là URL website và mã CVE. Runtime lấy quyền quan sát và danh sách hành động được phép từ cấu hình của lượt đánh giá.

## 1. Sơ đồ luồng

```mermaid
flowchart TD
    I["Website + mã CVE"] --> C["Coordinator kiểm phạm vi và nạp hồ sơ CVE"]
    C --> R["Recon thu hồ sơ website"]
    C --> T{"Có template Nuclei phù hợp và đã duyệt?"}
    T -->|Có| N["Nuclei chạy template đã pin"]
    T -->|Thiếu template phù hợp| G["Tra nguồn CVE và tạo template ứng viên nếu hữu ích"]
    T -->|Có template nhưng ngoài scope| W["Ghi lý do bỏ qua Nuclei"]
    G --> A{"Qua kiểm duyệt và còn cần bằng chứng?"}
    A -->|Có| N
    A -->|Chưa| W
    R --> V["Verifier kiểm từng kết quả khi nhận"]
    N --> V
    S["Specialist hoặc phép kiểm bổ sung"] --> V
    V --> L["Kho bằng chứng của lượt đánh giá"]
    W --> L
    L --> D{"Bộ luật đánh giá bằng chứng đã nhận"}
    D -->|Đủ căn cứ| F["Applicable hoặc Not Applicable + lý do + bằng chứng"]
    D -->|Còn phép kiểm hữu ích| P["Coordinator chọn câu hỏi và giao nhiệm vụ"]
    D -->|Đang chờ kết quả liên quan| Q["Nhận kết quả của task đang chạy"]
    Q --> V
    P --> S
    P -->|Cần mẫu phù hợp| G
    P -->|Dùng check Nuclei đã duyệt| N
    D -->|Hết cách kiểm và vẫn thiếu| U["Unknown + lý do + bằng chứng còn thiếu"]
```

## 2. Một lượt chạy

1. **Khởi tạo.** Chuẩn hóa URL và mã CVE, xác nhận origin được phép và tạo `run_id`/`assessment_id`. Nạp `CVEKnowledge` có nguồn dẫn, gồm sản phẩm, dải affected/fixed và điều kiện triển khai cần chứng minh. Chế độ lab giữ HTTP không xác thực và loopback. Lỗi cú pháp input được báo trước khi tạo lượt đánh giá. CVE hợp lệ nhưng thiếu kiến thức dùng được vẫn có thể kết thúc bằng `Unknown`.
2. **Mở hai nhánh ban đầu cùng lúc.** Recon lấy dấu hiệu nền tảng, component, version và endpoint. Nhánh Nuclei tra catalog theo CVE, phiên bản template và phạm vi. Khi template đủ điều kiện ngay từ đầu, hai nhánh có thể gọi tool song song. Nếu template cần xác nhận nền tảng hoặc điều kiện thực thi trước, nhánh Nuclei chờ đúng thông tin đó. Ghi riêng `no_template`, `out_of_scope`, `tool_error`, `no_match` và `match`.
3. **Kiểm ngay khi kết quả đến.** Runtime lưu raw cùng nguồn, target, timestamp, tool/template version và hash. Worker đề xuất claim theo contract. Verifier và các gate phần mềm kiểm scope, toàn vẹn, matcher, độ đầy đủ và nguồn phụ thuộc trước khi ghi phần bằng chứng được nhận. Hai tool đọc cùng readme vẫn là một nguồn. Claim `Unknown` giữ lý do riêng và raw ref riêng. Nó không thay provenance của claim đã được chấp nhận trước đó.
4. **Gọi specialist theo phần còn thiếu.** Ngay khi có kết quả Recon đã kiểm chứng, coordinator xem có cần specialist hay không. Ví dụ, site là WordPress, còn thiếu plugin/version và WPScan passive có thể giúp thì giao WPScan. Mỗi task ghi câu hỏi cần giải, `check_id` và lý do. Khi có kết quả mới, bộ luật cập nhật trạng thái và coordinator có thể yêu cầu check khác để bổ sung hoặc xử lý mâu thuẫn. Lượt nào đã đủ căn cứ và không có kiểm chứng liên quan đang chờ thì có thể dừng sớm.
5. **Chốt và giải thích.** Bộ luật kết luận quyết định verdict từ các claim được nhận. Coordinator trình bày verdict, lý do và bằng chứng quyết định bằng ngôn ngữ dễ đọc. Khi các phép kiểm hữu ích đã hết hoặc bị chặn và kết luận vẫn bỏ ngỏ, trả `Unknown` cùng danh sách thông tin còn thiếu. Các lỗi hạ tầng được ghi riêng trong `run_status`.

Kho bằng chứng chung là ledger và raw manifest của lượt đánh giá. Tách tài liệu nguồn và template nháp khỏi quan sát target. Worker chỉ dùng bản ghi liên kết đúng assessment, component và scope. Scheduler đánh giá lại sau mỗi kết quả, giữ nhiệm vụ độc lập chạy song song và tránh tạo trùng check khi một task tương đương đang chạy. Chỉ chốt `Unknown` vì hết action sau khi các task đang chạy có khả năng giải điểm còn thiếu đã hoàn thành hoặc kết thúc bằng lỗi được ghi nhận.

## 3. Nhánh thiếu template Nuclei

Nhánh này do coordinator giao cho chức năng **nghiên cứu CVE và soạn template**. Chức năng đó có thể nằm trong agent Recon nhưng nhận một task riêng, tách tra kiến thức công khai khỏi quan sát target. Thứ tự ưu tiên là catalog đã pin, template đã duyệt có thể tái sử dụng, rồi mới soạn ứng viên. Một template có sẵn nhưng bị policy chặn được ghi `out_of_scope`. Soạn lại cùng hành động bị chặn không tạo thêm quyền thực thi. Một lượt `no_match` vẫn là kết quả của template đã có và không tự kích hoạt nhánh soạn.

| Bước | Đầu ra và điều kiện đi tiếp |
|---|---|
| Tra cứu theo mã CVE | Ưu tiên advisory của nhà cung cấp, CVE record và bản vá hoặc release notes. Lưu nguồn, phiên bản và trích dẫn cho điều kiện cần kiểm. Tra cứu công khai dùng mã CVE và thông tin sản phẩm công khai. |
| Chọn dấu hiệu | Nêu request cần thiết, dấu hiệu quan sát được và claim mà dấu hiệu hỗ trợ. Xác định matcher đang kiểm version, state hay tác động. Version trong dải ảnh hưởng chỉ đóng góp cho `B`. |
| Soạn ứng viên | Lưu YAML nháp, hash, nguồn và contract `match → claim`. Ghi cả trường hợp đối chứng dự kiến và điều gì vẫn chưa thể suy ra. Nếu nguồn thiếu hoặc không có dấu hiệu phù hợp scope, lưu lý do và kết thúc nhánh soạn. |
| Kiểm trước khi chạy | Gate kiểm schema, CVE/product, request hiệu dụng theo allowlist, matcher và ánh xạ claim. Kiểm trên capture hoặc fixture tách khỏi target bằng ca có dấu hiệu và ca đối chứng phù hợp, chẳng hạn bản vá, cấu hình tắt hoặc phản hồi decoy. Chỉ nhận đúng bản YAML đã kiểm theo hash và profile. |
| Thực thi khi được phép | Runtime xác nhận chính request và loại bằng chứng đã nằm trong scope hiện hành rồi mới cấp action cho Nuclei. Nếu request hoặc cách suy luận chưa được phê duyệt, để ứng viên `pending`; coordinator tiếp tục các phép kiểm đã được phép. Sau lượt chạy, verifier xử lý raw và claim như các kết quả khác. |

LLM không có quyền cấp template vào allowlist. Gate từ chối mã thực thi, thao tác thay đổi trạng thái và request vượt origin/scope. D-074 chỉ cấp phạm vi thực thi đã duyệt cho lab hiện có. Template sinh mới cần tuân thủ phạm vi này. Một thay đổi payload hoặc luật diễn giải cần quyết định riêng trước khi bật. Bằng chứng từ fixture đối chứng dùng để kiểm template, không được đưa vào verdict của website người dùng.

## 4. Hợp đồng đầu ra

Hệ thống trả đúng một `prediction` trong ba giá trị dưới đây. `B` và `P_i` là trạng thái bằng chứng, còn `run_status` mô tả tình trạng lượt chạy.

| Verdict | Điều kiện kết luận | Ví dụ cách giải thích |
|---|---|---|
| `Applicable` | Đã nhận diện đúng component, `B=True` và có ít nhất một đường `P_i=True` theo contract được chấp nhận. | “Plugin thuộc phiên bản bị ảnh hưởng. Phản hồi kiểm tra có dấu hiệu disclosure quy định trong contract.” |
| `Not Applicable` | Có bằng chứng build ngoài dải affected (`NA-a`), hoặc đã nhận diện đúng component, xác định được phạm vi các đường và có bằng chứng chặn mọi đường đang xét (`NA-b`). | “Phiên bản plugin quan sát được nằm ngoài dải affected.” Hoặc “Điều kiện bắt buộc của mỗi đường trong scope được xác nhận là không thỏa.” |
| `Unknown` | Bằng chứng hợp lệ chưa đủ để quyết định. Thiếu template, no-match, mâu thuẫn chưa giải và tool lỗi có thể để một claim chưa xác định. | “Đã xác nhận phiên bản nằm trong dải affected. Chưa quan sát được điều kiện triển khai cần thiết và chưa có phép kiểm được phép để xác minh điều kiện đó.” |

Trường bắt buộc gồm `target`, `cve_id`, `prediction`, `reason`, `evidence_refs`, `run_status` và `stop_reason`. `reason` gắn với quan sát được nhận và quy tắc đã áp dụng. `evidence_refs` trỏ tới claim và artifact tương ứng, có thể rỗng nếu chưa thu được bằng chứng. `Unknown` bắt buộc có ít nhất một mục `missing` với `assertion`, `needed_evidence` và `blocker`. Nêu phép kiểm tiếp theo nếu đã biết một phép kiểm phù hợp trong phạm vi.

Ví dụ JSON minh họa một ca `Unknown`:

```json
{
  "target": "http://127.0.0.1:8080",
  "cve_id": "CVE-2021-24917",
  "prediction": "Unknown",
  "reason": "Đã xác nhận plugin ở bản bị ảnh hưởng. Bằng chứng hiện có chưa xác định được phản hồi có làm lộ đường đăng nhập hay không.",
  "evidence_refs": ["claim-01"],
  "missing": [
    {
      "assertion": "Dấu hiệu disclosure trên deployment",
      "needed_evidence": "Phản hồi Location từ phép kiểm disclosure đã được phép",
      "blocker": "Phép kiểm không thu được phản hồi hợp lệ"
    }
  ],
  "run_status": "partial",
  "stop_reason": "no_remaining_eligible_check"
}
```

## 5. Mốc triển khai và xác nhận

1. Dùng lại coordinator, executor, ledger và verifier hiện có. Nối các runner thật vào đường đánh giá thường và kiểm trên 24917. Trace phải thể hiện hai nhánh khởi tạo, từng lần verify, quyết định có gọi specialist hay dừng và nguồn quyết định thực tế. Chạy một ca có dữ kiện Recon phù hợp cho specialist và một ca kết luận được mà không cần specialist.
2. Bổ sung nhánh nghiên cứu và soạn ứng viên dưới dạng offline trước. Kiểm ca có template đã duyệt, ca thiếu template có ứng viên hợp lệ, ca ứng viên bị giữ `pending` và ca template đã có nhưng ngoài phạm vi. Kiểm trường hợp thiếu template mà bằng chứng thay thế đủ, cùng trường hợp phải `Unknown` với `missing` rõ ràng.
3. Sau khi qua gate, đánh giá nhánh sinh template trên cohort và manifest riêng. Lưu nguồn, model/prompt, YAML, profile, trạng thái kiểm duyệt và kết quả từng ca. So sánh với cùng hệ thống khi tắt nhánh này nếu muốn đo tác dụng bổ sung độ phủ.

Trạng thái hiện tại của workspace có vòng planner trong `live`; từ 2026-11-06 lệnh `assess` dùng chính vòng đó cho một URL + một CVE, với hai runner native (WPScan/nuclei) là candidate (§7). Việc giao **song song** nhiều nhiệm vụ độc lập (scheduler) và nhánh tạo template vẫn chưa có trong runtime: lượt hiện tại dispatch tuần tự theo planner, nhưng cả hai nhánh đều nằm trong cùng một assessment và trace.

## 6. Tiêu chí chọn WPScan passive vs readme probe (đã chốt cho lượt triển khai)

Section này chốt câu hỏi "khi nào coordinator nên gọi WPScan thay vì đọc readme". Câu trả lời nằm ở **vai trò bằng chứng**, không ở "tool chạy được hay không".

**Điều kiện đủ để WPScan được xem là ứng viên (static eligibility):**

1. Recon đã nhận diện nền tảng là WordPress.
2. Sản phẩm của CVE là một plugin WordPress và biết token/slug của plugin (identity token của case).
3. Assertion còn thiếu là version/identity của plugin (`p_version_observed`), không phải precondition/impact.

**Ưu tiên readme probe khi:**

1. `GET /wp-content/plugins/<slug>/readme.txt` truy cập được và `Stable tag` parse được thành version; đây là kênh rẻ hơn và WPScan cũng đọc chính readme đó (`same-readme:plugin_readme`) nên **không phải nguồn độc lập thứ hai**.
2. Không có mâu thuẫn version cần phân xử.

**Chọn WPScan passive khi (một trong các điều kiện):**

1. Readme probe bị chặn/404/403, bị cắt, hoặc `coverage_incomplete` nên không quan sát được token version.
2. Readme trả `Stable tag` nhập nhằng/không parse được.
3. Version từ readme xung đột với một quan sát khác và cần một kênh riêng để phân xử.
4. Token plugin của readme không khớp sản phẩm CVE (nghi readme của plugin khác).

**Ngoài phạm vi WPScan:** target không phải WordPress; không biết plugin slug; claim precondition/impact; profile active enumeration / api-token / credential attack. WPScan chỉ quan sát version/identity.

**Ngữ nghĩa no-match (bắt buộc):** WPScan passive chạy xong nhưng không thấy plugin hoặc không thấy version → claim `Unknown`, giữ raw ref + lý do riêng; **không** phải `False`, không phải "không affected". Coordinator có thể chạy tiếp readme probe như một claim riêng. Không được gán kết quả readme/probe nội bộ cho nguồn WPScan, và không được suy plugin vắng mặt từ output passive.

**Nơi thực thi:** `runtime/assess.py::WPSCAN_DECISION_POLICY` (dữ liệu xuất ra trong `assess-report.json` → `tools.decision_policy`), `runtime/assess.py::wpscan_eligibility` (điều kiện tĩnh), và `skills/coordinator.md` §"Tool selection" (quy tắc cho planner). Tiêu chí này không đổi luật kết luận, mapping, contract hay freeze nào.

## 7. Trạng thái triển khai (2026-11-06, offline)

Lệnh `python3 cli.py assess --url <website> --cve <CVE> [--provider deepseek|mock] [--transport http|fake] [--tools auto|on|off] [--allow-native-tools]` thay stub cũ. Lệnh chạy đúng vòng Coordinator (planner → executor → worker → verifier → conclusion), không dùng `demo` scripted. Khi tool bật, `evidence_contracts` nạp overlay nuclei + demo và `WpscanRoutingAdapter` định tuyến `nuclei_*`/`wpscan_*` tới runner tương ứng; recon đi qua `LiveAdapter`. Flag OFF → chỉ còn các probe recon của mapping (hành vi cũ). `--transport fake` dùng fixture offline; `--transport http` + `--allow-native-tools` mới chạy binary thật, và chỉ trên origin loopback (D-074).

Đầu ra `assess-report.json` có `prediction`, `reason`, `evidence_refs`, `run_status`, `stop_reason`, `missing[]` (Unknown), `steps[]`, `version_claims[]` (ghi đúng check/tool/raw ref của version) và `tools.decision_policy` (tiêu chí §6). Test offline: `tests/test_phase17_assess_agentic.py`; DeepSeek thật + binary thật vẫn do lab/researcher chạy ở lượt riêng.


