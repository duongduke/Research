# `offline-review/` — OFFLINE rà soát: vì sao WPScan/Nuclei được gọi 0 lần (D-080)

**Trạng thái:** OFFLINE, READ-ONLY. Không VM/SSH/Docker/git. Không sửa bất kỳ trace,
config, frozen result hay file `context/` nào. Toàn bộ nội dung thư mục này là
artifact **mới**.

## Câu hỏi

Trong lượt Fusion v2 live N=63 (Arm U, D-080, 2026-11-09/10), 63/63 assessment bật
tool (`--tools on --allow-native-tools`) nhưng `wpscan_called = 0` và `nuclei_called = 0`.
Vì sao?

## Trả lời ngắn

Không phải tool bị tắt hay lỗi. Ba nguyên nhân tách bạch:

1. **Contract coverage (chính, 61/63 ca).** Overlay tool chỉ khai báo `wpscan_*`/`nuclei_*`
   cho **đúng một** CVE (`CVE-2021-24917`), nên 61 ca không có candidate tool nào.
2. **Planner choice (2/63 ca).** Ở 2 ca có contract, planner chọn kênh recon theo đúng
   luật readme-first (D-075 §6) và lập luận matcher nuclei hẹp hơn ⇒ recon thắng.
3. **Tool scope bị freeze vào 1 template.** `tool_scope.nuclei.template = CVE-2021-24917`,
   `tool_scope.wpscan.mode = passive`.

Cờ "WPScan eligible 32" là **trường báo cáo tĩnh**, không phải cổng dispatch; và 12/32 ca
đó thực ra là WordPress **core** (không phải plugin).

## Files

| file | nội dung |
|---|---|
| `OFFLINE-REVIEW-tool-calls-2026-11-10.md` | **báo cáo chính** (§1 bảng 63 ca, §2 eligible-32, §3 Nuclei V12 vs Fusion v2, §4 ngữ nghĩa redirect 24917, §5 nguyên nhân gốc, §6 chỗ thiếu dữ liệu) |
| `tool-trace-63.json` / `tool-trace-63.tsv` | bảng máy-đọc được: 63 run × (WPScan, Nuclei) × (`runner_present`, `contract_present`, `candidate`, `selected`, `dispatched`, `returned`) + ledger + mention |
| `nuclei-v12-vs-fusion-v2.json` | join 11 ca Nuclei V12 TP ↔ contract inventory ↔ verdict Fusion v2 live |
| `extract_tool_trace.py` | sinh `tool-trace-63.*` (chỉ đọc `../fusion-v2-live/runs/`) |
| `build_nuclei_coverage.py` | sinh `nuclei-v12-vs-fusion-v2.json` |
| `build_report.py` | sinh báo cáo Markdown từ 2 JSON trên (bảng được sinh, không chép tay) |

## Tái lập

```bash
cd experiments/fusion-v2/arm-u/benchmark-n63/offline-review
python3 extract_tool_trace.py
python3 build_nuclei_coverage.py
python3 build_report.py
```

Ba script chỉ **đọc** dữ liệu bên ngoài thư mục này và chỉ **ghi** trong thư mục này.

## Giới hạn đã biết

- `api-attempts.jsonl` **không lưu request payload**, nên `candidate_tasks[]` gửi cho
  coordinator không đọc được từ bundle; cột `candidate` vì thế có mức `ntd` (no-trace-data).
- Không có run WPScan/Nuclei nào trên chính cohort N=63 ⇒ so sánh ở §3 là so **hai cấu hình
  khác nhau** (V12: direct loopback trên fixture gốc; v2 live: hostname ingress trên clone).
- Báo cáo **không** đổi verdict, nhãn, mapping hay metric nào; không đề xuất sửa
  config/rule trong tài liệu này (mọi thay đổi cần decision riêng).
