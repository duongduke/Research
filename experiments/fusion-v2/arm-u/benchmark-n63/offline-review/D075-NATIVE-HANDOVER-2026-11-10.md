# D-075 native pilot (s7h/scm) — bàn giao + điều kiện còn thiếu trước N=63

Ngày 2026-11-10. Bàn giao lượt native `assess` 24917 qua ingress (lần đầu binary nuclei chạy qua đường D-075).
KHÔNG benchmark N=63, KHÔNG CGI/RCE/exploit, loopback only. Freeze pilot `D075-pilot-freeze-2026-11-10.json`
(sha `7d344e24…`, tree `eabe9e92…`); evidence `offline-review/D075-native-24917/` (49 file, SHA256SUMS `5f9121d2…`).

## 1. Kết quả 2 ca (lượt planner tự chọn)

| ca | candidate | planner_chose | binary_attempt | binary_result | `nuclei_called` | verdict | B / P_i | GT |
|---|---|---|---|---|---|---|---|---|
| `s7h` (1.9) | ✅ approved-overlay | ✅ | ✅ | ✅ **match** (dsl:pass,word:pass) | **true** | **Applicable** | True / [True] | ✔ |
| `scm` (1.9.1) | ✅ approved-overlay | ❌ (dừng sau version) | ❌ | ❌ | **false** | **Not Applicable (NA-a)** | False / [Unknown] | ✔ |

- **`s7h`:** binary nuclei thật chạy **1 lần trong `assess`** (runner `subprocess-nuclei`, binary `c49588…`, template pin
  `284256…`, loopback qua tunnel). Claim nuclei `claim-924fc0ff64f19e3a7629` → `p_secret_login_configured=True` **accepted**:
  302 + `Location` chứa `redirect_to=%2Fwp-admin%2Fsomething&reauth=1`, không `wp-login.php`. `tool_sequence` =
  `observe_plugin_readme_version → nuclei_24917`. `run_status=completed`. **Đây là lần đầu tiên binary nuclei chạy qua đường
  `assess` của D-075** (D-080 từng `nuclei_called=0`).
- **`scm`:** planner KHÔNG chọn nuclei (dừng sau khi version `1.9.1` → `B=False`), đúng hành vi đã thấy ở D-080
  (readme-first loại nuclei khi version đủ quyết định). Verdict NA-a đúng GT.

## 2. Lượt lịch cố định (chạy riêng, KHÔNG trộn verdict)

Cần (vì planner bỏ nuclei ở `scm`), đã chạy bằng chính `SubprocessNucleiRunner` pin:

| ca | rc | matcher_status | branch | response |
|---|---|---|---|---|
| `case-s7h.lab.test` | 0 | **true** (1 record) | dsl:pass, word:pass | 302 |
| `case-scm.lab.test` | 0 | **false** (jsonl 0 byte) | dsl:pass, word:**fail** | 302 → `…/?404` |

⇒ chứng minh **binary chạy + no-match trên ca đã vá ở mức matcher**. Lưu ý: no-match này **chưa đi qua claim `Unknown`
trong `assess`** (chỉ ở mức matcher) — xem §3.1.

## 3. Điều kiện còn thiếu trước khi mở N=63

1. **`scm` no-match → claim `Unknown` qua `assess` chưa verified end-to-end.** Planner bỏ nuclei ở ca đã vá (đúng D-080),
   nên đường "binary chạy → no-match → claim Unknown → verdict NA-a" mới chứng minh được tới mức matcher. Cần hoặc (a)
   một chế độ lịch cố định trong `assess` (ép dispatch nuclei dù planner bỏ), hoặc (b) chấp nhận mức matcher + ghi rõ
   giới hạn. (No-match KHÔNG bao giờ thành False — one-sided; verdict NA-a đến từ B=False, không từ nuclei.)
2. **Draft branch chưa chạy native.** Draft (1001000) fixture-only; chưa có draft nào là template pin để chạy binary thật.
   Nếu muốn đo lợi ích tool của nhánh soạn, cần quyết định xem draft qua gate có được nâng thành template pin không.
3. **Catalog chưa frozen** (`frozen=false`); cần freeze nếu dùng chính thức trong cohort.
4. **Recall / lợi ích tool CHƯA đo** (mốc này chỉ chứng minh cơ chế + binary chạy).
5. **Gate H chưa nạp runtime** (việc riêng; cần adapter ghi `request_path`/`redirect_*` trước).
6. **Việc cũ:** redaction lab IP/user, stale docs ("68 pending"), recompute D-069 trên 63.

## 4. Baseline nào thực sự chạy qua cùng ingress (D-080 là mốc lịch sử)

- **D-080 Fusion v2 live (N=63)** là phương pháp **duy nhất** đã chạy qua ingress hostname-routed
  (`case-<token>.lab.test:18080`). **6 baseline** (`cpe`/`advisory`/`patch`/`advisory_observed`/`fusion`/`nuclei_only`) là
  **kết quả lịch sử chấm lại trên 63 ID**, chưa có lượt chạy qua ingress (D-080 §3). `nuclei_only` V12 là direct-loopback
  trên fixture gốc, KHÔNG qua ingress.
- **D-075 native 24917** (s7h/scm, lượt này) = 2 ca chạy qua ingress với binary nuclei thật, nhưng **không phải full cohort**.
- ⇒ Khi mở N=63, bất kỳ so sánh "tool on/off" hay "nuclei qua ingress" đều phải ghi rõ đường truy cập; chỉ Fusion v2 live
  D-080 là mốc ingress N=63 hiện có. Baselines qua ingress chưa tồn tại.
