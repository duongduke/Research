# NOTE — gate H (`empty_body_required`) cho `probe_direct_file_reachable` (offline, 2026-11-10)

Trạng thái: **OFFLINE, chưa nạp runtime, chưa commit.** Không đổi contract frozen, mapping,
template pin hay freeze D-080. Không VM/SSH/lab, không gọi DeepSeek.

## 1. Vấn đề còn hở sau phase 18

Phase 18 (`tests/test_phase18_6553_verifier.py`) kiểm contract excerpt của overlay trial bằng
`_contract_verdict`. Test boundary của nó pin đúng lỗ hổng: `LiveAdapter._excerpt` kết thúc bằng
`.strip()`, nên body **chunked + chỉ whitespace** (`b"\n"`) cho excerpt giống hệt body rỗng và
`true_when` match. Sự thật "0 byte" (`received_bytes`) nằm ở **metadata observation**, không ở excerpt.
F1 chỉ chặn `response_complete=false`; một transport khai `complete=true` với body 2 byte vẫn lọt.

## 2. Thay đổi code — `rules/verifier.py`

Thêm **gate H** ngay sau gate completeness F1 (trước block predicate/excerpt consensus):

* `_empty_body_required(evidence_contracts, check_id)` — cờ per-check, đọc giống `_body_required`:
  map `empty_body_required: {check_id: bool}` hoặc field inline trên contract của check.
  **Mặc định False** ⇒ mọi check của v5 (`bf2ddee0…`) không đổi hành vi.
* `_observed_status(result)` — status từ metadata: `status` → `response_status` →
  `nuclei.response_status` → tag `live-http:<code>` của adapter. Không parse status line của excerpt.
* `_empty_body_signature(observation, contract)` — trả record truy vết `ok/status/response_complete/
  received_bytes/declared_content_length/endpoint/failures`.
* Trong `verify`: chỉ với `claim.value == "True"` và check có cờ, nếu signature không đạt ⇒
  `partial` / `Unknown` (không bao giờ `False` — contract one-sided).

Điều kiện `ok = True` (đồng thời):

1. `status == 200` (thiếu status ⇒ Unknown);
2. `response_complete is True` (None/thiếu ⇒ Unknown);
3. `received_bytes == 0` và không có `Content-Length` khai báo khác 0 — đây là điều kiện "0 byte
   **trước** excerpt", bắt đúng ca chunked-whitespace;
4. không có redirect ghi nhận sang endpoint khác: `redirect_followed is True` phải có
   `redirect_target` khớp `expected_path`; `redirect_target` khác path ⇒ Unknown; nếu record có
   `request_path`/`request_url`/`url` thì path phải khớp `expected_path`; nếu record **không** mang
   field nào ⇒ ghi `endpoint.limit` (giới hạn), không fail.

Overlay trial `evidence-contracts-6553-trial.json` (derived, KHÔNG frozen) nay khai thêm
`empty_body_required: true` + `expected_path: "/wp-content/plugins/backup-backup/includes/backup-heart.php"`
(map top-level + inline), cập nhật `notes`/`known_limits`/`semantics`/`runtime_integration`.
`body_required: true` giữ nguyên. Runtime **vẫn không nạp** overlay.

## 3. Test — `tests/test_phase19_6553_gate.py` (14 test, qua `rules.verifier.verify`)

| # | ca | metadata | kỳ vọng |
|---|---|---|---|
| 1 | body rỗng hợp lệ | 200, complete, `received_bytes=0`, request đúng path | **accepted True** (duy nhất) |
| 2 | chunked chỉ whitespace | 200, complete, `received_bytes=2`, body `b"\n"` | partial/Unknown; test chứng minh `_contract_verdict` excerpt vẫn `true_match=True` |
| 3 | metadata thiếu | `received_bytes=None`, `response_complete=None` | partial/Unknown |
| 3b | thiếu status | bỏ `source`, không có status khác | partial/Unknown |
| 4 | rewrite 200 | complete, `received_bytes=49717` | partial/Unknown |
| 5 | 0/63 (D-080) | complete=false, declared 63, received 0 | partial/Unknown (F1 bắt trước) |
| 6 | redirect endpoint khác | 200, complete, 0 B, `redirect_target=/wp-login.php…` | partial/Unknown |
| — | gate tắt khi không khai báo | `services.live_contracts` (v5) | accepted True như cũ |
| — | thiếu metadata endpoint | hợp lệ nhưng không `request_path`/redirect | accepted True + `endpoint.limit` |
| — | chỉ có `redirect_target` lạ | target `/` | Unknown |
| — | `complete=true` + `received=0` + `Content-Length: 63` | mâu thuẫn | Unknown |
| — | overlay/neo | hashes frozen + `loaded_by_runtime is False` | khớp |

**pytest toàn bộ từ `experiments/fusion-v2/`: 471 passed** (441 cũ + 16 phase18 + 14 phase19), rc 0,
~195 s. Không sửa kỳ vọng test cũ.

## 4. Giới hạn trung thực

* **Endpoint** chỉ kiểm được từ field mà record thật sự mang. Record live **không** có request path
  (adapter ghi ở provenance, không ở record) và để `redirect_followed=None` kể cả khi đã follow hop
  (chỉ mode `redirect:evidence` mới ghi `False` + target). Vì vậy một redirect đã follow sang endpoint
  khác **không phát hiện được** từ metadata live hiện tại; ca 6 dùng metadata tổng hợp có
  `redirect_followed=true`. Muốn đóng cần sửa adapter — ngoài scope đợt offline này.
* Gate **chưa nằm trong runtime**: chỉ chạy khi caller truyền overlay `checks` vào `verify`. Trên
  đường thường, gap chunked-whitespace vẫn mở.
* Ca 2/4/5/6 dùng observation tổng hợp đúng shape record live; không có request mới (OFFLINE).
* Không kết luận gì về GT/nhãn hay verdict D-080; không đổi mapping/method/metric.
