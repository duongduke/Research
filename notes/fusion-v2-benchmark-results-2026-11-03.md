# Fusion v2 — Kết quả benchmark 3 lượt (N=65, D-067/D-068) — 2026-11-03

Trạng thái: **đã đo, chưa diễn giải thành kết luận khoa học**. Chiến dịch theo D-069 (ACCEPTED).
Raw artifact: `experiments/fusion-v2/results/benchmark-campaign-2026-11-03/scoring-final.json` +
`experiments/fusion-v2/campaign-2026-11-03/` (log VM, toggle scripts, hash-verification).
Freeze manifest: `experiments/fusion-v2/benchmark-freeze-manifest.json` sha `af6beef6…` (nguyên vẹn).

## 1. Kết quả đo (fusion_v2, N=65, 3 replicate)

| replicate | n_completed | n_partial | n_error | TP | FP | TN | FN_def | U_A | U_N | precision | recall | F1 | coverage | unknown_rate |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| r1 | 52 | 12 | 1 | 3 | 0 | 12 | 0 | 27 | 23 | 1.0 | 0.1000 | 0.1818 | 0.2308 | 0.7692 |
| r2 | 56 | 8 | 1 | 3 | 0 | 12 | 0 | 27 | 23 | 1.0 | 0.1000 | 0.1818 | 0.2308 | 0.7692 |
| r3 | 55 | 9 | 1 | 3 | 0 | 12 | 0 | 27 | 23 | 1.0 | 0.1000 | 0.1818 | 0.2308 | 0.7692 |

- TP = {`CVE-2024-10924__9_1_1_1_2fa_on`, `CVE-2017-1001000__vuln`, `CVE-2023-23752__4_2_7_default`}. FP = ∅. TN = 12.
- **Nhất quán prediction:** 66/66 case = 3/3 (không case nào lệch verdict giữa 3 lượt). Bộ ba (prediction, run_status, stop_reason): 57 3/3, 9 2/3, 0 0/3 (9 case lệch chỉ ở run_status/stop_reason, verdict đều Unknown).
- `scored_prediction` override = 0 (mọi run partial/error đều đã Unknown ở raw prediction).
- 4 case config_on KHÔNG chạy (excluded D-068); 6341 chạy (Unknown/completed) ngoài mẫu số.

## 2. Đối chiếu baseline N=65 (`baseline/baseline-v1-n65/metrics.json`)

| method | TP | FP | TN | recall | F1 | precision |
|---|---|---|---|---|---|---|
| cpe_only | 14 | 3 | 12 | 0.467 | 0.596 | 0.824 |
| advisory_only | 13 | 2 | 12 | 0.433 | 0.578 | 0.867 |
| patch_only | 14 | 2 | 12 | 0.467 | 0.609 | 0.875 |
| advisory_observed | 8 | 0 | 13 | 0.267 | 0.421 | 1.0 |
| fusion (v1) | 8 | 0 | 14 | 0.267 | 0.421 | 1.0 |
| nuclei_only | 11 | 0 | 0 | 0.367 | 0.537 | 1.0 |
| **fusion_v2 (live)** | **3** | **0** | **12** | **0.100** | **0.182** | **1.0** |

**Delta fusion_v2 vs fusion v1 = 7 ô baseline-có-kết-luận → live Unknown** (5 TP + 2 TN mất, 0 ô ngược lại):
`24917__vuln`, `21661__vuln`, `3460__vuln`, `6553__1_3_7_active`, `6553__1_3_7_inactive` (TP→U_A); `21661__fixed`, `2745__fixed` (TN→U_N).

## 3. Nguyên nhân (finding, KHÔNG spin)

1. **planner-stop-error — 20 decision** (r1 9 / r2 5 / r3 6): coordinator dừng dù còn decisive check chưa thử → partial → Unknown. Hệ thống ở `CVE-2019-6340` (3 state), `5798`, `29447`, `8942`. Là lỗi D-066 đã biết, giờ xuất hiện có hệ thống ở quy mô 65 case.
2. **21661 invalid_model_output** (`finish_reason=length` trên vai recon, max_tokens=2048) + 1 `plan-rejected` → error → Unknown. Recon CHƯA được bump 8192 (chỉ coordinator/verifier).
3. **6553 transport** `probe_direct_file_reachable` → `IncompleteRead(0 bytes read, 63 more expected)` ở cả 3 replicate → 6553 toàn bộ Unknown. Response 0-byte (`backup-heart.php`) chính là tín hiệu success của probe, nhưng HttpTransport đọc content-length 63 → lỗi.
4. **24917 redirect block (3, 1/lượt):** `probe_secret_login_redirect` trả 301 `/-/-/-/…` → hop bị chặn `path_not_allowed` (origin vẫn loopback) → Unknown. Contract nên xử 3xx+Location như tín hiệu, không follow.
5. **3460_vuln / 2745_fixed → Unknown:** cần soi từng trace (có thể planner-stop hoặc probe không thu được live) — mở cho đợt sau.

## 4. Điều rút ra (trung thực, không overclaim)

- fusion_v2 live (recall .10) **thấp hơn** fusion v1 offline replay (recall .267), precision 1.0 (0 FP) ở cả hai. Khoảng cách bị chi phối bởi các lỗi robustness/planner đã liệt kê (KHÔNG phải chứng minh bản chất method kém): planner-stop-error, recon token limit, transport 0-byte, redirect contract.
- Đây là **kết quả đo của implementation hiện tại** với catalog/contract hiện hành — **không** phải trần của phương pháp, **không** phải kết luận "fusion_v2 kém hơn fusion" về bản chất.
- Nhất quán verdict 3 lượt tuyệt đối (66/66 = 3/3) cho thấy pipeline deterministic ở mức verdict (biến thiên chỉ ở run_status/stop_reason do LLM non-seed).

## 5. Việc tiếp theo (KHÔNG làm trong chiến dịch này — cần version/chiến dịch riêng)

1. Sửa planner-stop (đã có D-066 nhưng tần suất cao → cần điều tra thêm trace + có thể sửa gate deterministic).
2. Bump recon `max_tokens` (như coordinator/verifier) — 1 dòng config, nhưng là đổi config → version mới.
3. Sửa HttpTransport xử lý response 0-byte (không coi là lỗi đọc khi content-length mismatch).
4. Contract `probe_secret_login_redirect`: 3xx+Location ≠ cần follow; xử như tín hiệu.
5. Soi trace 3460_vuln / 2745_fixed (mất TP/TN so với v1).
