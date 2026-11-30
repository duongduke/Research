# LIVE-RUN — chạy Fusion v2 `cli.py live` trên lab (Arm U, loopback)

Tài liệu vận hành cho đường live **tối thiểu**. Nguồn: `methodology/fusion-v2-live-spec-2026-11-02.md`
(§2, §8, §10 F1–F4) và `notes/arm-u-live-pilot-plan-2026-11-01.md` (đã sửa §2/§3.2).
Đây là **hướng dẫn chạy**, không phải kết quả đo.

> **Trạng thái:** D-063 vẫn PROPOSED. Lệnh `--transport http --provider deepseek` chỉ chạy sau khi
> người dùng duyệt spec pilot + cấp quyền lab + điền key/model. Mọi thứ dưới đây là read-only,
> loopback, không exploit.

---

## 0. Vì sao phải chạy theo batch (F3)

- `CVE-2024-10924__9_1_1_1_2fa_on` và `__9_1_1_1_2fa_off` **dùng chung một container**: chạy liền
  nhau sẽ đọc **cùng một state** hai lần (state chỉ đổi giữa hai batch do lab toggle).
  ⇒ `cli.py live` **bắt buộc `--cases`**; không có giá trị mặc định 10 ca.
- Hai VM có **port trùng** (`8081`) ⇒ **mỗi VM một file target-config riêng**, không gộp.

---

## 1. Chuẩn bị (một lần)

```bash
cd experiments/fusion-v2

# 1) Key/model: đã có trong .env (5 role). Chỉ KIỂM present/absent, không in giá trị:
python3 cli.py validate-config | python3 -c \
  "import json,sys; r=json.load(sys.stdin); print({k:v['key_configured'] for k,v in r['config_check']['roles'].items()})"

# 2) Hai file target-config (gitignored: config/live-targets*.json KHÔNG được commit).
#    Schema: {case_id: {base_url, transport_location?}}; base_url PHẢI là loopback
#    (127.0.0.1 / localhost / ::1) — policy chặn mọi host khác (origin_not_loopback).
cp config/live-targets.example.json config/live-targets.labtest.json
cp config/live-targets.example.json config/live-targets.walkzz.json
#    Điền port thật (lấy từ `ss -tlnp` trên từng VM). Giữ transport_location:
#      "on-vm-loopback"      = chạy CLI ngay trên VM lab
#      "ssh-tunnel-from-kali"= SSH local-forward từ máy phân tích
```

Transport chạy **ở nơi `127.0.0.1:<port>` reachable**:
- **Cách A (khuyến nghị):** copy workspace/CLI lên VM lab và chạy tại đó (loopback trực tiếp).
- **Cách B:** `ssh -N -L 8081:127.0.0.1:8081 ...` cho từng port rồi chạy CLI trên Kali.

Kiểm nhanh không gửi request: `python3 cli.py live --help` và
`python3 -m pytest tests/ -q` (offline, fake transport).

---

## 2. Thứ tự batch (chạy tuần tự, mỗi batch một `--run-id`)

Mỗi batch ghi `runs/<run_id>/` + `runs/<run_id>/raw/`. `n_requests` **thực tế** được in ra và ghi
trong `manifest.json`; con số "nominal" chỉ là bảng probe của pilot plan.

### Batch 1 — VM labtest, 2FA **ON** (baseline đã verify)

```bash
# trên VM labtest, sau khi xác nhận 2FA ON (P-A theo D-056) và đã snapshot baseline
python3 cli.py live --transport http --provider deepseek \
  --target-config config/live-targets.labtest.json \
  --cases CVE-2024-10924__9_1_1_1_2fa_on,CVE-2024-10924__9_1_2_2fa_on_fixed \
  --run-id live-b1-10924-2fa-on
```
Nominal: 2 + 2 = **4** request. Kỳ vọng theo luật B/P (không phải kết quả đo):
`9_1_1_1_2fa_on` → Applicable (B=True, `p_2fa_enabled` + `p_skip_onboarding_route` cùng True từ
**một** response); `9_1_2_2fa_on_fixed` → Not Applicable (a) (B=False, dừng sau check version ⇒ 1 request).

### Batch 2 — VM labtest, toggle 2FA **OFF** (P-A theo D-056)

```bash
python3 cli.py live --transport http --provider deepseek \
  --target-config config/live-targets.labtest.json \
  --cases CVE-2024-10924__9_1_1_1_2fa_off \
  --run-id live-b2-10924-2fa-off
```
Nominal: **2** request. Kỳ vọng: Not Applicable (b) — route trả 404 `rest_no_route` ⇒ cả
`p_2fa_enabled` và `p_skip_onboarding_route` False ⇒ path bị chặn (không cần B=True).

### Batch 3 — Restore **baseline ban đầu** (trong `finally`, KHÔNG mặc định ON)

```bash
restore_10924_baseline() {
  # khôi phục đúng snapshot đã chụp TRƯỚC mọi thay đổi (option login_protection_enabled
  # + mọi config đi kèm), rồi verify lại bằng một GET benign.
  docker exec <wp-container> wp option get rsssl_options --format=json > /tmp/rsssl-now.json
  # ... set lại từ snapshot ban đầu (không phải "ON") ...
}
trap 'restore_10924_baseline' EXIT   # chạy cả khi batch lỗi/bị ngắt
```
Yêu cầu: restore chạy trong `finally`/`trap` của **cả** Batch 1 và Batch 2; state cuối = baseline
snapshot, không phải "2FA ON".

### Batch 4 — VM labtest, **không prep**

```bash
python3 cli.py live --transport http --provider deepseek \
  --target-config config/live-targets.labtest.json \
  --cases CVE-2023-23752__4_2_7_default,CVE-2023-23752__4_2_8_default_fixed,CVE-2017-1001000__vuln,CVE-2017-1001000__fixed \
  --run-id live-b4-joomla-wp
```
Nominal: 2 + 2 + 2 + 2 = **8** request. Kỳ vọng: 23752 `4.2.7` Applicable / `4.2.8` NA (a);
1001000 `vuln` Applicable / `fixed` NA (a). Fix `4.2.8` và `4.7.2` dừng sau check version.

### Batch 5 — VM walkzz, sau khi start 3 container Apache (+ CGI-gate), rồi stop

```bash
# start: rq-c1-apache49-lab (8083), rq-c1-apache49 (8081), rq-c1-apache51 (8082)
python3 cli.py live --transport http --provider deepseek \
  --target-config config/live-targets.walkzz.json \
  --cases CVE-2021-41773__weakened_249,CVE-2021-41773__default_249,CVE-2021-41773__fixed_251 \
  --run-id live-b5-apache
# stop cả 3 container sau khi xong
```
Nominal: 3 × 1 = **3** request. Kỳ vọng: weakened/default → Unknown (U_A/U_N: P_i không có probe
benign), fixed → NA (a).

**Tổng nominal 10 ca = 17 request**, nhưng số thực tế từng batch có thể thấp hơn (dừng sớm khi
B=False) hoặc cao hơn (recheck) — luôn đọc `n_requests` trong output/manifest.

---

## 3. Kiểm sau mỗi batch

```bash
python3 - <<'PY'
import json, pathlib
run = pathlib.Path("runs/live-b1-10924-2fa-on")
m = json.loads((run/"manifest.json").read_text())
rm = json.loads((run/"raw-manifest.json").read_text())
print("transport", m["transport"], m["transport_location"], m["transport_host"])
print("requests attempted", m["n_requests"], "captured", m["n_responses_captured"],
      "nominal", m["n_requests_nominal"])
print("live contracts", m["live_contracts"]["sha256"][:12], m["live_contracts"]["n_checks"])
print("captures", rm["n_files"], "excerpts", rm["n_excerpts"])
print("origins", m["target_config_origins"])          # chỉ origin, không case_id
PY
```

Checklist:
- `transport == "http"`, `transport_location` đúng cách truy cập loopback.
- `n_requests == n_responses_captured` khi không có lỗi transport; nếu lệch, xem
  `provenance.json → failures[]` (lỗi transport = `unavailable`, **không** phải negative).
- `raw-manifest.json`: mọi file có `source` bắt đầu `live:`, sha256 khớp file trong `raw/`.
- `provenance.json → blocked_hops` phải rỗng (nếu có: dừng batch, xem lý do
  `redirect_outside_origin` / `query_changed`).
- `decisions.json`: 1 decision/case; prediction + B + P_i; không có ground truth trong run dir.

---

## 4. Ràng buộc an toàn (không thương lượng)

- **Loopback only:** policy trả `origin_not_loopback` cho mọi host ∉ {127.0.0.1, localhost, ::1}.
- **Read-only:** chỉ HEAD/GET/POST theo đúng contract; body chỉ khi POST và bằng **wire body**
  (note `# ...` trong mapping bị cắt — §8). Không Authorization/Cookie.
- **Redirect per-hop:** kiểm origin + path + **query bảo toàn** trước mỗi hop, tối đa 3 hop.
- **Bằng chứng thuộc run hiện tại:** raw ghi vào `runs/<run_id>/raw/`; không đọc artifact lịch sử.
- **Không commit:** `config/live-targets*.json` (đã gitignore), `runs/*` (đã gitignore).
- Không chạy Batch 2 trước khi Batch 1 xong + restore; không chạy 2 VM trong cùng một
  `--target-config`.

---

## 5. Nếu cần chạy lại / dọn

```bash
# mỗi batch một run-id mới (run dir không được ghi đè)
python3 cli.py live ... --run-id live-b1-10924-2fa-on-r2

# xoá raw của một batch sai (thủ công, sau khi đã ghi chú lý do):
rm -rf runs/live-b1-10924-2fa-on-r2
```
