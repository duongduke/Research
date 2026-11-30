# Thiết kế lại đường truy cập benchmark Arm U — nguyên tắc + pilot (skeleton)

Ngày: **2026-11-06**. Trạng thái: **audit + thiết kế (chưa triển khai hạ tầng, chưa chạy lại benchmark)**.
> Phần này chốt NGUYÊN TẮC + CHÍNH SÁCH + PILOT + TIÊU CHÍ QUYẾT ĐỊNH (researcher). Bảng 65 ca do engineer
> dựng riêng (`design-65-case-map-2026-11-06.*`); audit mạng do lab báo riêng. File này được điền kết quả
> sau khi hai subagent trả về.

## 0. Mục tiêu

Scanner trên **máy riêng** nhận **đúng 1 URL + 1 CVE**, đánh giá qua HTTP/HTTPS **unauth**. Scanner chỉ
thấy URL ingress + mã CVE; KHÔNG thấy backend/container/build/port thật/GT. Mỗi ca = (build, cấu hình triển
khai) → **1 URL + 1 port cố định**.

## 1. Nguyên tắc ingress

1. **Một hostname chung + port cố định mỗi ca** (vd `http://web.lab.test:18001`…`18065`). Port gán theo
   thứ tự ỔN ĐỊNH (vd sort `case_id`), **KHÔNG mã hóa CVE / version / vuln-fixed / GT**. URL:port là route
   opaque; bảng map port→backend thuộc **evaluator**, không lộ cho scanner.
2. **Backend giữ bind loopback (D-005)**; ingress (reverse proxy / port-forward gateway) nằm **trong lab**,
   không ra Internet. Nếu dùng SSH tunnel, tunnel **kết thúc ở ingress** để scanner quan sát hành vi cổng web
   (Host/redirect/Location), KHÔNG đi thẳng vào backend.
3. **"Một port riêng ≠ một state riêng"** — ca dùng CHUNG backend (cùng container, khác config như 2fa_on/off,
   plugin active/inactive, rest module on/off) KHÔNG thể expose đồng thời: phải **tách container** (clone) hoặc
   **batch**. Port chỉ route; state do backend quyết định. Đây là điểm rủi ro validity lớn nhất của thiết kế.
4. **Route sau khi verify state**: chỉ route URL:port → backend khi đã xác minh đúng state (checklist per ca);
   nếu chưa đúng → không expose (tránh scanner đọc nhầm state).

## 2. Host / TLS / redirect / Location

- **Host header**: WordPress/Drupal build redirect + absolute URL từ Host. Ingress phải chuyển Host đúng
  (đặt `Host: web.lab.test:PORT` hoặc bảo toàn Host scanner gửi) để Location/asset trỏ đúng origin ingress,
  không lộ backend loopback.
- **HTTPS (nếu cần)**: self-signed trong lab, SNI = hostname ingress; scanner chấp nhận cert lab (không verify).
  Nếu không cần TLS cho Arm U (unauth HTTP) thì giữ HTTP cho đơn giản; ghi rõ.
- **Redirect/Location**: giữ **không follow** ở scanner; policy kiểm từng redirect: Location phải thuộc origin
  đã cấp (cùng scheme+host+port ingress), không follow ra ngoài lab.

## 3. Policy origin của Fusion cần đổi (CHỈ ĐỀ XUẤT, chưa áp)

- `runtime/policy.py` hiện chặn `origin_not_loopback` (chỉ 127.0.0.1/localhost/::1). Để scanner nhận URL ingress,
  cần một **allowlist origin đã cấp** (vd `web.lab.test` + dải port 18001–18065), KHÔNG mở rộng chung:
  - `allowed_origins` bổ sung hostname ingress (không phải bỏ loopback);
  - `validate_request` kiểm origin ingress + port trong dải đã cấp;
  - mỗi lượt giữ **đúng 1 origin**; redirect chỉ chấp nhận Location trong origin đó, `redirect:evidence`
    (không follow).
- Đây là thay đổi **config policy** (đề xuất), không sửa rule kết luận/methods/metrics.

## 4. Pilot — CVE-2021-24917 (1.9 vs 1.9.1), mỗi ca 1 URL:port

- 2 ca: `CVE-2021-24917__vuln` (WPS Hide Login 1.9) và `__fixed` (1.9.1). Gán 2 port cố định (vd 18001/18002).
- **Checklist verify trước lượt chạy**: plugin `wps-hide-login` **active** đúng version (1.9 / 1.9.1); `whl_page=rqsecret`
  (snapshot); `/wp-login.php` redirects; loopback-only; port ingress route đúng backend đã xác minh.
- **Đối chiếu từ máy scanner riêng**: qua ingress (`web.lab.test:1800x`) vs thẳng backend loopback (8830/8831):
  - readme version (Stable tag 1.9/1.9.1);
  - redirect/Location (302 `?rqsecret&redirect_to=…&reauth=1` vuln vs `?404` fixed);
  - nuclei marker disclosure;
  - verdict (Applicable / NA-a).
- **Ghi rõ cổng mới mô phỏng được gì**: Host header + redirect absolute-URL + Location origin (hành vi cổng web
  mà người dùng thấy), KHÔNG mô phỏng phần TLS/caching nếu giữ HTTP.

## 5. Tiêu chí quyết định đo lại benchmark

- **Tách baseline offline (đọc capture) vs tool live**: offline = replay capture đã lưu; live = qua ingress cùng
  URL. Hai chế độ khác nhau, KHÔNG so trực tiếp (tránh confound live-vs-replay như D-069 đã ghi).
- **Mọi method cùng URL + state + ingress** cho từng ca (nuclei, fusion, version-only… nhìn cùng 1 URL ingress).
- **Giữ D-069 + dữ liệu cũ làm mốc lịch sử**; manifest mới riêng, KHÔNG ghi đè freeze `af6beef6…`/`790caf5f…`.
- **1 pilot sạch ≠ 65 ca tương đương**: pilot chỉ chứng minh đường ingress đúng cho 2 ca; các ca khác (khác
  stack, khác redirect/Host behavior, khác state-sharing) cần verify riêng trước khi kết luận.

## 6. Điền kết quả sau khi subagent trả

### §A — Audit lab hiện trạng (lab, 2026-11-06) + hệ quả thiết kế

**Sơ đồ hiện trạng (đường đi thực tế):**

```
scanner/CLI ──(A) on-vm-loopback──▶ 127.0.0.1:<port> (docker-proxy) ─▶ bridge gw ─▶ container:80
scanner ──(B) SSH forward──▶ 127.0.0.1:<local> ─▶ sshd:22 labtest ─▶ 127.0.0.1:<port> ─▶ container
scanner ──(C) IP VM :<port>──▶ REFUSED  (không bind NIC, không port-forward)
```

**Kết quả then chốt:**
1. **KHÔNG có cổng web client-facing.** 100% binding `127.0.0.1` (D-005); không reverse proxy, không gateway, không TLS/443. Máy scanner riêng chỉ tới được fixture qua **SSH tunnel** (đúng port). kali (máy scanner dự kiến) **không tới được** từ mọi vantage (ARP FAILED) — thay bằng walkzz/workspace để đo.
2. **URL backend 100% `http://127.0.0.1:<port>`** (0 https). WordPress `siteurl`/`home` = `127.0.0.1:<vm-port>` ⇒ app tự sinh absolute URL/Location với `127.0.0.1:<vm-port>` — nếu expose qua port khác, Location vẫn trỏ port cũ (client không follow được). Host header không sửa được điều này.
3. **70 case ↔ 47 endpoint (vm,port)**; **9 endpoint đa-case (2–7 case)** — 8830/8831 = 7 case mỗi port (10692/25213/24917/28121/32243/3460/28000), 8841=4, 8083=3, 8930=3… ⇒ **`URL + CVE` KHÔNG đủ xác định case**; biến thể là STATE, không nằm trong URL.
4. **`8081/8082/8083` tồn tại trên CẢ 2 VM** ⇒ scheme "mỗi URL 1 port local" đụng nhau khi tunnel.
5. Docker: 61 container labtest (58 up), 9 mariadb, 2 greenmail; walkzz 3 Apache **Exited** (3 case 41773 không phục vụ được). Không có gateway/proxy.
6. Blocker: ufw rules 0640 không đọc (cần sudo pass); NAT VMware trên host Windows chưa xác minh; kali unreachable; không TLS; không gateway.

**Hệ quả cho thiết kế "1 URL + 1 port":** hiện trạng KHÔNG đáp ứng được target nếu không thay đổi:
- cần **dựng ingress/gateway** (reverse proxy + Host rewrite + URL rewrite) — là thay đổi isolation D-005 chủ động tránh → **cần quyết định mới**;
- cần **tách state** cho 9 endpoint đa-case (mỗi state 1 backend/port riêng) — nếu không, `URL + CVE` mơ hồ;
- cần **xử lý absolute URL/Location** của WP (siteurl 127.0.0.1) khi route qua ingress.

→ Mục tiêu scanner "1 URL + 1 CVE qua HTTP" là khả thi về mặt thiết kế nhưng là **thay đổi hạ tầng + isolation**, không phải chỉ cấu hình policy Fusion. (Tiếp tục ở §B sau khi engineer trả bảng 65 ca.)

### §B — Bảng 65 ca → URL:port (engineer) + state-sharing + batch

Bảng đầy đủ: `experiments/fusion-v2/design-65-case-map-2026-11-06.{csv,md}` (generator `build_design_65_case_map.py`, idempotent, kiểm sha neo).

- **65 scored / 31 CVE ID / 45 app container / 59 đơn vị state.** 37 ca độc quyền container; **24 ca trong 6 container dùng chung state KHÁC** (không chạy đồng thời); 4 ca trong 2 container dùng chung state GIỐNG (song song được). 6 ca cần dựng lại fixture (13671×2, 6553×2, 2745×2).
- **Ánh xạ port:** scored `18001–18065` theo `sorted(case_id)`; ngoài mẫu số `18101–18105` (6341 + 4 excluded). URL scanner `http://web.lab.test:180xx/`, không chứa CVE/version/vuln/GT/port backend. Kiểm xung đột với snapshot port 2026-11-03 → giao ∅, ngoài ephemeral.
- **Rò rỉ GT do thứ tự port:** sort case_id làm `__fixed` trước `__vuln` → port thấp ≈ bản fixed. Đã tính `port_opaque_alt` = `18001 + rank(sha256(salt|case_id))` (salt evaluator-only) — đổi chỉ cần chốt, không dựng lại bảng.
- **State-sharing (phải tách state hoặc batch):** `b2-wp-v/f` (7 ca mỗi container: 10692/25213/24917/32243/3460/28121/28000), `pilot-drupal-vuln` (3 ca 6340), `topup-wp` (3 ca 6553), `pilot-wp-vuln` (2 ca 10924), `b1-d8-898` (2 ca 13671). Cùng state song song được: `b4-rc-1443` (12640/12641 config_off), `b4-rc-1411` (44026/5631 vuln).
- **Tài nguyên:** tách hết = 59 app + 8 DB + 2 IMAP ≈ 69 container (+14 app so với 45). Giữ chung + batch = 0 thêm, lịch sẵn `BENCHMARK-RUN.md` (B0=3, B1=47, T1–T9=15) khớp đúng 65. RAM labtest ~7.7 GiB, headroom mỏng (chưa đo — thay bằng `docker stats`/`free -m`). **Khuyến nghị: batch là mặc định; chỉ clone 1–2 cặp cần so song song (24917).**

### §C — Cấu hình ingress dự kiến + pilot + quyết định cần chốt

**Ingress (đề xuất kiến trúc, CHƯA triển khai):**
- Một reverse proxy (nginx) làm gateway trong lab, listen `web.lab.test:18001–18065`, mỗi port → upstream `127.0.0.1:<port backend>` (cùng VM hoặc qua SSH tunnel tới backend loopback).
- **Bắt buộc xử lý absolute URL của WP (34/65 ca):** WP `siteurl`/`home` = `127.0.0.1:<port backend>` → app sinh Location/asset tuyệt đối trỏ loopback. Ba phương án (chọn 1, đều là thay đổi so với D-005):
  1. override `WP_HOME`/`WP_SITEURL` qua wp-config (bind-mount, KHÔNG sửa DB — clean nhất, vẫn là state-prep);
  2. `proxy_redirect`/`sub_filter` ở ingress (KHÔNG đổi state nhưng phức tạp, dễ sót asset JSON);
  3. KHÔNG rewrite → bằng chứng sai origin → **bác bỏ**.
- Host header chuyển `web.lab.test:180xx`; TLS tự-ký nếu cần HTTPS (hiện cohort 0 https). Redirect/Location giữ `redirect:evidence`, không follow; policy kiểm Location ∈ origin ingress.
- **Policy Fusion cần đổi (đề xuất):** `allowed_origins` thêm hostname ingress + dải port đã cấp; `validate_request` chấp nhận đúng origin ingress; mỗi lượt 1 origin; không mở rộng ngoài lab. KHÔNG sửa rule kết luận.

**Pilot (24917 1.9 / 1.9.1):** 2 port cố định (theo bảng = 18029 vuln / 18030 fixed — doc ví dụ 18001/18002 cần sửa theo bảng). Checklist verify trước chạy: plugin active đúng version, `whl_page=rqsecret`, loopback, port ingress → đúng backend. Từ máy scanner riêng so qua ingress vs thẳng backend: readme version, redirect/Location (302 marker vs ?404), nuclei marker, verdict. Ghi rõ cổng mới mô phỏng được Host/redirect absolute-URL (hành vi cổng web), không mô phỏng TLS nếu giữ HTTP.

**Tiêu chí đo lại:** tách baseline offline vs tool live; mọi method cùng URL+state+ingress; giữ D-069 làm mốc; manifest mới không ghi đè; 1 pilot sạch ≠ 65 ca tương đương.

### §D — Quyết định cần bạn chốt (blocker tổng hợp)

1. **Ingress hay tunnel**: dựng reverse-proxy gateway (thay đổi isolation D-005) vs SSH-tunnel-đến-ingress. Khuyến nghị: gateway nginx trong lab, backend vẫn loopback.
2. **WP siteurl**: chọn phương án §C.2 (khuyến nghị WP_HOME/WP_SITEURL qua wp-config bind-mount, KHÔNG sửa DB).
3. **Tách state 24 ca** (6 container đa-state): clone container hay batch? Khuyến nghị batch (0 thêm tài nguyên) + clone 1–2 cặp so song song (24917).
4. **Máy scanner**: kali unreachable (B3) — chọn walkzz hay workspace host làm máy scanner? Và scanner PHẢI ở máy khác VM lab (nếu không "opaque port" chỉ là quy ước).
5. **Port không lộ GT**: dùng `port_opaque_alt` (salt-hash) thay sort case_id (hiện sort làm lộ fixed-vs-vuln).
6. **Quy ước port không hoạt động** (no listener) → `run_error` (không Unknown).
7. **Re-verify state mỗi lượt** (readiness không pin trong freeze manifest; snapshot 2026-11-03 có thể cũ).
8. Blocker cấp phép: ufw rules không đọc được (cần sudo pass); NAT VMware trên host Windows chưa xác minh; không TLS.
