# CVE-2020-12640 / CVE-2020-12641 — hồ sơ tương đương deployment/GT (config_on)

> **Trạng thái: PENDING EQUIVALENCE — KHÔNG deploy, KHÔNG kế thừa GT.**
> Ngày lập: **2026-11-03** (đợt re-verify + prep có giới hạn, D-067 unauth-only).
> Phạm vi: chỉ lập hồ sơ; **không** chạy recipe, **không** tạo container/DB/config mới, **không** sửa
> mapping/`cases.json`/nhãn/`notes/`/quyết định. Căn cứ: **D-057**, **D-058**, **D-060**,
> `notes/arm-s-12640-installer-recipe-2026-10-29.md` (recipe B v2, DRAFT).

---

## 1. Vì sao là "pending equivalence" (không phải "needs repair" rồi deploy)

| Mục | GT lịch sử (2026-10-11) | Recipe B v2 (D-060) |
|---|---|---|
| Nguồn app | image `roundcube/roundcubemail:1.4.3-apache` / `:1.4.4-apache` | clone từ `roundcubemail-1.4.3/1.4.4-complete.tar.gz` (tải lại + hash/GPG khi chạy) |
| `/installer/` | **được đặt lại thủ công** từ source (không có trong image dist) | có sẵn trong complete tarball |
| Config | `$config['plugins'] = ['../../../../tmp/rqp']` + `/tmp/rqp/rqp.php` planted (mô phỏng "installer-created config") | **config lành tính**, chỉ thêm `enable_installer=true`; **không** traversal plugin, **không** file/marker |
| Bằng chứng | marker LFI/RCE (`RQ-C1-LFI-MARKER` / `RQ-C1-POC-MARKER`) — tức **impact path** | **chỉ** GET UI installer bước 1–2 (public/enabled) — tức **C-05 fact**, không phải impact |
| DB | có (DB app đầy đủ) | **không** DB (step 3 ngoài scope) |
| Kết luận | 1.4.3 config_on = **Applicable**; 1.4.4 config_on = **NA-a** | **chưa** đủ để kết luận Applicable/NA-a cho impact path |

⇒ Hai thứ này **không tương đương**: recipe v2 thay đổi đồng thời (a) nguồn app, (b) cách tạo `/installer/`,
(c) nội dung config, (d) mức bằng chứng thu được. GT lịch sử là **impact-path** trên một fixture mô phỏng;
recipe v2 chỉ kiểm **installer public**. Vì vậy 4 case `config_on_*` giữ **pending equivalence**, không được
điền input benchmark dưới nhãn lịch sử.

## 2. Trạng thái live đã đọc lại (read-only, 2026-11-03T00:21Z)

| Hạng mục | `b4-rc-1443` (1.4.3) | `b4-rc-1444` (1.4.4) |
|---|---|---|
| container | up, `127.0.0.1:8841` | up, `127.0.0.1:8842` |
| version (served tree) | `RCMAIL_VERSION = 1.4.3` (`program/include/iniset.php`) | `1.4.4` |
| `/var/www/html/installer` | **absent** | **absent** |
| `$config['plugins']` | `['archive', 'zipdownload']` (không có traversal) | idem |
| `enable_installer` trong `config.inc.php` | không khai báo (default `false`) | idem |
| `im_convert_path` | không khai báo | không khai báo |
| `convert` binary | **absent** | **absent** |

Nguồn: `state-readonly-labtest-2026-11-03.txt` (§ Roundcube) trong cùng thư mục này.

Kết luận state: **config_off hiện đúng** cho 2 case `config_off`; **config_on chưa tồn tại** cho 4 case còn lại
(khớp `state not-deployed` của bảng readiness trước đó).

## 3. Điều kiện để đóng "pending" (khi được duyệt riêng)

Theo D-058/D-060, tối thiểu phải có — và **mọi mục phải ghi thành artifact trong workspace**:

1. **Source pin**: tải lại S1/S2 (1.4.3) và S4/S5 (1.4.4) *trong đợt thực thi*; lưu bytes + SHA256 + output
   `gpg --verify` gốc (kèm giới hạn: chưa chứng thực uid ngoài luồng). Hash của lần verify cũ (2026-10-29,
   `/tmp/opencode/rc-verify/`) **không** được dùng làm provenance.
2. **Cô lập**: network riêng theo `run_id`, publish **loopback** `127.0.0.1:8851/8852`, state ID
   `rc143_config_on_v2` / `rc144_config_on_v2`; không mount DB/credential/writable của app gốc; helper
   copy-tree `--network none` + `--entrypoint` tường minh.
3. **Config lành tính**: chỉ `enable_installer=true`; **không** traversal plugin, không `im_convert_path`,
   không file/marker/PoC; hash `config/` + cây served trước/sau.
4. **Quan sát giới hạn**: fresh unauth `GET /installer/` bước 1–2; version đọc **trong cây đang phục vụ**
   (không suy từ image pin); **không** POST/step3/getconfig/mergeconfig, không login request.
5. **Phân loại kết quả**: 200 + UI installer thật = C-05 fact (installer public). 200 + "The installer is
   disabled!" = **ambiguous/negative** (bẫy `create_config()` luôn ghi `enable_installer=false`).
6. **GT tách biệt**: nhãn Applicable/NA-a cho impact path **không** được suy từ B∧P của method; cần GT độc lập
   hoặc quyết định versioning fixture rõ ràng (D-057 "version the fixture rather than silently replacing old cases").
7. **Cleanup**: chỉ xoá resource đúng `run_id` + label ownership; không wildcard, không prune.
8. **12641**: được dùng chung source/read contract với 12640 nhưng **không** dùng chung fact/GT; các fact
   resize/attachment/mail/auth vẫn riêng (D-058).

## 4. Việc đã làm trong đợt này

- Chỉ **đọc** state 2 container (mục §2) và đối chiếu GT lịch sử trong
  `experiments/26cve/CVE-2020-12640/README.md` / `CVE-2020-12641/README.md` + registry Appendix E.
- **Không** tải source, **không** tạo container/network/DB, **không** sửa config, **không** chạy HTTP tới installer.
- Ghi 4 case `config_on_*` = `needs-repair` + `prep_status=pending` trong `readiness.json` với lý do
  "pending equivalence".

## 5. Tài liệu liên quan

- `notes/arm-s-12640-installer-recipe-2026-10-29.md` (recipe B v2 DRAFT — chưa phải lệnh chạy)
- `reviews/Phe_duyet_C05_v2_va_uu_tien_ma_tran_thu_Arm_S_2026-10-29.md` (D-060 addendum)
- `reviews/Danh_gia_preflight_Arm_S_va_huong_go_12640_2026-10-29.md` (D-057)
- `context/DECISIONS.md` D-057 / D-058 / D-060
