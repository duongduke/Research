# Spec — Demo seminar CVE-2021-24917 (WPScan + Nuclei thật) — 2026-11-06

> Demo CHỈ dùng CVE-2021-24917. Mode CLI demo riêng, **chỉ bật khi gọi tường minh**, không đổi
> default config / benchmark / freeze. Chạy native trên lab **chỉ khi scope WPScan + Nuclei đã duyệt
> riêng** (chưa duyệt ⇒ chỉ build + test offline + chuẩn bị preflight/native/replay).

## 0. Ràng buộc

- KHÔNG sửa neo (mapping/cases/methods/metrics/replay contract/contract v5/freeze/eligibility).
- KHÔNG đổi default: nuclei/WPScan chỉ hoạt động khi gọi `cli.py demo …` tường minh (cờ riêng).
- KHÔNG commit, KHÔNG lab (chưa duyệt scope). Offline dùng V12 capture + fixture/stub WPScan có nhãn.
- WPScan: passive detection, `--no-update`, KHÔNG `--api-token`, KHÔNG `--enumerate`, loopback-only.
  Nếu WPScan không ra version → giữ Unknown cho version. KHÔNG lấy probe nội bộ rồi gán nguồn WPScan.
- Nuclei: giữ redirect làm evidence, KHÔNG follow (Phase 15 đã có). Phân biệt **decoy** (chỉ cho thấy
  login ẩn) vs **marker** (Location lộ đường login). No-match → Unknown cho disclosure; 1.9.1 vẫn NA nếu
  version xác nhận đã vá.

## 1. Mode CLI `demo`

`python3 cli.py demo --case CVE-2021-24917 [--target <loopback>] [--replay] [--provider mock|deepseek]`

- `--replay` (mặc định an toàn): offline — recon/WPScan/nuclei dùng fixture đã lưu, provider mock.
- `--target <loopback>`: live — gọi binary thật (chỉ sau khi scope lab duyệt).
- Trình tự **cố định** (scripted, ghi rõ là trình tự demo, KHÔNG phải planner tự do):
  1. **recon** — nhận diện WordPress (observe_wp_generator / login page) → identity.
  2. **specialist (WPScan)** — nhận diện plugin `wps-hide-login` + version (1.9 / 1.9.1) → `p_version_observed`.
  3. **nuclei** — template CVE-2021-24917 pin → marker `redirect_to=%2Fwp-admin%2Fsomething&reauth=1` trong Location → `p_secret_login_configured` (disclosure).
  4. **verifier** — kiểm từng nguồn (hash/scope/G7/dependency/completeness) → verdict + reason + ledger.
- Tái dùng Executor + đường claim/verify/conclude của Coordinator; task do "coordinator" phát ra
  (ghi trong ledger), tool được gọi, raw ref, claim, verifier decision.

## 2. WPScan runner (`runtime/wpscan_runner.py`)

- `WpscanRunner` base + `SubprocessWpscanRunner` (thật) + `FixtureWpscanRunner` (offline, **nhãn rõ
  "fixture"** vì chưa có output WPScan thật đã lưu).
- Binary: `/usr/bin/wpscan` local đã xác nhận **3.8.28**; lab phải kiểm version riêng ở preflight.
- Command pin (option đã xác nhận qua `wpscan --help`):
  `wpscan --url <loopback> --no-banner --no-update --stealthy --plugins-detection passive --disable-tls-checks --format json --output <json>`
  (`--stealthy` = `--random-user-agent --detection-mode passive --plugins-version-detection passive`).
  KHÔNG `--api-token`, KHÔNG `--enumerate`, KHÔNG aggressive.
- Parse JSON → `version` (WP) + `plugins["wps-hide-login"].version` (1.9/1.9.1) + `plugins["wps-hide-login"]` presence.
- Map: plugin version → `p_version_observed` (B), ghi `source="wpscan"` + `source_dependency_group`
  **same-readme** với `observe_plugin_readme_version` (WPScan đọc readme Stable tag = cùng nguồn, KHÔNG độc lập).
  Nếu thiếu version → Unknown cho version. Plugin presence là bằng chứng riêng (có thể map P).
- Subprocess: env con cô lập proxy, loopback-only (tái dùng policy `_parse_loopback_target`), capture stdout/stderr + rc.

## 3. Nuclei — tái dùng Phase 15

- `SubprocessNucleiRunner` đã có (argv pin, loopback, không follow, `-t` YAML đúng sha `28425602…`).
- Demo bật cờ nuclei + truyền `allowed_origin` = origin loopback lab.
- Decoy vs marker: nuclei check đã dùng `true_when` = 3xx + Location chứa marker (KHÔNG chỉ "không chứa
  wp-login.php"). Ghi rõ trong reason: marker = disclosure (vuln), no-match = Unknown (không phải decoy).

## 4. Contract demo (overlay riêng, KHÔNG sửa frozen)

- Thêm `config/evidence-contracts-demo.json` (như nuclei overlay): check `wpscan_24917_version` →
  `p_version_observed`; nuclei_24917 đã có ở `evidence-contracts-nuclei.json`. Ghi nhãn "demo".
- `source-dependencies.json`: `wpscan_24917_version` → `same-readme:plugin_readme` (trùng recon readme).

## 5. Test offline (fixture + stub)

- Nuclei: cặp V12 (1.9 marker match / 1.9.1 ?404 no-match) — đã có Phase 15 test.
- WPScan: **FixtureWpscanRunner** đọc fixture JSON nhãn rõ (giả lập output WPScan: version 1.9 / 1.9.1 /
  thiếu version). Ghi giới hạn: "chưa có output WPScan thật đã lưu; fixture là giả lập có nhãn".
- Test: (1) demo replay chạy đủ 4 bước, trace có task→tool→raw ref→claim→verifier; (2) WPScan ra 1.9 →
  B=True, 1.9.1 → B=False (NA-a), thiếu version → Unknown; (3) nuclei marker vuln → claim True, fixed
  no-match → Unknown (không False); (4) dependency same-readme giữa WPScan và recon readme; (5) flag
  demo tắt → hành vi mặc định không đổi; (6) policy WPScan argv loopback-only, không api-token/enumerate.

## 6. Preflight + lệnh native (CHUẨN BỊ, KHÔNG chạy)

- Checklist: wpscan version (lab), nuclei version `v3.11.1` (pin), plugin `wps-hide-login` active cả
  1.9/1.9.1, origin loopback (127.0.0.1), DB/state restore trước/sau.
- Lệnh native (2 build): ghi rõ `wpscan …` + `nuclei -u … -t …` cho 1.9 và 1.9.1, kèm verify + restore.
- Chỉ chạy khi scope duyệt; sau khi chạy thật cả 2 binary qua CLI + trace sạch mới báo "demo live sẵn sàng".

## 7. Replay dự phòng + danh sách trình chiếu

- Lệnh replay: `python3 cli.py demo --case CVE-2021-24917 --replay` → in verdict + reason + đường dẫn ledger/trace.
- File mở trên seminar: ledger `runs/<id>/ledger.jsonl`, trace task/observation/claim/decision, raw ref
  (V12 rr/http + nuclei.jsonl), WPScan fixture (nhãn), contract overlay, argv của 2 binary.
