# D-075 pilot — native `assess` on the CVE-2021-24917 pair (`s7h` / `scm`)

Ngày chạy: **2026-11-10** (UTC 15:54–15:59; máy scanner UTC+7 22:54–22:59).
Phạm vi: **lượt pilot đầu tiên** binary nuclei thật chạy qua đường `assess` của D-075
(D-080 từng có `nuclei_called = 0`). **Không** benchmark N=63, không CGI/RCE/exploit,
loopback only (D-005/D-074). Không sửa mapping/contract/template pin/freeze D-080.

- Code + config đã đóng băng trước khi chạy:
  `../D075-pilot-freeze-2026-11-10.json` (`code_and_config_tree_sha256` =
  `eabe9e9273073aad36a062b343e4bc69d7eff85e3d32abc0c8659513ef1da766`).
- Pins: nuclei template `28425602…` (CVE-2021-24917), binary `c49588…` v3.11.1,
  WPScan `3.8.28`, catalog `394a2b9c…`, live-v5 `bf2ddee0…`, nuclei overlay
  `27029d9e…`, mapping `02eede51…`, D-080 freeze `0728dc9e…`.

## 1. Trạng thái lab trước khi chạy (fact)

| kiểm | kết quả |
|---|---|
| `docker start` pair | `armu-pilot24917-vuln` (:18830) + `armu-pilot24917-fixed` (:18831) `Up`; `armu-db` (healthy), `armu-ingress` `Up` |
| build `s7h` (backend trực tiếp) | readme `Stable tag: 1.9` |
| build `scm` (backend trực tiếp) | readme `Stable tag: 1.9.1` |
| build qua ingress | `Host: case-s7h.lab.test:18080` → `Stable tag: 1.9`; `case-scm` → `1.9.1` |
| Host lạ | `421` (default_server, không forward) |
| leak backend port | `no backend-port leak` (grep `190xx/1883x` trên header + `/feed/` = 0 hit) |
| `Location` của probe 24917 qua ingress | `s7h`: `…/?rqsecret&redirect_to=%2Fwp-admin%2Fsomething&reauth=1`; `scm`: `…/?404` |

Không có file backup-heart ở cặp 24917; build được neo bằng `Stable tag` + sha raw
capture readme trong run dir (xem `s7h/raw/…/observe_plugin_readme_version-0.txt`).

## 2. Bảng 2 ca × 6 trạng thái trace + verdict (lượt planner tự chọn)

Nguồn: `s7h-assess.json`, `scm-assess.json` (stdout đầy đủ) và bản sao
`s7h/assess-report.json`, `scm/assess-report.json`; mọi bước còn trong
`s7h/ledger.jsonl` / `scm/ledger.jsonl`.

| ca | 1 candidate | 2 planner_chose | 3 binary_attempt | 4 binary_result | 5 fixture_run | 6 draft_http | `nuclei_called` |
|---|---|---|---|---|---|---|---|
| `s7h` (1.9) | ✅ `nuclei_24917` (`approved-overlay`) | ✅ `chosen=true` | ✅ `attempted=true` | ✅ `match` (`dsl:pass,word:pass`) | — | — | **true** |
| `scm` (1.9.1) | ✅ `nuclei_24917` (`approved-overlay`) | ❌ planner không chọn (round 1, `enough-evidence`) | ❌ | ❌ (không có) | — | — | **false** |

| ca | `tool_sequence` | verdict | `B` | `P_i` | `run_status` | GT |
|---|---|---|---|---|---|---|
| `s7h` | `observe_plugin_readme_version` → `nuclei_24917` | **Applicable** | True | `[True]` (`path_referer_disclosure`) | completed (2 rounds) | Applicable |
| `scm` | `observe_plugin_readme_version` | **Not Applicable** (nhánh a) | False | `[Unknown]` | completed (1 round) | Not Applicable |

- `s7h`: claim nuclei `claim-924fc0ff64f19e3a7629` (assertion
  `p_secret_login_configured`) `accepted`; verifier đối chiếu contract
  `true_when` trên excerpt 302 + `Location` (không có `wp-login.php`, có
  `redirect_to=%2Fwp-admin%2Fsomething&reauth=1`) → `True`.
- `scm`: verdict NA-a **từ `B=False`** do phiên bản 1.9.1 (advisory precedence +
  patch), **không** phải từ kết quả nuclei. `P_i=Unknown` (nuclei chỉ là
  precondition của `path_referer_disclosure`, và nó không chạy).
- Kỳ vọng "scm no-match → claim nuclei `Unknown`" **chưa được kiểm trong lượt
  này**, vì planner dừng ở round 1 sau khi `B=False`. Muốn kiểm `no-match` phải
  dùng lượt lịch cố định (§3).

## 3. Lượt lịch cố định — CHỈ chứng minh dispatch + binary, tách khỏi verdict

Vì `scm` không được planner chọn (giống pattern D-080), chạy **riêng** template
24917 qua chính `runtime.nuclei_runner.SubprocessNucleiRunner` đã pin
(`fixed-schedule/run_fixed_24917.py` chỉ khởi tạo runner, không sửa code):

| ca | returncode | `matcher_status` | `matcher_branch` | response | Location | `evidence_inconsistent` |
|---|---:|---|---|---|---|---|
| `case-s7h.lab.test` | 0 | **true** (`nuclei.jsonl` 1 record) | `dsl:pass,word:pass` | 302 | `…/?[REDACTED]&redirect_to=%2Fwp-admin%2Fsomething&reauth=1` | false |
| `case-scm.lab.test` | 0 | **false** (`nuclei.jsonl` 0 byte) | `dsl:pass,word:fail` | 302 | `…/?404` | false |

`argv` (cả hai): `-u http://case-<token>.lab.test:18080/ -t …/templates/CVE-2021-24917.yaml
-jsonl -nc -duc -ni -nh -o …/nuclei.jsonl -timeout 10 -retries 1 -rl 5 -stats=false -sresp -srd …`.
Không có `-follow-redirects`, không `-id` làm selector, `binary_sha256` và
`template_sha256` đúng pin.

**Tách bạch:** bảng §2 là verdict của lượt `assess` thật (planner tự chọn). §3 chỉ
là bằng chứng binary + matcher, **không** dùng để sinh/sửa verdict nào.

## 4. Lệch so với lệnh trong đề bài (ghi rõ)

1. **Thêm `--case-id`.** Public input là URL+CVE, nhưng metadata view nội bộ được
   chọn theo `--case-id`; không có nó `_assess_case_id` lấy case đầu theo alphabet
   (`…__fixed`) và sẽ gán sai metadata cho `s7h`. D-080 cũng dùng `--case-id`.
   View này label-free (`CASE_VIEW_KEYS`), và `api-attempts.jsonl` không chứa
   `__vuln`/`__fixed` (đã grep: 0 hit).
2. **Code trên walkzz được sync từ workspace** ở đúng các hash đã freeze
   (walkzz trước đó thiếu `runtime/nuclei_catalog.py`, `runtime/template_draft.py`,
   `config/nuclei-template-catalog.json`, `config/template-drafts/`). Sau sync,
   `sha256sum` hai phía trùng nhau cho mọi file freeze.
3. **Lỗi harness lần đầu (không phải kết quả):** lần chạy lịch cố định đầu tiên
   truyền `case-s7h` thay vì `case-s7h.lab.test`; nuclei xiên tên host
   (`case-s7h:18080`), chỉ dump request, không có response → runner raise
   `NucleiRunnerError: … not parsable` (đúng semantics: thiếu capture ≠ no-match).
   Hai attempt dir lỗi đã bị xoá trước khi chạy lại; chỉ bản đúng còn trong evidence.

## 5. Giới hạn

- Pilot 2 ca, **không** phải đo recall/lợi ích tool. Không có so sánh với D-080.
- Catalog **chưa frozen** (`frozen=false`) — hash chỉ được ghi để neo.
- Tunnel/hosts trên walkzz là tạm thời: `/etc/hosts` block, SSH tunnel 18080 và
  askpass helper đã được gỡ sau lượt chạy (đã kiểm `tunnel-closed`,
  `hosts-clean`, `askpass-removed`).
- Không commit, không sửa file frozen.

## 6. Lệnh tái lập (đúng như đã chạy)

```bash
# scanner: walkzz@192.168.153.136, repo /home/walkzz/armu/experiments/fusion-v2
# (sync từ workspace ở đúng hash freeze; .env giữ nguyên)
setsid -f /home/walkzz/n63-runner/start-tunnel.sh           # 127.0.0.1:18080 -> labtest 127.0.0.1:80
curl -s -o /dev/null -w '%{http_code}\n' http://case-s7h.lab.test:18080/   # 200

cd /home/walkzz/n63-runner
FV2_CASE_HOST=case-s7h.lab.test python3 runner-shim.py assess \
  --url http://case-s7h.lab.test:18080 --cve CVE-2021-24917 \
  --case-id CVE-2021-24917__vuln \
  --provider deepseek --transport http --tools on --allow-native-tools \
  --nuclei-binary /home/walkzz/nuclei-pinned/nuclei \
  --wpscan-binary /usr/local/bin/wpscan \
  --run-id d075-s7h-2026-11-10 --out /home/walkzz/d075-out/s7h

# ca scm: cùng lệnh, --url/--case-id/--run-id/--out đổi sang scm + __fixed

# lượt lịch cố định (riêng, không sinh verdict)
python3 /home/walkzz/d075-out/fixed-schedule/run_fixed_24917.py \
  case-s7h.lab.test /home/walkzz/d075-out/fixed-schedule/case-s7h fixed-24917-case-s7h
python3 /home/walkzz/d075-out/fixed-schedule/run_fixed_24917.py \
  case-scm.lab.test /home/walkzz/d075-out/fixed-schedule/case-scm fixed-24917-case-scm
```

`runner-shim.py` (D-080) chỉ thêm đúng một hostname ingress vào `LOOPBACK_HOSTS`
trong bộ nhớ + đặt `FUSION_V2_INGRESS_ORIGINS`; không sửa file, không mở host khác.

## 7. Cây artifact

```
s7h-assess.json / scm-assess.json     stdout đầy đủ của cli.py assess (2 lượt)
s7h/ scm/                             out dir: assess-report.json, ledger.jsonl, decisions.json,
                                      provenance.json, raw-manifest.json, api-attempts.jsonl,
                                      raw/ (readme capture), tools/ (chỉ s7h: nuclei rr+jsonl)
fixed-schedule/                       run_fixed_24917.py + 2 run (json, err, rr/http, nuclei.jsonl)
SHA256SUMS                            sha256 của mọi file trong cây này
```
