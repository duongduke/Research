# Fusion v2 — Cấu hình local + lệnh smoke (PowerShell)

> KHÔNG đưa khóa vào chat/repo. File `experiments/fusion-v2/.env` đã được tạo sẵn (trống) và đã gitignored — bạn chỉ cần **paste khóa vào**.
> Các khóa này **chỉ dành cho agent thuộc phương pháp** (runtime v2), KHÔNG dùng cho agent nghiên cứu/OpenCode/Codex.

## 0. File `.env` đã tạo sẵn (trống, gitignored)

`experiments/fusion-v2/.env` chứa đủ tên biến, giá trị để trống. Bạn mở file, paste 5 khóa + 5 model id vào sau dấu `=`. Ví dụ nội dung sau khi điền:

```
FUSION_V2_DEEPSEEK_COORDINATOR_API_KEY=sk-xxxx
FUSION_V2_DEEPSEEK_RECON_API_KEY=sk-xxxx
FUSION_V2_DEEPSEEK_NUCLEI_API_KEY=sk-xxxx
FUSION_V2_DEEPSEEK_SPECIALIST_API_KEY=sk-xxxx
FUSION_V2_DEEPSEEK_VERIFIER_API_KEY=sk-xxxx

FUSION_V2_COORDINATOR_MODEL=deepseek-flash
FUSION_V2_RECON_MODEL=deepseek-flash
FUSION_V2_NUCLEI_MODEL=deepseek-flash
FUSION_V2_SPECIALIST_MODEL=deepseek-flash
FUSION_V2_VERIFIER_MODEL=deepseek-flash
```

- **5 khóa riêng** (mỗi role một khóa, không dùng chung). **5 model ref** (mỗi role một biến, nhưng có thể trỏ cùng một model id).
- Model id chính thức: **`deepseek-flash`** = DeepSeek V4.1 Flash; `deepseek-v4-pro` = V4 Pro. Tên cũ (`deepseek-v4-flash`, `deepseek-v4-flash-vision-exp`) đã nghỉ hưu, chỉ route tạm — đừng dùng. Kiểm theo docs (`https://api-docs.deepseek.com`, Models & Pricing).

## 1. Kiểm cấu hình (không gọi mạng, chỉ báo có/thiếu — không in khóa)

Chạy từ thư mục `experiments/fusion-v2`:

```powershell
python cli.py validate-config
```

Kết quả chỉ báo **present/absent** cho từng role (key + model), không bao giờ in giá trị khóa. Thiếu skill/key/model sẽ báo lỗi rõ.

## 2. Smoke thật — bắt đầu MỘT ca trước

```powershell
python cli.py smoke --provider deepseek --cases CVE-2024-10924__9_1_1_1_2fa_on
```

Kiểm `runs/<run_id>/smoke-report.json`: trace đủ 4 bước `coordinator(plan) → worker(claim) → verifier → conclusion`, `provider: deepseek`, model từng role, endpoint, lỗi (nếu có).

## 3. Rồi mở rộng 10 ca

```powershell
python cli.py smoke --provider deepseek
```

## 4. Quy ước

- `--provider deepseek` mà thiếu key/model hoặc lệnh gọi lỗi → **báo lỗi rc≠0**, không âm thầm chạy mock.
- `--provider mock` là hồi quy (không cần key, không mạng).
- Smoke chỉ chạy trên **artifact offline** (`observations.json` đã đóng băng), không truy cập target/scanner.
- `smoke-report.json` ghi `"not_a_benchmark": true` — smoke test tích hợp, không phải đánh giá hiệu quả.
