# DT029: Theo Dõi Certificate Transparency Để Phát Hiện Cấp Nhầm Chứng Thư

Pipeline đọc CT Log thật (RFC 6962), lọc theo tên miền tổ chức giả lập và phát hiện bất thường: CA ngoài whitelist, SAN sai chính sách, thời hạn quá quy định, tên miền nhái. Hệ thống chỉ phát hiện và cảnh báo, không chặn chứng thư.

Báo cáo đầy đủ: `docs/bao_cao.md`. Tóm tắt đề tài: `tomtat.md`.

## Cài đặt (Windows, đã kiểm tra với Python 3.13.7)
```bash
python -m venv venv
```
```bash
venv\Scripts\activate
```
```bash
pip install -r requirements-lock.txt
```

Việc cài đặt từ `requirements-lock.txt` vào một môi trường ảo mới đã được kiểm tra ngày 16/11/2026 (73 test đạt).

## Chạy trong container (chưa build thử)
`Dockerfile` đi kèm dùng image `python:3.13-slim`. Image chưa được build và chạy thử, nên coi đây là điểm khởi đầu.
```bash
docker build -t dt029-ct-monitor .
```
```bash
docker run --rm dt029-ct-monitor
```
```bash
docker run --rm dt029-ct-monitor python src/main_pipeline.py --live --no-db --duration 60
```

## Chạy từ đầu
Cần mạng cho các bước 1, 4, 5, 6 (khi thu dữ liệu mới), 9 và 10.

| Bước | Lệnh | Đầu ra |
|---|---|---|
| 1. Tải danh sách log | `python src/ingest_dataset.py` | `data/log_list.json`, `data/manifest.json` |
| 2. Kiểm thử | `python -m pytest tests` | 74 test |
| 3. Demo nhập tay | `python src/main_pipeline.py` | `data/ct_monitoring.db` |
| 4. Theo dõi thật | `python src/main_pipeline.py --live --duration 60` | Cảnh báo, SQLite, `data/ct_checkpoint.json` |
| 5. Thu dữ liệu phát triển | `python src/evaluate_precision.py --collect 20000` | `data/eval_corpus.jsonl` |
| 6. Thí nghiệm | `python src/run_experiments.py` | `data/experiment_results.json`, `runs/` |
| 7. Khám phá dữ liệu | `python src/eda.py` | `data/eda_results.json` |
| 8. Tái lập metric của paper | `python src/reproduce_paper.py` | `data/paper_reproduction.json` |
| 9. Đo hiệu năng | `python src/benchmark.py` | `data/benchmark_results.json`, `runs/` |
| 9b. Bootstrap ghép cặp (sau bước 6) | `python scripts/paired_bootstrap.py` | `data/bootstrap_results.json` |
| 10. Vẽ hình cho báo cáo | `python scripts/make_figures.py` | `docs/figures/*.png` |
| 11. Xuất báo cáo sang Word | `npm install docx@9`, rồi `node scripts/md2docx.js docs/bao_cao.md docs/bao_cao.docx`; mở bằng Word, bấm Ctrl+A rồi F9 để cập nhật mục lục, mục lục bảng, mục lục hình và số Hình/Bảng | `docs/bao_cao.docx` |
| 10. Kiểm tra chính sách thời hạn | `python scripts/check_validity_policy.py` | `data/validity_policy_check.json` |
| 11. Đóng gói bài nộp | `python scripts/make_submission.py` | File zip trong `dist/` |

Lưu ý về tái lập:

- Bước 6 không kèm tham số sẽ dùng lại ba corpus test đi kèm và cho đúng các con số trong báo cáo. Thêm `--collect 15000` sẽ thu corpus mới và cho con số khác, vì dữ liệu CT thay đổi liên tục.
- Bước 1 tải phiên bản mới của danh sách log và ghi đè phiên bản 96.4 đã dùng trong báo cáo. Bước 5 cũng ghi đè corpus phát triển.

## Cấu hình (`config/target_config.json`)
- `target_domain`, `approved_issuers`: tên miền cần theo dõi và whitelist CA.
- `allowed_domains`: registrable domain hợp lệ, không cảnh báo tên miền nhái.
- `known_subdomains`: nếu có giá trị, subdomain ngoài danh sách sẽ bị cảnh báo.
- `monitoring_rules`: bật/tắt rule, ngưỡng tương đồng.
- `validity_schedule`, `legacy_max_validity_days`: giới hạn thời hạn theo ngày cấp, theo mục 6.3.2 của Baseline Requirements. `max_validity_days` được dùng khi không biết ngày cấp.

## Cấu trúc
| Đường dẫn | Vai trò |
|---|---|
| `src/ct_log_reader.py` | Đọc và parse CT Log |
| `src/ct_detector.py` | Bộ phát hiện cải tiến |
| `src/baseline_detector.py` | Ba baseline để so sánh: B1 (Levenshtein toàn chuỗi), B2 (từ khóa), B3 (khoảng cách chỉnh sửa) |
| `src/main_pipeline.py` | Theo dõi, cảnh báo, lưu SQLite |
| `src/run_experiments.py`, `benchmark.py`, `evaluate_precision.py`, `eda.py`, `reproduce_paper.py` | Thí nghiệm và đánh giá |
| `scripts/` | Khóa phiên bản, kiểm tra chính sách thời hạn, đóng gói |
| `tests/` | Unit, integration, negative tests |
| `docs/bao_cao.md` | Nháp báo cáo |
| `docs/slide_va_demo.md` | Dàn ý slide và kịch bản demo |
| `docs/dataset_card.md` | Thẻ mô tả bộ dữ liệu CTMon-VN-2026 |
| `docs/figures/` | Hình trong báo cáo (sinh bằng `scripts/make_figures.py`) |
| `docs/threat_model.md`, `phieu_tai_lap.md`, `paper_mapping.md` | Threat model, phiếu tái lập, ánh xạ với paper |
| `runs/` | Cấu hình, môi trường, log và raw results từng lần chạy |

## Dữ liệu và điều khoản
Danh sách log lấy từ Google (`data/manifest.json` ghi nguồn, phiên bản, checksum, schema, chất lượng và tóm tắt chính sách sử dụng). Trang chính sách của Chrome không nêu giấy phép cho danh sách; dự án dùng nó với vai trò CT monitor, chỉ đọc. Các corpus hợp thành bộ dữ liệu CTMon-VN-2026, mô tả trong `docs/dataset_card.md`. Các corpus chỉ chứa dữ liệu CT công khai (issuer, SAN, thời hạn) và chỉ nên dùng trong phạm vi môn học.

## An toàn
Chỉ đọc API công khai của CT Log, không quét hay kết nối tới các tên miền trong SAN. Chi tiết trong `docs/threat_model.md`.
