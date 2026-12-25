# DT029 • Theo dõi Certificate Transparency để phát hiện cấp nhầm chứng thư

Đồ án cuối kỳ môn **An toàn và bảo mật hệ thống thông tin**  
Trần Hồ Quang Vinh · Khoa Công nghệ thông tin · Trường Đại học Tài nguyên và Môi trường TP.HCM

Chương trình đọc nhật ký Certificate Transparency (CT) qua API RFC 6962, lọc chứng thư liên quan đến tên miền của một tổ chức giả lập và lưu cảnh báo vào SQLite. Người dùng có thể nhập dữ liệu mẫu để kiểm tra từng luật hoặc theo dõi các bản ghi mới trên CT Log.

| Luật | Điều kiện cảnh báo |
|---|---|
| 1. Nhà cấp chứng thư (CA) | CA cấp chứng thư cho tên miền của tổ chức nhưng nằm ngoài danh sách cho phép. |
| 2. Tên miền trong SAN | Tên miền sai định dạng hoặc tên miền con chưa được đăng ký khi bật kiểm tra danh sách. |
| 3. Thời hạn | Thời hạn chứng thư vượt giới hạn áp dụng theo ngày cấp hoặc dữ liệu thời hạn không hợp lệ. |
| 4. Tên miền nhái | Một tên miền bên ngoài có dấu hiệu mô phỏng tên miền hoặc thương hiệu của tổ chức. |

Ba luật đầu giúp phát hiện trường hợp cần xác minh với quản trị viên. Luật 4 mở rộng phạm vi sang nhận diện tên miền nhái. Một cảnh báo riêng lẻ chưa đủ để kết luận CA đã cấp sai chứng thư.

## Cài đặt trên Windows

Cần Git và Python 3.13. Chạy các lệnh sau trong PowerShell. Nếu đã tải mã nguồn, mở PowerShell tại thư mục gốc của dự án và bỏ qua hai dòng đầu.

```powershell
git clone https://github.com/qv1nh201/dt029_ct_monitor.git
cd dt029_ct_monitor
py -3.13 -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements-lock.txt
```

## Kiểm thử và chạy demo ngoại tuyến

Bộ kiểm thử sử dụng tên miền giả lập `vinhcompany.com.vn` trong [cấu hình mặc định](config/target_config.json). Nếu đã tùy chỉnh tên miền, hãy đối chiếu với [cấu hình thí nghiệm ngày 05/12/2026](runs/20261205_112848_experiments/target_config.json) trước khi chạy kiểm thử.

Chạy lần lượt hai lệnh sau để kiểm thử và mở chế độ nhập tay.

```powershell
.\venv\Scripts\python.exe -m pytest tests -q
.\venv\Scripts\python.exe src/main_pipeline.py
```

Với cấu hình thí nghiệm, kết quả kiểm thử dự kiến là `74 passed`. Trong demo, nhập lần lượt tên miền, CA và số ngày hiệu lực. Nhấn Enter để dùng CA mặc định Let's Encrypt và thời hạn 90 ngày.

| Tên miền | CA | Số ngày | Kết quả dự kiến |
|---|---|---:|---|
| `vinhcompany.com.vn` | Let's Encrypt | 90 | Không cảnh báo |
| `vinhcompany.com.vn` | Example CA | 90 | HIGH – CA ngoài danh sách |
| `vinhcompany-login.com` | Let's Encrypt | 90 | CRITICAL – tên miền nhái |

Nhập `exit` tại ô tên miền để thoát. Mặc định chương trình lưu dữ liệu tại `data/ct_monitoring.db` với hai bảng `cert_logs` và `alerts`.

## Tái lập kết quả trong báo cáo

Sau khi cài đặt, có thể chạy các lệnh dưới đây mà không cần kết nối CT Log. Dự án sử dụng 20.000 chứng thư cho giai đoạn phát triển và ba tập kiểm thử, mỗi tập 15.000 chứng thư. Ba lần chạy dùng các seed 29, 101 và 2026.

```powershell
.\venv\Scripts\python.exe src/eda.py
.\venv\Scripts\python.exe src/run_experiments.py
.\venv\Scripts\python.exe scripts/paired_bootstrap.py
.\venv\Scripts\python.exe src/reproduce_paper.py
.\venv\Scripts\python.exe scripts/make_figures.py
```

Các lệnh trên cập nhật tệp kết quả trong `data/`. Mỗi lần chạy thí nghiệm tạo một thư mục mới trong `runs/` với cấu hình, môi trường, nhật ký và kết quả. Script vẽ hình xuất 12 tệp PNG vào `docs/figures/`. Một số biểu đồ sử dụng [kết quả chi tiết ngày 05/12/2026](runs/20261205_112848_experiments/raw_results.csv).

### Kết quả phát hiện tên miền nhái

| Phương pháp | Precision | Recall |
|---|---:|---:|
| B1 – So sánh độ tương đồng toàn bộ tên miền | 93,8% | 85,5% |
| B2 – Tìm từ khóa thương hiệu | 100% | 27,8% |
| B3 – Khoảng cách chỉnh sửa | 99,1% | 73,6% |
| Bản cải tiến, tính mọi mức cảnh báo | 99,4% | 100% |

Các chỉ số trên chỉ áp dụng cho **luật 4** trên tập đánh giá gồm 934 mẫu dương tính sinh tự động và 118.919 mẫu âm tính. Bản cải tiến phát hiện đủ 934 mẫu dương tính và đưa ra 6 cảnh báo giả. Dữ liệu này chưa cho phép suy rộng sang mọi trường hợp phishing hoặc cấp nhầm chứng thư ngoài thực tế.

Đối chiếu [kết quả thí nghiệm](data/experiment_results.json), [khoảng tin cậy bootstrap](data/bootstrap_results.json) và [thống kê dữ liệu](data/eda_results.json).

### Đối chiếu với bài báo nền

Grindal, Mueller và Srivastava (2025), [Non-governmental governance of trust on the internet: WebPKI as public good](https://doi.org/10.1093/cybsec/tyaf018).

Đồ án tính lại tỷ trọng chứng thư theo CA trên ba tập CT. Let's Encrypt chiếm trung bình 19,3% trong các tập này. Hình 2 của bài báo ghi 62% trên mẫu website. Hai nghiên cứu sử dụng đơn vị quan sát và thời điểm thu thập khác nhau nên chỉ đối chiếu xu hướng tập trung theo CA. Xem [kết quả theo từng tập](data/paper_reproduction.json).

## Theo dõi CT Log trực tiếp

Bước này cần Internet. Để giữ nguyên dữ liệu thí nghiệm gốc, nên chạy trong một bản sao riêng. Lệnh đầu tải [danh sách CT Log của Google](https://www.gstatic.com/ct/log_list/v3/log_list.json) và ghi đè `data/log_list.json` cùng `data/manifest.json`.

```powershell
.\venv\Scripts\python.exe src/ingest_dataset.py
.\venv\Scripts\python.exe src/main_pipeline.py --live --duration 60
```

Chương trình lưu vị trí đã đọc tại `data/ct_checkpoint.json`. Phiên chạy 60 giây có thể không xuất hiện cảnh báo cho tổ chức giả lập. Dùng chế độ nhập tay để kiểm tra từng tình huống cụ thể.

Để đo tốc độ xử lý, độ trễ và tài nguyên, chạy `.\venv\Scripts\python.exe src/benchmark.py`. [Kết quả đo đã lưu](data/benchmark_results.json) phụ thuộc vào máy, đường truyền và thời điểm công bố bản ghi của từng log.

## Cấu hình và phạm vi sử dụng

- [Cấu hình giám sát](config/target_config.json) dùng `target_domain` cho tên miền chính, `approved_issuers` cho danh sách CA và `allowed_domains` cho các tên miền khác được phép.
- `known_subdomains` để trống sẽ bỏ qua kiểm tra danh sách tên miền con. Phần `monitoring_rules` điều khiển từng luật, ngưỡng tương đồng và giới hạn thời hạn theo ngày cấp.
- [Thông tin nguồn dữ liệu](data/manifest.json) ghi phiên bản danh sách log, ngày tải, checksum và thống kê chất lượng. Bản dùng trong báo cáo là 96.4.
- Chương trình chỉ đọc log theo RFC 6962, chưa hỗ trợ tiled log. Chương trình không truy cập các website xuất hiện trong SAN. Chỉ sử dụng dữ liệu công khai và môi trường được phép.
