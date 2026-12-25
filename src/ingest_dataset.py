import os
import json
import hashlib
import requests
from collections import Counter
from datetime import datetime

# Đường dẫn URL và thư mục lưu trữ
CT_LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
LOG_LIST_PATH = os.path.join(DATA_DIR, "log_list.json")
MANIFEST_PATH = os.path.join(DATA_DIR, "manifest.json")

# Tóm tắt chính sách sử dụng danh sách log của Chrome, đối chiếu ngày 16/11/2026
TERMS_OF_USE = {
    "policy_url": "https://googlechrome.github.io/CertificateTransparency/log_lists.html",
    "license": "Trang chính sách không nêu giấy phép cho các file danh sách log",
    "summary": "Danh sách dành cho bên nộp chứng thư và CT monitor/auditor; không được dùng để thực thi CT trong TLS client khác Chrome nếu chưa được nhóm CT của Chrome cho phép bằng văn bản; không có SLA nên cần lưu bản cache; thay đổi được thông báo qua danh sách thư ct-policy",
    "project_use": "Dùng với vai trò CT monitor cho mục đích học tập, chỉ đọc",
    "checked_on": "2026-11-16"
}


def prepare_dataset():
    os.makedirs(DATA_DIR, exist_ok=True)
    print(f"[+] Đang tải dataset Google CT Log List từ {CT_LOG_LIST_URL}...")
    
    response = requests.get(CT_LOG_LIST_URL, timeout=15)
    response.raise_for_status()
    data_bytes = response.content

    # 1. Lưu file log_list.json
    with open(LOG_LIST_PATH, "wb") as f:
        f.write(data_bytes)
    print(f"[✓] Đã lưu file dataset thành công tại: {LOG_LIST_PATH}")

    # 2. Tính toán mã băm SHA-256 và MD5
    sha256_hash = hashlib.sha256(data_bytes).hexdigest()
    md5_hash = hashlib.md5(data_bytes).hexdigest()
    
    data_json = json.loads(data_bytes.decode('utf-8'))
    operators_count = len(data_json.get('operators', []))
    total_logs = sum(len(op.get('logs', [])) for op in data_json.get('operators', []))

    # Thống kê chất lượng dữ liệu và schema của danh sách log
    all_logs = [log for op in data_json.get('operators', []) for log in op.get('logs', [])]
    log_ids = [log.get('log_id') for log in all_logs]
    required_fields = ("description", "log_id", "key", "url", "mmd", "state")
    quality = {
        "states": dict(Counter(next(iter(log.get('state') or {"missing": 0})) for log in all_logs)),
        "tiled_logs_not_counted": sum(len(op.get('tiled_logs', [])) for op in data_json.get('operators', [])),
        "duplicate_log_ids": len(log_ids) - len(set(log_ids)),
        "logs_missing_required_fields": sum(1 for log in all_logs if any(field not in log for field in required_fields)),
        "logs_without_temporal_interval": sum(1 for log in all_logs if 'temporal_interval' not in log),
    }
    schema = {
        "top_level_fields": sorted(data_json.keys()),
        "operator_fields": sorted({key for op in data_json.get('operators', []) for key in op}),
        "log_fields": sorted({key for log in all_logs for key in log}),
    }

    # 3. Tạo Manifest ghi nhận thông tin theo yêu cầu bài tập lớn
    manifest_data = {
        "download_timestamp": datetime.now().isoformat(),
        "dataset_url": CT_LOG_LIST_URL,
        "file_size_bytes": len(data_bytes),
        "sha256_checksum": sha256_hash,
        "md5_checksum": md5_hash,
        "dataset_statistics": {
            "version": data_json.get('version'),
            "operators_count": operators_count,
            "log_list_timestamp": data_json.get('log_list_timestamp'),
            "total_ct_logs": total_logs
        },
        "data_quality": quality,
        "schema": schema,
        "terms_of_use": TERMS_OF_USE
    }

    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=4, ensure_ascii=False)
        
    print(f"[✓] Đã tạo file manifest.json tại: {MANIFEST_PATH}")
    print(f"    - SHA-256: {sha256_hash}")
    print(f"    - Tổng số nhà vận hành (Operators): {operators_count}")
    print(f"    - Tổng số CT Logs theo dõi: {total_logs}")

if __name__ == "__main__":
    prepare_dataset()