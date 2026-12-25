"""Đọc Certificate Transparency Log thật (RFC 6962) và trả về dữ liệu chứng thư cho detector."""
import base64
import json
import math
import os
import queue
import statistics
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone

import requests
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_LIST_PATH = os.path.join(BASE_DIR, "data", "log_list.json")
CHECKPOINT_PATH = os.path.join(BASE_DIR, "data", "ct_checkpoint.json")

BATCH_SIZE = 256            # Server có thể trả ít hơn, nên luôn đọc lặp theo số entry thực nhận
POLL_SECONDS = 10           # Thời gian chờ khi đã đọc tới cuối log
MAX_BACKOFF_SECONDS = 120
CHECKPOINT_EVERY_SECONDS = 30
DEDUP_CAPACITY = 200_000    # Số chứng thư gần nhất được nhớ để khử trùng


def load_active_logs(path=LOG_LIST_PATH, now=None):
    """Lấy các log RFC 6962 ở trạng thái usable và đang nhận chứng thư tại thời điểm hiện tại"""
    now = now or datetime.now(timezone.utc)
    with open(path, "r", encoding="utf-8") as f:
        log_list = json.load(f)

    def parse_time(value):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))

    active = []
    for operator in log_list.get("operators", []):
        for log in operator.get("logs", []):
            if "usable" not in log.get("state", {}):
                continue
            interval = log.get("temporal_interval")
            if interval and not (parse_time(interval["start_inclusive"]) <= now < parse_time(interval["end_exclusive"])):
                continue
            active.append({"description": log["description"], "url": log["url"]})
    return active


def parse_entry(entry):
    """Giải mã một entry của get-entries thành dữ liệu đầu vào của CTDetector"""
    leaf = base64.b64decode(entry["leaf_input"])
    if len(leaf) < 15 or leaf[0] != 0 or leaf[1] != 0:
        raise ValueError("MerkleTreeLeaf không hợp lệ")

    timestamp_ms = int.from_bytes(leaf[2:10], "big")
    entry_type = int.from_bytes(leaf[10:12], "big")

    if entry_type == 0:         # x509_entry: chứng thư nằm trong leaf
        length = int.from_bytes(leaf[12:15], "big")
        der = leaf[15:15 + length]
    elif entry_type == 1:       # precert_entry: precertificate đầy đủ nằm trong extra_data
        extra = base64.b64decode(entry["extra_data"])
        length = int.from_bytes(extra[:3], "big")
        der = extra[3:3 + length]
    else:
        raise ValueError(f"Loại entry không hỗ trợ: {entry_type}")

    cert = x509.load_der_x509_certificate(der)

    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]

    # Thời hạn tính cả hai đầu mút theo Baseline Requirements
    lifetime = cert.not_valid_after_utc - cert.not_valid_before_utc + timedelta(seconds=1)
    issuer = cert.issuer.rfc4514_string()

    return {
        "issuer": issuer,
        "san": san,
        "validity_days": math.ceil(lifetime.total_seconds() / 86400),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "serial": format(cert.serial_number, "x"),
        "entry_type": "precert" if entry_type == 1 else "cert",
        "ct_timestamp_ms": timestamp_ms,
    }


class CTLogReader:
    """Mỗi log có một luồng tải riêng; dữ liệu được gom về một luồng xử lý chung"""

    def __init__(self, logs, checkpoint_path=CHECKPOINT_PATH, start_back=1000):
        self.logs = logs
        self.checkpoint_path = checkpoint_path
        self.start_back = start_back
        self.positions = self._load_checkpoint()
        self.queue = queue.Queue(maxsize=5000)
        self.stop_event = threading.Event()
        self.session_headers = {"User-Agent": "dt029-ct-monitor/1.0"}
        self.stats = {"entries": 0, "certificates": 0, "duplicates": 0,
                      "parse_errors": 0, "http_errors": 0, "rate_limited": 0, "bytes_downloaded": 0}
        self.latencies_ms = deque(maxlen=50_000)
        self.tree_sizes = {}

    def _load_checkpoint(self):
        if os.path.exists(self.checkpoint_path):
            with open(self.checkpoint_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {}

    def _save_checkpoint(self):
        temp_path = self.checkpoint_path + ".tmp"
        with open(temp_path, "w", encoding="utf-8") as f:
            json.dump(self.positions, f, indent=2)
        os.replace(temp_path, self.checkpoint_path)

    def _request_json(self, session, url, params=None):
        """Gọi API, tự chờ và thử lại khi lỗi; trả None nếu chương trình đang dừng"""
        backoff = 2
        while not self.stop_event.is_set():
            wait = backoff
            try:
                response = session.get(url, params=params, timeout=30)
                self.stats["bytes_downloaded"] += len(response.content)
                if response.status_code == 200:
                    return response.json()
                if response.status_code == 429:
                    self.stats["rate_limited"] += 1
                    retry_after = response.headers.get("Retry-After", "")
                    if retry_after.isdigit():
                        wait = int(retry_after)
                else:
                    self.stats["http_errors"] += 1
            except (requests.RequestException, ValueError):
                self.stats["http_errors"] += 1
            self.stop_event.wait(min(wait, MAX_BACKOFF_SECONDS))
            backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)
        return None

    def _worker(self, log):
        url = log["url"]
        session = requests.Session()
        session.headers.update(self.session_headers)
        next_index = self.positions.get(url)

        while not self.stop_event.is_set():
            sth = self._request_json(session, url + "ct/v1/get-sth")
            if sth is None:
                return
            tree_size = sth.get("tree_size", 0)
            self.tree_sizes[url] = tree_size
            if next_index is None:
                next_index = max(tree_size - self.start_back, 0)

            while next_index < tree_size and not self.stop_event.is_set():
                end = min(next_index + BATCH_SIZE, tree_size) - 1
                data = self._request_json(session, url + "ct/v1/get-entries",
                                          {"start": next_index, "end": end})
                entries = (data or {}).get("entries", [])
                if not entries:
                    break
                fetched_at = time.time()
                for entry in entries:
                    if not self._enqueue((log, next_index, entry, fetched_at)):
                        return
                    next_index += 1

            self.stop_event.wait(POLL_SECONDS)

    def _enqueue(self, item):
        while not self.stop_event.is_set():
            try:
                self.queue.put(item, timeout=0.5)
                return True
            except queue.Full:
                continue
        return False

    def iter_certificates(self, duration=None):
        """Sinh ra từng chứng thư mới; cùng issuer + serial (precert/cert, nhiều log) chỉ trả một lần"""
        threads = [threading.Thread(target=self._worker, args=(log,), daemon=True) for log in self.logs]
        for thread in threads:
            thread.start()

        seen = OrderedDict()
        deadline = time.monotonic() + duration if duration else None
        last_save = time.monotonic()

        try:
            while deadline is None or time.monotonic() < deadline:
                try:
                    log, index, entry, fetched_at = self.queue.get(timeout=0.5)
                except queue.Empty:
                    continue

                self.stats["entries"] += 1
                cert = None
                try:
                    cert = parse_entry(entry)
                except Exception:   # Dữ liệu log không đáng tin: một entry lỗi không được làm dừng hệ thống
                    self.stats["parse_errors"] += 1

                if cert is not None:
                    key = (cert["issuer"], cert["serial"])
                    if key in seen:
                        self.stats["duplicates"] += 1
                    else:
                        seen[key] = None
                        if len(seen) > DEDUP_CAPACITY:
                            seen.popitem(last=False)
                        self.stats["certificates"] += 1
                        self.latencies_ms.append(time.time() * 1000 - cert["ct_timestamp_ms"])
                        cert["log"] = log["description"]
                        cert["fetched_at"] = fetched_at
                        yield cert

                # Chỉ ghi nhận vị trí sau khi chứng thư đã được xử lý xong
                self.positions[log["url"]] = index + 1
                if time.monotonic() - last_save >= CHECKPOINT_EVERY_SECONDS:
                    self._save_checkpoint()
                    last_save = time.monotonic()
        finally:
            self.stop_event.set()
            self._save_checkpoint()

    def median_latency_seconds(self):
        return statistics.median(self.latencies_ms) / 1000 if self.latencies_ms else None
