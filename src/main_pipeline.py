import argparse
import os
import sqlite3
import time

from ct_detector import CTDetector
from ct_log_reader import BASE_DIR, CHECKPOINT_PATH, CTLogReader, load_active_logs

DB_PATH = os.path.join(BASE_DIR, "data", "ct_monitoring.db")


class CTPipelineManager:
    def __init__(self, use_db=True, db_path=DB_PATH, detector=None):
        self.detector = detector or CTDetector()
        self.use_db = use_db
        self.conn = None
        if use_db:
            self.conn = sqlite3.connect(db_path)
            self._init_db()

    def _init_db(self):
        """Tự động tạo bảng cert_logs và alerts; cùng issuer + serial chỉ lưu một lần"""
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS cert_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                issuer TEXT,
                serial TEXT,
                san TEXT,
                validity_days INTEGER,
                is_target_related INTEGER,
                alerts_count INTEGER,
                entry_type TEXT,
                log_name TEXT,
                ct_timestamp_ms INTEGER,
                processed_at TEXT,
                UNIQUE (issuer, serial)
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cert_id INTEGER NOT NULL REFERENCES cert_logs(id),
                rule TEXT,
                severity TEXT,
                message TEXT,
                created_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_cert ON alerts(cert_id);
        """)
        self.conn.commit()

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def process_and_store(self, cert_data):
        """Phân tích chứng thư -> lưu vào SQLite; chứng thư đã lưu thì trả cert_id = None"""
        analysis = self.detector.analyze_certificate(cert_data)
        analysis["cert_id"] = self.store(cert_data, analysis)
        return analysis

    def store(self, cert_data, analysis):
        processed_time = analysis["processed_at"]
        with self.conn:
            cursor = self.conn.execute("""
                INSERT OR IGNORE INTO cert_logs (issuer, serial, san, validity_days, is_target_related,
                    alerts_count, entry_type, log_name, ct_timestamp_ms, processed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                cert_data.get("issuer", ""),
                cert_data.get("serial"),
                ", ".join(cert_data.get("san", [])),
                cert_data.get("validity_days", 0),
                1 if analysis["is_target_related"] else 0,
                analysis["alerts_count"],
                cert_data.get("entry_type"),
                cert_data.get("log"),
                cert_data.get("ct_timestamp_ms"),
                processed_time,
            ))
            if cursor.rowcount == 0:
                return None
            cert_id = cursor.lastrowid
            self.conn.executemany(
                "INSERT INTO alerts (cert_id, rule, severity, message, created_at) VALUES (?, ?, ?, ?, ?)",
                [(cert_id, a["rule"], a["severity"], a["message"], processed_time) for a in analysis["alerts"]],
            )
        return cert_id

    def run_live(self, duration=None, start_back=1000, checkpoint_path=CHECKPOINT_PATH):
        """Theo dõi CT Log thật; chỉ lưu các chứng thư liên quan đến domain mục tiêu"""
        logs = load_active_logs()
        if not logs:
            raise RuntimeError("Không có CT Log khả dụng; hãy chạy lại ingest_dataset.py")

        print(f"[+] Domain mục tiêu: {self.detector.target_domain}")
        print(f"[+] Đang theo dõi {len(logs)} CT Log (Ctrl+C để dừng)...")

        reader = CTLogReader(logs, checkpoint_path=checkpoint_path, start_back=start_back)
        alerts_total = stored = store_errors = 0
        started = time.monotonic()

        try:
            for cert in reader.iter_certificates(duration):
                analysis = self.detector.analyze_certificate(cert)
                if not analysis["is_target_related"]:
                    continue

                alerts_total += analysis["alerts_count"]
                for alert in analysis["alerts"]:
                    print(f"[{alert['severity']}] {alert['message']} | {cert['log']}")

                if self.use_db:
                    try:
                        if self.store(cert, analysis) is not None:
                            stored += 1
                    except sqlite3.Error as e:
                        store_errors += 1
                        print(f"[!] Lỗi lưu CSDL: {e}")
        except KeyboardInterrupt:
            print("\n[+] Đang dừng...")

        elapsed = time.monotonic() - started
        stats = reader.stats
        latency = reader.median_latency_seconds()
        print("\n=== THỐNG KÊ PHIÊN THEO DÕI ===")
        print(f"• Thời gian chạy: {elapsed:.1f} giây")
        print(f"• Entry đã đọc: {stats['entries']} ({stats['entries'] / elapsed:.1f} entry/giây)")
        print(f"• Chứng thư duy nhất: {stats['certificates']} | Trùng: {stats['duplicates']} | Lỗi parse: {stats['parse_errors']}")
        print(f"• Lỗi HTTP: {stats['http_errors']} | Bị giới hạn (429): {stats['rate_limited']}")
        print(f"• Cảnh báo: {alerts_total} | Đã lưu CSDL: {stored} | Lỗi lưu: {store_errors}")
        if latency is not None:
            print(f"• Độ trễ trung vị (từ timestamp của log đến lúc xử lý): {latency:.1f} giây")

    def run_interactive_test(self):
        """Chương trình kiểm thử trực tiếp kịch bản từ bàn phím"""
        print("==================================================")
        print("   DEMO KIỂM THỬ GIÁM SÁT CERTIFICATE TRANSPARENCY")
        print("==================================================")
        print(f"[+] Domain mục tiêu: {self.detector.target_domain}")
        print(f"[+] Whitelist CA: {', '.join(self.detector.config['approved_issuers'])}\n")

        while True:
            print("--------------------------------------------------")
            domain_input = input("1. Nhập Tên miền test (vd: v1nhcompany.com.vn) [hoặc 'exit' để thoát]: ").strip()
            if domain_input.lower() == 'exit':
                print("\n[+] Kết thúc chương trình Demo.")
                break

            issuer_input = input("2. Nhập CA cấp phát [Mặc định: Let's Encrypt]: ").strip()
            if not issuer_input:
                issuer_input = "Let's Encrypt"

            try:
                days_input = int(input("3. Nhập số ngày hiệu lực [Mặc định: 90]: ").strip())
            except ValueError:
                days_input = 90

            test_cert = {
                "issuer": issuer_input,
                "san": [domain_input],
                "validity_days": days_input
            }

            print("\n[...] Đang phân tích và kiểm tra quy tắc bảo mật...")
            result = self.process_and_store(test_cert)

            print("\n=== KẾT QUẢ PHÂN TÍCH ===")
            print(f"• Trạng thái CSDL SQLite: ĐÃ LƯU (Record ID: {result['cert_id']})")

            if result['alerts_count'] == 0:
                print("🟢 [AN TOÀN] Chứng thư hợp lệ, không phát hiện vi phạm.")
            else:
                print(f"🔴 CẢNH BÁO: Phát hiện {result['alerts_count']} vi phạm!")
                for alert in result['alerts']:
                    print(f"   ---> [{alert['severity']}] {alert['message']}")
            print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Giám sát Certificate Transparency Log")
    parser.add_argument("--live", action="store_true", help="Theo dõi CT Log thật thay vì demo nhập tay")
    parser.add_argument("--duration", type=float, help="Số giây chạy (mặc định: chạy đến khi Ctrl+C)")
    parser.add_argument("--start-back", type=int, default=1000, help="Số entry đọc lùi ở lần đầu theo dõi mỗi log")
    parser.add_argument("--no-db", action="store_true", help="Chỉ in cảnh báo, không ghi CSDL")
    parser.add_argument("--db", default=DB_PATH, help="Đường dẫn file SQLite")
    parser.add_argument("--checkpoint", default=CHECKPOINT_PATH, help="File lưu vị trí đã đọc")
    args = parser.parse_args()

    pipeline = CTPipelineManager(use_db=not args.no_db, db_path=args.db)
    try:
        if args.live:
            pipeline.run_live(args.duration, args.start_back, args.checkpoint)
        else:
            pipeline.run_interactive_test()
    finally:
        pipeline.close()
