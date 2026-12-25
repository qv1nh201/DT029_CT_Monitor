"""Đo hiệu năng qua nhiều lần chạy: throughput, ghi SQLite, time-to-detect và chi phí tài nguyên."""
import argparse
import json
import os
import queue
import statistics
import tempfile
import threading
import time
from collections import defaultdict
from datetime import datetime

import psutil

from baseline_detector import BaselineDetector
from ct_detector import CTDetector
from ct_log_reader import BASE_DIR, CTLogReader, load_active_logs, parse_entry
from main_pipeline import CTPipelineManager
from run_utils import create_run

RESULT_PATH = os.path.join(BASE_DIR, "data", "benchmark_results.json")
REPEATS = 5


def percentile(values, q):
    ordered = sorted(values)
    return ordered[min(int(len(ordered) * q), len(ordered) - 1)]


def summarize(values):
    return {"samples": len(values),
            "median": round(statistics.median(values), 3),
            "p95": round(percentile(values, 0.95), 3),
            "max": round(max(values), 3)}


def collect_raw_entries(logs, count, checkpoint_path):
    """Tải sẵn entry vào RAM để phần đo throughput không bị tính thời gian mạng"""
    reader = CTLogReader(logs, checkpoint_path=checkpoint_path, start_back=max(count, 2000))
    for log in logs:
        threading.Thread(target=reader._worker, args=(log,), daemon=True).start()

    entries = []
    deadline = time.monotonic() + 300
    while len(entries) < count and time.monotonic() < deadline:
        try:
            entries.append(reader.queue.get(timeout=1)[2])
        except queue.Empty:
            continue
    reader.stop_event.set()
    return entries


def rate_of(count, work):
    """Chạy nhiều lần và lấy trung vị để giảm nhiễu"""
    rates = []
    for _ in range(REPEATS):
        started = time.perf_counter()
        work()
        rates.append(count / (time.perf_counter() - started))
    return round(statistics.median(rates), 1)


def safe_parse(entry):
    try:
        return parse_entry(entry)
    except Exception:
        return None


def measure_throughput(detector, baseline, entries, temp_dir):
    certs = [cert for cert in map(safe_parse, entries) if cert is not None]

    def parse_all():
        for entry in entries:
            safe_parse(entry)

    def detect(engine):
        for cert in certs:
            engine.analyze_certificate(cert)

    def full_pipeline():
        for entry in entries:
            cert = safe_parse(entry)
            if cert is not None:
                detector.analyze_certificate(cert)

    analyses = [(cert, detector.analyze_certificate(cert)) for cert in certs]
    pipeline = CTPipelineManager(db_path=os.path.join(temp_dir, "bench.db"), detector=detector)
    started = time.perf_counter()
    for cert, analysis in analyses:
        pipeline.store(cert, analysis)
    store_rate = len(analyses) / (time.perf_counter() - started)
    pipeline.close()

    return {
        "entries": len(entries),
        "parsed": len(certs),
        "parse_only_per_sec": rate_of(len(entries), parse_all),
        "baseline_detector_per_sec": rate_of(len(certs), lambda: detect(baseline)),
        "improved_detector_per_sec": rate_of(len(certs), lambda: detect(detector)),
        "parse_plus_detector_per_sec": rate_of(len(entries), full_pipeline),
        "sqlite_store_all_per_sec": round(store_rate, 1),
    }


def measure_live(detector, logs, duration, checkpoint_path):
    """Bắt đầu từ đầu log (start_back=0) nên kết quả không lẫn với dữ liệu đọc lùi"""
    process = psutil.Process()
    cpu_before = process.cpu_times()
    reader = CTLogReader(logs, checkpoint_path=checkpoint_path, start_back=0)
    end_to_end, pipeline, per_log = [], [], defaultdict(list)

    for cert in reader.iter_certificates(duration):
        detector.analyze_certificate(cert)
        now = time.time()
        latency = now - cert["ct_timestamp_ms"] / 1000
        end_to_end.append(latency)
        pipeline.append((now - cert["fetched_at"]) * 1000)
        per_log[cert["log"]].append(latency)

    cpu_after = process.cpu_times()
    cpu_seconds = (cpu_after.user - cpu_before.user) + (cpu_after.system - cpu_before.system)
    backlog = {log["description"]: reader.tree_sizes.get(log["url"], 0) - reader.positions.get(log["url"], 0)
               for log in logs if log["url"] in reader.positions}

    return {
        "duration_seconds": duration,
        "entries": reader.stats["entries"],
        "unique_certificates": reader.stats["certificates"],
        "observed_entries_per_sec": round(reader.stats["entries"] / duration, 1),
        "http_errors": reader.stats["http_errors"],
        "rate_limited": reader.stats["rate_limited"],
        "time_to_detect_seconds": summarize(end_to_end) if end_to_end else None,
        "fetch_to_verdict_ms": summarize(pipeline) if pipeline else None,
        "per_log_time_to_detect_seconds": {name: summarize(v) for name, v in sorted(per_log.items())},
        "backlog_entries_at_end": backlog,
        "cpu_percent_of_one_core": round(100 * cpu_seconds / duration, 1),
        "rss_mb": round(process.memory_info().rss / 1024 ** 2, 1),
        "download_mb_per_minute": round(reader.stats["bytes_downloaded"] / 1024 ** 2 / duration * 60, 2),
    }


def aggregate(values):
    return {"mean": round(statistics.mean(values), 2), "sd": round(statistics.stdev(values), 2) if len(values) > 1 else None,
            "min": round(min(values), 2), "max": round(max(values), 2)}


def main():
    parser = argparse.ArgumentParser(description="Benchmark pipeline CT Log")
    parser.add_argument("--runs", type=int, default=3, help="Số lần chạy lặp lại")
    parser.add_argument("--entries", type=int, default=5000, help="Số entry thật dùng đo throughput")
    parser.add_argument("--live-seconds", type=int, default=120, help="Số giây đo time-to-detect mỗi lần")
    parser.add_argument("--output", default=RESULT_PATH)
    args = parser.parse_args()

    run_dir, log = create_run("benchmark", vars(args))
    detector, baseline = CTDetector(), BaselineDetector()
    logs = load_active_logs()
    runs = []

    for index in range(args.runs):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            log.info("Lần %d: tải %d entry từ %d log", index + 1, args.entries, len(logs))
            entries = collect_raw_entries(logs, args.entries, os.path.join(temp_dir, "raw.json"))
            throughput = measure_throughput(detector, baseline, entries, temp_dir)
            log.info("Lần %d: đo time-to-detect %d giây", index + 1, args.live_seconds)
            live = measure_live(detector, logs, args.live_seconds, os.path.join(temp_dir, "live.json"))
            runs.append({"throughput": throughput, "live": live})

    throughput_keys = [k for k in runs[0]["throughput"] if k.endswith("_per_sec")]
    results = {
        "created_at": datetime.now().isoformat(),
        "active_logs": len(logs),
        "runs": runs,
        "aggregate": {
            **{k: aggregate([r["throughput"][k] for r in runs]) for k in throughput_keys},
            "ttd_median_seconds": aggregate([r["live"]["time_to_detect_seconds"]["median"] for r in runs]),
            "ttd_p95_seconds": aggregate([r["live"]["time_to_detect_seconds"]["p95"] for r in runs]),
            "fetch_to_verdict_median_ms": aggregate([r["live"]["fetch_to_verdict_ms"]["median"] for r in runs]),
            "observed_entries_per_sec": aggregate([r["live"]["observed_entries_per_sec"] for r in runs]),
            "cpu_percent_of_one_core": aggregate([r["live"]["cpu_percent_of_one_core"] for r in runs]),
            "rss_mb": aggregate([r["live"]["rss_mb"] for r in runs]),
            "download_mb_per_minute": aggregate([r["live"]["download_mb_per_minute"] for r in runs]),
        },
    }
    for path in (args.output, os.path.join(run_dir, "benchmark_results.json")):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
    log.info("Đã lưu kết quả vào %s", os.path.relpath(run_dir, BASE_DIR))


if __name__ == "__main__":
    main()
