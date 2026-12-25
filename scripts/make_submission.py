"""Đóng gói bài nộp thành file zip: bỏ môi trường ảo, cache, CSDL và checkpoint sinh ra khi chạy."""
import argparse
import os
import zipfile
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXCLUDED_DIRS = {"venv", "dist", ".git", "__pycache__", ".pytest_cache", "logs"}
EXCLUDED_PREFIXES = ("data/ct_monitoring.db", "data/ct_checkpoint.json")


def main():
    parser = argparse.ArgumentParser(description="Đóng gói bài nộp")
    parser.add_argument("--output", default=os.path.join(ROOT, "dist", f"dt029_ct_monitor_{date.today():%Y%m%d}.zip"))
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    count = 0
    with zipfile.ZipFile(args.output, "w", zipfile.ZIP_DEFLATED) as archive:
        for folder, dirs, files in os.walk(ROOT):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
            for name in sorted(files):
                path = os.path.join(folder, name)
                relative = os.path.relpath(path, ROOT).replace(os.sep, "/")
                if relative.startswith(EXCLUDED_PREFIXES) or os.path.abspath(path) == os.path.abspath(args.output):
                    continue
                archive.write(path, f"dt029_ct_monitor/{relative}")
                count += 1
    print(f"Đã đóng gói {count} file vào {args.output} ({os.path.getsize(args.output) / 1024 ** 2:.1f} MB)")


if __name__ == "__main__":
    main()
