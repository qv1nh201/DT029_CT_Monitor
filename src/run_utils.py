"""Lưu cấu hình, môi trường và log cho từng lần chạy thí nghiệm."""
import hashlib
import json
import logging
import os
import platform
import shutil
from datetime import datetime

import psutil

from ct_detector import CONFIG_PATH
from ct_log_reader import BASE_DIR


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def create_run(name, parameters):
    """Tạo runs/<thời gian>_<tên> gồm cấu hình, thông tin môi trường và run.log"""
    run_dir = os.path.join(BASE_DIR, "runs", f"{datetime.now():%Y%m%d_%H%M%S}_{name}")
    os.makedirs(run_dir, exist_ok=True)
    shutil.copy(CONFIG_PATH, os.path.join(run_dir, "target_config.json"))

    lock_path = os.path.join(BASE_DIR, "requirements-lock.txt")
    log_list_path = os.path.join(BASE_DIR, "data", "log_list.json")
    environment = {
        "created_at": datetime.now().isoformat(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor(),
        "cpu_logical": psutil.cpu_count(),
        "cpu_physical": psutil.cpu_count(logical=False),
        "ram_gb": round(psutil.virtual_memory().total / 1024 ** 3, 1),
        "config_sha256": sha256_file(CONFIG_PATH),
        "requirements_lock_sha256": sha256_file(lock_path) if os.path.exists(lock_path) else None,
        "log_list_sha256": sha256_file(log_list_path),
        "parameters": parameters,
    }
    with open(os.path.join(run_dir, "environment.json"), "w", encoding="utf-8") as f:
        json.dump(environment, f, indent=2, ensure_ascii=False)

    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    handler = logging.FileHandler(os.path.join(run_dir, "run.log"), encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(handler)
    logger.addHandler(logging.StreamHandler())
    return run_dir, logger
