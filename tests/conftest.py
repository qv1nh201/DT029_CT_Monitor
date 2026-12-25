import json
import os
import sys

import pytest

SRC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC_DIR)

from ct_detector import CONFIG_PATH, CTDetector  # noqa: E402


@pytest.fixture
def make_detector(tmp_path):
    """Tạo detector từ cấu hình dự án với các giá trị được ghi đè"""
    def build(rules=None, **overrides):
        with open(CONFIG_PATH, encoding="utf-8") as f:
            config = json.load(f)
        config.update(overrides)
        config["monitoring_rules"].update(rules or {})
        path = tmp_path / f"cfg_{len(list(tmp_path.iterdir()))}.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return CTDetector(str(path))
    return build


@pytest.fixture
def detector(make_detector):
    return make_detector()
