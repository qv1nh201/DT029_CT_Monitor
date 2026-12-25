"""Các baseline để so sánh với bản cải tiến.

Cả ba baseline dùng chung luật CA (chuỗi con) và thời hạn (398 ngày); chỉ khác nhau ở cách nhận diện tên miền nhái:
- BaselineDetector (B1): Levenshtein ratio trên cả FQDN, ngưỡng 0,8.
- KeywordBaseline (B2): cảnh báo khi tên thương hiệu xuất hiện nguyên văn trong tên miền, kiểu theo dõi từ khóa
  thường dùng với luồng CT.
- EditDistanceBaseline (B3): khoảng cách chỉnh sửa giữa nhãn tên miền đăng ký (tách theo Public Suffix List) và
  nhãn thương hiệu không quá 2, bỏ qua hậu tố.
B2 và B3 không có tham số cần tinh chỉnh ngoài ngưỡng 2, được chọn trước khi chạy và không chỉnh theo kết quả.
"""
import json

import Levenshtein

from ct_detector import _EXTRACT, CONFIG_PATH

BASELINE_THRESHOLD = 0.8
BASELINE_MAX_VALIDITY_DAYS = 398


class BaselineDetector:
    def __init__(self, config_path=CONFIG_PATH):
        with open(config_path, "r", encoding="utf-8") as f:
            config = json.load(f)
        self.target_domain = config["target_domain"].strip().lower()
        self.approved_issuers = [issuer.lower() for issuer in config["approved_issuers"]]

    def is_target_domain(self, domain):
        return domain == self.target_domain or domain.endswith("." + self.target_domain)

    def is_lookalike(self, domain):
        return Levenshtein.ratio(domain, self.target_domain) >= BASELINE_THRESHOLD

    def analyze_certificate(self, cert_data):
        alerts = []
        issuer = cert_data.get("issuer", "").strip().lower()
        validity_days = cert_data.get("validity_days") or 0
        related = False

        names = {san.strip().lower().removeprefix("*.") for san in cert_data.get("san", [])}
        for domain in sorted(names):
            if self.is_target_domain(domain):
                related = True
                if not any(approved in issuer for approved in self.approved_issuers):
                    alerts.append({"rule": "UNAPPROVED_ISSUER", "severity": "HIGH",
                                   "message": f"CA không phép cho '{domain}'"})
                if validity_days > BASELINE_MAX_VALIDITY_DAYS:
                    alerts.append({"rule": "EXCESSIVE_VALIDITY", "severity": "MEDIUM",
                                   "message": f"Thời hạn {validity_days} ngày cho '{domain}'"})
            elif self.is_lookalike(domain):
                related = True
                alerts.append({"rule": "TYPOSQUATTING_DETECTED", "severity": "CRITICAL",
                               "message": f"Tên miền nhái nghi vấn: '{domain}'"})

        return {"is_target_related": related, "alerts_count": len(alerts), "alerts": alerts}


class KeywordBaseline(BaselineDetector):
    """B2: tên thương hiệu nằm nguyên văn trong tên miền"""

    def __init__(self, config_path=CONFIG_PATH):
        super().__init__(config_path)
        self.target_label = _EXTRACT(self.target_domain).domain

    def is_lookalike(self, domain):
        return self.target_label in domain


EDIT_DISTANCE_MAX = 2


class EditDistanceBaseline(BaselineDetector):
    """B3: khoảng cách chỉnh sửa giữa nhãn đăng ký và nhãn thương hiệu không quá 2, bỏ qua hậu tố"""

    def __init__(self, config_path=CONFIG_PATH):
        super().__init__(config_path)
        self.target_label = _EXTRACT(self.target_domain).domain

    def is_lookalike(self, domain):
        label = _EXTRACT(domain).domain
        return bool(label) and Levenshtein.distance(label, self.target_label) <= EDIT_DISTANCE_MAX
