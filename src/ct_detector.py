import json
import os
import re
import unicodedata
import Levenshtein
import tldextract
from datetime import datetime

# Lấy đường dẫn thư mục gốc của dự án
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(BASE_DIR, "config", "target_config.json")

# Dùng Public Suffix List đi kèm thư viện: không cần mạng, kết quả ổn định khi benchmark
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Lấy trường Organization từ Issuer DN, vd: "C=US, O=Let's Encrypt, CN=R10"
_ISSUER_ORG_RE = re.compile(r'(?:^|[,/])\s*O\s*=\s*("(?:[^"\\]|\\.)*"|(?:[^,/\\]|\\.)*)', re.IGNORECASE)

# Các ký tự nhìn giống chữ Latin (Cyrillic, Hy Lạp, tiếng Việt, chữ số)
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "к": "k", "м": "m",
    "т": "t", "в": "b", "н": "h",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x",
    "đ": "d", "ı": "i",
    "0": "o", "1": "l", "3": "e", "5": "s",
})

SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# Thương hiệu ngắn hơn mức này dễ trùng ngẫu nhiên (vd trong chuỗi hex) nên không dò chuỗi con
MIN_BRAND_LENGTH_FOR_SUBSTRING = 6
_TOKEN_SEPARATORS = re.compile(r"[.\-_]+")
_DNS_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PHISHING_KEYWORDS = ("login", "signin", "secure", "verify", "account", "auth",
                      "support", "payment", "pay", "portal", "update", "online", "bank")


def _build_keyboard_neighbors():
    """Tính các phím liền kề trên bàn phím QWERTY, gồm cả hàng trên và hàng dưới"""
    positions = {key: (row, col + row * 0.5)
                 for row, keys in enumerate(("qwertyuiop", "asdfghjkl", "zxcvbnm"))
                 for col, key in enumerate(keys)}
    return {a: {b for b, (r2, x2) in positions.items()
                if b != a and abs(r1 - r2) <= 1 and abs(x1 - x2) <= 1}
            for a, (r1, x1) in positions.items()}


_KEYBOARD_NEIGHBORS = _build_keyboard_neighbors()


class CTDetector:
    def __init__(self, config_path=CONFIG_PATH):
        if not os.path.exists(config_path):
            raise FileNotFoundError(f"Không tìm thấy file cấu hình tại: {config_path}")

        with open(config_path, "r", encoding="utf-8") as f:
            self.config = json.load(f)

        self.target_domain = self.config["target_domain"].strip().lower()
        self.approved_issuers = {issuer.strip().casefold() for issuer in self.config["approved_issuers"]}
        self.rules = self.config["monitoring_rules"]
        self.allowed_domains = {d.strip().lower() for d in self.config.get("allowed_domains", [])}
        self.known_subdomains = {s.strip().lower() for s in self.config.get("known_subdomains", [])}
        # Dùng cho thí nghiệm ablation: tắt từng kỹ thuật phát hiện
        self.disabled_techniques = set(self.rules.get("disabled_techniques", []))

        self.target_label = _EXTRACT(self.target_domain).domain
        self.target_skeleton = self._visual_skeleton(self.target_label)
        keywords = [self._visual_skeleton(word) for word in _PHISHING_KEYWORDS]
        self._brand_keyword_tokens = {self.target_skeleton + w for w in keywords} | {w + self.target_skeleton for w in keywords}

    @staticmethod
    def _decode_idn(domain):
        """Giải mã các nhãn punycode (xn--...) về Unicode; nhãn lỗi được giữ nguyên"""
        labels = []
        for label in domain.split("."):
            if label.startswith("xn--"):
                try:
                    label = label.encode("ascii").decode("idna")
                except UnicodeError:
                    pass
            labels.append(label)
        return ".".join(labels)

    @staticmethod
    def _visual_skeleton(text):
        """Quy chuỗi về dạng 'hình ảnh' để hai chuỗi nhìn giống nhau cho cùng kết quả"""
        text = text.lower().translate(_CONFUSABLES)
        text = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
        text = text.replace("-", "").replace("rn", "m").replace("vv", "w")
        return text.replace("i", "l")

    def normalize_san(self, san_list):
        """1. Chuẩn hóa danh sách SAN: chữ thường, bỏ wildcard, dấu chấm cuối, giải mã IDN"""
        normalized = set()
        for san in san_list:
            clean_san = san.strip().lower().rstrip(".")
            if clean_san.startswith("*."):
                clean_san = clean_san[2:]
            if clean_san:
                normalized.add(self._decode_idn(clean_san))
        return sorted(normalized)

    def is_target_domain(self, domain):
        """Kiểm tra tên miền có khớp hoặc là subdomain của target hay không"""
        return domain == self.target_domain or domain.endswith("." + self.target_domain)

    def calculate_similarity(self, domain_a, domain_b):
        """Tính độ tương đồng chuẩn hóa dựa trên Levenshtein (Ratio: 0.0 -> 1.0)"""
        return Levenshtein.ratio(domain_a, domain_b)

    def is_approved_issuer(self, issuer):
        """So khớp chính xác Organization của CA với whitelist (không so khớp chuỗi con)"""
        match = _ISSUER_ORG_RE.search(issuer)
        organization = match.group(1).strip().strip('"') if match else issuer
        return organization.replace("\\", "").strip().casefold() in self.approved_issuers

    def _contains_brand(self, text):
        """Tìm thương hiệu theo token; chỉ dò chuỗi con với thương hiệu đủ dài"""
        brand = self.target_skeleton
        tokens = [self._visual_skeleton(t) for t in _TOKEN_SEPARATORS.split(text) if t]
        if brand in tokens:
            return True
        if len(brand) >= MIN_BRAND_LENGTH_FOR_SUBSTRING:
            return brand in self._visual_skeleton(text)
        return any(token in self._brand_keyword_tokens for token in tokens)

    @staticmethod
    def _is_common_typo(candidate, target):
        """Lỗi gõ phổ biến: thiếu một ký tự, lặp ký tự, đảo hai ký tự liền kề, gõ nhầm phím bên cạnh"""
        if len(candidate) == len(target):
            diffs = [i for i, (a, b) in enumerate(zip(candidate, target)) if a != b]
            if len(diffs) == 1:
                return candidate[diffs[0]] in _KEYBOARD_NEIGHBORS.get(target[diffs[0]], ())
            if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
                i, j = diffs
                return candidate[i] == target[j] and candidate[j] == target[i]
            return False
        if len(candidate) == len(target) - 1:
            return any(target[:i] + target[i + 1:] == candidate for i in range(len(target)))
        if len(candidate) == len(target) + 1:
            return any(target[:i] + target[i] + target[i:] == candidate for i in range(len(target)))
        return False

    def _classify_lookalike(self, domain):
        """Trả về (kỹ thuật, mức độ, registrable domain) nếu domain nhái target, ngược lại None"""
        parts = _EXTRACT(domain)
        if not parts.domain or not parts.suffix:
            return None

        label = parts.domain
        registrable = f"{label}.{parts.suffix}"
        if registrable in self.allowed_domains:
            return None
        skeleton = self._visual_skeleton(label)

        enabled = lambda technique: technique not in self.disabled_techniques

        if enabled("tld_swap") and label == self.target_label:
            return "đổi hậu tố (TLD swap)", "CRITICAL", registrable
        if enabled("homoglyph") and skeleton == self.target_skeleton:
            return "ký tự giống nhau (homoglyph)", "CRITICAL", registrable
        if enabled("combosquatting") and self._contains_brand(label):
            return "ghép thương hiệu (combosquatting)", "CRITICAL", registrable
        if enabled("subdomain_embedding") and self._contains_brand(parts.subdomain):
            return "giấu thương hiệu trong subdomain", "CRITICAL", registrable

        # Tên ngắn có một lỗi gõ vẫn có thể dưới ngưỡng tương đồng, nên xét lỗi gõ trước
        similarity = self.calculate_similarity(label, self.target_label)
        if (enabled("common_typo") and len(self.target_label) >= MIN_BRAND_LENGTH_FOR_SUBSTRING
                and self._is_common_typo(label, self.target_label)):
            return f"lỗi gõ phổ biến, gần giống {similarity * 100:.1f}%", "HIGH", registrable
        if enabled("similarity") and similarity >= self.rules.get("typosquatting_threshold", 0.85):
            # Chỉ gần giống về chuỗi: có thể là tổ chức khác tên tương tự nên hạ mức độ
            return f"gần giống {similarity * 100:.1f}%", "MEDIUM", registrable
        return None

    def max_validity_days_for(self, not_before):
        """Giới hạn thời hạn theo ngày cấp (Baseline Requirements mục 6.3.2); không rõ ngày cấp thì dùng mức hiện hành"""
        schedule = self.rules.get("validity_schedule")
        if not not_before or not schedule:
            return self.rules.get("max_validity_days", 200)
        issued_on = str(not_before)[:10]
        limit = self.rules.get("legacy_max_validity_days", 398)
        for step in sorted(schedule, key=lambda s: s["issued_from"]):
            if issued_on >= step["issued_from"]:
                limit = step["max_days"]
        return limit

    def _san_policy_violations(self, san_list):
        """Rule 2: SAN của target phải là DNS name hợp lệ; subdomain phải nằm trong danh sách đã biết (nếu có)"""
        violations = []
        for san in san_list:
            clean = san.strip().lower().rstrip(".")
            body = clean[2:] if clean.startswith("*.") else clean
            decoded = self._decode_idn(body)
            if not self.is_target_domain(decoded):
                continue
            if len(body) > 253 or not all(_DNS_LABEL_RE.fullmatch(label) for label in body.split(".")):
                violations.append(f"{san} (sai định dạng)")
            elif self.known_subdomains and decoded != self.target_domain:
                subdomain = decoded[:-(len(self.target_domain) + 1)]
                if subdomain not in self.known_subdomains:
                    violations.append(f"{san} (subdomain chưa đăng ký)")
        return sorted(set(violations))

    def analyze_certificate(self, cert_data):
        alerts = []
        san_normalized = self.normalize_san(cert_data.get("san", []))
        issuer = cert_data.get("issuer", "").strip()
        validity_days = cert_data.get("validity_days")

        official_domains = [d for d in san_normalized if self.is_target_domain(d)]

        # Các rule cấp chứng thư: mỗi chứng thư chỉ cảnh báo một lần, dù có nhiều SAN
        if official_domains:
            domains_text = ", ".join(official_domains)

            # Rule 1: CA không nằm trong Whitelist
            if self.rules.get("check_unapproved_issuer") and not self.is_approved_issuer(issuer):
                alerts.append({
                    "rule": "UNAPPROVED_ISSUER",
                    "severity": "HIGH",
                    "message": f"Chứng thư cho '{domains_text}' được cấp bởi CA không phép: '{issuer}'"
                })

            # Rule 3: Thời hạn chứng thư vượt quy định
            max_days = self.max_validity_days_for(cert_data.get("not_before"))
            if isinstance(validity_days, bool) or not isinstance(validity_days, (int, float)) or validity_days <= 0:
                alerts.append({
                    "rule": "INVALID_VALIDITY_DATA",
                    "severity": "MEDIUM",
                    "message": f"Không kiểm tra được thời hạn của chứng thư cho '{domains_text}' (giá trị: {validity_days!r})"
                })
            elif validity_days > max_days:
                alerts.append({
                    "rule": "EXCESSIVE_VALIDITY",
                    "severity": "MEDIUM",
                    "message": f"Chứng thư có thời hạn {validity_days} ngày, vượt quá quy định ({max_days} ngày)"
                })

            if self.rules.get("check_san_policy"):
                violations = self._san_policy_violations(cert_data.get("san", []))
                if violations:
                    alerts.append({
                        "rule": "SAN_POLICY_VIOLATION",
                        "severity": "MEDIUM",
                        "message": f"SAN không tuân thủ chính sách: {', '.join(violations)}"
                    })

        # Rule 4: Tên miền nhái; gộp theo registrable domain, giữ phát hiện nghiêm trọng nhất
        findings = {}
        if self.rules.get("check_typosquatting"):
            for domain in san_normalized:
                if self.is_target_domain(domain):
                    continue
                result = self._classify_lookalike(domain)
                if result:
                    technique, severity, registrable = result
                    current = findings.get(registrable)
                    if current is None or SEVERITY_RANK[severity] > SEVERITY_RANK[current[1]]:
                        findings[registrable] = (domain, severity, technique)

        for domain, severity, technique in findings.values():
            confirmed = SEVERITY_RANK[severity] >= SEVERITY_RANK["HIGH"]
            alerts.append({
                "rule": "TYPOSQUATTING_DETECTED" if confirmed else "SIMILAR_DOMAIN",
                "severity": severity,
                "message": f"Phát hiện tên miền nhái nghi vấn: '{domain}' ({technique})"
            })

        return {
            "is_target_related": bool(official_domains or findings),
            "alerts_count": len(alerts),
            "alerts": alerts,
            "processed_at": datetime.now().isoformat()
        }


# --- KỊCH BẢN KIỂM THỬ THỰC NGHIỆM ---
if __name__ == "__main__":
    print("==================================================")
    print("[+] KHỞI TẠO CT DETECTOR ENGINE Cho: vinhcompany.com.vn")
    print("==================================================")

    try:
        detector = CTDetector()

        # Kịch bản 1: Chứng thư HỢP LỆ
        cert_valid = {
            "issuer": "C=US, O=Let's Encrypt, CN=R10",
            "san": ["vinhcompany.com.vn", "api.vinhcompany.com.vn"],
            "validity_days": 90
        }

        # Kịch bản 2: BẤT THƯỜNG - CA lạ không nằm trong Whitelist
        cert_unapproved_ca = {
            "issuer": "Rogue Fake CA Corp",
            "san": ["admin.vinhcompany.com.vn"],
            "validity_days": 90
        }

        # Kịch bản 3: NGUY HIỂM - Tên miền nhái Phishing (Typosquatting)
        cert_phishing = {
            "issuer": "Free SSL Provider",
            "san": ["vinhc0mpany.com.vn", "vinhcompany-login.com"],
            "validity_days": 365
        }

        print("\n--- TEST KỊCH BẢN 1: Chứng thư hợp lệ ---")
        res1 = detector.analyze_certificate(cert_valid)
        print(f"Kết quả: {res1['alerts_count']} cảnh báo.")

        print("\n--- TEST KỊCH BẢN 2: Chứng thư từ CA không phép ---")
        res2 = detector.analyze_certificate(cert_unapproved_ca)
        print(f"Kết quả: {res2['alerts_count']} cảnh báo.")
        for a in res2['alerts']:
            print(f"  [{a['severity']}] {a['message']}")

        print("\n--- TEST KỊCH BẢN 3: Tên miền nhái / Phishing ---")
        res3 = detector.analyze_certificate(cert_phishing)
        print(f"Kết quả: {res3['alerts_count']} cảnh báo.")
        for a in res3['alerts']:
            print(f"  [{a['severity']}] {a['message']}")

        print("\n==================================================")
        print("[✓] CHẠY THỬ NGHIỆM ENGINE THÀNH CÔNG!")
        print("==================================================")

    except Exception as e:
        print(f"[!] Đã xảy ra lỗi: {e}")
