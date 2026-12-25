"""Tái lập có chọn lọc metric thị phần CA của paper trên các corpus CT test.

Paper đo thị phần trên 1 triệu URL từ Common Crawl (website đang dùng chứng thư), còn ở đây là tỷ trọng
chứng thư được ghi vào log RFC 6962, nên hai số chỉ so sánh được về xu hướng.
"""
import json
import os
import re
import statistics
from collections import Counter

from ct_log_reader import BASE_DIR
from run_experiments import SEEDS, TEST_CORPUS, read_corpus, wilson

RESULT_PATH = os.path.join(BASE_DIR, "data", "paper_reproduction.json")
PAPER_LETS_ENCRYPT_SHARE = 0.62
ORG_RE = re.compile(r"(?:^|,)O=((?:[^,\\]|\\.)*)")
GROUPS = {"let's encrypt": "Let's Encrypt", "digicert": "DigiCert", "google trust": "Google Trust Services",
          "amazon": "Amazon", "microsoft": "Microsoft", "sectigo": "Sectigo", "zerossl": "ZeroSSL",
          "globalsign": "GlobalSign", "godaddy": "GoDaddy"}


def operator_of(issuer):
    match = ORG_RE.search(issuer)
    name = match.group(1).replace("\\", "") if match else "(không có O)"
    return next((group for key, group in GROUPS.items() if key in name.casefold()), "Khác")


def main():
    per_corpus = []
    for index in range(1, len(SEEDS) + 1):
        certs = read_corpus(TEST_CORPUS.format(index))
        counts = Counter(operator_of(cert["issuer"]) for cert in certs)
        per_corpus.append({"certificates": len(certs),
                           "share": {name: round(n / len(certs), 4) for name, n in counts.most_common()},
                           "lets_encrypt_ci95": wilson(counts["Let's Encrypt"], len(certs))})

    shares = [c["share"].get("Let's Encrypt", 0) for c in per_corpus]
    results = {
        "paper_lets_encrypt_share": PAPER_LETS_ENCRYPT_SHARE,
        "observed_lets_encrypt_mean": round(statistics.mean(shares), 4),
        "observed_lets_encrypt_sd": round(statistics.stdev(shares), 4),
        "per_corpus": per_corpus,
        "caveat": "Khác phương pháp với paper: tỷ trọng chứng thư trong log RFC 6962, không phải website; "
                  "không gồm tiled log, nơi Let's Encrypt đã chuyển sang.",
    }
    with open(RESULT_PATH, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
