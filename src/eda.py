"""Khám phá dữ liệu: thống kê danh sách CT Log và các corpus chứng thư."""
import glob
import json
import os
import re
import statistics
from collections import Counter

from ct_log_reader import BASE_DIR

DATA_DIR = os.path.join(BASE_DIR, "data")
ORG_RE = re.compile(r"(?:^|,)O=((?:[^,\\]|\\.)*)")


def describe_corpus(path):
    certs = []
    with open(path, encoding="utf-8") as f:
        certs = [json.loads(line) for line in f if line.strip()]
    san_counts = [len(c["san"]) for c in certs]
    names = [s.lower() for c in certs for s in c["san"]]
    validity = [c["validity_days"] for c in certs]
    orgs = Counter((ORG_RE.search(c["issuer"]) or [None, "(không có O)"])[1] for c in certs)
    return {
        "certificates": len(certs),
        "certs_without_dns_san": sum(1 for n in san_counts if n == 0),
        "san_total": len(names),
        "san_unique": len(set(names)),
        "san_per_cert": {"median": statistics.median(san_counts), "max": max(san_counts)},
        "wildcard_share": round(sum(n.startswith("*.") for n in names) / len(names), 4),
        "idn_share": round(sum("xn--" in n for n in names) / len(names), 4),
        "validity_days": {"median": statistics.median(validity), "p95": sorted(validity)[int(len(validity) * .95)],
                          "max": max(validity), "over_200": sum(v > 200 for v in validity)},
        "top_issuer_orgs": orgs.most_common(8),
    }


def main():
    with open(os.path.join(DATA_DIR, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    corpora = sorted(glob.glob(os.path.join(DATA_DIR, "*corpus*.jsonl")))
    results = {"log_list": {"statistics": manifest["dataset_statistics"], "quality": manifest["data_quality"]},
               "corpora": {os.path.basename(p): describe_corpus(p) for p in corpora}}
    with open(os.path.join(DATA_DIR, "eda_results.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
