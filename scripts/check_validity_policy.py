"""Kiểm tra trên dữ liệu thật: chứng thư trên 200 ngày trong CT Log có phải được cấp trước 15/03/2026 không."""
import json
import os
import sys
import tempfile
from collections import Counter
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from ct_detector import CTDetector  # noqa: E402
from ct_log_reader import CTLogReader, load_active_logs  # noqa: E402

RESULT_PATH = os.path.join(ROOT, "data", "validity_policy_check.json")
CUTOFF = "2026-03-15"


def main(count=20000):
    detector = CTDetector()
    counts = Counter()
    examples = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
        reader = CTLogReader(load_active_logs(), checkpoint_path=os.path.join(temp_dir, "cp.json"), start_back=5000)
        stream = reader.iter_certificates(300)
        for cert in stream:
            counts["certificates"] += 1
            issued_on = cert["not_before"][:10]
            if cert["validity_days"] > 200:
                counts["over_200_days"] += 1
                counts["over_200_issued_before_cutoff" if issued_on < CUTOFF else "over_200_issued_from_cutoff"] += 1
            if cert["validity_days"] > detector.max_validity_days_for(cert["not_before"]):
                counts["over_limit_for_issuance_date"] += 1
                if len(examples) < 10:
                    examples.append({"issuer": cert["issuer"], "issued_on": issued_on,
                                     "validity_days": cert["validity_days"]})
            if counts["certificates"] >= count:
                break
        stream.close()

    results = {"created_at": datetime.now().isoformat(), "cutoff": CUTOFF, **counts,
               "over_limit_examples": examples}
    with open(RESULT_PATH, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
