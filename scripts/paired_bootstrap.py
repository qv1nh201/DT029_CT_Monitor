"""Bootstrap ghép cặp cho chênh lệch Precision, Recall, F1 giữa bản cải tiến và từng baseline.

Đọc raw_results.csv của lần chạy thí nghiệm mới nhất trong runs/. Mỗi mẫu là một cặp (tên miền mục tiêu, tên miền)
duy nhất, giống cách tính trong src/run_experiments.py. Mỗi vòng bootstrap lấy lại N mẫu có hoàn lại từ toàn bộ tập
test (gồm cả mẫu âm tính không bị cảnh báo), rồi tính chỉ số của hai mô hình trên CÙNG một mẫu lặp.
Chạy: python scripts/paired_bootstrap.py
"""
import csv
import glob
import json
import os
from collections import defaultdict

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TYPO_RULES = {"TYPOSQUATTING_DETECTED", "SIMILAR_DOMAIN"}
IMPROVED = "improved"
BASELINES = ["baseline", "baseline_keyword", "baseline_edit_distance"]
B = 2000
SEED = 2026


def latest_run():
    runs = sorted(glob.glob(os.path.join(ROOT, "runs", "*_experiments")))
    return runs[-1]


def load(run_dir):
    unique = defaultdict(dict)
    with open(os.path.join(run_dir, "raw_results.csv"), encoding="utf-8") as f:
        for row in csv.DictReader(f):
            rules = set(row["rules"].split("|")) if row["rules"] else set()
            unique[row["variant"]][(row["target"], row["domain"])] = (row["is_positive"] == "True", bool(rules & TYPO_RULES))
    return unique


def metrics(tp, fp, fn):
    precision = np.divide(tp, tp + fp, out=np.zeros_like(tp, dtype=float), where=(tp + fp) > 0)
    recall = np.divide(tp, tp + fn, out=np.zeros_like(tp, dtype=float), where=(tp + fn) > 0)
    f1 = np.divide(2 * precision * recall, precision + recall, out=np.zeros_like(precision), where=(precision + recall) > 0)
    return {"precision": precision, "recall": recall, "f1": f1}


def main():
    run_dir = latest_run()
    with open(os.path.join(ROOT, "data", "experiment_results.json"), encoding="utf-8") as f:
        balance = json.load(f)["class_balance"]
    total = balance["positives_unique"] + balance["negatives_unique"]

    unique = load(run_dir)
    keys = sorted(set().union(*(unique[v].keys() for v in [IMPROVED] + BASELINES)))
    positive = np.array([next(unique[v][k][0] for v in [IMPROVED] + BASELINES if k in unique[v]) for k in keys])
    assert positive.sum() == balance["positives_unique"]
    fired = {v: np.array([unique[v].get(k, (False, False))[1] for k in keys]) for v in [IMPROVED] + BASELINES}
    m = len(keys)  # các mẫu còn lại (total - m) là âm tính không mô hình nào cảnh báo

    rng = np.random.default_rng(SEED)
    counts = np.empty((B, m), dtype=np.int64)
    for b in range(B):
        idx = rng.integers(0, total, size=total)
        counts[b] = np.bincount(idx[idx < m], minlength=m)

    def boot(variant):
        f = fired[variant]
        tp = counts[:, positive & f].sum(axis=1)
        fp = counts[:, ~positive & f].sum(axis=1)
        fn = counts[:, positive & ~f].sum(axis=1)
        return metrics(tp, fp, fn)

    def point(variant):
        f = fired[variant]
        return metrics(np.array([(positive & f).sum()]), np.array([(~positive & f).sum()]), np.array([(positive & ~f).sum()]))

    improved_boot, improved_point = boot(IMPROVED), point(IMPROVED)
    results = {"run": os.path.basename(run_dir), "bootstrap_replicates": B, "seed": SEED, "n_items": total,
               "comparisons": {}}
    for name in BASELINES:
        base_boot, base_point = boot(name), point(name)
        comp = {}
        for metric in ("precision", "recall", "f1"):
            delta = improved_boot[metric] - base_boot[metric]
            observed = float(improved_point[metric][0] - base_point[metric][0])
            p = 2 * min((delta <= 0).mean(), (delta >= 0).mean())
            comp[metric] = {"improved": round(float(improved_point[metric][0]), 4),
                            "baseline": round(float(base_point[metric][0]), 4),
                            "delta": round(observed, 4),
                            "ci95": [round(float(np.percentile(delta, 2.5)), 4), round(float(np.percentile(delta, 97.5)), 4)],
                            "p_bootstrap": max(round(float(p), 4), round(1 / B, 4)) if p > 0 else f"< {1 / B}"}
        results["comparisons"][name] = comp

    out = os.path.join(ROOT, "data", "bootstrap_results.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(json.dumps(results, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
