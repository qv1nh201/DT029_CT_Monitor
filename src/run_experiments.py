"""Ma trận thí nghiệm: ba baseline, bản cải tiến và ablation trên dữ liệu test tách khỏi dữ liệu phát triển.

Chống rò rỉ: eval_corpus.jsonl chỉ dùng để phát triển. Test dùng 3 corpus mới đã loại mọi SAN trùng với
tập phát triển và các corpus trước, 2 target chưa từng dùng khi thiết kế, và các kỹ thuật tấn công "unseen".
"""
import argparse
import csv
import json
import math
import os
import random
import statistics
import time
from collections import Counter, defaultdict

from baseline_detector import BaselineDetector, EditDistanceBaseline, KeywordBaseline
from ct_detector import CONFIG_PATH, CTDetector
from ct_log_reader import BASE_DIR
from evaluate_precision import (ATTACKER_DOMAINS, CORPUS_PATH, OTHER_NAMES, OTHER_WORDS, collect_corpus,
                                evaluate_certificate_rules, generate_positives)
from run_utils import create_run, sha256_file

SEEDS = [29, 101, 2026]
TARGETS = [("vinhcompany.com.vn", "vinh", "company"),
           ("thanhdatlogistics.com.vn", "thanhdat", "logistics"),
           ("hoanganhtravel.vn", "hoanganh", "travel")]
TEST_CORPUS = os.path.join(BASE_DIR, "data", "test_corpus_{}.jsonl")
RESULT_PATH = os.path.join(BASE_DIR, "data", "experiment_results.json")
CAP_PER_TECHNIQUE = 30
TECHNIQUES = ["tld_swap", "homoglyph", "combosquatting", "subdomain_embedding", "common_typo", "similarity"]
VN_KEYWORDS = ["dangnhap", "hotro", "khuyenmai", "baomat", "taikhoan"]
TYPO_RULES = {"TYPOSQUATTING_DETECTED", "SIMILAR_DOMAIN"}
MODES = {"all_alerts": TYPO_RULES, "high_and_critical": {"TYPOSQUATTING_DETECTED"}}
BASELINES = ["baseline", "baseline_keyword", "baseline_edit_distance"]


def generate_unseen(label, suffix):
    """Kỹ thuật không nằm trong mô hình tấn công đã dùng khi thiết kế detector"""
    groups = defaultdict(set)
    for i, ch in enumerate(label):
        if ch in "aeiou":
            groups["unseen_vowel_swap"] |= {label[:i] + v + label[i + 1:] for v in "aeiou" if v != ch}
        for bit in range(8):
            flipped = chr(ord(ch) ^ (1 << bit))
            if flipped.isascii() and flipped.isalnum() and flipped.lower() == flipped:
                groups["unseen_bitsquatting"].add(label[:i] + flipped + label[i + 1:])
        for j in range(i + 2, len(label)):
            groups["unseen_double_omission"].add(label[:i] + label[i + 1:j] + label[j + 1:])
    labelled = {group: {f"{value}.{suffix}" for value in values if value != label} for group, values in groups.items()}
    for word in VN_KEYWORDS:
        for tld in {suffix, "com"}:
            labelled.setdefault("unseen_vn_keyword", set()).update({f"{label}-{word}.{tld}", f"{word}-{label}.{tld}"})
        labelled.setdefault("unseen_vn_subdomain", set()).add(f"{label}.{word}-khachhang.net")
    return labelled


def generate_negatives(target, given, word, suffix):
    groups = {
        "legit_subdomain": {target} | {f"{s}.{target}" for s in ("www", "api", "mail", "admin", "cdn", "vpn", "a.b")},
        "other_org_name": {f"{name}{word}.{suffix}" for name in OTHER_NAMES if name != given},
        "other_org_same_prefix": {f"{given}{other}.{suffix}" for other in OTHER_WORDS if other != word},
        "generic_word": {f"{w}{word}.{suffix}" for w in ("my", "the", "new", "big")} | {f"{word}.{suffix}"},
    }
    return groups


def read_corpus(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def load_disjoint_corpora():
    """Loại SAN đã xuất hiện ở tập phát triển hoặc corpus test trước đó"""
    seen = {s.lower() for cert in read_corpus(CORPUS_PATH) for s in cert["san"]}
    corpora, info = [], []
    for index in range(1, len(SEEDS) + 1):
        path = TEST_CORPUS.format(index)
        certs = read_corpus(path)
        sans = {s.strip().lower() for cert in certs for s in cert["san"] if s.strip()}
        fresh = sans - seen
        seen |= fresh
        corpora.append((certs, fresh))
        info.append({"certificates": len(certs), "unique_sans": len(sans), "sans_after_dedup": len(fresh),
                     "sha256": sha256_file(path)})
    return corpora, info


def build_items(target, given, word, seed, real_sans):
    label = target.split(".")[0]
    suffix = target[len(label) + 1:]
    rng = random.Random(seed)
    negatives = generate_negatives(target, given, word, suffix)
    reserved = {d for values in negatives.values() for d in values}
    items = []
    used = set()
    positives = {**generate_positives(label, suffix, target), **generate_unseen(label, suffix)}
    for group, values in sorted(positives.items()):
        candidates = sorted(set(values) - reserved - used - {target})
        rng.shuffle(candidates)
        chosen = candidates[:CAP_PER_TECHNIQUE]
        used |= set(chosen)
        items += [(domain, True, group) for domain in chosen]
    for group, values in sorted(negatives.items()):
        items += [(domain, False, group) for domain in sorted(values)]
    generated = used | reserved
    items += [(san, False, "real_ct_san") for san in sorted(real_sans - generated)]
    return items


def wilson(successes, total, z=1.96):
    if total == 0:
        return None
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return [round(max(0, center - margin), 4), round(min(1, center + margin), 4)]


def mcnemar_exact(b, c):
    """p-value hai phía; b và c là số mẫu chỉ một trong hai mô hình đoán đúng"""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(0, min(b, c) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def score(items, predictions, accepted):
    counts = Counter()
    for item in items:
        detected = bool(predictions[item[0]] & accepted)
        counts[("tp" if detected else "fn") if item[1] else ("fp" if detected else "tn")] += 1
    return counts


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def write_config(run_dir, target):
    with open(CONFIG_PATH, encoding="utf-8") as f:
        config = json.load(f)
    config["target_domain"] = target
    path = os.path.join(run_dir, f"config_{target}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False)
    return path


def build_variants(config_path, run_dir, target):
    variants = {"baseline": BaselineDetector(config_path), "baseline_keyword": KeywordBaseline(config_path),
                "baseline_edit_distance": EditDistanceBaseline(config_path), "improved": CTDetector(config_path)}
    for technique in TECHNIQUES:
        detector = CTDetector(config_path)
        detector.disabled_techniques = {technique}
        variants[f"ablation_no_{technique}"] = detector
    return variants


def predict(detector, domain):
    alerts = detector.analyze_certificate({"san": [domain], "issuer": "O=Let's Encrypt", "validity_days": 90})["alerts"]
    return {alert["rule"] for alert in alerts}


def summarize(per_run, unique, mode):
    precisions = [r["precision"] for r in per_run if r["precision"] is not None]
    recalls = [r["recall"] for r in per_run]
    tp = sum(1 for positive, fired in unique.values() if positive and fired & MODES[mode])
    fn = sum(1 for positive, fired in unique.values() if positive and not fired & MODES[mode])
    fp = sum(1 for positive, fired in unique.values() if not positive and fired & MODES[mode])
    return {
        "unique_items": {"tp": tp, "fp": fp, "fn": fn},
        "precision": round(ratio(tp, tp + fp) or 0, 4),
        "precision_ci95": wilson(tp, tp + fp),
        "recall": round(ratio(tp, tp + fn) or 0, 4),
        "recall_ci95": wilson(tp, tp + fn),
        "per_run_precision_mean": round(statistics.mean(precisions), 4) if precisions else None,
        "per_run_precision_sd": round(statistics.stdev(precisions), 4) if len(precisions) > 1 else None,
        "per_run_recall_mean": round(statistics.mean(recalls), 4),
        "per_run_recall_sd": round(statistics.stdev(recalls), 4),
    }


def main():
    parser = argparse.ArgumentParser(description="Chạy ma trận thí nghiệm")
    parser.add_argument("--collect", type=int, help="Thu mới 3 corpus test, mỗi corpus N chứng thư")
    args = parser.parse_args()

    run_dir, log = create_run("experiments", {"seeds": SEEDS, "targets": TARGETS, "cap": CAP_PER_TECHNIQUE,
                                              "techniques": TECHNIQUES})
    if args.collect:
        for index in range(1, len(SEEDS) + 1):
            count = collect_corpus(args.collect, TEST_CORPUS.format(index), start_back=index * 20000)
            log.info("Corpus test %d: %d chứng thư", index, count)

    corpora, corpora_info = load_disjoint_corpora()
    records = defaultdict(lambda: defaultdict(list))
    unique = defaultdict(dict)
    per_item_correct = defaultdict(dict)
    technique_hits = defaultdict(Counter)
    error_examples = defaultdict(list)
    started = time.perf_counter()

    raw_path = os.path.join(run_dir, "raw_results.csv")
    with open(raw_path, "w", encoding="utf-8", newline="") as raw_file:
        writer = csv.writer(raw_file)
        writer.writerow(["run", "target", "variant", "domain", "is_positive", "group", "rules"])
        for run_index, (seed, (certs, sans)) in enumerate(zip(SEEDS, corpora)):
            for target, given, word in TARGETS:
                items = build_items(target, given, word, seed, sans)
                variants = build_variants(write_config(run_dir, target), run_dir, target)
                for name, detector in variants.items():
                    predictions = {item[0]: predict(detector, item[0]) for item in items}
                    for mode, accepted in MODES.items():
                        c = score(items, predictions, accepted)
                        records[(name, mode)][target].append({
                            "precision": ratio(c["tp"], c["tp"] + c["fp"]),
                            "recall": ratio(c["tp"], c["tp"] + c["fn"]),
                        })
                    for domain, positive, group in items:
                        fired = predictions[domain]
                        key = (target, domain)
                        unique[name][key] = (positive, fired)
                        if name in BASELINES or name == "improved":
                            per_item_correct[name][key] = bool(fired & TYPO_RULES) == positive
                        if positive or fired:
                            writer.writerow([run_index, target, name, domain, positive, group, "|".join(sorted(fired))])
                        if name == "improved":
                            detected = bool(fired & TYPO_RULES)
                            if positive:
                                technique_hits[group]["total"] += 1
                                technique_hits[group]["hit"] += detected
                            if detected != positive and len(error_examples[group]) < 12:
                                error_examples[group].append(domain)
                log.info("Xong run %d, target %s", run_index, target)

    summary = {}
    for (name, mode), by_target in records.items():
        for_all = [r for runs in by_target.values() for r in runs]
        summary.setdefault(name, {})[mode] = {"overall": summarize(for_all, unique[name], mode)}
        for target, runs in by_target.items():
            subset = {k: v for k, v in unique[name].items() if k[0] == target}
            summary[name][mode][target] = summarize(runs, subset, mode)

    keys = per_item_correct["baseline"].keys()
    only_baseline = sum(per_item_correct["baseline"][k] and not per_item_correct["improved"][k] for k in keys)
    only_improved = sum(per_item_correct["improved"][k] and not per_item_correct["baseline"][k] for k in keys)
    mcnemar_all = {}
    for name in BASELINES:
        b = sum(per_item_correct[name][k] and not per_item_correct["improved"][k] for k in keys)
        c = sum(per_item_correct["improved"][k] and not per_item_correct[name][k] for k in keys)
        mcnemar_all[name] = {"only_baseline_correct": b, "only_improved_correct": c, "p_value": mcnemar_exact(b, c)}

    config_path = write_config(run_dir, TARGETS[0][0])
    improved, baseline = CTDetector(config_path), BaselineDetector(config_path)
    baseline.config, baseline.rules = improved.config, improved.rules
    all_certs = [cert for certs, _ in corpora for cert in certs]

    results = {
        "created_at": os.path.basename(run_dir),
        "seeds": SEEDS,
        "corpora": corpora_info,
        "dev_corpus_sha256": sha256_file(CORPUS_PATH),
        "class_balance": {"positives_unique": sum(1 for p, _ in unique["improved"].values() if p),
                          "negatives_unique": sum(1 for p, _ in unique["improved"].values() if not p)},
        "variants": summary,
        "mcnemar_baseline_vs_improved": {"only_baseline_correct": only_baseline, "only_improved_correct": only_improved,
                                         "p_value": mcnemar_exact(only_baseline, only_improved)},
        "mcnemar_improved_vs_each_baseline": mcnemar_all,
        "improved_recall_by_technique": {g: f"{c['hit']}/{c['total']}" for g, c in sorted(technique_hits.items())},
        "improved_error_examples": dict(sorted(error_examples.items())),
        "certificate_rules": {"improved": evaluate_certificate_rules(improved, all_certs),
                              "baseline": evaluate_certificate_rules(baseline, all_certs)},
        "evaluation_seconds": round(time.perf_counter() - started, 1),
    }
    for path in (RESULT_PATH, os.path.join(run_dir, "experiment_results.json")):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
    log.info("Đã lưu kết quả vào %s", os.path.relpath(run_dir, BASE_DIR))


if __name__ == "__main__":
    main()
