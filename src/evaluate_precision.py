"""Đánh giá Precision/Recall của detector trên tập có nhãn.

Dương tính: domain nhái sinh tự động theo từng kỹ thuật.
Âm tính: subdomain hợp lệ, tên tổ chức khác dễ nhầm, và SAN thật lấy từ CT Log.
Vì target là domain giả lập, SAN thật không thể là domain nhái của nó.
"""
import argparse
import hashlib
import json
import os
import random
import re
import tempfile
from collections import Counter, defaultdict
from datetime import datetime

from ct_detector import CONFIG_PATH, CTDetector
from ct_log_reader import BASE_DIR, CTLogReader, load_active_logs

CORPUS_PATH = os.path.join(BASE_DIR, "data", "eval_corpus.jsonl")
RESULT_PATH = os.path.join(BASE_DIR, "data", "evaluation_results.json")
SEED = 29
CAP_PER_TECHNIQUE = 100
THRESHOLDS = [0.75, 0.80, 0.85, 0.90, 0.95]

NEARBY_KEYS = {
    "a": "qs", "b": "vn", "c": "xv", "d": "sf", "e": "wr", "f": "dg", "g": "fh", "h": "gj", "i": "uo",
    "j": "hk", "k": "jl", "l": "k", "m": "n", "n": "bm", "o": "ip", "p": "o", "q": "wa", "r": "et",
    "s": "ad", "t": "ry", "u": "yi", "v": "cb", "w": "qe", "x": "zc", "y": "tu", "z": "x",
}
VISUAL_SWAPS = {"i": ["1", "l"], "l": ["1", "i"], "o": ["0"], "e": ["3"], "s": ["5"]}
CYRILLIC = {"a": "а", "c": "с", "e": "е", "o": "о", "p": "р", "i": "і"}
KEYWORDS = ["login", "secure", "verify", "account", "support", "payment", "portal", "update"]
OTHER_SUFFIXES = ["com", "net", "org", "vn", "net.vn", "info", "xyz", "co"]
ATTACKER_DOMAINS = ["secure-login.net", "verify-account.xyz", "cdn-host.top"]
OTHER_NAMES = ["an", "binh", "cuong", "dung", "hai", "hung", "khanh", "lan", "linh", "long", "minh", "nam",
               "ninh", "phuc", "quang", "son", "tam", "thanh", "thinh", "trung", "tuan", "viet", "xuan"]
OTHER_WORDS = ["group", "tech", "land", "phat", "soft", "media", "food", "travel"]
COMPANY_WORDS = ["company", "mycompany", "thecompany", "newcompany", "bigcompany"]
SPOOFED_ISSUERS = ["Rogue Fake CA Corp", "Not Let's Encrypt Fake CA", "O=Fake Let's Encrypt,C=US",
                   "CN=Let's Encrypt,O=Rogue,C=US", "OU=DigiCert Inc,O=Evil Ltd", "O=DigiCert Inc Fake", ""]


def generate_positives(label, suffix, target_domain):
    """Sinh domain nhái theo từng kỹ thuật; kết quả xác định nhờ seed cố định"""
    groups = defaultdict(set)
    for i, ch in enumerate(label):
        groups["typo_omission"].add(label[:i] + label[i + 1:])
        groups["typo_repetition"].add(label[:i] + ch + label[i:])
        if i < len(label) - 1 and ch != label[i + 1]:
            groups["typo_transposition"].add(label[:i] + label[i + 1] + ch + label[i + 2:])
        for key in NEARBY_KEYS.get(ch, ""):
            groups["typo_nearby_key"].add(label[:i] + key + label[i + 1:])
        for swap in VISUAL_SWAPS.get(ch, []):
            groups["homoglyph_ascii"].add(label[:i] + swap + label[i + 1:])
        if ch == "m":
            groups["homoglyph_ascii"].add(label[:i] + "rn" + label[i + 1:])
        if ch in CYRILLIC:
            fake = label[:i] + CYRILLIC[ch] + label[i + 1:]
            groups["homoglyph_unicode"].add(fake)
            groups["homoglyph_punycode"].add(fake.encode("idna").decode("ascii"))
        if 0 < i:
            groups["hyphen_insertion"].add(label[:i] + "-" + label[i:])

    labelled = defaultdict(set)
    for group, labels in groups.items():
        labelled[group] = {f"{value}.{suffix}" for value in labels if value != label}

    labelled["tld_swap"] = {f"{label}.{s}" for s in OTHER_SUFFIXES if s != suffix}
    for word in KEYWORDS:
        for tld in {suffix, "com"}:
            labelled["combosquatting"] |= {f"{label}-{word}.{tld}", f"{word}-{label}.{tld}", f"{label}{word}.{tld}"}
    for attacker in ATTACKER_DOMAINS:
        labelled["subdomain_embedding"] |= {f"{target_domain}.{attacker}", f"{label}.{attacker}",
                                            f"login.{label}.{attacker}"}
    for value in sorted(groups["homoglyph_ascii"]):
        labelled["subdomain_of_lookalike"] |= {f"www.{value}.{suffix}", f"login.{value}.{suffix}"}
    return labelled


def generate_hard_negatives(label, suffix, target_domain):
    """Tên tổ chức khác dễ nhầm. Mẫu tên chỉ áp dụng cho target dạng <tên riêng>company."""
    groups = defaultdict(set)
    for sub in ["www", "api", "mail", "admin", "cdn", "vpn", "login", "a.b.c"]:
        groups["legit_subdomain"].add(f"{sub}.{target_domain}")
    groups["legit_subdomain"].add(target_domain)

    match = re.fullmatch(r"([a-z]+)(company)", label)
    if match:
        given = match.group(1)
        for name in OTHER_NAMES:
            if name != given:
                groups["other_org_name"].add(f"{name}company.{suffix}")
        for word in OTHER_WORDS:
            groups["other_org_same_prefix"].add(f"{given}{word}.{suffix}")
    for word in COMPANY_WORDS:
        groups["generic_word"].add(f"{word}.{suffix}")
    return groups


def collect_corpus(count, path=CORPUS_PATH, start_back=None):
    logs = load_active_logs()
    with tempfile.TemporaryDirectory() as temp_dir:
        reader = CTLogReader(logs, checkpoint_path=os.path.join(temp_dir, "cp.json"),
                             start_back=start_back or max(count, 5000))
        stream = reader.iter_certificates(600)
        collected = 0
        with open(path, "w", encoding="utf-8") as f:
            for cert in stream:
                f.write(json.dumps({"issuer": cert["issuer"], "san": cert["san"],
                                    "validity_days": cert["validity_days"],
                                    "not_before": cert["not_before"]}, ensure_ascii=False) + "\n")
                collected += 1
                if collected >= count:
                    break
        stream.close()
    return collected


def load_corpus():
    with open(CORPUS_PATH, "rb") as f:
        raw = f.read()
    certs = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    return certs, hashlib.sha256(raw).hexdigest()


def predict(detector, domain):
    """Domain được xét độc lập với CA hợp lệ để chỉ đánh giá rule tên miền nhái"""
    result = detector.analyze_certificate({"san": [domain], "issuer": "O=Let's Encrypt", "validity_days": 90})
    return {alert["rule"] for alert in result["alerts"]}


def metrics(tp, fp, fn, tn):
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * precision * recall / (precision + recall) if precision and recall else None
    round4 = lambda v: round(v, 4) if v is not None else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round4(precision), "recall": round4(recall), "f1": round4(f1)}


def evaluate_domains(detector, dataset, modes):
    """modes: tên chế độ -> tập rule được tính là phát hiện dương tính"""
    outcome = {}
    predictions = {item: predict(detector, item[0]) for item in dataset}
    for mode, accepted in modes.items():
        counts = Counter()
        positives, negatives = Counter(), Counter()
        hits, flagged = Counter(), Counter()
        examples = defaultdict(list)
        for item, fired in predictions.items():
            domain, is_positive, group = item
            detected = bool(fired & accepted)
            (positives if is_positive else negatives)[group] += 1
            if is_positive:
                counts["tp" if detected else "fn"] += 1
                hits[group] += detected
                if not detected and len(examples[group]) < 5:
                    examples[group].append(domain)
            else:
                counts["fp" if detected else "tn"] += 1
                flagged[group] += detected
                if detected and len(examples[group]) < 15:
                    examples[group].append(domain)
        outcome[mode] = {
            **metrics(counts["tp"], counts["fp"], counts["fn"], counts["tn"]),
            "recall_by_technique": {g: f"{hits[g]}/{n}" for g, n in sorted(positives.items())},
            "false_alarms_by_group": {g: f"{flagged[g]}/{n}" for g, n in sorted(negatives.items())},
            "examples_missed_or_false_alarm": {g: v for g, v in sorted(examples.items())},
        }
    return outcome


def evaluate_certificate_rules(detector, certs):
    """Kiểm tra rule CA và thời hạn trên SAN của target; nhãn CA độc lập với cách so khớp của detector"""
    domain = detector.target_domain
    approved = detector.config["approved_issuers"]
    brands = [name.split()[0].casefold() for name in approved]
    real_orgs = set()
    for cert in certs:
        match = re.search(r"(?:^|,)O=((?:[^,\\]|\\.)*)", cert["issuer"])
        if match and not any(brand in match.group(1).casefold() for brand in brands):
            real_orgs.add(match.group(1))

    issuer_cases = [(f"CN=X,O={org},C=US", True) for org in sorted(real_orgs)]
    issuer_cases += [(issuer, True) for issuer in SPOOFED_ISSUERS]
    for name in approved:
        issuer_cases += [(name, False), (f"C=US, O={name}, CN=R1", False), (f"CN=R1,O={name},C=US", False)]

    def fires(cert, rule):
        return any(a["rule"] == rule for a in detector.analyze_certificate(cert)["alerts"])

    counts = Counter()
    for issuer, expected in issuer_cases:
        got = fires({"san": [domain], "issuer": issuer, "validity_days": 90}, "UNAPPROVED_ISSUER")
        counts[("tp" if got else "fn") if expected else ("fp" if got else "tn")] += 1
    issuer_result = metrics(counts["tp"], counts["fp"], counts["fn"], counts["tn"])

    limit = detector.rules["max_validity_days"]
    counts = Counter()
    for days in [1, 7, 47, 90, limit - 1, limit, limit + 1, 365, 398, 825]:
        expected = days > limit
        got = fires({"san": [domain], "issuer": "O=Let's Encrypt", "validity_days": days}, "EXCESSIVE_VALIDITY")
        counts[("tp" if got else "fn") if expected else ("fp" if got else "tn")] += 1
    validity_result = metrics(counts["tp"], counts["fp"], counts["fn"], counts["tn"])
    return {"UNAPPROVED_ISSUER": issuer_result, "EXCESSIVE_VALIDITY": validity_result}


def build_dataset(detector, certs):
    random.seed(SEED)
    target = detector.target_domain
    label = detector.target_label
    suffix = target[len(label) + 1:]

    negatives = generate_hard_negatives(label, suffix, target)
    reserved = {d for values in negatives.values() for d in values}
    dataset = set()
    for group, values in generate_positives(label, suffix, target).items():
        candidates = sorted(values - reserved - {target})
        random.shuffle(candidates)
        dataset |= {(domain, True, group) for domain in candidates[:CAP_PER_TECHNIQUE]}
    for group, values in negatives.items():
        dataset |= {(domain, False, group) for domain in values}

    generated = {item[0] for item in dataset}
    real_sans = {san.strip().lower() for cert in certs for san in cert["san"]} - generated
    dataset |= {(san, False, "real_ct_san") for san in real_sans if san}
    return dataset


def main():
    parser = argparse.ArgumentParser(description="Đánh giá Precision/Recall của CT detector")
    parser.add_argument("--collect", type=int, help="Thu mới N chứng thư thật vào eval_corpus.jsonl")
    parser.add_argument("--config", default=CONFIG_PATH)
    parser.add_argument("--output", default=RESULT_PATH)
    args = parser.parse_args()

    if args.collect:
        print(f"[+] Đã thu {collect_corpus(args.collect)} chứng thư thật")
    if not os.path.exists(CORPUS_PATH):
        raise SystemExit("Chưa có corpus. Hãy chạy: python src/evaluate_precision.py --collect 20000")

    detector = CTDetector(args.config)
    certs, corpus_hash = load_corpus()
    dataset = build_dataset(detector, certs)

    high_and_critical = {"TYPOSQUATTING_DETECTED"}
    all_alerts = high_and_critical | {"SIMILAR_DOMAIN"}
    configured = detector.rules["typosquatting_threshold"]
    evaluation = evaluate_domains(detector, dataset, {"high_and_critical": high_and_critical, "all_alerts": all_alerts})

    sweep = {}
    for threshold in THRESHOLDS:
        detector.rules["typosquatting_threshold"] = threshold
        result = evaluate_domains(detector, dataset, {"all_alerts": all_alerts})["all_alerts"]
        sweep[str(threshold)] = {k: result[k] for k in ("tp", "fp", "fn", "tn", "precision", "recall", "f1")}
    detector.rules["typosquatting_threshold"] = configured

    results = {
        "created_at": datetime.now().isoformat(),
        "target_domain": detector.target_domain,
        "threshold": configured,
        "corpus": {"certificates": len(certs), "sha256": corpus_hash},
        "dataset": {"positives": sum(1 for i in dataset if i[1]), "negatives": sum(1 for i in dataset if not i[1])},
        "domain_detection": evaluation,
        "threshold_sweep": sweep,
        "certificate_rules": evaluate_certificate_rules(detector, certs),
    }
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
