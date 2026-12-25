"""Vẽ các hình cho báo cáo từ các file kết quả có sẵn trong data/ và runs/.

Chạy: python scripts/make_figures.py
Đầu ra: docs/figures/h*.png (200 dpi). Không cần mạng, không chạy lại thí nghiệm.
"""
import collections
import csv
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
OUT = os.path.join(ROOT, "docs", "figures")
RAW = os.path.join(ROOT, "runs", "20261205_112848_experiments", "raw_results.csv")

# Bảng màu tham chiếu (thứ tự cố định), mực chữ và lưới
S1, S2, S3 = "#257de0", "#f47230", "#00b894"
INK, INK2, GRID, SURF = "#191919", "#666666", "#e6e6e6", "#ffffff"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "text.color": INK,
    "axes.edgecolor": GRID, "axes.labelcolor": INK2, "axes.titlesize": 11,
    "axes.titleweight": "bold", "axes.titlecolor": INK, "axes.titlelocation": "left",
    "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False,
    "axes.spines.right": False, "axes.grid": True, "grid.color": GRID,
    "grid.linewidth": 0.8, "axes.axisbelow": True, "legend.frameon": False,
    "figure.facecolor": SURF, "axes.facecolor": SURF, "savefig.dpi": 200,
})


def load(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        return json.load(f)


def save(fig, name):
    os.makedirs(OUT, exist_ok=True)
    fig.savefig(os.path.join(OUT, name), bbox_inches="tight")
    plt.close(fig)
    print("Đã vẽ", name)


def pct(x):
    return f"{x * 100:.1f}%".replace(".", ",")


def h1_pipeline():
    fig, ax = plt.subplots(figsize=(10, 2.6))
    ax.set_axis_off()
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 2.6)
    steps = [
        ("Danh sách log\ncủa Google", "chọn log usable"),
        ("Bộ đọc CT Log", "get-sth, get-entries\nmỗi log một luồng"),
        ("Parse và loại trùng", "SAN, issuer, thời hạn\nkhóa (issuer, serial)"),
        ("Bộ phát hiện", "Rule 1–4\nmức cảnh báo"),
        ("SQLite và\ncảnh báo", "cert_logs, alerts"),
    ]
    w, gap = 1.62, 0.43
    for i, (title, sub) in enumerate(steps):
        x = 0.1 + i * (w + gap)
        accent = i == 3
        ax.add_patch(FancyBboxPatch((x, 0.7), w, 1.4, boxstyle="round,pad=0.02,rounding_size=0.12",
                                    fc="#eaf2fc" if accent else "#f5f5f5",
                                    ec=S1 if accent else "#bdbdbd", lw=1.4))
        ax.text(x + w / 2, 1.68, title, ha="center", va="center", fontsize=10, fontweight="bold", color=INK)
        ax.text(x + w / 2, 1.05, sub, ha="center", va="center", fontsize=8.5, color=INK2)
        if i < len(steps) - 1:
            ax.annotate("", xy=(x + w + gap - 0.04, 1.4), xytext=(x + w + 0.04, 1.4),
                        arrowprops=dict(arrowstyle="-|>", color=INK2, lw=1.4))
    ax.text(0.1, 0.25, "Checkpoint 30 giây; chỉ lưu chứng thư liên quan đến tổ chức hoặc sinh cảnh báo.",
            fontsize=8.5, color=INK2)
    save(fig, "h1_pipeline.png")


def h2_ca_share():
    rep = load("paper_reproduction.json")
    big = ["Amazon", "DigiCert", "Google Trust Services", "Let's Encrypt", "Microsoft", "ZeroSSL"]
    rows = []
    for ca in big + ["Khác"]:
        vals = []
        for c in rep["per_corpus"]:
            s = c["share"]
            vals.append(s.get(ca, 0) if ca != "Khác" else sum(v for k, v in s.items() if k not in big))
        rows.append((ca, sum(vals) / len(vals), min(vals), max(vals)))
    fig, ax = plt.subplots(figsize=(7.5, 3.4))
    names = [r[0] for r in rows][::-1]
    means = [r[1] for r in rows][::-1]
    lo = [r[1] - r[2] for r in rows][::-1]
    hi = [r[3] - r[1] for r in rows][::-1]
    ax.barh(names, means, color=S1, height=0.55, xerr=[lo, hi],
            error_kw=dict(ecolor=INK2, lw=1, capsize=3))
    for y, (m, h) in enumerate(zip(means, hi)):
        ax.text(m + h + 0.006, y, pct(m), va="center", fontsize=9, color=INK)
    ax.set_xlim(0, 0.42)
    ax.xaxis.set_major_formatter(lambda v, _: f"{v * 100:.0f}%")
    ax.grid(axis="y", visible=False)
    ax.set_title("Tỷ trọng CA trong 3 corpus test (45.000 chứng thư)")
    ax.set_xlabel("Tỷ trọng trung bình; vạch ngang là thấp nhất – cao nhất của 3 corpus")
    save(fig, "h2_ty_trong_ca.png")


def h3_dedup():
    corp = load("experiment_results.json")["corpora"]
    labels = [f"Corpus {i + 1}" for i in range(len(corp))]
    a = [c["unique_sans"] for c in corp]
    b = [c["sans_after_dedup"] for c in corp]
    fig, ax = plt.subplots(figsize=(7, 3.2))
    x = range(len(labels))
    w = 0.36
    ax.bar([i - w / 2 - 0.01 for i in x], a, w, color=S1, label="SAN duy nhất trong corpus")
    ax.bar([i + w / 2 + 0.01 for i in x], b, w, color=S2, label="Còn lại sau khi loại SAN đã gặp")
    for i in x:
        ax.text(i - w / 2 - 0.01, a[i] + 250, f"{a[i]:,}".replace(",", "."), ha="center", fontsize=8.5)
        ax.text(i + w / 2 + 0.01, b[i] + 250, f"{b[i]:,}".replace(",", "."), ha="center", fontsize=8.5)
    ax.set_xticks(list(x), labels)
    ax.set_ylim(0, max(a) * 1.12)
    ax.yaxis.set_major_formatter(lambda v, _: f"{v:,.0f}".replace(",", "."))
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=2, fontsize=8.5)
    ax.set_title(f"Loại trùng chéo giữa dữ liệu phát triển và các corpus test: còn {sum(b):,} SAN".replace(",", "."))
    save(fig, "h3_loai_trung.png")


def h4_precision_recall():
    v = load("experiment_results.json")["variants"]
    bars = [("B1\nbaseline chính", v["baseline"]["all_alerts"]["overall"], S1),
            ("B2\ntừ khóa", v["baseline_keyword"]["all_alerts"]["overall"], S1),
            ("B3\nkhoảng cách", v["baseline_edit_distance"]["all_alerts"]["overall"], S1),
            ("Cải tiến,\nmọi mức", v["improved"]["all_alerts"]["overall"], S2),
            ("Cải tiến,\nHIGH + CRITICAL", v["improved"]["high_and_critical"]["overall"], S3)]
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.6), sharey=True)
    for ax, metric, title in zip(axes, ["precision", "recall"], ["Precision của cảnh báo", "Recall"]):
        for i, (name, m, c) in enumerate(bars):
            val, (lo, hi) = m[metric], m[metric + "_ci95"]
            ax.bar(i, val, 0.62, color=c)
            ax.errorbar(i, val, yerr=[[val - lo], [hi - val]], color=INK, lw=1, capsize=4)
            ax.text(i, hi + 0.015, pct(val), ha="center", fontsize=8)
        ax.set_xticks(range(len(bars)), [b[0] for b in bars], fontsize=7.5)
        ax.set_ylim(0, 1.1)
        ax.yaxis.set_major_formatter(lambda y, _: f"{y * 100:.0f}%")
        ax.grid(axis="x", visible=False)
        ax.set_title(title)
    fig.text(0.01, -0.1, "Tập test, 934 mẫu dương tính, 3 tổ chức × 3 lần chạy. Xanh: ba baseline; cam và lục: bản cải tiến. Vạch đen: khoảng tin cậy Wilson 95%.",
             fontsize=8.5, color=INK2)
    save(fig, "h4_precision_recall.png")


def h5_ablation():
    v = load("experiment_results.json")["variants"]
    order = [("improved", "Không tắt"), ("ablation_no_tld_swap", "Tắt đổi hậu tố"),
             ("ablation_no_homoglyph", "Tắt homoglyph"), ("ablation_no_combosquatting", "Tắt ghép thương hiệu"),
             ("ablation_no_subdomain_embedding", "Tắt giấu trong subdomain"),
             ("ablation_no_common_typo", "Tắt lỗi gõ phổ biến"), ("ablation_no_similarity", "Tắt tương đồng chuỗi")]
    names = [o[1] for o in order][::-1]
    r_all = [v[k]["all_alerts"]["overall"]["recall"] for k, _ in order][::-1]
    r_hc = [v[k]["high_and_critical"]["overall"]["recall"] for k, _ in order][::-1]
    fig, ax = plt.subplots(figsize=(8, 4))
    y = range(len(names))
    h = 0.36
    ax.barh([i + h / 2 + 0.01 for i in y], r_all, h, color=S1, label="Recall, mọi mức cảnh báo")
    ax.barh([i - h / 2 - 0.01 for i in y], r_hc, h, color=S2, label="Recall, chỉ HIGH + CRITICAL")
    for i in y:
        ax.text(r_all[i] + 0.01, i + h / 2 + 0.01, pct(r_all[i]), va="center", fontsize=8)
        ax.text(r_hc[i] + 0.01, i - h / 2 - 0.01, pct(r_hc[i]), va="center", fontsize=8)
    ax.set_yticks(list(y), names)
    ax.set_xlim(0, 1.13)
    ax.xaxis.set_major_formatter(lambda x, _: f"{x * 100:.0f}%")
    ax.grid(axis="y", visible=False)
    ax.legend(loc="lower right", fontsize=8.5)
    ax.set_title("Ablation: tắt lần lượt từng kỹ thuật của Rule 4")
    save(fig, "h5_ablation.png")


def per_run_scores():
    cells = collections.defaultdict(lambda: [0, 0, 0])
    with open(RAW, encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["variant"] not in ("baseline", "improved"):
                continue
            c = cells[(r["variant"], r["run"], r["target"])]
            alerted = bool(r["rules"])
            if r["is_positive"] == "True":
                c[0 if alerted else 2] += 1
            elif alerted:
                c[1] += 1
    out = collections.defaultdict(lambda: {"precision": [], "recall": []})
    for (variant, _, _), (tp, fp, fn) in cells.items():
        out[variant]["precision"].append(tp / (tp + fp) if tp + fp else 1.0)
        out[variant]["recall"].append(tp / (tp + fn))
    return out


def h6_stability():
    s = per_run_scores()
    fig, axes = plt.subplots(1, 2, figsize=(8.5, 3.2), sharey=True)
    for ax, metric, title in zip(axes, ["precision", "recall"], ["Precision", "Recall"]):
        for i, (variant, name, c) in enumerate([("baseline", "Baseline", S1), ("improved", "Cải tiến", S2)]):
            vals = sorted(s[variant][metric])
            xs = [i + (k - (len(vals) - 1) / 2) * 0.045 for k in range(len(vals))]
            ax.scatter(xs, vals, s=46, color=c, edgecolor=SURF, linewidth=1.5, zorder=3)
            mean = sum(vals) / len(vals)
            ax.hlines(mean, i - 0.28, i + 0.28, color=INK, lw=1.4, zorder=4)
            ax.text(i + 0.31, mean, pct(mean), va="center", fontsize=8.5)
        ax.set_xticks([0, 1], ["Baseline", "Cải tiến"])
        ax.set_xlim(-0.5, 1.7)
        ax.set_ylim(0.6, 1.03)
        ax.yaxis.set_major_formatter(lambda y, _: f"{y * 100:.0f}%")
        ax.grid(axis="x", visible=False)
        ax.set_title(title)
    fig.text(0.01, -0.06, "Mỗi chấm là một ô (tổ chức × lần chạy), 9 ô cho mỗi bộ phát hiện; vạch đen là trung bình.",
             fontsize=8.5, color=INK2)
    save(fig, "h6_on_dinh.png")


def h7_throughput():
    b = load("benchmark_results.json")["aggregate"]
    rows = [("Parse chứng thư", "parse_only_per_sec"), ("Bộ phát hiện cải tiến", "improved_detector_per_sec"),
            ("Baseline", "baseline_detector_per_sec"), ("Parse + phát hiện", "parse_plus_detector_per_sec"),
            ("Ghi SQLite", "sqlite_store_all_per_sec")][::-1]
    means = [b[k]["mean"] for _, k in rows]
    sds = [b[k]["sd"] for _, k in rows]
    fig, ax = plt.subplots(figsize=(8, 3.3))
    ax.barh([r[0] for r in rows], means, xerr=sds, color=S1, height=0.55,
            error_kw=dict(ecolor=INK2, lw=1, capsize=3))
    for i, m in enumerate(means):
        ax.text(m * 1.25, i, f"{m:,.0f}/s".replace(",", "."), va="center", fontsize=8.5)
    rate = b["observed_entries_per_sec"]["mean"]
    ax.axvline(rate, color=S2, lw=2, label=f"Tốc độ log thật sinh ra, ~{rate:.0f} entry/s")
    ax.legend(loc="lower right", fontsize=8.5, frameon=False)
    ax.set_xscale("log")
    ax.set_xlim(80, 3e6)
    ax.grid(axis="y", visible=False)
    ax.set_xlabel("Chứng thư mỗi giây (thang log), trung bình ± độ lệch chuẩn của 3 lần chạy")
    ax.set_title("Throughput theo từng bước xử lý")
    save(fig, "h7_throughput.png")


def h8_time_to_detect():
    runs = load("benchmark_results.json")["runs"]
    per = collections.defaultdict(list)
    for r in runs:
        for log, st in r["live"]["per_log_time_to_detect_seconds"].items():
            per[log].append(st["median"])
    logs = sorted(per, key=lambda k: sum(per[k]) / len(per[k]))
    fig, ax = plt.subplots(figsize=(8, 3.6))
    for i, log in enumerate(logs):
        vals = per[log]
        m = sum(vals) / len(vals)
        ax.hlines(i, 0, m, color=GRID, lw=2.5, zorder=1)
        ax.scatter(vals, [i] * len(vals), s=34, color=S1, edgecolor=SURF, linewidth=1.2, zorder=3)
        ax.text(max(vals) + 6, i, f"{m:.0f} s", va="center", fontsize=8.5)
    ax.set_yticks(range(len(logs)), logs, fontsize=8.5)
    ax.set_xlim(0, max(max(v) for v in per.values()) * 1.15)
    ax.grid(axis="y", visible=False)
    ax.set_xlabel("Trung vị time-to-detect (giây); mỗi chấm là một lần chạy 120 giây")
    ax.set_title("Time-to-detect phụ thuộc chủ yếu vào từng log")
    save(fig, "h8_time_to_detect.png")


S4 = "#f2a600"
BASELINE_NAMES = {"baseline": "B1, baseline chính", "baseline_keyword": "B2, từ khóa",
                  "baseline_edit_distance": "B3, khoảng cách"}


def h9_bootstrap_forest():
    """Chênh lệch (cải tiến − baseline) kèm CI 95% bootstrap ghép cặp"""
    comps = load("bootstrap_results.json")["comparisons"]
    names = list(BASELINE_NAMES)
    fig, axes = plt.subplots(1, 3, figsize=(11, 2.9), sharey=True)
    for ax, metric, title in zip(axes, ["precision", "recall", "f1"], ["ΔPrecision", "ΔRecall", "ΔF1"]):
        for i, name in enumerate(names):
            c = comps[name][metric]
            lo, hi = c["ci95"]
            ax.hlines(i, lo, hi, color=INK, lw=1.4)
            ax.scatter([c["delta"]], [i], s=40, color=S1, zorder=3, edgecolor=SURF, linewidth=1)
            p = c["p_bootstrap"]
            ptxt = "p < 0,001" if isinstance(p, str) else f"p = {p:.3f}".replace(".", ",")
            ax.text(c["delta"], i - 0.24, f"{c['delta'] * 100:+.2f} điểm %, {ptxt}".replace(".", ","),
                    fontsize=7.5, ha="center", color=INK)
        ax.axvline(0, color=INK2, lw=1, ls="--")
        ax.set_yticks(range(len(names)), [BASELINE_NAMES[n] for n in names], fontsize=8.5)
        ax.set_ylim(-0.6, len(names) - 0.5)
        ax.invert_yaxis()
        ax.xaxis.set_major_formatter(lambda x, _: "0" if abs(x) < 1e-9 else f"{x * 100:+g}".replace(".", ","))
        ax.grid(axis="y", visible=False)
        ax.set_title(title)
        los = [comps[n][metric]["ci95"][0] for n in names] + [0]
        his = [comps[n][metric]["ci95"][1] for n in names] + [0]
        pad = 0.35 * (max(his) - min(los))
        ax.set_xlim(min(los) - pad, max(his) + pad)
    fig.text(0.01, -0.06, "Cải tiến trừ baseline, đơn vị điểm phần trăm. Chấm: chênh lệch quan sát; vạch: CI 95% "
             "bootstrap ghép cặp (2.000 lần, seed 2026). Bên phải đường đứt là bản cải tiến tốt hơn.",
             fontsize=8.5, color=INK2)
    fig.tight_layout()
    save(fig, "h9_bootstrap.png")


def h10_confusion():
    v = load("experiment_results.json")
    neg = v["class_balance"]["negatives_unique"]
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.6))
    for ax, (key, title) in zip(axes, [("baseline", "B1, baseline chính"), ("improved", "Bản cải tiến, mọi mức")]):
        u = v["variants"][key]["all_alerts"]["overall"]["unique_items"]
        tp, fp, fn = u["tp"], u["fp"], u["fn"]
        tn = neg - fp
        cells = [[tn, fp], [fn, tp]]
        rows = [tn + fp, fn + tp]
        for r in range(2):
            for c in range(2):
                share = cells[r][c] / rows[r]
                correct = r == c
                ax.add_patch(plt.Rectangle((c, 1 - r), 0.97, 0.97, color=S1 if correct else S2,
                                           alpha=0.15 + 0.75 * share if correct else min(1, 0.15 + 6 * share)))
                ax.text(c + 0.485, 1 - r + 0.55, f"{cells[r][c]:,}".replace(",", "."), ha="center", fontsize=13,
                        fontweight="bold", color=INK)
                ax.text(c + 0.485, 1 - r + 0.3, f"{share * 100:.2f}% của hàng".replace(".", ","), ha="center",
                        fontsize=8, color=INK)
        ax.set_xlim(0, 2)
        ax.set_ylim(0, 2)
        ax.set_xticks([0.485, 1.485], ["Dự đoán: không nhái", "Dự đoán: nhái"], fontsize=8.5)
        ax.set_yticks([1.485, 0.485], ["Thật: không nhái", "Thật: nhái"], fontsize=8.5)
        ax.grid(False)
        ax.tick_params(length=0)
        for s in ax.spines.values():
            s.set_visible(False)
        ax.set_title(title)
    fig.text(0.01, -0.04, "Tập test: 934 mẫu dương tính, 118.919 mẫu âm tính (mẫu duy nhất). Xanh: dự đoán đúng; "
             "cam: dự đoán sai. Độ đậm theo tỷ lệ trong hàng.", fontsize=8.5, color=INK2)
    fig.tight_layout()
    save(fig, "h10_ma_tran_nham_lan.png")


def read_corpus(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def h11_split_distribution():
    """Phân phối thời hạn và số SAN mỗi chứng thư theo từng phần của CTMon-VN-2026"""
    parts = [("dev", "eval_corpus.jsonl", S1), ("test-1", "test_corpus_1.jsonl", S2),
             ("test-2", "test_corpus_2.jsonl", S3), ("test-3", "test_corpus_3.jsonl", S4)]
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.6))
    for label, fname, color in parts:
        certs = read_corpus(fname)
        for ax, values in zip(axes, [[c.get("validity_days") or 0 for c in certs], [len(c["san"]) for c in certs]]):
            xs = sorted(values)
            ys = [(i + 1) / len(xs) for i in range(len(xs))]
            ax.step(xs, ys, where="post", color=color, lw=2, label=f"{label} (n={len(xs):,})".replace(",", "."))
    axes[0].set_xscale("log")
    axes[0].set_xlabel("Thời hạn chứng thư (ngày, thang log)")
    axes[0].set_title("Thời hạn chứng thư")
    axes[1].set_xscale("log")
    axes[1].set_xlabel("Số SAN mỗi chứng thư (thang log)")
    axes[1].set_title("Số SAN mỗi chứng thư")
    for ax in axes:
        ax.set_ylabel("Tỷ lệ tích lũy (ECDF)")
        ax.yaxis.set_major_formatter(lambda y, _: f"{y * 100:.0f}%")
    axes[1].legend(loc="lower right", fontsize=8.5)
    fig.text(0.01, -0.04, "Bốn đường gần như trùng nhau: các phần dev và test cùng phân phối, nên khác biệt kết quả "
             "không đến từ việc một phần dữ liệu khác hẳn các phần còn lại.", fontsize=8.5, color=INK2)
    fig.tight_layout()
    save(fig, "h11_phan_phoi_theo_tap.png")


def h12_related_works():
    """Dòng thời gian 13 công trình khảo sát theo nhóm (mục 2.4)"""
    groups = ["Hệ sinh thái CT", "Đo lường cấp nhầm", "Độ tin cậy monitor", "Tên miền nhái",
              "Phát hiện lừa đảo từ CT", "Mặt trái của tính công khai", "Bài báo nền và đồ án"]
    # số trong ngoặc là tài liệu tham khảo; công trình không có trong danh mục ghi tên tác giả
    works = [(0, 2014, "Laurie"), (0, 2018, "[7]"), (0, 2019, "Stark"), (0, 2021, "Stark; RFC 9162"),
             (1, 2018, "[8]"), (2, 2019, "[9]"), (2, 2024, "Sun"), (3, 2017, "Kintis"), (3, 2019, "Roberts; Quinkert"),
             (4, 2021, "[10]"), (4, 2022, "AlSabah"), (5, 2018, "[7]"), (5, 2023, "Pletinckx")]
    fig, ax = plt.subplots(figsize=(10, 3.8))
    for g, year, label in works:
        ax.scatter(year, g, s=60, color=S1, edgecolor=SURF, linewidth=1.2, zorder=3)
        ax.text(year, g - 0.32, label, ha="center", fontsize=8, color=INK)
    ax.scatter(2025, 6, s=70, color=S2, marker="D", zorder=3)
    ax.text(2025, 6 - 0.32, "[1]", ha="center", fontsize=8, color=INK)
    ax.scatter(2026, 6, s=70, color=S3, marker="s", zorder=3)
    ax.text(2026, 6 - 0.32, "DT029", ha="center", fontsize=8, color=INK)
    ax.set_yticks(range(len(groups)), groups, fontsize=8.5)
    ax.set_ylim(-0.7, len(groups) - 0.4)
    ax.invert_yaxis()
    ax.set_xlim(2013, 2027)
    ax.set_xticks(range(2014, 2027, 2))
    ax.grid(axis="y", visible=False)
    ax.set_title("Các công trình liên quan theo năm công bố và nhóm chủ đề")
    fig.tight_layout()
    save(fig, "h12_cong_trinh.png")


if __name__ == "__main__":
    for fn in (h1_pipeline, h2_ca_share, h3_dedup, h4_precision_recall, h5_ablation,
               h6_stability, h7_throughput, h8_time_to_detect, h9_bootstrap_forest, h10_confusion,
               h11_split_distribution, h12_related_works):
        fn()
