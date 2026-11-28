"""Tính Precision / Recall / F1 / FPR cho từng detector x ngôn ngữ x loại.

- SAST: results/sast/<detector>_<lang>_<cat>.jsonl
- LLM : results/<lang>_<cat>_analysis.jsonl (định dạng của analyze_with_qwen.py)

Hai cách đếm (Q2a):
    full   : toàn bộ mẫu detector đó đã chấm
    common : chỉ các _sample_key mà MỌI detector đều có (để so công bằng với LLM)

Xuất bảng ra màn hình + results/sast/metrics.csv.
    python scripts/sast/evaluate.py
"""
import csv
import json
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
SAST_DIR = ROOT / "results" / "sast"
LLM_DIR = ROOT / "results"
LANGS = ["java", "php", "c#"]
CATS = ["sqli", "xss", "cmdi"]


def load(path, pred_fn):
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                out[r["_sample_key"]] = (int(r["label"]), pred_fn(r))
    return out


def preds_for(lang, cat):
    d = {}
    for p in sorted(SAST_DIR.glob(f"*_{lang}_{cat}.jsonl")):
        det = p.name[: -len(f"_{lang}_{cat}.jsonl")]
        d[det] = load(p, lambda r: int(r["predicted_label"]))
        d[det + "_any"] = load(p, lambda r: int(r["predicted_label_any"]))
    p = LLM_DIR / f"{lang}_{cat}_analysis.jsonl"
    if p.exists():
        d["llm_qwen_zs"] = load(p, lambda r: int(bool(r["llm_analysis"]["vulnerable"])))
    return d


def metrics(pairs):
    tp = sum(1 for y, p in pairs if y == 1 and p == 1)
    fp = sum(1 for y, p in pairs if y == 0 and p == 1)
    fn = sum(1 for y, p in pairs if y == 1 and p == 0)
    tn = sum(1 for y, p in pairs if y == 0 and p == 0)
    pr = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * pr * rc / (pr + rc) if pr + rc else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return dict(n=len(pairs), tp=tp, fp=fp, fn=fn, tn=tn,
                precision=round(pr, 3), recall=round(rc, 3), f1=round(f1, 3), fpr=round(fpr, 3))


def main():
    rows = []
    for lang in LANGS:
        for cat in CATS:
            d = preds_for(lang, cat)
            if not d:
                continue
            # "common" = giao của các detector CHÍNH (bỏ biến thể _any, cùng mẫu với bản gốc)
            common = set.intersection(*(set(v) for k, v in d.items() if not k.endswith("_any")))
            for det, v in d.items():
                for scope, keys in (("full", v.keys()), ("common", common)):
                    m = metrics([v[k] for k in keys])
                    rows.append(dict(language=lang, category=cat, detector=det, scope=scope, **m))

    SAST_DIR.mkdir(parents=True, exist_ok=True)
    with open(SAST_DIR / "metrics.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    hdr = f"{'lang':5} {'cat':5} {'detector':18} {'scope':6} {'n':>6} {'TP':>6} {'FP':>6} {'FN':>6} {'TN':>6}  {'P':>5} {'R':>5} {'F1':>5} {'FPR':>5}"
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        print(f"{r['language']:5} {r['category']:5} {r['detector']:18} {r['scope']:6} {r['n']:6} "
              f"{r['tp']:6} {r['fp']:6} {r['fn']:6} {r['tn']:6}  {r['precision']:5.2f} {r['recall']:5.2f} {r['f1']:5.2f} {r['fpr']:5.2f}")
    print(f"\n-> {(SAST_DIR / 'metrics.csv').relative_to(ROOT)}")


if __name__ == "__main__":
    main()
