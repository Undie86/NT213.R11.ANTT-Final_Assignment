"""Đổi file SARIF (Semgrep hoặc CodeQL) thành JSONL mỗi dòng = 1 mẫu.

Đầu ra: results/sast/<detector>_<lang>_<category>.jsonl, gồm:
    _sample_key, id, language, category, cwe, label, detector, tool_version,
    predicted_label      1 nếu có >=1 cảnh báo ĐÚNG CWE của mẫu (số chính, Q8a)
    predicted_label_any  1 nếu có >=1 cảnh báo bất kỳ (số phụ, Q8b)
    rule_ids, matched_rule_ids, lines, messages, error

Mức chấm: mức file (Q4a). Mẫu không có cảnh báo nào -> predicted_label = 0.

Dùng như module (run_semgrep.py / run_codeql.py gọi) hoặc chạy tay:
    python scripts/sast/sarif_to_rows.py <detector> <lang> <category> <file.sarif>
"""
import json
import os
import re
import sys
from pathlib import Path

# In tiếng Việt an toàn trên console Windows (python -I bỏ qua PYTHONUTF8)
for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        _s.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[2]
WORK_SRC = ROOT / "work" / "src"
# SAST_OUT_DIR: ghi ra chỗ khác (ví dụ khi so bản Docker với bản Windows)
OUT_DIR = Path(os.environ.get("SAST_OUT_DIR") or ROOT / "results" / "sast")

# Semgrep: "CWE-78: Improper ..."   CodeQL: "external/cwe/cwe-078"
CWE_RE = re.compile(r"cwe[-/](\d+)", re.IGNORECASE)


def cwe_num(text):
    m = CWE_RE.search(text or "")
    return int(m.group(1)) if m else None


def load_manifest(lang, category):
    path = WORK_SRC / lang / category / "manifest.jsonl"
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def rule_cwes(run):
    """rule id -> tập số CWE, gom cả driver lẫn extensions (CodeQL để rule trong packs)."""
    components = [run["tool"]["driver"]] + run["tool"].get("extensions", [])
    out = {}
    for comp in components:
        for rule in comp.get("rules", []) or []:
            tags = (rule.get("properties") or {}).get("tags", []) or []
            cwes = {n for n in (cwe_num(t) for t in tags) if n is not None}
            out[rule["id"]] = cwes
    return out


def tool_version(run):
    drv = run["tool"]["driver"]
    return f"{drv.get('name', '?')} {drv.get('semanticVersion') or drv.get('version') or ''}".strip()


def uri_to_rel(uri):
    """Lấy 2 thành phần cuối '<id>/<file>' để khớp manifest, bất kể gốc đường dẫn."""
    parts = re.split(r"[\\/]+", uri.replace("file:///", ""))
    return "/".join(parts[-2:])


def convert(detector, lang, category, sarif_path, errors=None):
    """errors: dict rel_path -> thông báo lỗi (ví dụ file không parse được)."""
    errors = errors or {}
    manifest = load_manifest(lang, category)
    with open(sarif_path, encoding="utf-8") as f:
        sarif = json.load(f)

    findings = {}  # rel_path -> list
    versions = set()
    for run in sarif.get("runs", []):
        versions.add(tool_version(run))
        cwes_of = rule_cwes(run)
        for res in run.get("results", []):
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id")
            for loc in res.get("locations", [])[:1]:
                phys = loc.get("physicalLocation", {})
                rel = uri_to_rel(phys.get("artifactLocation", {}).get("uri", ""))
                findings.setdefault(rel, []).append(
                    {
                        "rule_id": rid,
                        "cwes": sorted(cwes_of.get(rid, set())),
                        "line": phys.get("region", {}).get("startLine"),
                        "message": (res.get("message") or {}).get("text", "")[:300],
                    }
                )

    version = "; ".join(sorted(versions))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = OUT_DIR / f"{detector}_{lang}_{category}.jsonl"
    n_pos = 0
    with open(out_path, "w", encoding="utf-8") as fout:
        for m in manifest:
            target = cwe_num(m["cwe"])
            fs = findings.get(m["rel_path"], [])
            # bỏ trùng theo rule_id (nhiều ruleset chứa cùng một rule)
            seen, uniq = set(), []
            for x in fs:
                k = (x["rule_id"], x["line"])
                if k not in seen:
                    seen.add(k)
                    uniq.append(x)
            matched = [x for x in uniq if target in x["cwes"]]
            pred = 1 if matched else 0
            n_pos += pred
            row = {
                "_sample_key": m["_sample_key"],
                "id": m["id"],
                "language": lang,
                "category": category,
                "cwe": m["cwe"],
                "label": m["label"],
                "detector": detector,
                "tool_version": version,
                "predicted_label": pred,
                "predicted_label_any": 1 if uniq else 0,
                "rule_ids": sorted({x["rule_id"] for x in uniq}),
                "matched_rule_ids": sorted({x["rule_id"] for x in matched}),
                "lines": sorted({x["line"] for x in matched if x["line"]}),
                "messages": [x["message"] for x in matched][:3],
                "error": errors.get(m["rel_path"]),
            }
            fout.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"  -> {out_path}  ({len(manifest)} rows, {n_pos} predicted vulnerable)")
    return out_path


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    convert(*sys.argv[1:5])
