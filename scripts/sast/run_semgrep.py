"""Chạy Semgrep trên work/src/<lang>/<category> rồi đổi kết quả sang results/sast/.

Bộ rule đã đóng băng trong rules/semgrep/ (tải từ semgrep.dev ngày 2026-11-28):
    tất cả ngôn ngữ: security-audit + owasp-top-ten
    thêm theo ngôn ngữ: php / java / csharp

Chạy (sau khi đã chạy materialize.py):
    Windows: .venv\\Scripts\\python scripts/sast/run_semgrep.py --language php --category sqli
    Linux  : .venv/bin/python scripts/sast/run_semgrep.py --language php --category sqli
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import sarif_to_rows  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
WORK_SRC = ROOT / "work" / "src"
WORK_OUT = ROOT / "work" / "out"
RULES = ROOT / "rules" / "semgrep"

LANG_RULESET = {"php": "php", "java": "java", "c#": "csharp"}
CATEGORIES = ["sqli", "xss", "cmdi"]
JOBS = os.cpu_count() or 4


def semgrep_bin():
    # semgrep nằm cạnh python của venv: Windows .venv\Scripts\semgrep.exe, Linux .venv/bin/semgrep
    for name in ("semgrep.exe", "semgrep"):
        exe = Path(sys.executable).with_name(name)
        if exe.exists():
            return str(exe)
    return "semgrep"  # fallback: lấy từ PATH


def run(lang, category):
    src = WORK_SRC / lang / category
    if not (src / "manifest.jsonl").exists():
        print(f"[skip] {lang}/{category}: chưa materialize hoặc rỗng")
        return
    WORK_OUT.mkdir(parents=True, exist_ok=True)
    sarif = WORK_OUT / f"semgrep_{lang}_{category}.sarif"
    jsn = WORK_OUT / f"semgrep_{lang}_{category}.json"
    configs = ["security-audit", "owasp-top-ten", LANG_RULESET[lang]]
    cmd = [semgrep_bin(), "scan", "--metrics=off", "--disable-version-check",
           "--no-git-ignore", "--quiet", "-j", str(JOBS), "--timeout", "30",
           "--exclude", "manifest.jsonl", "--exclude", "deps.csproj",
           "--sarif-output", str(sarif), "--json-output", str(jsn)]
    for c in configs:
        cmd += ["--config", str(RULES / f"{c}.yml")]
    cmd.append(str(src))
    print(f"[semgrep] {lang}/{category} ...", flush=True)
    env = dict(os.environ, PYTHONUTF8="1")
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8")
    if p.returncode not in (0, 1):  # 1 = có findings
        print(p.stderr[-2000:])
        raise SystemExit(f"semgrep lỗi, exit {p.returncode}")

    # file nào semgrep không parse/timeout được -> ghi vào cột error
    errors = {}
    with open(jsn, encoding="utf-8") as f:
        for e in json.load(f).get("errors", []):
            path = e.get("path") or (e.get("spans") or [{}])[0].get("file")
            if path:
                rel = sarif_to_rows.uri_to_rel(path)
                errors[rel] = f"{e.get('type')}: {str(e.get('message'))[:200]}"
    if errors:
        print(f"  {len(errors)} file có lỗi parse/timeout")
    sarif_to_rows.convert("semgrep", lang, category, sarif, errors)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--language", choices=list(LANG_RULESET) + ["all"], default="all")
    ap.add_argument("--category", choices=CATEGORIES + ["all"], default="all")
    a = ap.parse_args()
    for lang in LANG_RULESET if a.language == "all" else [a.language]:
        for cat in CATEGORIES if a.category == "all" else [a.category]:
            run(lang, cat)


if __name__ == "__main__":
    main()
