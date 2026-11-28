"""Chạy CodeQL (build-mode none, bộ query security-extended) trên Java và C#.
CodeQL KHÔNG hỗ trợ PHP -> PHP chỉ có Semgrep (quyết định Q3).

LƯU Ý Windows: CodeQL gọi cmd.exe bên trong, mà cmd.exe hiểu ký tự '&' là dấu
nối lệnh -> đường dẫn có '&' (ví dụ E:\\BMW&UD-nt213) sẽ lỗi. Cách xử lý:
tạo junction không có '&' rồi chạy từ đó, ví dụ (PowerShell):
    New-Item -ItemType Junction -Path E:\\nt213 -Target "E:\\BMW&UD-nt213"
    cd E:\\nt213\\Project\\NT213.R11.ANTT-Final_Assignment

Đường dẫn CodeQL lấy từ biến môi trường CODEQL, mặc định ../../tools/codeql/codeql(.exe)
    Windows: .venv\\Scripts\\python scripts/sast/run_codeql.py --language java --category sqli
    Linux  : .venv/bin/python scripts/sast/run_codeql.py --language java --category sqli
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import sarif_to_rows  # noqa: E402

# Không resolve() để giữ nguyên đường dẫn junction (resolve sẽ trả về path có '&')
ROOT = Path(os.path.abspath(__file__)).parents[2]
WORK_SRC = ROOT / "work" / "src"
WORK_DB = ROOT / "work" / "db"
WORK_OUT = ROOT / "work" / "out"

LANG = {"java": "java", "c#": "csharp"}
SUITE = {
    "java": "codeql/java-queries:codeql-suites/java-security-extended.qls",
    "csharp": "codeql/csharp-queries:codeql-suites/csharp-security-extended.qls",
}
CATEGORIES = ["sqli", "xss", "cmdi"]


def codeql_bin():
    env = os.environ.get("CODEQL")
    if env:
        return env
    p = ROOT.parents[1] / "tools" / "codeql" / ("codeql.exe" if os.name == "nt" else "codeql")
    if p.exists():
        return str(p)
    return shutil.which("codeql") or "codeql"


def sh(cmd):
    print("   $", " ".join(str(c) for c in cmd[:4]), "...", flush=True)
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if p.returncode != 0:
        print(p.stdout[-1500:], p.stderr[-3000:])
        raise SystemExit(f"codeql lỗi, exit {p.returncode}")


def run(lang, category):
    if os.name == "nt" and "&" in str(ROOT):
        raise SystemExit("Đường dẫn chứa '&' -> CodeQL sẽ lỗi. Chạy qua junction (xem docstring).")
    src = WORK_SRC / lang / category
    if not (src / "manifest.jsonl").exists():
        print(f"[skip] {lang}/{category}: chưa materialize hoặc rỗng")
        return
    ql_lang = LANG[lang]
    tag = f"{ql_lang}_{category}"
    db = WORK_DB / tag
    WORK_DB.mkdir(parents=True, exist_ok=True)
    WORK_OUT.mkdir(parents=True, exist_ok=True)
    cq = codeql_bin()
    print(f"[codeql] {lang}/{category}", flush=True)
    sh([cq, "database", "create", db, "--overwrite", f"--language={ql_lang}",
        "--build-mode=none", f"--source-root={src}", "--threads=0"])
    # Chạy 2 cấu hình nguồn dữ liệu (threat model) trên cùng database:
    #   codeql         : --threat-model=local -> coi cả file/env/stdin/process là nguồn bẩn
    #                    (khớp cách SARD gán nhãn) -> SỐ CHÍNH
    #   codeql_default : mặc định của CodeQL, chỉ nguồn remote (HTTP...) -> để bàn luận
    for detector, extra in (("codeql", ["--threat-model=local"]), ("codeql_default", [])):
        sarif = WORK_OUT / f"{detector}_{lang}_{category}.sarif"
        sh([cq, "database", "analyze", db, SUITE[ql_lang], *extra, "--format=sarif-latest",
            f"--output={sarif}", "--threads=0", "--rerun"])
        sarif_to_rows.convert(detector, lang, category, sarif)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--language", choices=list(LANG) + ["all"], default="all")
    ap.add_argument("--category", choices=CATEGORIES + ["all"], default="all")
    a = ap.parse_args()
    for lang in LANG if a.language == "all" else [a.language]:
        for cat in CATEGORIES if a.category == "all" else [a.category]:
            run(lang, cat)


if __name__ == "__main__":
    main()
