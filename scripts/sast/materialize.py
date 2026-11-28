"""Tách từng mẫu trong data/clean/<lang>/<category>.jsonl thành file code thật
để Semgrep/CodeQL quét được.

Cấu trúc đầu ra:
    work/src/<lang>/<category>/<id>/<TênFileGốc>
    work/src/<lang>/<category>/manifest.jsonl   (rel_path -> _sample_key, label, cwe)

Mỗi mẫu nằm trong thư mục riêng theo id, giữ nguyên tên file gốc để tên
public class trong Java khớp với tên file.

_sample_key giống hệt scripts/analyze_with_qwen.py: "<lang_dir>:<category>:<id>"
(lang_dir là tên thư mục: java / php / c#) -> ghép được với kết quả LLM.

Chạy:  python scripts/sast/materialize.py [--language java] [--category sqli]
"""
import argparse
import json
import ntpath
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLEAN_DIR = ROOT / "data" / "clean"
WORK_SRC = ROOT / "work" / "src"

LANGUAGES = ["java", "php", "c#"]
CATEGORIES = ["sqli", "xss", "cmdi"]


# Mẫu C# SARD dùng thư viện DB cài qua NuGet (MySql, SqlClient, Npgsql, SQLite, Oracle)
# nhưng không kèm file project -> CodeQL không biết ExecuteReader() là sink SQL.
# File này chỉ khai báo dependency (như 1 project thật) để CodeQL build-mode none
# tự restore. Không có nó, CodeQL C# sqli ra 0 cảnh báo.
CSHARP_DEPS_CSPROJ = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <OutputType>Library</OutputType>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="MySql.Data" Version="8.0.33" />
    <PackageReference Include="System.Data.SqlClient" Version="4.8.6" />
    <PackageReference Include="Npgsql" Version="8.0.3" />
    <PackageReference Include="System.Data.SQLite.Core" Version="1.0.118" />
    <PackageReference Include="System.Data.OracleClient" Version="1.0.8" />
  </ItemGroup>
</Project>
"""


def sample_key(lang_dir, category, record):
    return f"{lang_dir}:{category}:{record['id']}"


def materialize(lang_dir, category):
    src = CLEAN_DIR / lang_dir / f"{category}.jsonl"
    if not src.is_file() or src.stat().st_size == 0:
        return 0
    out_dir = WORK_SRC / lang_dir / category
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    if lang_dir == "c#":
        (out_dir / "deps.csproj").write_text(CSHARP_DEPS_CSPROJ, encoding="utf-8")

    n = 0
    with open(src, encoding="utf-8") as fin, open(
        out_dir / "manifest.jsonl", "w", encoding="utf-8"
    ) as fman:
        for line in fin:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            # đường dẫn gốc dạng Windows "suite\\src\\...\\File.java"
            fname = ntpath.basename(rec["file"])
            rel = Path(str(rec["id"])) / fname
            path = out_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(rec["code"], encoding="utf-8", newline="\n")
            fman.write(
                json.dumps(
                    {
                        "rel_path": rel.as_posix(),
                        "_sample_key": sample_key(lang_dir, category, rec),
                        "id": rec["id"],
                        "language": lang_dir,
                        "category": category,
                        "cwe": rec["cwe"],
                        "label": rec["label"],
                        "file": rec["file"],
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
            n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--language", choices=LANGUAGES + ["all"], default="all")
    ap.add_argument("--category", choices=CATEGORIES + ["all"], default="all")
    args = ap.parse_args()
    langs = LANGUAGES if args.language == "all" else [args.language]
    cats = CATEGORIES if args.category == "all" else [args.category]
    for lang in langs:
        for cat in cats:
            n = materialize(lang, cat)
            print(f"{lang:5s} {cat:5s} {n:6d} files" + ("" if n else "  (skip: empty)"))


if __name__ == "__main__":
    main()
