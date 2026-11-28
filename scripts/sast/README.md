# SAST: Semgrep và CodeQL

Thư mục này chạy hai công cụ quét mã tĩnh trên **cùng bộ đề** mà LLM đã chấm (`data/clean`). Sau đó nó xuất kết quả theo định dạng ghép được với `results/<lang>_<cat>_analysis.jsonl` của nhánh LLM.

## Phiên bản (đã ghim)

| Công cụ | Phiên bản | Cài ở đâu |
|---|---|---|
| Semgrep CE | 1.187.0 (`requirements-sast.txt`) | `.venv` của repo |
| CodeQL CLI | bundle **v2.27.6** (`codeql-bundle-win64.tar.gz`, sha256 `4e66fa17…b495b`) | `<thư mục cha>/tools/codeql` |
| Rule Semgrep | tải từ semgrep.dev ngày **2026-11-28**, lưu trong `rules/semgrep/` | trong repo |

Bộ rule Semgrep cho mỗi ngôn ngữ là `security-audit` + `owasp-top-ten` + rule riêng của ngôn ngữ (`php` / `java` / `csharp`).
Bộ query CodeQL là `<lang>-security-extended.qls`, chạy ở chế độ `--build-mode=none` (không cần biên dịch).

## Cách 1: Chạy bằng Docker (khuyến nghị để tái lập)

Image `t07-sast` chứa sẵn Semgrep 1.187.0 và CodeQL 2.27.6 bản Linux (có kiểm sha256), được build từ [`Dockerfile.sast`](../../Dockerfile.sast). Trong container không bị lỗi ký tự `&` trong đường dẫn.

```powershell
cd <thư mục repo>
docker build -f Dockerfile.sast -t t07-sast:1.0 .

# Repo mount vào /repo; thư mục work/ đặt trong volume "t07-work" để đọc/ghi nhanh
docker run --rm -v "${PWD}:/repo" -v t07-work:/repo/work t07-sast:1.0 bash -c `
  "python3 scripts/sast/materialize.py && python3 scripts/sast/run_semgrep.py && python3 scripts/sast/run_codeql.py && python3 scripts/sast/evaluate.py"
```

Có thể thêm `--language java --category cmdi` cho từng script để chỉ chạy một phần. Kết quả ghi vào `results/sast/` của repo. Nếu muốn ghi ra chỗ khác thì đặt `-e SAST_OUT_DIR=/repo/<thư mục>`.

**Đã kiểm chứng (2026-11-28):** trên tập Java cmdi (720 mẫu), bản Docker và bản Windows cho `predicted_label` **trùng 100% trên từng mẫu** với cả `semgrep`, `codeql` và `codeql_default`. Chạy trong Docker chậm hơn vài lần vì container phải đọc repo mount từ Windows.


## Cách 2: Cài trực tiếp (Windows)

```powershell
# 1. Semgrep
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-sast.txt

# 2. CodeQL: tải codeql-bundle-win64.tar.gz bản v2.27.6 từ
#    https://github.com/github/codeql-action/releases/tag/codeql-bundle-v2.27.6
#    rồi giải nén vào ..\..\tools  (hoặc đặt biến môi trường CODEQL=<đường dẫn codeql.exe>)
tar -xzf codeql-bundle-win64.tar.gz -C ..\..\tools
```

> ⚠️ **Đường dẫn có ký tự đặc biệt như `&`** (ví dụ `E:\BMW&UD-nt213`) làm CodeQL lỗi, vì bên trong CodeQL gọi `cmd.exe` mà `cmd.exe` hiểu `&` là dấu nối lệnh. Cách xử lý là tạo junction rồi chạy **trong PowerShell** từ đường dẫn junction. Git Bash tự đổi junction về đường dẫn thật nên không dùng được.
> ```powershell
> New-Item -ItemType Junction -Path E:\nt213 -Target "E:\BMW&UD-nt213"
> cd E:\nt213\Project\NT213.R11.ANTT-Final_Assignment
> ```

## Chạy

```powershell
$env:PYTHONUTF8 = "1"
.\.venv\Scripts\python scripts\sast\materialize.py   # data/clean -> work/src/<lang>/<cat>/<id>/<file>  (~1.5 phút)
.\.venv\Scripts\python scripts\sast\run_semgrep.py   # mọi ngôn ngữ; có thể thêm --language php --category sqli
.\.venv\Scripts\python scripts\sast\run_codeql.py    # chỉ java và c# (CodeQL không hỗ trợ PHP)
.\.venv\Scripts\python scripts\sast\evaluate.py      # bảng P/R/F1 -> results/sast/metrics.csv
```

Thư mục `work/` (file tách ra, database CodeQL, SARIF gốc) đã nằm trong `.gitignore`, nên có thể xoá và tạo lại bất cứ lúc nào.

## Định dạng kết quả: `results/sast/<detector>_<lang>_<cat>.jsonl`

| Trường | Ý nghĩa |
|---|---|
| `_sample_key` | `<lang>:<cat>:<id>`, **giống hệt** khoá của `analyze_with_qwen.py` nên ghép được với kết quả LLM |
| `label` | ground truth (1 = có lỗ hổng) |
| `detector` | `semgrep`, `codeql`, `codeql_default` |
| `predicted_label` | **số chính**: 1 nếu file có ≥1 cảnh báo **đúng CWE** của mẫu |
| `predicted_label_any` | số phụ: 1 nếu có ≥1 cảnh báo bất kỳ |
| `rule_ids` / `matched_rule_ids` | các rule đã báo / các rule báo đúng CWE |
| `lines`, `messages` | dòng và thông báo của các cảnh báo đúng CWE |
| `error` | lỗi parse hoặc timeout của Semgrep (nếu có) |

Mức chấm là **file** (mỗi mẫu = 1 file = 1 nhãn), giống cách chấm LLM.

`evaluate.py` in ra hai phạm vi tính điểm: `full` là mọi mẫu mà detector đã chấm, `common` là chỉ những mẫu mà **mọi** detector chính (kể cả LLM) đều đã chấm. Khi so sánh với LLM thì dùng `common`.

## Hai cấu hình CodeQL: `codeql` và `codeql_default`

Theo mặc định, CodeQL chỉ coi dữ liệu từ mạng (HTTP request…) là "bẩn". Các mẫu SARD, nhất là C#, lại lấy đầu vào từ file, biến môi trường, stdin hoặc output của process, mà ground truth của SARD vẫn coi những nguồn này là nguy hiểm.
- `codeql` chạy với `--threat-model=local` (gồm cả nguồn remote lẫn local) và là **số chính**.
- `codeql_default` chạy với cấu hình mặc định, dùng để bàn luận. Trên C# cmdi, cấu hình này cho F1 = 0.

## Khai báo thư viện cho C# (`deps.csproj`)

Toàn bộ mẫu C# sqli dùng thư viện database cài qua NuGet (`SqlCommand` của System.Data.SqlClient, `MySqlCommand`, `NpgsqlCommand`, `SQLiteCommand`, `OracleCommand`) nhưng không kèm file project. Thiếu file project, CodeQL không biết `ExecuteReader()` là hàm thực thi SQL, nên **ra 0 cảnh báo** trên cả 21.120 mẫu.

Vì vậy `materialize.py` sinh thêm `work/src/c#/<cat>/deps.csproj`. File này chỉ khai báo các package trên (phiên bản ghim), giống như một project thật. Khi chạy `build-mode none`, CodeQL tự restore các package này (cần mạng tới nuget.org, và trong Docker cần `dotnet-sdk-8.0`). Thử trên 300 mẫu ngẫu nhiên: Recall tăng từ 0 lên 0,67, Precision là 0,90.

## Những điểm cần ghi vào phần Giới hạn / Threats to validity

1. **CodeQL không hỗ trợ PHP**, nên với PHP chỉ có Semgrep đối đầu LLM.
2. **Java và C# không có mẫu XSS** trong `data/clean`.
3. **Test case Juliet nhiều file bị cắt rời.** Các biến thể `_51a/_51b`, `_75a/_75b`… vốn là một test case trải trên nhiều file, nhưng mỗi file lại được tính là một mẫu riêng. Vì thế luồng dữ liệu đi qua nhiều file bị đứt, dễ sinh FN cho SAST (và cho LLM). Đếm cụ thể: **420/720 mẫu Java cmdi và 2100/3660 mẫu Java sqli** là một mảnh của test case nhiều file (C# không bị). Nên báo thêm điểm Java riêng cho nhóm mẫu "một file" và nhóm "mảnh của nhiều file".
4. **Juliet Java thiếu thư viện `testcasesupport` và servlet API.** Do chạy `build-mode none`, CodeQL có thể không biết kiểu của một số hàm, dẫn tới bỏ sót.
5. **Rò rỉ nhãn trong code Java** (comment `BadSink:`, hàm `bad()`/`good()`, tên file `CWE89_...`) chỉ ảnh hưởng tới LLM. SAST không đọc comment.
