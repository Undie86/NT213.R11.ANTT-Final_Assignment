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

## Quy trình gồm 4 script, chạy theo thứ tự

| # | Script | Làm gì | Thời gian (chạy trực tiếp trên Windows) |
|---|---|---|---|
| 1 | `materialize.py` | Tách `data/clean/*.jsonl` thành file code thật ở `work/src/<lang>/<cat>/<id>/<file>` kèm `manifest.jsonl`. Với C# sinh thêm `deps.csproj` | ~1,5 phút |
| 2 | `run_semgrep.py` | Quét Semgrep, ghi `results/sast/semgrep_<lang>_<cat>.jsonl` | Java cmdi ~1,5 phút; toàn bộ vài tiếng |
| 3 | `run_codeql.py` | Tạo database CodeQL rồi chạy query (chỉ Java và C#), ghi `codeql_*` và `codeql_default_*` | Java cmdi ~4 phút; C# sqli hơn 1 tiếng |
| 4 | `evaluate.py` | Tính P/R/F1/FPR cho mọi detector, kể cả LLM, ghi `results/sast/metrics.csv` | vài giây |

Script 2 và 3 nhận thêm `--language {java,php,c#}` và `--category {sqli,xss,cmdi}` để chỉ chạy một phần. Không truyền thì chạy tất cả.

---

## Cách 1: Chạy bằng Docker (khuyến nghị để tái lập)

Image `t07-sast` chứa sẵn Semgrep 1.187.0, CodeQL 2.27.6 bản Linux (có kiểm sha256) và .NET SDK 8. Image được build từ [`Dockerfile.sast`](../../Dockerfile.sast). Trong container không bị lỗi ký tự `&` trong đường dẫn.

**Bước 1: Chuẩn bị Docker.** Mở Docker Desktop và chờ đến khi hiện "Engine running". Nên chuyển vị trí lưu dữ liệu Docker ra khỏi ổ C: (Settings → Resources → Advanced → Disk image location), vì image nặng khoảng 3 GB.

**Bước 2: Vào thư mục repo** trong PowerShell:
```powershell
cd "E:\BMW&UD-nt213\Project\NT213.R11.ANTT-Final_Assignment"
```

**Bước 3: Build image.** Chỉ cần làm một lần, mất khoảng 10–15 phút:
```powershell
docker build -f Dockerfile.sast -t t07-sast:1.0 .
```
Kiểm tra lại cho chắc. Lệnh dưới phải in ra `8.0.x`, `1.187.0` và `CodeQL ... 2.27.6`:
```powershell
docker run --rm t07-sast:1.0 bash -c "dotnet --version; semgrep --version; codeql version | head -1"
```

**Bước 4: Chạy thử một tập nhỏ** (Java cmdi, 720 mẫu, khoảng 10–15 phút). Biến `SAST_OUT_DIR` ghi kết quả thử ra thư mục riêng để không đè lên `results/sast/`:
```powershell
docker run --rm -v "${PWD}:/repo" -v t07-work:/repo/work -e SAST_OUT_DIR=/repo/results/sast_try t07-sast:1.0 bash -c "python3 scripts/sast/materialize.py --language java --category cmdi && python3 scripts/sast/run_semgrep.py --language java --category cmdi && python3 scripts/sast/run_codeql.py --language java --category cmdi"
```
Kết quả đúng là trong `results\sast_try\` có 3 file: `semgrep_java_cmdi.jsonl` (66 mẫu bị báo có lỗi), `codeql_java_cmdi.jsonl` (456) và `codeql_default_java_cmdi.jsonl` (456). Chạy thử xong thì xóa thư mục `results\sast_try`.

**Bước 5: Chạy toàn bộ dữ liệu** (vài tiếng, nên để máy chạy qua đêm):
```powershell
docker run --rm -v "${PWD}:/repo" -v t07-work:/repo/work t07-sast:1.0 bash -c "python3 scripts/sast/materialize.py && python3 scripts/sast/run_semgrep.py && python3 scripts/sast/run_codeql.py && python3 scripts/sast/evaluate.py"
```

Giải thích lệnh: `-v "${PWD}:/repo"` mount repo vào container nên kết quả ghi thẳng vào `results/sast/` của repo. `-v t07-work:/repo/work` đặt thư mục làm việc (hàng chục nghìn file nhỏ và các database CodeQL) trong một Docker volume để đọc/ghi nhanh. Muốn xóa volume này thì chạy `docker volume rm t07-work`.

**Đã kiểm chứng (2026-11-28):** trên tập Java cmdi (720 mẫu), bản Docker và bản Windows cho `predicted_label` **trùng 100% trên từng mẫu** với cả `semgrep`, `codeql` và `codeql_default`. Chạy trong Docker chậm hơn vài lần vì container phải đọc repo mount từ Windows.

---

## Cách 2: Cài và chạy trực tiếp trên Windows (nhanh hơn)

**Bước 1: Cài Semgrep** vào virtualenv của repo (cần Python 3.10 trở lên):
```powershell
cd "E:\BMW&UD-nt213\Project\NT213.R11.ANTT-Final_Assignment"
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-sast.txt
.\.venv\Scripts\semgrep --version      # phải ra 1.187.0
```

**Bước 2: Cài CodeQL.** Tải `codeql-bundle-win64.tar.gz` bản **v2.27.6** tại https://github.com/github/codeql-action/releases/tag/codeql-bundle-v2.27.6, rồi giải nén vào thư mục `tools` nằm cạnh thư mục `Project`:
```powershell
mkdir ..\..\tools
tar -xzf codeql-bundle-win64.tar.gz -C ..\..\tools
..\..\tools\codeql\codeql.exe version   # phải ra 2.27.6
```
Nếu để CodeQL ở chỗ khác thì đặt biến môi trường `$env:CODEQL = "<đường dẫn>\codeql.exe"`. Để CodeQL chạy được C# sqli, máy cần có .NET SDK (8 trở lên) và kết nối mạng tới nuget.org.

**Bước 3: Tạo junction nếu đường dẫn có ký tự `&`.** Chỉ cần làm một lần.

> ⚠️ Đường dẫn có `&` (ví dụ `E:\BMW&UD-nt213`) làm CodeQL lỗi, vì bên trong CodeQL gọi `cmd.exe` mà `cmd.exe` hiểu `&` là dấu nối lệnh. Cách xử lý là tạo junction (đường dẫn tắt) rồi luôn chạy **trong PowerShell** từ đường dẫn junction. Git Bash tự đổi junction về đường dẫn thật nên không dùng được.
```powershell
New-Item -ItemType Junction -Path E:\nt213 -Target "E:\BMW&UD-nt213"
```

**Bước 4: Vào repo qua junction.** Từ bước này trở đi, mọi lệnh đều chạy ở đây:
```powershell
cd E:\nt213\Project\NT213.R11.ANTT-Final_Assignment
```

**Bước 5: Tách mẫu thành file** (~1,5 phút):
```powershell
.\.venv\Scripts\python scripts\sast\materialize.py
```

**Bước 6: Chạy Semgrep.** Nên thử một tập nhỏ trước:
```powershell
.\.venv\Scripts\python scripts\sast\run_semgrep.py --language java --category cmdi
```
Chạy tất cả:
```powershell
.\.venv\Scripts\python scripts\sast\run_semgrep.py
```

**Bước 7: Chạy CodeQL.** Chỉ có Java và C#. Thử tập nhỏ trước:
```powershell
.\.venv\Scripts\python scripts\sast\run_codeql.py --language java --category cmdi
```
Chạy tất cả:
```powershell
.\.venv\Scripts\python scripts\sast\run_codeql.py
```

**Bước 8: Xem bảng điểm:**
```powershell
.\.venv\Scripts\python scripts\sast\evaluate.py
```

> Mẹo: chạy toàn bộ mất nhiều giờ. Có thể ghi log ra file rồi để máy chạy, ví dụ `.\.venv\Scripts\python scripts\sast\run_codeql.py *> work\logs\codeql.log` (tạo thư mục `work\logs` trước). **Không chạy hai lệnh cùng ngôn ngữ và cùng loại một lúc**, vì chúng sẽ ghi đè file của nhau.

---

## Cách 3: Trên Linux (Ubuntu/Debian)

Các script viết bằng Python, chạy được trên cả Windows lẫn Linux. Lượt chạy Docker ở Cách 1 thực chất là chạy trên Ubuntu 24.04. Trên Linux **không cần junction** và lệnh dùng `/` thay cho `\`.

### 3a. Linux + Docker

Các bước giống Cách 1. Chỉ khác là dùng `"$(pwd)"` thay cho `"${PWD}"`, và có thể phải thêm `sudo` nếu user chưa thuộc nhóm `docker`:
```bash
cd ~/NT213.R11.ANTT-Final_Assignment
docker build -f Dockerfile.sast -t t07-sast:1.0 .
docker run --rm -v "$(pwd):/repo" -v t07-work:/repo/work t07-sast:1.0 bash -c "python3 scripts/sast/materialize.py && python3 scripts/sast/run_semgrep.py && python3 scripts/sast/run_codeql.py && python3 scripts/sast/evaluate.py"
```
> Trên Linux, container chạy bằng root nên các file mới trong `results/sast/` sẽ thuộc root. Chạy xong thì trả quyền lại cho user: `sudo chown -R "$USER:$USER" results`.

### 3b. Linux chạy trực tiếp

**Bước 1: Cài các gói cần thiết.** .NET SDK chỉ cần cho CodeQL C#:
```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv curl dotnet-sdk-8.0
```

**Bước 2: Cài Semgrep** vào venv:
```bash
cd ~/NT213.R11.ANTT-Final_Assignment
python3 -m venv .venv
.venv/bin/pip install -r requirements-sast.txt
.venv/bin/semgrep --version          # phải ra 1.187.0
```

**Bước 3: Cài CodeQL bản Linux**, có kiểm sha256:
```bash
mkdir -p ../tools && cd ../tools
curl -fLO https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.6/codeql-bundle-linux64.tar.gz
echo "89824352b54c92eaff54dfcd27cfada6cb579a4c09d6668eba01a32d5a63745d  codeql-bundle-linux64.tar.gz" | sha256sum -c -
tar -xzf codeql-bundle-linux64.tar.gz
export CODEQL="$(pwd)/codeql/codeql"   # nên thêm dòng này vào ~/.bashrc
"$CODEQL" version                      # phải ra 2.27.6
cd -
```
Nếu không đặt biến `CODEQL`, script sẽ tìm ở `../../tools/codeql/codeql` (tính từ repo), rồi mới tới `codeql` trên PATH.

**Bước 4 trở đi: chạy như Cách 2 (bước 5–8)**, nhưng dùng `.venv/bin/python`:
```bash
.venv/bin/python scripts/sast/materialize.py
.venv/bin/python scripts/sast/run_semgrep.py --language java --category cmdi   # thử nhỏ trước
.venv/bin/python scripts/sast/run_codeql.py  --language java --category cmdi
.venv/bin/python scripts/sast/run_semgrep.py                                   # chạy tất cả
.venv/bin/python scripts/sast/run_codeql.py
.venv/bin/python scripts/sast/evaluate.py
```
Để máy chạy lâu mà không lo mất phiên SSH, dùng `nohup ... > work/logs/x.log 2>&1 &` hoặc `tmux`.

> Mức độ kiểm chứng:
> - 3a dùng đúng image và lệnh của Cách 1, mà Cách 1 đã chạy được (container Ubuntu chạy trên Docker Desktop của Windows).
> - 3b mới được mô phỏng bên trong container Ubuntu 24.04: bỏ `semgrep` và `codeql` khỏi PATH và không kích hoạt venv, rồi kiểm tra script vẫn tự tìm được hai công cụ.
> - Chưa thử trên một máy Linux thật.

---

## Đọc kết quả

- **Từng mẫu:** mở `results/sast/<detector>_<lang>_<cat>.jsonl`. Mỗi dòng là một mẫu: `label` là đáp án, `predicted_label` là công cụ đoán, `matched_rule_ids` và `lines` cho biết rule nào báo và báo ở dòng nào (định dạng chi tiết ở mục dưới). Muốn xem code của mẫu thì tìm theo `id` trong `work/src/<lang>/<cat>/<id>/`.
- **Bảng điểm** (`evaluate.py`, `results/sast/metrics.csv`):
  - `scope = common`: chỉ những mẫu mà mọi detector **kể cả LLM** đều đã chấm. **Dùng dòng này khi so với LLM.**
  - `scope = full`: mọi mẫu mà detector đó đã chấm.
  - Detector có đuôi `_any` là số phụ, đếm mọi cảnh báo chứ không chỉ cảnh báo đúng CWE.
  - `codeql_default` là CodeQL với cấu hình mặc định, dùng để bàn luận (xem mục bên dưới).
  - `llm_qwen_zs` được đọc tự động từ `results/<lang>_<cat>_analysis.jsonl` của nhánh LLM.

Thư mục `work/` (file tách ra, database CodeQL, SARIF gốc) đã nằm trong `.gitignore`, nên xóa được bất cứ lúc nào và chạy lại bước tách mẫu là có lại.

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
