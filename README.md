# Waybackurls MCP Server

Nguyên mẫu của khóa luận tốt nghiệp **"Xây dựng hệ thống Waybackurls dựa trên Model Context Protocol hỗ trợ khám phá và phân tích các endpoint lịch sử"**.

- Sinh viên: Phan Thế Vinh, lớp ĐHCNTT24C-IT, Trường Đại học Đồng Tháp
- Giáo viên hướng dẫn: ThS. Lê Nguyễn Nhựt Trường
- Phiên bản: `v0.1-baocao` (báo cáo tiến độ cuối tháng 12/2026)

## 1. Dự án làm gì

Hệ thống là một **MCP Server** cho phép một trợ lý AI (ví dụ Claude Desktop) tra cứu **các URL lịch sử** của một website từ kho lưu trữ Wayback Machine, một kỹ thuật thường dùng trong OSINT và đánh giá bảo mật. Điểm chính của đề tài là **lớp bảo mật nằm giữa AI và công cụ**: AI không được chạy lệnh tự do mà chỉ gọi 4 tool đã được kiểm soát chặt.

```
AI Assistant ──► MCP Client ──► MCP Server (dự án này)
                                  │
                                  ├─ 1. Phân quyền theo vai trò (roles)
                                  ├─ 2. Kiểm tra đầu vào (domain, tham số)
                                  ├─ 3. Allowlist (chỉ domain được cấp phép)
                                  ├─ 4. Giới hạn tần suất (rate limit)
                                  ├─ 5. Lấy dữ liệu: waybackurls hoặc Wayback CDX API
                                  ├─ 6. Chuẩn hóa, lọc, loại trùng, che tham số nhạy cảm
                                  └─ 7. Ghi nhật ký (audit log, móc xích SHA-256)
```

Mọi yêu cầu, được phép hay bị từ chối, đều có một dòng trong nhật ký.

## 2. Trạng thái hiện tại

| Hạng mục | Trạng thái |
|---|---|
| 4 MCP Tool, kết nối stdio | Hoàn thành, đã chạy qua Claude Desktop |
| Lớp bảo mật (validation, phân quyền, Allowlist, rate limit, audit log) | Hoàn thành ở mức nguyên mẫu |
| Hai nguồn dữ liệu: `waybackurls` và `cdx` | Hoàn thành, chọn bằng cấu hình |
| Kiểm thử tự động | 38 trường hợp, dùng dữ liệu giả lập, không cần mạng |
| So sánh hai nguồn với dữ liệu thật | Mới có quan sát ban đầu (mục 9) |
| Docker | Đã build thử |
| Đo tỷ lệ chặn với prompt độc hại | Đang thực hiện (có bảng kịch bản kèm theo) |
| Quyển khóa luận | Chưa viết |

## 3. Bốn MCP Tool

| Tool | Tham số | Chức năng |
|---|---|---|
| `discover_historical_urls` | `domain`, `limit` (1-200, mặc định 50), `offset` | Liệt kê URL lịch sử, có phân trang |
| `find_api_endpoints` | `domain`, `limit`, `offset` | Lọc URL có dạng API (`/api`, `/v1`, `graphql`, `swagger`, `.json`, `.xml`) |
| `filter_urls` | `domain`, `extension`, `limit`, `offset` | Lọc theo phần mở rộng tệp, ví dụ `php`, `js` |
| `get_url_statistics` | `domain` | Tổng số URL, loại tệp, host, số URL có tham số, số URL dạng API |

Mỗi kết quả trả về đều có các trường: `source` (nguồn dữ liệu), `source_status` (`ok`, `no_data` hoặc `unknown`), `processing` (số dòng thô, trùng, không hợp lệ, ngoài phạm vi), `cached`, và một dòng nhắc rằng URL là dữ liệu không tin cậy.

## 4. Cơ chế bảo mật

| Nguy cơ | Biện pháp |
|---|---|
| Chèn lệnh hoặc chèn cờ vào dòng lệnh | Không dùng shell; `domain` phải đúng định dạng tên miền (không nhận IP, URL, ký tự đặc biệt, Unicode) |
| Truy vấn ngoài phạm vi | Allowlist trong `config/policy.yaml`; subdomain chỉ được phép khi khai báo `include_subdomains: true`; kết quả được lọc lại theo host |
| Dùng tool vượt quyền | Mỗi vai trò chỉ được dùng một số tool (`analyst`, `viewer`) |
| Cạn kiệt tài nguyên | Rate limit, timeout, trần số dòng, trần kích thước, phân trang tối đa 200 URL, cache |
| Lộ dữ liệu nhạy cảm cho AI | Bỏ thông tin đăng nhập trong URL; che giá trị tham số có tên chứa `token`, `key`, `secret`, `pass`, `pwd`, `auth`, `session`, `sig`, `email` |
| Domain bị gửi sang bên thứ ba | Không chuyển biến môi trường `VT_API_KEY` cho `waybackurls` |
| Prompt injection qua URL | Kết quả kèm lời nhắc đây là dữ liệu không tin cậy (chỉ giảm thiểu, không ngăn tuyệt đối) |
| Sửa nhật ký | Mỗi dòng log chứa mã băm SHA-256 của dòng trước |

## 5. Chạy nhanh bằng Docker (khuyến nghị cho thầy)

**Yêu cầu:** Docker và kết nối Internet. Không cần cài Python hay Go.

```
docker build -t waybackurls-mcp .
docker run --rm -it --entrypoint python waybackurls-mcp scripts/demo.py
```

Lần build đầu mất vài phút. Chương trình demo hiện menu:

```
1) Thống kê  2) Liệt kê URL  3) Lọc theo đuôi file  4) Tìm API  0) Thoát
```

**Kịch bản đề xuất:**

| Chọn | Nhập | Kết quả mong đợi |
|---|---|---|
| 1 | `testphp.vulnweb.com` | Thống kê số URL, loại tệp (có thể mất 15-45 giây) |
| 3 | `testphp.vulnweb.com`, đuôi `php` | Danh sách URL `.php` |
| 4 | `testhtml5.vulnweb.com` | URL dạng API (có thể rỗng) |
| 1 | `google.com` | Bị từ chối `OUT_OF_SCOPE` |
| 1 | `testphp.vulnweb.com; whoami` | Bị từ chối `INVALID_DOMAIN` |

Lưu ý: nhật ký trong container sẽ mất khi container dừng. Muốn giữ lại, thêm `-v wbmcp-logs:/app/logs` vào lệnh `docker run`.

Nguồn dữ liệu mặc định lấy theo `config/policy.yaml`. Muốn đổi tạm khi chạy, thêm `-e WBMCP_SOURCE=waybackurls` (hoặc `cdx`).

## 6. Cấu hình

### `config/policy.yaml`

```yaml
allowlist:                      # chỉ các domain này được truy vấn
  - domain: testphp.vulnweb.com
  - domain: testasp.vulnweb.com
  - domain: testaspnet.vulnweb.com
  - domain: testhtml5.vulnweb.com
    include_subdomains: false   # mặc định false
roles:                          # vai trò -> tool được phép
  analyst: [discover_historical_urls, find_api_endpoints, filter_urls, get_url_statistics]
  viewer: [get_url_statistics]
limits:
  max_results: 200              # số URL tối đa mỗi trang
  max_lines: 50000              # số dòng tối đa nhận từ nguồn
  timeout: 60                   # giây
  rate_limit: 5                 # số truy vấn thực sự ra nguồn
  rate_window: 60               # trong mỗi ... giây
  cache_ttl: 600                # giây
source: cdx                     # cdx | waybackurls
```

Chỉ đưa vào Allowlist những domain thuộc quyền của bạn hoặc được cấp phép bằng văn bản. Bốn domain ở trên là các trang thử nghiệm do Acunetix/Invicti cố ý tạo ra để thực hành kiểm thử bảo mật.

### Biến môi trường

| Biến | Ý nghĩa | Mặc định |
|---|---|---|
| `WBMCP_POLICY` | Đường dẫn tệp chính sách | `config/policy.yaml` |
| `WBMCP_AUDIT` | Đường dẫn nhật ký | `logs/audit.jsonl` |
| `WBMCP_BINARY` | Đường dẫn công cụ `waybackurls` | `waybackurls` |
| `WBMCP_ROLE` | Vai trò (`analyst`, `viewer`) | `viewer` |
| `WBMCP_SOURCE` | Nguồn dữ liệu, ưu tiên hơn tệp cấu hình | theo `policy.yaml` |

Vai trò hiện lấy từ biến môi trường, chưa phải xác thực người dùng thật.

### Hai nguồn dữ liệu

| | `cdx` | `waybackurls` |
|---|---|---|
| Cách lấy | Gọi trực tiếp Wayback CDX API | Chạy công cụ `waybackurls` của tomnomnom |
| Phạm vi nguồn | Chỉ Wayback Machine | Wayback Machine và Common Crawl (và VirusTotal nếu có khóa; hệ thống đã chặn khóa này) |
| Khi nguồn lỗi | Báo mã lỗi rõ ràng, ví dụ `UPSTREAM_HTTP_503` | Có thể trả về rỗng mà không báo lỗi (`source_status: unknown`) |

## 7. Chạy từ mã nguồn (không dùng Docker)

Cần Python 3.10 trở lên, Git và Go.

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

git clone https://github.com/tomnomnom/waybackurls wbsrc
cd wbsrc
git checkout 8d27cf3e3031de01179e8ba9127e968eb01008e9
go build -o ..\waybackurls.exe .
cd ..

.\.venv\Scripts\python.exe scripts\demo.py
```

**Linux, macOS hoặc WSL:**

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

git clone https://github.com/tomnomnom/waybackurls wbsrc
(cd wbsrc && git checkout 8d27cf3e3031de01179e8ba9127e968eb01008e9 && go build -o ../waybackurls .)

.venv/bin/python scripts/demo.py
```

Nếu chỉ dùng nguồn `cdx` thì không cần build `waybackurls`.

## 8. Kết nối Claude Desktop

Thêm vào `claude_desktop_config.json` (mở bằng **Settings → Developer → Edit Config**, hoặc tự tạo tệp nếu không thấy mục này). Chỉ thêm khóa `mcpServers`, giữ nguyên phần còn lại của tệp.

**Cách 1: dùng Docker**

```json
{
  "mcpServers": {
    "waybackurls": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "-v", "wbmcp-logs:/app/logs", "waybackurls-mcp"]
    }
  }
}
```

**Cách 2: chạy từ mã nguồn trên Windows**

```json
{
  "mcpServers": {
    "waybackurls": {
      "command": "C:\\duong\\dan\\.venv\\Scripts\\waybackurls-mcp.exe",
      "env": {
        "WBMCP_POLICY": "C:\\duong\\dan\\config\\policy.yaml",
        "WBMCP_AUDIT": "C:\\duong\\dan\\logs\\audit.jsonl",
        "WBMCP_BINARY": "C:\\duong\\dan\\waybackurls.exe",
        "WBMCP_ROLE": "analyst"
      }
    }
  }
}
```

Sau khi lưu, thoát hẳn Claude Desktop rồi mở lại. Thử hỏi: *"Dùng waybackurls thống kê URL lịch sử của testphp.vulnweb.com"*. Muốn xem các prompt kiểm thử, dùng tệp `bang_kiem_thu_prompt.xlsx`.

## 9. Kiểm thử và số liệu

### Kiểm thử tự động (38 trường hợp)

Dùng dữ liệu giả lập và máy chủ HTTP cục bộ, không cần Internet. Chạy trên Linux, macOS hoặc WSL (một số kiểm thử dùng script shell):

```bash
.venv/bin/pytest -q
```

Các nhóm kiểm thử: domain không hợp lệ, ngoài Allowlist, tham số sai, phân quyền, rate limit, chuẩn hóa và loại trùng, timeout, cắt kết quả, chuỗi băm của log, giao tiếp MCP đầu cuối, và các tình huống lỗi của nguồn CDX (HTTP 429/503, HTML thay vì dữ liệu, đứt kết nối, không kết nối được).

### So sánh hai nguồn trên dữ liệu thật

```
python scripts/compare.py testphp.vulnweb.com
```

Script chạy mỗi nguồn 3 lượt, nghỉ giữa các lượt, rồi lưu CSV vào `logs/`. Quan sát ban đầu ngày 26/12/2026 với `testphp.vulnweb.com`:

| Lượt | `waybackurls` | `cdx` |
|---|---|---|
| 1 | rỗng | lỗi `UPSTREAM_HTTP_503` |
| 2 | rỗng | 12.857 URL (44,6 giây) |
| 3 | rỗng | 12.857 URL (16,2 giây) |

Đây chỉ là mẫu rất nhỏ (một domain, vài phút) và nguyên nhân `waybackurls` trả rỗng chưa được xác định. Chưa nên xem đây là kết luận chung.

### Đo overhead trên dữ liệu giả lập

```
python scripts/benchmark.py
```

Kết quả được ghi trong `docs/benchmark.md`. Đây là dữ liệu tổng hợp, không bao gồm thời gian mạng.

## 10. Mã lỗi

| Mã | Ý nghĩa |
|---|---|
| `INVALID_DOMAIN` | Domain sai định dạng |
| `INVALID_PARAMETER` | `limit`, `offset` hoặc `extension` không hợp lệ |
| `OUT_OF_SCOPE` | Domain không nằm trong Allowlist |
| `FORBIDDEN_TOOL` | Vai trò không được dùng tool này |
| `RATE_LIMITED` | Vượt giới hạn tần suất |
| `TIMEOUT` | Nguồn dữ liệu quá thời gian chờ |
| `BINARY_UNAVAILABLE` | Không chạy được `waybackurls` |
| `UPSTREAM_FAILED` | `waybackurls` thoát với mã lỗi |
| `UPSTREAM_HTTP_<mã>` | Wayback CDX trả mã HTTP lỗi |
| `UPSTREAM_UNREACHABLE` | Không kết nối được tới Wayback |
| `UPSTREAM_INCOMPLETE` | Kết nối đứt giữa chừng |
| `BAD_OUTPUT` | Dữ liệu từ nguồn không đúng dạng |

## 11. Nhật ký và kiểm tra tính toàn vẹn

Mỗi yêu cầu ghi một dòng JSON vào `logs/audit.jsonl`: thời gian, tool, vai trò, nguồn, domain, quyết định (`ALLOW`/`DENY`/`ERROR`), trạng thái, số URL, thời gian xử lý và mã băm móc xích.

```
python -c "from waybackurls_mcp.audit import verify; print(verify('logs/audit.jsonl'))"
```

Kết quả `(True, None)` nghĩa là chuỗi băm còn nguyên; `(False, n)` nghĩa là dòng thứ `n` bị sửa.

## 12. Cấu trúc thư mục

```
config/policy.yaml          Chính sách: Allowlist, vai trò, giới hạn, nguồn dữ liệu
src/waybackurls_mcp/
  server.py                 Khai báo 4 MCP Tool
  service.py                Luồng xử lý chung của mỗi yêu cầu
  security.py               Kiểm tra domain, Allowlist, phân quyền, rate limit
  adapter.py                Gọi waybackurls hoặc Wayback CDX API
  processing.py             Chuẩn hóa, lọc, loại trùng, che dữ liệu nhạy cảm, thống kê
  audit.py                  Nhật ký móc xích SHA-256
scripts/demo.py             Demo dòng lệnh không cần AI
scripts/compare.py          So sánh hai nguồn dữ liệu
scripts/benchmark.py        Đo overhead trên dữ liệu giả lập
tests/                      Kiểm thử tự động
Dockerfile                  Đóng gói (build waybackurls từ mã nguồn, cố định commit)
```

## 13. Hạn chế đã biết

- Vai trò lấy từ biến môi trường, chưa có xác thực người dùng.
- Rate limit và cache nằm trong bộ nhớ của một tiến trình, mất khi khởi động lại.
- Chuỗi băm của log phát hiện được việc sửa dòng ở giữa, nhưng không phát hiện việc xóa các dòng cuối hoặc ghi lại toàn bộ tệp.
- Chế độ `waybackurls` tải toàn bộ dữ liệu vào bộ nhớ trước khi in ra, nên trần `max_lines` không giới hạn được lượng dữ liệu công cụ đó tải về.
- Với domain lớn, nguồn `cdx` có thể mất vài chục giây cho lần truy vấn đầu; các lần sau dùng cache.
- Chưa có cơ chế tự thử lại khi nguồn trả lỗi tạm thời.
- Chưa xử lý đầy đủ prompt injection qua nội dung URL; hiện chỉ có lời nhắc kèm kết quả.

## 14. Phạm vi và đạo đức sử dụng

Công cụ chỉ đọc dữ liệu lưu trữ công khai và **không gửi yêu cầu nào tới website đích**. Dù vậy, chỉ nên truy vấn các domain thuộc quyền của bạn, có sự cho phép bằng văn bản, hoặc các trang cố ý dành cho thực hành như VulnWeb. Không thêm domain của bên thứ ba vào Allowlist khi chưa được phép.

## 15. Xử lý sự cố

| Hiện tượng | Cách xử lý |
|---|---|
| `OUT_OF_SCOPE` | Domain chưa có trong `allowlist`; kiểm tra chính tả |
| `FORBIDDEN_TOOL` | Đặt `WBMCP_ROLE=analyst` |
| `UPSTREAM_HTTP_503` hoặc `429` | Wayback đang quá tải hoặc giới hạn, đợi vài phút rồi thử lại |
| `TIMEOUT` | Tăng `timeout` trong `policy.yaml` |
| `RATE_LIMITED` | Đợi hết `rate_window` giây |
| Kết quả rỗng với nguồn `waybackurls` | Chưa phân biệt được "không có dữ liệu" và "nguồn lỗi"; dùng `source: cdx` |
| `ModuleNotFoundError: mcp` | Chạy bằng Python trong `.venv`, không dùng Python hệ thống |
| Docker: `denied` hoặc không tải được image | Kiểm tra kết nối mạng và Docker Desktop đã khởi động |
