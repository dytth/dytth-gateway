# Dytth Gateway (`gateway.dytth.xyz`)

Edge API gateway & security layer chạy trên **Cloudflare Workers**, phục vụ toàn bộ hệ sinh thái `dytth.xyz` / `dytth.is-a.dev` mà không cần server/VPS truyền thống.

## Tác dụng chính

1. **Ẩn backend Google Apps Script & Google Sheet**
   - Proxy toàn bộ request đọc dữ liệu dự án (`/v1/projects`) và ghi telemetry (`/v1/ping`) qua Cloudflare Worker.
   - URL Apps Script gốc và cấu trúc Google Sheet không bao giờ xuất hiện trong mã nguồn frontend hay DevTools của người dùng.
   - Google Drive (`dytth_projects_db` và thư mục `media`) có thể khóa hoàn toàn ở chế độ **owner-only**.

2. **Phân phối ảnh tốc độ cao từ Cloudflare KV + Edge Cache (`/assets/*`)**
   - Toàn bộ ảnh dự án được lưu bản sao trên Cloudflare Workers KV (`ASSETS_KV`) và cache bất biến 1 năm tại CDN edge (`Cache-Control: public, max-age=31536000, immutable`).
   - Khi `/v1/projects` trả dữ liệu JSON về client, hàm `rewriteDriveUrls()` tự động chuyển đổi đệ quy các link Google Drive thành `https://gateway.dytth.xyz/assets/<tên-file>`.
   - Giảm tải, tránh rate limit của Google Drive và không làm lộ Drive file ID.

3. **Thu thập telemetry nhẹ & an toàn (`/v1/ping`)**
   - Tiếp nhận lượt truy cập từ các domain trong `ALLOWED_ORIGINS` / `ALLOWED_SITES` mà không cần cookie tracking bên thứ ba.
   - Gửi bất đồng bộ sang backend bằng `ctx.waitUntil()`, trả về `204 No Content` tức thì để không chặn trình duyệt.

4. **Trang khóa `403 ĐỪNG TÒ MÒ`**
   - Mọi truy cập vào `/` hoặc đường dẫn không hợp lệ đều nhận trang `403 Forbidden` phong cách dark neon (`ĐỪNG TÒ MÒ // [ ACCESS RESTRICTED // SYSTEM PROTECTED ]`).

## Kiến trúc

```mermaid
flowchart LR
  User["Trình duyệt (dytth.is-a.dev / dytth.xyz / amthanhcu.dytth.xyz)"]
  WAF["Cloudflare WAF Rate Limit"]
  Worker["Cloudflare Worker (gateway.dytth.xyz)"]
  KV["Cloudflare KV (ASSETS_KV)"]
  Cache["Cloudflare Edge Cache"]
  ProjAPI["Google Apps Script (PROJECTS_BACKEND)"]
  TelAPI["Google Apps Script (TELEMETRY_BACKEND)"]

  User --> WAF --> Worker
  Worker -- "GET /assets/*" --> Cache --> KV
  Worker -- "GET /v1/projects (cache 300s)" --> ProjAPI
  Worker -- "POST /v1/ping (async waitUntil)" --> TelAPI
  Worker -- "Mọi route khác" --> Lockdown["403 ĐỪNG TÒ MÒ"]
```

## Các endpoint

| Method | Path | Chức năng |
| --- | --- | --- |
| `GET` / `HEAD` | `/assets/<key>` | Trả ảnh tĩnh từ `ASSETS_KV` + Edge Cache. Key không nằm trong `VALID_ASSET_KEYS` trả `404` ngay trên RAM (0 lượt đọc KV). |
| `GET` | `/v1/projects` | Proxy dữ liệu danh mục dự án (edge cache `300s`, browser cache `60s`), tự động rewrite URL Drive sang `/assets/*`. |
| `POST` | `/v1/ping` | Nhận telemetry JSON (tối đa `2048` bytes), kiểm tra `site` / `path` / `device` / `cid`, làm sạch dữ liệu rồi chuyển tiếp nền (`204`). |
| `*` | `/*` | Trả về trang `403 ĐỪNG TÒ MÒ`. |

## Các lớp bảo mật đã triển khai

- **Chống cache-miss flood đốt KV quota:** Kiểm tra regex ký tự hợp lệ và allowlist `VALID_ASSET_KEYS` ngay trong bộ nhớ trước khi chạm tới `caches.default` hay `ASSETS_KV`.
- **Chặn bypass `Content-Length` bằng chunked encoding:** Dùng `readLimitedText(request, 2048)` để đọc stream và cắt ngay nếu vượt quá `2048` bytes.
- **Chống Formula/CSV Injection:** `sanitizeForSheet()` tự động thêm dấu `'` đầu chuỗi khi giá trị bắt đầu bằng `=`, `+`, `-`, `@`, `\t`, `\r`.
- **CORS allowlist & HTTP hardening:** Chỉ cho phép origin hợp lệ trên trình duyệt (`ALLOWED_ORIGINS`), trả `X-Content-Type-Options: nosniff` và `Cache-Control: no-store` trên các API nhạy cảm/lỗi.
- **Rate Limiting hai lớp:** Rule Cloudflare WAF ở tầng edge trên `POST /v1/ping` kết hợp fallback rate limiter trong Worker (hỗ trợ gắn binding `RATE_LIMITER`).
- **Tách riêng secrets:** Bản mã nguồn trên GitHub sử dụng `env.TELEMETRY_BACKEND`, `env.PROJECTS_BACKEND` và placeholder cho `DRIVE_ASSET_MAP` — **không** chứa URL backend thật, ID KV hay Drive ID riêng tư.

## Cài đặt & Deploy

```bash
cp wrangler.toml.example wrangler.toml
# Điền <YOUR_KV_NAMESPACE_ID> trong wrangler.toml và ánh xạ Drive ID -> tên file trong worker.js

npx wrangler secret put TELEMETRY_BACKEND
npx wrangler secret put PROJECTS_BACKEND
npx wrangler deploy
```

> **Khuyến nghị thêm:** Tạo 1 Cloudflare WAF Rate Limiting rule (có sẵn miễn phí trên gói Free) cho `POST /v1/ping` (ví dụ `10 req / 10s` theo `cf.colo.id + ip.src` → `block 10s`) và giữ quyền truy cập Google Sheet / thư mục ảnh Drive ở mức **owner-only**.
