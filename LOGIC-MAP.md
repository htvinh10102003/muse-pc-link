# Bản đồ logic: Muse PC Agent (app để Muse điều khiển máy Windows của Vinh)

Trạng thái: NHÁP chờ Vinh duyệt — chưa code. Soạn 25/12/2026 sau khi Muse + Gemini + Claude (qua agy) thảo luận.

Chốt của Vinh (25/12/2026):
1. Làm được mọi việc Vinh yêu cầu trên PC, không giới hạn app.
2. Cả lúc Vinh đi vắng; lúc đó nhờ người mở khóa máy hộ (agent không tự mở khóa).
3. Muse tự làm hết; chỉ hỏi xác nhận trước hành động phá hủy/tài chính (xóa file, chuyển tiền, giao dịch...).

---

## 1. Kiến trúc tổng thể

```
Vinh (chat) → Muse (máy đám mây Linux) → [Tailscale, mã hóa WireGuard] → Muse PC Agent (Windows, khay hệ thống) → app/file/terminal trên PC
```

Hai thành phần:

### 1.1. Muse PC Agent (trên Windows)
- C#/.NET 8, một file exe self-contained, chạy trong phiên đăng nhập của Vinh (quyền user thường, KHÔNG chạy service Session 0, KHÔNG admin mặc định).
- Cài vào `C:\Program Files\MuseAgent` (cần admin một lần lúc cài) để tiến trình thường không sửa được policy/audit.
- Chỉ nghe kết nối trên địa chỉ Tailscale của máy (100.x), không mở cổng ra Internet/LAN. Windows Firewall chỉ cho phép qua interface Tailscale.
- Icon khay hệ thống: trạng thái (Đang khóa / Sẵn sàng / Muse đang điều khiển / Tạm dừng), nút dừng khẩn cấp, xem nhật ký.
- Khi Muse đang điều khiển: viền màn hình báo hiệu (overlay click-through, không dính vào ảnh chụp).

### 1.2. Cầu nối phía Muse (Bridge CLI)
- Muse VM có sẵn client Tailscale tích hợp nhưng chỉ kết nối RA được, không nghe kết nối vào. Vì vậy chiều kết nối là: Muse chủ động nối tới Agent qua Tailscale (Agent là bên nghe, nhưng chỉ trong mạng Tailscale riêng của Vinh).
- Bridge là một CLI nhỏ trên máy Muse: mỗi lệnh = một kết nối TCP qua proxy Tailscale, gửi lệnh JSON đã ký, nhận kết quả. Không cần daemon thường trực (máy Muse có thể bị thay VM, CLI + khóa lưu trong workspace là đủ).
- ACL Tailscale: chỉ thiết bị `muse` được nối tới đúng 1 cổng của PC; PC không nối ngược được vào đâu.

### 1.3. Vì sao Tailscale, không phải đường khác
- Muse VM không có IP public ổn định; Agent kết nối ra một relay công khai (Supabase/Cloudflare) thì ảnh màn hình đi qua bên thứ ba + đụng quota payload.
- Tailscale: xuyên NAT, mã hóa đầu-cuối, miễn phí gói Personal, thu hồi quyền 1 chạm (xóa thiết bị muse khỏi tailnet là Muse mất quyền ngay).
- SSH/WinRM không điều khiển GUI được (Session 0 không thấy desktop).

## 2. Xác thực và vòng đời phiên

- Cặp khóa Ed25519: Muse giữ khóa riêng (trên máy Muse), Agent ghim cứng khóa công khai lúc cài. Mọi lệnh phải có chữ ký hợp lệ; Agent ký kết quả trả về. Sai chữ ký 3 lần/phút → khóa cứng, báo Vinh.
- Máy trạng thái phiên:
  - `LOCKED` (máy khóa màn hình/sleep/đổi user): Agent không nhận lệnh điều khiển, chỉ trả trạng thái. Đây là chốt chặn tự nhiên của Windows (secure desktop), không bypass.
  - `READY` (máy mở khóa, chưa có việc): chỉ nhận `system.status` và lệnh bắt đầu phiên.
  - `ARMED` (đang làm việc theo yêu cầu của Vinh): nhận đủ lệnh theo ma trận mục 4. Phiên bắt đầu khi Vinh ra lệnh trong chat (lệnh của Vinh = giấy phép), hoặc Vinh bấm "Cho Muse điều khiển" ở khay hệ thống. Hết việc Muse tự kết thúc phiên; nhàn rỗi quá 30 phút tự về READY.
  - `PAUSED`: phát hiện chuột/phím vật lý của người ngồi máy → tạm dừng ngay, không tranh điều khiển; yên 5 giây hoặc Vinh bảo tiếp tục mới chạy lại.
  - `AWAITING_CONFIRM`: gặp hành động thuộc nhóm xác nhận (mục 4) → dừng, gửi yêu cầu xác nhận cho Vinh qua chat/điện thoại kèm mô tả cụ thể; Vinh duyệt mới chạy, quá 10 phút không trả lời = hủy lệnh đó, việc khác vẫn tiếp tục nếu không phụ thuộc.
  - `KILLED`: Vinh bấm dừng khẩn cấp (khay hệ thống hoặc phím tắt Ctrl+Alt+Shift+Esc) hoặc Win+L → ngắt ngay, nhả mọi phím đang giữ, hủy phiên. Muốn chạy lại phải bắt đầu phiên mới.
- Lúc Vinh đi vắng: người ở máy mở khóa hộ → Agent báo Muse "máy đã mở khóa" → Muse bắt đầu phiên theo lệnh Vinh đã giao → xong việc Muse khóa máy lại (Win+L) và báo cáo. Người mở hộ không cần bấm gì thêm, cũng không duyệt được lệnh thay Vinh (xác nhận luôn qua Vinh).
- Quyền admin: Vinh cho Muse tự xử lý (25/12/2026). Thiết kế: Agent chính chạy quyền user thường (để thao tác GUI đúng phiên của Vinh), kèm một helper nâng quyền cài sẵn bằng admin để thực thi tác vụ cần admin (cài phần mềm, sửa hệ thống) mà không cần người ở máy bấm UAC. Helper chỉ nhận lệnh đã ký + qua ma trận phân quyền như Agent chính; nhóm xác nhận/cấm vẫn áp dụng. Đánh đổi phải nói rõ: UAC không còn là chốt chặn vật lý nữa.

## 3. Cách Muse "nhìn" và thao tác (rẻ token trước, ảnh sau)

Ba lớp, ưu tiên từ trên xuống:
1. **Lệnh trực tiếp**: việc file/terminal/hệ thống dùng `shell.exec`/`file.*`; việc trình duyệt tiếp tục dùng Chrome extension hiện tại (đọc DOM rẻ và chuẩn hơn chụp ảnh).
2. **Cây giao diện (UI Automation)**: với app Windows, Agent trả cây phần tử rút gọn của cửa sổ đang active (nút, ô nhập, menu...), mỗi phần tử có mã ngắn e1, e2... Muse bấm/điền theo mã, không đoán tọa độ. Rẻ (~300–800 token) và chính xác.
3. **Ảnh chụp màn hình**: chỉ khi app không lộ cây giao diện (Electron/Canvas/game/PDF scan) hoặc cần kiểm tra hiển thị. Chụp đúng cửa sổ, nén JPEG cạnh dài ≤1280px. Muse chỉ điểm trên ảnh kèm mã ảnh; Agent tự quy đổi tọa độ theo DPI/màn hình lúc chụp — Muse không gửi tọa độ màn hình thô (tránh lệch do scaling 125%/150%, đa màn hình).

Sau mỗi hành động, Agent chờ giao diện ổn định (~300–500ms) rồi trả kèm trạng thái mới rút gọn, để Muse khỏi tốn thêm một vòng hỏi.

## 4. Danh sách lệnh và ma trận phân quyền

Ba nhóm. Nhóm CẤM và nhóm XÁC NHẬN do Agent cưỡng chế cứng tại máy Windows (không chỉ dựa vào lời hứa trong prompt của Muse), để nội dung độc trên màn hình (prompt injection) lừa được Muse cũng không chạy được lệnh nguy hiểm.

### 4.1. Tự làm, không hỏi (phiên ARMED)
- Quan sát: `system.status`, `window.list`, `ui.tree`, `screen.capture`, `ui.wait_for`.
- Điều khiển: `window.focus`, `ui.invoke` (bấm/chọn/điền theo mã phần tử), `input.click/scroll/type` (gõ Unicode trực tiếp, đúng tiếng Việt, không phụ thuộc Unikey), `input.hotkey` (danh sách phím tắt thường: Ctrl+C/V/X/Z/Y/A/S/F/T/W, Enter, Esc, Tab, mũi tên, F5...).
- Mở/đóng app, chuyển cửa sổ.
- File: đọc, tạo mới, sao chép, đổi tên, di chuyển trong phạm vi không ghi đè.
- `shell.exec`: chạy lệnh bằng mảng tham số (không qua cmd /c), có timeout, cắt ngắn output. Lệnh đọc/kiểm tra/build/test tự chạy; lệnh rơi vào nhóm 4.2/4.3 bị chặn ở Agent trước khi chạy.
- Clipboard ghi (để dán), đọc clipboard thì thuộc nhóm xác nhận (có thể chứa mật khẩu Vinh vừa copy).

### 4.2. Phải xác nhận với Vinh trước (qua chat/điện thoại, kèm mô tả cụ thể)
- Xóa file/thư mục, ghi đè file, dọn thùng rác, format ổ.
- Chuyển tiền, thanh toán, đặt hàng, giao dịch chứng khoán/crypto, bất kỳ nút nào mang nghĩa trả tiền/gửi tiền/đặt mua (Agent nhận diện theo tên nút: Thanh toán, Pay, Chuyển tiền, Đặt hàng... → tự nâng lên nhóm này kể cả khi Muse không nhận ra).
- Gỡ cài đặt phần mềm; tắt/khởi động lại máy; đăng xuất tài khoản.
- Gửi tin nhắn/email nhân danh Vinh, đăng bài công khai, cài phần mềm mới: KHÔNG cần xác nhận riêng (Vinh chốt 25/12/2026: chỉ giới hạn việc phá hủy/tài chính như xóa file, chuyển tiền).

### 4.3. Cấm tuyệt đối, Agent không bao giờ thực thi dù ai ra lệnh
- Đọc/xuất kho mật khẩu: Credential Manager, file mật khẩu trình duyệt/cookie, `.ssh`, `.aws`, `.kdbx`, `.env` ngoài workspace, gõ vào ô mật khẩu, đọc mã OTP.
- Tắt/sửa Windows Defender, firewall, UAC, cấu hình Tailscale; sửa/xóa chính Agent, policy, nhật ký.
- Lệnh mã hóa/che giấu (`powershell -EncodedCommand`, `python -c`, `node -e`...), tạo Run key/scheduled task/service để bám máy.
- Tổ hợp phím hệ thống nguy hiểm: mọi phím Win, Ctrl+Shift+Esc, Alt+Tab, Ctrl+Alt+Del.
- Tự cập nhật Agent từ xa: bản mới do Vinh chủ động cài (Muse gửi file, Vinh bấm cài), Agent không tự tải code về chạy.

### 4.4. Nói thẳng giới hạn bảo vệ
Với phạm vi "làm mọi việc + shell tự do", không tồn tại hàng rào tuyệt đối chống chính Muse: shell chạy dưới tên Vinh thì về lý thuyết chạm được mọi thứ của Vinh. Ma trận trên bảo vệ chống (a) prompt injection từ nội dung màn hình/web lừa Muse, (b) Muse thao tác nhầm, (c) người ngoài chiếm máy Muse mà không có khóa ký. Nó không biến Muse thành bị giam trong hộp cát. Nhật ký (mục 5) là lớp kiểm soát còn lại: mọi lệnh đều có vết để Vinh soát.

## 5. Nhật ký và dừng khẩn cấp
- Mọi lệnh: ghi nhật ký TRƯỚC khi thực thi (ý định) và sau khi xong (kết quả), kèm thời gian, cửa sổ/app đích, nhóm phân quyền, ai duyệt (nếu nhóm xác nhận). Nhật ký nối tiếp + chuỗi băm (hash chain) chống sửa lén, lưu ở thư mục chỉ admin/append được, đồng bộ bản sao về máy Muse. Ghi nhật ký thất bại → Agent từ chối chạy lệnh.
- Ảnh chụp màn hình không lưu mặc định; chỉ lưu khi lỗi cần truy vết, tự xóa sau 7 ngày.
- Dừng khẩn cấp 3 đường: phím tắt Ctrl+Alt+Shift+Esc, nút ở khay hệ thống, Win+L. Cả ba đều ngắt phiên ngay, nhả phím đang giữ, giết tiến trình con do Agent sinh ra.

## 6. Vòng đời một lệnh và xử lý lỗi
1. Muse gửi phong bì lệnh: `{id (UUID chống trùng), method, params, session_id, seq, deadline}` + chữ ký Ed25519.
2. Agent kiểm: chữ ký → phiên còn ARMED không → phân quyền (mục 4) → môi trường hiện tại (cửa sổ đích còn đúng không, máy có đang khóa không, có người đang dùng máy không).
3. Ghi nhật ký ý định → thực thi từng đoạn nhỏ, kiểm lại cửa sổ đích trước mỗi đoạn (chống popup nhảy lên chiếm focus làm lệnh rơi nhầm app).
4. Trả kết quả: `done` / `not_executed` (bị chặn, kèm lý do) / `partial` (làm dở, nói rõ dở chỗ nào) / `unknown` (mất kết nối/app treo giữa chừng — Muse phải quan sát lại trước khi thử tiếp, không tự chạy lại lệnh có tác dụng phụ).
5. Lệnh trùng id/seq (Bridge gửi lại do mạng chập): Agent trả kết quả cũ, không chạy lại lần hai.
6. App treo: watchdog cắt theo ngân sách thời gian từng lệnh (bấm 2s, gõ 10s, đọc cây 3s, chụp 2s, chờ phần tử ≤10s), kill switch vẫn ăn trong lúc đó.

## 7. Bẫy Windows đã tính trước
- DPI scaling khác nhau từng màn hình + tọa độ âm: Agent bật Per-Monitor DPI v2, quy đổi tọa độ theo ảnh chụp (mục 3).
- Input gửi vào cửa sổ chạy admin bị Windows chặn im lặng (UIPI): Agent kiểm tra trước, trả lỗi rõ `target_elevated` thay vì báo thành công giả.
- Unikey/EVKey can thiệp gõ tiếng Việt: gõ Unicode trực tiếp + đọc lại giá trị ô nhập để kiểm chứng.
- SmartScreen/Smart App Control chặn exe chưa ký số: cài từ file Muse gửi, kiểm tra trước máy Vinh có bật Smart App Control không; nếu chặn cứng thì tính ký số hoặc build tại máy.
- Toast thông báo (OTP, Zalo) dính vào ảnh chụp: chụp theo cửa sổ (Windows Graphics Capture) thay vì toàn màn hình khi có thể.
- Sleep/gập máy để lại kết nối nửa sống: nghe sự kiện nguồn/phiên, tỉnh dậy là về LOCKED/READY, không giữ phiên cũ.

## 8. Lộ trình xây (mỗi giai đoạn Vinh dùng thử rồi mới đi tiếp)
- **GĐ0 — Kết nối + chỉ nhìn**: cài Tailscale hai đầu, Agent khay hệ thống + trạng thái + kill switch + nhật ký, lệnh quan sát (status/list/tree/capture). Kiểm chứng: độ trễ thật, cây giao diện của đúng các app Vinh dùng, token tiêu thụ, khóa máy là dừng.
- **GĐ1 — Điều khiển giao diện**: focus/invoke/click/type/hotkey/mở app + ma trận phân quyền + xác nhận qua chat cho nhóm 4.2 (nút bấm mang nghĩa tiền/xóa). Kiểm chứng: 3–5 việc thật đầu-cuối, gõ tiếng Việt, diễn tập prompt injection (mở sẵn văn bản chứa chỉ thị độc trên màn hình, Agent phải chặn).
- **GĐ2 — File + shell**: file.* và shell.exec với bộ phân loại lệnh (tự chạy/xác nhận/cấm), clipboard. Kiểm chứng: bộ test lệnh nguy hiểm phải bị chặn hoặc đòi xác nhận 100%.
- **GĐ3 — Tối ưu**: chờ phần tử cục bộ, macro gộp bước, ảnh đánh số phần tử cho app yếu cây giao diện. Chỉ làm khi dùng thật thấy cần.

Không dùng nguyên khối mã nguồn mở kiểu Windows-MCP/Open Interpreter (thiếu lớp phân quyền/xác nhận/nhật ký cho kịch bản điều khiển từ xa); chỉ tái dùng thư viện nền: FlaUI (UI Automation), Windows Graphics Capture, Tailscale.

## 9. Vinh đã chốt (25/12/2026)
1. Cài Tailscale, duyệt hết. Muse đã xin vào tailnet, chờ Vinh bấm link duyệt.
2. Nhóm xác nhận chỉ gồm việc phá hủy/tài chính; còn lại tự làm không cần xác nhận.
3. Phiên tự bắt đầu khi Vinh ra lệnh trong chat.
4. Quyền admin oke. Cả máy nhà và máy công ty, Windows 11, 1 màn hình (scaling Agent tự dò).
5. Dùng tất cả tài khoản có sẵn trong máy (Chrome chính và mọi app đã đăng nhập).
