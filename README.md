# Muse PC Link

<p align="center">
  <img src="assets/logo-transparent.png" alt="Logo Muse PC Link" width="180">
</p>

<p align="center">
  <a href="https://github.com/htvinh10102003/muse-pc-link/releases/latest"><img alt="Bản phát hành mới nhất" src="https://img.shields.io/github/v/release/htvinh10102003/muse-pc-link"></a>
  <a href="https://github.com/htvinh10102003/muse-pc-link/releases"><img alt="Lượt tải" src="https://img.shields.io/github/downloads/htvinh10102003/muse-pc-link/total"></a>
  <a href="LICENSE"><img alt="Giấy phép MIT" src="https://img.shields.io/github/license/htvinh10102003/muse-pc-link"></a>
  <a href="https://github.com/htvinh10102003/muse-pc-link/actions/workflows/build.yml"><img alt="Trạng thái build" src="https://github.com/htvinh10102003/muse-pc-link/actions/workflows/build.yml/badge.svg"></a>
</p>

[![M8ven Score](https://m8ven.ai/badge/mcp/htvinh10102003-muse-pc-link-q26c8p?v=a8818b25f9df2436fa2ae142983589f6)](https://m8ven.ai/mcp/htvinh10102003-muse-pc-link-q26c8p?s=readme)

<p align="center"><a href="README.en.md">English</a> · <strong>Tiếng Việt</strong></p>

*by Vinh Studio — phiên bản 1.3.1, mã nguồn mở (MIT)*

> **Ảnh chụp màn hình:** ảnh thật và GIF demo đang được chuẩn bị. Trong lúc chờ, trang này chỉ hiện logo dự án — không dùng ảnh dựng.

**Muse PC Link** là ứng dụng nhỏ gọn trên Windows giúp bạn kết nối máy tính cá nhân với trợ lý AI của riêng bạn qua mạng riêng mã hóa **Tailscale**, để AI hỗ trợ thao tác ứng dụng, quản lý tệp và chạy công việc theo đúng yêu cầu của bạn.

Tên gọi "Muse" là tên sản phẩm — **giao thức kết nối là giao thức mở**: bất kỳ AI nào có terminal, nằm trong cùng tailnet với máy Windows và nhận được mã phiên bạn gửi đều nối được qua cầu nối `bridge/muse_pc.py` (Python 3, chỉ thư viện chuẩn). Xem **[HUONG-DAN-CHO-AI.md](HUONG-DAN-CHO-AI.md)** (bản chung cho mọi AI: Muse, Claude Code/Desktop, Codex, Gemini CLI/Antigravity, Cursor/Windsurf/OpenClaw…) và **[HUONG-DAN-CHO-MUSE.md](HUONG-DAN-CHO-MUSE.md)** (phần riêng của Muse). Lưu ý: chat web thường (ChatGPT/Gemini/Claude trên trình duyệt) không có terminal nên **không** nối được — cần agent có terminal thật.

---

**Mới ở 1.3.1:** cài bằng bộ cài không còn phải gửi file `.md` cho AI nữa. Nút **Sao chép mã phiên + hướng dẫn** sao chép mẫu ngắn gồm mã phiên riêng một dòng, link raw để AI tự đọc hướng dẫn (https://raw.githubusercontent.com/htvinh10102003/muse-pc-link/main/HUONG-DAN-CHO-AI.md) và link tải Bridge/bản mới nhất (https://github.com/htvinh10102003/muse-pc-link/releases/latest). Cửa sổ chính có thêm liên kết **Hướng dẫn cho AI** mở trang hướng dẫn trên GitHub.

**Mới ở 1.3.0** (gộp cả snapshot diff của 1.2.1: cùng một app/màn hình chỉ gửi dòng snapshot mới — `snapshot_mode: "diff"`, chuyển giao diện mới gửi đủ 60 dòng `"full"`, ép bằng `--snapshot full|diff|none`):

1. **MCP gọn 6 tool**: adapter MCP chỉ còn 6 tool cốt lõi (`observe`/`interact`/`file_ops`/`shell`/`macro`/`machines`, chọn việc bằng `action`) thay bộ 20 tool cũ — schema `tools/list` giảm từ 6659 xuống 4870 byte.
2. **CONFIRM nêu tên máy + popup duyệt trên máy**: mọi mô tả xác nhận bắt đầu bằng `[Máy: TÊN-MÁY]`; người dùng đang trước máy (có thao tác chuột/phím trong 5 phút) sẽ thấy popup duyệt ngay trên màn hình, bấm Duyệt là lệnh chạy luôn; vắng mặt thì quay về `confirm_token` qua chat như cũ.
3. **Chắn rò rỉ rõ nhãn**: dữ liệu nhạy cảm chiều đọc che bằng nhãn `[REDACTED:API_KEY|JWT|CARD|OTP]`; số thẻ chỉ che khi qua kiểm tra Luhn (mã đơn/mã vạch dài không bị che nhầm). Thư mục tin cậy khai trong `trusted-folders.json` cạnh exe (mặc định rỗng) thì `file.read` trong đó không che.
4. **Tìm file `file-search`**: tìm theo mẫu tên glob, lọc ngày sửa, tìm chuỗi trong nội dung text/CSV ngay trên máy — khỏi kéo cả thư mục về.
5. **Giữ máy thức (keep-awake)**: trong lúc phiên hoạt động máy không ngủ (màn hình vẫn tắt được), hết phiên tự trả lại; công tắc trong cửa sổ chính, mặc định bật.
6. **Popup duyệt CONFIRM** như mục 2, kèm lỗi rõ `confirm_denied` (từ chối) / `confirm_timeout` (hết hạn duyệt) / `confirm_busy` (đang có yêu cầu duyệt khác).
7. **Job nền `job-start/status/cancel`**: lệnh dài chạy nền tối đa 30 phút/job, tối đa 4 job đồng thời, log giữ 1 MB/job đọc theo đoạn; phiên kết thúc là job bị hủy.
8. **Đọc tài liệu `doc-read`**: trích văn bản PDF/DOCX ngay trên máy (mặc định 20 trang, trần 100 trang/200.000 ký tự), lỗi rõ khi PDF scan không có lớp chữ hoặc bị mã hóa.
9. **Xuất/nhập macro**: `macro-export` ra JSON, `macro-import` xem trước danh sách/trùng tên rồi mới ghi; trùng tên chọn `skip` (mặc định) / `overwrite` (cần xác nhận) / `rename`.
10. **Giới hạn phiên theo thư mục + chỉ đọc**: khi tạo mã phiên, chọn thư mục được phép (tùy chọn, để trống = như cũ) và/hoặc bật **Phiên chỉ đọc** ngay trong cửa sổ chính. Agent chặn cứng lệnh ngoài thư mục và mọi thao tác ghi/giao diện ở phiên chỉ đọc; banner và trạng thái hiện rõ giới hạn.
11. **Đa màn hình + cắt vùng chụp**: `capture --monitor N --crop x,y,w,h` chụp đúng màn hình/vùng cần xem theo pixel vật lý; `status` liệt kê `monitors` (index, bounds, màn hình chính, scaling).
12. **Cập nhật trực tiếp trong app**: banner bản mới có nút **Cập nhật ngay** — bấm mới tải bộ cài từ GitHub Release, kiểm SHA-256 đối chiếu `checksums.txt`, sao lưu cấu hình, cài im lặng và tự mở lại. Sai checksum/lỗi tải thì báo rõ, giữ bản cũ, không chạy file; không bao giờ tự cập nhật khi chưa bấm.

**Mới ở 1.2.0:** bộ cài một chạm (không cần admin) + app tự báo bản mới; lịch sử phiên trong app; macro việc lặp; điều khiển hai máy nhà/công ty song song; OCR tiếng Việt; adapter MCP cho Claude Desktop/Cursor/VS Code; chắn rò rỉ dữ liệu nhạy cảm chiều đọc; sửa file theo khối có sao lưu `.bak`.

**Mới ở 1.1.1:** đọc file lớn theo đoạn (`file-read --offset/--length`, tối đa 1 MB/đoạn kèm `next_offset`) và helper `bridge/xlsx_peek.py` xem nhanh Excel `.xlsx` nặng ngay trên máy (danh sách sheet, dòng đầu, tìm theo từ khóa) mà không kéo cả file về.

## 1. Muse PC Link hoạt động như thế nào?

- **Chỉ kết nối trong mạng riêng Tailscale**: Ứng dụng chỉ lắng nghe trên địa chỉ mạng Tailscale của máy (`100.64.x.x`, cổng `47631`), tuyệt đối không mở cổng ra mạng LAN, Wi-Fi công cộng hay Internet.
- **Mã phiên dùng một lần (`muse-pc://...`)**: Mỗi mã phiên chỉ có hiệu lực **15 phút** và chỉ mở được **đúng 1 phiên duy nhất**. Ngay khi Muse kết nối, mã đó tự động bị hủy để không ai có thể dùng lại.
- **Chốt chặn an toàn ngay trên máy bạn**: Mọi lệnh đều phải có chữ ký số hợp lệ của Muse. Các thao tác nhạy cảm (xóa file, ghi đè file, đọc clipboard, giao dịch/thanh toán, tắt máy...) bị khóa cứng ở mức ứng dụng và bắt buộc Muse phải hỏi bạn xác nhận trước.
- **Bạn luôn nắm quyền kiểm soát**: Đụng chuột/bàn phím là Muse tự nhường quyền tạm dừng; khóa màn hình (`Win + L`) hoặc bấm phím tắt dừng khẩn cấp là phiên điều khiển ngắt ngay lập tức.

---

## 2. Cài đặt và mở lần đầu

1. **Yêu cầu hệ thống**: Windows 10 hoặc Windows 11 (64-bit). Không cần cài thêm .NET vì `MusePCLink.exe` đã đóng gói sẵn mọi thành phần cần thiết.
2. **Giải nén**: Giải nén toàn bộ thư mục ứng dụng vào một nơi cố định trên máy (ví dụ `C:\MusePCLink` hoặc thư mục riêng trong `Documents`).
3. **Chạy ứng dụng**: Nhấp đúp vào **`MusePCLink.exe`**.
4. **Nếu Windows SmartScreen hiện cảnh báo màu xanh** (*"Windows protected your PC"* do file thực thi chưa gắn chữ ký số thương mại):
   - Bấm vào dòng chữ **More info** (*Thông tin thêm*).
   - Bấm nút **Run anyway** (*Vẫn chạy*).

> **Lưu ý về thư mục dữ liệu**: Khi chạy, `MusePCLink.exe` sẽ tự tạo `config.json`, `agent-keys.json` và thư mục nhật ký `logs/` ngay cạnh file `.exe`, đồng thời khóa quyền truy cập (NTFS ACL) chỉ cho duy nhất tài khoản Windows hiện tại của bạn đọc được.

---

## 3. Hướng dẫn thiết lập 3 bước lần đầu (Onboarding)

Khi mở lần đầu (hoặc khi chọn **Làm lại hướng dẫn** ở khay hệ thống), ứng dụng sẽ dẫn bạn qua tối đa 3 màn hình ngắn gọn — bước nào máy đã có sẵn sẽ tự động bỏ qua:

1. **Màn 1 — Kết nối mạng Tailscale**:
   - Bấm **Bắt đầu**.
   - Nếu máy chưa có Tailscale: ứng dụng tự động tải bộ cài MSI chính thức từ `pkgs.tailscale.com`, kiểm tra chữ ký số chính hãng của **Tailscale Inc.** rồi cài đặt (Windows sẽ hỏi xác nhận quyền quản trị UAC **1 lần** — hãy bấm **Yes**).
   - Nếu chưa đăng nhập Tailscale: trình duyệt sẽ tự mở trang đăng nhập Tailscale. Ngay khi bạn đăng nhập xong và máy nhận địa chỉ `100.64.x.x`, ứng dụng tự chuyển sang Màn 2.
2. **Màn 2 — Ghép nối với Muse**:
   - Không cần gửi kèm file `.md`: nội dung sao chép đã chứa link công khai để AI tự đọc hướng dẫn và link tải Bridge/bản mới nhất (duyệt link xin gia nhập mạng Tailscale nếu Muse gửi link yêu cầu duyệt thiết bị).
   - Bấm nút **Sao chép mã phiên + hướng dẫn cho Muse**, rồi dán gửi vào khung chat với Muse.
   - Khi Muse kết nối thành công, cửa sổ sẽ tự động chuyển sang Màn 3.
3. **Màn 3 — Hoàn tất**:
   - Hai tùy chọn an toàn đã được bật sẵn: **Tự khởi động cùng Windows** và **Phím dừng khẩn cấp (`Ctrl + Alt + Shift + Esc`)**.
   - Bấm **Xong** để ứng dụng thu gọn xuống khay hệ thống ở góc phải dưới màn hình.

---

## 4. Sử dụng hằng ngày và ý nghĩa trạng thái

Nhấp đúp vào biểu tượng **Muse PC Link** ở khay hệ thống (gần đồng hồ Windows) để mở cửa sổ chính bất kỳ lúc nào:

| Trạng thái hiển thị | Màu sắc | Ý nghĩa |
| :--- | :--- | :--- |
| **Chưa kết nối** | Xám | Chưa thấy mạng Tailscale (`100.64.x.x`). Ứng dụng tự dò lại mỗi 5 giây. |
| **Đang chờ Muse** | Xanh dương | Đã sẵn sàng. Bạn có thể bấm **Sao chép mã phiên + hướng dẫn cho Muse** để gửi mã. |
| **Muse đang điều khiển** | Tím nhạt | Muse đã kết nối vào phiên hiện tại và đang làm việc. |
| **Tạm dừng** | Xám đậm | Bạn đang rê chuột/gõ phím (Muse tự nhường 5 giây) hoặc máy đang khóa màn hình. |
| **Đã dừng** | Đỏ nhạt | Phiên trước vừa được bạn bấm dừng. Mã phiên mới đã sẵn sàng bên dưới khi cần nối lại. |

Khi cần mở phiên mới cho Muse, bạn chỉ cần mở cửa sổ chính, bấm **Sao chép mã phiên + hướng dẫn cho Muse** và dán vào khung chat. Nội dung sao chép đã bao gồm sẵn câu dặn dò chuẩn, toàn bộ mã phiên `muse-pc://...` riêng một dòng, link raw hướng dẫn cho AI tự đọc (https://raw.githubusercontent.com/htvinh10102003/muse-pc-link/main/HUONG-DAN-CHO-AI.md) và link tải Bridge/bản mới nhất (https://github.com/htvinh10102003/muse-pc-link/releases/latest). Liên kết **Hướng dẫn cho AI** trong cửa sổ chính mở trang hướng dẫn trên GitHub (https://github.com/htvinh10102003/muse-pc-link/blob/main/HUONG-DAN-CHO-AI.md).

**Giới hạn phiên (tùy chọn, từ 1.3.0):** trong cửa sổ chính, mục **Giới hạn phiên** cho chọn **thư mục được phép** (để trống = không giới hạn như cũ) và công tắc **Phiên chỉ đọc** (AI chỉ quan sát/đọc). Đổi lựa chọn sẽ tạo mã phiên mới — mã cũ hết hiệu lực. Giới hạn hiện rõ dưới mục chọn, trong câu sao chép gửi AI, trên banner khi phiên chạy và trong `status` (`scope`/`read_only`).

**Cập nhật bản mới (từ 1.3.0):** khi có bản mới, banner trong cửa sổ chính hiện nút **Cập nhật ngay**. Chỉ khi bạn bấm, app mới hỏi xác nhận (kèm cảnh báo bộ cài có thể chưa ký số), tải bộ cài + `checksums.txt` từ GitHub Release chính thức với thanh tiến trình, kiểm SHA-256 (sai là dừng, giữ bản cũ), kiểm chữ ký Authenticode (chưa ký sẽ cảnh báo và hỏi lại), sao lưu `config.json`/`macros.json`/`trusted-folders.json` vào `backups/update-<thời gian>/` cạnh exe, rồi cài im lặng theo người dùng và tự đóng/mở lại.

*(Ở chân cửa sổ chính cạnh dòng `by Vinh Studio` có mục **Mời Vinh Studio một ly cà phê** — hoàn toàn tự nguyện, chỉ mở mã QR khi bạn chủ động bấm vào và không bao giờ tự bật làm phiền).*

### Banner trên cùng màn hình (từ phiên bản 1.1.0)

Trong lúc Muse có quyền điều khiển, một banner nhỏ luôn hiện ở **giữa mép trên màn hình chính** để bạn biết ngay máy đang được điều khiển:

| Banner | Màu sắc | Ý nghĩa |
| :--- | :--- | :--- |
| **Muse đang kiểm soát máy tính** · Tắt khẩn cấp: Ctrl+Alt+Shift+Esc | Xanh dương, chữ trắng | Muse đang ở trong phiên điều khiển. Chấm tròn bên trái sẽ sáng mờ nhẹ nhịp nhàng khi Muse đang thực hiện một thao tác. |
| **Muse đang tạm dừng — bạn đang thao tác** | Xám xanh nhạt | Bạn vừa dùng chuột/bàn phím nên Muse tự nhường quyền, chờ bạn xong việc. |
| *(không hiện banner)* | — | Chưa kết nối, đang chờ Muse, đã dừng hoặc máy đang khóa màn hình. |

- Banner **không chặn chuột và không lấy focus**: bạn vẫn bấm, kéo, gõ xuyên qua vùng banner như bình thường. Banner không có trên thanh taskbar hay Alt+Tab.
- Banner **không xuất hiện trong ảnh chụp màn hình** mà Muse chụp (trên Windows 10 bản 2004 trở lên và Windows 11).
- Banner tự căn chỉnh theo độ phân giải và mức phóng to (100%, 125%, 150%...) của màn hình chính.

---

## 5. Dừng điều khiển khẩn cấp (ngắt ngay lập tức)

Bạn có **3 cách** để cắt quyền điều khiển của Muse ngay tức thì ở bất kỳ thời điểm nào:

1. **Phím tắt toàn cục**: Nhấn **`Ctrl + Alt + Shift + Esc`** trên bàn phím (hoạt động ngay cả khi cửa sổ Muse PC Link đang ẩn).
2. **Nút Dừng trên giao diện / khay hệ thống**: Bấm **Dừng điều khiển ngay** trong cửa sổ chính, hoặc nhấp chuột phải vào biểu tượng Muse PC Link ở khay hệ thống và chọn **Dừng điều khiển ngay**.
3. **Khóa màn hình Windows**: Nhấn **`Win + L`** (hoặc gập laptop / đưa máy vào chế độ Sleep).

Khi dừng hoặc khóa máy, Muse PC Link sẽ hủy phiên ngay lập tức, nhả mọi phím bổ trợ, kết thúc các tiến trình con do phiên đó mở ra và vô hiệu hóa mã phiên cũ. Muốn Muse làm việc lại, bạn phải chủ động gửi mã phiên mới.

*(Ngoài ra, nếu phiên không có hoạt động nào trong **60 phút**, phiên cũng tự động kết thúc để bảo vệ máy).*

---

## 6. Quy tắc bảo vệ dữ liệu & Lưu ý quan trọng khi chia sẻ ứng dụng

### Những việc Muse PC Link bảo vệ cứng trên máy bạn
- **Bắt buộc hỏi bạn xác nhận trước**: Xóa file/thư mục (chuyển vào Thùng rác), ghi đè file đã có, đọc nội dung Clipboard, bấm các nút giao diện liên quan đến tiền bạc/thanh toán/mua hàng/xóa/gỡ cài đặt, gõ lệnh có xuống dòng vào cửa sổ Terminal, đóng cửa sổ bằng `Alt + F4`, tắt hoặc khởi động lại máy.
- **Giới hạn phiên bạn chọn**: thư mục được phép + chỉ đọc (mục 4) được Agent cưỡng chế cứng — lệnh file/shell/tài liệu/tìm kiếm ngoài thư mục bị chặn; phiên chỉ đọc chặn mọi ghi/xóa/shell/job/thao tác giao diện, chỉ còn quan sát/đọc (đọc clipboard vẫn phải xác nhận như cũ).
- **Cấm tuyệt đối (không bao giờ thực thi)**:
  - Điền hoặc gõ chữ vào **ô mật khẩu**.
  - Đọc kho mật khẩu Windows Credential Manager, tệp mật khẩu/cookie trình duyệt (Chrome, Edge, Firefox...), thư mục `.ssh`, `.aws`, `.gnupg`, kho mật khẩu `*.kdbx`, các tệp `.env`, cũng như chính thư mục chứa `MusePCLink.exe`, khóa và nhật ký.
  - Gửi thao tác chuột/phím vào các cửa sổ đang chạy dưới quyền Quản trị viên (**Administrator / Elevated**) hoặc bấm vào thanh Taskbar / Start Menu / khay hệ thống.
  - Chạy lệnh mã hóa che giấu (`powershell -EncodedCommand`, `python -c`, `node -e`...) hoặc tắt tường lửa / Windows Defender / sửa cấu hình Tailscale.

### Lưu ý bắt buộc khi chia sẻ gói Muse PC Link cho người khác
- **Mỗi người dùng Tailnet riêng và Muse riêng**: Khi bạn chia sẻ bộ cài `Muse PC Link` cho bạn bè hoặc đồng nghiệp, người nhận phải đăng nhập bằng **tài khoản Tailscale của riêng họ** và kết nối với **Muse của riêng họ**. Không dùng chung một mạng Tailscale cá nhân với người khác nếu bạn không muốn máy nằm chung mạng riêng.
- **Mã phiên là chìa khóa điều khiển máy**: Chỉ gửi mã `muse-pc://...` trực tiếp cho Muse của chính bạn. Tuyệt đối không đăng ảnh chụp hoặc văn bản chứa mã phiên còn hạn lên nhóm chat hay mạng xã hội công khai.
- **Kiểm tra nhật ký bất kỳ lúc nào**: Nhấp chuột phải vào biểu tượng Muse PC Link ở khay hệ thống -> chọn **Mở thư mục nhật ký** để xem toàn bộ lịch sử lệnh trong `logs/audit-YYYYMMDD.log` (được bảo vệ bằng chuỗi băm SHA-256 chống chỉnh sửa).

---

## 7. Gỡ cài đặt

Muse PC Link là ứng dụng chạy độc lập (portable), không cài dịch vụ ngầm vào hệ thống Windows:

1. Mở khay hệ thống, nhấp chuột phải vào biểu tượng **Muse PC Link**:
   - Nếu trước đó đã bật *Tự khởi động cùng Windows*: bấm **Làm lại hướng dẫn** -> ở màn hình hoàn tất tắt công tắc **Tự khởi động cùng Windows** -> bấm **Xong** (hoặc mở *Task Manager > Startup apps* và tắt `MusePCLink`).
   - Nhấp chuột phải vào biểu tượng khay hệ thống -> chọn **Thoát**.
2. Xóa thư mục chứa `MusePCLink.exe` (cùng các tệp `config.json`, `agent-keys.json`, `logs/` bên trong).
3. Nếu không còn nhu cầu dùng Tailscale nữa, mở **Windows Settings > Apps > Installed apps**, tìm **Tailscale** và chọn **Uninstall**.

---

## 8. Dành cho AI và nhà phát triển

- **[HUONG-DAN-CHO-AI.md](HUONG-DAN-CHO-AI.md)** — tài liệu vận hành chung cho mọi AI: điều kiện tiên quyết (terminal + cùng tailnet + mã phiên), hướng dẫn riêng từng AI, bảng lệnh Bridge đầy đủ, tiết kiệm token, quy tắc an toàn.
- **[HUONG-DAN-CHO-MUSE.md](HUONG-DAN-CHO-MUSE.md)** — bản rút gọn cho Muse (Tailscale tích hợp, proxy, quyền trong Settings), trỏ về bản chung.
- **[SPEC.md](SPEC.md)** — đặc tả giao thức mở (phong bì JSON ký Ed25519, mã phiên, phân quyền ALLOW/CONFIRM/DENY) để tự viết client nếu muốn.
- **[SIGNING.md](SIGNING.md)** — quy trình ký số bản phát hành qua SignPath Foundation.

### Build từ mã nguồn

Yêu cầu .NET SDK 8. Trên Windows (hoặc Linux với `EnableWindowsTargeting`):

```powershell
dotnet build agent/MusePcLink.csproj -c Release
dotnet run --project tests/MusePcAgent.Tests.csproj -c Release
python bridge/muse_pc.py selftest
dotnet publish agent/MusePcLink.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o dist/app
```

CI trên GitHub Actions (`.github/workflows/build.yml`) build agent, chạy core tests + Bridge/MCP selftest và đóng gói `win-x64` single-file kèm bộ cài Inno Setup; đẩy tag `v*` sẽ tạo bản phát hành kèm zip, bộ cài và `checksums.txt` (SHA-256 của zip + bộ cài, để cập nhật trong app đối chiếu trước khi chạy).

### Ký số

Bộ cài hiện **chưa được ký số**, nên Windows SmartScreen có thể cảnh báo ở lần chạy đầu (mục 2). Dự án đã nộp đơn chương trình ký số miễn phí cho mã nguồn mở của SignPath Foundation nhưng chưa được duyệt vì dự án còn mới, chưa đủ tín hiệu cộng đồng/độ phủ công khai (sao GitHub, bài viết, thảo luận bên ngoài, hoạt động bền vững). Dự án sẽ nộp lại khi có thêm độ phủ — xem [SIGNING.md](SIGNING.md). Trong lúc chờ, mỗi bản phát hành đều kèm `checksums.txt` (SHA-256) để đối chiếu file tải về, và cập nhật trong app tự kiểm tra checksum trước khi chạy bộ cài.

## 9. So sánh ngắn

| | Muse PC Link | Computer use tích hợp sẵn (vd Claude Desktop) |
| :--- | :--- | :--- |
| Dùng với AI nào | Mọi agent có terminal / MCP | Trợ lý của một hãng |
| Hiểu màn hình | Cây giao diện + snapshot chỉ gửi thay đổi trước, ảnh chụp dự phòng | Chụp ảnh mỗi bước |
| Token | Thấp với app có cấu trúc; cao hơn khi phải chụp ảnh | Tốn đều theo số bước chụp |
| Kiểm soát an toàn | Mã phiên, xác nhận trước việc nhạy cảm, khóa thư mục/chỉ đọc, banner, phím dừng khẩn cấp, nhật ký | Hãng quản lý, ít chốt chặn tại máy hơn |
| Nhiều máy | Có, chọn máy đích theo tên | Một máy |
| Việc cần mắt nhìn (canvas, thiết kế) | Yếu hơn, phải dự phòng ảnh chụp | Mạnh hơn nhờ vòng nhìn ảnh gốc |
| Giá / giấy phép | Miễn phí, MIT mã nguồn mở | Nằm trong gói trả phí |
| Độ chín | Dự án trẻ, bộ cài chưa ký số (mục 11) | Chỉn chu, ký số, hỗ trợ chính hãng |

## 10. Ủng hộ dự án

Muse PC Link miễn phí và mã nguồn mở. Nếu ứng dụng hữu ích:

- **Thả sao (star) cho repo** và chia sẻ cho người cần — độ phủ công khai chính là điều SignPath Foundation yêu cầu trước khi cấp ký số miễn phí, nên mỗi sao đều giúp dự án hết cảnh báo SmartScreen sớm hơn.
- **Mở issue** báo lỗi, đặt câu hỏi hoặc kể app/công việc bạn đang dùng cùng Muse PC Link; phản hồi thật định hướng bản tiếp theo.
- Tùy chọn: **mời Vinh Studio một ly cà phê** bằng mã QR trong ứng dụng (chân cửa sổ chính, cạnh dòng `by Vinh Studio`) — hoàn toàn tự nguyện, chỉ hiện khi bạn chủ động bấm vào, không bao giờ tự bật làm phiền và không mở khóa tính năng nào.

## 11. Câu hỏi thường gặp

**SmartScreen báo "Windows protected your PC" có sao không?**
Bộ cài chưa ký số nên SmartScreen cảnh báo lần đầu. Chỉ bấm **More info → Run anyway** khi bạn tải từ trang Releases của repo này. Bạn có thể đối chiếu SHA-256 với `checksums.txt` kèm mỗi bản phát hành; cập nhật trong app tự làm bước kiểm tra này trước khi chạy bộ cài.

**Vì sao chưa ký số?**
Dự án đã nộp đơn SignPath Foundation (ký miễn phí cho mã nguồn mở) nhưng chưa được duyệt vì còn mới, chưa đủ tín hiệu cộng đồng/độ phủ. Sẽ nộp lại khi dự án được biết tới rộng hơn — sao, issue và bài viết giới thiệu đều giúp ích thật. Chi tiết ở [SIGNING.md](SIGNING.md).

**Không có Tailscale dùng được không?**
Không. Ứng dụng chỉ nghe trên địa chỉ Tailscale của máy (`100.64.0.0/10`, cổng `47631`) — lựa chọn an toàn có chủ đích, không mở gì ra LAN hay Internet.

**AI dùng máy lúc tôi đi vắng được không?**
Chỉ trong phiên bạn đã mở: sao chép mã phiên trước khi đi, hoặc nhờ người ở nhà mở khóa máy gửi mã mới. Ứng dụng không bao giờ tự mở khóa máy của bạn.

## 12. Giấy phép

Mã nguồn phát hành theo giấy phép **MIT** — xem [LICENSE](LICENSE). Copyright (c) 2026 Vinh Studio.

---

*Muse PC Link — by Vinh Studio*
