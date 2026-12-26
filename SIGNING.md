# Ký số bản phát hành — SignPath Foundation
*Muse PC Link — by Vinh Studio*

Trạng thái hiện tại: đơn đăng ký chương trình mã nguồn mở của **SignPath Foundation** chưa được duyệt (26/12/2026) vì dự án còn mới, chưa đủ tín hiệu cộng đồng/độ phủ. Dự án sẽ nộp lại khi có thêm người dùng, sao GitHub và bài viết/thảo luận bên ngoài. Trong lúc chờ, bản phát hành chưa ký số; hãy chỉ tải từ GitHub Releases của repo và đối chiếu `checksums.txt`.

Khi được duyệt, dòng ghi nhận sẽ là: "Free code signing provided by SignPath.io, certificate by SignPath Foundation." Muse PC Link là dự án mã nguồn mở (MIT); chữ ký Authenticode qua SignPath sẽ giúp Windows SmartScreen nhận diện nhà phát hành và người dùng kiểm chứng file tải về đúng bản chính thức.

## Nguyên tắc

- Chỉ ký bản build từ mã nguồn công khai trong repo này, tại một tag phát hành (`v*`) cụ thể.
- Không ký file gửi riêng ngoài quy trình, không ký bản build cục bộ không truy vết được tới commit/tag.
- Khóa ký do SignPath Foundation giữ (HSM phía SignPath) — dự án không nắm khóa riêng, không có chứng thư ký số nào trong repo.
- Bản tự build từ mã nguồn sẽ **không** có chữ ký này; SmartScreen có thể cảnh báo "Windows protected your PC" (xem README mục 2).

## Quy trình phát hành + ký số

1. **Chuẩn bị bản phát hành:** cập nhật phiên bản trong `agent/MusePcLink.csproj` (`<Version>`), kiểm tra `README.md`/tài liệu khớp hành vi mới, chạy tests (`tests/` + `python bridge/muse_pc.py selftest`) đạt hết.
2. **Đẩy tag:** tạo tag `v<phiên bản>` (ví dụ `v1.1.0`) trên commit phát hành. GitHub Actions (`.github/workflows/build.yml`, `windows-latest`) tự build agent, chạy tests, publish `win-x64` single-file và tạo GitHub Release kèm `MusePCLink-win-x64.zip` (bản chưa ký).
3. **Gửi yêu cầu ký trên SignPath.io:** đăng nhập SignPath bằng tài khoản dự án đã đăng ký với SignPath Foundation, tạo *signing request* cho artifact của tag đó (file `MusePCLink.exe` trong gói phát hành), chọn chính sách ký của dự án mã nguồn mở (certificate của SignPath Foundation).
4. **Duyệt thủ công:** người bảo trì dự án duyệt yêu cầu ký trên SignPath (kiểm tra đúng tag/commit, đúng artifact). SignPath ký Authenticode (kèm timestamp) và trả file đã ký.
5. **Công bố bản đã ký:** thay file trong GitHub Release của tag bằng bản đã ký (đóng lại zip chứa `MusePCLink.exe` đã ký + tài liệu), ghi rõ trong ghi chú phát hành là bản đã ký SignPath. Không đổi nội dung nào khác ngoài chữ ký.
6. **Kiểm chứng sau ký:** tải bản đã ký về, kiểm tra chữ ký (chuột phải file → Properties → Digital Signatures, hoặc `Get-AuthenticodeSignature .\MusePCLink.exe` trong PowerShell) — trạng thái `Valid`, nhà phát hành là SignPath Foundation; chạy thử ứng dụng mở bình thường.

## Đăng ký dự án với SignPath Foundation (làm một lần)

1. Repo phải công khai, có giấy phép mã nguồn mở được OSI công nhận (dự án dùng MIT — xem `LICENSE`), có tài liệu mô tả rõ ràng (`README.md`).
2. Nộp đơn chương trình mã nguồn mở tại SignPath Foundation (signpath.org) với đường dẫn repo, mô tả dự án và người bảo trì; chờ xét duyệt.
3. Được duyệt xong: tạo tổ chức/dự án trên SignPath.io, cấu hình chính sách ký (artifact `MusePCLink.exe`, duyệt thủ công bởi người bảo trì), liên kết nguồn artifact từ GitHub Actions/GitHub Release của repo.
4. Ghi dòng ghi nhận vào `README.md` (đã có): "Free code signing provided by SignPath.io, certificate by SignPath Foundation."

## Lưu ý

- Không bao giờ đưa chứng thư/khóa ký, token SignPath hay thông tin đăng nhập vào repo, workflow hay log CI; nếu sau này tự động hóa bước gửi ký bằng API, token phải nằm trong GitHub Actions secrets.
- Nếu chữ ký bị thu hồi hoặc phát hiện bản phát hành bị sửa đổi: gỡ bản đó khỏi Release ngay, thông báo trong ghi chú phát hành, và liên hệ SignPath Foundation theo quy trình của họ.
