# Đơn SignPath Foundation — nội dung điền sẵn (chờ repo GitHub)

Nộp tại: https://signpath.org/apply (hoặc https://signpath.io/solutions/open-source-community)

- **Project name:** Muse PC Link
- **Repository URL:** https://github.com/htvinh10102003/muse-pc-link *(cần tạo repo public + đẩy mã nguồn trước)*
- **License:** MIT (file LICENSE trong repo, Copyright Vinh Studio)
- **Maintainer:** Hồ Tá Vinh (Vinh Studio), GitHub: htvinh10102003
- **Project description:** Muse PC Link is a Windows agent that lets an AI assistant control the user's own PC over Tailscale using short-lived, signed session codes. Commands are Ed25519-signed, destructive/financial actions require explicit user confirmation enforced on the agent, an on-screen banner shows while control is active, and a kill-switch hotkey stops the session instantly. The Bridge is a dependency-free Python CLI; the agent is C#/.NET 8 WinForms.
- **What gets signed:** `MusePCLink.exe` (win-x64 single-file), built by GitHub Actions workflow `.github/workflows/build.yml` on windows-latest, packaged as `MusePCLink-win-x64.zip` in GitHub Releases.
- **Build process:** GitHub Actions on tag `v*`: dotnet build + core tests + bridge selftest + publish win-x64 self-contained single-file. No local builds are released.
- **Release channel:** GitHub Releases of the repository above.
- **Attribution:** README carries the required line: "Free code signing provided by SignPath.io, certificate by SignPath Foundation."

## Bước Vinh cần tự làm (không tự động được)
1. Tạo repo public `muse-pc-link` trên GitHub (connector Muse bị 403 khi tạo repo), hoặc duyệt cho Muse dùng Chrome trên máy Vinh để tạo + đẩy.
2. Nộp form SignPath bằng email của Vinh và xác minh email nếu SignPath yêu cầu.
