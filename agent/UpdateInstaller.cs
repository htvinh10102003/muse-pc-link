using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>Tiến trình cập nhật trong app để hiện thanh tiến trình ở banner bản mới.</summary>
internal sealed record UpdateProgress(string StageVi, int Percent);

/// <summary>
/// Cập nhật trực tiếp trong app (v1.3.0) — CHỈ chạy khi người dùng bấm "Cập nhật ngay":
///  1. Tải installer + checksums.txt từ GitHub Release chính thức (có thanh tiến trình).
///  2. Kiểm SHA-256 installer đối chiếu checksums.txt: sai/thiếu -> báo rõ, giữ bản cũ,
///     KHÔNG chạy file.
///  3. Kiểm Authenticode nếu có: chữ ký hợp lệ thì ghi nhận; chưa ký/không kiểm chứng được
///     thì caller phải cảnh báo rõ và hỏi lại trước khi chạy (không chặn cứng).
///  4. Sao lưu config.json + macros.json + trusted-folders.json vào backups/update-&lt;timestamp&gt;/.
///  5. Chạy installer im lặng per-user (Inno /VERYSILENT /SUPPRESSMSGBOXES /NORESTART);
///     app tự đóng ngay sau đó, installer khởi động lại app khi cài xong ([Run] WizardSilent).
/// </summary>
internal sealed class UpdateInstaller
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromMinutes(10) };

    public sealed record PreparedUpdate(
        UpdateInfo Info,
        string InstallerPath,
        string? SignerSubject,
        bool SignatureValid,
        string SignatureNoteVi);

    /// <summary>
    /// Tải installer + checksums và kiểm SHA-256 + Authenticode. Ném InvalidOperationException
    /// với thông điệp tiếng Việt rõ ràng khi lỗi (caller hiện hộp thoại, giữ nguyên bản cũ).
    /// </summary>
    public async Task<PreparedUpdate> DownloadAndVerifyAsync(
        UpdateInfo info, IProgress<UpdateProgress> progress, CancellationToken ct = default)
    {
        if (!info.HasInstallerAssets)
            throw new InvalidOperationException(
                $"Bản phát hành {info.Tag} không đính kèm bộ cài (MusePCLink-Setup-*.exe) và checksums.txt " +
                "để cập nhật trong app. Hãy mở trang tải chính thức để tải thủ công; bản hiện tại được giữ nguyên.");

        string dir = Path.Combine(Path.GetTempPath(), "MusePCLink-Update");
        Directory.CreateDirectory(dir);
        string installerPath = Path.Combine(dir, info.InstallerName!);
        string checksumsPath = Path.Combine(dir, UpdateInstall.ChecksumsFileName);

        progress.Report(new UpdateProgress($"Đang tải {info.InstallerName}…", 0));
        await DownloadFileAsync(info.InstallerUrl!, installerPath,
            percent => progress.Report(new UpdateProgress(
                $"Đang tải {info.InstallerName}… {percent}%", percent)), ct).ConfigureAwait(false);

        progress.Report(new UpdateProgress("Đang tải checksums.txt và kiểm tra SHA-256…", 100));
        await DownloadFileAsync(info.ChecksumsUrl!, checksumsPath, null, ct).ConfigureAwait(false);
        string checksumsText = await File.ReadAllTextAsync(checksumsPath, ct).ConfigureAwait(false);

        string? checksumError = UpdateInstall.VerifyInstallerChecksum(
            installerPath, info.InstallerName!, checksumsText);
        if (checksumError is not null)
        {
            TryDelete(installerPath);
            throw new InvalidOperationException(checksumError);
        }

        var (signer, valid, note) = CheckAuthenticode(installerPath);
        progress.Report(new UpdateProgress("Đã kiểm tra SHA-256 khớp checksums.txt.", 100));
        return new PreparedUpdate(info, installerPath, signer, valid, note);
    }

    /// <summary>
    /// Sao lưu cấu hình rồi chạy installer im lặng. Caller đóng app ngay sau khi hàm này trả về
    /// để installer ghi đè file exe; installer tự mở lại app sau khi cài xong.
    /// </summary>
    public UpdateInstall.BackupResult BackupAndLaunchInstaller(PreparedUpdate prepared)
    {
        var backup = UpdateInstall.BackupConfigFiles(AppPaths.BaseDirectory, DateTimeOffset.Now);
        var psi = new ProcessStartInfo
        {
            FileName = prepared.InstallerPath,
            // Cài theo người dùng, im lặng, không khởi động lại máy. /CLOSEAPPLICATIONS để
            // installer chờ/đóng bản đang chạy nếu app chưa kịp tự đóng.
            Arguments = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS",
            UseShellExecute = true,
        };
        Process.Start(psi);
        return backup;
    }

    /// <summary>
    /// Kiểm chữ ký Authenticode của installer đã tải:
    ///  - Không có chữ ký -> (null, false, cảnh báo chưa ký).
    ///  - Có chữ ký + chuỗi chứng thư dựng được -> (subject, true, ghi nhận).
    ///  - Có chữ ký nhưng chuỗi không kiểm chứng được -> (subject, false, cảnh báo).
    /// Không chặn cập nhật: caller hiện cảnh báo và để người dùng quyết định.
    /// </summary>
    internal static (string? SignerSubject, bool Valid, string NoteVi) CheckAuthenticode(string path)
    {
        X509Certificate2 cert;
        try
        {
            // File exe ký Authenticode: CreateFromSignedFile đọc chứng thư nhúng trong PE;
            // file chưa ký sẽ ném CryptographicException.
#pragma warning disable SYSLIB0057
            cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
        }
        catch
        {
            return (null, false,
                "Bộ cài CHƯA có chữ ký số Authenticode. Windows SmartScreen có thể cảnh báo khi chạy. " +
                "SHA-256 đã khớp checksums.txt của bản phát hành chính thức.");
        }

        using (cert)
        {
            string subject = cert.Subject;
            try
            {
                using var chain = new X509Chain();
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                bool ok = chain.Build(cert);
                return ok
                    ? (subject, true, "Bộ cài có chữ ký số hợp lệ: " + subject + ".")
                    : (subject, false,
                        "Bộ cài có chữ ký số (" + subject + ") nhưng chuỗi chứng thư không kiểm chứng được " +
                        "trên máy này. SHA-256 đã khớp checksums.txt của bản phát hành chính thức.");
            }
            catch
            {
                return (subject, false,
                    "Bộ cài có chữ ký số (" + subject + ") nhưng không kiểm chứng được chuỗi chứng thư. " +
                    "SHA-256 đã khớp checksums.txt của bản phát hành chính thức.");
            }
        }
    }

    private static async Task DownloadFileAsync(
        string url, string destination, Action<int>? onPercent, CancellationToken ct)
    {
        if (!UpdateInstall.IsAllowedAssetUrl(url))
            throw new InvalidOperationException(
                "Địa chỉ tải bộ cài không thuộc bản phát hành chính thức trên GitHub; đã hủy cập nhật, giữ nguyên bản cũ.");
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.UserAgent.ParseAdd($"MusePCLink/{AppPaths.AgentVersion}");
        using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw new InvalidOperationException(
                $"Tải file cập nhật thất bại (HTTP {(int)response.StatusCode}). Bản hiện tại được giữ nguyên.");
        long? total = response.Content.Headers.ContentLength;
        string tmp = destination + ".part";
        try
        {
            await using (var input = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
            await using (var output = File.Create(tmp))
            {
                var buffer = new byte[81920];
                long done = 0;
                int read;
                while ((read = await input.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    await output.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                    done += read;
                    if (onPercent is not null && total is > 0)
                        onPercent((int)Math.Clamp(done * 100 / total.Value, 0, 100));
                }
            }
            File.Move(tmp, destination, overwrite: true);
        }
        catch (Exception ex) when (ex is not InvalidOperationException and not OperationCanceledException)
        {
            TryDelete(tmp);
            throw new InvalidOperationException(
                "Tải file cập nhật thất bại: " + ex.Message + " Bản hiện tại được giữ nguyên.", ex);
        }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { /* file tạm, bỏ qua */ }
    }
}
