using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace MusePcAgent.Core;

/// <summary>
/// Logic thuần cho cập nhật trực tiếp trong app (v1.3.0), tách core để test được:
///  - Chọn asset installer + checksums.txt từ GitHub Release (URL chỉ thuộc repo chính thức).
///  - Đọc checksums.txt, kiểm SHA-256 file tải về (sai checksum -> không chạy file, giữ bản cũ).
///  - Sao lưu config.json + macros.json + trusted-folders.json vào thư mục backup có timestamp
///    trước khi chạy installer.
/// Phần tải mạng/chạy installer/Authenticode nằm ở Agent (UpdateInstaller).
/// </summary>
public static class UpdateInstall
{
    public const string ChecksumsFileName = "checksums.txt";
    public static readonly string[] BackupFileNames = { "config.json", "macros.json", "trusted-folders.json" };

    private static readonly Regex InstallerNameRegex = new(
        @"^MusePCLink-Setup-[0-9][0-9A-Za-z.\-]*\.exe$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static bool IsInstallerAssetName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && InstallerNameRegex.IsMatch(name.Trim());

    public static bool IsChecksumsAssetName(string? name) =>
        string.Equals(name?.Trim(), ChecksumsFileName, StringComparison.OrdinalIgnoreCase);

    /// <summary>URL tải asset chỉ chấp nhận thuộc releases của repo chính thức.</summary>
    public static bool IsAllowedAssetUrl(string? url) =>
        !string.IsNullOrWhiteSpace(url) &&
        url.StartsWith("https://github.com/htvinh10102003/muse-pc-link/releases/download/",
            StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Đọc checksums.txt (mỗi dòng "&lt;sha256 hex&gt;  &lt;tên file&gt;" hoặc "&lt;sha256&gt; *&lt;tên file&gt;").
    /// Trả map tên file (không phân biệt hoa thường) -> sha256 hex chữ thường. Dòng hỏng bị bỏ qua.
    /// </summary>
    public static Dictionary<string, string> ParseChecksums(string? text)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(text)) return result;
        foreach (var rawLine in text.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith("#")) continue;
            var m = Regex.Match(line, @"^([0-9a-fA-F]{64})[ \t]+\*?(.+)$");
            if (!m.Success) continue;
            string name = m.Groups[2].Value.Trim().Trim('"');
            // Chỉ lấy tên file trần (bỏ thư mục nếu có) để khớp tên asset.
            int slash = Math.Max(name.LastIndexOf('/'), name.LastIndexOf('\\'));
            if (slash >= 0) name = name.Substring(slash + 1);
            if (name.Length == 0) continue;
            result[name] = m.Groups[1].Value.ToLowerInvariant();
        }
        return result;
    }

    public static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    public static string Sha256HexOfFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    /// <summary>
    /// Kiểm SHA-256 của file installer với checksums.txt. Trả null nếu khớp;
    /// ngược lại trả lý do lỗi rõ ràng (thiếu dòng checksum / không khớp) — caller KHÔNG được chạy file.
    /// </summary>
    public static string? VerifyInstallerChecksum(string installerPath, string installerName, string? checksumsText)
    {
        var sums = ParseChecksums(checksumsText);
        if (!sums.TryGetValue(installerName, out var expected))
            return $"checksums.txt của bản phát hành không có dòng SHA-256 cho {installerName}; " +
                   "không kiểm chứng được file tải về nên không chạy installer.";
        string actual;
        try { actual = Sha256HexOfFile(installerPath); }
        catch (Exception ex) { return "Không đọc được file installer đã tải để kiểm SHA-256: " + ex.Message; }
        if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
            return $"SHA-256 của {installerName} không khớp checksums.txt (file tải về có thể hỏng hoặc bị thay đổi). " +
                   "Đã giữ nguyên bản cũ, không chạy installer.";
        return null;
    }

    public sealed record BackupResult(string BackupDirectory, IReadOnlyList<string> CopiedFiles);

    /// <summary>
    /// Sao lưu config.json/macros.json/trusted-folders.json (file nào có) từ baseDirectory vào
    /// &lt;baseDirectory&gt;/backups/update-yyyyMMdd-HHmmss/. Trùng thư mục (cùng giây) -> thêm hậu tố -2, -3...
    /// </summary>
    public static BackupResult BackupConfigFiles(string baseDirectory, DateTimeOffset nowLocal)
    {
        string backupsRoot = Path.Combine(baseDirectory, "backups");
        string stamp = "update-" + nowLocal.ToString("yyyyMMdd-HHmmss");
        string dir = Path.Combine(backupsRoot, stamp);
        for (int n = 2; Directory.Exists(dir); n++)
            dir = Path.Combine(backupsRoot, stamp + "-" + n);
        Directory.CreateDirectory(dir);

        var copied = new List<string>();
        foreach (var name in BackupFileNames)
        {
            string src = Path.Combine(baseDirectory, name);
            if (!File.Exists(src)) continue;
            File.Copy(src, Path.Combine(dir, name), overwrite: false);
            copied.Add(name);
        }
        return new BackupResult(dir, copied);
    }

    /// <summary>Dòng checksums.txt cho một file (workflow CI xuất cùng định dạng này).</summary>
    public static string ChecksumLine(string sha256Hex, string fileName) =>
        sha256Hex.ToLowerInvariant() + "  " + fileName;
}
