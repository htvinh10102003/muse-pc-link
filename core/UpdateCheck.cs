using System.Text.Json;
using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>
/// Thông tin bản mới lấy từ GitHub Releases. Ngoài trang tải, mang URL asset installer +
/// checksums.txt (nếu release có) để cập nhật trực tiếp trong app sau khi người dùng bấm
/// "Cập nhật ngay" — không bao giờ tự tải/chạy khi chưa bấm.
/// </summary>
public sealed record UpdateInfo(
    string Tag, string HtmlUrl,
    string? InstallerName = null, string? InstallerUrl = null, string? ChecksumsUrl = null)
{
    public bool HasInstallerAssets =>
        InstallerName is not null && InstallerUrl is not null && ChecksumsUrl is not null;
}

/// <summary>
/// Logic thuần cho việc tự kiểm tra bản mới:
///  - Gọi GitHub Releases API tối đa 1 lần/ngày (mốc kiểm tra lưu trong thư mục dữ liệu app).
///  - So tag của release mới nhất với version hiện tại; chỉ thông báo khi thật sự mới hơn.
///  - URL trang tải chỉ chấp nhận thuộc repo chính thức, còn lại dùng trang releases mặc định.
/// Phần gọi mạng nằm ở Agent (UpdateChecker); lỗi mạng im lặng, không làm phiền người dùng.
/// </summary>
public static class UpdateCheck
{
    public const string LatestReleaseApiUrl =
        "https://api.github.com/repos/htvinh10102003/muse-pc-link/releases/latest";
    public const string ReleasesPageUrl =
        "https://github.com/htvinh10102003/muse-pc-link/releases";
    private const string AllowedUrlPrefix =
        "https://github.com/htvinh10102003/muse-pc-link/releases/";

    public static readonly TimeSpan MinInterval = TimeSpan.FromHours(24);

    /// <summary>Đã đến lúc kiểm tra chưa (chưa từng kiểm tra, hoặc mốc cũ cách đây ít nhất 24 giờ).</summary>
    public static bool ShouldCheck(DateTimeOffset? lastCheckedUtc, DateTimeOffset nowUtc)
    {
        if (lastCheckedUtc is null) return true;
        return nowUtc - lastCheckedUtc.Value >= MinInterval;
    }

    /// <summary>Đọc tag dạng "v1.2.0"/"1.2.0"/"v1.2" thành Version; không đọc được -> null.</summary>
    public static Version? ParseVersion(string? tag)
    {
        if (string.IsNullOrWhiteSpace(tag)) return null;
        string s = tag.Trim();
        if (s.StartsWith('v') || s.StartsWith('V')) s = s.Substring(1);
        int dash = s.IndexOf('-');
        if (dash >= 0) s = s.Substring(0, dash); // bỏ hậu tố prerelease khi so sánh
        var parts = s.Split('.');
        if (parts.Length is < 1 or > 4) return null;
        var numbers = new int[4];
        for (int i = 0; i < parts.Length; i++)
        {
            if (!int.TryParse(parts[i], out int n) || n < 0) return null;
            numbers[i] = n;
        }
        return new Version(numbers[0], numbers[1], numbers[2], numbers[3]);
    }

    public static bool IsNewer(string? latestTag, string currentVersion)
    {
        var latest = ParseVersion(latestTag);
        var current = ParseVersion(currentVersion);
        return latest is not null && current is not null && latest > current;
    }

    /// <summary>
    /// Đọc phản hồi JSON của GitHub Releases API. Trả về null nếu JSON hỏng,
    /// là bản draft/prerelease, hoặc thiếu tag.
    /// </summary>
    public static UpdateInfo? TryParseRelease(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            if (JsonNode.Parse(json) is not JsonObject o) return null;
            if (P.Bool(o, "draft") == true || P.Bool(o, "prerelease") == true) return null;
            string? tag = P.Str(o, "tag_name")?.Trim();
            if (string.IsNullOrEmpty(tag) || ParseVersion(tag) is null) return null;
            string? url = P.Str(o, "html_url")?.Trim();
            if (string.IsNullOrEmpty(url) || !url.StartsWith(AllowedUrlPrefix, StringComparison.OrdinalIgnoreCase))
                url = ReleasesPageUrl;

            // Asset đính kèm release: installer MusePCLink-Setup-*.exe + checksums.txt.
            // Chỉ nhận URL tải thuộc repo chính thức; asset lạ bị bỏ qua.
            string? installerName = null, installerUrl = null, checksumsUrl = null;
            if (o["assets"] is JsonArray assets)
            {
                foreach (var item in assets)
                {
                    if (item is not JsonObject asset) continue;
                    string? name = P.Str(asset, "name")?.Trim();
                    string? download = P.Str(asset, "browser_download_url")?.Trim();
                    if (!UpdateInstall.IsAllowedAssetUrl(download)) continue;
                    if (installerUrl is null && UpdateInstall.IsInstallerAssetName(name))
                    {
                        installerName = name;
                        installerUrl = download;
                    }
                    else if (checksumsUrl is null && UpdateInstall.IsChecksumsAssetName(name))
                    {
                        checksumsUrl = download;
                    }
                }
            }
            return new UpdateInfo(tag, url, installerName, installerUrl, checksumsUrl);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Trạng thái lưu trong thư mục dữ liệu app (update-check.json).</summary>
    public sealed record State(
        DateTimeOffset? LastCheckedUtc, string? LatestTag, string? HtmlUrl,
        string? InstallerName = null, string? InstallerUrl = null, string? ChecksumsUrl = null)
    {
        public string ToJson() => new JsonObject
        {
            ["last_checked_utc"] = LastCheckedUtc?.ToString("O"),
            ["latest_tag"] = LatestTag,
            ["html_url"] = HtmlUrl,
            ["installer_name"] = InstallerName,
            ["installer_url"] = InstallerUrl,
            ["checksums_url"] = ChecksumsUrl,
        }.ToJsonString(new JsonSerializerOptions { WriteIndented = true });

        public static State FromJson(string? json)
        {
            if (string.IsNullOrWhiteSpace(json)) return new State(null, null, null);
            try
            {
                if (JsonNode.Parse(json) is not JsonObject o) return new State(null, null, null);
                DateTimeOffset? last = null;
                if (P.Str(o, "last_checked_utc") is string ts &&
                    DateTimeOffset.TryParse(ts, out var parsed))
                    last = parsed;
                string? tag = P.Str(o, "latest_tag");
                string? url = P.Str(o, "html_url");
                if (string.IsNullOrEmpty(url) || !url.StartsWith(AllowedUrlPrefix, StringComparison.OrdinalIgnoreCase))
                    url = ReleasesPageUrl;
                string? installerName = P.Str(o, "installer_name");
                string? installerUrl = P.Str(o, "installer_url");
                string? checksumsUrl = P.Str(o, "checksums_url");
                if (!UpdateInstall.IsInstallerAssetName(installerName) ||
                    !UpdateInstall.IsAllowedAssetUrl(installerUrl))
                {
                    installerName = null;
                    installerUrl = null;
                }
                if (!UpdateInstall.IsAllowedAssetUrl(checksumsUrl)) checksumsUrl = null;
                return new State(last, string.IsNullOrWhiteSpace(tag) ? null : tag, url,
                    installerName, installerUrl, checksumsUrl);
            }
            catch
            {
                return new State(null, null, null);
            }
        }

        /// <summary>Bản mới đang chờ (nếu tag đã biết mới hơn version hiện tại) để hiện thông báo ngay cả khi chưa kiểm tra lại.</summary>
        public UpdateInfo? PendingUpdate(string currentVersion) =>
            IsNewer(LatestTag, currentVersion)
                ? new UpdateInfo(LatestTag!, HtmlUrl ?? ReleasesPageUrl, InstallerName, InstallerUrl, ChecksumsUrl)
                : null;
    }
}
