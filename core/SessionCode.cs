using System.Text;
using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>Nội dung mã phiên (hiển thị cho người dùng dưới dạng "muse-pc://" + base64url(JSON)).</summary>
public sealed record SessionCodeInfo(
    int V,
    string Host,
    int Port,
    string AgentPublicKey,   // base64
    string SessionSecret,    // base64 (32 byte)
    string Machine,
    long ExpiresAt,          // unix giây
    IReadOnlyList<string>? Scope = null,   // thư mục được phép (v1.3.0; null/rỗng = không giới hạn)
    bool ReadOnly = false)   // phiên chỉ đọc (v1.3.0; mã cũ không có = false)
{
    public SessionRestrictions Restrictions => SessionRestrictions.Create(Scope, ReadOnly);
}

public static class SessionCode
{
    public const string Prefix = "muse-pc://";
    /// <summary>Link raw công khai để AI tự đọc hướng dẫn, người dùng cài bằng installer không cần gửi file .md.</summary>
    public const string AiGuideRawUrl =
        "https://raw.githubusercontent.com/htvinh10102003/muse-pc-link/main/HUONG-DAN-CHO-AI.md";
    /// <summary>Trang GitHub đọc được bằng trình duyệt, nút "Hướng dẫn cho AI" trong app mở link này.</summary>
    public const string AiGuidePageUrl =
        "https://github.com/htvinh10102003/muse-pc-link/blob/main/HUONG-DAN-CHO-AI.md";
    /// <summary>Trang tải Bridge/bản mới nhất cho AI chưa có Bridge.</summary>
    public const string LatestReleaseUrl =
        "https://github.com/htvinh10102003/muse-pc-link/releases/latest";

    public static string Encode(SessionCodeInfo info)
    {
        var obj = new JsonObject
        {
            ["v"] = info.V,
            ["host"] = info.Host,
            ["port"] = info.Port,
            ["agent_public_key"] = info.AgentPublicKey,
            ["session_secret"] = info.SessionSecret,
            ["machine"] = info.Machine,
            ["expires_at"] = info.ExpiresAt,
        };
        // Chỉ ghi scope/read_only khi có giới hạn: mã không giới hạn giữ nguyên dạng cũ.
        var restrictions = info.Restrictions;
        if (restrictions.HasScope)
            obj["scope"] = new JsonArray(
                restrictions.ScopeFolders.Select(f => (JsonNode)JsonValue.Create(f)).ToArray());
        if (restrictions.ReadOnly)
            obj["read_only"] = true;
        return Prefix + Base64Url.Encode(CanonicalJson.SerializeToUtf8(obj));
    }

    public static SessionCodeInfo Decode(string code)
    {
        if (code is null) throw new FormatException("Mã phiên rỗng");
        string c = code.Trim();
        if (!c.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase)) throw new FormatException("Mã phiên phải bắt đầu bằng muse-pc://");
        string payload = c.Substring(Prefix.Length).Trim().TrimEnd('/');
        var json = Encoding.UTF8.GetString(Base64Url.Decode(payload));
        var node = CanonicalJson.ParseStrict(json) as JsonObject ?? throw new FormatException("Mã phiên không phải JSON object");
        int v = node["v"]?.GetValue<int>() ?? throw new FormatException("Thiếu v");
        if (v != 1) throw new FormatException("Phiên bản mã phiên không hỗ trợ: " + v);
        var info = new SessionCodeInfo(
            v,
            node["host"]?.GetValue<string>() ?? throw new FormatException("Thiếu host"),
            node["port"]?.GetValue<int>() ?? throw new FormatException("Thiếu port"),
            node["agent_public_key"]?.GetValue<string>() ?? throw new FormatException("Thiếu agent_public_key"),
            node["session_secret"]?.GetValue<string>() ?? throw new FormatException("Thiếu session_secret"),
            node["machine"]?.GetValue<string>() ?? "",
            node["expires_at"]?.GetValue<long>() ?? throw new FormatException("Thiếu expires_at"),
            ParseScope(node),
            node["read_only"] is JsonValue ro && ro.TryGetValue<bool>(out var roVal) && roVal);
        var pk = B64.TryDecode(info.AgentPublicKey);
        var sec = B64.TryDecode(info.SessionSecret);
        if (pk is null || pk.Length != 32) throw new FormatException("agent_public_key không hợp lệ");
        if (sec is null || sec.Length != 32) throw new FormatException("session_secret không hợp lệ");
        return info;
    }

    private static IReadOnlyList<string>? ParseScope(JsonObject node)
    {
        if (node["scope"] is not JsonArray arr) return null;
        var list = new List<string>();
        foreach (var item in arr)
            if (item is JsonValue v && v.TryGetValue<string>(out var folder) &&
                !string.IsNullOrWhiteSpace(folder))
                list.Add(folder.Trim());
        return list.Count > 0 ? list : null;
    }

    /// <summary>Nội dung người dùng sao chép gửi cho trợ lý AI (đúng mẫu trong SPEC + NAME-NOTE: Muse PC Link).</summary>
    public static string BuildShareText(string code) => BuildShareText(code, null);

    public static string BuildShareText(string code, SessionRestrictions? restrictions)
    {
        string limit = restrictions is { IsUnrestricted: false }
            ? "\nLưu ý phiên này có giới hạn do tôi chọn trong app: " + restrictions.DescribeVi() +
              " — Agent sẽ chặn lệnh ngoài giới hạn, đừng cố vòng qua."
            : "";
        return "Đây là mã phiên Muse PC Link để bạn điều khiển máy tính của tôi trong phiên này:\n" +
            code + "\n" +
            "Hãy tự đọc hướng dẫn tại " + AiGuideRawUrl + " (không cần tôi gửi file). " +
            "Nếu chưa có Bridge, tải bản mới nhất tại " + LatestReleaseUrl + ". " +
            "Kết nối theo hướng dẫn, kiểm tra trạng thái máy rồi báo lại cho tôi. " +
            "Chỉ làm việc tôi yêu cầu; việc xóa file/chuyển tiền/giao dịch phải hỏi tôi xác nhận trước." +
            limit;
    }

    /// <summary>Bản rút gọn để xem trước trên giao diện (mã bị cắt giữa).</summary>
    public static string BuildPreviewText(string code) => BuildPreviewText(code, null);

    public static string BuildPreviewText(string code, SessionRestrictions? restrictions)
    {
        string shortCode = code.Length > 40 ? code.Substring(0, 24) + "…" + code.Substring(code.Length - 8) : code;
        return BuildShareText(shortCode, restrictions);
    }
}
