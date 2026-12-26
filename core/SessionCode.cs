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
    long ExpiresAt);         // unix giây

public static class SessionCode
{
    public const string Prefix = "muse-pc://";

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
            node["expires_at"]?.GetValue<long>() ?? throw new FormatException("Thiếu expires_at"));
        var pk = B64.TryDecode(info.AgentPublicKey);
        var sec = B64.TryDecode(info.SessionSecret);
        if (pk is null || pk.Length != 32) throw new FormatException("agent_public_key không hợp lệ");
        if (sec is null || sec.Length != 32) throw new FormatException("session_secret không hợp lệ");
        return info;
    }

    /// <summary>Nội dung người dùng sao chép gửi cho trợ lý AI (đúng mẫu trong SPEC + NAME-NOTE: Muse PC Link).</summary>
    public static string BuildShareText(string code) =>
        "Đây là mã phiên Muse PC Link để bạn điều khiển máy tính của tôi trong phiên này: " + code +
        ". Hãy đọc file HUONG-DAN-CHO-AI.md tôi gửi kèm (nếu chưa có, hãy xin tôi file đó), kết nối bằng Bridge theo hướng dẫn, " +
        "kiểm tra trạng thái máy rồi báo lại cho tôi. Chỉ làm việc tôi yêu cầu; việc xóa file/chuyển tiền/giao dịch phải hỏi tôi xác nhận trước.";

    /// <summary>Bản rút gọn để xem trước trên giao diện (mã bị cắt giữa).</summary>
    public static string BuildPreviewText(string code)
    {
        string shortCode = code.Length > 40 ? code.Substring(0, 24) + "…" + code.Substring(code.Length - 8) : code;
        return BuildShareText(shortCode);
    }
}
