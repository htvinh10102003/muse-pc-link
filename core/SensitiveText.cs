using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace MusePcAgent.Core;

/// <summary>
/// Chắn rò rỉ chiều đọc (mặc định bật, không có công tắc tắt qua lệnh):
/// che API key dạng sk-..., JWT, số thẻ 13-19 chữ số (liền hoặc cách bằng khoảng trắng/gạch)
/// và mã OTP 4-8 chữ số khi đứng gần ngữ cảnh mã/OTP/code trong mọi văn bản Agent trả về
/// (snapshot_text, cây UI, OCR, clipboard.read, nội dung text của file.read).
/// Che bằng nhãn cố định, không giữ lại bất kỳ ký tự nào của giá trị gốc.
/// </summary>
public static class SensitiveTextMasker
{
    public const string MaskedApiKey = "[đã che API key]";
    public const string MaskedJwt = "[đã che JWT]";
    public const string MaskedCard = "[đã che số thẻ]";
    public const string MaskedOtp = "[đã che OTP]";

    // JWT: header base64url gần như luôn bắt đầu bằng eyJ ({"alg":...).
    private static readonly Regex JwtRegex = new(
        @"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        RegexOptions.Compiled);

    // API key: sk-..., sk-proj-..., sk-ant-..., và dạng sk_live_/rk_live_ của cổng thanh toán.
    private static readonly Regex ApiKeyRegex = new(
        @"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b|\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
        RegexOptions.Compiled);

    // Số thẻ: 13-19 chữ số liền nhau, hoặc nhóm cách bằng khoảng trắng/gạch (4-4-4-4, Amex 4-6-5...).
    // Kiểm tra lại tổng số chữ số trong evaluator để không che nhầm dãy ngắn/dài hơn.
    private static readonly Regex CardRegex = new(
        @"(?<![\d-])(?:\d{13,19}|\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,4})?|\d{4}[ -]\d{6}[ -]\d{5})(?![\d-])",
        RegexOptions.Compiled);

    // OTP đứng SAU ngữ cảnh: "mã OTP: 123456", "code is 1234", "mã xác thực 123 456".
    // Không che "mã đơn/vận đơn/hàng/sản phẩm ..." (mã nghiệp vụ, không phải OTP).
    private static readonly Regex OtpAfterContextRegex = new(
        @"(?<ctx>(?:mã\s*(?:otp|xác\s*thực|bảo\s*mật|đăng\s*nhập|dùng\s*một\s*lần)|otp|one[-\s]?time\s*(?:code|password)|verification\s*code|security\s*code|auth(?:entication)?\s*code|passcode|\bcode\b|\bmã\b(?!\s*(?:đơn|vận|hàng|sản\s*phẩm|khách|nhân\s*viên|giảm|khuyến\s*mãi|ưu\s*đãi))))" +
        @"(?<mid>[^\d]{0,20}?)(?<num>\d{3}[ ]\d{3}|\d{4,8})(?!\d)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // OTP đứng TRƯỚC ngữ cảnh: "123456 là mã OTP của bạn", "1234 is your verification code".
    private static readonly Regex OtpBeforeContextRegex = new(
        @"(?<!\d)(?<num>\d{3}[ ]\d{3}|\d{4,8})(?!\d)(?<mid>[^\d]{0,20}?)" +
        @"(?<ctx>mã\s*(?:otp|xác\s*thực|bảo\s*mật|đăng\s*nhập|dùng\s*một\s*lần)|\botp\b|one[-\s]?time\s*(?:code|password)|verification\s*code|security\s*code|passcode)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public sealed record MaskResult(string Text, int Count);

    public static string Mask(string? text) => MaskWithCount(text).Text;

    public static MaskResult MaskWithCount(string? text)
    {
        if (string.IsNullOrEmpty(text)) return new MaskResult(text ?? "", 0);
        int count = 0;
        string r = text;

        r = JwtRegex.Replace(r, _ => { count++; return MaskedJwt; });
        r = ApiKeyRegex.Replace(r, _ => { count++; return MaskedApiKey; });
        r = CardRegex.Replace(r, m =>
        {
            int digits = m.Value.Count(char.IsDigit);
            if (digits is < 13 or > 19) return m.Value;
            count++;
            return MaskedCard;
        });
        r = OtpAfterContextRegex.Replace(r, m =>
        {
            count++;
            return m.Groups["ctx"].Value + m.Groups["mid"].Value + MaskedOtp;
        });
        r = OtpBeforeContextRegex.Replace(r, m =>
        {
            count++;
            return MaskedOtp + m.Groups["mid"].Value + m.Groups["ctx"].Value;
        });
        return new MaskResult(r, count);
    }

    /// <summary>Che mọi chuỗi trong cây JSON (tên phần tử, value, tiêu đề...) tại chỗ. Trả về số chỗ đã che.</summary>
    public static int MaskJsonStrings(JsonNode? node)
    {
        int count = 0;
        switch (node)
        {
            case JsonObject obj:
                foreach (var key in obj.Select(kv => kv.Key).ToList())
                {
                    var child = obj[key];
                    if (child is JsonValue v && v.TryGetValue<string>(out var s))
                    {
                        var masked = MaskWithCount(s);
                        if (masked.Count > 0)
                        {
                            obj[key] = masked.Text;
                            count += masked.Count;
                        }
                    }
                    else
                    {
                        count += MaskJsonStrings(child);
                    }
                }
                break;
            case JsonArray arr:
                for (int i = 0; i < arr.Count; i++)
                {
                    var child = arr[i];
                    if (child is JsonValue v && v.TryGetValue<string>(out var s))
                    {
                        var masked = MaskWithCount(s);
                        if (masked.Count > 0)
                        {
                            arr[i] = masked.Text;
                            count += masked.Count;
                        }
                    }
                    else
                    {
                        count += MaskJsonStrings(child);
                    }
                }
                break;
        }
        return count;
    }
}

/// <summary>
/// Nhận diện cửa sổ ứng dụng quản lý mật khẩu theo tên tiến trình / tiêu đề cửa sổ.
/// snapshot/tree/OCR/find trên các cửa sổ này trả cảnh báo thay cho nội dung.
/// </summary>
public static class PasswordManagerWindow
{
    public const string WarningText =
        "[Cửa sổ ứng dụng quản lý mật khẩu — nội dung đã bị che để tránh rò rỉ. " +
        "Agent không đọc snapshot/cây giao diện/OCR của cửa sổ này.]";

    private static readonly string[] ProcessNames =
    {
        "1password", "keepass", "keepassxc", "bitwarden", "credential manager", "credentialmanager",
    };

    private static readonly string[] TitleMarkers =
    {
        "1password", "keepass", "bitwarden", "credential manager",
    };

    public static bool IsPasswordManager(string? processName, string? windowTitle)
    {
        string proc = NormalizeProcess(processName);
        if (proc.Length > 0 && ProcessNames.Contains(proc)) return true;

        if (!string.IsNullOrEmpty(windowTitle))
        {
            string title = windowTitle.ToLowerInvariant();
            foreach (var marker in TitleMarkers)
                if (title.Contains(marker)) return true;
        }
        return false;
    }

    private static string NormalizeProcess(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return "";
        string p = processName.Trim().ToLowerInvariant();
        if (p.EndsWith(".exe", StringComparison.Ordinal)) p = p.Substring(0, p.Length - 4);
        return p;
    }
}
