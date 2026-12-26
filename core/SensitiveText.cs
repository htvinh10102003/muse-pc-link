using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace MusePcAgent.Core;

/// <summary>
/// Chắn rò rỉ chiều đọc (mặc định bật, không có công tắc tắt qua lệnh):
/// che API key dạng sk-..., JWT, số thẻ 13-19 chữ số (liền hoặc cách bằng khoảng trắng/gạch,
/// CHỈ khi qua kiểm tra Luhn — tránh che nhầm mã đơn/mã vạch dài) và mã OTP 4-8 chữ số khi
/// đứng gần ngữ cảnh mã/OTP/code trong mọi văn bản Agent trả về (snapshot_text, cây UI, OCR,
/// clipboard.read, nội dung text của file.read, dòng khớp của file.search).
/// Che bằng nhãn [REDACTED:TYPE], không giữ lại bất kỳ ký tự nào của giá trị gốc.
/// Ngoại lệ duy nhất: file.read/file.search trong thư mục tin cậy (trusted-folders.json cạnh
/// exe, mặc định rỗng — xem <see cref="TrustedFolders"/>); đường dẫn nhạy cảm vẫn bị DENY.
/// </summary>
public static class SensitiveTextMasker
{
    public const string MaskedApiKey = "[REDACTED:API_KEY]";
    public const string MaskedJwt = "[REDACTED:JWT]";
    public const string MaskedCard = "[REDACTED:CARD]";
    public const string MaskedOtp = "[REDACTED:OTP]";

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
            // Chỉ che khi qua Luhn: mã đơn/mã vạch 13-19 chữ số không qua Luhn được giữ nguyên.
            if (!IsLuhnValid(m.Value)) return m.Value;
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

    /// <summary>Kiểm tra Luhn trên dãy 13-19 chữ số (bỏ qua khoảng trắng/gạch ngăn nhóm).</summary>
    public static bool IsLuhnValid(string? value)
    {
        if (string.IsNullOrEmpty(value)) return false;
        int digits = 0, sum = 0;
        bool doubleDigit = false;
        for (int i = value.Length - 1; i >= 0; i--)
        {
            char c = value[i];
            if (c is ' ' or '-') continue;
            if (!char.IsDigit(c)) return false;
            int d = c - '0';
            digits++;
            if (doubleDigit)
            {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            doubleDigit = !doubleDigit;
        }
        return digits is >= 13 and <= 19 && sum % 10 == 0;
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

/// <summary>
/// Thư mục tin cậy: ngoại lệ chắn rò rỉ cho file.read (và dòng khớp file.search).
/// Người dùng tự khai trong <c>trusted-folders.json</c> cạnh exe Agent — mặc định file
/// không có/rỗng nên KHÔNG thư mục nào được tin cậy. Định dạng chấp nhận:
/// mảng chuỗi <c>["C:\\Work\\tin-cay"]</c> hoặc object <c>{"folders": [...]}</c> /
/// <c>{"trusted_folders": [...]}</c>. File hỏng/sai định dạng -> coi như rỗng (fail-closed).
/// Tin cậy chỉ tắt việc che nội dung; đường dẫn nhạy cảm (.ssh, .env, thư mục Agent...)
/// vẫn bị policy DENY như thường, và clipboard/cây UI/OCR vẫn che như cũ.
/// </summary>
public static class TrustedFolders
{
    public const string FileName = "trusted-folders.json";
    public const int MaxFolders = 64;

    /// <summary>Đọc danh sách thư mục tin cậy từ file; thiếu file/hỏng -> danh sách rỗng.</summary>
    public static IReadOnlyList<string> LoadFromFile(string? path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                return Array.Empty<string>();
            return Parse(File.ReadAllText(path));
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    /// <summary>Parse nội dung trusted-folders.json; sai định dạng -> rỗng (fail-closed).</summary>
    public static IReadOnlyList<string> Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return Array.Empty<string>();
        try
        {
            var node = JsonNode.Parse(json);
            JsonArray? arr = node switch
            {
                JsonArray a => a,
                JsonObject o => (o["folders"] ?? o["trusted_folders"]) as JsonArray,
                _ => null,
            };
            if (arr is null) return Array.Empty<string>();
            var list = new List<string>();
            foreach (var item in arr)
            {
                if (item is JsonValue v && v.TryGetValue<string>(out var s) &&
                    !string.IsNullOrWhiteSpace(s) && list.Count < MaxFolders)
                    list.Add(s.Trim());
            }
            return list;
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    /// <summary>
    /// Đường dẫn có nằm trong một thư mục tin cậy không (so theo đoạn đường dẫn đã chuẩn hóa
    /// kiểu Windows, không phân biệt hoa thường; "C:\Work\tin-cay2" không khớp "C:\Work\tin-cay").
    /// </summary>
    public static bool IsTrusted(string? path, IReadOnlyList<string>? trustedFolders)
    {
        if (string.IsNullOrWhiteSpace(path) || trustedFolders is null || trustedFolders.Count == 0)
            return false;
        string n = PathRules.Normalize(path).TrimEnd('\\');
        if (n.Length == 0) return false;
        foreach (var folder in trustedFolders)
        {
            if (string.IsNullOrWhiteSpace(folder)) continue;
            string f = PathRules.Normalize(folder).TrimEnd('\\');
            if (f.Length == 0) continue;
            if (n == f || n.StartsWith(f + "\\", StringComparison.Ordinal))
                return true;
        }
        return false;
    }
}
