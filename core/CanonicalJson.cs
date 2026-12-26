using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>
/// Canonical JSON khớp byte-for-byte với Python:
///   json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
///
/// Quy tắc:
///  - Khóa object sắp xếp đệ quy theo thứ tự code point Unicode (giống sort của str trong Python).
///  - Không khoảng trắng. UTF-8.
///  - Số nguyên giữ nguyên (chuẩn hóa: "-0" -> "0", bỏ số 0 đứng đầu không có trong JSON hợp lệ).
///  - Số thực (token có '.', 'e', 'E') xuất theo đúng thuật toán repr(float) của Python
///    (chữ số ngắn nhất round-trip; ký pháp mũ khi decpt <= -4 hoặc > 16; "1.0", "1e-05", "1e+16").
///  - Chuỗi: chỉ escape '"', '\\', \b \f \n \r \t, và ký tự điều khiển &lt; 0x20 dạng \u00xx (hex thường).
///    Mọi ký tự khác (kể cả non-ASCII, emoji, U+2028, U+007F) để nguyên.
///
/// Ghi chú quan trọng: SPEC gợi ý dùng System.Text.Json + UnsafeRelaxedJsonEscaping, nhưng encoder đó
/// vẫn escape ký tự ngoài BMP (emoji) thành \uD83D\uDE00 và dùng hex HOA, KHÔNG khớp Python
/// ensure_ascii=False. Vì vậy phần ghi được tự cài đặt ở đây (System.Text.Json vẫn dùng để parse),
/// và có test chứng minh sự khác biệt + test vector chung với Python.
/// </summary>
public static class CanonicalJson
{
    public static string Serialize(JsonNode? node)
    {
        var sb = new StringBuilder(256);
        WriteNode(sb, node, 0);
        return sb.ToString();
    }

    public static byte[] SerializeToUtf8(JsonNode? node) => Encoding.UTF8.GetBytes(Serialize(node));

    public static string Serialize(JsonElement element)
    {
        var sb = new StringBuilder(256);
        WriteElement(sb, element, 0);
        return sb.ToString();
    }

    /// <summary>Parse an toàn (giới hạn độ sâu, cấm khóa trùng) rồi canonical hóa.</summary>
    public static string Canonicalize(string json)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 });
        return Serialize(doc.RootElement);
    }

    /// <summary>Parse thành JsonNode với kiểm tra khóa trùng (ném FormatException nếu trùng).</summary>
    public static JsonNode? ParseStrict(string json)
    {
        using (var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 }))
        {
            CheckNoDuplicates(doc.RootElement, 0);
        }
        return JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { MaxDepth = 64 });
    }

    private static void CheckNoDuplicates(JsonElement el, int depth)
    {
        if (depth > 64) throw new FormatException("JSON quá sâu");
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var p in el.EnumerateObject())
                {
                    if (!seen.Add(p.Name)) throw new FormatException("Khóa JSON bị trùng: " + p.Name);
                    CheckNoDuplicates(p.Value, depth + 1);
                }
                break;
            case JsonValueKind.Array:
                foreach (var item in el.EnumerateArray()) CheckNoDuplicates(item, depth + 1);
                break;
        }
    }

    private static void WriteNode(StringBuilder sb, JsonNode? node, int depth)
    {
        if (depth > 128) throw new FormatException("JSON quá sâu");
        switch (node)
        {
            case null:
                sb.Append("null");
                return;
            case JsonObject obj:
            {
                var keys = new List<string>(obj.Count);
                foreach (var kv in obj) keys.Add(kv.Key);
                keys.Sort(CodePointComparer.Instance);
                sb.Append('{');
                for (int i = 0; i < keys.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    WriteString(sb, keys[i]);
                    sb.Append(':');
                    WriteNode(sb, obj[keys[i]], depth + 1);
                }
                sb.Append('}');
                return;
            }
            case JsonArray arr:
            {
                sb.Append('[');
                for (int i = 0; i < arr.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    WriteNode(sb, arr[i], depth + 1);
                }
                sb.Append(']');
                return;
            }
            case JsonValue val:
                WriteValue(sb, val, depth);
                return;
            default:
                throw new FormatException("Kiểu JSON không hỗ trợ");
        }
    }

    private static void WriteValue(StringBuilder sb, JsonValue val, int depth)
    {
        if (val.TryGetValue<JsonElement>(out var el))
        {
            WriteElement(sb, el, depth);
            return;
        }
        if (val.TryGetValue<string>(out var s)) { WriteString(sb, s); return; }
        if (val.TryGetValue<bool>(out var b)) { sb.Append(b ? "true" : "false"); return; }
        if (val.TryGetValue<int>(out var i32)) { sb.Append(i32.ToString(CultureInfo.InvariantCulture)); return; }
        if (val.TryGetValue<long>(out var i64)) { sb.Append(i64.ToString(CultureInfo.InvariantCulture)); return; }
        if (val.TryGetValue<uint>(out var u32)) { sb.Append(u32.ToString(CultureInfo.InvariantCulture)); return; }
        if (val.TryGetValue<ulong>(out var u64)) { sb.Append(u64.ToString(CultureInfo.InvariantCulture)); return; }
        if (val.TryGetValue<short>(out var i16)) { sb.Append(i16.ToString(CultureInfo.InvariantCulture)); return; }
        if (val.TryGetValue<ushort>(out var u16)) { sb.Append(u16.ToString(CultureInfo.InvariantCulture)); return; }
        if (val.TryGetValue<byte>(out var u8)) { sb.Append(u8.ToString(CultureInfo.InvariantCulture)); return; }
        if (val.TryGetValue<sbyte>(out var i8)) { sb.Append(i8.ToString(CultureInfo.InvariantCulture)); return; }
        if (val.TryGetValue<double>(out var d)) { sb.Append(PyFloatRepr(d)); return; }
        if (val.TryGetValue<float>(out var f)) { sb.Append(PyFloatRepr(f)); return; }
        if (val.TryGetValue<decimal>(out var m)) { sb.Append(PyFloatRepr((double)m)); return; }
        if (val.TryGetValue<char>(out var c)) { WriteString(sb, c.ToString()); return; }
        // Kiểu khác (Guid, DateTime...): serialize qua System.Text.Json rồi canonical hóa.
        var el2 = JsonSerializer.SerializeToElement(val);
        WriteElement(sb, el2, depth);
    }

    private static void WriteElement(StringBuilder sb, JsonElement el, int depth)
    {
        if (depth > 128) throw new FormatException("JSON quá sâu");
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
            {
                var props = new List<JsonProperty>();
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var p in el.EnumerateObject())
                {
                    if (!seen.Add(p.Name)) throw new FormatException("Khóa JSON bị trùng: " + p.Name);
                    props.Add(p);
                }
                props.Sort((a, b) => CodePointComparer.Instance.Compare(a.Name, b.Name));
                sb.Append('{');
                for (int i = 0; i < props.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    WriteString(sb, props[i].Name);
                    sb.Append(':');
                    WriteElement(sb, props[i].Value, depth + 1);
                }
                sb.Append('}');
                return;
            }
            case JsonValueKind.Array:
            {
                sb.Append('[');
                bool first = true;
                foreach (var item in el.EnumerateArray())
                {
                    if (!first) sb.Append(',');
                    first = false;
                    WriteElement(sb, item, depth + 1);
                }
                sb.Append(']');
                return;
            }
            case JsonValueKind.String:
                WriteString(sb, el.GetString() ?? "");
                return;
            case JsonValueKind.Number:
                sb.Append(NormalizeNumber(el.GetRawText()));
                return;
            case JsonValueKind.True:
                sb.Append("true");
                return;
            case JsonValueKind.False:
                sb.Append("false");
                return;
            case JsonValueKind.Null:
                sb.Append("null");
                return;
            default:
                throw new FormatException("Giá trị JSON không hợp lệ");
        }
    }

    /// <summary>Chuẩn hóa token số JSON theo cách Python json.loads + json.dumps cho ra.</summary>
    public static string NormalizeNumber(string raw)
    {
        if (raw.IndexOfAny(new[] { '.', 'e', 'E' }) >= 0)
        {
            double d = double.Parse(raw, NumberStyles.Float, CultureInfo.InvariantCulture);
            return PyFloatRepr(d);
        }
        return BigInteger.Parse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture)
            .ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>Tái hiện repr(float) của Python 3 (float_repr_style = 'short').</summary>
    public static string PyFloatRepr(double d)
    {
        if (!double.IsFinite(d)) throw new FormatException("Không hỗ trợ NaN/Infinity trong canonical JSON");
        if (d == 0) return double.IsNegative(d) ? "-0.0" : "0.0";

        // .NET Core 3.0+: "R" cho chuỗi ngắn nhất round-trip.
        string r = d.ToString("R", CultureInfo.InvariantCulture);
        bool neg = r[0] == '-';
        if (neg) r = r.Substring(1);
        int exp10 = 0;
        int ePos = r.IndexOfAny(new[] { 'E', 'e' });
        string mant = r;
        if (ePos >= 0)
        {
            exp10 = int.Parse(r.Substring(ePos + 1), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
            mant = r.Substring(0, ePos);
        }
        int dot = mant.IndexOf('.');
        string intPart = dot >= 0 ? mant.Substring(0, dot) : mant;
        string frac = dot >= 0 ? mant.Substring(dot + 1) : "";
        string digits = intPart + frac;
        int decpt = intPart.Length + exp10; // giá trị = 0.digits * 10^decpt
        int lead = 0;
        while (lead < digits.Length - 1 && digits[lead] == '0') { lead++; decpt--; }
        digits = digits.Substring(lead).TrimEnd('0');
        if (digits.Length == 0) digits = "0";

        string s;
        if (decpt <= -4 || decpt > 16)
        {
            string m = digits.Length == 1 ? digits : digits[0] + "." + digits.Substring(1);
            int e = decpt - 1;
            s = m + "e" + (e < 0 ? "-" : "+") + Math.Abs(e).ToString("00", CultureInfo.InvariantCulture);
        }
        else if (decpt <= 0)
        {
            s = "0." + new string('0', -decpt) + digits;
        }
        else if (decpt >= digits.Length)
        {
            s = digits + new string('0', decpt - digits.Length) + ".0";
        }
        else
        {
            s = digits.Substring(0, decpt) + "." + digits.Substring(decpt);
        }
        return neg ? "-" + s : s;
    }

    /// <summary>Escape chuỗi đúng như Python json.dumps(ensure_ascii=False). Surrogate lẻ -> U+FFFD.</summary>
    public static void WriteString(StringBuilder sb, string s)
    {
        sb.Append('"');
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                default:
                    if (c < 0x20)
                    {
                        sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else if (char.IsHighSurrogate(c))
                    {
                        if (i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
                        {
                            sb.Append(c).Append(s[i + 1]);
                            i++;
                        }
                        else sb.Append('\uFFFD');
                    }
                    else if (char.IsLowSurrogate(c))
                    {
                        sb.Append('\uFFFD');
                    }
                    else sb.Append(c);
                    break;
            }
        }
        sb.Append('"');
    }

    /// <summary>Thay surrogate lẻ bằng U+FFFD (dùng cho chuỗi lấy từ Windows như tiêu đề cửa sổ).</summary>
    public static string SanitizeString(string? s)
    {
        if (string.IsNullOrEmpty(s)) return s ?? "";
        StringBuilder? sb = null;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            bool bad = false;
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
                {
                    sb?.Append(c).Append(s[i + 1]);
                    i++;
                    continue;
                }
                bad = true;
            }
            else if (char.IsLowSurrogate(c)) bad = true;
            if (bad)
            {
                sb ??= new StringBuilder(s, 0, i, s.Length);
                sb.Append('\uFFFD');
            }
            else sb?.Append(c);
        }
        return sb?.ToString() ?? s;
    }
}

/// <summary>So sánh chuỗi theo code point Unicode (khớp sort của Python str).</summary>
public sealed class CodePointComparer : IComparer<string>
{
    public static readonly CodePointComparer Instance = new();

    public int Compare(string? a, string? b)
    {
        if (ReferenceEquals(a, b)) return 0;
        if (a is null) return -1;
        if (b is null) return 1;
        int i = 0, j = 0;
        while (i < a.Length && j < b.Length)
        {
            int ca, cb;
            if (char.IsHighSurrogate(a[i]) && i + 1 < a.Length && char.IsLowSurrogate(a[i + 1])) { ca = char.ConvertToUtf32(a[i], a[i + 1]); i += 2; }
            else { ca = a[i]; i++; }
            if (char.IsHighSurrogate(b[j]) && j + 1 < b.Length && char.IsLowSurrogate(b[j + 1])) { cb = char.ConvertToUtf32(b[j], b[j + 1]); j += 2; }
            else { cb = b[j]; j++; }
            if (ca != cb) return ca < cb ? -1 : 1;
        }
        if (i < a.Length) return 1;
        if (j < b.Length) return -1;
        return 0;
    }
}
