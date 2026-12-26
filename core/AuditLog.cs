using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

public sealed class AuditUnavailableException : Exception
{
    public AuditUnavailableException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>
/// Nhật ký nối tiếp có chuỗi băm (hash chain).
/// Mỗi dòng: canonical JSON {ts, prev_hash, hash, event, ...}.
/// hash = hex(SHA256(utf8(prev_hash + canonical(bản ghi bỏ hash và prev_hash)))).
/// File theo ngày: logs/audit-YYYYMMDD.log (giờ địa phương). Chuỗi nối xuyên file.
/// </summary>
public sealed class AuditLogger
{
    public const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly object _lock = new();
    private readonly string _dir;
    private readonly IClock _clock;
    private readonly Func<DateTimeOffset, DateTime> _toLocal;
    private string _prevHash;

    /// <summary>Đặt true để giả lập lỗi ghi (test).</summary>
    public bool SimulateFailure { get; set; }

    public string Directory => _dir;
    public string LastHash { get { lock (_lock) return _prevHash; } }

    public AuditLogger(string directory, IClock clock, Func<DateTimeOffset, DateTime>? toLocal = null)
    {
        _dir = directory;
        _clock = clock;
        _toLocal = toLocal ?? (t => t.ToLocalTime().DateTime);
        System.IO.Directory.CreateDirectory(_dir);
        _prevHash = LoadLastHash();
    }

    private string LoadLastHash()
    {
        try
        {
            var files = System.IO.Directory.GetFiles(_dir, "audit-*.log");
            Array.Sort(files, StringComparer.Ordinal);
            for (int f = files.Length - 1; f >= 0; f--)
            {
                string? last = null;
                foreach (var line in File.ReadLines(files[f], Encoding.UTF8))
                    if (!string.IsNullOrWhiteSpace(line)) last = line;
                if (last is null) continue;
                var node = JsonNode.Parse(last) as JsonObject;
                var h = node?["hash"]?.GetValue<string>();
                if (!string.IsNullOrEmpty(h)) return h;
            }
        }
        catch
        {
            // Dòng cuối hỏng: bắt đầu nhánh mới từ genesis (verify sẽ phát hiện chỗ đứt).
        }
        return Genesis;
    }

    public string CurrentFilePath() =>
        Path.Combine(_dir, "audit-" + _toLocal(_clock.UtcNow).ToString("yyyyMMdd", CultureInfo.InvariantCulture) + ".log");

    public static string ComputeHash(string prevHash, JsonObject recordWithoutHashes) =>
        Hashing.Sha256Hex(prevHash + CanonicalJson.Serialize(recordWithoutHashes));

    /// <summary>Ghi một bản ghi. Ném AuditUnavailableException nếu không ghi được (lệnh phải bị từ chối).</summary>
    public string Write(string evt, JsonObject? fields = null)
    {
        lock (_lock)
        {
            try
            {
                if (SimulateFailure) throw new IOException("Giả lập lỗi ghi nhật ký");
                var rec = new JsonObject
                {
                    ["ts"] = _clock.UtcNow.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture),
                    ["event"] = evt,
                };
                if (fields is not null)
                {
                    foreach (var kv in fields.ToList())
                    {
                        if (kv.Key is "ts" or "event" or "hash" or "prev_hash") continue;
                        rec[kv.Key] = kv.Value?.DeepClone();
                    }
                }
                string hash = ComputeHash(_prevHash, rec);
                rec["prev_hash"] = _prevHash;
                rec["hash"] = hash;
                string line = CanonicalJson.Serialize(rec) + "\n";
                var bytes = Encoding.UTF8.GetBytes(line);
                using (var fs = new FileStream(CurrentFilePath(), FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough))
                {
                    fs.Write(bytes, 0, bytes.Length);
                    fs.Flush(true);
                }
                _prevHash = hash;
                return hash;
            }
            catch (Exception ex)
            {
                throw new AuditUnavailableException("Không ghi được nhật ký: " + ex.Message, ex);
            }
        }
    }

    public sealed record VerifyResult(bool Ok, int BadLine, string? Error, string LastHash);

    /// <summary>Kiểm chuỗi băm trên các dòng (theo thứ tự). BadLine là chỉ số 0-based của dòng sai đầu tiên.</summary>
    public static VerifyResult Verify(IEnumerable<string> lines, string expectedFirstPrev = Genesis)
    {
        string prev = expectedFirstPrev;
        int i = -1;
        foreach (var raw in lines)
        {
            i++;
            if (string.IsNullOrWhiteSpace(raw)) continue;
            JsonObject? rec;
            try { rec = JsonNode.Parse(raw) as JsonObject; }
            catch (Exception ex) { return new VerifyResult(false, i, "JSON hỏng: " + ex.Message, prev); }
            if (rec is null) return new VerifyResult(false, i, "Không phải object", prev);
            string? ph = rec["prev_hash"]?.GetValue<string>();
            string? h = rec["hash"]?.GetValue<string>();
            if (ph != prev) return new VerifyResult(false, i, "prev_hash không khớp", prev);
            rec.Remove("prev_hash");
            rec.Remove("hash");
            string calc = ComputeHash(prev, rec);
            if (calc != h) return new VerifyResult(false, i, "hash sai (bản ghi bị sửa)", prev);
            prev = h!;
        }
        return new VerifyResult(true, -1, null, prev);
    }

    /// <summary>Kiểm toàn bộ thư mục nhật ký (các file theo thứ tự tên).</summary>
    public static VerifyResult VerifyDirectory(string dir)
    {
        var files = System.IO.Directory.GetFiles(dir, "audit-*.log");
        Array.Sort(files, StringComparer.Ordinal);
        IEnumerable<string> All()
        {
            foreach (var f in files)
                foreach (var l in File.ReadLines(f, Encoding.UTF8)) yield return l;
        }
        return Verify(All());
    }
}

/// <summary>Làm sạch params trước khi ghi nhật ký: không ghi bí mật/nội dung gõ/clipboard/nội dung file.</summary>
public static class AuditSanitizer
{
    public static JsonObject SanitizeParams(string method, JsonObject? prms)
    {
        var o = new JsonObject();
        if (prms is null) return o;
        foreach (var kv in prms)
        {
            string k = kv.Key;
            JsonNode? v = kv.Value;
            bool redactLength =
                (method == "input.type" && k == "text") ||
                (method == "input.paste" && k == "text") ||
                (method == "clipboard.write" && k == "text") ||
                (method == "ui.set_value" && k == "value") ||
                (method == "ui.act" && k == "value") ||
                (method == "file.write" && k == "content") ||
                (method == "file.patch" && k is "old_text" or "new_text") ||
                (method == "file.search" && k == "content_query");
            if (redactLength)
            {
                int len = v is JsonValue jv && jv.TryGetValue<string>(out var s) ? s.Length : (v?.ToJsonString().Length ?? 0);
                o[k + "_length"] = len;
                continue;
            }
            if (k == "confirm_token")
            {
                o["confirm_token_present"] = true;
                continue;
            }
            if (method == "macro.import" && k is "macros" or "data")
            {
                // Payload nhập chứa steps (có thể có text gõ nhạy cảm): nhật ký chỉ ghi tên + số macro.
                var names = new JsonArray();
                JsonNode? node = k == "macros" ? null : v;
                JsonArray? arr = k == "macros" ? v as JsonArray
                    : (node as JsonObject)?["macros"] as JsonArray;
                if (arr is not null)
                    foreach (var item in arr)
                        if (item is JsonObject mo && P.Str(mo, "name") is string mn)
                            names.Add(mn);
                o["macro_names"] = names;
                o["macro_count"] = arr?.Count ?? 0;
                continue;
            }
            if ((method == "input.sequence" || method == "macro.save") && k == "steps" && v is JsonArray rawSteps)
            {
                var safeSteps = new JsonArray();
                foreach (var item in rawSteps)
                {
                    if (item is JsonObject stepObj)
                    {
                        var stepCopy = new JsonObject();
                        foreach (var skv in stepObj)
                        {
                            if (skv.Key is "text" or "value")
                            {
                                int len = skv.Value is JsonValue tjv && tjv.TryGetValue<string>(out var ts)
                                    ? ts.Length
                                    : (skv.Value?.ToJsonString().Length ?? 0);
                                stepCopy[skv.Key + "_length"] = len;
                            }
                            else if (skv.Key == "confirm_token")
                            {
                                stepCopy["confirm_token_present"] = true;
                            }
                            else
                            {
                                stepCopy[skv.Key] = skv.Value?.DeepClone();
                            }
                        }
                        safeSteps.Add(stepCopy);
                    }
                    else
                    {
                        safeSteps.Add(item?.DeepClone());
                    }
                }
                o["steps"] = safeSteps;
                continue;
            }
            // Giới hạn kích thước giá trị khác (vd argv rất dài).
            var clone = v?.DeepClone();
            if (clone is JsonValue sv && sv.TryGetValue<string>(out var str) && str.Length > 2000)
                clone = JsonValue.Create(str.Substring(0, 2000) + "…");
            o[k] = clone;
        }
        return o;
    }
}
