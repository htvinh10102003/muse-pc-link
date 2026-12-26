using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace MusePcAgent.Core;

/// <summary>
/// file.search: tìm file dưới một thư mục gốc BẮT BUỘC theo mẫu tên glob (* ?),
/// lọc theo ngày sửa (modified_after/modified_before ISO-8601 hoặc within_days) và/hoặc
/// tìm chuỗi trong nội dung file text/CSV (content_query, không phân biệt hoa thường).
/// Giới hạn: max_results mặc định 100, trần 500; file quét nội dung tối đa
/// max_content_bytes (mặc định 1 MB, trần 5 MB) — file lớn hơn bị bỏ qua khi tìm nội dung.
/// Bỏ qua thư mục hệ thống (Windows/Program Files/ProgramData/$Recycle.Bin/... khi gặp
/// ở cấp con), .git, reparse point (symlink/junction — tránh thoát ra ngoài gốc/lặp vô hạn)
/// và mọi đường dẫn mà predicate nhạy cảm của Agent báo cấm (.ssh, .env, thư mục Agent...).
/// Thuần logic + I/O thư mục thường nên test được trên Linux; Agent chỉ bọc resolve/policy.
/// </summary>
public static class FileSearcher
{
    public const int DefaultMaxResults = 100;
    public const int MaxResultsCap = 500;
    public const long DefaultMaxContentBytes = 1024 * 1024;
    public const long MaxContentBytesCap = 5 * 1024 * 1024;
    public const int MaxScannedEntries = 200_000;
    public const int MaxSnippetChars = 200;

    private static readonly HashSet<string> SystemDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "windows", "program files", "program files (x86)", "programdata",
        "$recycle.bin", "system volume information", "recovery", ".git",
    };

    // Chỉ quét nội dung các đuôi text/CSV/log/code thường gặp; file nhị phân không bao giờ khớp content_query.
    private static readonly HashSet<string> TextExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".txt", ".csv", ".tsv", ".log", ".md", ".json", ".xml", ".ini", ".cfg", ".conf",
        ".yaml", ".yml", ".toml", ".html", ".htm", ".css", ".js", ".ts", ".py", ".cs",
        ".java", ".c", ".h", ".cpp", ".hpp", ".sh", ".ps1", ".bat", ".cmd", ".sql",
    };

    public sealed record Options(
        string Root,
        string Pattern,
        string? ContentQuery,
        DateTimeOffset? ModifiedAfter,
        DateTimeOffset? ModifiedBefore,
        int MaxResults,
        long MaxContentBytes,
        bool Recursive);

    /// <summary>
    /// Parse + kiểm tham số file.search từ params giao thức. Trả null + error nếu sai.
    /// root bắt buộc (chấp nhận alias path); pattern là glob trên TÊN file (không chứa / \).
    /// </summary>
    public static Options? TryParseParams(JsonObject prms, DateTimeOffset nowUtc, out string error)
    {
        error = "";
        string? root = P.Str(prms, "root") ?? P.Str(prms, "path");
        if (string.IsNullOrWhiteSpace(root))
        {
            error = "file.search bắt buộc truyền root (thư mục gốc tìm kiếm).";
            return null;
        }

        string pattern = P.Str(prms, "pattern")?.Trim() ?? "*";
        if (pattern.Length == 0) pattern = "*";
        if (pattern.Length > 260 || pattern.IndexOfAny(new[] { '/', '\\' }) >= 0)
        {
            error = "pattern phải là mẫu glob trên tên file (vd *.csv, bao-cao-*.xlsx), không chứa dấu / hoặc \\.";
            return null;
        }

        string? contentQuery = P.Str(prms, "content_query");
        if (contentQuery is not null)
        {
            if (contentQuery.Length == 0) contentQuery = null;
            else if (contentQuery.Length > 500)
            {
                error = "content_query tối đa 500 ký tự.";
                return null;
            }
        }

        DateTimeOffset? after = null, before = null;
        if (prms["modified_after"] is not null)
        {
            if (!TryParseDate(P.Str(prms, "modified_after"), out var d))
            {
                error = "modified_after phải là ngày/giờ ISO-8601 (vd 2026-12-01 hoặc 2026-12-01T00:00:00Z).";
                return null;
            }
            after = d;
        }
        if (prms["modified_before"] is not null)
        {
            if (!TryParseDate(P.Str(prms, "modified_before"), out var d))
            {
                error = "modified_before phải là ngày/giờ ISO-8601 (vd 2026-12-31 hoặc 2026-12-31T23:59:59Z).";
                return null;
            }
            before = d;
        }
        if (prms["within_days"] is not null)
        {
            if (P.Long(prms, "within_days") is not long days || days is < 1 or > 3650)
            {
                error = "within_days phải là số nguyên 1..3650.";
                return null;
            }
            var from = nowUtc.AddDays(-days);
            after = after is null || from > after ? from : after;
        }
        if (after is not null && before is not null && after > before)
        {
            error = "modified_after không được sau modified_before.";
            return null;
        }

        int maxResults = DefaultMaxResults;
        if (prms["max_results"] is not null)
        {
            if (P.Long(prms, "max_results") is not long mr || mr <= 0)
            {
                error = "max_results phải là số nguyên dương (mặc định 100, trần 500).";
                return null;
            }
            maxResults = (int)Math.Min(mr, MaxResultsCap);
        }

        long maxContentBytes = DefaultMaxContentBytes;
        if (prms["max_content_bytes"] is not null)
        {
            if (P.Long(prms, "max_content_bytes") is not long mcb || mcb <= 0)
            {
                error = "max_content_bytes phải là số nguyên dương (mặc định 1048576, trần 5242880).";
                return null;
            }
            maxContentBytes = Math.Min(mcb, MaxContentBytesCap);
        }

        bool recursive = true;
        if (prms["recursive"] is not null)
        {
            if (P.Bool(prms, "recursive") is not bool rec)
            {
                error = "recursive phải là kiểu boolean.";
                return null;
            }
            recursive = rec;
        }

        return new Options(root.Trim(), pattern, contentQuery, after, before, maxResults, maxContentBytes, recursive);
    }

    private static bool TryParseDate(string? s, out DateTimeOffset value)
    {
        value = default;
        if (string.IsNullOrWhiteSpace(s)) return false;
        // Không ghi múi giờ thì hiểu là UTC để kết quả không phụ thuộc máy chạy test/Agent.
        return DateTimeOffset.TryParse(s.Trim(), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out value);
    }

    /// <summary>Khớp glob * ? trên tên file, không phân biệt hoa thường.</summary>
    public static bool GlobMatch(string pattern, string name)
    {
        string rx = "^" + Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
        return Regex.IsMatch(name, rx, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    public static bool IsSystemDirectoryName(string name) => SystemDirNames.Contains(name);

    /// <summary>
    /// Chạy tìm kiếm. <paramref name="isSensitivePath"/>: predicate của Agent (policy hiện hành) —
    /// đường dẫn nào báo true thì bỏ qua cả file lẫn thư mục con. <paramref name="isTrustedPath"/>:
    /// file trong thư mục tin cậy thì dòng khớp nội dung không bị che [REDACTED:*].
    /// </summary>
    public static JsonObject Search(
        Options opt,
        Func<string, bool>? isSensitivePath = null,
        Func<string, bool>? isTrustedPath = null,
        CancellationToken ct = default)
    {
        var results = new JsonArray();
        int scannedFiles = 0, skippedSensitive = 0, skippedSystem = 0, skippedLargeContent = 0, scannedEntries = 0;
        bool truncated = false;

        var pending = new Stack<string>();
        pending.Push(opt.Root);
        while (pending.Count > 0 && !truncated)
        {
            ct.ThrowIfCancellationRequested();
            string dir = pending.Pop();
            List<FileSystemInfo> entries;
            try
            {
                entries = new DirectoryInfo(dir).EnumerateFileSystemInfos()
                    .OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase).ToList();
            }
            catch
            {
                continue; // thư mục không đọc được (quyền/đã xóa): bỏ qua, không hỏng cả lượt tìm
            }

            // Đẩy thư mục con theo thứ tự ngược để duyệt đúng thứ tự tên khi pop.
            var subDirs = new List<string>();
            foreach (var entry in entries)
            {
                ct.ThrowIfCancellationRequested();
                if (++scannedEntries > MaxScannedEntries)
                {
                    truncated = true;
                    break;
                }
                bool isDir = (entry.Attributes & FileAttributes.Directory) != 0;
                bool isReparse = (entry.Attributes & FileAttributes.ReparsePoint) != 0;

                if (isSensitivePath is not null && isSensitivePath(entry.FullName))
                {
                    skippedSensitive++;
                    continue;
                }
                if (isDir)
                {
                    if (!opt.Recursive) continue;
                    if (isReparse || IsSystemDirectoryName(entry.Name))
                    {
                        skippedSystem++;
                        continue;
                    }
                    subDirs.Add(entry.FullName);
                    continue;
                }
                if (isReparse) { skippedSystem++; continue; }

                scannedFiles++;
                if (!GlobMatch(opt.Pattern, entry.Name)) continue;

                long size;
                DateTimeOffset modified;
                try
                {
                    size = ((FileInfo)entry).Length;
                    modified = new DateTimeOffset(entry.LastWriteTimeUtc, TimeSpan.Zero);
                }
                catch { continue; }
                if (opt.ModifiedAfter is not null && modified < opt.ModifiedAfter) continue;
                if (opt.ModifiedBefore is not null && modified > opt.ModifiedBefore) continue;

                int? matchLineNumber = null;
                string? matchLine = null;
                if (opt.ContentQuery is not null)
                {
                    if (!TextExtensions.Contains(Path.GetExtension(entry.Name))) continue;
                    if (size > opt.MaxContentBytes) { skippedLargeContent++; continue; }
                    var hit = FindContentLine(entry.FullName, opt.ContentQuery, ct);
                    if (hit is null) continue;
                    matchLineNumber = hit.Value.LineNumber;
                    string snippet = hit.Value.Line.Trim();
                    if (snippet.Length > MaxSnippetChars)
                        snippet = snippet.Substring(0, MaxSnippetChars) + "…";
                    bool trusted = isTrustedPath is not null && isTrustedPath(entry.FullName);
                    matchLine = trusted ? snippet : SensitiveTextMasker.Mask(snippet);
                }

                if (results.Count >= opt.MaxResults)
                {
                    truncated = true;
                    break;
                }
                var item = new JsonObject
                {
                    ["path"] = entry.FullName,
                    ["name"] = entry.Name,
                    ["size"] = size,
                    ["modified_utc"] = modified.ToString("O", CultureInfo.InvariantCulture),
                };
                if (matchLineNumber is not null)
                {
                    item["match_line_number"] = matchLineNumber.Value;
                    item["match_line"] = matchLine;
                }
                results.Add(item);
            }
            for (int i = subDirs.Count - 1; i >= 0; i--)
                pending.Push(subDirs[i]);
        }

        var result = new JsonObject
        {
            ["root"] = opt.Root,
            ["pattern"] = opt.Pattern,
            ["count"] = results.Count,
            ["truncated"] = truncated,
            ["scanned_files"] = scannedFiles,
            ["skipped_sensitive"] = skippedSensitive,
            ["skipped_system"] = skippedSystem,
            ["results"] = results,
        };
        if (opt.ContentQuery is not null)
            result["skipped_large_content"] = skippedLargeContent;
        return result;
    }

    /// <summary>Tìm dòng đầu tiên chứa chuỗi (không phân biệt hoa thường); file nhị phân/không đọc được -> null.</summary>
    private static (int LineNumber, string Line)? FindContentLine(string path, string query, CancellationToken ct)
    {
        byte[] bytes;
        try { bytes = File.ReadAllBytes(path); }
        catch { return null; }
        string? text = DecodeText(bytes);
        if (text is null) return null;
        int lineNumber = 0;
        foreach (var rawLine in text.Split('\n'))
        {
            ct.ThrowIfCancellationRequested();
            lineNumber++;
            string line = rawLine.TrimEnd('\r');
            if (line.Contains(query, StringComparison.OrdinalIgnoreCase))
                return (lineNumber, line);
        }
        return null;
    }

    private static string? DecodeText(byte[] bytes)
    {
        if (bytes.Length == 0) return "";
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            return Encoding.Unicode.GetString(bytes, 2, (bytes.Length - 2) & ~1);
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            return Encoding.BigEndianUnicode.GetString(bytes, 2, (bytes.Length - 2) & ~1);
        if (Array.IndexOf(bytes, (byte)0) >= 0) return null; // nhị phân
        int offset = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF ? 3 : 0;
        try
        {
            return new UTF8Encoding(false, throwOnInvalidBytes: true)
                .GetString(bytes, offset, bytes.Length - offset);
        }
        catch
        {
            // CSV/log cũ bảng mã Windows-1258/1252: đọc nới lỏng thay vì bỏ qua hẳn.
            return Encoding.Latin1.GetString(bytes, offset, bytes.Length - offset);
        }
    }
}
