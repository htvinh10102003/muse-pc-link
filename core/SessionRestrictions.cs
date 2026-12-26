using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace MusePcAgent.Core;

/// <summary>
/// Giới hạn theo phiên do người dùng chọn trong app khi tạo mã phiên (v1.3.0):
///  - ScopeFolders: danh sách thư mục được phép (rỗng = không giới hạn như cũ).
///    file.*/doc.read/file.search/shell/job/app.launch có đường dẫn ngoài scope -> DENY.
///  - ReadOnly: chỉ quan sát/đọc; mọi ghi/xóa/patch/macro ghi/job/shell/GUI thao tác/
///    launch/clipboard.write/shutdown -> DENY. clipboard.read vẫn theo policy cũ (CONFIRM).
/// Mã phiên cũ không có scope/read_only -> Unrestricted (toàn quyền như cũ).
/// </summary>
public sealed record SessionRestrictions(IReadOnlyList<string> ScopeFolders, bool ReadOnly)
{
    public static readonly SessionRestrictions Unrestricted =
        new(Array.Empty<string>(), false);

    public bool HasScope => ScopeFolders.Count > 0;
    public bool IsUnrestricted => !HasScope && !ReadOnly;

    /// <summary>Chuẩn hóa danh sách scope: cắt khoảng trắng, bỏ rỗng/trùng (không phân biệt hoa thường), tối đa 16 thư mục.</summary>
    public static SessionRestrictions Create(IEnumerable<string>? scopeFolders, bool readOnly)
    {
        var list = new List<string>();
        if (scopeFolders is not null)
        {
            foreach (var raw in scopeFolders)
            {
                string s = (raw ?? "").Trim().Trim('"');
                if (s.Length == 0) continue;
                if (list.Any(x => string.Equals(x, s, StringComparison.OrdinalIgnoreCase))) continue;
                list.Add(s);
                if (list.Count >= 16) break;
            }
        }
        return new SessionRestrictions(list, readOnly);
    }

    /// <summary>Mô tả ngắn tiếng Việt để hiện trong app/banner/status. Rỗng khi không giới hạn.</summary>
    public string DescribeVi()
    {
        var parts = new List<string>();
        if (ReadOnly) parts.Add("chỉ đọc");
        if (HasScope) parts.Add("giới hạn thư mục: " + string.Join("; ", ScopeFolders));
        return string.Join(" · ", parts);
    }

    public JsonObject ToJson() => new()
    {
        ["scope"] = new JsonArray(ScopeFolders.Select(s => (JsonNode)JsonValue.Create(s)).ToArray()),
        ["read_only"] = ReadOnly,
    };
}

/// <summary>Cưỡng chế SessionRestrictions ở tầng policy (core, test được trên Linux).</summary>
public static class SessionRestrictionPolicy
{
    /// <summary>Method được phép trong phiên chỉ đọc (quan sát/đọc). clipboard.read vẫn qua CONFIRM như cũ.</summary>
    public static readonly HashSet<string> ReadOnlyAllowed = new(StringComparer.Ordinal)
    {
        "system.status", "window.list", "ui.tree", "ui.find", "ui.ocr", "screen.capture",
        "file.list", "file.read", "file.search", "doc.read",
        "clipboard.read", "macro.list", "macro.export", "job.status",
    };

    /// <summary>
    /// Kiểm giới hạn phiên. Trả PolicyDecision.Deny nếu vi phạm, null nếu qua.
    /// facts dùng để mở rộng biến môi trường + giải symlink/junction (ResolvePathCandidates):
    /// mọi dạng ứng viên của đường dẫn đều phải nằm trong scope (symlink trong scope trỏ ra ngoài vẫn DENY).
    /// </summary>
    public static PolicyDecision? Check(
        string method, JsonObject prms, SessionRestrictions? restrictions, IPolicyFacts facts)
    {
        if (restrictions is null || restrictions.IsUnrestricted) return null;

        if (restrictions.ReadOnly && !ReadOnlyAllowed.Contains(method))
        {
            return PolicyDecision.Deny("policy_denied",
                $"Phiên này là phiên CHỈ ĐỌC (người dùng chọn khi tạo mã phiên): lệnh \"{method}\" bị chặn. " +
                "Chỉ được quan sát/đọc (status/windows/tree/find/ocr/capture/file.read/list/search/doc.read/" +
                "clipboard.read có xác nhận/macro.list/macro.export/job.status). " +
                "Muốn thao tác/ghi, hãy xin người dùng mã phiên mới không bật chỉ đọc.");
        }

        if (!restrictions.HasScope) return null;

        foreach (var (label, path) in ExtractPaths(method, prms))
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                // shell/job không có cwd sẽ chạy ngoài scope (thư mục mặc định của Agent).
                if (label.StartsWith("cwd", StringComparison.Ordinal))
                    return PolicyDecision.Deny("policy_denied",
                        "Phiên này giới hạn thư mục (" + string.Join("; ", restrictions.ScopeFolders) +
                        "): shell/job bắt buộc truyền cwd nằm trong thư mục được phép.");
                continue;
            }
            if (!PathInScope(path, restrictions.ScopeFolders, facts))
            {
                return PolicyDecision.Deny("policy_denied",
                    $"Đường dẫn {label} \"{Short(path)}\" nằm NGOÀI thư mục được phép của phiên này " +
                    $"({string.Join("; ", restrictions.ScopeFolders)}). Lệnh bị chặn; " +
                    "hãy làm việc trong thư mục được phép hoặc xin người dùng mã phiên mới với scope rộng hơn.");
            }
        }
        return null;
    }

    /// <summary>Các đường dẫn cần kiểm scope theo method (file/shell/doc/search + app.launch).</summary>
    public static IEnumerable<(string Label, string? Path)> ExtractPaths(string method, JsonObject prms)
    {
        switch (method)
        {
            case "file.list":
            case "file.read":
            case "file.write":
            case "file.patch":
            case "file.delete":
            case "file.mkdir":
            case "doc.read":
                yield return ("path", P.Str(prms, "path"));
                break;
            case "file.move":
                yield return ("from", P.Str(prms, "from"));
                yield return ("to", P.Str(prms, "to"));
                break;
            case "file.search":
                yield return ("root", P.Str(prms, "root"));
                break;
            case "shell.exec":
            case "job.start":
            {
                string? cwd = P.Str(prms, "cwd");
                // Không truyền cwd: shell chạy ở thư mục mặc định của Agent (ngoài scope) -> bắt buộc cwd trong scope.
                yield return ("cwd (bắt buộc truyền cwd trong scope khi phiên có giới hạn thư mục)", cwd ?? "");
                var argv = P.StrList(prms, "argv") ?? new List<string>();
                foreach (var token in argv)
                    foreach (var p in ExtractPathLike(token))
                        yield return ("trong argv", ResolveRelative(p, cwd));
                break;
            }
            case "app.launch":
            {
                string? app = P.Str(prms, "app");
                if (!string.IsNullOrWhiteSpace(app) &&
                    (app.Contains('\\') || app.Contains('/')) &&
                    !app.Contains("://", StringComparison.Ordinal))
                    yield return ("app", app);
                foreach (var token in P.StrList(prms, "args") ?? new List<string>())
                    foreach (var p in ExtractPathLike(token))
                        yield return ("trong args", p);
                break;
            }
        }
    }

    private static string Short(string s) => s.Length > 220 ? s.Substring(0, 220) + "…" : s;

    private static string ResolveRelative(string path, string? cwd)
    {
        // Đường dẫn tương đối trong argv tính theo cwd của lệnh (đã kiểm cwd trong scope riêng).
        if (string.IsNullOrWhiteSpace(cwd)) return path;
        string n = PathRules.Normalize(path);
        bool isAbsolute = (n.Length >= 3 && char.IsLetter(n[0]) && n[1] == ':') || n.StartsWith("\\\\");
        if (isAbsolute || path.Contains('%') || path.StartsWith("~")) return path;
        return cwd.TrimEnd('\\', '/') + "\\" + path;
    }

    private static readonly Regex DrivePathRegex = new(
        @"[A-Za-z]:[\\/][^\s""'<>|]*|\\\\[^\s""'<>|]+|%[A-Za-z0-9_()]+%[\\/][^\s""'<>|]*|~[\\/][^\s""'<>|]*",
        RegexOptions.Compiled);

    /// <summary>
    /// Trích các đoạn trông như đường dẫn trong một token argv/args:
    /// đường dẫn tuyệt đối (C:\..., \\server\..., %VAR%\..., ~\...) hoặc tương đối có dấu phân cách / "..".
    /// Token thường (git, pull, --flag, *.csv) không bị coi là đường dẫn.
    /// </summary>
    public static IEnumerable<string> ExtractPathLike(string token)
    {
        if (string.IsNullOrWhiteSpace(token)) yield break;
        string t = token.Trim().Trim('"', '\'');
        if (t.Contains("://", StringComparison.Ordinal)) yield break; // URL không phải đường dẫn file

        bool any = false;
        foreach (Match m in DrivePathRegex.Matches(t))
        {
            any = true;
            yield return m.Value.TrimEnd('.', ',', ';', ')');
        }
        if (any) yield break;

        // Dạng --opt=path / key:path: xét phần sau dấu = hoặc : đầu tiên.
        int eq = t.IndexOf('=');
        string candidate = eq >= 0 && eq + 1 < t.Length ? t.Substring(eq + 1) : t;
        if ((candidate.Contains('\\') || candidate.Contains('/')) &&
            !candidate.StartsWith("-", StringComparison.Ordinal))
        {
            yield return candidate;
        }
        else if (candidate == ".." || candidate.StartsWith("../", StringComparison.Ordinal) ||
                 candidate.StartsWith("..\\", StringComparison.Ordinal))
        {
            yield return candidate;
        }
    }

    /// <summary>
    /// Đường dẫn có nằm trong scope không: xét cả dạng gốc (mở rộng env) lẫn mọi ứng viên
    /// facts giải ra (GetFullPath, tên dài, đích symlink). Tất cả phải trong scope.
    /// Đường dẫn tương đối không giải được thành tuyệt đối -> coi như ngoài scope (fail-closed),
    /// trừ khi chính nó nằm dưới một scope tương đối tương ứng.
    /// </summary>
    public static bool PathInScope(string path, IReadOnlyList<string> scopeFolders, IPolicyFacts facts)
    {
        if (scopeFolders.Count == 0) return true;
        if (string.IsNullOrWhiteSpace(path)) return false;

        var candidates = new List<string>();
        string expanded = PathRules.ExpandEnv(path.Trim().Trim('"'), facts.GetEnv);
        candidates.Add(expanded);
        try
        {
            foreach (var c in facts.ResolvePathCandidates(path))
                if (!string.IsNullOrWhiteSpace(c)) candidates.Add(c);
        }
        catch
        {
            // Không giải được ứng viên: chỉ xét dạng gốc bên dưới (fail-closed với đường dẫn tương đối).
        }

        // Ứng viên tuyệt đối (đã giải symlink/GetFullPath) là căn cứ quyết định khi có;
        // dạng gốc tương đối chỉ dùng khi không có ứng viên tuyệt đối nào.
        var absolute = candidates.Where(IsAbsoluteNormalized).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var toCheck = absolute.Count > 0 ? absolute : candidates;

        var scopes = scopeFolders
            .Select(s => PathRules.Normalize(PathRules.ExpandEnv(s.Trim().Trim('"'), facts.GetEnv)).TrimEnd('\\'))
            .Where(s => s.Length > 0)
            .ToList();
        // Scope cũng xét dạng đã giải (symlink của chính thư mục scope).
        foreach (var folder in scopeFolders)
        {
            try
            {
                foreach (var c in facts.ResolvePathCandidates(folder))
                {
                    string n = PathRules.Normalize(c).TrimEnd('\\');
                    if (n.Length > 0 && !scopes.Contains(n)) scopes.Add(n);
                }
            }
            catch { /* giữ scope gốc */ }
        }

        foreach (var candidate in toCheck)
        {
            string n = PathRules.Normalize(candidate).TrimEnd('\\');
            if (n.Length == 0) return false;
            bool inside = scopes.Any(scope =>
                n == scope || n.StartsWith(scope + "\\", StringComparison.Ordinal));
            if (!inside) return false;
        }
        return true;
    }

    private static bool IsAbsoluteNormalized(string path)
    {
        string n = PathRules.Normalize(path);
        return (n.Length >= 3 && char.IsLetter(n[0]) && n[1] == ':') || n.StartsWith("\\\\");
    }
}
