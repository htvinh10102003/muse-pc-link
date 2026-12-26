using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace MusePcAgent.Core;

public enum Decision { Allow, Confirm, Deny }

public sealed record PolicyDecision(Decision Decision, string Code, string Reason, string? DescriptionVi = null)
{
    public static PolicyDecision Allow() => new(Decision.Allow, "allow", "");
    public static PolicyDecision Deny(string code, string reason) => new(Decision.Deny, code, reason);
    public static PolicyDecision Confirm(string code, string descriptionVi) => new(Decision.Confirm, code, descriptionVi, descriptionVi);
}

/// <summary>Quy tắc đường dẫn nhạy cảm (ngữ nghĩa đường dẫn Windows, chạy được trên Linux để test).</summary>
public static class PathRules
{
    private static readonly HashSet<string> SensitiveDirSegments = new(StringComparer.Ordinal)
    {
        ".ssh", ".aws", ".gnupg", "gnupg", ".azure", ".kube",
    };

    private static readonly HashSet<string> SensitiveFileNames = new(StringComparer.Ordinal)
    {
        ".git-credentials", ".netrc", "_netrc", ".pgpass", "agent-keys.json",
    };

    private static readonly HashSet<string> ChromiumSecretFiles = new(StringComparer.Ordinal)
    {
        "login data", "login data-journal", "login data for account", "login data for account-journal",
        "cookies", "cookies-journal", "web data", "web data-journal", "local state",
    };

    private static readonly HashSet<string> FirefoxSecretFiles = new(StringComparer.Ordinal)
    {
        "logins.json", "key4.db", "key3.db", "cookies.sqlite", "cookies.sqlite-wal", "signons.sqlite", "cert9.db",
    };

    // Tên dùng để so khớp với mẫu wildcard (vd ".ss?", "*.kdbx").
    private static readonly string[] WildcardProbeNames =
    {
        ".ssh", ".aws", ".gnupg", "gnupg", ".env", "login data", "cookies", "web data", "local state",
        "credentials", "protect", "vault", "logins.json", "key4.db", "x.kdbx", "x.kdb", ".git-credentials", "agent-keys.json",
    };

    /// <summary>Mở rộng %VAR% (cmd) và $env:VAR (PowerShell) bằng hàm tra cứu.</summary>
    public static string ExpandEnv(string s, Func<string, string?>? lookup)
    {
        if (lookup is null || string.IsNullOrEmpty(s)) return s;
        string r = Regex.Replace(s, "%([A-Za-z0-9_()]+)%", m => lookup(m.Groups[1].Value) ?? m.Value);
        r = Regex.Replace(r, @"\$env:([A-Za-z0-9_]+)", m => lookup(m.Groups[1].Value) ?? m.Value, RegexOptions.IgnoreCase);
        return r;
    }

    /// <summary>
    /// Chuẩn hóa đường dẫn kiểu Windows: '/'->'\', bỏ tiền tố \\?\ \\.\ \??\, gộp '.'/'..',
    /// cắt dấu chấm/khoảng trắng cuối mỗi đoạn (Windows bỏ qua chúng), cắt ADS ":stream", chữ thường.
    /// </summary>
    public static string Normalize(string path)
    {
        if (string.IsNullOrEmpty(path)) return "";
        string s = path.Trim().Trim('"', '\'').Replace('/', '\\');
        string lower = s.ToLowerInvariant();
        if (lower.StartsWith(@"\\?\unc\")) s = @"\\" + s.Substring(8);
        else if (lower.StartsWith(@"\\?\") || lower.StartsWith(@"\\.\") || lower.StartsWith(@"\??\")) s = s.Substring(4);
        s = s.ToLowerInvariant();

        string root = "";
        string rest = s;
        if (rest.Length >= 2 && char.IsLetter(rest[0]) && rest[1] == ':')
        {
            root = rest.Substring(0, 2) + "\\";
            rest = rest.Substring(2);
        }
        else if (rest.StartsWith(@"\\"))
        {
            root = @"\\";
            rest = rest.Substring(2);
        }
        else if (rest.StartsWith("\\"))
        {
            root = "\\";
            rest = rest.Substring(1);
        }

        var parts = new List<string>();
        foreach (var rawSeg in rest.Split('\\'))
        {
            if (rawSeg.Length == 0 || rawSeg == ".") continue;
            if (rawSeg == "..")
            {
                if (parts.Count > 0 && parts[^1] != "..") parts.RemoveAt(parts.Count - 1);
                else if (root.Length == 0) parts.Add("..");
                continue;
            }
            string seg = rawSeg;
            int colon = seg.IndexOf(':');
            if (colon >= 0) seg = seg.Substring(0, colon); // ADS: "a.kdbx:zone" -> "a.kdbx"
            seg = seg.TrimEnd('.', ' ');
            if (seg.Length == 0) continue;
            parts.Add(seg);
        }
        return root + string.Join("\\", parts);
    }

    public static string[] Segments(string normalized) =>
        normalized.Split('\\', StringSplitOptions.RemoveEmptyEntries);

    private static bool HasConsecutive(string[] segs, params string[] seq)
    {
        for (int i = 0; i + seq.Length <= segs.Length; i++)
        {
            bool ok = true;
            for (int j = 0; j < seq.Length; j++)
                if (segs[i + j] != seq[j]) { ok = false; break; }
            if (ok) return true;
        }
        return false;
    }

    private static bool IsEnvFileName(string name) => name == ".env" || name.StartsWith(".env.", StringComparison.Ordinal);

    /// <summary>Kiểm một đường dẫn (tuyệt đối hoặc tương đối) có thuộc vùng cấm không.</summary>
    public static bool IsSensitive(string path, string? agentDir, out string reason)
    {
        reason = "";
        if (string.IsNullOrWhiteSpace(path)) return false;
        string n = Normalize(path);
        if (n.Length == 0) return false;
        string[] segs = Segments(n);

        if (!string.IsNullOrEmpty(agentDir))
        {
            string a = Normalize(agentDir).TrimEnd('\\');
            if (a.Length > 0 && (n == a || n.StartsWith(a + "\\", StringComparison.Ordinal)))
            {
                reason = "Thư mục của chính Agent (exe/nhật ký/cấu hình/khóa) không được truy cập qua lệnh";
                return true;
            }
        }

        foreach (var seg in segs)
        {
            if (SensitiveDirSegments.Contains(seg)) { reason = "Thư mục khóa/bí mật (" + seg + ")"; return true; }
        }

        string last = segs.Length > 0 ? segs[^1] : "";
        if (last.EndsWith(".kdbx", StringComparison.Ordinal) || last.EndsWith(".kdb", StringComparison.Ordinal))
        { reason = "Kho mật khẩu KeePass"; return true; }
        if (IsEnvFileName(last)) { reason = "File .env (bí mật cấu hình)"; return true; }
        if (SensitiveFileNames.Contains(last)) { reason = "File chứa thông tin đăng nhập (" + last + ")"; return true; }

        if (Array.IndexOf(segs, "user data") >= 0 || Array.IndexOf(segs, "opera software") >= 0)
        {
            foreach (var seg in segs)
                if (ChromiumSecretFiles.Contains(seg)) { reason = "Dữ liệu mật khẩu/cookie trình duyệt"; return true; }
        }
        if (HasConsecutive(segs, "firefox", "profiles") && FirefoxSecretFiles.Contains(last))
        { reason = "Dữ liệu mật khẩu/cookie Firefox"; return true; }

        if (HasConsecutive(segs, "microsoft", "credentials") || HasConsecutive(segs, "microsoft", "protect") ||
            HasConsecutive(segs, "microsoft", "vault") || HasConsecutive(segs, "microsoft", "crypto"))
        { reason = "Credential Manager / DPAPI vault"; return true; }

        if (HasConsecutive(segs, "system32", "config")) { reason = "Registry hive hệ thống (SAM/SECURITY)"; return true; }
        if (HasConsecutive(segs, "programdata", "tailscale")) { reason = "Cấu hình/khóa Tailscale"; return true; }

        // Mẫu wildcard có thể khớp tên nhạy cảm (vd "C:\Users\me\.ss?", "*.kdbx").
        foreach (var seg in segs)
        {
            if (seg.IndexOfAny(new[] { '*', '?' }) < 0) continue;
            int literal = seg.Count(ch => ch != '*' && ch != '?');
            if (literal < 2) continue;
            var rx = new Regex("^" + Regex.Escape(seg).Replace(@"\*", ".*").Replace(@"\?", ".") + "$");
            foreach (var probe in WildcardProbeNames)
                if (rx.IsMatch(probe)) { reason = "Mẫu wildcard có thể khớp dữ liệu nhạy cảm (" + seg + ")"; return true; }
        }
        return false;
    }
}

/// <summary>Bộ phân loại shell.exec trên argv (core, test được trên Linux).</summary>
public static class ShellClassifier
{
    public sealed class Context
    {
        public string? AgentDirectory { get; init; }
        public Func<int, bool> IsAgentSpawnedPid { get; init; } = _ => false;
        public Func<string, string?>? EnvLookup { get; init; }
        public string? Cwd { get; init; }
    }

    private static readonly char[] PartSeparators = { ';', '|', '&', '<', '>', '=', ',', '"', '\'', '`', '(', ')', '{', '}' };

    public static string NormalizeCommandWord(string token)
    {
        string t = token.Trim().Trim('"', '\'', '`', '(', ')', '{', '}', ';', '&', '|', ',').Replace('/', '\\');
        int slash = t.LastIndexOf('\\');
        if (slash >= 0 && slash < t.Length - 1) t = t.Substring(slash + 1);
        t = t.ToLowerInvariant();
        foreach (var ext in new[] { ".exe", ".com" })
            if (t.EndsWith(ext, StringComparison.Ordinal) && t.Length > ext.Length) t = t.Substring(0, t.Length - ext.Length);
        return t;
    }

    /// <summary>Tách token: theo khoảng trắng và dấu nối lệnh shell.</summary>
    public static List<string> Tokenize(IEnumerable<string> argv)
    {
        var list = new List<string>();
        foreach (var a in argv)
        {
            if (a is null) continue;
            foreach (var t in Regex.Split(a, @"[\s;|&()<>,""'`{}]+"))
                if (t.Length > 0) list.Add(t);
        }
        return list;
    }

    private static bool IsPrefixOf(string candidate, string full) =>
        candidate.Length >= 1 && full.StartsWith(candidate, StringComparison.Ordinal);

    public static PolicyDecision Classify(IReadOnlyList<string> argv, Context ctx)
    {
        if (argv is null || argv.Count == 0 || string.IsNullOrWhiteSpace(argv[0]))
            return PolicyDecision.Deny("bad_params", "argv rỗng");

        string joined = string.Join(" ", argv);
        string display = joined.Length > 300 ? joined.Substring(0, 300) + "…" : joined;

        // ---- Đường dẫn nhạy cảm (mọi mức tách) ----
        var pathCandidates = new List<string>();
        foreach (var a in argv)
        {
            if (string.IsNullOrEmpty(a)) continue;
            pathCandidates.Add(a);
            pathCandidates.AddRange(a.Split(PartSeparators, StringSplitOptions.RemoveEmptyEntries));
        }
        var rawTokens = Tokenize(argv);
        pathCandidates.AddRange(rawTokens);
        if (!string.IsNullOrEmpty(ctx.Cwd)) pathCandidates.Add(ctx.Cwd!);
        foreach (var cand in pathCandidates)
        {
            string c = cand.Trim();
            if (c.Length == 0) continue;
            string expanded = PathRules.ExpandEnv(c, ctx.EnvLookup);
            if (PathRules.IsSensitive(c, ctx.AgentDirectory, out var why) || PathRules.IsSensitive(expanded, ctx.AgentDirectory, out why))
                return PolicyDecision.Deny("policy_denied", "Truy cập đường dẫn bị cấm: " + why);
        }

        var tokens = rawTokens.Select(t => t.ToLowerInvariant()).ToList();
        var words = rawTokens.Select(NormalizeCommandWord).ToList();
        bool HasWord(string w) => words.Contains(w);
        bool HasToken(string t) => tokens.Contains(t);
        string lowerJoined = joined.ToLowerInvariant().Replace('/', '\\');

        // ---- DENY ----
        foreach (var w in new[] { "rundll32", "regsvr32", "mshta", "bcdedit", "vaultcmd", "cmdkey", "regedit", "regedt32", "tailscaled" })
            if (HasWord(w)) return PolicyDecision.Deny("policy_denied", "Lệnh bị cấm: " + w);

        if (tokens.Any(t => t.Contains("musepcagent") || t.Contains("musepclink")) || lowerJoined.Contains("agent-keys.json"))
            return PolicyDecision.Deny("policy_denied", "Không được tác động vào chính Muse PC Link");

        if (lowerJoined.Contains("frombase64string") || lowerJoined.Contains("-encodedcommand"))
            return PolicyDecision.Deny("policy_denied", "Lệnh mã hóa/che giấu bị cấm");

        // PowerShell: chỉ cho phép chạy file script (-File). -EncodedCommand/-Command/lệnh nội tuyến -> cấm.
        for (int i = 0; i < words.Count; i++)
        {
            if (words[i] is not ("powershell" or "pwsh" or "powershell_ise")) continue;
            var psValueParams = new[] { "executionpolicy", "ex", "ep", "windowstyle", "w", "version", "v", "configurationname", "workingdirectory", "wd", "outputformat", "o", "of", "inputformat", "if", "psconsolefile", "settingsfile", "custompipename" };
            for (int j = i + 1; j < tokens.Count; j++)
            {
                string t = tokens[j];
                if (t.StartsWith("-") || (t.StartsWith("/") && t.Length > 1 && !t.Contains('\\')))
                {
                    string name = t.TrimStart('-', '/');
                    int colon = name.IndexOf(':');
                    if (colon >= 0) name = name.Substring(0, colon);
                    if (name.Length == 0) continue;
                    if (IsPrefixOf(name, "encodedcommand") || name == "ec" || IsPrefixOf(name, "encodedarguments") || name == "ea" || IsPrefixOf(name, "command"))
                        return PolicyDecision.Deny("policy_denied", "PowerShell -EncodedCommand/-Command bị cấm (chỉ cho chạy -File script)");
                    if (IsPrefixOf(name, "file")) goto nextWord; // phần sau là đường dẫn script + tham số script
                    if (psValueParams.Contains(name)) j++;
                    continue;
                }
                return PolicyDecision.Deny("policy_denied", "PowerShell với lệnh nội tuyến bị cấm (tương đương -Command)");
            }
        nextWord:;
        }

        for (int i = 0; i < words.Count; i++)
        {
            string w = words[i];
            var after = tokens.Skip(i + 1).ToList();
            if (Regex.IsMatch(w, @"^(python[0-9.]*|pythonw|py)$"))
            {
                for (int j = 0; j < after.Count; j++)
                {
                    string t = after[j];
                    if (t is "-w" or "-x" or "--check-hash-based-pycs") { j++; continue; }
                    if (!t.StartsWith("-")) break;
                    if (t.StartsWith("--")) continue;
                    if (Regex.IsMatch(t, "^-[a-z]*c")) return PolicyDecision.Deny("policy_denied", "python -c bị cấm");
                    if (Regex.IsMatch(t, "^-[a-z]*m$")) break;
                }
            }
            if (w is "node" or "nodejs" or "bun" or "deno")
            {
                if (after.Any(t => t is "-e" or "--eval" or "-p" or "--print" or "eval" || t.StartsWith("--eval=") || t.StartsWith("--print=")))
                    return PolicyDecision.Deny("policy_denied", w + " -e/--eval bị cấm");
            }
            if (w is "perl" or "ruby" && after.Any(t => Regex.IsMatch(t, "^-[a-z]*e")))
                return PolicyDecision.Deny("policy_denied", w + " -e bị cấm");
            if (w == "php" && after.Any(t => t == "-r"))
                return PolicyDecision.Deny("policy_denied", "php -r bị cấm");
            if (w is "bash" or "sh" or "zsh" or "dash" && after.Any(t => Regex.IsMatch(t, "^-[a-z]*c")))
                return PolicyDecision.Deny("policy_denied", w + " -c bị cấm");
        }

        if (HasWord("certutil") && tokens.Any(t => t.TrimStart('-', '/') is "decode" or "decodehex" or "urlcache"))
            return PolicyDecision.Deny("policy_denied", "certutil -decode/-urlcache bị cấm");
        if (HasWord("wmic") && HasToken("process") && HasToken("call") && HasToken("create"))
            return PolicyDecision.Deny("policy_denied", "wmic process call create bị cấm");
        if (HasWord("sc") && (HasToken("create") || HasToken("config")))
            return PolicyDecision.Deny("policy_denied", "sc create/config bị cấm");
        if (HasWord("new-service")) return PolicyDecision.Deny("policy_denied", "Tạo service bị cấm");
        if (HasWord("reg") && tokens.Any(t => t is "add" or "import" or "restore" or "load" or "copy"))
        {
            if (Regex.IsMatch(lowerJoined, @"\\run(once|services|servicesonce)?(\s|\\|""|$)") || lowerJoined.Contains("currentversion\\run") ||
                lowerJoined.Contains("image file execution options") || lowerJoined.Contains("\\winlogon") ||
                lowerJoined.Contains("policies\\system") || lowerJoined.Contains("windows defender") || HasToken("import") || HasToken("restore") || HasToken("load"))
                return PolicyDecision.Deny("policy_denied", "Sửa Run/RunOnce/khóa hệ thống trong registry bị cấm");
        }
        if (HasWord("schtasks") && tokens.Any(t => t.TrimStart('-', '/') == "create"))
            return PolicyDecision.Deny("policy_denied", "schtasks /create bị cấm");
        if (HasWord("register-scheduledtask") || HasWord("new-scheduledtask"))
            return PolicyDecision.Deny("policy_denied", "Tạo scheduled task bị cấm");
        if (HasWord("netsh") && ((HasToken("advfirewall") && HasToken("set") && tokens.Any(t => t == "off" || t.EndsWith("=off", StringComparison.Ordinal))) ||
                                 (HasToken("firewall") && HasToken("opmode") && tokens.Any(t => t is "disable" or "mode=disable" || t.EndsWith("=disable", StringComparison.Ordinal)))))
            return PolicyDecision.Deny("policy_denied", "Tắt firewall bị cấm");
        if ((HasWord("set-mppreference") || HasWord("add-mppreference")) && tokens.Any(t => t.StartsWith("-disable") || t.StartsWith("-exclusion")))
            return PolicyDecision.Deny("policy_denied", "Sửa Windows Defender bị cấm");
        if (tokens.Any(t => t is "windefend" or "wdnissvc" or "mpssvc" or "securityhealthservice" or "wscsvc" or "tailscale") &&
            tokens.Any(t => t is "stop" or "delete" or "config" or "disable" or "stop-service" or "set-service"))
            return PolicyDecision.Deny("policy_denied", "Dừng/sửa dịch vụ bảo mật hoặc Tailscale bị cấm");
        if (tokens.Any(t => t.Contains("enablelua") || t.Contains("consentpromptbehavioradmin") || t.Contains("promptonsecuredesktop")))
            return PolicyDecision.Deny("policy_denied", "Sửa UAC bị cấm");
        if (HasWord("vssadmin") && HasToken("delete")) return PolicyDecision.Deny("policy_denied", "vssadmin delete bị cấm");
        if (HasWord("wmic") && HasToken("shadowcopy") && HasToken("delete")) return PolicyDecision.Deny("policy_denied", "Xóa shadow copy bị cấm");
        if (HasWord("wbadmin") && HasToken("delete")) return PolicyDecision.Deny("policy_denied", "wbadmin delete bị cấm");
        if (HasWord("cipher") && tokens.Any(t => t.StartsWith("/w"))) return PolicyDecision.Deny("policy_denied", "cipher /w bị cấm");
        int tsIdx = words.IndexOf("tailscale");
        if (tsIdx >= 0)
        {
            var sub = tokens.Skip(tsIdx + 1).FirstOrDefault(t => !t.StartsWith("-"));
            var allowedSubs = new[] { "status", "ip", "version", "ping", "netcheck", "whois", "dns", "metrics", "exit-node" };
            if (sub is not null && !allowedSubs.Contains(sub))
                return PolicyDecision.Deny("policy_denied", "Sửa cấu hình Tailscale bị cấm (chỉ cho xem: status/ip/ping/netcheck...)");
            if (sub == "exit-node" && !tokens.Contains("list"))
                return PolicyDecision.Deny("policy_denied", "Sửa cấu hình Tailscale bị cấm");
        }

        // ---- CONFIRM ----
        string? confirmWord = null;
        foreach (var w in new[] { "del", "erase", "rd", "rmdir", "remove-item", "ri", "rm", "format", "format-volume", "clear-disk",
                                  "diskpart", "shutdown", "restart", "stop-computer", "restart-computer", "logoff", "takeown",
                                  "clear-recyclebin", "sdelete", "stop-process", "kill", "pkill" })
        {
            if (HasWord(w)) { confirmWord = w; break; }
        }
        if (confirmWord is null)
        {
            if (HasWord("msiexec") && tokens.Any(t => t.TrimStart('-', '/') is "x" or "uninstall")) confirmWord = "msiexec /x";
            else if ((HasWord("winget") || HasWord("choco")) && (HasToken("uninstall") || HasToken("remove"))) confirmWord = "uninstall";
            else if (HasWord("icacls") && tokens.Any(t => t.StartsWith("/grant"))) confirmWord = "icacls /grant";
            else if (HasWord("net") && (HasToken("user") || HasToken("localgroup"))) confirmWord = "net user";
            else if (HasWord("robocopy") && tokens.Any(t => t is "/mir" or "/purge")) confirmWord = "robocopy /mir";
            else if (HasWord("wmic") && HasToken("delete")) confirmWord = "wmic delete";
            else if (HasWord("taskkill"))
            {
                var pids = new List<int>();
                bool hasOtherSelector = false;
                for (int i = 0; i < tokens.Count; i++)
                {
                    string t = tokens[i].TrimStart('-', '/');
                    if (t == "pid" && i + 1 < tokens.Count && int.TryParse(tokens[i + 1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var p)) { pids.Add(p); i++; }
                    else if (t is "im" or "fi") hasOtherSelector = true;
                }
                if (hasOtherSelector || pids.Count == 0 || !pids.All(ctx.IsAgentSpawnedPid)) confirmWord = "taskkill";
            }
        }
        if (confirmWord is not null)
            return PolicyDecision.Confirm("confirm_required",
                "Muse muốn chạy lệnh có thể xóa dữ liệu, gỡ phần mềm hoặc thay đổi hệ thống (" + confirmWord + "): " + display);

        return PolicyDecision.Allow();
    }
}

/// <summary>Phân loại input.hotkey.</summary>
public static class HotkeyClassifier
{
    private static readonly Dictionary<string, string> Aliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["control"] = "ctrl", ["ctl"] = "ctrl", ["lctrl"] = "ctrl", ["rctrl"] = "ctrl",
        ["option"] = "alt", ["menu"] = "alt", ["lalt"] = "alt", ["ralt"] = "alt", ["altgr"] = "alt",
        ["lshift"] = "shift", ["rshift"] = "shift",
        ["windows"] = "win", ["meta"] = "win", ["super"] = "win", ["cmd"] = "win", ["command"] = "win", ["lwin"] = "win", ["rwin"] = "win", ["start"] = "win",
        ["escape"] = "esc", ["return"] = "enter", ["del"] = "delete", ["bksp"] = "backspace", ["back"] = "backspace",
        ["pgup"] = "pageup", ["pgdn"] = "pagedown", ["pagedn"] = "pagedown", ["page_up"] = "pageup", ["page_down"] = "pagedown",
        ["arrowup"] = "up", ["arrowdown"] = "down", ["arrowleft"] = "left", ["arrowright"] = "right",
        ["spacebar"] = "space",
    };

    public static readonly string[] Modifiers = { "ctrl", "alt", "shift", "win" };

    public static List<string> Normalize(IEnumerable<string> keys)
    {
        var list = new List<string>();
        foreach (var k in keys)
        {
            if (string.IsNullOrWhiteSpace(k)) continue;
            foreach (var part in k.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string p = part.ToLowerInvariant();
                if (Aliases.TryGetValue(p, out var a)) p = a;
                if (!list.Contains(p)) list.Add(p);
            }
        }
        return list;
    }

    private static readonly HashSet<string> AllowedSingles = new(StringComparer.Ordinal)
    {
        "enter", "esc", "tab", "up", "down", "left", "right", "home", "end", "pageup", "pagedown", "f5", "delete", "backspace", "space",
    };

    private static readonly HashSet<string> AllowedCtrlLetters = new(StringComparer.Ordinal)
    {
        "c", "v", "x", "z", "y", "a", "s", "f", "t", "w", "l", "n", "o", "p",
    };

    public static PolicyDecision Classify(IEnumerable<string> rawKeys)
    {
        var keys = Normalize(rawKeys);
        if (keys.Count == 0) return PolicyDecision.Deny("bad_params", "Thiếu phím");
        bool ctrl = keys.Contains("ctrl"), alt = keys.Contains("alt"), shift = keys.Contains("shift"), win = keys.Contains("win");
        var main = keys.Where(k => !Modifiers.Contains(k)).ToList();

        if (win) return PolicyDecision.Deny("policy_denied", "Phím Windows bị cấm");
        if (ctrl && alt) return PolicyDecision.Deny("policy_denied", "Tổ hợp Ctrl+Alt+* bị cấm");
        if (ctrl && shift && main.Contains("esc")) return PolicyDecision.Deny("policy_denied", "Ctrl+Shift+Esc bị cấm");
        if (alt && main.Contains("tab")) return PolicyDecision.Deny("policy_denied", "Alt+Tab bị cấm");
        if (main.Count != 1) return PolicyDecision.Deny("policy_denied", "Chỉ cho phép đúng 1 phím chính kèm phím bổ trợ");
        string m = main[0];

        if (alt && !ctrl && !shift && m == "f4")
            return PolicyDecision.Confirm("confirm_required", "Muse muốn bấm Alt+F4 (đóng cửa sổ đang mở, có thể mất dữ liệu chưa lưu).");

        if (!ctrl && !alt && !shift && AllowedSingles.Contains(m)) return PolicyDecision.Allow();
        if (ctrl && !alt && !shift && AllowedCtrlLetters.Contains(m)) return PolicyDecision.Allow();
        if (shift && !ctrl && !alt && (m is "tab" or "up" or "down" or "left" or "right" or "home" or "end")) return PolicyDecision.Allow();
        return PolicyDecision.Deny("policy_denied", "Tổ hợp phím không nằm trong danh sách cho phép: " + string.Join("+", keys));
    }
}

/// <summary>Nhận diện tên phần tử mang nghĩa tiền/xóa -> nâng lên nhóm XÁC NHẬN.</summary>
public static class ElementNameClassifier
{
    // So trên chuỗi chữ thường giữ dấu (NFC).
    private static readonly string[] Accented =
    {
        "thanh toán", "chuyển tiền", "chuyển khoản", "đặt hàng", "đặt mua", "mua", "mua ngay", "xóa", "xoá", "gỡ", "gỡ bỏ", "gỡ cài đặt",
        "gửi tiền", "xác nhận thanh toán", "nạp tiền", "rút tiền", "giao dịch", "đặt lệnh", "bán", "trả tiền", "định dạng",
        "thùng rác", "hủy đăng ký", "xác nhận chuyển",
    };

    // So trên chuỗi đã bỏ dấu.
    private static readonly string[] Ascii =
    {
        "thanh toan", "chuyen tien", "chuyen khoan", "dat hang", "dat mua", "xoa", "gui tien", "nap tien", "rut tien", "giao dich",
        "dat lenh", "tra tien", "pay", "pay now", "payment", "checkout", "check out", "buy", "buy now", "purchase", "place order",
        "order now", "submit order", "transfer", "send money", "delete", "remove", "uninstall", "format", "erase", "empty recycle bin",
        "withdraw", "deposit", "confirm payment", "sell", "trade", "subscribe", "wipe",
    };

    public static string StripDiacritics(string s)
    {
        var d = s.Normalize(NormalizationForm.FormD);
        var sb = new StringBuilder(d.Length);
        foreach (var ch in d)
        {
            if (CharUnicodeInfo.GetUnicodeCategory(ch) == UnicodeCategory.NonSpacingMark) continue;
            sb.Append(ch switch { 'đ' => 'd', 'Đ' => 'D', _ => ch });
        }
        return sb.ToString().Normalize(NormalizationForm.FormC);
    }

    private static bool ContainsWord(string text, string kw) =>
        Regex.IsMatch(text, @"(?<![\p{L}\p{N}])" + Regex.Escape(kw) + @"(?![\p{L}\p{N}])");

    public static bool IsMoneyOrDelete(string? name, out string matched)
    {
        matched = "";
        if (string.IsNullOrWhiteSpace(name)) return false;
        string lower = name.Normalize(NormalizationForm.FormC).ToLowerInvariant();
        foreach (var kw in Accented)
            if (ContainsWord(lower, kw)) { matched = kw; return true; }
        string ascii = StripDiacritics(lower);
        foreach (var kw in Ascii)
            if (ContainsWord(ascii, kw)) { matched = kw; return true; }
        return false;
    }
}

/// <summary>Phân loại app.launch.</summary>
public static class AppLaunchClassifier
{
    private static readonly HashSet<string> DeniedApps = new(StringComparer.Ordinal)
    {
        "cmd", "powershell", "pwsh", "powershell_ise", "wt", "windowsterminal", "regedit", "regedt32", "mmc", "mshta",
        "rundll32", "regsvr32", "wscript", "cscript", "bash", "wsl", "msiexec", "certutil", "bitsadmin", "schtasks", "tailscale", "tailscaled",
        "musepcagent", "musepclink",
    };

    private static readonly string[] DeniedExtensions =
    {
        ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msc", ".reg", ".scr", ".cpl",
        ".lnk", ".pif", ".msi", ".msp",
    };

    private static readonly string[] DeniedSchemes = { "ms-msdt:", "search-ms:", "ms-officecmd:", "vbscript:", "javascript:" };

    public static PolicyDecision Classify(string app, IReadOnlyList<string> args, string? agentDir, Func<string, string?>? env)
    {
        if (string.IsNullOrWhiteSpace(app)) return PolicyDecision.Deny("bad_params", "Thiếu app");
        string a = app.Trim().Trim('"');
        string lower = a.ToLowerInvariant();
        foreach (var s in DeniedSchemes)
            if (lower.StartsWith(s, StringComparison.Ordinal)) return PolicyDecision.Deny("policy_denied", "Giao thức URL bị cấm: " + s);

        bool isUrl = Regex.IsMatch(lower, "^[a-z][a-z0-9+.-]+:(//)?[^\\\\]") && !Regex.IsMatch(lower, "^[a-z]:\\\\");
        if (!isUrl)
        {
            string word = ShellClassifier.NormalizeCommandWord(a);
            if (DeniedApps.Contains(word))
                return PolicyDecision.Deny("policy_denied", "Không mở trình thông dịch/shell bằng app.launch (" + word + "); dùng shell.exec");
            foreach (var ext in DeniedExtensions)
                if (lower.EndsWith(ext, StringComparison.Ordinal))
                    return PolicyDecision.Deny("policy_denied", "Không mở file script/lối tắt bằng app.launch (" + ext + ")");
            string expanded = PathRules.ExpandEnv(a, env);
            if (PathRules.IsSensitive(a, agentDir, out var why) || PathRules.IsSensitive(expanded, agentDir, out why))
                return PolicyDecision.Deny("policy_denied", "Đường dẫn bị cấm: " + why);
        }
        else if (lower.StartsWith("file:", StringComparison.Ordinal))
        {
            string p = Uri.TryCreate(a, UriKind.Absolute, out var u) ? u.LocalPath : a.Substring(5);
            if (PathRules.IsSensitive(p, agentDir, out var why)) return PolicyDecision.Deny("policy_denied", "Đường dẫn bị cấm: " + why);
            foreach (var ext in DeniedExtensions)
                if (p.ToLowerInvariant().EndsWith(ext, StringComparison.Ordinal))
                    return PolicyDecision.Deny("policy_denied", "Không mở file script/lối tắt bằng app.launch (" + ext + ")");
        }

        foreach (var arg in args ?? Array.Empty<string>())
        {
            if (arg is null) continue;
            string al = arg.ToLowerInvariant();
            if (al.Contains("-enc") || al.Contains("encodedcommand") || al.Contains("frombase64") || al.Contains("base64") ||
                Regex.IsMatch(arg.Trim(), "^[A-Za-z0-9+/]{40,}={0,2}$"))
                return PolicyDecision.Deny("policy_denied", "Tham số chứa chuỗi mã hóa bị cấm");
            foreach (var part in arg.Split(new[] { ' ', '=', ',', ';', '"' }, StringSplitOptions.RemoveEmptyEntries).Append(arg))
            {
                string expanded = PathRules.ExpandEnv(part, env);
                if (PathRules.IsSensitive(part, agentDir, out var why) || PathRules.IsSensitive(expanded, agentDir, out why))
                    return PolicyDecision.Deny("policy_denied", "Tham số chứa đường dẫn bị cấm: " + why);
            }
        }
        return PolicyDecision.Allow();
    }
}

/// <summary>Kiểm văn bản gõ/điền có chứa đường dẫn nhạy cảm (chặn gõ đường dẫn .ssh vào hộp thoại mở file...).</summary>
public static class TextRules
{
    public static bool ContainsSensitivePath(string? text, string? agentDir, Func<string, string?>? env, out string reason)
    {
        reason = "";
        if (string.IsNullOrEmpty(text)) return false;
        if (text.Length > 20000) text = text.Substring(0, 20000);
        var candidates = new List<string> { text };
        candidates.AddRange(text.Split(new[] { '\n', '\r', '"', '\'', '\t', ';', '|', '<', '>' }, StringSplitOptions.RemoveEmptyEntries));
        candidates.AddRange(Regex.Split(text, @"\s+").Where(t => t.Length > 0));
        foreach (var c in candidates)
        {
            if (c.IndexOfAny(new[] { '\\', '/', '.' }) < 0) continue;
            string e = PathRules.ExpandEnv(c, env);
            if (PathRules.IsSensitive(c, agentDir, out reason) || PathRules.IsSensitive(e, agentDir, out reason)) return true;
        }
        return false;
    }
}
