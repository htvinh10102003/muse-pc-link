using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>Thông tin phần tử UI theo snapshot (ui.tree / ui.find / screen.capture) dùng cho phân quyền.</summary>
public sealed record ElementFacts(
    string Name,
    bool IsPassword,
    string ControlType,
    string? WindowTitle,
    string? ProcessName,
    long Hwnd = 0);

/// <summary>Dữ kiện môi trường mà bộ phân quyền cần (Agent Windows cài đặt thật; test dùng bản giả).</summary>
public interface IPolicyFacts
{
    /// <summary>Thư mục chứa exe Agent (+ logs, config, agent-keys.json).</summary>
    string AgentDirectory { get; }
    /// <summary>Tên máy Windows đích — chèn vào mọi mô tả CONFIRM để người dùng biết đang duyệt máy nào.</summary>
    string MachineName => Environment.MachineName;
    /// <summary>Các dạng đường dẫn cần kiểm: đã mở rộng biến môi trường, GetFullPath, tên dài, đích symlink/junction.</summary>
    IReadOnlyList<string> ResolvePathCandidates(string path);
    bool FileExists(string path);
    bool DirectoryExists(string path);
    bool IsAgentSpawnedPid(int pid);
    ElementFacts? GetElement(string elementId);
    bool FocusedElementIsPassword();
    string? ForegroundProcessName();
    string? GetEnv(string name);

    // Các dữ kiện cửa sổ mở rộng cho ui.find / ui.click_element / ui.act / screen.capture SoM / input.sequence (mặc định an toàn cho giả lập):
    ElementFacts? GetElementByMark(int mark, string? captureId = null) => null;
    /// <summary>Steps của macro đã lưu theo tên (để phân quyền từng bước khi macro.run); null nếu không có macro.</summary>
    JsonArray? GetMacroSteps(string name) => null;
    long ForegroundWindowHwnd() => 0;
    string? WindowProcessName(long hwnd) => null;
    bool IsAgentWindow(long hwnd) => false;
    bool IsElevatedWindow(long hwnd) => false;
    bool IsForbiddenShellWindow(long hwnd) => false;
    long WindowAtPoint(int x, int y) => 0;
}

/// <summary>Danh mục method và nhóm.</summary>
public static class Methods
{
    public static readonly HashSet<string> All = new(StringComparer.Ordinal)
    {
        "system.status", "window.list", "ui.tree", "ui.find", "ui.ocr", "screen.capture",
        "window.focus", "ui.invoke", "ui.set_value", "ui.click_element", "ui.act",
        "input.click", "input.type", "input.paste", "input.hotkey", "input.scroll", "input.sequence",
        "app.launch", "clipboard.write", "clipboard.read",
        "file.list", "file.read", "file.search", "doc.read", "file.write", "file.patch", "file.delete", "file.move", "file.mkdir",
        "macro.save", "macro.list", "macro.run", "macro.delete", "macro.export", "macro.import",
        "shell.exec", "job.start", "job.status", "job.cancel", "system.shutdown",
    };

    /// <summary>Lệnh chỉ đọc: timeout -> not_executed (không có tác dụng phụ).</summary>
    public static readonly HashSet<string> ReadOnly = new(StringComparer.Ordinal)
    {
        "system.status", "window.list", "ui.tree", "ui.find", "ui.ocr", "screen.capture", "file.list", "file.read", "file.search", "doc.read", "clipboard.read", "macro.list", "macro.export", "job.status",
    };

    /// <summary>Lệnh thao tác giao diện: bị tạm dừng khi người dùng đang dùng chuột/phím.</summary>
    public static readonly HashSet<string> UiControl = new(StringComparer.Ordinal)
    {
        "window.focus", "ui.invoke", "ui.set_value", "ui.click_element", "ui.act",
        "input.click", "input.type", "input.paste", "input.hotkey", "input.scroll", "input.sequence", "macro.run",
    };

    public static readonly HashSet<string> TerminalProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "windowsterminal", "cmd", "powershell", "pwsh", "powershell_ise", "conhost", "openconsole", "wt", "wsl", "bash", "mintty",
    };

    /// <summary>Ngân sách thời gian (watchdog) theo method.</summary>
    public static TimeSpan Budget(string method, JsonObject prms)
    {
        switch (method)
        {
            case "ui.tree":
            case "ui.find":
                return TimeSpan.FromSeconds(3);
            case "ui.ocr":
                return TimeSpan.FromSeconds(6);
            case "screen.capture":
                return P.Bool(prms, "include_elements") == true
                    ? TimeSpan.FromSeconds(8)
                    : TimeSpan.FromSeconds(5);
            case "input.click":
            case "ui.click_element":
            case "ui.act":
            case "input.paste":
            case "input.hotkey":
            case "input.scroll":
            case "window.focus":
            case "ui.invoke":
            case "ui.set_value":
                return TimeSpan.FromSeconds(5);
            case "input.type":
            {
                int len = prms["text"] is JsonValue v && v.TryGetValue<string>(out var s) ? s.Length : 0;
                return TimeSpan.FromSeconds(10) + TimeSpan.FromMilliseconds(len * 8L);
            }
            case "input.sequence":
                return TimeSpan.FromSeconds(45);
            case "macro.run":
                // Tối đa 50 bước nhưng SequenceRunner vẫn chặn tổng thời gian chạy 40 giây.
                return TimeSpan.FromSeconds(50);
            case "shell.exec":
            {
                long t = 30000;
                if (prms["timeout_ms"] is JsonValue tv && tv.TryGetValue<long>(out var ms)) t = Math.Clamp(ms, 1, 120000);
                return TimeSpan.FromMilliseconds(t + 5000);
            }
            case "job.start":
            case "job.status":
            case "job.cancel":
                // job.start trả job_id ngay (job chạy nền tối đa 30 phút, không giữ vòng gọi).
                return TimeSpan.FromSeconds(15);
            case "doc.read":
                return TimeSpan.FromSeconds(60);
            case "file.read":
            case "file.search":
            case "file.write":
            case "file.patch":
            case "file.list":
            case "file.delete":
            case "file.move":
            case "file.mkdir":
                return TimeSpan.FromSeconds(30);
            case "clipboard.read":
            case "clipboard.write":
                return TimeSpan.FromSeconds(5);
            default:
                return TimeSpan.FromSeconds(10);
        }
    }
}

/// <summary>Đọc params an toàn.</summary>
public static class P
{
    public static string? Str(JsonObject o, string key)
    {
        var n = o[key];
        if (n is JsonValue v && v.TryGetValue<string>(out var s)) return s;
        if (n is JsonValue v2 && v2.TryGetValue<System.Text.Json.JsonElement>(out var el) && el.ValueKind == System.Text.Json.JsonValueKind.String) return el.GetString();
        return null;
    }

    public static long? Long(JsonObject o, string key)
    {
        var n = o[key];
        if (n is not JsonValue v) return null;
        if (v.TryGetValue<long>(out var l)) return l;
        if (v.TryGetValue<int>(out var i)) return i;
        if (v.TryGetValue<double>(out var d) && Math.Abs(d - Math.Round(d)) < 1e-9 && Math.Abs(d) < 9e15) return (long)Math.Round(d);
        if (v.TryGetValue<System.Text.Json.JsonElement>(out var el) && el.ValueKind == System.Text.Json.JsonValueKind.Number)
        {
            if (el.TryGetInt64(out var l2)) return l2;
            if (el.TryGetDouble(out var d2)) return (long)Math.Round(d2);
        }
        return null;
    }

    public static double? Double(JsonObject o, string key)
    {
        var n = o[key];
        if (n is not JsonValue v) return null;
        if (v.TryGetValue<double>(out var d)) return d;
        if (v.TryGetValue<long>(out var l)) return l;
        if (v.TryGetValue<int>(out var i)) return i;
        if (v.TryGetValue<System.Text.Json.JsonElement>(out var el) && el.ValueKind == System.Text.Json.JsonValueKind.Number && el.TryGetDouble(out var d2)) return d2;
        return null;
    }

    public static bool? Bool(JsonObject o, string key)
    {
        var n = o[key];
        if (n is not JsonValue v) return null;
        if (v.TryGetValue<bool>(out var b)) return b;
        if (v.TryGetValue<System.Text.Json.JsonElement>(out var el))
        {
            if (el.ValueKind == System.Text.Json.JsonValueKind.True) return true;
            if (el.ValueKind == System.Text.Json.JsonValueKind.False) return false;
        }
        return null;
    }

    public static List<string>? StrList(JsonObject o, string key)
    {
        var n = o[key];
        if (n is JsonArray arr)
        {
            var list = new List<string>();
            foreach (var item in arr)
            {
                if (item is JsonValue iv && iv.TryGetValue<string>(out var s)) list.Add(s);
                else if (item is JsonValue iv2 && iv2.TryGetValue<System.Text.Json.JsonElement>(out var el) && el.ValueKind == System.Text.Json.JsonValueKind.String) list.Add(el.GetString()!);
                else return null;
            }
            return list;
        }
        if (n is JsonValue sv && sv.TryGetValue<string>(out var single)) return new List<string> { single };
        return null;
    }
}

/// <summary>
/// Bộ phân quyền: ALLOW / CONFIRM / DENY. Agent cưỡng chế cứng tại máy Windows, không phụ thuộc lời hứa của Muse.
/// </summary>
public sealed class PolicyEngine
{
    private readonly IPolicyFacts _facts;

    public PolicyEngine(IPolicyFacts facts) { _facts = facts; }

    private bool PathIsSensitive(string? path, out string reason)
    {
        reason = "";
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (PathRules.IsSensitive(path, _facts.AgentDirectory, out reason)) return true;
        string expanded = PathRules.ExpandEnv(path, _facts.GetEnv);
        if (PathRules.IsSensitive(expanded, _facts.AgentDirectory, out reason)) return true;
        IReadOnlyList<string> cands;
        try { cands = _facts.ResolvePathCandidates(path); }
        catch { cands = Array.Empty<string>(); }
        foreach (var c in cands)
            if (PathRules.IsSensitive(c, _facts.AgentDirectory, out reason)) return true;
        return false;
    }

    private PolicyDecision? CheckWindowTarget(long hwnd, bool checkElevation = true)
    {
        if (hwnd == 0) return null;
        if (_facts.IsAgentWindow(hwnd))
            return PolicyDecision.Deny("policy_denied", "Không được thao tác vào cửa sổ của chính Muse PC Link");
        if (_facts.IsForbiddenShellWindow(hwnd))
            return PolicyDecision.Deny("policy_denied", "Cấm thao tác vào thanh Taskbar, nút Start hoặc khay hệ thống");
        if (checkElevation && _facts.IsElevatedWindow(hwnd))
            return PolicyDecision.Deny("target_elevated", "Cửa sổ đích đang chạy quyền quản trị (elevated)");
        return null;
    }

    private static string Short(string? s, int max = 200) =>
        s is null ? "" : (s.Length > max ? s.Substring(0, max) + "…" : s);

    /// <summary>
    /// Phân quyền + gắn tên máy đích vào MỌI mô tả CONFIRM ("[Máy: DESKTOP-...] ...")
    /// để người dùng duyệt đúng máy khi có nhiều máy (nha/cty). Bước con của sequence/macro
    /// đã gắn sẵn thì không gắn trùng.
    /// </summary>
    public PolicyDecision Evaluate(string method, JsonObject prms) =>
        Evaluate(method, prms, null);

    /// <summary>
    /// Như Evaluate, cộng cưỡng chế giới hạn phiên (scope thư mục + chỉ đọc, v1.3.0):
    /// vi phạm giới hạn -> DENY trước mọi phân quyền khác (kể cả CONFIRM).
    /// </summary>
    public PolicyDecision Evaluate(string method, JsonObject prms, SessionRestrictions? restrictions)
    {
        if (SessionRestrictionPolicy.Check(method, prms, restrictions, _facts) is PolicyDecision restricted)
            return restricted;
        var decision = EvaluateCore(method, prms);
        if (decision.Decision != Decision.Confirm) return decision;
        string machine = "";
        try { machine = _facts.MachineName?.Trim() ?? ""; } catch { machine = ""; }
        if (machine.Length == 0) machine = Environment.MachineName;
        string prefix = "[Máy: " + machine + "] ";
        string description = decision.DescriptionVi ?? decision.Reason;
        if (description.Contains(prefix.Trim(), StringComparison.Ordinal)) return decision;
        string withMachine = prefix + description;
        return decision with { Reason = withMachine, DescriptionVi = withMachine };
    }

    private PolicyDecision EvaluateCore(string method, JsonObject prms)
    {
        switch (method)
        {
            case "system.status":
            case "window.list":
            case "clipboard.write":
                return PolicyDecision.Allow();

            case "ui.tree":
            {
                if (prms["hwnd"] is not null)
                {
                    if (P.Long(prms, "hwnd") is not long treeHwnd)
                        return PolicyDecision.Deny("bad_params", "hwnd phải là số nguyên");
                    if (treeHwnd != 0 && _facts.IsAgentWindow(treeHwnd))
                        return PolicyDecision.Deny("policy_denied", "Không được đọc cây giao diện của chính Muse PC Link");
                }
                if (prms["detail"] is not null)
                {
                    string? d = P.Str(prms, "detail")?.Trim().ToLowerInvariant();
                    if (d is not ("semantic" or "default" or "full"))
                        return PolicyDecision.Deny("bad_params", "detail phải là 'semantic' hoặc 'full'");
                }
                if (prms["format"] is not null)
                {
                    string? f = P.Str(prms, "format")?.Trim().ToLowerInvariant();
                    if (f is not ("json" or "compact"))
                        return PolicyDecision.Deny("bad_params", "format phải là 'json' hoặc 'compact'");
                }
                return PolicyDecision.Allow();
            }

            case "ui.ocr":
            {
                if (prms["hwnd"] is not null && P.Long(prms, "hwnd") is null)
                    return PolicyDecision.Deny("bad_params", "hwnd phải là số nguyên");
                if (prms["format"] is not null && P.Str(prms, "format")?.Trim().ToLowerInvariant() is not ("json" or "compact"))
                    return PolicyDecision.Deny("bad_params", "format phải là 'json' hoặc 'compact'");

                long targetHwnd = P.Long(prms, "hwnd") ?? _facts.ForegroundWindowHwnd();
                if (CheckWindowTarget(targetHwnd) is PolicyDecision wd)
                    return wd;
                return PolicyDecision.Allow();
            }

            case "screen.capture":
            {
                if (prms["max_width"] is not null && (P.Long(prms, "max_width") is not long mw || mw <= 0))
                    return PolicyDecision.Deny("bad_params", "max_width phải là số nguyên dương (320..1920)");
                if (prms["include_elements"] is not null && P.Bool(prms, "include_elements") is null)
                    return PolicyDecision.Deny("bad_params", "include_elements phải là kiểu boolean");
                if (prms["force"] is not null && P.Bool(prms, "force") is null)
                    return PolicyDecision.Deny("bad_params", "force phải là kiểu boolean");
                if (prms["monitor_index"] is not null &&
                    (P.Long(prms, "monitor_index") is not long monIdx || monIdx < 0))
                    return PolicyDecision.Deny("bad_params",
                        "monitor_index phải là số nguyên >= 0 (xem system.status.monitors)");
                if (CaptureGeometry.TryParseCropRect(prms, out var cropErr) is null && cropErr.Length > 0)
                    return PolicyDecision.Deny("bad_params", cropErr);
                if (prms["hwnd"] is not null && (prms["monitor_index"] is not null || prms["crop_rect"] is not null))
                    return PolicyDecision.Deny("bad_params",
                        "Không dùng hwnd chung với monitor_index/crop_rect: chụp cửa sổ (hwnd) hoặc chụp màn hình/vùng cắt (monitor_index/crop_rect).");
                if (prms["hwnd"] is not null)
                {
                    if (P.Long(prms, "hwnd") is not long capHwnd)
                        return PolicyDecision.Deny("bad_params", "hwnd phải là số nguyên");
                    if (capHwnd != 0 && _facts.IsAgentWindow(capHwnd))
                        return PolicyDecision.Deny("policy_denied", "Không được chụp trực tiếp cửa sổ của chính Muse PC Link");
                }
                return PolicyDecision.Allow();
            }

            case "ui.find":
            {
                var query = P.Str(prms, "query");
                if (string.IsNullOrWhiteSpace(query))
                    return PolicyDecision.Deny("bad_params", "Thiếu tham số query");
                if (prms["max_results"] is not null && (P.Long(prms, "max_results") is not long mr || mr <= 0))
                    return PolicyDecision.Deny("bad_params", "max_results phải là số nguyên dương");
                if (prms["hwnd"] is not null && P.Long(prms, "hwnd") is null)
                    return PolicyDecision.Deny("bad_params", "hwnd phải là số nguyên");

                long targetHwnd = P.Long(prms, "hwnd") ?? _facts.ForegroundWindowHwnd();
                if (CheckWindowTarget(targetHwnd) is PolicyDecision wd)
                    return wd;
                return PolicyDecision.Allow();
            }

            case "window.focus":
            {
                if (P.Long(prms, "hwnd") is long h && h != 0)
                {
                    if (CheckWindowTarget(h, checkElevation: true) is PolicyDecision wd)
                        return wd;
                }
                return PolicyDecision.Allow();
            }

            case "input.click":
            {
                if (prms["mark"] is not null)
                {
                    if (P.Long(prms, "mark") is not long mk || mk < 1)
                        return PolicyDecision.Deny("bad_params", "mark phải là số nguyên dương (>= 1)");
                    var markEl = _facts.GetElementByMark((int)mk, P.Str(prms, "capture_id"));
                    if (markEl is not null)
                    {
                        if (CheckWindowTarget(markEl.Hwnd) is PolicyDecision mwd)
                            return mwd;
                        if (markEl.IsPassword)
                            return PolicyDecision.Deny("policy_denied", "Không được click vào ô mật khẩu");
                        if (ElementNameClassifier.IsMoneyOrDelete(markEl.Name, out var kw))
                        {
                            string where = string.IsNullOrEmpty(markEl.WindowTitle) ? "" : " trong cửa sổ \"" + Short(markEl.WindowTitle, 80) + "\"";
                            return PolicyDecision.Confirm("confirm_required",
                                $"Muse muốn bấm phần tử [mark #{mk}] \"{Short(markEl.Name, 100)}\"{where} — có thể liên quan tiền/xóa dữ liệu (từ khóa: {kw}).");
                        }
                    }
                    return PolicyDecision.Allow();
                }

                if (P.Long(prms, "hwnd") is long h && h != 0)
                {
                    if (CheckWindowTarget(h) is PolicyDecision wd)
                        return wd;
                }
                else if (prms["capture_id"] is null && P.Double(prms, "x") is double cx && P.Double(prms, "y") is double cy)
                {
                    long hit = _facts.WindowAtPoint((int)Math.Round(cx), (int)Math.Round(cy));
                    if (CheckWindowTarget(hit) is PolicyDecision wd)
                        return wd;
                }
                return PolicyDecision.Allow();
            }

            case "input.scroll":
            {
                if (P.Double(prms, "x") is double sx && P.Double(prms, "y") is double sy)
                {
                    long hit = _facts.WindowAtPoint((int)Math.Round(sx), (int)Math.Round(sy));
                    if (CheckWindowTarget(hit) is PolicyDecision wd)
                        return wd;
                }
                else
                {
                    if (CheckWindowTarget(_facts.ForegroundWindowHwnd()) is PolicyDecision wd)
                        return wd;
                }
                return PolicyDecision.Allow();
            }

            case "clipboard.read":
                return PolicyDecision.Confirm("confirm_required",
                    "Muse muốn đọc nội dung clipboard (có thể chứa mật khẩu hoặc thông tin bạn vừa sao chép).");

            case "ui.invoke":
            case "ui.set_value":
            case "ui.click_element":
            {
                var rawId = P.Str(prms, "element_id");
                var id = UiRefUtil.NormalizeId(rawId);
                if (string.IsNullOrEmpty(id))
                    return method == "ui.click_element" ? PolicyDecision.Deny("bad_params", "Thiếu tham số element_id") : PolicyDecision.Allow();
                if (method == "ui.click_element" && prms["button"] is not null &&
                    P.Str(prms, "button")?.ToLowerInvariant() is not ("left" or "right" or "middle"))
                {
                    return PolicyDecision.Deny("bad_params", "button phải là left, right hoặc middle");
                }

                var el = _facts.GetElement(id);
                if (el is null) return PolicyDecision.Allow(); // executor báo element_not_found

                if (CheckWindowTarget(el.Hwnd) is PolicyDecision wd)
                    return wd;

                if (method == "ui.set_value")
                {
                    if (el.IsPassword) return PolicyDecision.Deny("policy_denied", "Không được điền vào ô mật khẩu");
                    if (TextRules.ContainsSensitivePath(P.Str(prms, "value"), _facts.AgentDirectory, _facts.GetEnv, out var why))
                        return PolicyDecision.Deny("policy_denied", "Giá trị chứa đường dẫn bị cấm: " + why);
                }
                else if (method == "ui.click_element" && el.IsPassword)
                {
                    return PolicyDecision.Deny("policy_denied", "Không được click vào ô mật khẩu");
                }

                if (ElementNameClassifier.IsMoneyOrDelete(el.Name, out var kw))
                {
                    string where = string.IsNullOrEmpty(el.WindowTitle) ? "" : " trong cửa sổ \"" + Short(el.WindowTitle, 80) + "\"";
                    string action = method == "ui.set_value" ? "điền vào" : "bấm";
                    return PolicyDecision.Confirm("confirm_required",
                        $"Muse muốn {action} phần tử \"{Short(el.Name, 100)}\"{where} — có thể liên quan tiền/xóa dữ liệu (từ khóa: {kw}).");
                }
                return PolicyDecision.Allow();
            }

            case "ui.act":
            {
                string normId = UiRefUtil.NormalizeId(P.Str(prms, "element_id"));
                long? markParam = null;
                if (prms["mark"] is not null)
                {
                    if (P.Long(prms, "mark") is not long mk || mk < 1)
                        return PolicyDecision.Deny("bad_params", "mark phải là số nguyên dương (>= 1)");
                    markParam = mk;
                }
                if (string.IsNullOrEmpty(normId) && markParam is null)
                    return PolicyDecision.Deny("bad_params", "Phải truyền element_id hoặc mark (>= 1)");

                string op = (P.Str(prms, "op") ?? "click").Trim().ToLowerInvariant();
                if (op is not ("click" or "invoke" or "set_value"))
                    return PolicyDecision.Deny("bad_params", "op phải là click, invoke hoặc set_value");

                if (op == "set_value" && P.Str(prms, "value") is null)
                    return PolicyDecision.Deny("bad_params", "op='set_value' bắt buộc truyền tham số value");

                if (prms["button"] is not null &&
                    P.Str(prms, "button")?.ToLowerInvariant() is not ("left" or "right" or "middle"))
                {
                    return PolicyDecision.Deny("bad_params", "button phải là left, right hoặc middle");
                }

                if (op == "set_value" &&
                    TextRules.ContainsSensitivePath(P.Str(prms, "value"), _facts.AgentDirectory, _facts.GetEnv, out var valWhy))
                {
                    return PolicyDecision.Deny("policy_denied", "Giá trị chứa đường dẫn bị cấm: " + valWhy);
                }

                ElementFacts? el = !string.IsNullOrEmpty(normId)
                    ? _facts.GetElement(normId)
                    : _facts.GetElementByMark((int)markParam!.Value, P.Str(prms, "capture_id"));

                if (el is null)
                    return PolicyDecision.Allow(); // executor sẽ kiểm tra và báo stale_ref

                if (CheckWindowTarget(el.Hwnd) is PolicyDecision wd)
                    return wd;

                if (el.IsPassword)
                    return PolicyDecision.Deny("policy_denied", "Không được thao tác vào ô mật khẩu");

                if (ElementNameClassifier.IsMoneyOrDelete(el.Name, out var kw))
                {
                    string where = string.IsNullOrEmpty(el.WindowTitle) ? "" : " trong cửa sổ \"" + Short(el.WindowTitle, 80) + "\"";
                    string actionVi = op == "set_value" ? "điền vào" : "bấm";
                    return PolicyDecision.Confirm("confirm_required",
                        $"Muse muốn {actionVi} phần tử \"{Short(el.Name, 100)}\"{where} — có thể liên quan tiền/xóa dữ liệu (từ khóa: {kw}).");
                }
                return PolicyDecision.Allow();
            }

            case "input.type":
            case "input.paste":
            {
                if (method == "input.paste" && P.Str(prms, "text") is null)
                    return PolicyDecision.Deny("bad_params", "Thiếu tham số text");
                if (CheckWindowTarget(_facts.ForegroundWindowHwnd()) is PolicyDecision wd)
                    return wd;
                return EvaluateInputTypeRules(prms, _facts.FocusedElementIsPassword(), _facts.ForegroundProcessName());
            }

            case "input.hotkey":
            {
                var keys = P.StrList(prms, "keys");
                if (keys is null || keys.Count == 0) return PolicyDecision.Deny("bad_params", "Thiếu keys");
                var hkDecision = HotkeyClassifier.Classify(keys);
                if (hkDecision.Decision == Decision.Deny) return hkDecision;
                if (CheckWindowTarget(_facts.ForegroundWindowHwnd()) is PolicyDecision wd)
                    return wd;
                return hkDecision;
            }

            case "input.sequence":
                return EvaluateSequence(prms);

            case "macro.save":
            {
                if (MacroStore.ValidateName(P.Str(prms, "name"), out var nameErr) is null)
                    return PolicyDecision.Deny("bad_params", nameErr);
                string? description = P.Str(prms, "description");
                if (prms["description"] is not null && description is null)
                    return PolicyDecision.Deny("bad_params", "description phải là chuỗi.");
                if (description is not null && description.Length > MacroStore.MaxDescriptionLength)
                    return PolicyDecision.Deny("bad_params", $"description tối đa {MacroStore.MaxDescriptionLength} ký tự.");
                // Chỉ kiểm cú pháp/giới hạn khi lưu; policy từng bước kiểm lúc macro.run
                // (bước CONFIRM được phép lưu, sẽ hỏi xác nhận khi chạy).
                if (!MacroStore.ValidateSteps(prms["steps"], out _, out var stepsErr))
                    return PolicyDecision.Deny("bad_params", stepsErr);
                return PolicyDecision.Allow();
            }

            case "macro.list":
                return PolicyDecision.Allow();

            case "macro.export":
            {
                if (prms["names"] is not null)
                {
                    var names = P.StrList(prms, "names");
                    if (names is null)
                        return PolicyDecision.Deny("bad_params", "names phải là mảng chuỗi tên macro (rỗng = xuất tất cả).");
                    foreach (var n in names)
                        if (MacroStore.ValidateName(n, out var exportNameErr) is null)
                            return PolicyDecision.Deny("bad_params", exportNameErr);
                }
                return PolicyDecision.Allow();
            }

            case "macro.import":
            {
                string? mode = MacroTransfer.NormalizeMode(P.Str(prms, "mode"), out var modeErr);
                if (mode is null)
                    return PolicyDecision.Deny("bad_params", modeErr);
                if (prms["preview"] is not null && P.Bool(prms, "preview") is null)
                    return PolicyDecision.Deny("bad_params", "preview phải là kiểu boolean.");
                var items = MacroTransfer.TryParseImport(prms, out var importErr);
                if (items is null)
                    return PolicyDecision.Deny("bad_params", importErr);
                bool previewOnly = P.Bool(prms, "preview") == true;
                if (!previewOnly && mode == MacroTransfer.ModeOverwrite)
                {
                    // Ghi đè macro đã có bắt buộc xác nhận (popup duyệt/confirm_token như mọi CONFIRM).
                    var conflicts = items
                        .Where(i => _facts.GetMacroSteps(i.Name) is not null)
                        .Select(i => i.Name).ToList();
                    if (conflicts.Count > 0)
                        return PolicyDecision.Confirm("confirm_required",
                            "Muse muốn NHẬP macro và GHI ĐÈ " + conflicts.Count + " macro đã có: " +
                            string.Join(", ", conflicts.Select(c => "\"" + c + "\"")) +
                            ". Macro cũ sẽ bị thay bằng bản nhập.");
                }
                return PolicyDecision.Allow();
            }

            case "macro.delete":
            {
                if (MacroStore.ValidateName(P.Str(prms, "name"), out var nameErr) is null)
                    return PolicyDecision.Deny("bad_params", nameErr);
                return PolicyDecision.Allow();
            }

            case "macro.run":
            {
                string? name = MacroStore.ValidateName(P.Str(prms, "name"), out var nameErr);
                if (name is null)
                    return PolicyDecision.Deny("bad_params", nameErr);
                JsonArray? steps = null;
                try { steps = _facts.GetMacroSteps(name); }
                catch { steps = null; }
                if (steps is null)
                    return PolicyDecision.Allow(); // executor báo not_found rõ ràng
                var decision = EvaluateSequence(
                    new JsonObject { ["steps"] = steps.DeepClone() }, MacroStore.MaxSteps);
                if (decision.Decision == Decision.Confirm)
                    return PolicyDecision.Confirm("confirm_required",
                        $"Macro \"{name}\" chứa bước cần xác nhận. " + (decision.DescriptionVi ?? decision.Reason));
                if (decision.Decision == Decision.Deny)
                    return PolicyDecision.Deny(decision.Code, $"Macro \"{name}\": " + decision.Reason);
                return decision;
            }

            case "app.launch":
            {
                var app = P.Str(prms, "app") ?? "";
                var args = P.StrList(prms, "args") ?? new List<string>();
                var d = AppLaunchClassifier.Classify(app, args, _facts.AgentDirectory, _facts.GetEnv);
                if (d.Decision != Decision.Allow) return d;
                if (app.Contains('\\') || app.Contains('/'))
                    if (PathIsSensitive(app, out var why)) return PolicyDecision.Deny("policy_denied", "Đường dẫn bị cấm: " + why);
                return d;
            }

            case "file.list":
            case "file.read":
            case "file.mkdir":
            {
                var path = P.Str(prms, "path");
                if (PathIsSensitive(path, out var why)) return PolicyDecision.Deny("policy_denied", "Đường dẫn bị cấm: " + why);
                return PolicyDecision.Allow();
            }

            case "doc.read":
            {
                // Cùng chính sách file.read: đường dẫn nhạy cảm DENY; che nội dung ở executor.
                var path = P.Str(prms, "path");
                if (string.IsNullOrWhiteSpace(path)) return PolicyDecision.Deny("bad_params", "Thiếu tham số path");
                if (PathIsSensitive(path, out var why)) return PolicyDecision.Deny("policy_denied", "Đường dẫn bị cấm: " + why);
                if (prms["max_pages"] is not null && (P.Long(prms, "max_pages") is not long mp || mp <= 0))
                    return PolicyDecision.Deny("bad_params", "max_pages phải là số nguyên dương (mặc định 20, trần 100)");
                if (prms["max_chars"] is not null && (P.Long(prms, "max_chars") is not long mc || mc <= 0))
                    return PolicyDecision.Deny("bad_params", "max_chars phải là số nguyên dương (trần 200000)");
                return PolicyDecision.Allow();
            }

            case "file.search":
            {
                var opt = FileSearcher.TryParseParams(prms, DateTimeOffset.UtcNow, out var searchErr);
                if (opt is null) return PolicyDecision.Deny("bad_params", searchErr);
                if (PathIsSensitive(opt.Root, out var whyRoot))
                    return PolicyDecision.Deny("policy_denied", "Thư mục gốc bị cấm: " + whyRoot);
                return PolicyDecision.Allow();
            }

            case "file.write":
            {
                var path = P.Str(prms, "path");
                if (PathIsSensitive(path, out var why)) return PolicyDecision.Deny("policy_denied", "Đường dẫn bị cấm: " + why);
                if (!string.IsNullOrEmpty(path) && _facts.FileExists(path))
                    return PolicyDecision.Confirm("confirm_required", "Muse muốn GHI ĐÈ file đã có: " + Short(path, 260));
                return PolicyDecision.Allow();
            }

            case "file.patch":
            {
                // Nhất quán với file.write: đường dẫn nhạy cảm bị cấm; sửa file đã tồn tại
                // (patch luôn sửa file đã có) phải qua CONFIRM như ghi đè, kèm lưu .bak.
                var path = P.Str(prms, "path");
                if (PathIsSensitive(path, out var why)) return PolicyDecision.Deny("policy_denied", "Đường dẫn bị cấm: " + why);
                string? oldText = P.Str(prms, "old_text");
                string? newText = P.Str(prms, "new_text");
                if (string.IsNullOrEmpty(oldText) || newText is null)
                    return PolicyDecision.Deny("bad_params", "Thiếu old_text hoặc new_text.");
                if (oldText.Length > FilePatcher.MaxTextChars || newText.Length > FilePatcher.MaxTextChars)
                    return PolicyDecision.Deny("bad_params", $"old_text/new_text tối đa {FilePatcher.MaxTextChars / 1024} nghìn ký tự mỗi đoạn.");
                if (!string.IsNullOrEmpty(path) && _facts.FileExists(path))
                    return PolicyDecision.Confirm("confirm_required",
                        "Muse muốn SỬA file đã có (thay 1 đoạn văn bản, tự lưu bản gốc thành .bak): " + Short(path, 260));
                return PolicyDecision.Allow(); // file chưa có: executor báo not_found
            }

            case "file.delete":
            {
                var path = P.Str(prms, "path");
                if (PathIsSensitive(path, out var why)) return PolicyDecision.Deny("policy_denied", "Đường dẫn bị cấm: " + why);
                bool isDir = !string.IsNullOrEmpty(path) && _facts.DirectoryExists(path);
                return PolicyDecision.Confirm("confirm_required",
                    (isDir ? "Muse muốn XÓA THƯ MỤC (kèm toàn bộ nội dung, chuyển vào Thùng rác): " : "Muse muốn XÓA file (chuyển vào Thùng rác): ") + Short(path, 260));
            }

            case "file.move":
            {
                var from = P.Str(prms, "from");
                var to = P.Str(prms, "to");
                if (PathIsSensitive(from, out var why) || PathIsSensitive(to, out why))
                    return PolicyDecision.Deny("policy_denied", "Đường dẫn bị cấm: " + why);
                if (!string.IsNullOrEmpty(to) && (_facts.FileExists(to) || _facts.DirectoryExists(to)))
                    return PolicyDecision.Confirm("confirm_required", $"Muse muốn di chuyển \"{Short(from, 200)}\" và GHI ĐÈ đích đã tồn tại \"{Short(to, 200)}\".");
                return PolicyDecision.Allow();
            }

            case "shell.exec":
            case "job.start":
            {
                // job.start nhận command như shell.exec và chịu đúng policy CONFIRM/DENY của shell
                // (popup duyệt/confirm_token như mọi lệnh CONFIRM). timeout_ms của job là thời gian
                // chạy tối đa của job nền (trần 30 phút), không phải ngân sách vòng gọi.
                var argv = P.StrList(prms, "argv");
                if (argv is null || argv.Count == 0) return PolicyDecision.Deny("bad_params", "Thiếu argv");
                if (method == "job.start" && prms["timeout_ms"] is not null &&
                    (P.Long(prms, "timeout_ms") is not long jt || jt <= 0))
                    return PolicyDecision.Deny("bad_params", "timeout_ms phải là số nguyên dương (trần 1800000 = 30 phút)");
                var cwd = P.Str(prms, "cwd");
                if (PathIsSensitive(cwd, out var whyCwd)) return PolicyDecision.Deny("policy_denied", "Thư mục làm việc bị cấm: " + whyCwd);
                var shellDecision = ShellClassifier.Classify(argv, new ShellClassifier.Context
                {
                    AgentDirectory = _facts.AgentDirectory,
                    IsAgentSpawnedPid = _facts.IsAgentSpawnedPid,
                    EnvLookup = _facts.GetEnv,
                    Cwd = cwd,
                });
                if (method == "job.start" && shellDecision.Decision == Decision.Confirm)
                {
                    string desc = "Chạy nền thành job (tối đa 30 phút, hủy bằng job.cancel): " +
                        (shellDecision.DescriptionVi ?? shellDecision.Reason);
                    return shellDecision with { Reason = desc, DescriptionVi = desc };
                }
                return shellDecision;
            }

            case "job.status":
            case "job.cancel":
            {
                if (string.IsNullOrWhiteSpace(P.Str(prms, "job_id")))
                    return PolicyDecision.Deny("bad_params", "Thiếu tham số job_id");
                if (method == "job.status" && prms["offset"] is not null &&
                    (P.Long(prms, "offset") is not long off || off < 0))
                    return PolicyDecision.Deny("bad_params", "offset phải là số nguyên >= 0");
                return PolicyDecision.Allow();
            }

            case "system.shutdown":
            {
                var action = P.Str(prms, "action") ?? "shutdown";
                if (action is not ("shutdown" or "restart")) return PolicyDecision.Deny("bad_params", "action phải là shutdown hoặc restart");
                return PolicyDecision.Confirm("confirm_required", action == "restart" ? "Muse muốn KHỞI ĐỘNG LẠI máy tính." : "Muse muốn TẮT máy tính.");
            }

            default:
                return PolicyDecision.Deny("unknown_method", "Lệnh không được hỗ trợ: " + method);
        }
    }

    private PolicyDecision EvaluateInputTypeRules(JsonObject prms, bool isPasswordFocused, string? fgProcessName)
    {
        var text = P.Str(prms, "text") ?? "";
        if (isPasswordFocused)
            return PolicyDecision.Deny("policy_denied", "Không được gõ vào ô mật khẩu");
        if (TextRules.ContainsSensitivePath(text, _facts.AgentDirectory, _facts.GetEnv, out var why))
            return PolicyDecision.Deny("policy_denied", "Văn bản chứa đường dẫn bị cấm: " + why);
        if (text.IndexOfAny(new[] { '\n', '\r' }) >= 0)
        {
            if (fgProcessName is not null && Methods.TerminalProcesses.Contains(fgProcessName))
            {
                var preview = Short(text.Replace("\r", "").Replace("\n", " ⏎ "), 200);
                return PolicyDecision.Confirm("confirm_required",
                    $"Muse muốn gõ văn bản có xuống dòng (sẽ chạy lệnh) vào cửa sổ dòng lệnh {fgProcessName}: {preview}");
            }
        }
        return PolicyDecision.Allow();
    }

    /// <summary>
    /// Phân quyền tĩnh từng bước của input.sequence trước khi chạy:
    ///  - Mọi bước DENY tĩnh (quá 20 bước, wait > 5000ms, phím cấm, gõ đường dẫn nhạy cảm, focus/click vào Agent/elevated/taskbar...) -> DENY ngay.
    ///  - Theo dõi bước focus/click phía trước để dự đoán cửa sổ foreground cho bước type/hotkey/scroll kế tiếp
    ///    (tránh chặn nhầm khi bước 0 đổi cửa sổ focus khỏi cửa sổ cũ, đồng thời phát hiện sẵn nếu focus sang terminal rồi gõ newline).
    ///  - Khi thực thi thật, SequenceRunner còn kiểm tra lại PolicyEngine.Evaluate trực tiếp trước TỪNG bước.
    /// </summary>
    /// <summary>
    /// Params dùng để gắn fingerprint confirm_token. Riêng macro.run phải kèm băm nội dung steps hiện tại,
    /// để token đã xác nhận không dùng lại được nếu macro bị sửa/ghi đè/xóa sau khi phát token.
    /// </summary>
    public JsonObject GetConfirmFingerprintParams(string method, JsonObject prms)
    {
        var copy = (JsonObject)prms.DeepClone();
        copy.Remove("confirm_token");
        if (method == "macro.run")
        {
            string? name = MacroStore.ValidateName(P.Str(prms, "name"), out _);
            JsonArray? steps = null;
            if (name is not null)
            {
                try { steps = _facts.GetMacroSteps(name); }
                catch { steps = null; }
            }
            copy["_macro_steps_hash"] = steps is null ? "missing" : MacroStore.StepsHash(steps);
        }
        return copy;
    }

    private PolicyDecision EvaluateSequence(JsonObject prms, int maxSteps = SequenceRunner.MaxSteps)
    {
        if (!SequenceRunner.TryParseSteps(prms, out var steps, out var parseErr, maxSteps))
            return PolicyDecision.Deny("bad_params", parseErr);

        long simulatedFgHwnd = _facts.ForegroundWindowHwnd();
        string? simulatedFgProcess = _facts.ForegroundProcessName();
        bool elementFocusMayHaveChanged = false;
        bool windowZOrderMayHaveChanged = false;
        var confirmReasons = new List<string>();

        foreach (var step in steps)
        {
            PolicyDecision stepDecision;
            switch (step.Action)
            {
                case "wait":
                case "wait_ui_idle":
                case "expect":
                    stepDecision = PolicyDecision.Allow();
                    break;

                case "focus":
                {
                    stepDecision = Evaluate("window.focus", step.StepParams);
                    if (stepDecision.Decision == Decision.Deny)
                        return PolicyDecision.Deny(stepDecision.Code, $"Bước {step.Index + 1} (focus): {stepDecision.Reason}");

                    long newHwnd = P.Long(step.StepParams, "hwnd") ?? 0;
                    simulatedFgHwnd = newHwnd;
                    simulatedFgProcess = _facts.WindowProcessName(newHwnd);
                    elementFocusMayHaveChanged = true;
                    windowZOrderMayHaveChanged = true;
                    break;
                }

                case "click":
                {
                    if (step.StepParams["mark"] is not null)
                    {
                        stepDecision = Evaluate("input.click", step.StepParams);
                    }
                    else if (P.Long(step.StepParams, "hwnd") is long h && h != 0)
                    {
                        stepDecision = CheckWindowTarget(h) ?? PolicyDecision.Allow();
                        simulatedFgHwnd = h;
                        simulatedFgProcess = _facts.WindowProcessName(h) ?? simulatedFgProcess;
                    }
                    else if (!windowZOrderMayHaveChanged)
                    {
                        stepDecision = Evaluate("input.click", step.StepParams);
                        if (step.StepParams["capture_id"] is null &&
                            P.Double(step.StepParams, "x") is double cx &&
                            P.Double(step.StepParams, "y") is double cy)
                        {
                            long hit = _facts.WindowAtPoint((int)Math.Round(cx), (int)Math.Round(cy));
                            if (hit != 0)
                            {
                                simulatedFgHwnd = hit;
                                simulatedFgProcess = _facts.WindowProcessName(hit) ?? simulatedFgProcess;
                            }
                        }
                    }
                    else
                    {
                        stepDecision = PolicyDecision.Allow();
                    }
                    elementFocusMayHaveChanged = true;
                    break;
                }

                case "act":
                {
                    stepDecision = Evaluate("ui.act", step.StepParams);
                    elementFocusMayHaveChanged = true;
                    break;
                }

                case "type":
                case "paste":
                {
                    if (CheckWindowTarget(simulatedFgHwnd) is PolicyDecision wd)
                    {
                        stepDecision = wd;
                    }
                    else
                    {
                        bool pwdFocused = !elementFocusMayHaveChanged && _facts.FocusedElementIsPassword();
                        stepDecision = EvaluateInputTypeRules(step.StepParams, pwdFocused, simulatedFgProcess);
                    }
                    break;
                }

                case "hotkey":
                {
                    var keys = P.StrList(step.StepParams, "keys")!;
                    var hk = HotkeyClassifier.Classify(keys);
                    if (hk.Decision == Decision.Deny)
                        stepDecision = hk;
                    else if (CheckWindowTarget(simulatedFgHwnd) is PolicyDecision wd)
                        stepDecision = wd;
                    else
                        stepDecision = hk;
                    break;
                }

                case "scroll":
                {
                    if (P.Double(step.StepParams, "x") is double sx && P.Double(step.StepParams, "y") is double sy)
                    {
                        stepDecision = !windowZOrderMayHaveChanged
                            ? (CheckWindowTarget(_facts.WindowAtPoint((int)Math.Round(sx), (int)Math.Round(sy))) ?? PolicyDecision.Allow())
                            : PolicyDecision.Allow();
                    }
                    else
                    {
                        stepDecision = CheckWindowTarget(simulatedFgHwnd) ?? PolicyDecision.Allow();
                    }
                    break;
                }

                default:
                    stepDecision = PolicyDecision.Deny("bad_params", $"Action không hợp lệ: {step.Action}");
                    break;
            }

            if (stepDecision.Decision == Decision.Deny)
                return PolicyDecision.Deny(stepDecision.Code, $"Bước {step.Index + 1} ({step.Action}): {stepDecision.Reason}");

            if (stepDecision.Decision == Decision.Confirm)
                confirmReasons.Add($"Bước {step.Index + 1} ({step.Action}): {stepDecision.DescriptionVi ?? stepDecision.Reason}");
        }

        if (confirmReasons.Count > 0)
            return PolicyDecision.Confirm("confirm_required", string.Join(" | ", confirmReasons));

        return PolicyDecision.Allow();
    }
}
