using System.Text.Json.Nodes;
using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Cài đặt thật của IPolicyFacts trên Windows cho PolicyEngine:
///  - Mở rộng biến môi trường, chuẩn hóa GetFullPath, giải tên ngắn 8.3 (GetLongPathNameW)
///    và giải đích symlink/junction trên cả file lẫn chuỗi thư mục cha.
///  - Tra cứu phần tử UI từ snapshot 5 phút, kiểm tra focus ô mật khẩu và tên tiến trình foreground.
/// </summary>
internal sealed class WindowsPolicyFacts : IPolicyFacts
{
    private readonly UiAutomationService _ui;
    private readonly ProcessTracker _processes;
    private readonly MacroStore _macros;

    public WindowsPolicyFacts(string agentDirectory, UiAutomationService ui, ProcessTracker processes, MacroStore macros)
    {
        AgentDirectory = Path.GetFullPath(agentDirectory);
        _ui = ui;
        _processes = processes;
        _macros = macros;
    }

    public JsonArray? GetMacroSteps(string name)
    {
        try { return _macros.Get(name)?.Steps; }
        catch { return null; }
    }

    public string AgentDirectory { get; }

    public string MachineName => Environment.MachineName;

    public string? GetEnv(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        try { return Environment.GetEnvironmentVariable(name); }
        catch { return null; }
    }

    public IReadOnlyList<string> ResolvePathCandidates(string path)
    {
        var results = new List<string>();
        if (string.IsNullOrWhiteSpace(path)) return results;

        void AddUnique(string? p)
        {
            if (!string.IsNullOrWhiteSpace(p) && !results.Contains(p, StringComparer.OrdinalIgnoreCase))
                results.Add(p);
        }

        string trimmed = path.Trim().Trim('"');
        AddUnique(trimmed);

        string expandedCore = PathRules.ExpandEnv(trimmed, GetEnv);
        AddUnique(expandedCore);

        string expandedOs;
        try { expandedOs = Environment.ExpandEnvironmentVariables(expandedCore); }
        catch { expandedOs = expandedCore; }
        AddUnique(expandedOs);

        string full;
        try { full = Path.GetFullPath(expandedOs); }
        catch { return results; }
        AddUnique(full);

        // Giải tên ngắn DOS 8.3 (vd PROGRA~1, .SS~1)
        string longPath = Win32Native.TryGetLongPath(full);
        AddUnique(longPath);

        // Giải đích symlink / directory junction trên đường dẫn hoặc tổ tiên gần nhất tồn tại
        TryAddReparseTargets(longPath, AddUnique);
        if (!string.Equals(full, longPath, StringComparison.OrdinalIgnoreCase))
            TryAddReparseTargets(full, AddUnique);

        return results;
    }

    private static void TryAddReparseTargets(string fullPath, Action<string?> add)
    {
        try
        {
            if (File.Exists(fullPath))
            {
                var fi = new FileInfo(fullPath);
                var target = fi.ResolveLinkTarget(returnFinalTarget: true);
                if (target is not null)
                {
                    add(target.FullName);
                    add(Win32Native.TryGetLongPath(target.FullName));
                }
            }
            else if (Directory.Exists(fullPath))
            {
                var di = new DirectoryInfo(fullPath);
                var target = di.ResolveLinkTarget(returnFinalTarget: true);
                if (target is not null)
                {
                    add(target.FullName);
                    add(Win32Native.TryGetLongPath(target.FullName));
                }
            }

            // Đi ngược chuỗi thư mục cha để bắt trường hợp junction ở thư mục cha (vd C:\Work\link\.ssh\id_rsa chưa tạo hoặc file bên trong junction)
            var tailSegments = new Stack<string>();
            string? current = fullPath;
            int guard = 0;
            while (!string.IsNullOrEmpty(current) && guard++ < 48)
            {
                if (Directory.Exists(current))
                {
                    var di = new DirectoryInfo(current);
                    var target = di.ResolveLinkTarget(returnFinalTarget: true);
                    if (target is not null)
                    {
                        string rebuilt = target.FullName;
                        foreach (var seg in tailSegments)
                            rebuilt = Path.Combine(rebuilt, seg);
                        add(rebuilt);
                        add(Win32Native.TryGetLongPath(rebuilt));
                    }
                }
                string? parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                    break;
                string leaf = Path.GetFileName(current);
                if (!string.IsNullOrEmpty(leaf))
                    tailSegments.Push(leaf);
                current = parent;
            }
        }
        catch
        {
            // Bỏ qua lỗi I/O khi dò reparse point
        }
    }

    /// <summary>Kiểm tra lại đường dẫn lần cuối ngay trước khi I/O thực sự để chặn TOCTOU / symlink mới tạo.</summary>
    public void AssertSafePath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
            throw new CommandException("bad_params", "Thiếu đường dẫn.");

        foreach (var cand in ResolvePathCandidates(rawPath))
        {
            if (PathRules.IsSensitive(cand, AgentDirectory, out var why))
                throw new CommandException("policy_denied", "Đường dẫn bị cấm: " + why);
        }
    }

    public string ResolveSafeFullPath(string? rawPath, string paramName = "path")
    {
        if (string.IsNullOrWhiteSpace(rawPath))
            throw new CommandException("bad_params", $"Thiếu tham số {paramName}.");

        string expanded = Environment.ExpandEnvironmentVariables(PathRules.ExpandEnv(rawPath.Trim().Trim('"'), GetEnv));
        string full;
        try { full = Path.GetFullPath(expanded); }
        catch (Exception ex) { throw new CommandException("bad_params", $"Đường dẫn không hợp lệ ({paramName}): {ex.Message}"); }

        AssertSafePath(rawPath);
        AssertSafePath(full);
        return full;
    }

    public bool FileExists(string path)
    {
        try
        {
            string expanded = Environment.ExpandEnvironmentVariables(PathRules.ExpandEnv(path.Trim().Trim('"'), GetEnv));
            return File.Exists(Path.GetFullPath(expanded));
        }
        catch
        {
            return false;
        }
    }

    public bool DirectoryExists(string path)
    {
        try
        {
            string expanded = Environment.ExpandEnvironmentVariables(PathRules.ExpandEnv(path.Trim().Trim('"'), GetEnv));
            return Directory.Exists(Path.GetFullPath(expanded));
        }
        catch
        {
            return false;
        }
    }

    public bool IsAgentSpawnedPid(int pid) => _processes.IsSpawnedByAgent(pid);

    public ElementFacts? GetElement(string elementId)
    {
        var item = _ui.Snapshots.TryGet(UiRefUtil.NormalizeId(elementId));
        if (item is null) return null;
        return ToFacts(item);
    }

    public ElementFacts? GetElementByMark(int mark, string? captureId = null)
    {
        var item = _ui.Snapshots.TryGetByMark(mark, captureId);
        return item is null ? null : ToFacts(item);
    }

    private static ElementFacts ToFacts(UiSnapshotItem item) => new(
        item.Name,
        item.IsPassword,
        item.ControlType,
        item.WindowTitle,
        item.ProcessName,
        item.Hwnd.ToInt64());

    public bool FocusedElementIsPassword() => _ui.IsFocusedElementPassword();

    public string? ForegroundProcessName()
    {
        IntPtr fg = Win32Native.GetForegroundWindow();
        if (fg == IntPtr.Zero) return null;
        int pid = Win32Native.GetWindowPid(fg);
        string name = Win32Native.GetProcessNameSafe(pid);
        return string.IsNullOrEmpty(name) ? null : name;
    }

    public long ForegroundWindowHwnd() => Win32Native.GetForegroundWindow().ToInt64();

    public string? WindowProcessName(long hwnd)
    {
        if (hwnd == 0) return null;
        IntPtr h = new(hwnd);
        if (!Win32Native.IsWindow(h)) return null;
        IntPtr root = Win32Native.GetAncestor(h, Win32Native.GA_ROOT);
        int pid = Win32Native.GetWindowPid(root != IntPtr.Zero ? root : h);
        string name = Win32Native.GetProcessNameSafe(pid);
        return string.IsNullOrEmpty(name) ? null : name;
    }

    public bool IsAgentWindow(long hwnd)
    {
        if (hwnd == 0) return false;
        IntPtr h = new(hwnd);
        if (!Win32Native.IsWindow(h)) return false;
        if (Win32Native.GetWindowPid(h) == Environment.ProcessId) return true;
        IntPtr root = Win32Native.GetAncestor(h, Win32Native.GA_ROOT);
        return root != IntPtr.Zero && Win32Native.GetWindowPid(root) == Environment.ProcessId;
    }

    public bool IsForbiddenShellWindow(long hwnd)
    {
        if (hwnd == 0) return false;
        IntPtr h = new(hwnd);
        if (!Win32Native.IsWindow(h)) return false;
        return Win32Native.IsTaskbarOrShellTrayWindow(h);
    }

    public bool IsElevatedWindow(long hwnd)
    {
        if (hwnd == 0) return false;
        IntPtr h = new(hwnd);
        if (!Win32Native.IsWindow(h)) return false;
        IntPtr root = Win32Native.GetAncestor(h, Win32Native.GA_ROOT);
        int pid = Win32Native.GetWindowPid(root != IntPtr.Zero ? root : h);
        if (pid <= 0 || pid == Environment.ProcessId) return false;
        return Win32Native.IsProcessElevated(pid);
    }

    public long WindowAtPoint(int x, int y) =>
        Win32Native.WindowFromPoint(new Win32Native.POINT(x, y)).ToInt64();
}
