using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Conditions;
using FlaUI.Core.Definitions;
using FlaUI.UIA3;
using MusePcAgent.Core;

namespace MusePcLink;

internal sealed record UiSnapshotItem(
    string Id,
    int[] RuntimeId,
    string Name,
    string ControlType,
    bool IsPassword,
    IntPtr Hwnd,
    int Pid,
    string WindowTitle,
    string ProcessName,
    Rectangle BoundingRect,
    DateTimeOffset CreatedAt,
    bool IsOcr = false);

/// <summary>
/// Lưu snapshot phần tử từ các lần gọi ui.tree, ui.find và screen.capture(include_elements: true).
/// Mỗi phần tử tự hết hạn sau 5 phút; các lần tìm/chụp kế tiếp trong 5 phút bổ sung mã mới mà không xóa mã còn hạn.
/// Dùng chung cho PolicyEngine (nhận diện ô mật khẩu / nút tiền-xóa) và Executor (ui.invoke / ui.set_value / ui.click_element).
/// </summary>
internal sealed class UiSnapshotStore
{
    public static readonly TimeSpan SnapshotLifetime = TimeSpan.FromMinutes(5);
    private const int MaxEntries = 2048;

    private readonly IClock _clock;
    private readonly object _lock = new();
    private readonly Dictionary<string, UiSnapshotItem> _items = new(StringComparer.Ordinal);
    // Set-of-Mark: (capture_id, mark) -> element_id; _latestMarkCaptureId cho ui.act {mark} không kèm capture_id.
    private readonly Dictionary<(string CaptureId, int Mark), string> _marks = new();
    private string? _latestMarkCaptureId;
    private int _nextId;
    private int _nextOcrId;

    public UiSnapshotStore(IClock clock)
    {
        _clock = clock;
    }

    public UiSnapshotItem Register(
        int[] runtimeId,
        string name,
        string controlType,
        bool isPassword,
        IntPtr hwnd,
        int pid,
        string windowTitle,
        string processName,
        Rectangle boundingRect,
        DateTimeOffset now,
        bool isOcr = false)
    {
        lock (_lock)
        {
            PruneLocked(now);
            while (_items.Count >= MaxEntries)
            {
                string oldestKey = _items.OrderBy(kv => kv.Value.CreatedAt).First().Key;
                _items.Remove(oldestKey);
            }

            string id = isOcr ? "o" + (++_nextOcrId) : "e" + (++_nextId);
            var item = new UiSnapshotItem(
                Id: id,
                RuntimeId: runtimeId,
                Name: name,
                ControlType: controlType,
                IsPassword: isPassword,
                Hwnd: hwnd,
                Pid: pid,
                WindowTitle: windowTitle,
                ProcessName: processName,
                BoundingRect: boundingRect,
                CreatedAt: now,
                IsOcr: isOcr);
            _items[id] = item;
            return item;
        }
    }

    public UiSnapshotItem? TryGet(string elementId)
    {
        string id = UiRefUtil.NormalizeId(elementId);
        if (string.IsNullOrEmpty(id)) return null;
        lock (_lock)
        {
            var now = _clock.UtcNow;
            if (!_items.TryGetValue(id, out var item))
                return null;
            if (now - item.CreatedAt >= SnapshotLifetime)
            {
                _items.Remove(id);
                return null;
            }
            return item;
        }
    }

    /// <summary>Ghi bảng mark của một lần screen.capture(include_elements=true); mark mới nhất thắng khi ui.act chỉ truyền mark.</summary>
    public void RegisterMarks(string captureId, IEnumerable<(int Mark, string ElementId)> marks)
    {
        if (string.IsNullOrEmpty(captureId)) return;
        lock (_lock)
        {
            PruneLocked(_clock.UtcNow);
            foreach (var (mark, elementId) in marks)
                _marks[(captureId, mark)] = elementId;
            _latestMarkCaptureId = captureId;
        }
    }

    public bool HasMarks(string captureId)
    {
        if (string.IsNullOrEmpty(captureId)) return false;
        lock (_lock)
        {
            PruneLocked(_clock.UtcNow);
            return _marks.Keys.Any(k => k.CaptureId == captureId);
        }
    }

    public UiSnapshotItem? TryGetByMark(int mark, string? captureId = null)
    {
        if (mark < 1) return null;
        lock (_lock)
        {
            PruneLocked(_clock.UtcNow);
            string? cap = !string.IsNullOrEmpty(captureId) ? captureId : _latestMarkCaptureId;
            if (cap is null) return null;
            if (!_marks.TryGetValue((cap, mark), out var elementId)) return null;
            return _items.TryGetValue(elementId, out var item) ? item : null;
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _items.Clear();
            _marks.Clear();
            _latestMarkCaptureId = null;
            _nextId = 0;
            _nextOcrId = 0;
        }
    }

    private void PruneLocked(DateTimeOffset now)
    {
        foreach (var k in _items.Where(kv => now - kv.Value.CreatedAt >= SnapshotLifetime).Select(kv => kv.Key).ToList())
            _items.Remove(k);
        foreach (var k in _marks.Where(kv => !_items.ContainsKey(kv.Value)).Select(kv => kv.Key).ToList())
            _marks.Remove(k);
    }
}

/// <summary>
/// Tích hợp FlaUI UIA3:
///  - ui.tree: Đọc cây giao diện rút gọn tối đa 300 node, mã e1..eN, ẩn giá trị ô mật khẩu, watchdog &lt;3s.
///  - ui.find: Tìm phần tử theo tên/text contains không phân biệt hoa thường, kèm tâm vật lý và tâm trên ảnh chụp gần nhất.
///  - screen.capture(include_elements): Trích tối đa 100 phần tử có tên nằm trong vùng ảnh chụp, quy đổi sang tọa độ ảnh.
///  - ui.invoke / ui.set_value / ui.click_element: Kiểm tra chống đổi cửa sổ/tiến trình, cấm Agent/elevated/taskbar/ô mật khẩu.
/// </summary>
internal sealed class UiAutomationService
{
    public const int MaxTreeNodes = UiTreeFormatter.FullDetailMaxNodes;
    public const int MaxFindResultsLimit = UiFindRanker.MaxResultsCeiling;
    public const int MaxCaptureElements = SoMCandidateSelector.MaxMarks;
    private const int MaxCaptureCandidates = 300;
    private const int MaxRawTreeNodes = 6000;
    public const int MaxTreeDepth = 22;
    public const int MaxNameLength = 200;
    public const int MaxValueLength = 500;

    private static readonly TimeSpan InternalTreeDeadline = TimeSpan.FromMilliseconds(2750);
    private static readonly TimeSpan InternalCaptureScanDeadline = TimeSpan.FromMilliseconds(2400);

    private readonly UiSnapshotStore _snapshots;
    private readonly SyntheticInputGuard _inputGuard;
    private readonly IClock _clock;

    public UiAutomationService(UiSnapshotStore snapshots, SyntheticInputGuard inputGuard, IClock clock)
    {
        _snapshots = snapshots;
        _inputGuard = inputGuard;
        _clock = clock;
    }

    public UiSnapshotStore Snapshots => _snapshots;

    private static UIA3Automation CreateAutomation()
    {
        var uia = new UIA3Automation
        {
            TransactionTimeout = TimeSpan.FromSeconds(2),
            ConnectionTimeout = TimeSpan.FromSeconds(2),
        };
        return uia;
    }

    /// <summary>Kiểm tra phần tử UI đang có focus có đặt cờ IsPassword hay không.</summary>
    public bool IsFocusedElementPassword()
    {
        try
        {
            using var uia = CreateAutomation();
            var focused = uia.FocusedElement();
            if (focused is null) return false;
            if (focused.Properties.IsPassword.TryGetValue(out bool isPwd) && isPwd)
                return true;
            return false;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Đọc cây UIA3 của cửa sổ hwnd (mặc định foreground).
    /// detail=semantic (mặc định): flatten tối đa 150 node tương tác/text ngắn;
    /// detail=full: cây rút gọn tối đa 300 node như trước. format=compact: snapshot_text DSL
    /// "#e12 [Button] \"Gửi\" @(820,640)" thay cho JSON root. Mọi id trả về đều đăng ký snapshot 5 phút.
    /// </summary>
    public JsonObject BuildTree(IntPtr requestedHwnd, string detail, string format, CancellationToken ct)
    {
        string normDetail = UiTreeFormatter.NormalizeDetail(detail);
        string normFormat = UiTreeFormatter.NormalizeFormat(format);

        IntPtr targetHwnd = requestedHwnd != IntPtr.Zero ? requestedHwnd : Win32Native.GetForegroundWindow();
        if (targetHwnd == IntPtr.Zero || !Win32Native.IsWindow(targetHwnd))
            throw new CommandException("window_not_found", "Không tìm thấy cửa sổ đích để đọc cây giao diện.");

        int pid = Win32Native.GetWindowPid(targetHwnd);
        string winTitle = CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(targetHwnd));
        string procName = Win32Native.GetProcessNameSafe(pid);

        // Cửa sổ quản lý mật khẩu: trả cảnh báo thay nội dung, không đọc cây giao diện.
        if (PasswordManagerWindow.IsPasswordManager(procName, winTitle))
        {
            return new JsonObject
            {
                ["hwnd"] = targetHwnd.ToInt64(),
                ["pid"] = pid,
                ["title"] = SensitiveTextMasker.Mask(winTitle),
                ["process"] = procName,
                ["detail"] = normDetail,
                ["format"] = normFormat,
                ["node_count"] = 0,
                ["truncated"] = false,
                ["masked"] = true,
                ["warning"] = PasswordManagerWindow.WarningText,
                ["snapshot_text"] = PasswordManagerWindow.WarningText,
                ["root"] = null,
            };
        }

        var rawTree = CaptureRawTree(targetHwnd, ct, out bool hitDeadline);
        if (rawTree is null)
            throw new CommandException("timeout", "Đọc cây giao diện quá thời gian 3 giây.", "not_executed");
        // Chạm deadline giữa chừng: trả cây một phần với truncated=true thay vì lỗi trắng,
        // để cửa sổ Electron cây lớn vẫn dùng được snapshot semantic.

        DateTimeOffset now = _clock.UtcNow;
        var (rootJson, compactText, nodeCount, truncated) = UiTreeFormatter.Build(
            rawTree,
            normDetail,
            normFormat,
            node => RegisterRawNode(node, targetHwnd, pid, winTitle, procName, now));

        // Che dữ liệu nhạy cảm (API key/JWT/số thẻ/OTP) trong mọi chuỗi trả về, mặc định bật.
        int maskedCount = SensitiveTextMasker.MaskJsonStrings(rootJson);
        var maskedCompact = SensitiveTextMasker.MaskWithCount(compactText ?? "");
        maskedCount += maskedCompact.Count;

        var result = new JsonObject
        {
            ["hwnd"] = targetHwnd.ToInt64(),
            ["pid"] = pid,
            ["title"] = SensitiveTextMasker.Mask(winTitle),
            ["process"] = procName,
            ["detail"] = normDetail,
            ["format"] = normFormat,
            ["node_count"] = nodeCount,
            ["truncated"] = truncated || hitDeadline,
            ["expires_in_s"] = (int)UiSnapshotStore.SnapshotLifetime.TotalSeconds,
            ["root"] = rootJson,
        };
        if (maskedCount > 0)
            result["sensitive_masked_count"] = maskedCount;
        if (normFormat == "compact")
            result["snapshot_text"] = maskedCompact.Text;
        return result;
    }

    /// <summary>
    /// Snapshot compact rút gọn (mặc định tối đa 60 dòng) của cửa sổ hwnd/foreground,
    /// dùng piggyback sau lệnh hành động, tại điểm gãy sequence và kèm stale_ref.
    /// Best-effort: lỗi/timeout/cửa sổ cấm -> null, không làm hỏng lệnh chính.
    /// </summary>
    public string? BuildCompactSnapshotText(IntPtr requestedHwnd, int maxLines, CancellationToken ct)
    {
        try
        {
            IntPtr targetHwnd = requestedHwnd != IntPtr.Zero ? requestedHwnd : Win32Native.GetForegroundWindow();
            if (targetHwnd == IntPtr.Zero || !Win32Native.IsWindow(targetHwnd) || Win32Native.IsIconic(targetHwnd))
                return null;
            int pid = Win32Native.GetWindowPid(targetHwnd);
            if (pid == Environment.ProcessId || Win32Native.IsProcessElevated(pid) ||
                Win32Native.IsTaskbarOrShellTrayWindow(targetHwnd))
                return null;

            string winTitle = CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(targetHwnd));
            string procName = Win32Native.GetProcessNameSafe(pid);
            if (PasswordManagerWindow.IsPasswordManager(procName, winTitle))
                return PasswordManagerWindow.WarningText;
            var rawTree = CaptureRawTree(targetHwnd, ct, out _, TimeSpan.FromMilliseconds(900));
            if (rawTree is null)
                return null;

            DateTimeOffset now = _clock.UtcNow;
            var (_, compactText, _, _) = UiTreeFormatter.Build(
                rawTree,
                "semantic",
                "compact",
                node => RegisterRawNode(node, targetHwnd, pid, winTitle, procName, now),
                maxNodesOverride: Math.Max(1, maxLines));
            return SensitiveTextMasker.Mask(compactText);
        }
        catch
        {
            return null;
        }
    }

    private string RegisterRawNode(UiRawNode node, IntPtr hwnd, int pid, string winTitle, string procName, DateTimeOffset now)
    {
        var snap = _snapshots.Register(
            runtimeId: node.RuntimeId,
            name: node.Name,
            controlType: node.ControlType,
            isPassword: node.IsPassword,
            hwnd: hwnd,
            pid: pid,
            windowTitle: winTitle,
            processName: procName,
            boundingRect: new Rectangle(node.Rect.X, node.Rect.Y, node.Rect.W, node.Rect.H),
            now: now);
        return snap.Id;
    }

    private UiRawNode? CaptureRawTree(IntPtr targetHwnd, CancellationToken ct, out bool hitDeadline, TimeSpan? deadline = null)
    {
        hitDeadline = false;
        var sw = Stopwatch.StartNew();
        using var uia = CreateAutomation();
        AutomationElement rootElement;
        try
        {
            rootElement = uia.FromHandle(targetHwnd);
        }
        catch (Exception ex)
        {
            throw new CommandException("uia_failed", "Không truy cập được UI Automation cho cửa sổ này: " + ex.Message);
        }

        if (rootElement is null)
            throw new CommandException("window_not_found", "Cửa sổ đích không cung cấp gốc UI Automation.");

        int budget = MaxRawTreeNodes;
        return CaptureRawNode(rootElement, 0, sw, ct, deadline ?? InternalTreeDeadline, ref budget, out hitDeadline);
    }

    private static UiRawNode? CaptureRawNode(
        AutomationElement el,
        int depth,
        Stopwatch sw,
        CancellationToken ct,
        TimeSpan deadline,
        ref int budget,
        out bool hitDeadline)
    {
        hitDeadline = false;
        ct.ThrowIfCancellationRequested();
        if (sw.Elapsed >= deadline)
        {
            hitDeadline = true;
            return null;
        }
        if (budget-- <= 0)
        {
            hitDeadline = true;
            return null;
        }

        bool isOffscreen = false;
        try { if (el.Properties.IsOffscreen.TryGetValue(out bool off)) isOffscreen = off; } catch { }

        Rectangle rect = Rectangle.Empty;
        try { if (el.Properties.BoundingRectangle.TryGetValue(out var r)) rect = r; } catch { }

        ControlType ctrlType = ControlType.Unknown;
        try { if (el.Properties.ControlType.TryGetValue(out var c)) ctrlType = c; } catch { }

        string rawName = "";
        try { if (el.Properties.Name.TryGetValue(out var n) && n is not null) rawName = n; } catch { }

        string automationId = "";
        try { if (el.Properties.AutomationId.TryGetValue(out var a) && a is not null) automationId = a; } catch { }

        string helpText = "";
        try { if (el.Properties.HelpText.TryGetValue(out var h) && h is not null) helpText = h; } catch { }

        bool enabled = true;
        try { if (el.Properties.IsEnabled.TryGetValue(out bool en)) enabled = en; } catch { }

        bool isPassword = false;
        try { if (el.Properties.IsPassword.TryGetValue(out bool pw)) isPassword = pw; } catch { }

        string? value = null;
        bool interactivePattern = false;
        try
        {
            if (el.Patterns.Invoke.TryGetPattern(out var inv) && inv is not null) interactivePattern = true;
            else if (el.Patterns.Toggle.TryGetPattern(out var tog) && tog is not null) interactivePattern = true;
            else if (el.Patterns.SelectionItem.TryGetPattern(out var sel) && sel is not null) interactivePattern = true;
            else if (el.Patterns.ExpandCollapse.TryGetPattern(out var exp) && exp is not null) interactivePattern = true;
        }
        catch { }

        if (!isPassword)
        {
            try
            {
                if (el.Patterns.Value.TryGetPattern(out var vp) && vp is not null)
                {
                    interactivePattern = true;
                    if (vp.Value.TryGetValue(out var v) && v is not null)
                        value = TruncateClean(v, MaxValueLength);
                }
                else if (el.Patterns.Toggle.TryGetPattern(out var tp) && tp is not null &&
                         tp.ToggleState.TryGetValue(out var ts))
                {
                    value = ts.ToString();
                }
            }
            catch
            {
                // Phần tử không hỗ trợ đọc value
            }
        }

        int[] runtimeId = Array.Empty<int>();
        try { if (el.Properties.RuntimeId.TryGetValue(out var rid) && rid is not null) runtimeId = rid; } catch { }

        var children = new List<UiRawNode>();
        if (depth < MaxTreeDepth)
        {
            AutomationElement[] rawChildren = Array.Empty<AutomationElement>();
            try { rawChildren = el.FindAllChildren(); }
            catch { rawChildren = Array.Empty<AutomationElement>(); }

            foreach (var child in rawChildren)
            {
                ct.ThrowIfCancellationRequested();
                if (sw.Elapsed >= deadline)
                {
                    // Giữ phần cây đã đọc được (partial) thay vì bỏ toàn bộ.
                    hitDeadline = true;
                    break;
                }
                var childNode = CaptureRawNode(child, depth + 1, sw, ct, deadline, ref budget, out hitDeadline);
                if (childNode is not null)
                    children.Add(childNode);
                if (hitDeadline) break;
            }
        }

        return new UiRawNode
        {
            Name = TruncateClean(rawName, MaxNameLength),
            AutomationId = TruncateClean(automationId, MaxNameLength),
            HelpText = TruncateClean(helpText, MaxNameLength),
            ControlType = ctrlType.ToString(),
            Rect = new IntRect(rect.X, rect.Y, rect.Width, rect.Height),
            Enabled = enabled,
            IsOffscreen = isOffscreen,
            IsPassword = isPassword,
            Value = value,
            IsInteractivePattern = interactivePattern,
            RuntimeId = runtimeId,
            Children = children,
        };
    }

    /// <summary>
    /// Tìm phần tử UIA trong cửa sổ (mặc định cửa sổ active), chấm điểm khớp bằng UiFindRanker
    /// (tên/help/automationId/value, không dấu, ưu tiên phần tử tương tác) và chỉ trả tối đa
    /// maxResults kết quả tốt nhất (mặc định 5 ở executor, trần 20).
    /// Cấm dò trên cửa sổ của chính Agent, cửa sổ elevated và thanh Taskbar/Start/khay hệ thống.
    /// </summary>
    public JsonObject FindElements(
        IntPtr requestedHwnd,
        string query,
        int maxResults,
        CaptureStore captures,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(query))
            throw new CommandException("bad_params", "Thiếu từ khóa query để tìm phần tử.");

        int limit = Math.Clamp(maxResults, 1, MaxFindResultsLimit);

        IntPtr targetHwnd = requestedHwnd != IntPtr.Zero ? requestedHwnd : Win32Native.GetForegroundWindow();
        if (targetHwnd == IntPtr.Zero || !Win32Native.IsWindow(targetHwnd))
            throw new CommandException("window_not_found", "Không tìm thấy cửa sổ đích để tìm phần tử.");

        if (Win32Native.IsTaskbarOrShellTrayWindow(targetHwnd))
            throw new CommandException("policy_denied", "Cấm tìm/thao tác phần tử trên thanh Taskbar, nút Start hoặc khay hệ thống.");

        int pid = Win32Native.GetWindowPid(targetHwnd);
        if (pid == Environment.ProcessId)
            throw new CommandException("policy_denied", "Không được tìm/thao tác phần tử trong cửa sổ của chính Muse PC Link.");

        if (Win32Native.IsProcessElevated(pid))
            throw new CommandException("target_elevated", "Cửa sổ đích đang chạy quyền quản trị (elevated).");

        string winTitle = CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(targetHwnd));
        string procName = Win32Native.GetProcessNameSafe(pid);
        string cleanQuery = CanonicalJson.SanitizeString(query).Trim();

        if (PasswordManagerWindow.IsPasswordManager(procName, winTitle))
        {
            return new JsonObject
            {
                ["hwnd"] = targetHwnd.ToInt64(),
                ["title"] = SensitiveTextMasker.Mask(winTitle),
                ["process"] = procName,
                ["query"] = cleanQuery,
                ["count"] = 0,
                ["truncated"] = false,
                ["masked"] = true,
                ["warning"] = PasswordManagerWindow.WarningText,
                ["elements"] = new JsonArray(),
            };
        }

        CaptureItem? latestCap = captures.TryGetLatestForWindow(targetHwnd);
        IntRect? latestCapRect = latestCap is null
            ? null
            : new IntRect(latestCap.PhysicalRect.X, latestCap.PhysicalRect.Y, latestCap.PhysicalRect.Width, latestCap.PhysicalRect.Height);

        var sw = Stopwatch.StartNew();
        using var uia = CreateAutomation();
        AutomationElement rootElement;
        try
        {
            rootElement = uia.FromHandle(targetHwnd);
        }
        catch (Exception ex)
        {
            throw new CommandException("uia_failed", "Không truy cập được UI Automation cho cửa sổ này: " + ex.Message);
        }

        if (rootElement is null)
            throw new CommandException("window_not_found", "Cửa sổ đích không cung cấp gốc UI Automation.");

        var candidates = new List<(int Score, string Label, string CtrlName, bool IsPassword, Rectangle Rect, int[] RuntimeId)>();
        var seenBoxes = new HashSet<(string Name, string Type, int X, int Y, int W, int H)>();
        var queue = new Queue<(AutomationElement Element, int Depth)>();
        EnqueueChildrenSafe(rootElement, 1, queue);

        bool truncated = false;
        bool timedOut = false;

        while (queue.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            if (sw.Elapsed >= InternalTreeDeadline)
            {
                timedOut = true;
                break;
            }

            var (el, depth) = queue.Dequeue();

            bool isOffscreen = false;
            try { if (el.Properties.IsOffscreen.TryGetValue(out bool off)) isOffscreen = off; } catch { }

            Rectangle rect = Rectangle.Empty;
            try { if (el.Properties.BoundingRectangle.TryGetValue(out var r)) rect = r; } catch { }

            if (isOffscreen && (rect.Width <= 0 || rect.Height <= 0))
                continue;

            if (depth < MaxTreeDepth)
                EnqueueChildrenSafe(el, depth + 1, queue);

            if (rect.Width <= 0 || rect.Height <= 0)
                continue;

            ControlType ctrlType = ControlType.Unknown;
            try { if (el.Properties.ControlType.TryGetValue(out var c)) ctrlType = c; } catch { }
            string ctrlName = ctrlType.ToString();

            string rawName = "";
            try { if (el.Properties.Name.TryGetValue(out var n) && n is not null) rawName = n; } catch { }
            string cleanName = TruncateClean(rawName, MaxNameLength);

            string automationId = "";
            try { if (el.Properties.AutomationId.TryGetValue(out var a) && a is not null) automationId = a; } catch { }

            string helpText = "";
            try { if (el.Properties.HelpText.TryGetValue(out var h) && h is not null) helpText = h; } catch { }

            bool isPassword = false;
            try { if (el.Properties.IsPassword.TryGetValue(out bool pw)) isPassword = pw; } catch { }

            string? value = null;
            if (!isPassword)
            {
                try
                {
                    if (el.Patterns.Value.TryGetPattern(out var vp) && vp is not null &&
                        vp.Value.TryGetValue(out var v) && v is not null)
                    {
                        value = TruncateClean(v, MaxValueLength);
                    }
                }
                catch { }
            }

            int score = UiFindRanker.ScoreMatch(cleanQuery, cleanName, value, automationId, helpText, ctrlName, isPassword);
            if (score <= 0)
                continue;

            string displayLabel = !string.IsNullOrEmpty(cleanName) ? cleanName : (value ?? TruncateClean(helpText, MaxNameLength));
            var dedupeKey = (displayLabel, ctrlName, rect.X, rect.Y, rect.Width, rect.Height);
            if (!seenBoxes.Add(dedupeKey))
                continue;

            int[] runtimeId = Array.Empty<int>();
            try { if (el.Properties.RuntimeId.TryGetValue(out var rid) && rid is not null) runtimeId = rid; } catch { }

            candidates.Add((score, displayLabel, ctrlName, isPassword, rect, runtimeId));
            if (candidates.Count >= 500)
            {
                truncated = true;
                break;
            }
        }

        if (timedOut && candidates.Count == 0)
            throw new CommandException("timeout", "Tìm phần tử UIA quá thời gian 3 giây.", "not_executed");

        var ranked = candidates
            .OrderByDescending(c => c.Score)
            .ThenBy(c => c.Rect.Y)
            .ThenBy(c => c.Rect.X)
            .ToList();
        if (ranked.Count > limit)
            truncated = true;

        var results = new JsonArray();
        DateTimeOffset now = _clock.UtcNow;
        foreach (var cand in ranked.Take(limit))
        {
            var snap = _snapshots.Register(
                runtimeId: cand.RuntimeId,
                name: cand.Label,
                controlType: cand.CtrlName,
                isPassword: cand.IsPassword,
                hwnd: targetHwnd,
                pid: pid,
                windowTitle: winTitle,
                processName: procName,
                boundingRect: cand.Rect,
                now: now);

            int cx = cand.Rect.Left + cand.Rect.Width / 2;
            int cy = cand.Rect.Top + cand.Rect.Height / 2;

            var itemJson = new JsonObject
            {
                ["element_id"] = snap.Id,
                ["name"] = SensitiveTextMasker.Mask(cand.Label),
                ["control_type"] = cand.CtrlName,
                ["score"] = cand.Score,
                ["rect"] = new JsonObject
                {
                    ["x"] = cand.Rect.X,
                    ["y"] = cand.Rect.Y,
                    ["w"] = cand.Rect.Width,
                    ["h"] = cand.Rect.Height,
                },
                ["center"] = new JsonObject
                {
                    ["x"] = cx,
                    ["y"] = cy,
                },
            };

            if (latestCap is not null && latestCapRect is IntRect capR &&
                CaptureCoordinateMapper.TryPhysicalPointToImage(
                    capR,
                    latestCap.ImageWidth,
                    latestCap.ImageHeight,
                    cx,
                    cy,
                    out int capX,
                    out int capY))
            {
                itemJson["center_capture"] = new JsonObject
                {
                    ["x"] = capX,
                    ["y"] = capY,
                    ["capture_id"] = latestCap.CaptureId,
                };
            }

            results.Add(itemJson);
        }

        return new JsonObject
        {
            ["hwnd"] = targetHwnd.ToInt64(),
            ["title"] = SensitiveTextMasker.Mask(winTitle),
            ["process"] = procName,
            ["query"] = cleanQuery,
            ["count"] = results.Count,
            ["truncated"] = truncated || timedOut,
            ["expires_in_s"] = (int)UiSnapshotStore.SnapshotLifetime.TotalSeconds,
            ["elements"] = results,
        };
    }

    /// <summary>
    /// Set-of-Mark cho screen.capture(include_elements=true): quét phần tử UIA của cửa sổ chính
    /// + các popup cùng tiến trình nằm trong vùng ảnh, chọn tối đa 50 nhãn (SoMCandidateSelector:
    /// ưu tiên tương tác có tên, khử trùng IoU), vẽ khung + số mark trực tiếp lên ảnh đã thu nhỏ
    /// trước khi nén JPEG, và đăng ký mark -> element_id để ui.act {mark} / input.click {mark} dùng ngay.
    /// </summary>
    public JsonArray CollectCaptureElements(CaptureItem capItem, Bitmap scaledImage, CancellationToken ct)
    {
        var arr = new JsonArray();
        IntPtr targetHwnd = capItem.Hwnd != IntPtr.Zero ? capItem.Hwnd : Win32Native.GetForegroundWindow();
        if (targetHwnd == IntPtr.Zero || !Win32Native.IsWindow(targetHwnd) || Win32Native.IsIconic(targetHwnd))
            return arr;

        if (Win32Native.IsTaskbarOrShellTrayWindow(targetHwnd))
            return arr;

        int pid = Win32Native.GetWindowPid(targetHwnd);
        if (pid == Environment.ProcessId)
        {
            if (capItem.Hwnd != IntPtr.Zero)
                throw new CommandException("policy_denied", "Không được trích phần tử cửa sổ của chính Muse PC Link.");
            return arr;
        }
        if (Win32Native.IsProcessElevated(pid))
            return arr;

        string winTitle = CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(targetHwnd));
        string procName = Win32Native.GetProcessNameSafe(pid);
        // Cửa sổ quản lý mật khẩu: không trích nhãn phần tử (ảnh chụp vẫn theo lệnh screen.capture).
        if (PasswordManagerWindow.IsPasswordManager(procName, winTitle))
            return arr;
        var capPhys = new IntRect(
            capItem.PhysicalRect.X,
            capItem.PhysicalRect.Y,
            capItem.PhysicalRect.Width,
            capItem.PhysicalRect.Height);

        var roots = new List<IntPtr> { targetHwnd };
        foreach (IntPtr popup in capItem.PopupHwnds)
        {
            if (popup != IntPtr.Zero && popup != targetHwnd && Win32Native.IsWindow(popup) &&
                Win32Native.GetWindowPid(popup) == pid)
                roots.Add(popup);
        }

        var candidates = new List<SoMCandidateSelector.Candidate>();
        var sw = Stopwatch.StartNew();
        try
        {
            using var uia = CreateAutomation();
            var seen = new HashSet<(string Name, string Type, int X, int Y, int W, int H)>();
            DateTimeOffset now = _clock.UtcNow;

            foreach (IntPtr rootHwnd in roots)
            {
                if (candidates.Count >= MaxCaptureCandidates || sw.Elapsed >= InternalCaptureScanDeadline)
                    break;

                AutomationElement? rootElement;
                try { rootElement = uia.FromHandle(rootHwnd); }
                catch { continue; }
                if (rootElement is null)
                    continue;

                var queue = new Queue<(AutomationElement Element, int Depth)>();
                EnqueueChildrenSafe(rootElement, 1, queue);

                while (queue.Count > 0 && candidates.Count < MaxCaptureCandidates)
                {
                    ct.ThrowIfCancellationRequested();
                    if (sw.Elapsed >= InternalCaptureScanDeadline)
                        break;

                    var (el, depth) = queue.Dequeue();

                    bool isOffscreen = false;
                    try { if (el.Properties.IsOffscreen.TryGetValue(out bool off)) isOffscreen = off; } catch { }

                    Rectangle rect = Rectangle.Empty;
                    try { if (el.Properties.BoundingRectangle.TryGetValue(out var r)) rect = r; } catch { }

                    if (isOffscreen && (rect.Width <= 0 || rect.Height <= 0))
                        continue;

                    if (depth < 18)
                        EnqueueChildrenSafe(el, depth + 1, queue);

                    if (rect.Width <= 0 || rect.Height <= 0)
                        continue;

                    ControlType ctrlType = ControlType.Unknown;
                    try { if (el.Properties.ControlType.TryGetValue(out var c)) ctrlType = c; } catch { }
                    string ctrlName = ctrlType.ToString();

                    string rawName = "";
                    try { if (el.Properties.Name.TryGetValue(out var n) && n is not null) rawName = n; } catch { }
                    string cleanName = TruncateClean(rawName, MaxNameLength);
                    if (string.IsNullOrEmpty(cleanName) && !UiTreeFormatter.IsInteractiveControlType(ctrlName))
                        continue;

                    var elemPhys = new IntRect(rect.X, rect.Y, rect.Width, rect.Height);
                    if (!CaptureCoordinateMapper.TryPhysicalRectToImage(
                            capPhys,
                            capItem.ImageWidth,
                            capItem.ImageHeight,
                            elemPhys,
                            out IntRect clippedPhys,
                            out IntRect rectCap,
                            out var centerCap))
                    {
                        continue;
                    }

                    if (!seen.Add((cleanName, ctrlName, rectCap.X, rectCap.Y, rectCap.W, rectCap.H)))
                        continue;

                    bool isPassword = false;
                    try { if (el.Properties.IsPassword.TryGetValue(out bool pw)) isPassword = pw; } catch { }

                    int[] runtimeId = Array.Empty<int>();
                    try { if (el.Properties.RuntimeId.TryGetValue(out var rid) && rid is not null) runtimeId = rid; } catch { }

                    var snap = _snapshots.Register(
                        runtimeId: runtimeId,
                        name: cleanName,
                        controlType: ctrlName,
                        isPassword: isPassword,
                        hwnd: rootHwnd,
                        pid: pid,
                        windowTitle: winTitle,
                        processName: procName,
                        boundingRect: new Rectangle(clippedPhys.X, clippedPhys.Y, clippedPhys.W, clippedPhys.H),
                        now: now);

                    candidates.Add(new SoMCandidateSelector.Candidate(
                        ElementId: snap.Id,
                        Name: cleanName,
                        ControlType: ctrlName,
                        IsPassword: isPassword,
                        PhysicalRect: clippedPhys,
                        CaptureRect: rectCap,
                        CaptureCenter: centerCap));
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (CommandException)
        {
            throw;
        }
        catch
        {
            // Lỗi đọc UIA phụ không làm hỏng ảnh chụp màn hình chính
        }

        var marked = SoMCandidateSelector.SelectTopMarks(candidates, capItem.ImageWidth, capItem.ImageHeight);
        if (marked.Count == 0)
            return arr;

        DrawSetOfMarks(scaledImage, marked);
        _snapshots.RegisterMarks(capItem.CaptureId, marked.Select(m => (m.Mark, m.Item.ElementId)));

        foreach (var m in marked)
        {
            arr.Add(new JsonObject
            {
                ["mark"] = m.Mark,
                ["element_id"] = m.Item.ElementId,
                ["name"] = SensitiveTextMasker.Mask(m.Item.Name),
                ["control_type"] = m.Item.ControlType,
                ["rect_capture"] = new JsonObject
                {
                    ["x"] = m.Item.CaptureRect.X,
                    ["y"] = m.Item.CaptureRect.Y,
                    ["w"] = m.Item.CaptureRect.W,
                    ["h"] = m.Item.CaptureRect.H,
                },
                ["center_capture"] = new JsonObject
                {
                    ["x"] = m.Item.CaptureCenter.X,
                    ["y"] = m.Item.CaptureCenter.Y,
                },
            });
        }

        return arr;
    }

    private static void DrawSetOfMarks(Bitmap image, List<SoMCandidateSelector.MarkedElement> marked)
    {
        try
        {
            using var g = Graphics.FromImage(image);
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            using var font = new Font("Segoe UI", 11f, FontStyle.Bold, GraphicsUnit.Pixel);

            Color[] palette =
            {
                Color.FromArgb(230, 25, 75), Color.FromArgb(60, 180, 75), Color.FromArgb(0, 130, 200),
                Color.FromArgb(245, 130, 48), Color.FromArgb(145, 30, 180), Color.FromArgb(70, 240, 240),
                Color.FromArgb(240, 50, 230), Color.FromArgb(210, 245, 60),
            };

            foreach (var m in marked)
            {
                Color color = palette[(m.Mark - 1) % palette.Length];
                var r = new Rectangle(m.Item.CaptureRect.X, m.Item.CaptureRect.Y, m.Item.CaptureRect.W, m.Item.CaptureRect.H);
                using var pen = new Pen(color, 2f);
                g.DrawRectangle(pen, r);

                string label = m.Mark.ToString();
                SizeF textSize = g.MeasureString(label, font);
                int labelW = (int)Math.Ceiling(textSize.Width) + 6;
                int labelH = (int)Math.Ceiling(textSize.Height) + 2;
                int labelX = Math.Clamp(r.X, 0, Math.Max(0, image.Width - labelW));
                int labelY = r.Y >= labelH ? r.Y - labelH : Math.Clamp(r.Y, 0, Math.Max(0, image.Height - labelH));

                using var fill = new SolidBrush(color);
                g.FillRectangle(fill, labelX, labelY, labelW, labelH);
                g.DrawString(label, font, Brushes.White, labelX + 3, labelY + 1);
            }
        }
        catch
        {
            // Vẽ nhãn thất bại không được làm hỏng ảnh chụp; elements JSON vẫn dùng được qua mark/element_id
        }
    }

    /// <summary>Lấy thông tin phần tử từ snapshot đã kiểm tra an toàn cho ui.click_element.</summary>
    public UiSnapshotItem GetClickElementTarget(string elementId)
    {
        elementId = UiRefUtil.NormalizeId(elementId);
        var item = ValidateAndGetSnapshotTarget(elementId);

        if (item.IsPassword)
            throw new CommandException("policy_denied", "Không được click vào ô mật khẩu.");

        if (Win32Native.IsTaskbarOrShellTrayWindow(item.Hwnd))
            throw new CommandException("policy_denied", "Cấm click vào thanh Taskbar, nút Start hoặc khay hệ thống.");

        if (Win32Native.IsIconic(item.Hwnd))
            throw new CommandException("window_minimized", "Cửa sổ chứa phần tử đang bị thu nhỏ (minimized); hãy focus cửa sổ trước.");

        if (item.BoundingRect.Width <= 0 || item.BoundingRect.Height <= 0)
            throw new CommandException("element_offscreen", $"Phần tử '{elementId}' không có tọa độ hiển thị hợp lệ để click.");

        return item;
    }

    private static void EnqueueChildrenSafe(
        AutomationElement parent,
        int childDepth,
        Queue<(AutomationElement Element, int Depth)> queue)
    {
        AutomationElement[] children;
        try { children = parent.FindAllChildren(); }
        catch { return; }
        if (children is null) return;
        foreach (var ch in children)
        {
            if (ch is not null)
                queue.Enqueue((ch, childDepth));
        }
    }

    /// <summary>
    /// ui.act {element_id|mark (đã resolve thành item, có thể null), op click|invoke|set_value}:
    /// kiểm chứng phần tử còn sống bằng UiActVerifier của core (cửa sổ còn, đúng pid, không minimized,
    /// phần tử còn tồn tại, tên chưa đổi hẳn, không phải ô mật khẩu, tên tiền/xóa cần xác nhận).
    /// Tham chiếu cũ/hết hạn -> stale_ref kèm snapshot_text mới (tối đa 60 dòng) để AI tự lấy id mới.
    /// op=click giao cho executor qua callback validatePoint/performClick để dùng chung kiểm tra
    /// taskbar/Agent/elevated/che khuất với input.click. Phần tử OCR chỉ click được (không có UIA pattern).
    /// </summary>
    public JsonObject ActElement(
        string requestedRef,
        UiSnapshotItem? item,
        string op,
        string? value,
        string button,
        bool isDouble,
        ExecContext ctx,
        Func<int, int, IntPtr> validatePoint,
        Action<int, int, string, bool> performClick,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        UiActVerifier.SnapshotTargetInfo? snapshotInfo = item is null
            ? null
            : new UiActVerifier.SnapshotTargetInfo(
                ElementId: item.Id,
                Name: item.Name,
                ControlType: item.ControlType,
                IsPassword: item.IsPassword,
                Hwnd: item.Hwnd.ToInt64(),
                Pid: item.Pid,
                SnapshotRect: new IntRect(item.BoundingRect.X, item.BoundingRect.Y, item.BoundingRect.Width, item.BoundingRect.Height),
                IsOcr: item.IsOcr);

        // Thu thập trạng thái live. OCR không có phần tử UIA để resolve: coi còn sống khi cửa sổ còn
        // và chưa minimized, dùng rect snapshot (văn bản tại đó có thể đã đổi — giới hạn đã biết của OCR).
        AutomationElement? live = null;
        UIA3Automation? uia = null;
        bool windowAlive = item is not null && Win32Native.IsWindow(item.Hwnd);
        int currentPid = windowAlive ? Win32Native.GetWindowPid(item!.Hwnd) : 0;
        bool minimized = windowAlive && Win32Native.IsIconic(item!.Hwnd);
        bool elementAlive = false;
        string liveName = "";
        bool liveIsPassword = false;
        IntRect liveRect = snapshotInfo?.SnapshotRect ?? default;

        try
        {
            if (item is not null && windowAlive && !minimized)
            {
                if (item.IsOcr)
                {
                    elementAlive = item.BoundingRect.Width > 0 && item.BoundingRect.Height > 0;
                    liveName = item.Name;
                }
                else
                {
                    uia = CreateAutomation();
                    try
                    {
                        live = ResolveLiveElement(uia, item, ct);
                        elementAlive = true;
                        try { if (live.Properties.Name.TryGetValue(out var n) && n is not null) liveName = TruncateClean(n, MaxNameLength); } catch { }
                        try { if (live.Properties.IsPassword.TryGetValue(out bool pw)) liveIsPassword = pw; } catch { }
                        try
                        {
                            if (live.Properties.BoundingRectangle.TryGetValue(out var r) && r.Width > 0 && r.Height > 0)
                                liveRect = new IntRect(r.X, r.Y, r.Width, r.Height);
                        }
                        catch { }
                    }
                    catch (CommandException)
                    {
                        elementAlive = false;
                    }
                }
            }

            var liveState = new UiActVerifier.LiveElementState(
                WindowAlive: windowAlive,
                CurrentPid: currentPid,
                WindowMinimized: minimized,
                ElementAlive: elementAlive,
                LiveName: liveName,
                LiveIsPassword: liveIsPassword,
                LiveRect: liveRect);

            // Chỉ chụp snapshot mới khi sắp báo stale_ref (tránh tốn UIA scan cho ca thành công).
            bool nameChanged = item is not null && !item.IsOcr &&
                               item.Name.Trim().Length > 0 && liveName.Trim().Length > 0 &&
                               !string.Equals(item.Name.Trim(), liveName.Trim(), StringComparison.OrdinalIgnoreCase) &&
                               !liveName.Contains(item.Name.Trim(), StringComparison.OrdinalIgnoreCase) &&
                               !item.Name.Contains(liveName.Trim(), StringComparison.OrdinalIgnoreCase);
            bool willBeStale = snapshotInfo is null || !windowAlive || currentPid != item!.Pid ||
                               minimized || !elementAlive || nameChanged ||
                               (op == "click" && (liveRect.W <= 0 || liveRect.H <= 0));
            JsonNode? freshHint = null;
            if (willBeStale)
            {
                string? snapText = BuildCompactSnapshotText(
                    item?.Hwnd ?? IntPtr.Zero,
                    UiTreeFormatter.DefaultActionSnapshotMaxLines,
                    ct);
                if (!string.IsNullOrEmpty(snapText))
                    freshHint = JsonValue.Create(snapText);
            }

            var (effectiveRect, effectiveName) = UiActVerifier.VerifyOrThrow(
                requestedRef, op, snapshotInfo, liveState, ctx.ConfirmedByUser, freshHint);

            // VerifyOrThrow đã bảo đảm item khác null từ đây.
            var target = item!;

            if (Win32Native.IsTaskbarOrShellTrayWindow(target.Hwnd))
                throw new CommandException("policy_denied", "Cấm thao tác vào thanh Taskbar, nút Start hoặc khay hệ thống.");
            if (currentPid == Environment.ProcessId)
                throw new CommandException("policy_denied", "Không được thao tác vào cửa sổ của chính Muse PC Link.");
            if (Win32Native.IsProcessElevated(currentPid))
                throw new CommandException("target_elevated", "Cửa sổ đích đang chạy quyền quản trị (elevated).");

            var result = new JsonObject
            {
                ["element_id"] = target.Id,
                ["op"] = op,
                ["name"] = SensitiveTextMasker.Mask(effectiveName),
                ["control_type"] = target.ControlType,
                ["hwnd"] = target.Hwnd.ToInt64(),
                ["is_ocr"] = target.IsOcr,
            };

            switch (op)
            {
                case "click":
                {
                    int physX = effectiveRect.CenterX;
                    int physY = effectiveRect.CenterY;
                    IntPtr rootHwnd = validatePoint(physX, physY);
                    if (rootHwnd != target.Hwnd &&
                        Win32Native.GetAncestor(rootHwnd, Win32Native.GA_ROOTOWNER) != target.Hwnd &&
                        Win32Native.GetWindowPid(rootHwnd) != target.Pid)
                    {
                        throw new CommandException("target_changed",
                            "Điểm tâm phần tử đang bị cửa sổ khác che khuất; hãy focus cửa sổ đích trước khi ui.act click.");
                    }
                    performClick(physX, physY, button, isDouble);
                    result["x"] = physX;
                    result["y"] = physY;
                    result["button"] = button;
                    result["double"] = isDouble;
                    result["target_hwnd"] = rootHwnd.ToInt64();
                    break;
                }
                case "invoke":
                {
                    if (target.IsOcr || live is null)
                        throw new CommandException("unsupported_action",
                            $"Phần tử OCR '{target.Id}' không có UIA pattern; hãy dùng op='click'.");
                    result["pattern"] = InvokeLivePattern(live, target);
                    Thread.Sleep(180);
                    break;
                }
                case "set_value":
                {
                    if (target.IsOcr || live is null)
                        throw new CommandException("unsupported_action",
                            $"Phần tử OCR '{target.Id}' không điền giá trị trực tiếp được; hãy op='click' để focus rồi input.paste.");
                    result["pattern"] = SetLiveValuePattern(live, target, value ?? "");
                    result["value_length"] = (value ?? "").Length;
                    Thread.Sleep(150);
                    break;
                }
                default:
                    throw new CommandException("bad_params", "op phải là click, invoke hoặc set_value.");
            }

            return result;
        }
        finally
        {
            uia?.Dispose();
        }
    }

    private string InvokeLivePattern(AutomationElement live, UiSnapshotItem item)
    {
        return _inputGuard.RunSynthetic(() =>
        {
            if (live.Patterns.Invoke.TryGetPattern(out var inv) && inv is not null)
            {
                inv.Invoke();
                return "InvokePattern";
            }
            if (live.Patterns.Toggle.TryGetPattern(out var tog) && tog is not null)
            {
                tog.Toggle();
                return "TogglePattern";
            }
            if (live.Patterns.SelectionItem.TryGetPattern(out var sel) && sel is not null)
            {
                sel.Select();
                return "SelectionItemPattern";
            }
            if (live.Patterns.ExpandCollapse.TryGetPattern(out var exp) && exp is not null)
            {
                var st = exp.ExpandCollapseState.ValueOrDefault;
                if (st == ExpandCollapseState.Collapsed) exp.Expand();
                else exp.Collapse();
                return "ExpandCollapsePattern";
            }
            if (live.Patterns.LegacyIAccessible.TryGetPattern(out var leg) && leg is not null)
            {
                leg.DoDefaultAction();
                return "LegacyIAccessible";
            }
            throw new CommandException("unsupported_action",
                $"Phần tử {item.Id} ({item.ControlType}) không hỗ trợ mẫu kích hoạt UIA (Invoke/Toggle/Select); hãy thử op='click'.");
        });
    }

    private string SetLiveValuePattern(AutomationElement live, UiSnapshotItem item, string value)
    {
        return _inputGuard.RunSynthetic(() =>
        {
            try { live.Focus(); } catch { }

            if (live.Patterns.Value.TryGetPattern(out var vp) && vp is not null)
            {
                if (vp.IsReadOnly.TryGetValue(out bool ro) && ro)
                    throw new CommandException("read_only", $"Phần tử {item.Id} ở chế độ chỉ đọc.");
                vp.SetValue(value);
                return "ValuePattern";
            }
            if (live.Patterns.LegacyIAccessible.TryGetPattern(out var leg) && leg is not null)
            {
                leg.SetValue(value);
                return "LegacyIAccessible";
            }
            throw new CommandException("unsupported_action",
                $"Phần tử {item.Id} ({item.ControlType}) không hỗ trợ ValuePattern để điền giá trị.");
        });
    }

    public JsonObject InvokeElement(string elementId, ExecContext ctx, CancellationToken ct)
    {
        elementId = UiRefUtil.NormalizeId(elementId);
        var item = ValidateAndGetSnapshotTarget(elementId);
        using var uia = CreateAutomation();
        var live = ResolveLiveElement(uia, item, ct);

        string liveName = "";
        try { if (live.Properties.Name.TryGetValue(out var n) && n is not null) liveName = TruncateClean(n, MaxNameLength); } catch { }
        if (!ctx.ConfirmedByUser && ElementNameClassifier.IsMoneyOrDelete(liveName, out var kw))
        {
            throw new CommandException("target_changed",
                $"Tên phần tử hiện tại (\"{liveName}\") chứa từ khóa nhạy cảm ({kw}) chưa được xác nhận; hãy đọc lại ui.tree.");
        }

        string invokedVia = _inputGuard.RunSynthetic(() =>
        {
            if (live.Patterns.Invoke.TryGetPattern(out var inv) && inv is not null)
            {
                inv.Invoke();
                return "InvokePattern";
            }
            if (live.Patterns.Toggle.TryGetPattern(out var tog) && tog is not null)
            {
                tog.Toggle();
                return "TogglePattern";
            }
            if (live.Patterns.SelectionItem.TryGetPattern(out var sel) && sel is not null)
            {
                sel.Select();
                return "SelectionItemPattern";
            }
            if (live.Patterns.ExpandCollapse.TryGetPattern(out var exp) && exp is not null)
            {
                var st = exp.ExpandCollapseState.ValueOrDefault;
                if (st == ExpandCollapseState.Collapsed) exp.Expand();
                else exp.Collapse();
                return "ExpandCollapsePattern";
            }
            if (live.Patterns.LegacyIAccessible.TryGetPattern(out var leg) && leg is not null)
            {
                leg.DoDefaultAction();
                return "LegacyIAccessible";
            }
            throw new CommandException("unsupported_action",
                $"Phần tử {elementId} ({item.ControlType}) không hỗ trợ mẫu kích hoạt UIA (Invoke/Toggle/Select).");
        });

        Thread.Sleep(180);

        return new JsonObject
        {
            ["element_id"] = elementId,
            ["hwnd"] = item.Hwnd.ToInt64(),
            ["name"] = SensitiveTextMasker.Mask(string.IsNullOrEmpty(liveName) ? item.Name : liveName),
            ["pattern"] = invokedVia,
        };
    }

    public JsonObject SetElementValue(string elementId, string value, ExecContext ctx, CancellationToken ct)
    {
        elementId = UiRefUtil.NormalizeId(elementId);
        var item = ValidateAndGetSnapshotTarget(elementId);
        if (item.IsPassword)
            throw new CommandException("policy_denied", "Không được điền giá trị vào ô mật khẩu.");

        using var uia = CreateAutomation();
        var live = ResolveLiveElement(uia, item, ct);

        if (live.Properties.IsPassword.TryGetValue(out bool livePwd) && livePwd)
            throw new CommandException("policy_denied", "Không được điền giá trị vào ô mật khẩu.");

        string liveName = "";
        try { if (live.Properties.Name.TryGetValue(out var n) && n is not null) liveName = TruncateClean(n, MaxNameLength); } catch { }
        if (!ctx.ConfirmedByUser && ElementNameClassifier.IsMoneyOrDelete(liveName, out var kw))
        {
            throw new CommandException("target_changed",
                $"Tên phần tử hiện tại (\"{liveName}\") chứa từ khóa nhạy cảm ({kw}) chưa được xác nhận; hãy đọc lại ui.tree.");
        }

        string usedPattern = _inputGuard.RunSynthetic(() =>
        {
            try { live.Focus(); } catch { }

            if (live.Patterns.Value.TryGetPattern(out var vp) && vp is not null)
            {
                if (vp.IsReadOnly.TryGetValue(out bool ro) && ro)
                    throw new CommandException("read_only", $"Phần tử {elementId} ở chế độ chỉ đọc.");
                vp.SetValue(value);
                return "ValuePattern";
            }
            if (live.Patterns.LegacyIAccessible.TryGetPattern(out var leg) && leg is not null)
            {
                leg.SetValue(value);
                return "LegacyIAccessible";
            }
            throw new CommandException("unsupported_action",
                $"Phần tử {elementId} ({item.ControlType}) không hỗ trợ ValuePattern để điền giá trị.");
        });

        Thread.Sleep(150);

        return new JsonObject
        {
            ["element_id"] = elementId,
            ["hwnd"] = item.Hwnd.ToInt64(),
            ["name"] = SensitiveTextMasker.Mask(string.IsNullOrEmpty(liveName) ? item.Name : liveName),
            ["pattern"] = usedPattern,
            ["value_length"] = value.Length,
        };
    }

    private UiSnapshotItem ValidateAndGetSnapshotTarget(string elementId)
    {
        var item = _snapshots.TryGet(elementId)
            ?? throw new CommandException("element_not_found",
                $"Không tìm thấy phần tử '{elementId}' hoặc snapshot đã quá hạn 5 phút; hãy gọi ui.find/ui.tree để lấy mã mới.");

        if (!Win32Native.IsWindow(item.Hwnd))
            throw new CommandException("target_changed", "Cửa sổ chứa phần tử đã đóng.");

        int currentPid = Win32Native.GetWindowPid(item.Hwnd);
        if (currentPid != item.Pid)
            throw new CommandException("target_changed", "Cửa sổ đích đã thay đổi tiến trình (hwnd/pid không còn khớp snapshot).");

        if (currentPid == Environment.ProcessId)
            throw new CommandException("policy_denied", "Không được thao tác vào cửa sổ của chính Muse PC Link.");

        if (Win32Native.IsProcessElevated(currentPid))
            throw new CommandException("target_elevated", "Cửa sổ đích đang chạy quyền quản trị (elevated).");

        return item;
    }

    private static AutomationElement ResolveLiveElement(UIA3Automation uia, UiSnapshotItem item, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        AutomationElement windowEl;
        try
        {
            windowEl = uia.FromHandle(item.Hwnd);
        }
        catch (Exception ex)
        {
            throw new CommandException("element_not_found", "Không mở được cửa sổ UIA đích: " + ex.Message);
        }

        if (windowEl is null)
            throw new CommandException("element_not_found", "Không tìm thấy cửa sổ UIA đích.");

        if (item.RuntimeId.Length > 0)
        {
            try
            {
                if (windowEl.Properties.RuntimeId.TryGetValue(out var rootRid) && rootRid is not null && rootRid.SequenceEqual(item.RuntimeId))
                    return windowEl;

                var cond = new PropertyCondition(uia.PropertyLibrary.Element.RuntimeId, item.RuntimeId);
                var byRid = windowEl.FindFirstDescendant(cond);
                if (byRid is not null)
                    return byRid;
            }
            catch
            {
                // Thử tìm theo tên + loại bên dưới nếu RuntimeId tái sinh
            }
        }

        if (!string.IsNullOrEmpty(item.Name) && Enum.TryParse<ControlType>(item.ControlType, out var ctEnum))
        {
            try
            {
                var cf = uia.ConditionFactory;
                var fallbackCond = cf.ByControlType(ctEnum).And(cf.ByName(item.Name));
                var found = windowEl.FindFirstDescendant(fallbackCond);
                if (found is not null)
                    return found;
            }
            catch
            {
                // Không tìm thấy
            }
        }

        throw new CommandException("element_not_found",
            $"Phần tử '{item.Id}' không còn tồn tại trong cửa sổ; hãy gọi lại ui.find hoặc ui.tree.");
    }

    private static string TruncateClean(string? raw, int maxLen)
    {
        if (string.IsNullOrEmpty(raw)) return "";
        string clean = CanonicalJson.SanitizeString(raw).Trim();
        if (clean.Length > maxLen)
            return clean.Substring(0, maxLen) + "…";
        return clean;
    }
}
