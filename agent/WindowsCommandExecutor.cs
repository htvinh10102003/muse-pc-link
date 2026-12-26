using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;
using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Thực thi toàn bộ method trong SPEC.md (gồm input.paste, ui.act, ui.ocr và guarded sequence),
/// nối trực tiếp vào ICommandExecutor của MusePcAgent.Core.CommandProcessor.
/// Lệnh hành động giao diện mặc định chờ quiescence tối đa ~800ms rồi trả kèm snapshot_text
/// compact + status_diff. v1.2.1: cùng cửa sổ/app và thay đổi ít -> snapshot_mode="diff"
/// chỉ gửi dòng thay đổi; đổi giao diện/thay đổi lớn/lần đầu -> "full" tối đa 60 dòng.
/// Tham số snapshot: "full"|"diff"|"none" (hoặc false) để ép chế độ; mặc định tự động.
/// </summary>
internal sealed class WindowsCommandExecutor : MusePcAgent.Core.ICommandExecutor
{
    private const int MaxFileReadBytes = 1024 * 1024; // 1 MB
    private const int MaxFileListEntries = 1000;
    private const int MaxClipboardChars = 100_000;
    private const int MaxShellStreamBytes = 64 * 1024; // 64 KB mỗi luồng stdout/stderr
    private const int MaxTypeChunkChars = 20;

    private readonly SessionManager _sessions;
    private readonly AgentConfig _config;
    private readonly WindowsPolicyFacts _facts;
    private readonly PolicyEngine _policy;
    private readonly UiAutomationService _ui;
    private readonly ScreenCaptureService _capture;
    private readonly OcrService _ocr;
    private readonly ProcessTracker _processes;
    private readonly SyntheticInputGuard _inputGuard;
    private readonly AuditLogger _audit;
    private readonly MacroStore _macros;
    private readonly JobManager _jobs;
    private readonly Func<bool> _isKeepAwakeActive;
    private readonly Func<string?> _getTailnetIp;
    private readonly Dictionary<string, SnapshotDiff.State> _lastSnapshotBySession = new(StringComparer.Ordinal);
    private readonly object _snapshotLock = new();
    private readonly Stopwatch _uptime = Stopwatch.StartNew();

    public WindowsCommandExecutor(
        SessionManager sessions,
        AgentConfig config,
        WindowsPolicyFacts facts,
        PolicyEngine policy,
        UiAutomationService ui,
        ScreenCaptureService capture,
        OcrService ocr,
        ProcessTracker processes,
        SyntheticInputGuard inputGuard,
        AuditLogger audit,
        MacroStore macros,
        Func<string?> getTailnetIp,
        JobManager? jobs = null,
        Func<bool>? isKeepAwakeActive = null)
    {
        _sessions = sessions;
        _config = config;
        _facts = facts;
        _policy = policy;
        _ui = ui;
        _capture = capture;
        _ocr = ocr;
        _processes = processes;
        _inputGuard = inputGuard;
        _audit = audit;
        _macros = macros;
        _getTailnetIp = getTailnetIp;
        _jobs = jobs ?? new JobManager();
        _isKeepAwakeActive = isKeepAwakeActive ?? (() => false);
    }

    private static readonly HashSet<string> ActionMethods = new(StringComparer.Ordinal)
    {
        "window.focus", "ui.invoke", "ui.set_value", "ui.click_element", "ui.act",
        "input.click", "input.type", "input.paste", "input.hotkey", "input.scroll",
        "input.sequence", "macro.run", "app.launch",
    };

    public ExecResult Execute(string method, JsonObject prms, ExecContext ctx, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (method != "system.status" && (_sessions.IsLocked || Win32Native.IsWorkstationLocked()))
            throw new CommandException("locked", "Máy đang khóa màn hình; không thực thi lệnh điều khiển.");

        // Lớp cưỡng chế thứ hai cho giới hạn phiên (scope/chỉ đọc): CommandProcessor đã kiểm ở
        // tầng policy, executor kiểm lại ngay trước khi chạy để không đường nào lách được.
        if (method != "system.status" &&
            SessionRestrictionPolicy.Check(method, prms, ctx.Restrictions ?? _sessions.Active?.Restrictions, _facts)
                is PolicyDecision restricted)
            throw new CommandException("policy_denied", restricted.Reason);

        string? snapshotMode = ParseSnapshotMode(prms);
        bool wantSnapshot = ActionMethods.Contains(method) && snapshotMode != "none";
        UiStateCapture? before = wantSnapshot ? CaptureUiState(ct) : null;

        ExecResult result = Dispatch(method, prms, ctx, ct);

        if (result.Result is JsonObject resultObj)
        {
            if (!wantSnapshot && ActionMethods.Contains(method))
            {
                resultObj.Remove("snapshot_text");
                resultObj.Remove("status_diff");
            }
            else if (wantSnapshot)
            {
                try
                {
                    WaitForQuiescence(800, ct);
                    UiStateCapture after = CaptureUiState(ct);
                    string rawText = resultObj["snapshot_text"]?.GetValue<string>() ?? after.SnapshotText ?? "";
                    SnapshotDiff.State? previous;
                    lock (_snapshotLock)
                        _lastSnapshotBySession.TryGetValue(ctx.SessionId, out previous);
                    // Ưu tiên trạng thái phiên (lần gửi gần nhất) hơn ảnh chụp ngay trước lệnh:
                    // AI đã có full của màn hình này rồi thì chỉ cần phần thay đổi.
                    var decision = SnapshotDiff.Decide(
                        previous ?? (before is null ? null
                            : new SnapshotDiff.State(before.ForegroundHwnd, before.ForegroundProcess,
                                before.ForegroundTitle, SnapshotDiff.CleanLines(before.SnapshotText))),
                        after.ForegroundHwnd, after.ForegroundProcess, after.ForegroundTitle,
                        rawText, snapshotMode);
                    lock (_snapshotLock)
                        _lastSnapshotBySession[ctx.SessionId] = decision.NewState;
                    resultObj["snapshot_text"] = decision.Text;
                    resultObj["snapshot_mode"] = decision.Mode;
                    resultObj["snapshot_added_count"] = decision.AddedCount;
                    resultObj["snapshot_removed_count"] = decision.RemovedCount;
                    resultObj["status_diff"] = BuildStatusDiff(before, after, decision);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    // Snapshot phụ thất bại không được làm hỏng kết quả lệnh chính
                }
            }
        }

        return result;
    }

    private ExecResult Dispatch(string method, JsonObject prms, ExecContext ctx, CancellationToken ct)
    {
        return method switch
        {
            "system.status" => ExecResult.Done(ExecSystemStatus()),
            "window.list" => ExecResult.Done(ExecWindowList()),
            "ui.tree" => ExecResult.Done(ExecUiTree(prms, ct)),
            "ui.find" => ExecResult.Done(ExecUiFind(prms, ct)),
            "ui.ocr" => ExecResult.Done(ExecUiOcr(prms, ct)),
            "screen.capture" => ExecResult.Done(ExecScreenCapture(prms, ct)),
            "window.focus" => ExecResult.Done(ExecWindowFocus(prms)),
            "ui.invoke" => ExecResult.Done(ExecUiInvoke(prms, ctx, ct)),
            "ui.set_value" => ExecResult.Done(ExecUiSetValue(prms, ctx, ct)),
            "ui.click_element" => ExecResult.Done(ExecUiClickElement(prms, ctx)),
            "ui.act" => ExecResult.Done(ExecUiAct(prms, ctx, ct)),
            "input.click" => ExecResult.Done(ExecInputClick(prms, ctx)),
            "input.type" => ExecInputType(prms, ct),
            "input.paste" => ExecResult.Done(ExecInputPaste(prms, ct)),
            "input.hotkey" => ExecResult.Done(ExecInputHotkey(prms)),
            "input.scroll" => ExecResult.Done(ExecInputScroll(prms)),
            "input.sequence" => ExecInputSequence(prms, ctx, ct),
            "app.launch" => ExecResult.Done(ExecAppLaunch(prms)),
            "clipboard.write" => ExecResult.Done(ExecClipboardWrite(prms)),
            "clipboard.read" => ExecResult.Done(ExecClipboardRead()),
            "file.list" => ExecResult.Done(ExecFileList(prms, ct)),
            "file.read" => ExecResult.Done(ExecFileRead(prms, ct)),
            "file.search" => ExecResult.Done(ExecFileSearch(prms, ct)),
            "file.write" => ExecResult.Done(ExecFileWrite(prms, ctx, ct)),
            "file.patch" => ExecResult.Done(ExecFilePatch(prms, ctx, ct)),
            "macro.save" => ExecResult.Done(ExecMacroSave(prms)),
            "macro.list" => ExecResult.Done(ExecMacroList()),
            "macro.run" => ExecMacroRun(prms, ctx, ct),
            "macro.delete" => ExecResult.Done(ExecMacroDelete(prms)),
            "macro.export" => ExecResult.Done(ExecMacroExport(prms)),
            "macro.import" => ExecResult.Done(ExecMacroImport(prms)),
            "file.delete" => ExecResult.Done(ExecFileDelete(prms)),
            "file.move" => ExecResult.Done(ExecFileMove(prms, ctx)),
            "file.mkdir" => ExecResult.Done(ExecFileMkdir(prms)),
            "shell.exec" => ExecResult.Done(ExecShellExec(prms, ct)),
            "job.start" => ExecResult.Done(ExecJobStart(prms, ctx)),
            "job.status" => ExecResult.Done(_jobs.Status(P.Str(prms, "job_id"), P.Long(prms, "offset"))),
            "job.cancel" => ExecResult.Done(_jobs.Cancel(P.Str(prms, "job_id"))),
            "doc.read" => ExecResult.Done(ExecDocRead(prms, ct)),
            "system.shutdown" => ExecResult.Done(ExecSystemShutdown(prms)),
            _ => throw new CommandException("unknown_method", "Lệnh không được hỗ trợ: " + method),
        };
    }

    // =========================================================================
    // Snapshot piggyback + quiescence cho lệnh hành động
    // =========================================================================

    private sealed record UiStateCapture(
        long ForegroundHwnd,
        string ForegroundTitle,
        string ForegroundProcess,
        string? SnapshotText);

    private UiStateCapture CaptureUiState(CancellationToken ct)
    {
        IntPtr fg = Win32Native.GetForegroundWindow();
        long hwnd = fg.ToInt64();
        string title = fg != IntPtr.Zero
            ? SensitiveTextMasker.Mask(CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(fg)))
            : "";
        string proc = fg != IntPtr.Zero ? Win32Native.GetProcessNameSafe(Win32Native.GetWindowPid(fg)) : "";
        string? snapshot = _ui.BuildCompactSnapshotText(
            fg, UiTreeFormatter.DefaultActionSnapshotMaxLines, ct);
        return new UiStateCapture(hwnd, title, proc, snapshot);
    }

    private static string? ParseSnapshotMode(JsonObject prms)
    {
        if (prms["snapshot"] is null) return null;
        if (P.Bool(prms, "snapshot") == false) return "none";
        string? mode = P.Str(prms, "snapshot")?.Trim().ToLowerInvariant();
        return mode switch
        {
            null or "" or "auto" => null,
            "full" or "diff" or "none" => mode,
            _ => throw new CommandException("bad_params",
                "Tham số snapshot chỉ nhận \"full\", \"diff\", \"none\" hoặc false."),
        };
    }

    private static JsonObject BuildStatusDiff(UiStateCapture? before, UiStateCapture after, SnapshotDiff.Result decision)
    {
        static JsonObject FgJson(UiStateCapture? s) => s is null
            ? new JsonObject()
            : new JsonObject
            {
                ["hwnd"] = s.ForegroundHwnd,
                ["title"] = s.ForegroundTitle,
                ["process"] = s.ForegroundProcess,
            };

        // Bỏ tiền tố #eNNN/#oNNN khi so sánh: id đăng ký mới mỗi lần chụp nên luôn khác nhau,
        // diff phải phản ánh nội dung giao diện thay đổi, không phải id thay đổi.
        static string NormalizeLine(string line)
        {
            int space = line.IndexOf(' ');
            return line.StartsWith('#') && space > 0 ? line.Substring(space + 1) : line;
        }

        var beforeLines = new HashSet<string>(
            (before?.SnapshotText ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(NormalizeLine),
            StringComparer.Ordinal);
        var afterRawLines = (after.SnapshotText ?? "")
            .Split('\n', StringSplitOptions.RemoveEmptyEntries);
        var afterSet = new HashSet<string>(afterRawLines.Select(NormalizeLine), StringComparer.Ordinal);

        int addedCount = afterRawLines.Count(l => !beforeLines.Contains(NormalizeLine(l)));
        int removedCount = beforeLines.Count(l => !afterSet.Contains(l));

        // Không lặp snapshot_added nữa: dòng mới đã nằm trong snapshot_text (diff/full),
        // status_diff chỉ giữ thông tin cửa sổ + cờ không đổi để tiết kiệm token.
        var diff = new JsonObject
        {
            ["foreground_changed"] = before is null || before.ForegroundHwnd != after.ForegroundHwnd,
            ["snapshot_unchanged"] = addedCount == 0 && removedCount == 0,
        };
        if (decision.Mode == "full")
        {
            diff["foreground_before"] = FgJson(before);
            diff["foreground_after"] = FgJson(after);
        }
        return diff;
    }

    /// <summary>
    /// Chờ giao diện lắng (quiescence) tối đa maxMs: mẫu (foreground hwnd/title, focus/caret/menu-owner
    /// của thread foreground qua GetGUIThreadInfo) ổn định liên tục ~160ms thì dừng sớm.
    /// </summary>
    private static void WaitForQuiescence(int maxMs, CancellationToken ct)
    {
        if (maxMs <= 0) return;
        var sw = Stopwatch.StartNew();
        string prev = SampleUiActivity();
        long lastChangeMs = 0;

        while (sw.ElapsedMilliseconds < maxMs)
        {
            if (ct.WaitHandle.WaitOne(40))
                ct.ThrowIfCancellationRequested();

            string now = SampleUiActivity();
            if (!string.Equals(now, prev, StringComparison.Ordinal))
            {
                prev = now;
                lastChangeMs = sw.ElapsedMilliseconds;
            }
            else if (sw.ElapsedMilliseconds - lastChangeMs >= 160 && sw.ElapsedMilliseconds >= 160)
            {
                break;
            }
        }
    }

    private static string SampleUiActivity()
    {
        IntPtr fg = Win32Native.GetForegroundWindow();
        if (fg == IntPtr.Zero) return "none";
        string title = Win32Native.GetWindowTitle(fg);
        uint threadId = Win32Native.GetWindowThreadProcessId(fg, out _);
        var info = new Win32Native.GUITHREADINFO
        {
            cbSize = (uint)Marshal.SizeOf<Win32Native.GUITHREADINFO>(),
        };
        long focus = 0, caret = 0, menuOwner = 0;
        try
        {
            if (Win32Native.GetGUIThreadInfo(threadId, ref info))
            {
                focus = info.hwndFocus.ToInt64();
                caret = info.hwndCaret.ToInt64();
                menuOwner = info.hwndMenuOwner.ToInt64();
            }
        }
        catch
        {
            // Chỉ dùng foreground/title làm mẫu
        }
        return $"{fg.ToInt64()}|{title}|{focus}|{caret}|{menuOwner}";
    }

    // =========================================================================
    // 1. Quan sát (system.status, window.list, ui.tree, screen.capture)
    // =========================================================================

    private JsonObject ExecSystemStatus()
    {
        bool locked = _sessions.IsLocked || Win32Native.IsWorkstationLocked();
        var primary = Screen.PrimaryScreen?.Bounds ?? new Rectangle(0, 0, Win32Native.GetSystemMetrics(0), Win32Native.GetSystemMetrics(1));
        int scaling = Win32Native.GetScalingPercentForWindow(IntPtr.Zero);

        JsonObject? fgObj = null;
        if (!locked)
        {
            IntPtr fg = Win32Native.GetForegroundWindow();
            if (fg != IntPtr.Zero)
            {
                int pid = Win32Native.GetWindowPid(fg);
                fgObj = new JsonObject
                {
                    ["hwnd"] = fg.ToInt64(),
                    ["title"] = SensitiveTextMasker.Mask(CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(fg))),
                    ["process"] = Win32Native.GetProcessNameSafe(pid),
                };
            }
        }

        string stateName = locked && !_sessions.IsLocked ? "locked" : _sessions.StateName;
        var restrictions = _sessions.CurrentRestrictions;
        var monitors = ListMonitors();
        var monitorsJson = new JsonArray();
        foreach (var m in monitors) monitorsJson.Add(m.ToJson());

        return new JsonObject
        {
            ["machine"] = Environment.MachineName,
            ["agent_version"] = AppPaths.AgentVersion,
            ["session_state"] = stateName,
            ["locked"] = locked,
            ["scope"] = new JsonArray(restrictions.ScopeFolders
                .Select(f => (JsonNode)JsonValue.Create(f)).ToArray()),
            ["read_only"] = restrictions.ReadOnly,
            ["monitors"] = monitorsJson,
            ["screen"] = new JsonObject
            {
                ["width"] = primary.Width,
                ["height"] = primary.Height,
                ["scaling_percent"] = scaling,
            },
            ["foreground"] = fgObj,
            ["ocr"] = OcrService.StatusJson(),
            ["tailnet_ip"] = _getTailnetIp(),
            ["keep_awake"] = _isKeepAwakeActive(),
            ["keep_awake_enabled"] = _config.KeepAwake,
            ["jobs_running"] = _jobs.RunningCount,
            ["port"] = _config.Port,
            ["uptime_s"] = (long)_uptime.Elapsed.TotalSeconds,
        };
    }

    /// <summary>Danh sách màn hình vật lý (index, bounds, primary, scaling nếu lấy được) cho status/capture.</summary>
    internal static IReadOnlyList<MonitorInfo> ListMonitors()
    {
        var result = new List<MonitorInfo>();
        try
        {
            var screens = Screen.AllScreens;
            for (int i = 0; i < screens.Length; i++)
            {
                var b = screens[i].Bounds;
                int? scaling = Win32Native.GetScalingPercentForPoint(
                    b.Left + Math.Max(0, b.Width / 2), b.Top + Math.Max(0, b.Height / 2));
                result.Add(new MonitorInfo(i, b.X, b.Y, b.Width, b.Height, screens[i].Primary, scaling));
            }
        }
        catch
        {
            // Rơi xuống fallback màn hình chính bên dưới.
        }
        if (result.Count == 0)
        {
            var primary = Screen.PrimaryScreen?.Bounds ?? new Rectangle(0, 0, 1920, 1080);
            result.Add(new MonitorInfo(0, primary.X, primary.Y, primary.Width, primary.Height, true,
                Win32Native.GetScalingPercentForWindow(IntPtr.Zero)));
        }
        return result;
    }

    private static JsonObject ExecWindowList()
    {
        IntPtr fg = Win32Native.GetForegroundWindow();
        var arr = new JsonArray();

        Win32Native.EnumWindows((hwnd, _) =>
        {
            if (!Win32Native.IsWindowVisible(hwnd)) return true;
            if (Win32Native.IsWindowCloaked(hwnd)) return true;

            long exStyle = Win32Native.GetWindowLongVal(hwnd, Win32Native.GWL_EXSTYLE);
            bool isAppWindow = (exStyle & Win32Native.WS_EX_APPWINDOW) != 0;
            bool isToolWindow = (exStyle & Win32Native.WS_EX_TOOLWINDOW) != 0;
            if (isToolWindow && !isAppWindow) return true;

            string title = CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(hwnd)).Trim();
            if (string.IsNullOrEmpty(title) && !isAppWindow) return true;

            var rect = Win32Native.GetVisibleWindowBounds(hwnd);
            if (!Win32Native.IsIconic(hwnd) && (rect.Width <= 0 || rect.Height <= 0)) return true;

            string cls = Win32Native.GetWindowClass(hwnd);
            if (cls is "Progman" or "WorkerW" or "Shell_TrayWnd" or "Shell_SecondaryTrayWnd")
                return true;

            int pid = Win32Native.GetWindowPid(hwnd);
            if (pid == Environment.ProcessId && string.IsNullOrEmpty(title))
                return true;

            string proc = Win32Native.GetProcessNameSafe(pid);
            bool elevated = Win32Native.IsProcessElevated(pid);

            arr.Add(new JsonObject
            {
                ["hwnd"] = hwnd.ToInt64(),
                ["title"] = SensitiveTextMasker.Mask(title),
                ["process"] = proc,
                ["pid"] = pid,
                ["rect"] = new JsonObject
                {
                    ["x"] = rect.Left,
                    ["y"] = rect.Top,
                    ["w"] = rect.Width,
                    ["h"] = rect.Height,
                },
                ["elevated"] = elevated,
                ["foreground"] = hwnd == fg,
            });
            return true;
        }, IntPtr.Zero);

        return new JsonObject
        {
            ["windows"] = arr,
            ["count"] = arr.Count,
        };
    }

    private JsonObject ExecUiTree(JsonObject prms, CancellationToken ct)
    {
        IntPtr hwnd = ParseOptionalHwnd(prms, "hwnd");
        string detail = UiTreeFormatter.NormalizeDetail(P.Str(prms, "detail"));
        string format = UiTreeFormatter.NormalizeFormat(P.Str(prms, "format"));
        return _ui.BuildTree(hwnd, detail, format, ct);
    }

    private JsonObject ExecUiFind(JsonObject prms, CancellationToken ct)
    {
        IntPtr hwnd = ParseOptionalHwnd(prms, "hwnd");
        string? query = P.Str(prms, "query");
        if (string.IsNullOrWhiteSpace(query))
            throw new CommandException("bad_params", "Thiếu tham số query.");

        // Mặc định tối đa 5 kết quả khớp nhất (trần 20) để tiết kiệm token.
        int maxResults = UiFindRanker.NormalizeMaxResults(
            prms["max_results"] is null ? null : P.Long(prms, "max_results")
                ?? throw new CommandException("bad_params", "max_results phải là số nguyên dương."));

        return _ui.FindElements(hwnd, query, maxResults, _capture.Store, ct);
    }

    private JsonObject ExecUiOcr(JsonObject prms, CancellationToken ct)
    {
        IntPtr hwnd = ParseOptionalHwnd(prms, "hwnd");
        string format = UiTreeFormatter.NormalizeFormat(P.Str(prms, "format"));
        return _ocr.Recognize(hwnd, format, ct);
    }

    private JsonObject ExecScreenCapture(JsonObject prms, CancellationToken ct)
    {
        IntPtr hwnd = ParseOptionalHwnd(prms, "hwnd");
        long? rawMaxWidth = null;
        if (prms["max_width"] is not null)
        {
            rawMaxWidth = P.Long(prms, "max_width")
                ?? throw new CommandException("bad_params", "max_width phải là số nguyên dương (320..1920).");
        }
        // Mặc định max_width 1024 (CaptureCoordinateMapper.DefaultMaxWidth), JPEG Q63 trong service.
        int maxWidth = CaptureCoordinateMapper.NormalizeMaxWidth(rawMaxWidth);

        bool includeElements = false;
        if (prms["include_elements"] is not null)
        {
            includeElements = P.Bool(prms, "include_elements")
                ?? throw new CommandException("bad_params", "include_elements phải là kiểu boolean.");
        }

        bool force = false;
        if (prms["force"] is not null)
        {
            force = P.Bool(prms, "force")
                ?? throw new CommandException("bad_params", "force phải là kiểu boolean.");
        }

        // Đa màn hình + crop (v1.3.0): monitor_index chọn màn hình, crop_rect cắt vùng theo
        // tọa độ pixel vật lý tương đối với màn hình được chọn. Không truyền -> như cũ.
        long? monitorIndex = null;
        if (prms["monitor_index"] is not null)
        {
            monitorIndex = P.Long(prms, "monitor_index")
                ?? throw new CommandException("bad_params", "monitor_index phải là số nguyên >= 0 (xem system.status.monitors).");
            if (monitorIndex < 0)
                throw new CommandException("bad_params", "monitor_index phải là số nguyên >= 0 (xem system.status.monitors).");
        }
        var crop = CaptureGeometry.TryParseCropRect(prms, out var cropErr);
        if (crop is null && cropErr.Length > 0)
            throw new CommandException("bad_params", cropErr);
        if (hwnd != IntPtr.Zero && (monitorIndex is not null || crop is not null))
            throw new CommandException("bad_params",
                "Không dùng hwnd chung với monitor_index/crop_rect: chụp cửa sổ (hwnd) hoặc chụp màn hình/vùng cắt (monitor_index/crop_rect).");

        Rectangle? regionRect = null;
        int? regionScaling = null;
        int? resolvedMonitorIndex = null;
        if (monitorIndex is not null || crop is not null)
        {
            var resolved = CaptureGeometry.Resolve(ListMonitors(), monitorIndex, crop, out var resolveErr)
                ?? throw new CommandException("bad_params", resolveErr);
            regionRect = new Rectangle(resolved.X, resolved.Y, resolved.Width, resolved.Height);
            regionScaling = resolved.Monitor.ScalingPercent;
            resolvedMonitorIndex = resolved.Monitor.Index;
        }

        return _capture.Capture(
            hwnd,
            maxWidth,
            force,
            includeElements,
            includeElements
                ? (capItem, scaled) => _ui.CollectCaptureElements(capItem, scaled, ct)
                : null,
            captureId => _ui.Snapshots.HasMarks(captureId),
            ct,
            out _,
            regionRect: regionRect,
            regionScalingPercent: regionScaling,
            monitorIndex: resolvedMonitorIndex,
            cropRect: crop);
    }

    // =========================================================================
    // 2. Điều khiển cửa sổ & UIA (window.focus, ui.invoke, ui.set_value)
    // =========================================================================

    private JsonObject ExecWindowFocus(JsonObject prms)
    {
        long rawHwnd = P.Long(prms, "hwnd") ?? throw new CommandException("bad_params", "Thiếu tham số hwnd.");
        IntPtr hwnd = new(rawHwnd);
        if (hwnd == IntPtr.Zero || !Win32Native.IsWindow(hwnd))
            throw new CommandException("window_not_found", "Cửa sổ không tồn tại: " + rawHwnd);

        int pid = Win32Native.GetWindowPid(hwnd);
        if (pid == Environment.ProcessId)
            throw new CommandException("policy_denied", "Không được focus vào cửa sổ của chính Muse PC Link.");

        _inputGuard.RunSynthetic(() =>
        {
            if (Win32Native.IsIconic(hwnd))
                Win32Native.ShowWindow(hwnd, Win32Native.SW_RESTORE);

            if (!Win32Native.SetForegroundWindow(hwnd))
            {
                // Nối tạm thread input với cửa sổ foreground hiện tại để Windows cho phép chuyển focus hợp lệ
                IntPtr curFg = Win32Native.GetForegroundWindow();
                uint curThread = Win32Native.GetCurrentThreadId();
                uint fgThread = curFg != IntPtr.Zero ? Win32Native.GetWindowThreadProcessId(curFg, out _) : 0;
                bool attached = false;
                try
                {
                    if (fgThread != 0 && fgThread != curThread)
                        attached = Win32Native.AttachThreadInput(curThread, fgThread, true);
                    Win32Native.BringWindowToTop(hwnd);
                    Win32Native.SetForegroundWindow(hwnd);
                }
                finally
                {
                    if (attached)
                        Win32Native.AttachThreadInput(curThread, fgThread, false);
                }
            }
        });

        // Chờ tối đa 300ms xác nhận foreground thực sự đã đổi
        bool focused = false;
        for (int i = 0; i < 12; i++)
        {
            IntPtr nowFg = Win32Native.GetForegroundWindow();
            if (nowFg == hwnd || (nowFg != IntPtr.Zero && Win32Native.GetAncestor(nowFg, Win32Native.GA_ROOTOWNER) == hwnd))
            {
                focused = true;
                break;
            }
            Thread.Sleep(25);
        }

        if (!focused)
        {
            if (Win32Native.IsProcessElevated(pid))
                throw new CommandException("target_elevated", "Không thể focus cửa sổ đang chạy quyền quản trị (elevated).");
            throw new CommandException("focus_failed", "Không chuyển được cửa sổ lên foreground.");
        }

        return new JsonObject
        {
            ["hwnd"] = hwnd.ToInt64(),
            ["title"] = CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(hwnd)),
            ["focused"] = true,
        };
    }

    private JsonObject ExecUiInvoke(JsonObject prms, ExecContext ctx, CancellationToken ct)
    {
        string? elementId = P.Str(prms, "element_id");
        if (string.IsNullOrWhiteSpace(elementId))
            throw new CommandException("bad_params", "Thiếu tham số element_id.");
        return _ui.InvokeElement(elementId, ctx, ct);
    }

    private JsonObject ExecUiSetValue(JsonObject prms, ExecContext ctx, CancellationToken ct)
    {
        string? elementId = P.Str(prms, "element_id");
        string? value = P.Str(prms, "value");
        if (string.IsNullOrWhiteSpace(elementId) || value is null)
            throw new CommandException("bad_params", "Thiếu tham số element_id hoặc value.");
        return _ui.SetElementValue(elementId, value, ctx, ct);
    }

    private JsonObject ExecUiClickElement(JsonObject prms, ExecContext ctx)
    {
        string? elementId = P.Str(prms, "element_id");
        if (string.IsNullOrWhiteSpace(elementId))
            throw new CommandException("bad_params", "Thiếu tham số element_id.");

        string button = (P.Str(prms, "button") ?? "left").ToLowerInvariant();
        bool isDouble = P.Bool(prms, "double") ?? false;
        if (button is not ("left" or "right" or "middle"))
            throw new CommandException("bad_params", "button phải là left, right hoặc middle.");

        var item = _ui.GetClickElementTarget(elementId);
        if (!ctx.ConfirmedByUser && ElementNameClassifier.IsMoneyOrDelete(item.Name, out var kw))
        {
            throw new CommandException("policy_denied",
                $"Phần tử \"{item.Name}\" mang nghĩa nhạy cảm ({kw}) và cần xác nhận của người dùng.");
        }

        int physX = item.BoundingRect.Left + item.BoundingRect.Width / 2;
        int physY = item.BoundingRect.Top + item.BoundingRect.Height / 2;

        IntPtr rootHwnd = ValidatePointTarget(physX, physY);
        if (rootHwnd != item.Hwnd &&
            Win32Native.GetAncestor(rootHwnd, Win32Native.GA_ROOTOWNER) != item.Hwnd &&
            Win32Native.GetWindowPid(rootHwnd) != item.Pid)
        {
            throw new CommandException("target_changed",
                "Điểm tâm phần tử đang bị cửa sổ khác che khuất; hãy focus cửa sổ đích trước khi click-element.");
        }

        PerformMouseClick(physX, physY, button, isDouble);

        return new JsonObject
        {
            ["element_id"] = elementId,
            ["name"] = SensitiveTextMasker.Mask(item.Name),
            ["control_type"] = item.ControlType,
            ["x"] = physX,
            ["y"] = physY,
            ["button"] = button,
            ["double"] = isDouble,
            ["hwnd"] = item.Hwnd.ToInt64(),
            ["target_hwnd"] = rootHwnd.ToInt64(),
        };
    }

    private JsonObject ExecUiAct(JsonObject prms, ExecContext ctx, CancellationToken ct)
    {
        string elementId = UiRefUtil.NormalizeId(P.Str(prms, "element_id"));
        long? mark = prms["mark"] is null ? null : P.Long(prms, "mark");
        if (string.IsNullOrEmpty(elementId) && (mark is null || mark.Value < 1))
            throw new CommandException("bad_params", "Phải truyền element_id hoặc mark (>= 1).");

        string op = (P.Str(prms, "op") ?? "click").Trim().ToLowerInvariant();
        if (op is not ("click" or "invoke" or "set_value"))
            throw new CommandException("bad_params", "op phải là click, invoke hoặc set_value.");

        string? value = P.Str(prms, "value");
        if (op == "set_value" && value is null)
            throw new CommandException("bad_params", "op='set_value' bắt buộc truyền tham số value.");

        string button = (P.Str(prms, "button") ?? "left").ToLowerInvariant();
        if (button is not ("left" or "right" or "middle"))
            throw new CommandException("bad_params", "button phải là left, right hoặc middle.");
        bool isDouble = P.Bool(prms, "double") ?? false;

        UiSnapshotItem? item = !string.IsNullOrEmpty(elementId)
            ? _ui.Snapshots.TryGet(elementId)
            : _ui.Snapshots.TryGetByMark((int)mark!.Value, P.Str(prms, "capture_id"));
        string requestedRef = !string.IsNullOrEmpty(elementId) ? elementId : "#" + mark!.Value;

        var result = _ui.ActElement(
            requestedRef,
            item,
            op,
            value,
            button,
            isDouble,
            ctx,
            validatePoint: ValidatePointTarget,
            performClick: PerformMouseClick,
            ct);
        if (mark is not null)
            result["mark"] = mark.Value;
        return result;
    }

    // =========================================================================
    // 3. Chuột & bàn phím (input.click, input.type, input.hotkey, input.scroll)
    // =========================================================================

    private JsonObject ExecInputClick(JsonObject prms, ExecContext ctx)
    {
        string button = (P.Str(prms, "button") ?? "left").ToLowerInvariant();
        bool isDouble = P.Bool(prms, "double") ?? false;
        if (button is not ("left" or "right" or "middle"))
            throw new CommandException("bad_params", "button phải là left, right hoặc middle.");

        // Click theo mark Set-of-Mark của lần screen.capture(include_elements=true) gần nhất.
        if (prms["mark"] is not null)
        {
            long mark = P.Long(prms, "mark")
                ?? throw new CommandException("bad_params", "mark phải là số nguyên dương (>= 1).");
            if (mark < 1)
                throw new CommandException("bad_params", "mark phải là số nguyên dương (>= 1).");

            var item = _ui.Snapshots.TryGetByMark((int)mark, P.Str(prms, "capture_id"));
            if (item is null)
            {
                string? fresh = _ui.BuildCompactSnapshotText(
                    IntPtr.Zero, UiTreeFormatter.DefaultActionSnapshotMaxLines, CancellationToken.None);
                throw UiActVerifier.MakeStale(
                    $"Mark #{mark} không tồn tại hoặc đã hết hạn 5 phút. {UiActVerifier.StaleRefHintVi}",
                    string.IsNullOrEmpty(fresh) ? null : JsonValue.Create(fresh));
            }
            if (item.IsPassword)
                throw new CommandException("policy_denied", "Không được click vào ô mật khẩu.");
            if (!ctx.ConfirmedByUser && ElementNameClassifier.IsMoneyOrDelete(item.Name, out var kw))
            {
                throw new CommandException("policy_denied",
                    $"Phần tử [mark #{mark}] \"{item.Name}\" chứa từ khóa nhạy cảm ({kw}) và cần xác nhận của người dùng.");
            }
            if (item.BoundingRect.Width <= 0 || item.BoundingRect.Height <= 0)
                throw UiActVerifier.MakeStale(
                    $"Mark #{mark} không còn vùng hiển thị hợp lệ. {UiActVerifier.StaleRefHintVi}");

            int markX = item.BoundingRect.Left + item.BoundingRect.Width / 2;
            int markY = item.BoundingRect.Top + item.BoundingRect.Height / 2;
            IntPtr markRoot = ValidatePointTarget(markX, markY);
            if (markRoot != item.Hwnd &&
                Win32Native.GetAncestor(markRoot, Win32Native.GA_ROOTOWNER) != item.Hwnd &&
                Win32Native.GetWindowPid(markRoot) != item.Pid)
            {
                throw new CommandException("target_changed",
                    "Điểm tâm phần tử đang bị cửa sổ khác che khuất; hãy focus cửa sổ đích trước khi click theo mark.");
            }

            PerformMouseClick(markX, markY, button, isDouble);
            return new JsonObject
            {
                ["mark"] = mark,
                ["element_id"] = item.Id,
                ["name"] = SensitiveTextMasker.Mask(item.Name),
                ["x"] = markX,
                ["y"] = markY,
                ["button"] = button,
                ["double"] = isDouble,
                ["target_hwnd"] = markRoot.ToInt64(),
            };
        }

        double rawX = P.Double(prms, "x") ?? throw new CommandException("bad_params", "Thiếu tọa độ x.");
        double rawY = P.Double(prms, "y") ?? throw new CommandException("bad_params", "Thiếu tọa độ y.");
        string? captureId = P.Str(prms, "capture_id");
        long? hwndParam = P.Long(prms, "hwnd");

        Point phys;
        if (!string.IsNullOrEmpty(captureId))
        {
            phys = _capture.MapImagePointToPhysical(captureId, rawX, rawY);
        }
        else if (hwndParam is long h && h != 0)
        {
            IntPtr hwnd = new(h);
            if (!Win32Native.IsWindow(hwnd))
                throw new CommandException("window_not_found", "Không tìm thấy cửa sổ hwnd=" + h);
            var bounds = Win32Native.GetVisibleWindowBounds(hwnd);
            phys = new Point(bounds.Left + (int)Math.Round(rawX), bounds.Top + (int)Math.Round(rawY));
        }
        else
        {
            phys = new Point((int)Math.Round(rawX), (int)Math.Round(rawY));
        }

        IntPtr rootHwnd = ValidatePointTarget(phys.X, phys.Y);
        PerformMouseClick(phys.X, phys.Y, button, isDouble);

        return new JsonObject
        {
            ["x"] = phys.X,
            ["y"] = phys.Y,
            ["button"] = button,
            ["double"] = isDouble,
            ["target_hwnd"] = rootHwnd.ToInt64(),
        };
    }

    private void PerformMouseClick(int physX, int physY, string button, bool isDouble)
    {
        (uint downFlag, uint upFlag) = button switch
        {
            "right" => (Win32Native.MOUSEEVENTF_RIGHTDOWN, Win32Native.MOUSEEVENTF_RIGHTUP),
            "middle" => (Win32Native.MOUSEEVENTF_MIDDLEDOWN, Win32Native.MOUSEEVENTF_MIDDLEUP),
            _ => (Win32Native.MOUSEEVENTF_LEFTDOWN, Win32Native.MOUSEEVENTF_LEFTUP),
        };

        _inputGuard.RunSynthetic(() =>
        {
            Win32Native.SetCursorPos(physX, physY);
            Thread.Sleep(15);
            SendMouseFlags(downFlag, upFlag);
            if (isDouble)
            {
                Thread.Sleep(55);
                SendMouseFlags(downFlag, upFlag);
            }
        });

        Thread.Sleep(180);
    }

    private ExecResult ExecInputSequence(JsonObject prms, ExecContext ctx, CancellationToken ct) =>
        ExecSequenceCore(prms, ctx, ct);

    private ExecResult ExecSequenceCore(
        JsonObject prms, ExecContext ctx, CancellationToken ct,
        int maxSteps = SequenceRunner.MaxSteps,
        string confirmMethod = "input.sequence",
        JsonObject? confirmParams = null)
    {
        // Guarded sequence qua SequenceRunner của core: expect (inline/độc lập), wait_ui_idle,
        // guard foreground sau bước focus, policy kiểm lại từng bước, snapshot_text tại điểm gãy.
        // macro.run dùng chung đường này với giới hạn 50 bước và confirm_token gắn băm nội dung macro.
        return SequenceRunner.Execute(
            rawSequenceParams: prms,
            ctx: ctx,
            policy: _policy,
            runStep: (stepMethod, stepParams, stepCtx, stepCt) => stepMethod switch
            {
                "input.click" => ExecResult.Done(ExecInputClick(stepParams, stepCtx)),
                "input.type" => ExecInputType(stepParams, stepCt),
                "input.paste" => ExecResult.Done(ExecInputPaste(stepParams, stepCt)),
                "input.hotkey" => ExecResult.Done(ExecInputHotkey(stepParams)),
                "input.scroll" => ExecResult.Done(ExecInputScroll(stepParams)),
                "window.focus" => ExecResult.Done(ExecWindowFocus(stepParams)),
                "ui.act" => ExecResult.Done(ExecUiAct(stepParams, stepCtx, stepCt)),
                _ => throw new CommandException("bad_params", "Bước không hỗ trợ trong input.sequence: " + stepMethod),
            },
            waitStep: static (ms, stepCt) =>
            {
                if (ms <= 0) return;
                if (stepCt.WaitHandle.WaitOne(ms))
                    stepCt.ThrowIfCancellationRequested();
            },
            checkEnvironmentBeforeStep: () =>
            {
                if (_sessions.IsLocked || Win32Native.IsWorkstationLocked())
                    return (true, "locked", "Máy đang khóa màn hình; không thực thi tiếp chuỗi thao tác.");
                if (_inputGuard.DetectNewPhysicalInput())
                    _sessions.NotePhysicalInput();
                if (_sessions.IsPaused)
                    return (true, "paused", "Người dùng đang thao tác chuột/phím; Agent tạm dừng chuỗi thao tác.");
                return (false, "", "");
            },
            ct: ct,
            checkForegroundGuard: expectedHwnd =>
            {
                IntPtr fg = Win32Native.GetForegroundWindow();
                if (fg == IntPtr.Zero)
                    return new ForegroundGuardState(false, 0);
                IntPtr expected = new(expectedHwnd);
                // Khớp khi đúng cửa sổ, popup/dialog owned của nó, hoặc cửa sổ khác cùng tiến trình
                // (dialog của chính app không phải "popup lạ"); lệch sang app khác -> abort.
                bool matched = fg == expected ||
                               Win32Native.GetAncestor(fg, Win32Native.GA_ROOTOWNER) == expected ||
                               Win32Native.GetWindow(fg, Win32Native.GW_OWNER) == expected ||
                               Win32Native.GetWindowPid(fg) == Win32Native.GetWindowPid(expected);
                return new ForegroundGuardState(
                    matched,
                    fg.ToInt64(),
                    Win32Native.GetProcessNameSafe(Win32Native.GetWindowPid(fg)),
                    CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(fg)));
            },
            waitUiIdle: (maxMs, stepCt) => WaitForQuiescence(maxMs, stepCt),
            evaluateExpect: (expect, stepCt) => EvaluateExpect(expect, stepCt),
            captureBreakSnapshot: () => _ui.BuildCompactSnapshotText(
                IntPtr.Zero, UiTreeFormatter.DefaultActionSnapshotMaxLines, ct),
            maxSteps: maxSteps,
            confirmMethod: confirmMethod,
            confirmParams: confirmParams);
    }

    /// <summary>
    /// Kiểm tra điều kiện expect của guarded sequence, chờ tối đa timeout_ms:
    /// foreground_process/title đọc trực tiếp Win32; text_contains tìm trong snapshot compact
    /// của cửa sổ foreground (quét lại tối đa mỗi ~200ms, so khớp cả dạng bỏ dấu).
    /// </summary>
    private SequenceExpectCheckResult EvaluateExpect(SequenceExpectSpec expect, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        long lastTextScanMs = -1000;
        string? visibleText = null;
        SequenceExpectCheckResult last = new(false, "Điều kiện expect không thỏa mãn.");

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            IntPtr fg = Win32Native.GetForegroundWindow();
            string? proc = fg != IntPtr.Zero
                ? Win32Native.GetProcessNameSafe(Win32Native.GetWindowPid(fg))
                : null;
            string? title = fg != IntPtr.Zero
                ? CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(fg))
                : null;

            if (!string.IsNullOrEmpty(expect.TextContains) &&
                sw.ElapsedMilliseconds - lastTextScanMs >= 200)
            {
                lastTextScanMs = sw.ElapsedMilliseconds;
                visibleText = _ui.BuildCompactSnapshotText(fg, UiTreeFormatter.DefaultSemanticMaxNodes, ct) ?? "";
                // Bổ sung tiêu đề + dạng bỏ dấu để text_contains không dấu vẫn khớp nhãn/tiêu đề có dấu.
                visibleText += "\n" + (title ?? "") + "\n" + ElementNameClassifier.StripDiacritics(visibleText + "\n" + (title ?? ""));
            }

            var spec = string.IsNullOrEmpty(expect.TextContains)
                ? expect
                : expect with { TextContains = ElementNameClassifier.StripDiacritics(expect.TextContains) };
            last = SequenceRunner.EvaluateExpectSnapshot(spec, proc, title, visibleText);
            if (last.Matched)
                return last;
            if (sw.ElapsedMilliseconds >= expect.TimeoutMs)
                return last;

            if (ct.WaitHandle.WaitOne(60))
                ct.ThrowIfCancellationRequested();
        }
    }

    private ExecResult ExecInputType(JsonObject prms, CancellationToken ct)
    {
        string text = P.Str(prms, "text") ?? throw new CommandException("bad_params", "Thiếu tham số text.");
        if (text.Length == 0)
            return ExecResult.Done(new JsonObject { ["chars_sent"] = 0 });

        IntPtr startFg = ValidateActiveForegroundWindow();
        if (_ui.IsFocusedElementPassword())
            throw new CommandException("policy_denied", "Không được gõ văn bản vào ô mật khẩu.");

        int charsSent = 0;
        int idx = 0;

        while (idx < text.Length)
        {
            ct.ThrowIfCancellationRequested();

            // Trước mỗi đoạn tiếp theo: kiểm tra foreground không bị đổi sang cửa sổ khác hoặc nhảy vào ô mật khẩu
            if (idx > 0)
            {
                IntPtr currentFg = Win32Native.GetForegroundWindow();
                if (currentFg != startFg)
                {
                    return new ExecResult(
                        "partial",
                        new JsonObject
                        {
                            ["chars_sent"] = charsSent,
                            ["total_chars"] = text.Length,
                        },
                        "foreground_changed",
                        "Cửa sổ active bị thay đổi giữa chừng; đã dừng gõ để tránh gửi nhầm cửa sổ.");
                }

                if (_ui.IsFocusedElementPassword())
                {
                    return new ExecResult(
                        "partial",
                        new JsonObject
                        {
                            ["chars_sent"] = charsSent,
                            ["total_chars"] = text.Length,
                        },
                        "policy_denied",
                        "Focus chuyển sang ô mật khẩu giữa chừng; đã dừng gõ ngay lập tức.");
                }
            }

            // Cắt tối đa 20 ký tự UTF-16 cho mỗi lần SendInput, không xẻ đôi cặp surrogate (emoji) hoặc cặp \r\n
            int end = Math.Min(text.Length, idx + MaxTypeChunkChars);
            if (end < text.Length && char.IsHighSurrogate(text[end - 1]) && char.IsLowSurrogate(text[end]))
                end--;
            if (end < text.Length && text[end - 1] == '\r' && text[end] == '\n')
                end++;
            if (end <= idx)
                end = Math.Min(text.Length, idx + 2);

            var inputs = BuildUnicodeKeyInputs(text, idx, end);
            if (inputs.Count > 0)
            {
                _inputGuard.RunSynthetic(() =>
                {
                    var arr = inputs.ToArray();
                    uint sent = Win32Native.SendInput((uint)arr.Length, arr, Marshal.SizeOf<Win32Native.INPUT>());
                    if (sent == 0)
                        throw new CommandException("input_blocked", "Windows chặn SendInput (có thể do UIPI hoặc màn hình bảo mật).");
                });
            }

            charsSent += (end - idx);
            idx = end;

            if (idx < text.Length)
                Thread.Sleep(12);
        }

        Thread.Sleep(120);
        return ExecResult.Done(new JsonObject { ["chars_sent"] = charsSent });
    }

    /// <summary>
    /// input.paste: lưu clipboard hiện tại, đặt text cần dán, gửi Ctrl+V, rồi khôi phục clipboard cũ.
    /// Policy (ô mật khẩu, terminal + newline -> CONFIRM, đường dẫn nhạy cảm) đã do core PolicyEngine
    /// cưỡng chế trước; ở đây kiểm lại foreground/ô mật khẩu ngay trước khi dán.
    /// Không khôi phục đè nếu người dùng vừa copy nội dung khác trong lúc dán (so sequence number).
    /// </summary>
    private JsonObject ExecInputPaste(JsonObject prms, CancellationToken ct)
    {
        string text = P.Str(prms, "text") ?? throw new CommandException("bad_params", "Thiếu tham số text.");
        if (text.Length == 0)
            return new JsonObject { ["chars_pasted"] = 0, ["clipboard_restored"] = true };

        IntPtr startFg = ValidateActiveForegroundWindow();
        if (_ui.IsFocusedElementPassword())
            throw new CommandException("policy_denied", "Không được dán văn bản vào ô mật khẩu.");

        ClipboardSnapshot saved = SaveClipboard();
        uint seqAfterSet = 0;
        bool pasted = false;
        bool restored = false;
        try
        {
            RunOnStaThread(() =>
            {
                Clipboard.SetText(text);
                return 0;
            });
            seqAfterSet = Win32Native.GetClipboardSequenceNumber();

            // Chờ ứng dụng đích nhận clipboard mới, đồng thời bảo đảm focus không đổi sang cửa sổ khác/ô mật khẩu.
            Thread.Sleep(40);
            ct.ThrowIfCancellationRequested();
            if (Win32Native.GetForegroundWindow() != startFg)
            {
                throw new CommandException("foreground_changed",
                    "Cửa sổ active bị thay đổi trước khi dán; đã hủy để tránh dán nhầm cửa sổ.");
            }
            if (_ui.IsFocusedElementPassword())
                throw new CommandException("policy_denied", "Focus chuyển sang ô mật khẩu; đã hủy dán.");

            _inputGuard.RunSynthetic(() =>
            {
                var inputs = new[]
                {
                    MakeVkInput(Win32Native.VK_CONTROL, keyUp: false, extended: false),
                    MakeVkInput((ushort)'V', keyUp: false, extended: false),
                    MakeVkInput((ushort)'V', keyUp: true, extended: false),
                    MakeVkInput(Win32Native.VK_CONTROL, keyUp: true, extended: false),
                };
                uint sent = Win32Native.SendInput((uint)inputs.Length, inputs, Marshal.SizeOf<Win32Native.INPUT>());
                if (sent == 0)
                    throw new CommandException("input_blocked", "Windows chặn SendInput cho Ctrl+V (có thể do UIPI hoặc màn hình bảo mật).");
            });
            pasted = true;

            // Cho ứng dụng đích kịp đọc clipboard trước khi khôi phục nội dung cũ.
            Thread.Sleep(150);
        }
        finally
        {
            // Khôi phục kể cả khi dán thất bại/hủy giữa chừng, trừ khi clipboard đã bị người khác đổi.
            restored = RestoreClipboard(saved, seqAfterSet);
        }

        return new JsonObject
        {
            ["chars_pasted"] = pasted ? text.Length : 0,
            ["clipboard_restored"] = restored,
        };
    }

    private sealed record ClipboardSnapshot(List<(string Format, object Data)> Entries, bool WasEmpty, bool SaveFailed = false);

    private static ClipboardSnapshot SaveClipboard()
    {
        try
        {
            return RunOnStaThread(() =>
            {
                IDataObject? data = Clipboard.GetDataObject();
                if (data is null)
                    return new ClipboardSnapshot(new List<(string, object)>(), WasEmpty: true);

                var entries = new List<(string, object)>();
                foreach (string format in data.GetFormats(autoConvert: false))
                {
                    try
                    {
                        object? value = data.GetData(format, autoConvert: false);
                        if (value is null) continue;
                        // Clone các kiểu dễ bị dispose/thay đổi sau khi clipboard đổi chủ.
                        value = value switch
                        {
                            Image img => img.Clone(),
                            MemoryStream stream => new MemoryStream(stream.ToArray()),
                            string[] files => (string[])files.Clone(),
                            _ => value,
                        };
                        entries.Add((format, value));
                    }
                    catch
                    {
                        // Định dạng không đọc được (handle tạm của app khác): bỏ qua, khôi phục phần còn lại
                    }
                }
                return new ClipboardSnapshot(entries, WasEmpty: entries.Count == 0);
            });
        }
        catch
        {
            return new ClipboardSnapshot(new List<(string, object)>(), WasEmpty: false, SaveFailed: true);
        }
    }

    private static bool RestoreClipboard(ClipboardSnapshot saved, uint seqAfterOurSet)
    {
        try
        {
            // Người dùng/app khác đã copy nội dung mới sau khi ta đặt text: không ghi đè của họ.
            if (seqAfterOurSet != 0 && Win32Native.GetClipboardSequenceNumber() != seqAfterOurSet)
                return false;

            if (saved.SaveFailed)
                return false; // Không lưu được bản cũ: không xóa/ghi đè clipboard của người dùng.

            return RunOnStaThread(() =>
            {
                if (saved.WasEmpty)
                {
                    Clipboard.Clear();
                    return true;
                }
                if (saved.Entries.Count == 0)
                    return false; // Có nội dung nhưng không đọc được định dạng nào: giữ nguyên, không xóa.
                var data = new DataObject();
                foreach (var (format, value) in saved.Entries)
                {
                    try { data.SetData(format, autoConvert: false, value); }
                    catch { /* bỏ qua định dạng không đặt lại được */ }
                }
                Clipboard.SetDataObject(data, copy: true);
                return true;
            });
        }
        catch
        {
            return false;
        }
    }

    private JsonObject ExecInputHotkey(JsonObject prms)
    {
        var rawKeys = P.StrList(prms, "keys");
        if (rawKeys is null || rawKeys.Count == 0)
            throw new CommandException("bad_params", "Thiếu tham số keys.");

        ValidateActiveForegroundWindow();

        var normalized = HotkeyClassifier.Normalize(rawKeys);
        var modVks = new List<ushort>();
        if (normalized.Contains("ctrl")) modVks.Add(Win32Native.VK_CONTROL);
        if (normalized.Contains("alt")) modVks.Add(Win32Native.VK_MENU);
        if (normalized.Contains("shift")) modVks.Add(Win32Native.VK_SHIFT);

        var mainKeys = normalized.Where(k => !HotkeyClassifier.Modifiers.Contains(k)).ToList();
        if (mainKeys.Count != 1 || !TryMapMainVirtualKey(mainKeys[0], out ushort mainVk, out bool extended))
            throw new CommandException("bad_params", "Không ánh xạ được phím: " + string.Join("+", normalized));

        _inputGuard.RunSynthetic(() =>
        {
            var downAndMain = new List<Win32Native.INPUT>();
            var modUps = new List<Win32Native.INPUT>();

            foreach (ushort m in modVks)
                downAndMain.Add(MakeVkInput(m, keyUp: false, extended: false));

            downAndMain.Add(MakeVkInput(mainVk, keyUp: false, extended: extended));
            downAndMain.Add(MakeVkInput(mainVk, keyUp: true, extended: extended));

            for (int i = modVks.Count - 1; i >= 0; i--)
                modUps.Add(MakeVkInput(modVks[i], keyUp: true, extended: false));

            try
            {
                var arr = downAndMain.ToArray();
                uint sent = Win32Native.SendInput((uint)arr.Length, arr, Marshal.SizeOf<Win32Native.INPUT>());
                if (sent == 0)
                    throw new CommandException("input_blocked", "Windows chặn SendInput cho tổ hợp phím.");
            }
            finally
            {
                if (modUps.Count > 0)
                {
                    var upArr = modUps.ToArray();
                    Win32Native.SendInput((uint)upArr.Length, upArr, Marshal.SizeOf<Win32Native.INPUT>());
                }
            }
        });

        Thread.Sleep(150);

        return new JsonObject
        {
            ["keys"] = new JsonArray(normalized.Select(k => (JsonNode)JsonValue.Create(k)!).ToArray()),
        };
    }

    private JsonObject ExecInputScroll(JsonObject prms)
    {
        long deltaLong = P.Long(prms, "delta") ?? throw new CommandException("bad_params", "Thiếu tham số delta.");
        int delta = (int)Math.Clamp(deltaLong, -12000, 12000);

        int targetX, targetY;
        double? xOpt = P.Double(prms, "x");
        double? yOpt = P.Double(prms, "y");
        if (xOpt is double x && yOpt is double y)
        {
            targetX = (int)Math.Round(x);
            targetY = (int)Math.Round(y);
        }
        else
        {
            IntPtr fg = ValidateActiveForegroundWindow();
            var rect = Win32Native.GetVisibleWindowBounds(fg);
            targetX = rect.Left + rect.Width / 2;
            targetY = rect.Top + rect.Height / 2;
        }

        ValidatePointTarget(targetX, targetY);

        _inputGuard.RunSynthetic(() =>
        {
            Win32Native.SetCursorPos(targetX, targetY);
            var input = new Win32Native.INPUT
            {
                type = Win32Native.INPUT_MOUSE,
                U = new Win32Native.InputUnion
                {
                    mi = new Win32Native.MOUSEINPUT
                    {
                        dwFlags = Win32Native.MOUSEEVENTF_WHEEL,
                        mouseData = unchecked((uint)delta),
                    },
                },
            };
            Win32Native.SendInput(1, new[] { input }, Marshal.SizeOf<Win32Native.INPUT>());
        });

        Thread.Sleep(120);

        return new JsonObject
        {
            ["x"] = targetX,
            ["y"] = targetY,
            ["delta"] = delta,
        };
    }

    // =========================================================================
    // 4. Mở ứng dụng & Clipboard (app.launch, clipboard.write, clipboard.read)
    // =========================================================================

    private JsonObject ExecAppLaunch(JsonObject prms)
    {
        string? rawApp = P.Str(prms, "app");
        if (string.IsNullOrWhiteSpace(rawApp))
            throw new CommandException("bad_params", "Thiếu tham số app.");

        string app = rawApp.Trim().Trim('"');
        bool isUrl = Uri.TryCreate(app, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" or "mailto";
        if (!isUrl)
        {
            app = Environment.ExpandEnvironmentVariables(PathRules.ExpandEnv(app, _facts.GetEnv));
            if (app.Contains('\\') || app.Contains('/'))
                _facts.AssertSafePath(app);
        }

        var argsList = P.StrList(prms, "args") ?? new List<string>();
        var psi = new ProcessStartInfo(app)
        {
            UseShellExecute = true,
        };
        if (argsList.Count > 0)
            psi.Arguments = string.Join(" ", argsList.Select(QuoteWindowsArgument));

        try
        {
            using var proc = Process.Start(psi);
            _processes.Register(proc);
            int? pid = null;
            try { pid = proc?.Id; } catch { }

            return new JsonObject
            {
                ["app"] = rawApp,
                ["pid"] = pid is int p ? p : null,
            };
        }
        catch (Exception ex)
        {
            throw new CommandException("launch_failed", "Không mở được ứng dụng: " + ex.Message);
        }
    }

    private static JsonObject ExecClipboardWrite(JsonObject prms)
    {
        string text = P.Str(prms, "text") ?? throw new CommandException("bad_params", "Thiếu tham số text.");
        RunOnStaThread(() =>
        {
            if (text.Length == 0) Clipboard.Clear();
            else Clipboard.SetText(text);
            return 0;
        });
        return new JsonObject
        {
            ["length"] = text.Length,
        };
    }

    private static JsonObject ExecClipboardRead()
    {
        string text = RunOnStaThread(() => Clipboard.ContainsText() ? Clipboard.GetText() : "");
        bool truncated = false;
        if (text.Length > MaxClipboardChars)
        {
            text = text.Substring(0, MaxClipboardChars);
            truncated = true;
        }
        var masked = SensitiveTextMasker.MaskWithCount(CanonicalJson.SanitizeString(text));
        var result = new JsonObject
        {
            ["text"] = masked.Text,
            ["length"] = text.Length,
            ["truncated"] = truncated,
        };
        if (masked.Count > 0)
            result["sensitive_masked_count"] = masked.Count;
        return result;
    }

    // =========================================================================
    // 5. Hệ thống file (file.list, file.read, file.write, file.delete, file.move, file.mkdir)
    // =========================================================================

    private JsonObject ExecFileList(JsonObject prms, CancellationToken ct)
    {
        string fullPath = _facts.ResolveSafeFullPath(P.Str(prms, "path"));
        if (!Directory.Exists(fullPath))
            throw new CommandException("not_found", "Thư mục không tồn tại: " + fullPath);

        var di = new DirectoryInfo(fullPath);
        var entries = new JsonArray();
        bool truncated = false;
        int count = 0;

        try
        {
            foreach (var fsi in di.EnumerateFileSystemInfos())
            {
                ct.ThrowIfCancellationRequested();
                if (count >= MaxFileListEntries)
                {
                    truncated = true;
                    break;
                }

                // Ẩn các mục nhạy cảm khỏi danh sách nếu nằm trong thư mục cha hợp lệ (vd .ssh, .env)
                if (PathRules.IsSensitive(fsi.FullName, _facts.AgentDirectory, out _))
                    continue;

                bool isDir = (fsi.Attributes & FileAttributes.Directory) != 0;
                long? size = null;
                if (!isDir && fsi is FileInfo fi)
                {
                    try { size = fi.Length; } catch { }
                }
                string? modUtc = null;
                try { modUtc = fsi.LastWriteTimeUtc.ToString("O"); } catch { }

                entries.Add(new JsonObject
                {
                    ["name"] = CanonicalJson.SanitizeString(fsi.Name),
                    ["type"] = isDir ? "dir" : "file",
                    ["size"] = size is long s ? s : null,
                    ["modified_utc"] = modUtc,
                });
                count++;
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new CommandException("access_denied", "Không có quyền đọc thư mục: " + ex.Message);
        }

        return new JsonObject
        {
            ["path"] = fullPath,
            ["entries"] = entries,
            ["count"] = entries.Count,
            ["truncated"] = truncated,
        };
    }

    private JsonObject ExecFileRead(JsonObject prms, CancellationToken ct)
    {
        string fullPath = _facts.ResolveSafeFullPath(P.Str(prms, "path"));
        if (!File.Exists(fullPath))
            throw new CommandException("not_found", "File không tồn tại: " + fullPath);

        // Đọc theo đoạn (v1.1.1): offset/length tùy chọn, mỗi đoạn tối đa 1 MB.
        long offset = 0;
        if (prms.ContainsKey("offset") && prms["offset"] is not null)
        {
            offset = P.Long(prms, "offset") ?? throw new CommandException("bad_params", "Tham số offset phải là số nguyên byte >= 0.");
            if (offset < 0)
                throw new CommandException("bad_params", "Tham số offset không được âm.");
        }
        long length = MaxFileReadBytes;
        if (prms.ContainsKey("length") && prms["length"] is not null)
        {
            length = P.Long(prms, "length") ?? throw new CommandException("bad_params", "Tham số length phải là số nguyên byte trong khoảng 1.." + MaxFileReadBytes + ".");
            if (length <= 0 || length > MaxFileReadBytes)
                throw new CommandException("bad_params", "Tham số length phải trong khoảng 1.." + MaxFileReadBytes + " byte (tối đa 1 MB mỗi đoạn).");
        }

        try
        {
            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            long totalSize = fs.Length;
            if (offset > totalSize)
                throw new CommandException("bad_params", "Tham số offset (" + offset + ") vượt quá kích thước file (" + totalSize + " byte).");
            fs.Seek(offset, SeekOrigin.Begin);
            int want = (int)Math.Min(length, totalSize - offset);
            byte[] buf = new byte[want];
            int totalRead = 0;
            while (totalRead < want)
            {
                ct.ThrowIfCancellationRequested();
                int r = fs.Read(buf, totalRead, want - totalRead);
                if (r <= 0) break;
                totalRead += r;
            }

            long nextOffsetValue = offset + totalRead;
            bool truncated = nextOffsetValue < totalSize;
            var span = new ReadOnlySpan<byte>(buf, 0, totalRead);
            // Đọc giữa file text: bỏ tối đa 3 byte tiếp nối UTF-8 dở ở đầu đoạn để decode được phần còn lại.
            var decodeSpan = span;
            if (offset > 0)
            {
                int skip = 0;
                while (skip < decodeSpan.Length && skip < 3 && (decodeSpan[skip] & 0xC0) == 0x80) skip++;
                if (skip > 0 && skip < decodeSpan.Length) decodeSpan = decodeSpan.Slice(skip);
            }

            if (TryDecodeTextFile(decodeSpan, truncated, out string decodedText, out string encodingName))
            {
                // Thư mục tin cậy (trusted-folders.json cạnh exe, mặc định rỗng): không che nội dung.
                // Đọc lại file cấu hình mỗi lần để sửa tay có hiệu lực ngay, không cần khởi động lại Agent.
                bool trusted = TrustedFolders.IsTrusted(
                    fullPath, TrustedFolders.LoadFromFile(AppPaths.TrustedFoldersPath));
                var maskedContent = trusted
                    ? new SensitiveTextMasker.MaskResult(CanonicalJson.SanitizeString(decodedText), 0)
                    : SensitiveTextMasker.MaskWithCount(CanonicalJson.SanitizeString(decodedText));
                var textResult = new JsonObject
                {
                    ["path"] = fullPath,
                    ["encoding"] = encodingName,
                    ["content"] = maskedContent.Text,
                    ["size"] = totalSize,
                    ["offset"] = offset,
                    ["bytes_returned"] = totalRead,
                    ["next_offset"] = truncated ? JsonValue.Create(nextOffsetValue) : null,
                    ["truncated"] = truncated,
                };
                if (maskedContent.Count > 0)
                    textResult["sensitive_masked_count"] = maskedContent.Count;
                if (trusted)
                    textResult["trusted_folder"] = true;
                return textResult;
            }

            string b64 = Convert.ToBase64String(span);
            return new JsonObject
            {
                ["path"] = fullPath,
                ["encoding"] = "base64",
                ["content"] = b64,
                ["content_base64"] = b64,
                ["size"] = totalSize,
                ["offset"] = offset,
                ["bytes_returned"] = totalRead,
                ["next_offset"] = truncated ? JsonValue.Create(nextOffsetValue) : null,
                ["truncated"] = truncated,
            };
        }
        catch (CommandException) { throw; }
        catch (UnauthorizedAccessException ex)
        {
            throw new CommandException("access_denied", "Không có quyền đọc file: " + ex.Message);
        }
        catch (IOException ex)
        {
            throw new CommandException("io_error", "Lỗi đọc file: " + ex.Message);
        }
    }

    private JsonObject ExecFileSearch(JsonObject prms, CancellationToken ct)
    {
        var opt = FileSearcher.TryParseParams(prms, DateTimeOffset.UtcNow, out var parseErr)
            ?? throw new CommandException("bad_params", parseErr);
        string rootFull = _facts.ResolveSafeFullPath(opt.Root, "root");
        if (!Directory.Exists(rootFull))
            throw new CommandException("not_found", "Thư mục gốc tìm kiếm không tồn tại: " + rootFull);

        var trustedFolders = TrustedFolders.LoadFromFile(AppPaths.TrustedFoldersPath);
        var result = FileSearcher.Search(
            opt with { Root = rootFull },
            // Policy hiện hành: bỏ qua mọi đường dẫn nhạy cảm (.ssh/.env/thư mục Agent/trình duyệt...)
            // gặp trong lúc duyệt; thư mục hệ thống + reparse point do FileSearcher tự bỏ qua.
            isSensitivePath: path => PathRules.IsSensitive(path, _facts.AgentDirectory, out _),
            isTrustedPath: path => TrustedFolders.IsTrusted(path, trustedFolders),
            ct: ct);
        result["machine"] = Environment.MachineName;
        return result;
    }

    private JsonObject ExecFileWrite(JsonObject prms, ExecContext ctx, CancellationToken ct)
    {
        string fullPath = _facts.ResolveSafeFullPath(P.Str(prms, "path"));
        string content = P.Str(prms, "content") ?? throw new CommandException("bad_params", "Thiếu tham số content.");
        string encName = (P.Str(prms, "encoding") ?? "utf-8").Trim().ToLowerInvariant();

        string? parentDir = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrEmpty(parentDir) || !Directory.Exists(parentDir))
            throw new CommandException("parent_not_found", "Thư mục cha không tồn tại: " + (parentDir ?? fullPath));

        _facts.AssertSafePath(parentDir);

        if (File.Exists(fullPath) && !ctx.ConfirmedByUser)
            throw new CommandException("policy_denied", "File đã tồn tại; cần người dùng xác nhận trước khi ghi đè.");

        byte[] bytes;
        if (encName == "base64")
        {
            bytes = B64.TryDecode(content) ?? throw new CommandException("bad_params", "Nội dung base64 không hợp lệ.");
        }
        else
        {
            Encoding enc;
            try
            {
                enc = encName is "utf-8" or "utf8" ? new UTF8Encoding(false) : Encoding.GetEncoding(encName);
            }
            catch
            {
                throw new CommandException("bad_params", "Bảng mã encoding không hỗ trợ: " + encName);
            }
            bytes = enc.GetBytes(content);
        }

        ct.ThrowIfCancellationRequested();
        try
        {
            FileMode mode = ctx.ConfirmedByUser ? FileMode.Create : FileMode.CreateNew;
            using var fs = new FileStream(fullPath, mode, FileAccess.Write, FileShare.None);
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(true);
        }
        catch (IOException) when (!ctx.ConfirmedByUser && File.Exists(fullPath))
        {
            throw new CommandException("policy_denied", "File đã tồn tại; cần người dùng xác nhận trước khi ghi đè.");
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new CommandException("access_denied", "Không có quyền ghi file: " + ex.Message);
        }
        catch (IOException ex)
        {
            throw new CommandException("io_error", "Lỗi ghi file: " + ex.Message);
        }

        return new JsonObject
        {
            ["path"] = fullPath,
            ["bytes_written"] = bytes.Length,
        };
    }

    private JsonObject ExecFilePatch(JsonObject prms, ExecContext ctx, CancellationToken ct)
    {
        string fullPath = _facts.ResolveSafeFullPath(P.Str(prms, "path"));
        string oldText = P.Str(prms, "old_text") ?? throw new CommandException("bad_params", "Thiếu tham số old_text.");
        string newText = P.Str(prms, "new_text") ?? throw new CommandException("bad_params", "Thiếu tham số new_text.");

        string? parentDir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(parentDir))
            _facts.AssertSafePath(parentDir);

        // Nhất quán với file.write: sửa file đã có phải được người dùng xác nhận (CONFIRM ở PolicyEngine).
        if (File.Exists(fullPath) && !ctx.ConfirmedByUser)
            throw new CommandException("policy_denied", "Sửa file đã tồn tại cần người dùng xác nhận trước (như ghi đè của file.write).");

        var result = FilePatcher.Apply(fullPath, oldText, newText, ct);
        return new JsonObject
        {
            ["path"] = fullPath,
            ["backup_path"] = result.BackupPath,
            ["encoding"] = result.EncodingName,
            ["bytes_written"] = result.BytesWritten,
            ["occurrences"] = result.Occurrences,
        };
    }

    // =========================================================================
    // 5b. Macro phía Agent (macro.save/list/run/delete)
    // =========================================================================

    private JsonObject ExecMacroSave(JsonObject prms)
    {
        string name = MacroStore.ValidateName(P.Str(prms, "name"), out var nameErr)
            ?? throw new CommandException("bad_params", nameErr);
        string description = P.Str(prms, "description") ?? "";
        if (description.Length > MacroStore.MaxDescriptionLength)
            throw new CommandException("bad_params", $"description tối đa {MacroStore.MaxDescriptionLength} ký tự.");
        if (!MacroStore.ValidateSteps(prms["steps"], out var steps, out var stepsErr))
            throw new CommandException("bad_params", stepsErr);

        bool overwritten = _macros.Save(name, description, steps);
        // Steps có thể chứa văn bản gõ nhạy cảm: khóa ACL chỉ user hiện tại như config/nhật ký.
        AclHelper.TryRestrictFileToCurrentUser(AppPaths.MacrosPath, out _);
        return new JsonObject
        {
            ["name"] = name,
            ["description"] = description,
            ["step_count"] = steps.Count,
            ["overwritten"] = overwritten,
        };
    }

    private JsonObject ExecMacroList()
    {
        var arr = new JsonArray();
        foreach (var macro in _macros.List())
        {
            arr.Add(new JsonObject
            {
                ["name"] = macro.Name,
                ["description"] = macro.Description,
                ["step_count"] = macro.StepCount,
                ["updated_utc"] = macro.UpdatedUtc == DateTimeOffset.MinValue
                    ? null
                    : macro.UpdatedUtc.ToString("O"),
            });
        }
        return new JsonObject
        {
            ["macros"] = arr,
            ["count"] = arr.Count,
        };
    }

    private JsonObject ExecMacroDelete(JsonObject prms)
    {
        string name = MacroStore.ValidateName(P.Str(prms, "name"), out var nameErr)
            ?? throw new CommandException("bad_params", nameErr);
        if (!_macros.Delete(name))
            throw new CommandException("not_found", "Không có macro tên \"" + name + "\".");
        return new JsonObject
        {
            ["name"] = name,
            ["deleted"] = true,
        };
    }

    private JsonObject ExecMacroExport(JsonObject prms)
    {
        var all = _macros.List();
        IReadOnlyList<MacroDefinition> selected = all;
        if (prms["names"] is not null)
        {
            var names = P.StrList(prms, "names")
                ?? throw new CommandException("bad_params", "names phải là mảng chuỗi tên macro (rỗng = xuất tất cả).");
            if (names.Count > 0)
            {
                var picked = new List<MacroDefinition>();
                foreach (var raw in names)
                {
                    string name = MacroStore.ValidateName(raw, out var nameErr)
                        ?? throw new CommandException("bad_params", nameErr);
                    var macro = _macros.Get(name)
                        ?? throw new CommandException("not_found",
                            "Không có macro tên \"" + name + "\" để xuất. Dùng macro.list để xem danh sách.");
                    if (picked.All(m => !string.Equals(m.Name, macro.Name, StringComparison.OrdinalIgnoreCase)))
                        picked.Add(macro);
                }
                selected = picked;
            }
        }
        var export = MacroTransfer.BuildExport(selected, DateTimeOffset.UtcNow);
        return new JsonObject
        {
            ["export"] = export,
            ["count"] = selected.Count,
            ["names"] = new JsonArray(selected
                .Select(m => (JsonNode)JsonValue.Create(m.Name)).ToArray()),
        };
    }

    private JsonObject ExecMacroImport(JsonObject prms)
    {
        string mode = MacroTransfer.NormalizeMode(P.Str(prms, "mode"), out var modeErr)
            ?? throw new CommandException("bad_params", modeErr);
        var items = MacroTransfer.TryParseImport(prms, out var importErr)
            ?? throw new CommandException("bad_params", importErr);
        bool previewOnly = P.Bool(prms, "preview") == true;
        if (previewOnly)
        {
            var preview = MacroTransfer.Preview(
                items, _macros.List().Select(m => m.Name).ToList(), mode);
            return MacroTransfer.ResultJson(preview, mode, previewOnly: true);
        }
        // Ghi đè (mode=overwrite có trùng tên) đã qua CONFIRM ở PolicyEngine trước khi vào đây.
        var result = MacroTransfer.Apply(_macros, items, mode);
        AclHelper.TryRestrictFileToCurrentUser(AppPaths.MacrosPath, out _);
        return result;
    }

    private ExecResult ExecMacroRun(JsonObject prms, ExecContext ctx, CancellationToken ct)
    {
        string name = MacroStore.ValidateName(P.Str(prms, "name"), out var nameErr)
            ?? throw new CommandException("bad_params", nameErr);
        var macro = _macros.Get(name)
            ?? throw new CommandException("not_found", "Không có macro tên \"" + name + "\". Dùng macro.list để xem danh sách.");

        // Chạy đúng như input.sequence có guard (expect, guard foreground, policy kiểm lại từng bước,
        // snapshot_text tại điểm gãy); bước CONFIRM đã được PolicyEngine hỏi xác nhận trước khi vào đây,
        // và confirm_token gắn với băm nội dung macro để macro bị sửa sau xác nhận không chạy lén được.
        var sequenceParams = new JsonObject { ["steps"] = macro.Steps.DeepClone() };
        var confirmParams = _policy.GetConfirmFingerprintParams("macro.run", prms);
        var result = ExecSequenceCore(
            sequenceParams, ctx, ct,
            maxSteps: MacroStore.MaxSteps,
            confirmMethod: "macro.run",
            confirmParams: confirmParams);
        if (result.Result is JsonObject obj)
            obj["macro"] = name;
        return result;
    }

    private JsonObject ExecFileDelete(JsonObject prms)
    {
        string fullPath = _facts.ResolveSafeFullPath(P.Str(prms, "path"));
        bool isFile = File.Exists(fullPath);
        bool isDir = !isFile && Directory.Exists(fullPath);
        if (!isFile && !isDir)
            throw new CommandException("not_found", "Đường dẫn cần xóa không tồn tại: " + fullPath);

        try
        {
            Win32Native.MoveToRecycleBinOrDelete(fullPath);
        }
        catch (Exception ex)
        {
            throw new CommandException("io_error", "Không xóa được đường dẫn: " + ex.Message);
        }

        return new JsonObject
        {
            ["path"] = fullPath,
            ["deleted_type"] = isDir ? "dir" : "file",
        };
    }

    private JsonObject ExecFileMove(JsonObject prms, ExecContext ctx)
    {
        string fromFull = _facts.ResolveSafeFullPath(P.Str(prms, "from"), "from");
        string toFull = _facts.ResolveSafeFullPath(P.Str(prms, "to"), "to");

        bool srcIsFile = File.Exists(fromFull);
        bool srcIsDir = !srcIsFile && Directory.Exists(fromFull);
        if (!srcIsFile && !srcIsDir)
            throw new CommandException("not_found", "Đường dẫn nguồn không tồn tại: " + fromFull);

        string? dstParent = Path.GetDirectoryName(toFull);
        if (string.IsNullOrEmpty(dstParent) || !Directory.Exists(dstParent))
            throw new CommandException("parent_not_found", "Thư mục đích không tồn tại: " + (dstParent ?? toFull));

        bool dstExists = File.Exists(toFull) || Directory.Exists(toFull);
        if (dstExists && !ctx.ConfirmedByUser)
            throw new CommandException("policy_denied", "Đường dẫn đích đã tồn tại; cần xác nhận trước khi ghi đè.");

        try
        {
            if (srcIsFile)
            {
                if (ctx.ConfirmedByUser && Directory.Exists(toFull))
                    throw new CommandException("bad_params", "Không thể ghi đè một thư mục bằng một file.");
                File.Move(fromFull, toFull, overwrite: ctx.ConfirmedByUser);
            }
            else
            {
                if (dstExists && ctx.ConfirmedByUser)
                    Win32Native.MoveToRecycleBinOrDelete(toFull);
                Directory.Move(fromFull, toFull);
            }
        }
        catch (CommandException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new CommandException("io_error", "Không di chuyển được đường dẫn: " + ex.Message);
        }

        return new JsonObject
        {
            ["from"] = fromFull,
            ["to"] = toFull,
        };
    }

    private JsonObject ExecFileMkdir(JsonObject prms)
    {
        string fullPath = _facts.ResolveSafeFullPath(P.Str(prms, "path"));
        try
        {
            Directory.CreateDirectory(fullPath);
        }
        catch (Exception ex)
        {
            throw new CommandException("io_error", "Không tạo được thư mục: " + ex.Message);
        }
        return new JsonObject
        {
            ["path"] = fullPath,
        };
    }

    // =========================================================================
    // 6. Thực thi dòng lệnh trực tiếp & tắt máy (shell.exec, system.shutdown)
    // =========================================================================

    private JsonObject ExecShellExec(JsonObject prms, CancellationToken ct)
    {
        var argv = P.StrList(prms, "argv");
        if (argv is null || argv.Count == 0 || string.IsNullOrWhiteSpace(argv[0]))
            throw new CommandException("bad_params", "Thiếu mảng argv.");

        long rawTimeout = P.Long(prms, "timeout_ms") ?? 30_000L;
        int timeoutMs = (int)Math.Clamp(rawTimeout, 1L, 120_000L);

        string? cwdParam = P.Str(prms, "cwd");
        string? workingDir = null;
        if (!string.IsNullOrWhiteSpace(cwdParam))
        {
            workingDir = _facts.ResolveSafeFullPath(cwdParam, "cwd");
            if (!Directory.Exists(workingDir))
                throw new CommandException("not_found", "Thư mục làm việc cwd không tồn tại: " + workingDir);
        }

        // Chạy trực tiếp argv[0] qua ArgumentList, TUYỆT ĐỐI không qua cmd.exe /c.
        var psi = new ProcessStartInfo(argv[0])
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        if (workingDir is not null)
            psi.WorkingDirectory = workingDir;
        for (int i = 1; i < argv.Count; i++)
            psi.ArgumentList.Add(argv[i]);

        Process proc;
        try
        {
            proc = Process.Start(psi)
                ?? throw new CommandException("exec_failed", "Không khởi chạy được tiến trình: " + argv[0]);
        }
        catch (CommandException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new CommandException("exec_failed", $"Không chạy được '{argv[0]}': {ex.Message}");
        }

        using (proc)
        {
            _processes.Register(proc);
            try { proc.StandardInput.Close(); } catch { }

            var stdoutTask = DrainCappedAsync(proc.StandardOutput.BaseStream, MaxShellStreamBytes);
            var stderrTask = DrainCappedAsync(proc.StandardError.BaseStream, MaxShellStreamBytes);

            bool timedOut = false;
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linkedCts.CancelAfter(timeoutMs);

            try
            {
                proc.WaitForExitAsync(linkedCts.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                if (ct.IsCancellationRequested)
                {
                    TryKillTree(proc);
                    throw;
                }
                timedOut = true;
                TryKillTree(proc);
            }

            try { Task.WaitAll(new Task[] { stdoutTask, stderrTask }, 1500); }
            catch { }

            var (outBytes, outTrunc) = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : (Array.Empty<byte>(), false);
            var (errBytes, errTrunc) = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : (Array.Empty<byte>(), false);

            int exitCode = -1;
            if (!timedOut)
            {
                try { exitCode = proc.ExitCode; } catch { }
            }

            return new JsonObject
            {
                ["exit_code"] = exitCode,
                ["stdout"] = DecodeConsoleBytes(outBytes),
                ["stderr"] = DecodeConsoleBytes(errBytes),
                ["timed_out"] = timedOut,
                ["stdout_truncated"] = outTrunc,
                ["stderr_truncated"] = errTrunc,
            };
        }
    }

    /// <summary>
    /// job.start: như shell.exec (argv/cwd/timeout_ms) nhưng trả job_id ngay, job chạy nền
    /// tối đa 30 phút, tối đa 4 job đồng thời. Policy CONFIRM/DENY đã do PolicyEngine +
    /// popup/token cưỡng chế trước khi tới đây.
    /// </summary>
    private JsonObject ExecJobStart(JsonObject prms, ExecContext ctx)
    {
        var argv = P.StrList(prms, "argv");
        if (argv is null || argv.Count == 0 || string.IsNullOrWhiteSpace(argv[0]))
            throw new CommandException("bad_params", "Thiếu mảng argv.");

        string? cwdParam = P.Str(prms, "cwd");
        string? workingDir = null;
        if (!string.IsNullOrWhiteSpace(cwdParam))
        {
            workingDir = _facts.ResolveSafeFullPath(cwdParam, "cwd");
            if (!Directory.Exists(workingDir))
                throw new CommandException("not_found", "Thư mục làm việc cwd không tồn tại: " + workingDir);
        }
        long? timeoutMs = prms["timeout_ms"] is null ? null : P.Long(prms, "timeout_ms");
        return _jobs.Start(argv, workingDir, timeoutMs, ctx.SessionId);
    }

    /// <summary>
    /// doc.read: trích văn bản PDF/DOCX phía Agent (DocReader, không dependency ngoài).
    /// Cùng chính sách file.read: đường dẫn nhạy cảm đã bị PolicyEngine DENY + ResolveSafeFullPath
    /// kiểm lại; nội dung che [REDACTED:*] trừ thư mục tin cậy.
    /// </summary>
    private JsonObject ExecDocRead(JsonObject prms, CancellationToken ct)
    {
        string fullPath = _facts.ResolveSafeFullPath(P.Str(prms, "path"));
        if (!File.Exists(fullPath))
            throw new CommandException("not_found", "File không tồn tại: " + fullPath);
        int maxPages = DocReader.NormalizeMaxPages(P.Long(prms, "max_pages"));
        int maxChars = DocReader.NormalizeMaxChars(P.Long(prms, "max_chars"));
        DocReadResult doc = DocReader.Read(fullPath, maxPages, maxChars, ct);

        bool trusted = TrustedFolders.IsTrusted(
            fullPath, TrustedFolders.LoadFromFile(AppPaths.TrustedFoldersPath));
        var masked = trusted
            ? new SensitiveTextMasker.MaskResult(CanonicalJson.SanitizeString(doc.Text), 0)
            : SensitiveTextMasker.MaskWithCount(CanonicalJson.SanitizeString(doc.Text));

        var result = new JsonObject
        {
            ["path"] = fullPath,
            ["format"] = doc.Format,
            ["text"] = masked.Text,
            ["chars"] = masked.Text.Length,
            ["truncated"] = doc.Truncated,
            ["machine"] = Environment.MachineName,
        };
        if (doc.TotalPages is int totalPages) result["total_pages"] = totalPages;
        if (doc.PagesRead is int pagesRead) result["pages_read"] = pagesRead;
        if (masked.Count > 0)
            result["sensitive_masked_count"] = masked.Count;
        if (trusted)
            result["trusted_folder"] = true;
        return result;
    }

    private JsonObject ExecSystemShutdown(JsonObject prms)
    {
        string action = P.Str(prms, "action") ?? "shutdown";
        if (action is not ("shutdown" or "restart"))
            throw new CommandException("bad_params", "action phải là shutdown hoặc restart.");

        string flag = action == "restart" ? "/r" : "/s";
        try { _audit.Write("system_shutdown", new JsonObject { ["action"] = action }); } catch { }

        // Trễ ngắn 400ms để socket TCP kịp gửi dòng phản hồi đã ký về Bridge trước khi Windows tắt các tiến trình.
        _ = Task.Run(async () =>
        {
            await Task.Delay(400).ConfigureAwait(false);
            try
            {
                var psi = new ProcessStartInfo("shutdown.exe")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                psi.ArgumentList.Add(flag);
                psi.ArgumentList.Add("/t");
                psi.ArgumentList.Add("0");
                Process.Start(psi);
            }
            catch
            {
                // Bỏ qua nếu hệ thống từ chối quyền tắt máy
            }
        });

        return new JsonObject
        {
            ["action"] = action,
            ["scheduled"] = true,
        };
    }

    // =========================================================================
    // Helpers kiểm tra mục tiêu, dựng SendInput & xử lý stream/encoding
    // =========================================================================

    private static IntPtr ParseOptionalHwnd(JsonObject prms, string key)
    {
        if (prms[key] is null) return IntPtr.Zero;
        long h = P.Long(prms, key) ?? throw new CommandException("bad_params", $"Tham số {key} phải là số nguyên.");
        return new IntPtr(h);
    }

    private static IntPtr ValidateActiveForegroundWindow()
    {
        IntPtr fg = Win32Native.GetForegroundWindow();
        if (fg == IntPtr.Zero || !Win32Native.IsWindow(fg))
            throw new CommandException("no_foreground", "Không có cửa sổ nào đang active trên màn hình.");

        int pid = Win32Native.GetWindowPid(fg);
        if (pid == Environment.ProcessId)
            throw new CommandException("policy_denied", "Không được gửi thao tác phím/chuột vào cửa sổ của chính Muse PC Link.");

        if (Win32Native.IsProcessElevated(pid))
            throw new CommandException("target_elevated", "Cửa sổ đang active chạy quyền quản trị (elevated); không thể gửi thao tác.");

        return fg;
    }

    private static IntPtr ValidatePointTarget(int physX, int physY)
    {
        IntPtr hit = Win32Native.WindowFromPoint(new Win32Native.POINT(physX, physY));
        if (hit == IntPtr.Zero)
            throw new CommandException("no_window_at_point", $"Không tìm thấy cửa sổ tại tọa độ ({physX}, {physY}).");

        if (Win32Native.IsTaskbarOrShellTrayWindow(hit))
            throw new CommandException("policy_denied", "Cấm click/cuộn vào thanh Taskbar, nút Start hoặc khay hệ thống.");

        IntPtr root = Win32Native.GetAncestor(hit, Win32Native.GA_ROOT);
        if (root == IntPtr.Zero) root = hit;

        int pid = Win32Native.GetWindowPid(root);
        if (pid == Environment.ProcessId)
            throw new CommandException("policy_denied", "Không được click/cuộn vào cửa sổ của chính Muse PC Link.");

        if (Win32Native.IsProcessElevated(pid))
            throw new CommandException("target_elevated", "Cửa sổ tại điểm đích đang chạy quyền quản trị (elevated).");

        return root;
    }

    private static void SendMouseFlags(uint downFlag, uint upFlag)
    {
        var inputs = new[]
        {
            new Win32Native.INPUT
            {
                type = Win32Native.INPUT_MOUSE,
                U = new Win32Native.InputUnion { mi = new Win32Native.MOUSEINPUT { dwFlags = downFlag } },
            },
            new Win32Native.INPUT
            {
                type = Win32Native.INPUT_MOUSE,
                U = new Win32Native.InputUnion { mi = new Win32Native.MOUSEINPUT { dwFlags = upFlag } },
            },
        };
        uint sent = Win32Native.SendInput((uint)inputs.Length, inputs, Marshal.SizeOf<Win32Native.INPUT>());
        if (sent == 0)
            throw new CommandException("input_blocked", "Windows chặn SendInput cho thao tác chuột.");
    }

    private static List<Win32Native.INPUT> BuildUnicodeKeyInputs(string text, int start, int end)
    {
        var list = new List<Win32Native.INPUT>((end - start) * 2);
        for (int i = start; i < end; i++)
        {
            char c = text[i];
            if (c == '\r')
            {
                if (i + 1 < end && text[i + 1] == '\n') i++;
                list.Add(MakeVkInput(Win32Native.VK_RETURN, keyUp: false, extended: false));
                list.Add(MakeVkInput(Win32Native.VK_RETURN, keyUp: true, extended: false));
            }
            else if (c == '\n')
            {
                list.Add(MakeVkInput(Win32Native.VK_RETURN, keyUp: false, extended: false));
                list.Add(MakeVkInput(Win32Native.VK_RETURN, keyUp: true, extended: false));
            }
            else if (c == '\t')
            {
                list.Add(MakeVkInput(Win32Native.VK_TAB, keyUp: false, extended: false));
                list.Add(MakeVkInput(Win32Native.VK_TAB, keyUp: true, extended: false));
            }
            else
            {
                list.Add(MakeUnicodeUnitInput(c, keyUp: false));
                list.Add(MakeUnicodeUnitInput(c, keyUp: true));
            }
        }
        return list;
    }

    private static Win32Native.INPUT MakeUnicodeUnitInput(char unit, bool keyUp) => new()
    {
        type = Win32Native.INPUT_KEYBOARD,
        U = new Win32Native.InputUnion
        {
            ki = new Win32Native.KEYBDINPUT
            {
                wVk = 0,
                wScan = unit,
                dwFlags = Win32Native.KEYEVENTF_UNICODE | (keyUp ? Win32Native.KEYEVENTF_KEYUP : 0u),
            },
        },
    };

    private static Win32Native.INPUT MakeVkInput(ushort vk, bool keyUp, bool extended) => new()
    {
        type = Win32Native.INPUT_KEYBOARD,
        U = new Win32Native.InputUnion
        {
            ki = new Win32Native.KEYBDINPUT
            {
                wVk = vk,
                wScan = 0,
                dwFlags = (extended ? Win32Native.KEYEVENTF_EXTENDEDKEY : 0u) | (keyUp ? Win32Native.KEYEVENTF_KEYUP : 0u),
            },
        },
    };

    private static bool TryMapMainVirtualKey(string key, out ushort vk, out bool extended)
    {
        extended = false;
        if (key.Length == 1 && key[0] is >= 'a' and <= 'z')
        {
            vk = (ushort)char.ToUpperInvariant(key[0]);
            return true;
        }
        if (key.Length == 1 && key[0] is >= '0' and <= '9')
        {
            vk = (ushort)key[0];
            return true;
        }
        switch (key)
        {
            case "enter": vk = Win32Native.VK_RETURN; return true;
            case "esc": vk = Win32Native.VK_ESCAPE; return true;
            case "tab": vk = Win32Native.VK_TAB; return true;
            case "backspace": vk = Win32Native.VK_BACK; return true;
            case "space": vk = Win32Native.VK_SPACE; return true;
            case "f4": vk = Win32Native.VK_F4; return true;
            case "f5": vk = Win32Native.VK_F5; return true;
            case "up": vk = Win32Native.VK_UP; extended = true; return true;
            case "down": vk = Win32Native.VK_DOWN; extended = true; return true;
            case "left": vk = Win32Native.VK_LEFT; extended = true; return true;
            case "right": vk = Win32Native.VK_RIGHT; extended = true; return true;
            case "home": vk = Win32Native.VK_HOME; extended = true; return true;
            case "end": vk = Win32Native.VK_END; extended = true; return true;
            case "pageup": vk = Win32Native.VK_PRIOR; extended = true; return true;
            case "pagedown": vk = Win32Native.VK_NEXT; extended = true; return true;
            case "delete": vk = Win32Native.VK_DELETE; extended = true; return true;
            default: vk = 0; return false;
        }
    }

    private static T RunOnStaThread<T>(Func<T> func)
    {
        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.STA)
            return func();

        T? result = default;
        Exception? captured = null;
        var thread = new Thread(() =>
        {
            try { result = func(); }
            catch (Exception ex) { captured = ex; }
        });
        thread.IsBackground = true;
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        if (!thread.Join(TimeSpan.FromSeconds(4)))
            throw new CommandException("timeout", "Thao tác Clipboard quá hạn 4 giây.");
        if (captured is not null)
            throw new CommandException("clipboard_failed", "Lỗi truy cập Clipboard: " + captured.Message);
        return result!;
    }

    private static bool TryDecodeTextFile(ReadOnlySpan<byte> bytes, bool truncated, out string text, out string encodingName)
    {
        text = "";
        encodingName = "utf-8";
        if (bytes.Length == 0)
            return true;

        // Kiểm tra UTF-16 BOM
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            int evenLen = (bytes.Length - 2) & ~1;
            text = Encoding.Unicode.GetString(bytes.Slice(2, evenLen));
            encodingName = "utf-16le";
            return true;
        }
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            int evenLen = (bytes.Length - 2) & ~1;
            text = Encoding.BigEndianUnicode.GetString(bytes.Slice(2, evenLen));
            encodingName = "utf-16be";
            return true;
        }

        // Có byte 0x00 -> coi là nhị phân
        if (bytes.IndexOf((byte)0) >= 0)
            return false;

        var slice = bytes;
        if (slice.Length >= 3 && slice[0] == 0xEF && slice[1] == 0xBB && slice[2] == 0xBF)
            slice = slice.Slice(3);

        // Nếu bị cắt ở đúng ranh giới 1MB giữa ký tự UTF-8 nhiều byte, bỏ phần đuôi dở (tối đa 3 byte)
        if (truncated && slice.Length > 0)
            slice = TrimIncompleteTrailingUtf8(slice);

        var strictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
        try
        {
            text = strictUtf8.GetString(slice);
            encodingName = "utf-8";
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static ReadOnlySpan<byte> TrimIncompleteTrailingUtf8(ReadOnlySpan<byte> span)
    {
        int cont = 0;
        int idx = span.Length - 1;
        while (idx >= 0 && cont < 3 && (span[idx] & 0xC0) == 0x80)
        {
            cont++;
            idx--;
        }
        if (idx < 0) return span;
        byte lead = span[idx];
        int expectedLen = lead switch
        {
            < 0x80 => 1,
            >= 0xC2 and <= 0xDF => 2,
            >= 0xE0 and <= 0xEF => 3,
            >= 0xF0 and <= 0xF4 => 4,
            _ => 1,
        };
        if (1 + cont < expectedLen)
            return span.Slice(0, idx);
        return span;
    }

    private static async Task<(byte[] Data, bool Truncated)> DrainCappedAsync(Stream stream, int maxBytes)
    {
        using var ms = new MemoryStream(Math.Min(maxBytes, 8192));
        byte[] buf = new byte[8192];
        bool truncated = false;
        while (true)
        {
            int r = await stream.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false);
            if (r <= 0) break;
            int remaining = maxBytes - (int)ms.Length;
            if (remaining > 0)
            {
                int toCopy = Math.Min(remaining, r);
                ms.Write(buf, 0, toCopy);
                if (toCopy < r) truncated = true;
            }
            else
            {
                truncated = true;
            }
        }
        return (ms.ToArray(), truncated);
    }

    private static string DecodeConsoleBytes(byte[] bytes)
    {
        if (bytes.Length == 0) return "";
        string raw = Encoding.UTF8.GetString(bytes);
        return CanonicalJson.SanitizeString(raw);
    }

    private static void TryKillTree(Process proc)
    {
        try
        {
            if (!proc.HasExited)
                proc.Kill(entireProcessTree: true);
        }
        catch
        {
            // Bỏ qua nếu tiến trình đã kết thúc
        }
    }

    private static string QuoteWindowsArgument(string arg)
    {
        if (arg.Length == 0) return "\"\"";
        if (!arg.Any(c => char.IsWhiteSpace(c) || c == '"')) return arg;

        var sb = new StringBuilder();
        sb.Append('"');
        int backslashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
        }
        if (backslashes > 0)
            sb.Append('\\', backslashes * 2);
        sb.Append('"');
        return sb.ToString();
    }
}
