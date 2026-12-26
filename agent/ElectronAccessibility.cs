using System.Text.Json.Nodes;
using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Bật cây accessibility cho ứng dụng Electron/Chromium trong lúc phiên ARMED:
///  - SPI_SETSCREENREADER = TRUE để Chromium dựng cây UIA/MSAA đầy đủ thay vì cây rỗng.
///  - Gửi WM_GETOBJECT (OBJID_CLIENT) tới các cửa sổ Chrome_WidgetWin_* đang hiển thị để
///    đánh thức accessibility ngay, không phải chờ ứng dụng tự nhận diện screen reader.
/// Khi kết thúc phiên: tắt cờ — nhưng chỉ khi chính Agent đã bật (nếu người dùng thật sự
/// đang dùng screen reader từ trước thì giữ nguyên, không phá trải nghiệm của họ).
/// Mọi lỗi đều nuốt + ghi audit; đây là tối ưu phụ, không được làm hỏng phiên điều khiển.
/// </summary>
internal sealed class ElectronAccessibility
{
    private readonly AuditLogger _audit;
    private readonly object _lock = new();
    private bool _enabledByUs;

    public ElectronAccessibility(AuditLogger audit)
    {
        _audit = audit;
    }

    /// <summary>Bật khi phiên chuyển ARMED. Chạy nền vì WM_GETOBJECT có thể chờ từng cửa sổ.</summary>
    public void EnableForSession()
    {
        _ = Task.Run(() =>
        {
            try
            {
                bool? previous = Win32Native.GetScreenReaderFlag();
                bool setOk = true;
                lock (_lock)
                {
                    if (_enabledByUs)
                    {
                        // Đã bật từ phiên trước chưa tắt: giữ quyền sở hữu để cuối phiên còn tắt.
                        setOk = true;
                    }
                    else if (previous == true)
                    {
                        // Người dùng đã có screen reader thật: không đụng vào cờ, chỉ đánh thức cửa sổ.
                        _enabledByUs = false;
                    }
                    else
                    {
                        setOk = Win32Native.SetScreenReaderFlag(true);
                        _enabledByUs = setOk;
                    }
                }

                int woken = WakeChromiumWindows();
                TryAudit("electron_accessibility_on", new JsonObject
                {
                    ["previous_flag"] = previous,
                    ["set_ok"] = setOk,
                    ["enabled_by_agent"] = _enabledByUs,
                    ["windows_woken"] = woken,
                });
            }
            catch (Exception ex)
            {
                TryAudit("electron_accessibility_error", new JsonObject
                {
                    ["phase"] = "enable",
                    ["error"] = ex.Message,
                });
            }
        });
    }

    /// <summary>Tắt khi kết thúc phiên / thoát app, chỉ khi Agent là bên đã bật cờ.</summary>
    public void DisableAfterSession(string reason)
    {
        try
        {
            bool shouldDisable;
            lock (_lock)
            {
                shouldDisable = _enabledByUs;
                _enabledByUs = false;
            }
            if (!shouldDisable) return;

            bool ok = Win32Native.SetScreenReaderFlag(false);
            TryAudit("electron_accessibility_off", new JsonObject
            {
                ["reason"] = reason,
                ["set_ok"] = ok,
            });
        }
        catch (Exception ex)
        {
            TryAudit("electron_accessibility_error", new JsonObject
            {
                ["phase"] = "disable",
                ["error"] = ex.Message,
            });
        }
    }

    private static int WakeChromiumWindows()
    {
        int woken = 0;
        var targets = new List<IntPtr>();

        Win32Native.EnumWindows((hwnd, _) =>
        {
            if (!Win32Native.IsWindowVisible(hwnd)) return true;
            if (Win32Native.GetWindowPid(hwnd) == Environment.ProcessId) return true;
            string cls = Win32Native.GetWindowClass(hwnd);
            if (IsChromiumClass(cls))
                targets.Add(hwnd);
            return true;
        }, IntPtr.Zero);

        foreach (IntPtr top in targets)
        {
            SendGetObject(top);
            woken++;

            // Cửa sổ con Chrome_WidgetWin_1 / Chrome_RenderWidgetHostHWND là nơi cây accessibility sống.
            try
            {
                Win32Native.EnumChildWindows(top, (child, _) =>
                {
                    string cls = Win32Native.GetWindowClass(child);
                    if (IsChromiumClass(cls) || cls.Contains("Chrome_RenderWidgetHost", StringComparison.OrdinalIgnoreCase))
                    {
                        SendGetObject(child);
                        woken++;
                    }
                    return true;
                }, IntPtr.Zero);
            }
            catch
            {
                // Cửa sổ vừa đóng giữa chừng: bỏ qua
            }
        }

        return woken;
    }

    private static bool IsChromiumClass(string cls) =>
        cls.StartsWith("Chrome_WidgetWin", StringComparison.OrdinalIgnoreCase);

    private static void SendGetObject(IntPtr hwnd)
    {
        try
        {
            // Timeout ngắn + ABORTIFHUNG: một app treo không được chặn cả vòng đánh thức.
            Win32Native.SendMessageTimeoutW(
                hwnd,
                Win32Native.WM_GETOBJECT,
                IntPtr.Zero,
                new IntPtr(Win32Native.OBJID_CLIENT),
                Win32Native.SMTO_ABORTIFHUNG,
                250,
                out _);
        }
        catch
        {
            // Bỏ qua cửa sổ không phản hồi
        }
    }

    private void TryAudit(string evt, JsonObject fields)
    {
        try { _audit.Write(evt, fields); }
        catch { /* audit phụ, không làm hỏng phiên */ }
    }
}
