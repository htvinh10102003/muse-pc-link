using System.Diagnostics;
using System.Runtime.InteropServices;

namespace MusePcLink;

/// <summary>
/// Theo dõi các tiến trình con do Agent trực tiếp khởi chạy (app.launch, shell.exec)
/// kèm StartTime để chống tái sử dụng PID, phục vụ phân quyền taskkill và dừng khẩn cấp.
/// </summary>
internal sealed class ProcessTracker
{
    private readonly object _lock = new();
    private readonly Dictionary<int, DateTime> _spawned = new();

    public void Register(Process? proc)
    {
        if (proc is null) return;
        try
        {
            int pid = proc.Id;
            if (pid <= 0 || pid == Environment.ProcessId) return;
            DateTime startTime;
            try { startTime = proc.StartTime; }
            catch { startTime = DateTime.UtcNow; }

            lock (_lock)
            {
                _spawned[pid] = startTime;
            }
        }
        catch
        {
            // Tiến trình đã thoát ngay lập tức
        }
    }

    public bool IsSpawnedByAgent(int pid)
    {
        if (pid <= 0 || pid == Environment.ProcessId) return false;
        DateTime expectedStart;
        lock (_lock)
        {
            if (!_spawned.TryGetValue(pid, out expectedStart))
                return false;
        }

        try
        {
            using var p = Process.GetProcessById(pid);
            if (p.HasExited)
            {
                lock (_lock) _spawned.Remove(pid);
                return false;
            }
            try
            {
                // Cho phép sai số nhỏ 2 giây
                if (Math.Abs((p.StartTime - expectedStart).TotalSeconds) > 2.0)
                {
                    lock (_lock) _spawned.Remove(pid);
                    return false;
                }
            }
            catch
            {
                // Một số tiến trình không đọc được StartTime sau khi nâng quyền -> từ chối an toàn
                return false;
            }
            return true;
        }
        catch
        {
            lock (_lock) _spawned.Remove(pid);
            return false;
        }
    }

    /// <summary>Giết toàn bộ cây tiến trình con đang chạy do Agent sinh ra khi bấm Dừng khẩn cấp hoặc khóa máy.</summary>
    public void KillAllSpawned()
    {
        List<(int Pid, DateTime Start)> snapshot;
        lock (_lock)
        {
            snapshot = _spawned.Select(kv => (kv.Key, kv.Value)).ToList();
            _spawned.Clear();
        }

        foreach (var (pid, expectedStart) in snapshot)
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                if (p.HasExited) continue;
                try
                {
                    if (Math.Abs((p.StartTime - expectedStart).TotalSeconds) > 2.0)
                        continue;
                }
                catch
                {
                    continue;
                }
                p.Kill(entireProcessTree: true);
            }
            catch
            {
                // Đã thoát hoặc không còn tồn tại
            }
        }
    }
}

/// <summary>
/// Phân biệt thao tác chuột/phím tổng hợp do Agent gửi (SendInput/UIA) với thao tác vật lý
/// của người ngồi trước máy (qua GetLastInputInfo), đồng thời cung cấp hàm nhả phím khẩn cấp.
/// </summary>
internal sealed class SyntheticInputGuard
{
    private readonly object _lock = new();
    private int _activeSyntheticCount;
    private uint _ignoreUntilTick;
    private uint _lastRecordedPhysicalTick;
    private bool _initialized;

    public void BeginSynthetic()
    {
        lock (_lock)
        {
            _activeSyntheticCount++;
            _ignoreUntilTick = unchecked((uint)Environment.TickCount + 450u);
        }
    }

    public void EndSynthetic()
    {
        lock (_lock)
        {
            if (_activeSyntheticCount > 0) _activeSyntheticCount--;
            _ignoreUntilTick = unchecked((uint)Environment.TickCount + 450u);
            if (TryReadLastInputTick(out uint tick))
                _lastRecordedPhysicalTick = tick;
        }
    }

    public T RunSynthetic<T>(Func<T> action)
    {
        BeginSynthetic();
        try { return action(); }
        finally { EndSynthetic(); }
    }

    public void RunSynthetic(Action action)
    {
        BeginSynthetic();
        try { action(); }
        finally { EndSynthetic(); }
    }

    /// <summary>
    /// Kiểm tra xem kể từ lần kiểm trước có xuất hiện chuột/phím vật lý từ người dùng không.
    /// Gọi định kỳ khi phiên đang Armed để tự động tạm dừng 5 giây nếu người dùng chạm máy.
    /// </summary>
    public bool DetectNewPhysicalInput()
    {
        if (!TryReadLastInputTick(out uint inputTick))
            return false;

        lock (_lock)
        {
            if (!_initialized)
            {
                _initialized = true;
                _lastRecordedPhysicalTick = inputTick;
                return false;
            }

            if (inputTick == _lastRecordedPhysicalTick)
                return false;

            _lastRecordedPhysicalTick = inputTick;
            if (_activeSyntheticCount > 0)
                return false;

            // So sánh khoảng cách unsigned tick: nếu inputTick nằm trước mốc _ignoreUntilTick -> bỏ qua
            int deltaFromIgnore = unchecked((int)(inputTick - _ignoreUntilTick));
            if (deltaFromIgnore <= 0)
                return false;

            return true;
        }
    }

    public void ResetBaseline()
    {
        if (!TryReadLastInputTick(out uint tick)) return;
        lock (_lock)
        {
            _initialized = true;
            _lastRecordedPhysicalTick = tick;
        }
    }

    private static bool TryReadLastInputTick(out uint tick)
    {
        var info = new Win32Native.LASTINPUTINFO
        {
            cbSize = (uint)Marshal.SizeOf<Win32Native.LASTINPUTINFO>(),
        };
        if (Win32Native.GetLastInputInfo(ref info))
        {
            tick = info.dwTime;
            return true;
        }
        tick = 0;
        return false;
    }

    /// <summary>Nhả toàn bộ các phím bổ trợ (Ctrl, Alt, Shift) phòng trường hợp phiên bị cắt giữa chừng.</summary>
    public void ReleaseAllModifiers()
    {
        RunSynthetic(() =>
        {
            ushort[] vks = { Win32Native.VK_CONTROL, Win32Native.VK_MENU, Win32Native.VK_SHIFT };
            var inputs = new Win32Native.INPUT[vks.Length];
            for (int i = 0; i < vks.Length; i++)
            {
                inputs[i] = new Win32Native.INPUT
                {
                    type = Win32Native.INPUT_KEYBOARD,
                    U = new Win32Native.InputUnion
                    {
                        ki = new Win32Native.KEYBDINPUT
                        {
                            wVk = vks[i],
                            dwFlags = Win32Native.KEYEVENTF_KEYUP,
                        },
                    },
                };
            }
            try { Win32Native.SendInput((uint)inputs.Length, inputs, Marshal.SizeOf<Win32Native.INPUT>()); }
            catch { }
        });
    }
}
