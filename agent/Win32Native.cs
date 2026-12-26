using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace MusePcLink;

/// <summary>
/// Toàn bộ khai báo Win32 P/Invoke cho quản lý cửa sổ, DPI, SendInput, RegisterHotKey,
/// kiểm tra khóa màn hình, kiểm tra token elevation, PrintWindow, Thùng rác và WinVerifyTrust.
/// </summary>
internal static class Win32Native
{
    // ---------- Hằng số ----------
    public const int WM_HOTKEY = 0x0312;

    public const uint MOD_ALT = 0x0001;
    public const uint MOD_CONTROL = 0x0002;
    public const uint MOD_SHIFT = 0x0004;
    public const uint MOD_WIN = 0x0008;
    public const uint MOD_NOREPEAT = 0x4000;

    public const ushort VK_ESCAPE = 0x1B;
    public const ushort VK_BACK = 0x08;
    public const ushort VK_TAB = 0x09;
    public const ushort VK_RETURN = 0x0D;
    public const ushort VK_SHIFT = 0x10;
    public const ushort VK_CONTROL = 0x11;
    public const ushort VK_MENU = 0x12; // Alt
    public const ushort VK_SPACE = 0x20;
    public const ushort VK_PRIOR = 0x21; // PageUp
    public const ushort VK_NEXT = 0x22;  // PageDown
    public const ushort VK_END = 0x23;
    public const ushort VK_HOME = 0x24;
    public const ushort VK_LEFT = 0x25;
    public const ushort VK_UP = 0x26;
    public const ushort VK_RIGHT = 0x27;
    public const ushort VK_DOWN = 0x28;
    public const ushort VK_DELETE = 0x2E;
    public const ushort VK_F4 = 0x73;
    public const ushort VK_F5 = 0x74;

    public const int GWL_STYLE = -16;
    public const int GWL_EXSTYLE = -20;
    public const long WS_VISIBLE = 0x10000000L;
    public const long WS_EX_TOOLWINDOW = 0x00000080L;
    public const long WS_EX_APPWINDOW = 0x00040000L;
    public const long WS_EX_NOACTIVATE = 0x08000000L;
    public const int WS_EX_TOPMOST_I = 0x00000008;
    public const int WS_EX_TRANSPARENT_I = 0x00000020;
    public const int WS_EX_TOOLWINDOW_I = 0x00000080;
    public const int WS_EX_LAYERED_I = 0x00080000;
    public const int WS_EX_APPWINDOW_I = 0x00040000;
    public const int WS_EX_NOACTIVATE_I = 0x08000000;
    public const int WS_POPUP_I = unchecked((int)0x80000000);

    // ---------- Overlay (banner click-through, cửa sổ layered per-pixel alpha) ----------
    public const int WM_MOUSEACTIVATE = 0x0021;
    public const int WM_NCHITTEST = 0x0084;
    public const int WM_SETTINGCHANGE = 0x001A;
    public const int WM_DISPLAYCHANGE = 0x007E;
    public const int WM_DPICHANGED = 0x02E0;
    public const int EM_SETMARGINS = 0x00D3;
    public const int EC_LEFTMARGIN = 0x0001;
    public const int EC_RIGHTMARGIN = 0x0002;
    public const int MA_NOACTIVATE = 3;
    public const int HTTRANSPARENT = -1;

    public const uint WDA_NONE = 0x00000000;
    public const uint WDA_EXCLUDEFROMCAPTURE = 0x00000011; // Windows 10 2004+

    public const int ULW_ALPHA = 0x00000002;
    public const byte AC_SRC_OVER = 0x00;
    public const byte AC_SRC_ALPHA = 0x01;

    public static readonly IntPtr HWND_TOPMOST = new(-1);
    public const uint SWP_NOSIZE = 0x0001;
    public const uint SWP_NOMOVE = 0x0002;
    public const uint SWP_NOACTIVATE = 0x0010;
    public const uint SWP_NOOWNERZORDER = 0x0200;

    public const uint MONITOR_DEFAULTTOPRIMARY = 0x00000001;
    public const uint MONITOR_DEFAULTTONEAREST = 0x00000002;
    public const int MDT_EFFECTIVE_DPI = 0;

    public const int SW_RESTORE = 9;
    public const int SW_SHOW = 5;

    public const uint GA_ROOT = 2;
    public const uint GA_ROOTOWNER = 3;

    public const uint PW_RENDERFULLCONTENT = 0x00000002;

    public const int DWMWA_EXTENDED_FRAME_BOUNDS = 9;
    public const int DWMWA_CLOAKED = 14;

    public const uint INPUT_MOUSE = 0;
    public const uint INPUT_KEYBOARD = 1;

    public const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
    public const uint KEYEVENTF_KEYUP = 0x0002;
    public const uint KEYEVENTF_UNICODE = 0x0004;

    public const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    public const uint MOUSEEVENTF_LEFTUP = 0x0004;
    public const uint MOUSEEVENTF_RIGHTDOWN = 0x0008;
    public const uint MOUSEEVENTF_RIGHTUP = 0x0010;
    public const uint MOUSEEVENTF_MIDDLEDOWN = 0x0020;
    public const uint MOUSEEVENTF_MIDDLEUP = 0x0040;
    public const uint MOUSEEVENTF_WHEEL = 0x0800;

    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint TOKEN_QUERY = 0x0008;
    public const int TokenElevationClass = 20;

    public const uint DESKTOP_SWITCHDESKTOP = 0x0100;

    // ---------- Accessibility (Electron/Chromium) & quiescence ----------
    public const uint SPI_GETSCREENREADER = 0x0046;
    public const uint SPI_SETSCREENREADER = 0x0047;
    public const uint SPIF_SENDCHANGE = 0x0002;
    public const int WM_GETOBJECT = 0x003D;
    public const int OBJID_CLIENT = -4;
    public const uint SMTO_ABORTIFHUNG = 0x0002;
    public const uint GW_OWNER = 4;
    public const long WS_POPUP = 0x80000000L;

    public static readonly IntPtr DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = new(-4);

    // ---------- Structs ----------

    [StructLayout(LayoutKind.Sequential)]
    public struct POINT
    {
        public int X;
        public int Y;
        public POINT(int x, int y) { X = x; Y = y; }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;

        public int Width => Right - Left;
        public int Height => Bottom - Top;
        public Rectangle ToRectangle() => Rectangle.FromLTRB(Left, Top, Right, Bottom);
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SIZE
    {
        public int cx;
        public int cy;
        public SIZE(int w, int h) { cx = w; cy = h; }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct BLENDFUNCTION
    {
        public byte BlendOp;
        public byte BlendFlags;
        public byte SourceConstantAlpha;
        public byte AlphaFormat;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MONITORINFO
    {
        public int cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LASTINPUTINFO
    {
        public uint cbSize;
        public uint dwTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct INPUT
    {
        public uint type;
        public InputUnion U;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct InputUnion
    {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
        [FieldOffset(0)] public HARDWAREINPUT hi;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MOUSEINPUT
    {
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KEYBDINPUT
    {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct HARDWAREINPUT
    {
        public uint uMsg;
        public ushort wParamL;
        public ushort wParamH;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_ELEVATION
    {
        public uint TokenIsElevated;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SHFILEOPSTRUCTW
    {
        public IntPtr hwnd;
        public uint wFunc;
        public string pFrom;
        public string? pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)] public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        public string? lpszProgressTitle;
    }

    public const uint FO_DELETE = 0x0003;
    public const ushort FOF_SILENT = 0x0004;
    public const ushort FOF_NOCONFIRMATION = 0x0010;
    public const ushort FOF_ALLOWUNDO = 0x0040;
    public const ushort FOF_NOERRORUI = 0x0400;

    // ---------- WinVerifyTrust (Authenticode) ----------

    public static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    // ---------- P/Invoke ----------

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);

    [DllImport("user32.dll")]
    public static extern uint GetDpiForSystem();

    [DllImport("user32.dll")]
    public static extern uint GetDpiForWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    public static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool UnregisterHotKey(IntPtr hWnd, int id);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool BringWindowToTop(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll")]
    public static extern int GetWindowTextLengthW(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    private static extern IntPtr GetWindowLongPtr64(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")]
    private static extern int GetWindowLong32(IntPtr hWnd, int nIndex);

    public static long GetWindowLongVal(IntPtr hWnd, int nIndex) =>
        IntPtr.Size == 8 ? GetWindowLongPtr64(hWnd, nIndex).ToInt64() : GetWindowLong32(hWnd, nIndex);

    [DllImport("user32.dll")]
    public static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

    [DllImport("user32.dll")]
    public static extern IntPtr GetAncestor(IntPtr hwnd, uint gaFlags);

    [DllImport("user32.dll")]
    public static extern IntPtr WindowFromPoint(POINT Point);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetCursorPos(int X, int Y);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, [MarshalAs(UnmanagedType.Bool)] bool fAttach);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern IntPtr OpenInputDesktop(uint dwFlags, [MarshalAs(UnmanagedType.Bool)] bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetUserObjectInformationW(IntPtr hObj, int nIndex, StringBuilder pvInfo, uint nLength, out uint lpnLengthNeeded);

    [DllImport("kernel32.dll")]
    public static extern uint GetCurrentThreadId();

    // ---------- Keep-awake + hiện diện người dùng ----------
    public const uint ES_CONTINUOUS = 0x80000000;
    public const uint ES_SYSTEM_REQUIRED = 0x00000001;
    // Cố ý KHÔNG dùng ES_DISPLAY_REQUIRED: chỉ giữ hệ thống thức, không ép màn hình sáng.

    /// <summary>Đặt trạng thái nguồn cho thread gọi (phải là thread sống lâu, vd UI thread).</summary>
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint SetThreadExecutionState(uint esFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint processAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, out TOKEN_ELEVATION TokenInformation, uint TokenInformationLength, out uint ReturnLength);

    [DllImport("dwmapi.dll")]
    public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out int pvAttribute, int cbAttribute);

    [DllImport("dwmapi.dll")]
    public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out RECT pvAttribute, int cbAttribute);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    public static extern int SHFileOperationW(ref SHFILEOPSTRUCTW lpFileOp);

    // ---------- Overlay: layered window, display affinity, monitor/DPI ----------

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool UpdateLayeredWindow(IntPtr hwnd, IntPtr hdcDst, ref POINT pptDst, ref SIZE psize,
        IntPtr hdcSrc, ref POINT pptSrc, int crKey, ref BLENDFUNCTION pblend, int dwFlags);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll")]
    public static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("gdi32.dll", SetLastError = true)]
    public static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    public static extern IntPtr SelectObject(IntPtr hdc, IntPtr hgdiobj);

    [DllImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteObject(IntPtr hObject);

    [DllImport("user32.dll")]
    public static extern IntPtr MonitorFromPoint(POINT pt, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetMonitorInfoW(IntPtr hMonitor, ref MONITORINFO lpmi);

    [DllImport("shcore.dll")]
    public static extern int GetDpiForMonitor(IntPtr hmonitor, int dpiType, out uint dpiX, out uint dpiY);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr SendMessageW(IntPtr hWnd, int Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, IntPtr pvParam, uint fWinIni);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, int Msg, IntPtr wParam, IntPtr lParam,
        uint fuFlags, uint uTimeout, out IntPtr lpdwResult);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern uint GetClipboardSequenceNumber();

    [StructLayout(LayoutKind.Sequential)]
    public struct GUITHREADINFO
    {
        public uint cbSize;
        public uint flags;
        public IntPtr hwndActive;
        public IntPtr hwndFocus;
        public IntPtr hwndCapture;
        public IntPtr hwndMenuOwner;
        public IntPtr hwndMoveSize;
        public IntPtr hwndCaret;
        public RECT rcCaret;
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetGUIThreadInfo(uint idThread, ref GUITHREADINFO lpgui);

    /// <summary>Đọc cờ screen reader hiện tại của hệ thống (SPI_GETSCREENREADER); null nếu không đọc được.</summary>
    public static bool? GetScreenReaderFlag()
    {
        try
        {
            // pvParam trỏ tới BOOL nhận kết quả.
            IntPtr buf = Marshal.AllocHGlobal(sizeof(int));
            try
            {
                Marshal.WriteInt32(buf, 0);
                if (!SystemParametersInfoW(SPI_GETSCREENREADER, 0, buf, 0))
                    return null;
                return Marshal.ReadInt32(buf) != 0;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Đặt cờ screen reader (SPI_SETSCREENREADER, uiParam = TRUE/FALSE) kèm SPIF_SENDCHANGE.</summary>
    public static bool SetScreenReaderFlag(bool enabled)
    {
        try
        {
            return SystemParametersInfoW(SPI_SETSCREENREADER, enabled ? 1u : 0u, IntPtr.Zero, SPIF_SENDCHANGE);
        }
        catch
        {
            return false;
        }
    }

    public static void SetTextBoxHorizontalMargins(IntPtr textBoxHwnd, int leftPx, int rightPx)
    {
        if (textBoxHwnd == IntPtr.Zero) return;
        int left = Math.Clamp(leftPx, 0, 255);
        int right = Math.Clamp(rightPx, 0, 255);
        int lParam = (right << 16) | left;
        try
        {
            SendMessageW(textBoxHwnd, EM_SETMARGINS, new IntPtr(EC_LEFTMARGIN | EC_RIGHTMARGIN), new IntPtr(lParam));
        }
        catch
        {
            // Bỏ qua nếu handle chưa sẵn sàng
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true, CharSet = CharSet.Unicode)]
    public static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

    // ---------- Helpers cấp cao ----------

    public static string GetWindowTitle(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero) return "";
        int len = GetWindowTextLengthW(hwnd);
        if (len <= 0) return "";
        var sb = new StringBuilder(Math.Min(len + 4, 2048));
        int read = GetWindowTextW(hwnd, sb, sb.Capacity);
        return read > 0 ? sb.ToString(0, read) : "";
    }

    public static string GetWindowClass(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero) return "";
        var sb = new StringBuilder(256);
        int read = GetClassNameW(hwnd, sb, sb.Capacity);
        return read > 0 ? sb.ToString(0, read) : "";
    }

    public static int GetWindowPid(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero) return 0;
        GetWindowThreadProcessId(hwnd, out uint pid);
        return (int)pid;
    }

    public static string GetProcessNameSafe(int pid)
    {
        if (pid <= 0) return "";
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.ProcessName ?? "";
        }
        catch
        {
            return "";
        }
    }

    public static bool IsWindowCloaked(IntPtr hwnd)
    {
        try
        {
            int hr = DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, out int cloaked, sizeof(int));
            return hr == 0 && cloaked != 0;
        }
        catch
        {
            return false;
        }
    }

    public static RECT GetVisibleWindowBounds(IntPtr hwnd)
    {
        try
        {
            if (DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, out RECT dwmRect, Marshal.SizeOf<RECT>()) == 0
                && dwmRect.Width > 0 && dwmRect.Height > 0)
            {
                return dwmRect;
            }
        }
        catch
        {
            // Fallback GetWindowRect
        }
        GetWindowRect(hwnd, out RECT rect);
        return rect;
    }

    /// <summary>
    /// Kiểm tra tiến trình đích có đang chạy quyền elevated (admin/system) không.
    /// Nếu không mở được process/token vì ACCESS_DENIED khi Agent chạy quyền thường -> coi là elevated (an toàn).
    /// </summary>
    public static bool IsProcessElevated(int pid)
    {
        if (pid <= 0) return false;
        if (pid == Environment.ProcessId) return IsCurrentProcessElevated;

        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            return err == 5; // ERROR_ACCESS_DENIED -> tiến trình hệ thống/bảo vệ cao hơn
        }

        try
        {
            if (!OpenProcessToken(hProc, TOKEN_QUERY, out IntPtr hToken) || hToken == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                return err == 5;
            }
            try
            {
                if (GetTokenInformation(hToken, TokenElevationClass, out TOKEN_ELEVATION elev, (uint)Marshal.SizeOf<TOKEN_ELEVATION>(), out _))
                    return elev.TokenIsElevated != 0;
                return false;
            }
            finally
            {
                CloseHandle(hToken);
            }
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    public static bool IsCurrentProcessElevated { get; } = DetectCurrentProcessElevation();

    private static bool DetectCurrentProcessElevation()
    {
        try
        {
            using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            var principal = new System.Security.Principal.WindowsPrincipal(id);
            return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Kiểm tra desktop hiện tại có phải Secure Desktop / Lock Screen không.</summary>
    public static bool IsWorkstationLocked()
    {
        IntPtr hDesk = IntPtr.Zero;
        try
        {
            hDesk = OpenInputDesktop(0, false, DESKTOP_SWITCHDESKTOP);
            if (hDesk == IntPtr.Zero)
                return true; // Secure desktop (Winlogon / UAC) không cho mở từ user thường

            const int UOI_NAME = 2;
            var sb = new StringBuilder(128);
            if (GetUserObjectInformationW(hDesk, UOI_NAME, sb, (uint)(sb.Capacity * 2), out _))
            {
                string name = sb.ToString();
                if (!string.IsNullOrEmpty(name) && !name.Equals("Default", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (hDesk != IntPtr.Zero) CloseDesktop(hDesk);
        }
    }

    /// <summary>Kiểm tra cửa sổ tại điểm có thuộc Taskbar, nút Start, System Tray hoặc Shell overflow không.</summary>
    public static bool IsTaskbarOrShellTrayWindow(IntPtr hitHwnd)
    {
        if (hitHwnd == IntPtr.Zero) return false;
        IntPtr root = GetAncestor(hitHwnd, GA_ROOT);
        string hitClass = GetWindowClass(hitHwnd);
        string rootClass = root != IntPtr.Zero ? GetWindowClass(root) : hitClass;

        if (IsForbiddenShellClass(hitClass) || IsForbiddenShellClass(rootClass))
            return true;

        int pid = GetWindowPid(root != IntPtr.Zero ? root : hitHwnd);
        string proc = GetProcessNameSafe(pid);
        if (proc.Equals("StartMenuExperienceHost", StringComparison.OrdinalIgnoreCase) ||
            proc.Equals("SearchHost", StringComparison.OrdinalIgnoreCase) ||
            proc.Equals("ShellExperienceHost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static bool IsForbiddenShellClass(string cls)
    {
        if (string.IsNullOrEmpty(cls)) return false;
        return cls.Equals("Shell_TrayWnd", StringComparison.OrdinalIgnoreCase)
            || cls.Equals("Shell_SecondaryTrayWnd", StringComparison.OrdinalIgnoreCase)
            || cls.Equals("NotifyIconOverflowWindow", StringComparison.OrdinalIgnoreCase)
            || cls.Equals("TopLevelWindowForOverflowXamlIsland", StringComparison.OrdinalIgnoreCase)
            || cls.Equals("TrayNotifyWnd", StringComparison.OrdinalIgnoreCase)
            || cls.Equals("MSTaskSwWClass", StringComparison.OrdinalIgnoreCase)
            || cls.Equals("MSTaskListWClass", StringComparison.OrdinalIgnoreCase)
            || cls.Equals("ReBarWindow32", StringComparison.OrdinalIgnoreCase)
            || cls.Equals("Start", StringComparison.OrdinalIgnoreCase)
            || cls.Equals("DV2ControlHost", StringComparison.OrdinalIgnoreCase);
    }

    public static int GetScalingPercentForWindow(IntPtr hwnd)
    {
        try
        {
            uint dpi = hwnd != IntPtr.Zero && IsWindow(hwnd) ? GetDpiForWindow(hwnd) : GetDpiForSystem();
            if (dpi == 0) dpi = 96;
            return (int)Math.Round(dpi * 100.0 / 96.0);
        }
        catch
        {
            return 100;
        }
    }

    /// <summary>DPI hiệu dụng (%) của màn hình chứa điểm vật lý (x,y); null nếu không lấy được.</summary>
    public static int? GetScalingPercentForPoint(int x, int y)
    {
        try
        {
            IntPtr hMon = MonitorFromPoint(new POINT(x, y), MONITOR_DEFAULTTONEAREST);
            if (hMon == IntPtr.Zero) return null;
            if (GetDpiForMonitor(hMon, MDT_EFFECTIVE_DPI, out uint dx, out _) != 0 || dx == 0)
                return null;
            return (int)Math.Round(dx * 100.0 / 96.0);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Lấy Bounds, WorkingArea (pixel vật lý, process Per-Monitor V2) và DPI hiệu dụng của màn hình chính.
    /// Luôn đọc mới từ Win32 (không cache) để đúng ngay sau khi đổi độ phân giải / scale / vị trí taskbar.
    /// </summary>
    public static (Rectangle Bounds, Rectangle WorkingArea, uint Dpi) GetPrimaryMonitorInfo(uint fallbackDpi)
    {
        try
        {
            IntPtr hMon = MonitorFromPoint(new POINT(0, 0), MONITOR_DEFAULTTOPRIMARY);
            var mi = new MONITORINFO { cbSize = Marshal.SizeOf<MONITORINFO>() };
            if (hMon != IntPtr.Zero && GetMonitorInfoW(hMon, ref mi))
            {
                uint dpi = 0;
                try
                {
                    if (GetDpiForMonitor(hMon, MDT_EFFECTIVE_DPI, out uint dx, out _) == 0)
                        dpi = dx;
                }
                catch
                {
                    // shcore.dll không có (rất cũ) -> dùng fallback
                }
                if (dpi == 0) dpi = fallbackDpi;
                return (mi.rcMonitor.ToRectangle(), mi.rcWork.ToRectangle(), dpi == 0 ? 96u : dpi);
            }
        }
        catch
        {
            // Fallback Screen.PrimaryScreen bên dưới
        }

        var scr = Screen.PrimaryScreen;
        var bounds = scr?.Bounds ?? new Rectangle(0, 0, GetSystemMetrics(0), GetSystemMetrics(1));
        var work = scr?.WorkingArea ?? bounds;
        return (bounds, work, fallbackDpi == 0 ? 96u : fallbackDpi);
    }

    public static string TryGetLongPath(string path)
    {
        try
        {
            var sb = new StringBuilder(1024);
            uint len = GetLongPathNameW(path, sb, (uint)sb.Capacity);
            if (len > sb.Capacity)
            {
                sb = new StringBuilder((int)len + 4);
                len = GetLongPathNameW(path, sb, (uint)sb.Capacity);
            }
            if (len > 0 && len < sb.Capacity)
                return sb.ToString(0, (int)len);
        }
        catch
        {
            // Giữ nguyên path đầu vào nếu không tồn tại
        }
        return path;
    }

    /// <summary>Chuyển file/thư mục vào Thùng rác bằng SHFileOperationW (không bật hộp thoại chặn).</summary>
    public static void MoveToRecycleBinOrDelete(string fullPath)
    {
        // SHFileOperationW yêu cầu chuỗi kết thúc bằng 2 ký tự null (\0\0).
        var op = new SHFILEOPSTRUCTW
        {
            hwnd = IntPtr.Zero,
            wFunc = FO_DELETE,
            pFrom = fullPath + "\0\0",
            pTo = null,
            fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT,
        };
        int rc = SHFileOperationW(ref op);
        if (rc == 0 && !op.fAnyOperationsAborted && !File.Exists(fullPath) && !Directory.Exists(fullPath))
            return;

        // Fallback cho ổ mạng/ổ rời không hỗ trợ Recycle Bin:
        if (File.Exists(fullPath))
            File.Delete(fullPath);
        else if (Directory.Exists(fullPath))
            Directory.Delete(fullPath, recursive: true);
        else if (rc != 0)
            throw new Win32Exception(rc, $"Không xóa được đường dẫn (mã lỗi SHFileOperation 0x{rc:X})");
    }
}
