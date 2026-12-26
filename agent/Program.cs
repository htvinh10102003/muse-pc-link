namespace MusePcLink;

internal static class Program
{
    private const string SingleInstanceMutexName = @"Local\MusePcLink_SingleInstance_v1";
    private const string ShowWindowEventName = @"Local\MusePcLink_ShowWindow_v1";

    [STAThread]
    private static int Main(string[] args)
    {
        // Per-Monitor DPI v2 đặt duy nhất tại đây (SetHighDpiMode tự gọi SetProcessDpiAwarenessContext);
        // không khai báo trùng trong csproj/manifest. Phải gọi trước khi tạo bất kỳ handle cửa sổ nào.
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        using var mutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out bool createdNew);
        using var showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowWindowEventName);

        if (!createdNew)
        {
            // Đã có Muse PC Link đang chạy ở khay hệ thống -> đánh thức cửa sổ chính lên cho người dùng.
            try { showEvent.Set(); } catch { }
            return 0;
        }

        bool startMinimized = args.Any(a =>
            string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(a, "/minimized", StringComparison.OrdinalIgnoreCase));

        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) =>
        {
            MessageBox.Show(
                "Muse PC Link gặp sự cố không mong muốn: " + e.Exception.Message,
                AppPaths.AppDisplayName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        };

        using var ctx = new AgentApplicationContext(startMinimized, showEvent);
        Application.Run(ctx);
        GC.KeepAlive(mutex);
        return 0;
    }
}
