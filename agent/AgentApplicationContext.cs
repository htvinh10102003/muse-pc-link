using System.Diagnostics;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Cửa sổ thông điệp ẩn dùng riêng cho RegisterHotKey (Ctrl+Alt+Shift+Esc)
/// để phím tắt dừng khẩn cấp luôn hoạt động ngay cả khi cửa sổ chính đang ẩn ở khay hệ thống.
/// </summary>
internal sealed class GlobalHotkeyWindow : NativeWindow, IDisposable
{
    private const int KillSwitchHotkeyId = 0x4D50; // "MP"

    private readonly Action _onHotkeyPressed;
    private bool _registered;

    public GlobalHotkeyWindow(Action onHotkeyPressed)
    {
        _onHotkeyPressed = onHotkeyPressed;
        CreateHandle(new CreateParams
        {
            Caption = "MusePCLinkHotkeySink",
        });
    }

    public bool IsRegistered => _registered;

    public bool SetEnabled(bool enable)
    {
        if (Handle == IntPtr.Zero) return false;

        if (!enable)
        {
            if (_registered)
            {
                Win32Native.UnregisterHotKey(Handle, KillSwitchHotkeyId);
                _registered = false;
            }
            return true;
        }

        if (_registered) return true;

        uint mods = Win32Native.MOD_CONTROL | Win32Native.MOD_ALT | Win32Native.MOD_SHIFT | Win32Native.MOD_NOREPEAT;
        _registered = Win32Native.RegisterHotKey(Handle, KillSwitchHotkeyId, mods, Win32Native.VK_ESCAPE);
        return _registered;
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == Win32Native.WM_HOTKEY && m.WParam.ToInt32() == KillSwitchHotkeyId)
        {
            _onHotkeyPressed();
            return;
        }
        base.WndProc(ref m);
    }

    public void Dispose()
    {
        SetEnabled(false);
        if (Handle != IntPtr.Zero)
            DestroyHandle();
    }
}

/// <summary>
/// Điều phối vòng đời toàn bộ ứng dụng Muse PC Link:
///  - Khởi tạo khóa Ed25519, config.json, AuditLogger (ACL chỉ user hiện tại).
///  - Nối SessionManager + WindowsPolicyFacts + PolicyEngine + WindowsCommandExecutor + CommandProcessor.
///  - Chạy TailnetTcpServer (100.64.0.0/10:47631).
///  - Quản lý NotifyIcon khay hệ thống, menu tiếng Việt, phím tắt Ctrl+Alt+Shift+Esc,
///    sự kiện khóa màn hình / sleep (SystemEvents), MainForm và OnboardingForm.
/// </summary>
internal sealed class AgentApplicationContext : ApplicationContext
{
    private readonly SynchronizationContext _uiSync;
    private readonly IClock _clock = SystemClock.Instance;
    private readonly EventWaitHandle? _showWindowEvent;
    private readonly RegisteredWaitHandle? _showWindowWaitReg;

    private readonly Image? _logoImage;
    private readonly Image? _donateQrImage;
    private readonly Icon _appIcon;
    private readonly AgentConfig _config;
    private readonly AgentIdentity _identity;
    private readonly AuditLogger _audit;
    private readonly SessionManager _sessions;
    private readonly ProcessTracker _processes;
    private readonly SyntheticInputGuard _inputGuard;
    private readonly UiSnapshotStore _uiSnapshots;
    private readonly CaptureStore _captures;
    private readonly UiAutomationService _uiService;
    private readonly ScreenCaptureService _captureService;
    private readonly OcrService _ocrService;
    private readonly ElectronAccessibility _electronAccessibility;
    private readonly WindowsPolicyFacts _policyFacts;
    private readonly PolicyEngine _policyEngine;
    private readonly MacroStore _macroStore;
    private readonly UpdateChecker _updateChecker;
    private readonly UpdateInstaller _updateInstaller = new();
    private bool _updateInProgress;
    private readonly JobManager _jobs;
    private readonly KeepAwakeService _keepAwake = new();
    private DateTimeOffset? _lastPhysicalInputAt;
    private readonly WindowsCommandExecutor _executor;
    private readonly ActivityTrackingExecutor _activity;
    private readonly ControlBannerOverlay _overlay;
    private readonly CommandProcessor _processor;
    private readonly TailnetTcpServer _tcpServer;
    private readonly TailscaleManager _tailscaleManager;
    private readonly GlobalHotkeyWindow _hotkeyWindow;

    private readonly NotifyIcon _trayIcon;
    private readonly ContextMenuStrip _trayMenu;
    private readonly ToolStripMenuItem _menuStatusItem;
    private readonly ToolStripMenuItem _menuShowCodeItem;
    private readonly ToolStripMenuItem _menuNewCodeItem;
    private readonly ToolStripMenuItem _menuStopNowItem;

    private readonly System.Windows.Forms.Timer _tickTimer;

    private MainForm? _mainForm;
    private OnboardingForm? _onboardingForm;
    private SessionHistoryForm? _historyForm;
    private DateTimeOffset _lastUpdateCheckAttempt = DateTimeOffset.MinValue;
    private string? _noticeMessage;
    private bool _exiting;
    private bool _overlayAffinityAudited;

    public AgentApplicationContext(bool startMinimized, EventWaitHandle? showWindowEvent)
    {
        _uiSync = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
        SynchronizationContext.SetSynchronizationContext(_uiSync);
        _showWindowEvent = showWindowEvent;

        _logoImage = AppPaths.LoadEmbeddedLogo();
        _donateQrImage = AppPaths.LoadEmbeddedDonateQr();
        _appIcon = AppPaths.LoadEmbeddedIcon();

        // 1. Nạp cấu hình, khóa thư mục nhật ký và khóa Ed25519 cạnh exe với ACL chỉ user hiện tại
        _config = AgentConfig.Load(AppPaths.ConfigPath);
        if (!File.Exists(AppPaths.ConfigPath))
            AgentKeyStore.SaveConfigRestricted(_config, AppPaths.ConfigPath, out _);
        else
            AclHelper.TryRestrictFileToCurrentUser(AppPaths.ConfigPath, out _);

        AclHelper.TryRestrictDirectoryToCurrentUser(AppPaths.LogsDirectory, out var logAclWarn);
        _audit = new AuditLogger(AppPaths.LogsDirectory, _clock);
        AclHelper.TryRestrictFileToCurrentUser(_audit.CurrentFilePath(), out _);

        _identity = AgentKeyStore.LoadOrCreate(AppPaths.KeysPath, out var keyAclWarn);

        TryWriteAudit("agent_start", new JsonObject
        {
            ["version"] = AppPaths.AgentVersion,
            ["machine"] = Environment.MachineName,
            ["port"] = _config.Port,
            ["key_acl_warn"] = keyAclWarn,
            ["log_acl_warn"] = logAclWarn,
        });

        // 2. Khởi tạo SessionManager + Policy + Executor + CommandProcessor
        _sessions = new SessionManager(
            _clock,
            codeLifetime: TimeSpan.FromMinutes(15),
            idleTimeout: TimeSpan.FromMinutes(Math.Clamp(_config.IdleTimeoutMinutes, 1, 24 * 60)));

        if (Win32Native.IsWorkstationLocked())
            _sessions.Lock();

        _processes = new ProcessTracker();
        _inputGuard = new SyntheticInputGuard();
        _uiSnapshots = new UiSnapshotStore(_clock);
        _captures = new CaptureStore(_clock);
        _uiService = new UiAutomationService(_uiSnapshots, _inputGuard, _clock);
        _captureService = new ScreenCaptureService(_captures, _clock);
        _ocrService = new OcrService(_captureService, _uiSnapshots, _clock);
        _electronAccessibility = new ElectronAccessibility(_audit);
        _macroStore = new MacroStore(AppPaths.MacrosPath, _clock);
        AclHelper.TryRestrictFileToCurrentUser(AppPaths.MacrosPath, out _);
        AppPaths.EnsureTrustedFoldersFile();
        AclHelper.TryRestrictFileToCurrentUser(AppPaths.TrustedFoldersPath, out _);
        _updateChecker = new UpdateChecker(AppPaths.UpdateCheckPath);
        _policyFacts = new WindowsPolicyFacts(AppPaths.BaseDirectory, _uiService, _processes, _macroStore);
        _policyEngine = new PolicyEngine(_policyFacts);

        _jobs = new JobManager(
            _clock,
            onProcessStarted: proc => _processes.Register(proc),
            onAudit: (evt, fields) => TryWriteAudit(evt, fields));
        _executor = new WindowsCommandExecutor(
            _sessions,
            _config,
            _policyFacts,
            _policyEngine,
            _uiService,
            _captureService,
            _ocrService,
            _processes,
            _inputGuard,
            _audit,
            _macroStore,
            () => _tcpServer?.BoundIpString,
            jobs: _jobs,
            isKeepAwakeActive: () => _keepAwake.IsActive);

        // Banner overlay trên cùng màn hình chính (click-through, loại khỏi ảnh chụp màn hình).
        // Bọc executor để biết "đang thực thi lệnh" mà không sửa CommandProcessor/WindowsCommandExecutor;
        // sự kiện phát từ thread pool -> PostToUi và đọc lại IsBusy trên UI thread.
        _overlay = new ControlBannerOverlay();
        _activity = new ActivityTrackingExecutor(_executor);
        _activity.BusyChanged += () => PostToUi(() => _overlay.SetExecuting(_activity.IsBusy));

        _processor = new CommandProcessor(_sessions, _identity, _policyEngine, _activity, _audit, _clock,
            confirmPrompter: new WindowsConfirmPrompter(
                _uiSync,
                () => _lastPhysicalInputAt,
                () => _sessions.IsLocked));
        _processor.Notice += msg => PostToUi(() =>
        {
            _noticeMessage = msg;
            RefreshAllUi();
        });

        _sessions.SessionOpened += sess =>
        {
            _inputGuard.ResetBaseline();
            // Phiên ARMED: bật accessibility cho Electron/Chromium (SPI_SETSCREENREADER + WM_GETOBJECT).
            _electronAccessibility.EnableForSession();
            PostToUi(() =>
            {
                _noticeMessage = null;
                RefreshAllUi();
                ShowTrayNotice("Muse đã kết nối và bắt đầu phiên điều khiển.");
            });
        };

        _sessions.SessionEnded += ended =>
        {
            // Kết thúc phiên: tắt cờ screen reader nếu chính Agent đã bật, xóa snapshot/mark/tile diff.
            _electronAccessibility.DisableAfterSession(ended.Reason.ToString());
            _uiSnapshots.Clear();
            _captures.Clear();
            _captureService.ClearTileCache();
            _inputGuard.ReleaseAllModifiers();
            // Job nền gắn với phiên đã duyệt nó: phiên kết thúc (mọi lý do) là hủy job + nhả keep-awake.
            _jobs.CancelAll("session_ended_" + ended.Reason);
            PostToUi(() => _keepAwake.Release());
            if (ended.Reason is EndReason.UserStop or EndReason.ScreenLocked or EndReason.Shutdown)
                _processes.KillAllSpawned();

            TryWriteAudit("session_end", new JsonObject
            {
                ["session"] = ended.Id,
                ["reason"] = ended.Reason.ToString(),
            });

            PostToUi(RefreshAllUi);
        };

        _sessions.Changed += () => PostToUi(RefreshAllUi);

        // 3. Máy chủ TCP chỉ trên dải Tailscale 100.64.0.0/10
        _tcpServer = new TailnetTcpServer(_config.Port, _processor, _audit);
        _tcpServer.StateChanged += () => PostToUi(RefreshAllUi);
        _tailscaleManager = new TailscaleManager(_audit);

        // 4. Phím tắt dừng khẩn cấp Ctrl+Alt+Shift+Esc
        _hotkeyWindow = new GlobalHotkeyWindow(() => PostToUi(() => TriggerEmergencyStop(fromHotkey: true)));
        if (_config.HotkeyEnabled)
        {
            if (!_hotkeyWindow.SetEnabled(true))
                TryWriteAudit("hotkey_register_failed", new JsonObject());
        }

        if (_config.OnboardingDone && _config.Autostart)
            AutostartRegistry.Apply(true, out _);

        // 5. Menu và biểu tượng khay hệ thống (tiếng Việt ngắn gọn, không emoji)
        _trayMenu = new ContextMenuStrip
        {
            Font = UiTheme.FontBody(9.25f),
            ShowImageMargin = false,
        };

        _menuStatusItem = new ToolStripMenuItem("Trạng thái: Đang khởi động") { Enabled = false };
        _menuShowCodeItem = new ToolStripMenuItem("Hiện mã phiên", null, (_, _) => ShowMainWindow())
        {
            Font = UiTheme.FontSection(9.25f),
        };
        _menuNewCodeItem = new ToolStripMenuItem("Tạo mã phiên mới", null, (_, _) => GenerateNewSessionCode());
        _menuStopNowItem = new ToolStripMenuItem("Dừng điều khiển ngay", null, (_, _) => TriggerEmergencyStop(fromHotkey: false));
        var menuHistoryItem = new ToolStripMenuItem("Lịch sử phiên", null, (_, _) => ShowHistoryWindow());
        var menuOnboardingItem = new ToolStripMenuItem("Làm lại hướng dẫn", null, (_, _) => ShowOnboardingWindow());
        var menuOpenLogsItem = new ToolStripMenuItem("Mở thư mục nhật ký", null, (_, _) => OpenLogsFolder());
        var menuExitItem = new ToolStripMenuItem("Thoát", null, (_, _) => RequestExit());

        _trayMenu.Items.Add(_menuStatusItem);
        _trayMenu.Items.Add(new ToolStripSeparator());
        _trayMenu.Items.Add(_menuShowCodeItem);
        _trayMenu.Items.Add(_menuNewCodeItem);
        _trayMenu.Items.Add(_menuStopNowItem);
        _trayMenu.Items.Add(new ToolStripSeparator());
        _trayMenu.Items.Add(menuHistoryItem);
        _trayMenu.Items.Add(menuOnboardingItem);
        _trayMenu.Items.Add(menuOpenLogsItem);
        _trayMenu.Items.Add(new ToolStripSeparator());
        _trayMenu.Items.Add(menuExitItem);

        _trayIcon = new NotifyIcon
        {
            Icon = _appIcon,
            Text = AppPaths.AppDisplayName,
            ContextMenuStrip = _trayMenu,
            Visible = true,
        };
        _trayIcon.DoubleClick += (_, _) => ShowMainWindow();

        // 6. Nghe sự kiện khóa màn hình / đổi phiên / sleep của Windows
        SystemEvents.SessionSwitch += OnSystemSessionSwitch;
        SystemEvents.PowerModeChanged += OnSystemPowerModeChanged;

        // 7. Nghe tín hiệu mở lại cửa sổ khi người dùng bấm chạy exe lần thứ 2
        if (_showWindowEvent is not null)
        {
            _showWindowWaitReg = ThreadPool.RegisterWaitForSingleObject(
                _showWindowEvent,
                (_, _) => PostToUi(ShowMainWindow),
                null,
                Timeout.Infinite,
                executeOnlyOnce: false);
        }

        // 8. Đồng hồ 1 giây: kiểm tra hết hạn mã 15 phút, hết hạn phiên nhàn rỗi, phát hiện chuột/phím vật lý
        _tickTimer = new System.Windows.Forms.Timer { Interval = 1000 };
        _tickTimer.Tick += OnTickTimer;
        _tickTimer.Start();

        _tcpServer.Start();
        RefreshAllUi();

        // Kiểm tra bản mới tối đa 1 lần/ngày (nền, im lặng khi lỗi mạng; chỉ thông báo + nút mở trang tải).
        _lastUpdateCheckAttempt = DateTimeOffset.UtcNow;
        _updateChecker.MaybeCheckInBackground(() => PostToUi(RefreshAllUi));

        // 9. Hiển thị màn hình đầu tiên theo trạng thái onboarding_done
        if (!_config.OnboardingDone)
        {
            ShowOnboardingWindow();
        }
        else if (!startMinimized)
        {
            ShowMainWindow();
        }
    }

    private void OnTickTimer(object? sender, EventArgs e)
    {
        if (_exiting) return;

        // Theo dõi thao tác vật lý cả khi chưa Armed: mốc hiện diện cho popup duyệt CONFIRM
        // (chỉ hiện popup khi người dùng đang trước máy; vắng mặt thì confirm_token như cũ).
        if (_inputGuard.DetectNewPhysicalInput())
        {
            _lastPhysicalInputAt = DateTimeOffset.UtcNow;
            if (_sessions.State == SessionState.Armed)
                _sessions.NotePhysicalInput();
        }

        _sessions.Tick();

        // Keep-awake chỉ trong lúc Armed (kể cả đang paused vì người dùng chạm máy):
        // đóng phiên/khóa/kill/tắt công tắc -> đối chiếu tại đây nhả trong tối đa 1 giây.
        _keepAwake.Apply(_config.KeepAwake && _sessions.State == SessionState.Armed);

        // App chạy lâu ở khay hệ thống: mỗi giờ thử lại, UpdateChecker tự chặn ở mức 1 lần/ngày.
        if (DateTimeOffset.UtcNow - _lastUpdateCheckAttempt >= TimeSpan.FromHours(1))
        {
            _lastUpdateCheckAttempt = DateTimeOffset.UtcNow;
            _updateChecker.MaybeCheckInBackground(() => PostToUi(RefreshAllUi));
        }

        RefreshAllUi();
    }

    private void OnSystemSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        switch (e.Reason)
        {
            case SessionSwitchReason.SessionLock:
            case SessionSwitchReason.SessionLogoff:
            case SessionSwitchReason.ConsoleDisconnect:
            case SessionSwitchReason.RemoteDisconnect:
                TryWriteAudit("screen_lock", new JsonObject { ["reason"] = e.Reason.ToString() });
                _sessions.Lock();
                _inputGuard.ReleaseAllModifiers();
                _processes.KillAllSpawned();
                PostToUi(RefreshAllUi);
                break;

            case SessionSwitchReason.SessionUnlock:
            case SessionSwitchReason.SessionLogon:
            case SessionSwitchReason.ConsoleConnect:
            case SessionSwitchReason.RemoteConnect:
                TryWriteAudit("screen_unlock", new JsonObject { ["reason"] = e.Reason.ToString() });
                _sessions.Unlock();
                _tcpServer.TriggerRescan();
                PostToUi(RefreshAllUi);
                break;
        }
    }

    private void OnSystemPowerModeChanged(object sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Suspend)
        {
            TryWriteAudit("power_suspend", new JsonObject());
            _sessions.Lock();
            _inputGuard.ReleaseAllModifiers();
            _processes.KillAllSpawned();
            PostToUi(RefreshAllUi);
        }
        else if (e.Mode == PowerModes.Resume)
        {
            TryWriteAudit("power_resume", new JsonObject());
            _tcpServer.TriggerRescan();
            if (!Win32Native.IsWorkstationLocked())
                _sessions.Unlock();
            PostToUi(RefreshAllUi);
        }
    }

    private void GenerateNewSessionCode()
    {
        _lastPhysicalInputAt = DateTimeOffset.UtcNow;
        _noticeMessage = null;
        _sessions.RegenerateCode();
        TryWriteAudit("code_regenerated", new JsonObject());
        RefreshAllUi();
    }

    private void TriggerEmergencyStop(bool fromHotkey)
    {
        _sessions.End(EndReason.UserStop);
        _processor.CancelInFlight();
        _inputGuard.ReleaseAllModifiers();
        _processes.KillAllSpawned();

        TryWriteAudit("emergency_stop", new JsonObject
        {
            ["trigger"] = fromHotkey ? "hotkey" : "ui",
        });

        RefreshAllUi();
        ShowTrayNotice("Đã dừng điều khiển ngay lập tức và hủy mã phiên cũ.");
    }

    private void CompleteOnboarding(bool autostart, bool hotkeyEnabled, bool keepAwake)
    {
        _config.Autostart = autostart;
        _config.HotkeyEnabled = hotkeyEnabled;
        _config.KeepAwake = keepAwake;
        _config.OnboardingDone = true;

        AgentKeyStore.SaveConfigRestricted(_config, AppPaths.ConfigPath, out var cfgAclWarn);
        AutostartRegistry.Apply(autostart, out var regErr);
        bool hkOk = _hotkeyWindow.SetEnabled(hotkeyEnabled);

        TryWriteAudit("onboarding_completed", new JsonObject
        {
            ["autostart"] = autostart,
            ["hotkey_enabled"] = hotkeyEnabled,
            ["keep_awake"] = keepAwake,
            ["hotkey_ok"] = hkOk,
            ["reg_err"] = regErr,
            ["cfg_acl_warn"] = cfgAclWarn,
        });

        _mainForm?.Hide();
        RefreshAllUi();
        ShowTrayNotice("Muse PC Link đang chạy ở khay hệ thống. Nhấp đúp biểu tượng để mở.");
    }

    /// <summary>Công tắc keep-awake ở cửa sổ chính: lưu config cạnh exe + áp dụng ngay.</summary>
    private void SetKeepAwake(bool enabled)
    {
        _lastPhysicalInputAt = DateTimeOffset.UtcNow;
        if (_config.KeepAwake == enabled) return;
        _config.KeepAwake = enabled;
        AgentKeyStore.SaveConfigRestricted(_config, AppPaths.ConfigPath, out var cfgAclWarn);
        TryWriteAudit("keep_awake_changed", new JsonObject
        {
            ["keep_awake"] = enabled,
            ["cfg_acl_warn"] = cfgAclWarn,
        });
        _keepAwake.Apply(enabled && _sessions.State == SessionState.Armed);
        RefreshAllUi();
    }

    /// <summary>
    /// Người dùng chọn thư mục được phép / chỉ đọc trong cửa sổ chính: áp cho mã phiên kế tiếp
    /// (mã đang chờ bị hủy, sinh mã mới mang giới hạn). Phiên đang chạy giữ nguyên giới hạn của nó.
    /// </summary>
    private void SetSessionRestrictions(string? scopeFolder, bool readOnly)
    {
        _lastPhysicalInputAt = DateTimeOffset.UtcNow;
        var restrictions = SessionRestrictions.Create(
            string.IsNullOrWhiteSpace(scopeFolder) ? null : new[] { scopeFolder }, readOnly);
        if (restrictions.ScopeFolders.SequenceEqual(_sessions.NextRestrictions.ScopeFolders) &&
            restrictions.ReadOnly == _sessions.NextRestrictions.ReadOnly)
            return;
        _sessions.SetNextRestrictions(restrictions);
        TryWriteAudit("session_restrictions_changed", new JsonObject
        {
            ["scope"] = new JsonArray(restrictions.ScopeFolders
                .Select(f => (JsonNode)JsonValue.Create(f)).ToArray()),
            ["read_only"] = restrictions.ReadOnly,
        });
        RefreshAllUi();
    }

    /// <summary>
    /// Cập nhật trực tiếp trong app khi người dùng bấm "Cập nhật ngay":
    /// xác nhận (cảnh báo có thể chưa ký số) -> tải installer + checksums.txt -> kiểm SHA-256
    /// (sai thì báo rõ, giữ bản cũ, không chạy file) -> kiểm Authenticode (chưa ký/không kiểm
    /// chứng được thì cảnh báo + hỏi lại) -> sao lưu cấu hình -> chạy installer im lặng ->
    /// đóng app để installer ghi đè và tự mở lại bản mới.
    /// </summary>
    private async Task StartUpdateAsync(IWin32Window owner, IProgress<UpdateProgress> progress)
    {
        if (_updateInProgress)
            throw new InvalidOperationException("Đang có một lần cập nhật chạy dở; hãy chờ nó xong.");
        _updateInProgress = true;
        try
        {
            progress.Report(new UpdateProgress("Đang kiểm tra bản phát hành mới nhất…", 0));
            var (info, fetchError) = await _updateChecker.FetchLatestAsync().ConfigureAwait(true);
            if (info is null)
                throw new InvalidOperationException(fetchError ?? "Không kiểm tra được bản mới. Bản hiện tại được giữ nguyên.");
            if (!UpdateCheck.IsNewer(info.Tag, AppPaths.AgentVersion))
                throw new InvalidOperationException(
                    $"Bạn đang ở bản mới nhất ({AppPaths.AgentVersion}); bản phát hành mới nhất là {info.Tag}.");

            string sessionNote = _sessions.State == SessionState.Armed
                ? "\n\nLưu ý: đang có phiên điều khiển; cập nhật sẽ đóng ứng dụng và kết thúc phiên này."
                : "";
            var confirm = MessageBox.Show(owner,
                $"Cập nhật Muse PC Link {AppPaths.AgentVersion} lên {info.Tag}?\n\n" +
                "Ứng dụng sẽ tải bộ cài từ GitHub Release chính thức, kiểm tra SHA-256 đối chiếu " +
                "checksums.txt, sao lưu config.json/macros.json/trusted-folders.json, rồi cài im lặng " +
                "và tự đóng/mở lại.\n\n" +
                "Lưu ý: bộ cài có thể CHƯA có chữ ký số Authenticode (Windows SmartScreen có thể cảnh báo); " +
                "sau khi tải, ứng dụng sẽ kiểm tra chữ ký và cảnh báo rõ trước khi chạy nếu chưa ký." +
                sessionNote,
                AppPaths.AppDisplayName, MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes)
                throw new InvalidOperationException("Đã hủy cập nhật theo lựa chọn của bạn. Bản hiện tại được giữ nguyên.");

            var prepared = await _updateInstaller.DownloadAndVerifyAsync(info, progress).ConfigureAwait(true);

            if (!prepared.SignatureValid)
            {
                var unsignedConfirm = MessageBox.Show(owner,
                    prepared.SignatureNoteVi + "\n\nVẫn chạy bộ cài để cập nhật lên " + info.Tag + "?",
                    AppPaths.AppDisplayName, MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2);
                if (unsignedConfirm != DialogResult.Yes)
                    throw new InvalidOperationException(
                        "Đã hủy cập nhật trước khi chạy bộ cài. Bản hiện tại được giữ nguyên.");
            }
            else
            {
                progress.Report(new UpdateProgress(prepared.SignatureNoteVi, 100));
            }

            progress.Report(new UpdateProgress("Đang sao lưu cấu hình và chạy bộ cài…", 100));
            var backup = _updateInstaller.BackupAndLaunchInstaller(prepared);
            TryWriteAudit("update_installer_launched", new JsonObject
            {
                ["from_version"] = AppPaths.AgentVersion,
                ["to_tag"] = info.Tag,
                ["installer"] = info.InstallerName,
                ["signer"] = prepared.SignerSubject,
                ["signature_valid"] = prepared.SignatureValid,
                ["backup_dir"] = backup.BackupDirectory,
                ["backup_files"] = new JsonArray(backup.CopiedFiles
                    .Select(f => (JsonNode)JsonValue.Create(f)).ToArray()),
            });
            ShowTrayNotice($"Đang cài Muse PC Link {info.Tag}; ứng dụng sẽ tự đóng và mở lại.");
            // Đóng app để installer ghi đè exe; installer mở lại app khi cài xong ([Run] WizardSilent).
            PostToUi(RequestExit);
        }
        finally
        {
            _updateInProgress = false;
        }
    }

    public void ShowMainWindow()
    {
        if (_exiting) return;
        if (_onboardingForm is { IsDisposed: false, Visible: true })
        {
            if (_onboardingForm.WindowState == FormWindowState.Minimized)
                _onboardingForm.WindowState = FormWindowState.Normal;
            _onboardingForm.BringToFront();
            _onboardingForm.Activate();
            return;
        }

        if (_mainForm is null || _mainForm.IsDisposed)
        {
            _mainForm = new MainForm(
                _logoImage,
                _donateQrImage,
                _appIcon,
                BuildUiSnapshot,
                GenerateNewSessionCode,
                () => TriggerEmergencyStop(fromHotkey: false),
                ShowOnboardingWindow,
                ShowHistoryWindow,
                SetKeepAwake,
                SetSessionRestrictions,
                StartUpdateAsync);
        }

        _mainForm.RefreshView();
        if (!_mainForm.Visible)
            _mainForm.Show();
        if (_mainForm.WindowState == FormWindowState.Minimized)
            _mainForm.WindowState = FormWindowState.Normal;
        _mainForm.BringToFront();
        _mainForm.Activate();
    }

    public void ShowHistoryWindow()
    {
        if (_exiting) return;
        if (_historyForm is null || _historyForm.IsDisposed)
            _historyForm = new SessionHistoryForm(_appIcon);
        _historyForm.Reload();
        if (!_historyForm.Visible)
            _historyForm.Show();
        if (_historyForm.WindowState == FormWindowState.Minimized)
            _historyForm.WindowState = FormWindowState.Normal;
        _historyForm.BringToFront();
        _historyForm.Activate();
    }

    public void ShowOnboardingWindow()
    {
        if (_exiting) return;
        _mainForm?.Hide();

        if (_onboardingForm is null || _onboardingForm.IsDisposed)
        {
            _onboardingForm = new OnboardingForm(
                _logoImage,
                _appIcon,
                _tailscaleManager,
                _sessions,
                _tcpServer,
                _config,
                BuildUiSnapshot,
                CompleteOnboarding);
        }

        _onboardingForm.RefreshActiveScreen();
        if (!_onboardingForm.Visible)
            _onboardingForm.Show();
        if (_onboardingForm.WindowState == FormWindowState.Minimized)
            _onboardingForm.WindowState = FormWindowState.Normal;
        _onboardingForm.BringToFront();
        _onboardingForm.Activate();
    }

    private void OpenLogsFolder()
    {
        try
        {
            Directory.CreateDirectory(AppPaths.LogsDirectory);
            Process.Start(new ProcessStartInfo
            {
                FileName = AppPaths.LogsDirectory,
                UseShellExecute = true,
            });
        }
        catch
        {
            // Bỏ qua nếu Explorer không mở được
        }
    }

    private AgentUiSnapshot BuildUiSnapshot()
    {
        string? tailnetIp = _tcpServer.BoundIpString;
        var state = _sessions.State;
        bool paused = _sessions.IsPaused;

        string? encodedCode = null;
        TimeSpan remaining = TimeSpan.Zero;
        if (!string.IsNullOrEmpty(tailnetIp) && state is SessionState.Ready or SessionState.Stopped)
        {
            var pending = _sessions.GetPendingCode();
            if (pending is not null)
            {
                remaining = pending.ExpiresAt - _clock.UtcNow;
                if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;
                encodedCode = SessionCode.Encode(new SessionCodeInfo(
                    V: 1,
                    Host: tailnetIp,
                    Port: _config.Port,
                    AgentPublicKey: _identity.PublicKeyBase64,
                    SessionSecret: Convert.ToBase64String(pending.Secret),
                    Machine: Environment.MachineName,
                    ExpiresAt: pending.ExpiresAt.ToUnixTimeSeconds(),
                    Scope: pending.Restrictions.ScopeFolders,
                    ReadOnly: pending.Restrictions.ReadOnly));
            }
        }

        UiVisualState visual;
        string statusText;
        string trayTip;
        string subtitle;

        if (string.IsNullOrEmpty(tailnetIp))
        {
            visual = UiVisualState.Disconnected;
            statusText = "Chưa kết nối";
            trayTip = "Muse PC Link — Chưa thấy Tailscale";
            subtitle = "Chưa thấy mạng Tailscale (100.64.x.x) — tự động dò lại mỗi 5 giây.";
        }
        else if (state == SessionState.Locked)
        {
            visual = UiVisualState.Paused;
            statusText = "Tạm dừng";
            trayTip = "Muse PC Link — Tạm dừng (khóa máy)";
            subtitle = "Máy đang khóa màn hình; mọi lệnh điều khiển đều bị chặn.";
        }
        else if (state == SessionState.Armed && paused)
        {
            visual = UiVisualState.Paused;
            statusText = "Tạm dừng";
            trayTip = "Muse PC Link — Tạm dừng";
            subtitle = "Bạn đang thao tác chuột/phím; Muse tự tạm dừng để không tranh điều khiển.";
        }
        else if (state == SessionState.Armed)
        {
            visual = UiVisualState.Controlling;
            statusText = "Muse đang điều khiển";
            trayTip = "Muse PC Link — Muse đang điều khiển";
            subtitle = $"Đã kết nối an toàn qua Tailscale ({tailnetIp}:{_config.Port})." +
                (_sessions.CurrentRestrictions.IsUnrestricted
                    ? ""
                    : " Giới hạn phiên: " + _sessions.CurrentRestrictions.DescribeVi() + ".");
        }
        else if (state == SessionState.Stopped)
        {
            visual = UiVisualState.StoppedError;
            statusText = "Đã dừng";
            trayTip = "Muse PC Link — Đã dừng";
            subtitle = "Phiên trước đã dừng. Mã phiên mới bên dưới đã sẵn sàng khi bạn muốn nối lại.";
        }
        else
        {
            visual = UiVisualState.WaitingMuse;
            statusText = "Đang chờ Muse";
            trayTip = "Muse PC Link — Đang chờ Muse";
            subtitle = $"Sẵn sàng trên Tailscale ({tailnetIp}:{_config.Port}) — gửi mã bên dưới cho Muse.";
        }

        return new AgentUiSnapshot(
            VisualState: visual,
            StatusText: statusText,
            TrayTooltip: trayTip,
            SubtitleText: subtitle,
            SessionState: state,
            IsPaused: paused,
            TailnetIp: tailnetIp,
            Port: _config.Port,
            SessionCode: encodedCode,
            CodeRemaining: remaining,
            NoticeMessage: _noticeMessage,
            KeepAwakeEnabled: _config.KeepAwake,
            UpdateTag: _updateChecker.PendingUpdate?.Tag,
            UpdateUrl: _updateChecker.PendingUpdate?.HtmlUrl,
            ScopeFolders: _sessions.CurrentRestrictions.ScopeFolders,
            ReadOnly: _sessions.CurrentRestrictions.ReadOnly);
    }

    private void RefreshAllUi()
    {
        if (_exiting) return;
        var snap = BuildUiSnapshot();

        // NotifyIcon.Text tối đa 63 ký tự trên Win32 chuẩn
        string safeTip = snap.TrayTooltip.Length > 63 ? snap.TrayTooltip[..63] : snap.TrayTooltip;
        try { _trayIcon.Text = safeTip; } catch { }

        _menuStatusItem.Text = "Trạng thái: " + snap.StatusText;
        _menuNewCodeItem.Enabled = !string.IsNullOrEmpty(snap.TailnetIp) && snap.SessionState != SessionState.Locked;
        _menuStopNowItem.Enabled = snap.SessionState == SessionState.Armed;

        if (_mainForm is { IsDisposed: false, Visible: true })
            _mainForm.RefreshView();

        if (_onboardingForm is { IsDisposed: false, Visible: true })
            _onboardingForm.RefreshActiveScreen();

        UpdateOverlay(snap);
    }

    /// <summary>
    /// Banner chỉ hiện khi phiên Armed và còn mạng Tailscale; ẩn khi chưa kết nối / đang chờ / đã dừng / khóa máy.
    /// Gọi từ RefreshAllUi (luôn trên UI thread: Timer 1s, PostToUi từ sự kiện SessionManager/TCP/Processor).
    /// </summary>
    private void UpdateOverlay(AgentUiSnapshot snap)
    {
        BannerMode mode = BannerMode.Hidden;
        if (snap.SessionState == SessionState.Armed && !string.IsNullOrEmpty(snap.TailnetIp))
            mode = snap.IsPaused ? BannerMode.Paused : BannerMode.Active;

        try
        {
            _overlay.SetRestrictionText(snap.RestrictionText);
            _overlay.Apply(mode);
            if (_overlay.CaptureExclusionChecked && !_overlayAffinityAudited)
            {
                _overlayAffinityAudited = true;
                TryWriteAudit("overlay_capture_exclusion", new JsonObject
                {
                    ["active"] = _overlay.CaptureExclusionActive,
                });
            }
        }
        catch
        {
            // Banner là chỉ báo phụ: không được làm hỏng vòng làm mới UI
        }
    }

    private void ShowTrayNotice(string messageVi)
    {
        try
        {
            _trayIcon.ShowBalloonTip(2500, AppPaths.AppDisplayName, messageVi, ToolTipIcon.None);
        }
        catch
        {
            // Bỏ qua nếu thông báo khay bị tắt trong Windows Settings
        }
    }

    private void RequestExit()
    {
        if (_exiting) return;
        _exiting = true;

        TryWriteAudit("agent_exit", new JsonObject());
        ExitThread();
    }

    protected override void ExitThreadCore()
    {
        _exiting = true;

        SystemEvents.SessionSwitch -= OnSystemSessionSwitch;
        SystemEvents.PowerModeChanged -= OnSystemPowerModeChanged;

        try { _showWindowWaitReg?.Unregister(null); } catch { }
        try { _tickTimer.Stop(); _tickTimer.Dispose(); } catch { }
        try { _hotkeyWindow.Dispose(); } catch { }
        try { _overlay.Hide(); _overlay.Dispose(); } catch { }

        try { _keepAwake.Release(); } catch { }
        try { _jobs.Dispose(); } catch { }
        try { _electronAccessibility.DisableAfterSession("agent_exit"); } catch { }

        try
        {
            _sessions.End(EndReason.Shutdown);
            _processor.CancelInFlight();
            _inputGuard.ReleaseAllModifiers();
            _processes.KillAllSpawned();
        }
        catch { }

        try { _tcpServer.Dispose(); } catch { }

        if (_onboardingForm is { IsDisposed: false })
        {
            try { _onboardingForm.Close(); _onboardingForm.Dispose(); } catch { }
        }
        if (_mainForm is { IsDisposed: false })
        {
            try { _mainForm.PrepareForExit(); _mainForm.Close(); _mainForm.Dispose(); } catch { }
        }
        if (_historyForm is { IsDisposed: false })
        {
            try { _historyForm.Close(); _historyForm.Dispose(); } catch { }
        }

        try
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayMenu.Dispose();
        }
        catch { }

        try { _logoImage?.Dispose(); } catch { }
        try { _donateQrImage?.Dispose(); } catch { }
        try { _appIcon.Dispose(); } catch { }

        base.ExitThreadCore();
    }

    private void PostToUi(Action action)
    {
        if (_exiting) return;
        _uiSync.Post(_ =>
        {
            if (!_exiting)
            {
                try { action(); } catch { }
            }
        }, null);
    }

    private void TryWriteAudit(string evt, JsonObject fields)
    {
        try
        {
            _audit.Write(evt, fields);
            AclHelper.TryRestrictFileToCurrentUser(_audit.CurrentFilePath(), out _);
        }
        catch
        {
            // Bỏ qua sự kiện vòng đời phụ
        }
    }
}
