using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Hướng dẫn thiết lập ban đầu tối đa 3 màn hình (next-next-login) theo SPEC.md và DESIGN-NOTE.md:
///  - Màn 1: Chào + 3 dòng giải thích + nút "Bắt đầu". Tự kiểm tra Tailscale, tự tải MSI chính thức
///    từ pkgs.tailscale.com, kiểm tra chữ ký Authenticode, cài im lặng 1 UAC, mở trình duyệt đăng nhập
///    và dò Connected mỗi 2 giây. Lỗi hiện tiếng Việt ngắn + nút Thử lại.
///  - Màn 2: Mã phiên + nút sao chép kèm hướng dẫn + nhắc gửi kèm HUONG-DAN-CHO-AI.md lần đầu.
///    Tự chờ Muse kết nối (phiên ARMED) để tự chuyển sang Màn 3 (bỏ qua nếu đã có phiên active).
///  - Màn 3: Hoàn tất + tóm tắt trạng thái + 3 công tắc chọn sẵn (HKCU Run + phím dừng khẩn cấp + giữ máy thức) + nút "Xong".
///  - Chân cửa sổ: dòng thương hiệu tinh tế "by Vinh Studio" (không hiện popup donate trên onboarding).
///  - Toàn bộ 3 màn đều tự tính bố cục theo nội dung và DPI (100%, 125%, 150%, 200%) không tràn/cắt chữ.
/// </summary>
internal sealed class OnboardingForm : Form
{
    private readonly TailscaleManager _tailscale;
    private readonly SessionManager _sessions;
    private readonly TailnetTcpServer _tcpServer;
    private readonly AgentConfig _config;
    private readonly Func<AgentUiSnapshot> _getSnapshot;
    private readonly Action<bool, bool, bool> _onCompleteOnboarding;

    private readonly BrandLogoControl _logoControl;
    private readonly Label _appTitleLabel;
    private readonly Label _stepBadgeLabel;

    private readonly Panel _screen1Panel;
    private readonly Panel _screen2Panel;
    private readonly Panel _screen3Panel;

    // ---- Điều khiển Màn 1 ----
    private readonly Label _s1Heading;
    private readonly Label _s1Explain;
    private readonly Label _s1CheckHintLabel;
    private readonly Panel _s1ProgressGroup;
    private readonly Label _s1ProgressLabel;
    private readonly ProgressBar _s1ProgressBar;
    private readonly LinkLabel _s1ReopenLoginLink;
    private readonly SurfaceCardPanel _s1ErrorCard;
    private readonly Label _s1ErrorLabel;
    private readonly ModernButton _s1PrimaryButton;

    // ---- Điều khiển Màn 2 ----
    private readonly Label _s2Heading;
    private readonly StatusPillControl _s2WaitPill;
    private readonly SurfaceCardPanel _s2RemCard;
    private readonly Label _s2RemLabel;
    private readonly SurfaceCardPanel _s2CodeCard;
    private readonly TextBox _s2CodeBox;
    private readonly ModernButton _s2CopyButton;
    private readonly Label _s2PrevCaption;
    private readonly SurfaceCardPanel _s2PrevCard;
    private readonly Label _s2PreviewLabel;
    private readonly Label _s2AutoWaitNote;
    private readonly LinkLabel _s2SkipLink;
    private bool _s2CopiedFeedback;
    private string? _s2LastRenderedCode;

    // ---- Điều khiển Màn 3 ----
    private readonly Label _s3Heading;
    private readonly SurfaceCardPanel _s3SummaryCard;
    private readonly Label _s3SummaryLabel;
    private readonly ToggleOptionRow _s3AutostartToggle;
    private readonly ToggleOptionRow _s3HotkeyToggle;
    private readonly ToggleOptionRow _s3KeepAwakeToggle;
    private readonly Label _s3TrayHint;
    private readonly ModernButton _s3DoneButton;

    // ---- Chân cửa sổ ----
    private readonly FooterDividerControl _footerDivider;
    private readonly Label _brandLabel;

    private CancellationTokenSource? _setupCts;
    private string? _latestLoginUrl;
    private int _currentScreen = 1;
    private bool _setupRunning;

    public OnboardingForm(
        Image? logo,
        Icon appIcon,
        TailscaleManager tailscale,
        SessionManager sessions,
        TailnetTcpServer tcpServer,
        AgentConfig config,
        Func<AgentUiSnapshot> getSnapshot,
        Action<bool, bool, bool> onCompleteOnboarding)
    {
        _tailscale = tailscale;
        _sessions = sessions;
        _tcpServer = tcpServer;
        _config = config;
        _getSnapshot = getSnapshot;
        _onCompleteOnboarding = onCompleteOnboarding;

        AutoScaleMode = AutoScaleMode.Dpi;
        Text = AppPaths.AppDisplayName + " — Thiết lập";
        Icon = appIcon;
        BackColor = UiTheme.White;
        ForeColor = UiTheme.TextPrimary;
        Font = UiTheme.FontBody(9.5f);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        MinimizeBox = true;
        StartPosition = FormStartPosition.CenterScreen;

        // ---- Header chung ----
        _logoControl = new BrandLogoControl(logo);
        Controls.Add(_logoControl);

        _appTitleLabel = new Label
        {
            Text = AppPaths.AppDisplayName,
            Font = UiTheme.FontTitle(14.5f),
            ForeColor = UiTheme.TextPrimary,
            AutoSize = true,
        };
        Controls.Add(_appTitleLabel);

        _stepBadgeLabel = new Label
        {
            Text = "Bước 1 / 3",
            Font = UiTheme.FontSection(9.25f),
            ForeColor = UiTheme.PrimaryBlue,
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleRight,
        };
        Controls.Add(_stepBadgeLabel);

        // =====================================================================
        // MÀN 1: Chào + 3 dòng giải thích + Cài/Đăng nhập Tailscale + Bắt đầu
        // =====================================================================
        _screen1Panel = CreateScreenContainer();

        _s1Heading = new Label
        {
            Text = "Chào mừng bạn đến với Muse PC Link",
            Font = UiTheme.FontTitle(15f),
            ForeColor = UiTheme.TextPrimary,
            AutoSize = false,
        };
        _screen1Panel.Controls.Add(_s1Heading);

        _s1Explain = new Label
        {
            Text =
                "1. Kết nối máy tính riêng tư với Muse qua mạng mã hóa Tailscale.\r\n" +
                "2. Mỗi phiên dùng một mã khóa riêng; xóa file hoặc giao dịch luôn hỏi bạn trước.\r\n" +
                "3. Khóa màn hình hoặc bấm phím tắt dừng khẩn cấp sẽ ngắt quyền điều khiển ngay.",
            Font = UiTheme.FontBody(9.75f),
            ForeColor = UiTheme.TextSecondary,
            AutoSize = false,
        };
        _screen1Panel.Controls.Add(_s1Explain);

        _s1CheckHintLabel = new Label
        {
            Text = "Đang kiểm tra trạng thái Tailscale trên máy...",
            Font = UiTheme.FontCaption(9f),
            ForeColor = UiTheme.TextMuted,
            AutoSize = false,
        };
        _screen1Panel.Controls.Add(_s1CheckHintLabel);

        _s1ProgressGroup = new Panel
        {
            BackColor = UiTheme.White,
            Visible = false,
        };
        _s1ProgressLabel = new Label
        {
            Text = "Đang cài Tailscale...",
            Font = UiTheme.FontSection(9.5f),
            ForeColor = UiTheme.PrimaryBlue,
            AutoSize = false,
        };
        _s1ProgressBar = new ProgressBar
        {
            Style = ProgressBarStyle.Marquee,
            MarqueeAnimationSpeed = 28,
        };
        _s1ReopenLoginLink = new LinkLabel
        {
            Text = "Mở lại trang đăng nhập Tailscale",
            Font = UiTheme.FontCaption(8.75f),
            LinkColor = UiTheme.PrimaryBlue,
            AutoSize = true,
            Visible = false,
        };
        _s1ReopenLoginLink.LinkClicked += (_, _) =>
        {
            if (!string.IsNullOrEmpty(_latestLoginUrl))
                TailscaleManager.OpenBrowserSafe(_latestLoginUrl);
        };
        _s1ProgressGroup.Controls.Add(_s1ProgressLabel);
        _s1ProgressGroup.Controls.Add(_s1ProgressBar);
        _s1ProgressGroup.Controls.Add(_s1ReopenLoginLink);
        _screen1Panel.Controls.Add(_s1ProgressGroup);

        _s1ErrorCard = new SurfaceCardPanel
        {
            FillColor = UiTheme.RedPillBg,
            StrokeColor = UiTheme.RedPillBorder,
            CornerRadius = 8,
            Visible = false,
        };
        _s1ErrorLabel = new Label
        {
            AutoSize = false,
            BackColor = Color.Transparent,
            ForeColor = UiTheme.RedPillText,
            Font = UiTheme.FontCaption(9f),
            TextAlign = ContentAlignment.MiddleLeft,
        };
        _s1ErrorCard.Controls.Add(_s1ErrorLabel);
        _screen1Panel.Controls.Add(_s1ErrorCard);

        _s1PrimaryButton = new ModernButton
        {
            Text = "Bắt đầu",
            ButtonStyle = ModernButtonStyle.Primary,
        };
        _s1PrimaryButton.Click += OnScreen1StartClicked;
        _screen1Panel.Controls.Add(_s1PrimaryButton);

        Controls.Add(_screen1Panel);

        // =====================================================================
        // MÀN 2: Mã phiên + hướng dẫn gửi cho Muse + tự chờ Muse kết nối
        // =====================================================================
        _screen2Panel = CreateScreenContainer();
        _screen2Panel.Visible = false;

        _s2Heading = new Label
        {
            Text = "Gửi mã này cho Muse của bạn",
            Font = UiTheme.FontTitle(15f),
            ForeColor = UiTheme.TextPrimary,
            AutoSize = false,
        };
        _screen2Panel.Controls.Add(_s2Heading);

        _s2WaitPill = new StatusPillControl();
        _s2WaitPill.SetStatus(UiVisualState.WaitingMuse, "Đang chờ Muse");
        _screen2Panel.Controls.Add(_s2WaitPill);

        _s2RemCard = new SurfaceCardPanel
        {
            FillColor = UiTheme.AccentPurpleSoft,
            StrokeColor = UiTheme.AccentPurpleBorder,
            CornerRadius = 8,
        };
        _s2RemLabel = new Label
        {
            AutoSize = false,
            BackColor = Color.Transparent,
            ForeColor = UiTheme.AccentPurple,
            Font = UiTheme.FontSection(9f),
            Text = "Lần đầu kết nối, hãy gửi kèm file HUONG-DAN-CHO-AI.md cho Muse.",
            TextAlign = ContentAlignment.MiddleLeft,
        };
        _s2RemCard.Controls.Add(_s2RemLabel);
        _screen2Panel.Controls.Add(_s2RemCard);

        _s2CodeCard = new SurfaceCardPanel
        {
            FillColor = UiTheme.Surface,
            StrokeColor = UiTheme.Border,
            CornerRadius = 8,
        };
        _s2CodeBox = new TextBox();
        UiTheme.ConfigureReadOnlyCodeTextBox(_s2CodeBox, UiTheme.Surface, UiTheme.FontCode(9f));
        _s2CodeCard.Controls.Add(_s2CodeBox);
        _screen2Panel.Controls.Add(_s2CodeCard);

        _s2CopyButton = new ModernButton
        {
            Text = "Sao chép mã phiên + hướng dẫn cho Muse",
            ButtonStyle = ModernButtonStyle.Primary,
        };
        _s2CopyButton.Click += OnScreen2CopyClicked;
        _screen2Panel.Controls.Add(_s2CopyButton);

        _s2PrevCaption = new Label
        {
            Text = "Nội dung sẽ sao chép (gồm cả câu hướng dẫn và mã phiên đầy đủ):",
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.TextMuted,
            AutoSize = false,
        };
        _screen2Panel.Controls.Add(_s2PrevCaption);

        _s2PrevCard = new SurfaceCardPanel
        {
            FillColor = UiTheme.Surface,
            StrokeColor = UiTheme.Border,
            CornerRadius = 8,
        };
        _s2PreviewLabel = new Label
        {
            AutoSize = false,
            BackColor = Color.Transparent,
            ForeColor = UiTheme.TextSecondary,
            Font = UiTheme.FontCaption(8.75f),
        };
        _s2PrevCard.Controls.Add(_s2PreviewLabel);
        _screen2Panel.Controls.Add(_s2PrevCard);

        _s2AutoWaitNote = new Label
        {
            Text = "Cửa sổ này sẽ tự chuyển bước ngay khi Muse kết nối.",
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.TextMuted,
            AutoSize = false,
        };
        _screen2Panel.Controls.Add(_s2AutoWaitNote);

        _s2SkipLink = new LinkLabel
        {
            Text = "Kết nối sau, sang bước cuối",
            Font = UiTheme.FontCaption(8.75f),
            LinkColor = UiTheme.TextSecondary,
            ActiveLinkColor = UiTheme.PrimaryBlue,
            LinkBehavior = LinkBehavior.HoverUnderline,
            AutoSize = true,
        };
        _s2SkipLink.LinkClicked += (_, _) => GoToScreen(3);
        _screen2Panel.Controls.Add(_s2SkipLink);

        Controls.Add(_screen2Panel);

        // =====================================================================
        // MÀN 3: Hoàn tất + Tóm tắt trạng thái + 2 công tắc chọn sẵn + Xong
        // =====================================================================
        _screen3Panel = CreateScreenContainer();
        _screen3Panel.Visible = false;

        _s3Heading = new Label
        {
            Text = "Hoàn tất thiết lập",
            Font = UiTheme.FontTitle(15f),
            ForeColor = UiTheme.TextPrimary,
            AutoSize = false,
        };
        _screen3Panel.Controls.Add(_s3Heading);

        _s3SummaryCard = new SurfaceCardPanel
        {
            FillColor = UiTheme.PrimaryBlueSoft,
            StrokeColor = Color.FromArgb(191, 219, 254),
            CornerRadius = 10,
        };
        _s3SummaryLabel = new Label
        {
            AutoSize = false,
            BackColor = Color.Transparent,
            ForeColor = UiTheme.TextPrimary,
            Font = UiTheme.FontBody(9.25f),
        };
        _s3SummaryCard.Controls.Add(_s3SummaryLabel);
        _screen3Panel.Controls.Add(_s3SummaryCard);

        // 3 công tắc mặc định chọn sẵn
        _s3AutostartToggle = new ToggleOptionRow(
            title: "Tự khởi động cùng Windows",
            subtitle: "Tự chạy ở khay hệ thống khi bạn đăng nhập máy tính (HKCU Run)",
            initialChecked: _config.OnboardingDone ? _config.Autostart : true);
        _screen3Panel.Controls.Add(_s3AutostartToggle);

        _s3HotkeyToggle = new ToggleOptionRow(
            title: "Phím dừng khẩn cấp (Ctrl + Alt + Shift + Esc)",
            subtitle: "Ngắt phiên điều khiển của Muse ngay lập tức từ bất kỳ cửa sổ nào",
            initialChecked: _config.OnboardingDone ? _config.HotkeyEnabled : true);
        _screen3Panel.Controls.Add(_s3HotkeyToggle);

        _s3KeepAwakeToggle = new ToggleOptionRow(
            title: "Giữ máy thức khi Muse đang điều khiển",
            subtitle: "Không để máy ngủ trong lúc phiên hoạt động (màn hình vẫn tắt được); hết phiên tự trả lại",
            initialChecked: _config.OnboardingDone ? _config.KeepAwake : true);
        _screen3Panel.Controls.Add(_s3KeepAwakeToggle);

        _s3TrayHint = new Label
        {
            Text = "Khi bấm Xong, Muse PC Link sẽ thu gọn xuống khay hệ thống ở góc phải màn hình.",
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.TextMuted,
            AutoSize = false,
        };
        _screen3Panel.Controls.Add(_s3TrayHint);

        _s3DoneButton = new ModernButton
        {
            Text = "Xong",
            ButtonStyle = ModernButtonStyle.Primary,
        };
        _s3DoneButton.Click += OnScreen3DoneClicked;
        _screen3Panel.Controls.Add(_s3DoneButton);

        Controls.Add(_screen3Panel);

        // ---- Chân cửa sổ: by Vinh Studio ----
        _footerDivider = new FooterDividerControl();
        Controls.Add(_footerDivider);

        _brandLabel = new Label
        {
            Text = "by Vinh Studio",
            Font = UiTheme.FontCaption(8.5f),
            ForeColor = UiTheme.TextMuted,
            AutoSize = true,
        };
        Controls.Add(_brandLabel);

        _sessions.Changed += OnSessionStateChanged;
        LayoutScreens();
    }

    private static Panel CreateScreenContainer() => new()
    {
        BackColor = UiTheme.White,
    };

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        LayoutScreens();
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        EvaluateInitialBackgroundCheck();
        LayoutScreens();
    }

    protected override void OnDpiChanged(DpiChangedEventArgs e)
    {
        base.OnDpiChanged(e);
        _s2WaitPill.RefreshMetrics();
        LayoutScreens();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        _sessions.Changed -= OnSessionStateChanged;
        try { _setupCts?.Cancel(); } catch { }
        try { _setupCts?.Dispose(); } catch { }
        base.OnFormClosing(e);
    }

    private void EvaluateInitialBackgroundCheck()
    {
        bool installed = TailscaleManager.IsTailscaleInstalled();
        bool connected = TailscaleManager.IsConnected(out var ip);
        bool armed = _sessions.State == SessionState.Armed;

        // Theo SPEC: "Mọi mặc định chọn sẵn, bước nào xong tự bỏ qua."
        if (installed && connected && armed)
        {
            GoToScreen(3);
            return;
        }

        if (installed && connected && ip is not null)
        {
            _s1CheckHintLabel.Text = $"Đã kết nối mạng Tailscale ({ip}). Bấm Bắt đầu để lấy mã phiên.";
        }
        else if (installed)
        {
            _s1CheckHintLabel.Text = "Đã cài Tailscale — bấm Bắt đầu để mở trang đăng nhập.";
        }
        else
        {
            _s1CheckHintLabel.Text = "Chưa có Tailscale — bấm Bắt đầu để tự động tải và cài đặt chính thức.";
        }
        LayoutScreens();
    }

    private async void OnScreen1StartClicked(object? sender, EventArgs e)
    {
        if (_setupRunning) return;
        _setupRunning = true;

        _s1ErrorCard.Visible = false;
        _s1PrimaryButton.Enabled = false;
        _s1PrimaryButton.Text = "Đang chuẩn bị...";
        _s1ProgressGroup.Visible = true;
        _s1ProgressBar.Style = ProgressBarStyle.Marquee;
        _s1ProgressLabel.Text = "Đang kiểm tra Tailscale...";
        _s1ReopenLoginLink.Visible = false;
        LayoutScreens();

        _setupCts?.Cancel();
        _setupCts?.Dispose();
        _setupCts = new CancellationTokenSource();

        var progress = new Progress<TailscaleProgress>(p =>
        {
            if (IsDisposed) return;
            _s1ProgressLabel.Text = p.MessageVi;
            if (!p.Indeterminate && p.Percent is int pct)
            {
                _s1ProgressBar.Style = ProgressBarStyle.Continuous;
                _s1ProgressBar.Value = Math.Clamp(pct, 0, 100);
            }
            else
            {
                _s1ProgressBar.Style = ProgressBarStyle.Marquee;
            }
            LayoutScreens();
        });

        try
        {
            await _tailscale.EnsureReadyAsync(
                progress,
                loginUrl =>
                {
                    if (IsDisposed) return;
                    BeginInvoke(new MethodInvoker(() =>
                    {
                        if (IsDisposed) return;
                        _latestLoginUrl = loginUrl;
                        _s1ReopenLoginLink.Visible = true;
                        LayoutScreens();
                    }));
                },
                _setupCts.Token);

            if (IsDisposed) return;

            _tcpServer.TriggerRescan();

            // Chờ tối đa 1.5s để TCP listener kịp bind lên IP tailnet vừa xuất hiện
            for (int i = 0; i < 6 && !_tcpServer.IsListening; i++)
                await Task.Delay(250);

            if (IsDisposed) return;

            // Bước nào xong tự bỏ qua: nếu đã có phiên active (Armed) thì nhảy thẳng sang Màn 3
            if (_sessions.State == SessionState.Armed)
                GoToScreen(3);
            else
                GoToScreen(2);
        }
        catch (OperationCanceledException)
        {
            // Cửa sổ đã đóng
        }
        catch (TailscaleUserException uex)
        {
            ShowScreen1Error(uex.Message);
        }
        catch
        {
            ShowScreen1Error("Không thể hoàn tất thiết lập Tailscale lúc này. Vui lòng thử lại.");
        }
        finally
        {
            _setupRunning = false;
        }
    }

    private void ShowScreen1Error(string shortMessageVi)
    {
        if (IsDisposed) return;
        _s1ProgressGroup.Visible = false;
        _s1ErrorLabel.Text = shortMessageVi;
        _s1ErrorCard.Visible = true;
        _s1PrimaryButton.Text = "Thử lại";
        _s1PrimaryButton.Enabled = true;
        LayoutScreens();
    }

    private void OnScreen2CopyClicked(object? sender, EventArgs e)
    {
        var snap = _getSnapshot();
        if (string.IsNullOrEmpty(snap.SessionCode)) return;
        try
        {
            Clipboard.SetText(SessionCode.BuildShareText(snap.SessionCode, snap.Restrictions));
            _s2CopiedFeedback = true;
            _s2CopyButton.Text = "Đã sao chép — hãy dán gửi cho Muse";
        }
        catch
        {
            // Bỏ qua nếu clipboard đang bận
        }
    }

    private void OnSessionStateChanged()
    {
        if (IsDisposed || !IsHandleCreated) return;
        try
        {
            BeginInvoke(new MethodInvoker(() =>
            {
                if (IsDisposed) return;
                if (_currentScreen == 2 && _sessions.State == SessionState.Armed)
                {
                    GoToScreen(3);
                    return;
                }
                RefreshActiveScreen();
            }));
        }
        catch
        {
            // Đang đóng form
        }
    }

    private void GoToScreen(int screenNumber)
    {
        _currentScreen = Math.Clamp(screenNumber, 1, 3);
        _stepBadgeLabel.Text = $"Bước {_currentScreen} / 3";
        _screen1Panel.Visible = _currentScreen == 1;
        _screen2Panel.Visible = _currentScreen == 2;
        _screen3Panel.Visible = _currentScreen == 3;
        RefreshActiveScreen();
        FocusActiveScreenPrimaryButton();
    }

    private void FocusActiveScreenPrimaryButton()
    {
        Control target = _currentScreen switch
        {
            1 => _s1PrimaryButton,
            2 => _s2CopyButton,
            _ => _s3DoneButton,
        };
        if (target.CanFocus)
            ActiveControl = target;
    }

    public void RefreshActiveScreen()
    {
        if (IsDisposed) return;
        var snap = _getSnapshot();

        if (_currentScreen == 2)
        {
            _s2WaitPill.SetStatus(snap.VisualState, snap.StatusText);

            if (!string.IsNullOrEmpty(snap.SessionCode))
            {
                if (_s2LastRenderedCode != snap.SessionCode)
                {
                    _s2LastRenderedCode = snap.SessionCode;
                    _s2CodeBox.Text = snap.SessionCode;
                    _s2CodeBox.SelectionStart = 0;
                    _s2CodeBox.SelectionLength = 0;
                    _s2CopiedFeedback = false;
                }
                _s2PreviewLabel.Text = SessionCode.BuildPreviewText(snap.SessionCode, snap.Restrictions);
                _s2CopyButton.Enabled = true;
                if (!_s2CopiedFeedback)
                    _s2CopyButton.Text = "Sao chép mã phiên + hướng dẫn cho Muse";
            }
            else
            {
                _s2CodeBox.Text = "Đang khởi tạo mã phiên trên mạng Tailscale...";
                _s2CodeBox.SelectionStart = 0;
                _s2CodeBox.SelectionLength = 0;
                _s2PreviewLabel.Text = "Mã phiên sẽ xuất hiện ngay khi cổng kết nối Tailscale sẵn sàng.";
                _s2CopyButton.Enabled = false;
            }
        }
        else if (_currentScreen == 3)
        {
            string ipLine = !string.IsNullOrEmpty(snap.TailnetIp)
                ? $"Địa chỉ Tailscale của máy: {snap.TailnetIp}:{snap.Port}"
                : "Địa chỉ Tailscale: Đang chờ kết nối";
            string sessLine = snap.SessionState == SessionState.Armed
                ? "Trạng thái: Muse đã kết nối và sẵn sàng làm việc."
                : "Trạng thái: Sẵn sàng ở khay hệ thống, có thể lấy mã phiên bất kỳ lúc nào.";
            _s3SummaryLabel.Text =
                $"{ipLine}\r\n{sessLine}\r\n{OcrService.VietnameseStatusLine()}\r\nNhấp đúp biểu tượng Muse PC Link ở khay hệ thống để xem trạng thái hoặc dừng.";
        }

        LayoutScreens();
    }

    private void LayoutScreens()
    {
        if (IsDisposed) return;

        int dpi = DeviceDpi > 0 ? DeviceDpi : 96;
        int S(int px) => UiTheme.ScalePx(px, dpi);

        int clientW = S(560);
        int padX = S(32);
        int contentW = clientW - padX * 2;

        SuspendLayout();
        try
        {
            // Header chung
            int topY = S(22);
            int logoSz = S(46);
            _logoControl.Bounds = new Rectangle(padX, topY, logoSz, logoSz);
            _appTitleLabel.Location = new Point(padX + logoSz + S(12), topY + S(6));

            int badgeW = S(124);
            _stepBadgeLabel.Bounds = new Rectangle(clientW - padX - badgeW, topY + S(6), badgeW, S(26));

            int panelTop = Math.Max(_logoControl.Bottom, _appTitleLabel.Bottom) + S(16);

            int s1H = LayoutScreen1(contentW, dpi);
            int s2H = LayoutScreen2(contentW, dpi);
            int s3H = LayoutScreen3(contentW, dpi);

            int activeH = _currentScreen switch
            {
                1 => s1H,
                2 => s2H,
                _ => s3H,
            };
            activeH = Math.Max(activeH, S(340));

            _screen1Panel.Bounds = new Rectangle(padX, panelTop, contentW, activeH);
            _screen2Panel.Bounds = new Rectangle(padX, panelTop, contentW, activeH);
            _screen3Panel.Bounds = new Rectangle(padX, panelTop, contentW, activeH);

            // Chân cửa sổ: by Vinh Studio
            int footerY = panelTop + activeH + S(14);
            _footerDivider.Bounds = new Rectangle(padX, footerY, contentW, 1);
            footerY += S(9);

            int brandW = _brandLabel.PreferredWidth;
            int brandH = Math.Max(S(18), _brandLabel.PreferredHeight);
            _brandLabel.Location = new Point(Math.Max(padX, (clientW - brandW) / 2), footerY);
            int totalH = footerY + brandH + S(14);

            if (ClientSize.Width != clientW || ClientSize.Height != totalH)
                ClientSize = new Size(clientW, totalH);
        }
        finally
        {
            ResumeLayout(performLayout: true);
        }
    }

    private int LayoutScreen1(int contentW, int dpi)
    {
        int S(int px) => UiTheme.ScalePx(px, dpi);
        int y = S(4);

        int headH = UiTheme.MeasureWrappedTextHeight(_s1Heading.Text, _s1Heading.Font, contentW, S(30), S(4));
        _s1Heading.Bounds = new Rectangle(0, y, contentW, headH);
        y = _s1Heading.Bottom + S(10);

        int expH = UiTheme.MeasureWrappedTextHeight(_s1Explain.Text, _s1Explain.Font, contentW, S(76), S(6));
        _s1Explain.Bounds = new Rectangle(0, y, contentW, expH);
        y = _s1Explain.Bottom + S(12);

        int hintH = UiTheme.MeasureWrappedTextHeight(_s1CheckHintLabel.Text, _s1CheckHintLabel.Font, contentW, S(20), S(4));
        _s1CheckHintLabel.Bounds = new Rectangle(0, y, contentW, hintH);
        y = _s1CheckHintLabel.Bottom + S(14);

        if (_s1ProgressGroup.Visible)
        {
            int pLabelH = UiTheme.MeasureWrappedTextHeight(_s1ProgressLabel.Text, _s1ProgressLabel.Font, contentW, S(22), S(4));
            _s1ProgressLabel.Bounds = new Rectangle(0, 0, contentW, pLabelH);
            _s1ProgressBar.Bounds = new Rectangle(0, _s1ProgressLabel.Bottom + S(6), contentW, S(18));

            int groupH = _s1ProgressBar.Bottom + S(4);
            if (_s1ReopenLoginLink.Visible)
            {
                _s1ReopenLoginLink.Location = new Point(0, _s1ProgressBar.Bottom + S(8));
                groupH = _s1ReopenLoginLink.Bottom + S(4);
            }
            _s1ProgressGroup.Bounds = new Rectangle(0, y, contentW, groupH);
            y = _s1ProgressGroup.Bottom + S(14);
        }

        if (_s1ErrorCard.Visible)
        {
            int errPadX = S(14);
            int errPadY = S(10);
            int errInnerW = contentW - errPadX * 2;
            int errTextH = UiTheme.MeasureWrappedTextHeight(_s1ErrorLabel.Text, _s1ErrorLabel.Font, errInnerW, S(20), S(4));
            _s1ErrorCard.Bounds = new Rectangle(0, y, contentW, errTextH + errPadY * 2);
            _s1ErrorLabel.Bounds = new Rectangle(errPadX, errPadY, errInnerW, errTextH);
            y = _s1ErrorCard.Bottom + S(14);
        }

        // Đặt nút chính cách nội dung khoảng thoáng hợp lý
        int minBtnTop = S(284);
        y = Math.Max(y + S(6), minBtnTop);
        _s1PrimaryButton.Bounds = new Rectangle(0, y, contentW, S(44));
        return _s1PrimaryButton.Bottom + S(4);
    }

    private int LayoutScreen2(int contentW, int dpi)
    {
        int S(int px) => UiTheme.ScalePx(px, dpi);
        int y = S(4);

        _s2WaitPill.RefreshMetrics();
        _s2WaitPill.Location = new Point(contentW - _s2WaitPill.Width, y + S(2));

        int headMaxW = Math.Max(S(180), _s2WaitPill.Left - S(12));
        int headH = UiTheme.MeasureWrappedTextHeight(_s2Heading.Text, _s2Heading.Font, headMaxW, S(30), S(4));
        _s2Heading.Bounds = new Rectangle(0, y, headMaxW, headH);
        y = Math.Max(_s2Heading.Bottom, _s2WaitPill.Bottom) + S(12);

        int remPadX = S(12);
        int remPadY = S(9);
        int remInnerW = contentW - remPadX * 2;
        int remTextH = UiTheme.MeasureWrappedTextHeight(_s2RemLabel.Text, _s2RemLabel.Font, remInnerW, S(20), S(4));
        _s2RemCard.Bounds = new Rectangle(0, y, contentW, remTextH + remPadY * 2);
        _s2RemLabel.Bounds = new Rectangle(remPadX, remPadY, remInnerW, remTextH);
        y = _s2RemCard.Bottom + S(12);

        UiTheme.LayoutReadOnlyCodeBox(_s2CodeCard, _s2CodeBox, 0, y, contentW, dpi);
        y = _s2CodeCard.Bottom + S(12);

        _s2CopyButton.Bounds = new Rectangle(0, y, contentW, S(44));
        y = _s2CopyButton.Bottom + S(14);

        int capH = UiTheme.MeasureWrappedTextHeight(_s2PrevCaption.Text, _s2PrevCaption.Font, contentW, S(18), S(3));
        _s2PrevCaption.Bounds = new Rectangle(0, y, contentW, capH);
        y = _s2PrevCaption.Bottom + S(6);

        int prevPadX = S(12);
        int prevPadY = S(10);
        int prevInnerW = contentW - prevPadX * 2;
        int prevTextH = UiTheme.MeasureWrappedTextHeight(_s2PreviewLabel.Text, _s2PreviewLabel.Font, prevInnerW, S(74), S(6));
        _s2PrevCard.Bounds = new Rectangle(0, y, contentW, prevTextH + prevPadY * 2);
        _s2PreviewLabel.Bounds = new Rectangle(prevPadX, prevPadY, prevInnerW, prevTextH);
        y = _s2PrevCard.Bottom + S(12);

        int skipW = _s2SkipLink.PreferredWidth;
        int skipH = Math.Max(S(20), _s2SkipLink.PreferredHeight);
        int noteMaxW = Math.Max(S(160), contentW - skipW - S(12));
        int noteH = UiTheme.MeasureWrappedTextHeight(_s2AutoWaitNote.Text, _s2AutoWaitNote.Font, noteMaxW, skipH, S(2));

        _s2AutoWaitNote.Bounds = new Rectangle(0, y, noteMaxW, noteH);
        _s2SkipLink.Location = new Point(contentW - skipW, y + Math.Max(0, (noteH - _s2SkipLink.PreferredHeight) / 2));

        return Math.Max(_s2AutoWaitNote.Bottom, _s2SkipLink.Bottom) + S(4);
    }

    private int LayoutScreen3(int contentW, int dpi)
    {
        int S(int px) => UiTheme.ScalePx(px, dpi);
        int y = S(4);

        int headH = UiTheme.MeasureWrappedTextHeight(_s3Heading.Text, _s3Heading.Font, contentW, S(30), S(4));
        _s3Heading.Bounds = new Rectangle(0, y, contentW, headH);
        y = _s3Heading.Bottom + S(12);

        int sumPadX = S(16);
        int sumPadY = S(12);
        int sumInnerW = contentW - sumPadX * 2;
        int sumTextH = UiTheme.MeasureWrappedTextHeight(_s3SummaryLabel.Text, _s3SummaryLabel.Font, sumInnerW, S(56), S(6));
        _s3SummaryCard.Bounds = new Rectangle(0, y, contentW, sumTextH + sumPadY * 2);
        _s3SummaryLabel.Bounds = new Rectangle(sumPadX, sumPadY, sumInnerW, sumTextH);
        y = _s3SummaryCard.Bottom + S(14);

        int t1H = _s3AutostartToggle.GetPreferredHeight(contentW);
        _s3AutostartToggle.Bounds = new Rectangle(0, y, contentW, t1H);
        y = _s3AutostartToggle.Bottom + S(10);

        int t2H = _s3HotkeyToggle.GetPreferredHeight(contentW);
        _s3HotkeyToggle.Bounds = new Rectangle(0, y, contentW, t2H);
        y = _s3HotkeyToggle.Bottom + S(10);

        int t3H = _s3KeepAwakeToggle.GetPreferredHeight(contentW);
        _s3KeepAwakeToggle.Bounds = new Rectangle(0, y, contentW, t3H);
        y = _s3KeepAwakeToggle.Bottom + S(12);

        int trayH = UiTheme.MeasureWrappedTextHeight(_s3TrayHint.Text, _s3TrayHint.Font, contentW, S(20), S(4));
        _s3TrayHint.Bounds = new Rectangle(0, y, contentW, trayH);
        y = _s3TrayHint.Bottom + S(14);

        _s3DoneButton.Bounds = new Rectangle(0, y, contentW, S(44));
        return _s3DoneButton.Bottom + S(4);
    }

    private void OnScreen3DoneClicked(object? sender, EventArgs e)
    {
        _onCompleteOnboarding(_s3AutostartToggle.Checked, _s3HotkeyToggle.Checked, _s3KeepAwakeToggle.Checked);
        Close();
    }
}
