using System.Diagnostics;
using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Cửa sổ chính của Muse PC Link:
///  - Tối giản, nền trắng, nhiều khoảng trắng, font Segoe UI, không emoji (theo DESIGN-NOTE.md).
///  - Trạng thái phiên rõ ràng bằng màu + chữ.
///  - Một nút hành động chính nổi bật ("Sao chép mã phiên + hướng dẫn cho Muse" khi chờ kết nối,
///    hoặc "Dừng điều khiển ngay" khi Muse đang điều khiển).
///  - Ô mã phiên chỉ đọc + khung xem trước nội dung sẽ sao chép (câu hướng dẫn mẫu + mã phiên).
///  - Nút phụ: Tạo mã mới, Dừng, Làm lại hướng dẫn.
///  - Chân cửa sổ: dòng thương hiệu tinh tế "by Vinh Studio" + liên kết "Mời Vinh Studio một ly cà phê"
///    mở hộp thoại QR ủng hộ (ẩn liên kết nếu thiếu tài nguyên QR nhúng).
///  - Bố cục co giãn động theo nội dung và DPI (100%, 125%, 150%, 200%) không tràn/cắt chữ.
/// </summary>
internal sealed class MainForm : Form
{
    private readonly Image? _donateQr;
    private readonly Func<AgentUiSnapshot> _getSnapshot;
    private readonly Action _onNewCode;
    private readonly Action _onEmergencyStop;
    private readonly Action _onOpenOnboarding;
    private readonly Action _onOpenHistory;
    private readonly Action<bool> _onKeepAwakeChanged;
    private readonly Action<string?, bool> _onRestrictionsChanged;
    private readonly Func<IWin32Window, IProgress<UpdateProgress>, Task> _onUpdateNow;
    private bool _syncingKeepAwake;
    private bool _syncingRestrictions;
    private bool _updateBusy;

    private readonly Panel _root;
    private readonly BrandLogoControl _logoControl;
    private readonly Label _titleLabel;
    private readonly Label _subtitleLabel;
    private readonly StatusPillControl _statusPill;

    private readonly SurfaceCardPanel _noticeBanner;
    private readonly Label _noticeLabel;

    private readonly SurfaceCardPanel _updateBanner;
    private readonly Label _updateLabel;
    private readonly ModernButton _updateButton;
    private readonly ProgressBar _updateProgress;
    private string? _updateUrl;
    private string? _updateStatusOverride;

    private readonly Label _codeHeaderLabel;
    private readonly Label _expiryLabel;
    private readonly SurfaceCardPanel _codeCard;
    private readonly TextBox _codeTextBox;

    private readonly ModernButton _primaryButton;

    private readonly Label _previewTitleLabel;
    private readonly SurfaceCardPanel _previewCard;
    private readonly Label _previewContentLabel;

    private readonly Label _scopeHeaderLabel;
    private readonly TextBox _scopeTextBox;
    private readonly ModernButton _scopeChooseButton;
    private readonly ModernButton _scopeClearButton;
    private readonly ToggleOptionRow _readOnlyToggle;
    private readonly Label _restrictionStatusLabel;

    private readonly ModernButton _newCodeButton;
    private readonly ModernButton _stopButton;
    private readonly LinkLabel _historyLink;
    private readonly LinkLabel _aiGuideLink;
    private readonly LinkLabel _guideLink;
    private readonly ToggleOptionRow _keepAwakeToggle;

    private readonly FooterDividerControl _footerDivider;
    private readonly Label _brandLabel;
    private readonly Label _footerDotLabel;
    private readonly LinkLabel _donateLink;

    private readonly System.Windows.Forms.Timer _copyFeedbackTimer;
    private bool _copyFeedbackActive;
    private string? _lastRenderedCode;
    private bool _allowRealClose;

    public MainForm(
        Image? logo,
        Image? donateQr,
        Icon appIcon,
        Func<AgentUiSnapshot> getSnapshot,
        Action onNewCode,
        Action onEmergencyStop,
        Action onOpenOnboarding,
        Action onOpenHistory,
        Action<bool> onKeepAwakeChanged,
        Action<string?, bool> onRestrictionsChanged,
        Func<IWin32Window, IProgress<UpdateProgress>, Task> onUpdateNow)
    {
        _donateQr = donateQr;
        _getSnapshot = getSnapshot;
        _onNewCode = onNewCode;
        _onEmergencyStop = onEmergencyStop;
        _onOpenOnboarding = onOpenOnboarding;
        _onOpenHistory = onOpenHistory;
        _onKeepAwakeChanged = onKeepAwakeChanged;
        _onRestrictionsChanged = onRestrictionsChanged;
        _onUpdateNow = onUpdateNow;

        AutoScaleMode = AutoScaleMode.Dpi;
        Text = AppPaths.AppDisplayName;
        Icon = appIcon;
        BackColor = UiTheme.White;
        ForeColor = UiTheme.TextPrimary;
        Font = UiTheme.FontBody(9.5f);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        MinimizeBox = true;
        StartPosition = FormStartPosition.CenterScreen;

        _copyFeedbackTimer = new System.Windows.Forms.Timer { Interval = 2200 };
        _copyFeedbackTimer.Tick += (_, _) =>
        {
            _copyFeedbackTimer.Stop();
            _copyFeedbackActive = false;
            RefreshView();
        };

        _root = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = UiTheme.White,
        };
        Controls.Add(_root);

        // ---- Header: Logo + Tên app + Viên thuốc trạng thái + Dòng phụ tự xuống dòng ----
        _logoControl = new BrandLogoControl(logo);
        _root.Controls.Add(_logoControl);

        _titleLabel = new Label
        {
            Text = AppPaths.AppDisplayName,
            Font = UiTheme.FontTitle(15f),
            ForeColor = UiTheme.TextPrimary,
            AutoSize = true,
        };
        _root.Controls.Add(_titleLabel);

        _statusPill = new StatusPillControl();
        _root.Controls.Add(_statusPill);

        _subtitleLabel = new Label
        {
            Text = "Kết nối riêng tư qua Tailscale",
            Font = UiTheme.FontCaption(9f),
            ForeColor = UiTheme.TextSecondary,
            AutoSize = false,
        };
        _root.Controls.Add(_subtitleLabel);

        // ---- Thanh thông báo sự cố (ẩn mặc định) ----
        _noticeBanner = new SurfaceCardPanel
        {
            FillColor = UiTheme.RedPillBg,
            StrokeColor = UiTheme.RedPillBorder,
            CornerRadius = 8,
            Visible = false,
        };
        _noticeLabel = new Label
        {
            AutoSize = false,
            BackColor = Color.Transparent,
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.RedPillText,
            TextAlign = ContentAlignment.MiddleLeft,
        };
        _noticeBanner.Controls.Add(_noticeLabel);
        _root.Controls.Add(_noticeBanner);

        // ---- Thanh thông báo bản mới (ẩn mặc định; chỉ thông báo + mở trang tải, không tự tải/chạy file) ----
        _updateBanner = new SurfaceCardPanel
        {
            FillColor = UiTheme.PrimaryBlueSoft,
            StrokeColor = Color.FromArgb(191, 219, 254),
            CornerRadius = 8,
            Visible = false,
        };
        _updateLabel = new Label
        {
            AutoSize = false,
            BackColor = Color.Transparent,
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.TextPrimary,
            TextAlign = ContentAlignment.MiddleLeft,
        };
        _updateBanner.Controls.Add(_updateLabel);
        _updateButton = new ModernButton
        {
            Text = "Cập nhật ngay",
            ButtonStyle = ModernButtonStyle.Primary,
        };
        _updateButton.Click += OnUpdateButtonClick;
        _updateBanner.Controls.Add(_updateButton);
        _updateProgress = new ProgressBar
        {
            Minimum = 0,
            Maximum = 100,
            Value = 0,
            Visible = false,
        };
        _updateBanner.Controls.Add(_updateProgress);
        _root.Controls.Add(_updateBanner);

        // ---- Nhãn Mã phiên + thời hạn ----
        _codeHeaderLabel = new Label
        {
            Text = "Mã phiên dùng một lần",
            Font = UiTheme.FontSection(9.5f),
            ForeColor = UiTheme.TextPrimary,
            AutoSize = true,
        };
        _root.Controls.Add(_codeHeaderLabel);

        _expiryLabel = new Label
        {
            Text = "",
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.TextMuted,
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleRight,
        };
        _root.Controls.Add(_expiryLabel);

        // ---- Ô mã phiên chỉ đọc (lề + căn dọc theo DPI, không cắt mép trái) ----
        _codeCard = new SurfaceCardPanel
        {
            FillColor = UiTheme.Surface,
            StrokeColor = UiTheme.Border,
            CornerRadius = 8,
        };
        _codeTextBox = new TextBox();
        UiTheme.ConfigureReadOnlyCodeTextBox(_codeTextBox, UiTheme.Surface, UiTheme.FontCode(9.25f));
        _codeCard.Controls.Add(_codeTextBox);
        _root.Controls.Add(_codeCard);

        // ---- Nút hành động chính (1 việc chính - 1 nút chính) ----
        _primaryButton = new ModernButton
        {
            Text = "Sao chép mã phiên + hướng dẫn cho Muse",
            ButtonStyle = ModernButtonStyle.Primary,
        };
        _primaryButton.Click += OnPrimaryButtonClick;
        _root.Controls.Add(_primaryButton);

        // ---- Khung xem trước đoạn văn sẽ sao chép ----
        _previewTitleLabel = new Label
        {
            Text = "Xem trước nội dung sao chép (khi dán sẽ gồm câu hướng dẫn và mã phiên đầy đủ):",
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.TextMuted,
            AutoSize = false,
        };
        _root.Controls.Add(_previewTitleLabel);

        _previewCard = new SurfaceCardPanel
        {
            FillColor = UiTheme.AccentPurpleSoft,
            StrokeColor = UiTheme.AccentPurpleBorder,
            CornerRadius = 10,
        };
        _previewContentLabel = new Label
        {
            AutoSize = false,
            BackColor = Color.Transparent,
            ForeColor = UiTheme.TextPrimary,
            Font = UiTheme.FontCaption(9f),
        };
        _previewCard.Controls.Add(_previewContentLabel);
        _root.Controls.Add(_previewCard);

        // ---- Giới hạn phiên (tùy chọn): thư mục được phép + chỉ đọc ----
        _scopeHeaderLabel = new Label
        {
            Text = "Giới hạn phiên (tùy chọn — để trống là toàn quyền như cũ)",
            Font = UiTheme.FontSection(9.5f),
            ForeColor = UiTheme.TextPrimary,
            AutoSize = true,
        };
        _root.Controls.Add(_scopeHeaderLabel);

        _scopeTextBox = new TextBox
        {
            Font = UiTheme.FontCaption(9f),
            PlaceholderText = "Thư mục được phép, vd C:\\Work (để trống = không giới hạn)",
        };
        _scopeTextBox.Leave += (_, _) => ApplyScopeFromTextBox();
        _scopeTextBox.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                ApplyScopeFromTextBox();
            }
        };
        _root.Controls.Add(_scopeTextBox);

        _scopeChooseButton = new ModernButton
        {
            Text = "Chọn thư mục…",
            ButtonStyle = ModernButtonStyle.Secondary,
        };
        _scopeChooseButton.Click += OnChooseScopeFolder;
        _root.Controls.Add(_scopeChooseButton);

        _scopeClearButton = new ModernButton
        {
            Text = "Xóa giới hạn",
            ButtonStyle = ModernButtonStyle.Secondary,
        };
        _scopeClearButton.Click += (_, _) =>
        {
            _scopeTextBox.Text = "";
            _onRestrictionsChanged(null, _readOnlyToggle!.Checked);
        };
        _root.Controls.Add(_scopeClearButton);

        _readOnlyToggle = new ToggleOptionRow(
            title: "Phiên chỉ đọc",
            subtitle: "AI chỉ quan sát/đọc; chặn ghi, xóa, shell, job và thao tác giao diện",
            initialChecked: false);
        _readOnlyToggle.CheckedChanged += (_, _) =>
        {
            if (!_syncingRestrictions)
                _onRestrictionsChanged(ScopeTextOrNull(), _readOnlyToggle.Checked);
        };
        _root.Controls.Add(_readOnlyToggle);

        _restrictionStatusLabel = new Label
        {
            AutoSize = false,
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.TextSecondary,
            Text = "",
        };
        _root.Controls.Add(_restrictionStatusLabel);

        // ---- Hàng nút phụ ----
        _newCodeButton = new ModernButton
        {
            Text = "Tạo mã mới",
            ButtonStyle = ModernButtonStyle.Secondary,
        };
        _newCodeButton.Click += (_, _) =>
        {
            _copyFeedbackActive = false;
            _onNewCode();
        };
        _root.Controls.Add(_newCodeButton);

        _stopButton = new ModernButton
        {
            Text = "Dừng",
            ButtonStyle = ModernButtonStyle.DangerSoft,
        };
        _stopButton.Click += (_, _) =>
        {
            _copyFeedbackActive = false;
            _onEmergencyStop();
        };
        _root.Controls.Add(_stopButton);

        _historyLink = new LinkLabel
        {
            Text = "Lịch sử phiên",
            Font = UiTheme.FontCaption(9f),
            LinkColor = UiTheme.TextSecondary,
            ActiveLinkColor = UiTheme.PrimaryBlue,
            VisitedLinkColor = UiTheme.TextSecondary,
            LinkBehavior = LinkBehavior.HoverUnderline,
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleCenter,
        };
        _historyLink.LinkClicked += (_, _) => _onOpenHistory();
        _root.Controls.Add(_historyLink);

        _aiGuideLink = new LinkLabel
        {
            Text = "Hướng dẫn cho AI",
            Font = UiTheme.FontCaption(9f),
            LinkColor = UiTheme.PrimaryBlue,
            ActiveLinkColor = UiTheme.PrimaryBlueActive,
            VisitedLinkColor = UiTheme.PrimaryBlue,
            LinkBehavior = LinkBehavior.HoverUnderline,
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleCenter,
        };
        _aiGuideLink.LinkClicked += (_, _) => OpenAiGuidePage();
        _root.Controls.Add(_aiGuideLink);

        _guideLink = new LinkLabel
        {
            Text = "Làm lại hướng dẫn",
            Font = UiTheme.FontCaption(9f),
            LinkColor = UiTheme.TextSecondary,
            ActiveLinkColor = UiTheme.PrimaryBlue,
            VisitedLinkColor = UiTheme.TextSecondary,
            LinkBehavior = LinkBehavior.HoverUnderline,
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleRight,
        };
        _guideLink.LinkClicked += (_, _) => _onOpenOnboarding();
        _root.Controls.Add(_guideLink);

        // ---- Công tắc giữ máy thức khi Muse đang điều khiển (keep-awake) ----
        _keepAwakeToggle = new ToggleOptionRow(
            title: "Giữ máy thức khi Muse đang điều khiển",
            subtitle: "Không để máy ngủ trong lúc phiên hoạt động (màn hình vẫn tắt được); hết phiên tự trả lại",
            initialChecked: true);
        _keepAwakeToggle.CheckedChanged += (_, _) =>
        {
            if (!_syncingKeepAwake)
                _onKeepAwakeChanged(_keepAwakeToggle.Checked);
        };
        _root.Controls.Add(_keepAwakeToggle);

        // ---- Chân cửa sổ: by Vinh Studio + Mời Vinh Studio một ly cà phê ----
        bool hasDonate = _donateQr is not null;
        _footerDivider = new FooterDividerControl();
        _root.Controls.Add(_footerDivider);

        _brandLabel = new Label
        {
            Text = "by Vinh Studio",
            Font = UiTheme.FontCaption(8.5f),
            ForeColor = UiTheme.TextMuted,
            AutoSize = true,
        };
        _root.Controls.Add(_brandLabel);

        _footerDotLabel = new Label
        {
            Text = "·",
            Font = UiTheme.FontCaption(8.5f),
            ForeColor = UiTheme.TextMuted,
            AutoSize = true,
            Visible = hasDonate,
        };
        _root.Controls.Add(_footerDotLabel);

        _donateLink = new LinkLabel
        {
            Text = "Mời Vinh Studio một ly cà phê",
            Font = UiTheme.FontCaption(8.5f),
            LinkColor = UiTheme.PrimaryBlue,
            ActiveLinkColor = UiTheme.PrimaryBlueActive,
            VisitedLinkColor = UiTheme.PrimaryBlue,
            LinkBehavior = LinkBehavior.HoverUnderline,
            AutoSize = true,
            Visible = hasDonate,
        };
        _donateLink.LinkClicked += OnDonateLinkClicked;
        _root.Controls.Add(_donateLink);

        RefreshView();
    }

    public void PrepareForExit()
    {
        _allowRealClose = true;
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        LayoutControls();
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        ActiveControl = _primaryButton;
        ResetCodeScrollToStart();
        LayoutControls();
    }

    protected override void OnDpiChanged(DpiChangedEventArgs e)
    {
        base.OnDpiChanged(e);
        _statusPill.RefreshMetrics();
        LayoutControls();
        ResetCodeScrollToStart();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_allowRealClose && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            return;
        }
        _copyFeedbackTimer.Dispose();
        base.OnFormClosing(e);
    }

    private string? ScopeTextOrNull()
    {
        string text = _scopeTextBox.Text.Trim().Trim('"');
        return text.Length == 0 ? null : text;
    }

    private void ApplyScopeFromTextBox()
    {
        if (_syncingRestrictions) return;
        string? scope = ScopeTextOrNull();
        if (scope is not null && !Directory.Exists(scope))
        {
            MessageBox.Show(this,
                "Thư mục giới hạn không tồn tại:\n" + scope +
                "\n\nHãy chọn thư mục có sẵn, hoặc để trống để không giới hạn.",
                AppPaths.AppDisplayName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            RefreshView();
            return;
        }
        _onRestrictionsChanged(scope, _readOnlyToggle.Checked);
    }

    private void OnChooseScopeFolder(object? sender, EventArgs e)
    {
        using var dlg = new FolderBrowserDialog
        {
            Description = "Chọn thư mục được phép cho phiên Muse PC Link (AI chỉ làm việc trong thư mục này)",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false,
        };
        string? current = ScopeTextOrNull();
        if (current is not null && Directory.Exists(current))
            dlg.SelectedPath = current;
        if (dlg.ShowDialog(this) == DialogResult.OK)
        {
            _scopeTextBox.Text = dlg.SelectedPath;
            _onRestrictionsChanged(dlg.SelectedPath, _readOnlyToggle.Checked);
        }
    }

    private async void OnUpdateButtonClick(object? sender, EventArgs e)
    {
        // Cập nhật trực tiếp trong app: chỉ chạy khi người dùng bấm nút này.
        // Tải installer + checksums.txt, kiểm SHA-256, sao lưu cấu hình, cài im lặng, app tự đóng/mở lại.
        if (_updateBusy) return;
        _updateBusy = true;
        _updateButton.Enabled = false;
        _updateProgress.Visible = true;
        _updateProgress.Value = 0;
        _updateStatusOverride = "Đang chuẩn bị cập nhật…";
        RefreshView();
        try
        {
            var progress = new Progress<UpdateProgress>(p =>
            {
                _updateStatusOverride = p.StageVi;
                _updateProgress.Value = Math.Clamp(p.Percent, 0, 100);
                RefreshView();
            });
            await _onUpdateNow(this, progress);
            // Thành công: AgentApplicationContext đã chạy installer và đóng app; không tới đây thường.
            _updateStatusOverride = "Đang cài bản mới, ứng dụng sẽ tự đóng và mở lại…";
        }
        catch (Exception ex)
        {
            _updateStatusOverride = null;
            _updateProgress.Visible = false;
            MessageBox.Show(this, ex.Message, AppPaths.AppDisplayName,
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            _updateBusy = false;
            _updateButton.Enabled = true;
            RefreshView();
        }
    }

    private static void OpenAiGuidePage()
    {
        try
        {
            Process.Start(new ProcessStartInfo(SessionCode.AiGuidePageUrl) { UseShellExecute = true });
        }
        catch
        {
            // Trình duyệt mặc định không mở được: bỏ qua, nội dung sao chép vẫn kèm link raw cho AI.
        }
    }

    private void OnDonateLinkClicked(object? sender, LinkLabelLinkClickedEventArgs e)
    {
        if (_donateQr is null)
        {
            _donateLink.Visible = false;
            _footerDotLabel.Visible = false;
            LayoutControls();
            return;
        }

        using var dlg = new DonateDialog(_donateQr, Icon);
        dlg.ShowDialog(this);
    }

    private void OnPrimaryButtonClick(object? sender, EventArgs e)
    {
        var snap = _getSnapshot();
        if (snap.SessionState == SessionState.Armed)
        {
            _copyFeedbackActive = false;
            _onEmergencyStop();
            return;
        }

        if (string.IsNullOrEmpty(snap.SessionCode))
            return;

        try
        {
            Clipboard.SetText(SessionCode.BuildShareText(snap.SessionCode, snap.Restrictions));
            _copyFeedbackActive = true;
            _copyFeedbackTimer.Stop();
            _copyFeedbackTimer.Start();
            RefreshView();
        }
        catch
        {
            // Bỏ qua nếu clipboard đang bị khóa tạm bởi ứng dụng khác
        }
    }

    public void RefreshView()
    {
        if (IsDisposed) return;
        var snap = _getSnapshot();

        bool hasNotice = !string.IsNullOrWhiteSpace(snap.NoticeMessage);
        _noticeBanner.Visible = hasNotice;
        if (hasNotice)
            _noticeLabel.Text = snap.NoticeMessage!;

        bool hasUpdate = !string.IsNullOrWhiteSpace(snap.UpdateTag) || _updateBusy;
        _updateBanner.Visible = hasUpdate;
        if (hasUpdate)
        {
            _updateUrl = snap.UpdateUrl;
            _updateLabel.Text = _updateStatusOverride ??
                $"Đã có Muse PC Link {snap.UpdateTag} (bản hiện tại {AppPaths.AgentVersion}). " +
                "Bấm Cập nhật ngay để tải, kiểm tra SHA-256 và cài trong app.";
            _updateProgress.Visible = _updateBusy;
            _updateButton.Enabled = !_updateBusy;
        }

        _syncingRestrictions = true;
        try
        {
            string scopeText = snap.ScopeFolders is { Count: > 0 } ? snap.ScopeFolders[0] : "";
            if (!_scopeTextBox.Focused && _scopeTextBox.Text != scopeText)
                _scopeTextBox.Text = scopeText;
            _readOnlyToggle.Checked = snap.ReadOnly;
        }
        finally { _syncingRestrictions = false; }
        bool restrictionsEditable = snap.SessionState != SessionState.Armed;
        _scopeTextBox.Enabled = restrictionsEditable;
        _scopeChooseButton.Enabled = restrictionsEditable;
        _scopeClearButton.Enabled = restrictionsEditable;
        _readOnlyToggle.Enabled = restrictionsEditable;
        _restrictionStatusLabel.Text = snap.RestrictionText is null
            ? "Phiên không giới hạn: AI có toàn quyền như cũ (vẫn qua phân quyền ALLOW/CONFIRM/DENY)."
            : (snap.SessionState == SessionState.Armed
                ? "Phiên đang chạy có giới hạn: " + snap.RestrictionText + "."
                : "Mã phiên hiện tại có giới hạn: " + snap.RestrictionText +
                  ". Đổi lựa chọn sẽ tạo mã mới, mã cũ hết hiệu lực.");

        _statusPill.SetStatus(snap.VisualState, snap.StatusText);
        _subtitleLabel.Text = snap.SubtitleText;
        _syncingKeepAwake = true;
        try { _keepAwakeToggle.Checked = snap.KeepAwakeEnabled; }
        finally { _syncingKeepAwake = false; }

        if (snap.SessionState == SessionState.Armed)
        {
            _expiryLabel.Text = snap.TailnetIp is not null ? $"Tailscale: {snap.TailnetIp}" : "";
            SetCodeText("Phiên đang hoạt động (mã một lần đã sử dụng và đã hủy)");
            _primaryButton.ButtonStyle = ModernButtonStyle.DangerPrimary;
            _primaryButton.Text = "Dừng điều khiển ngay";
            _primaryButton.Enabled = true;

            _previewTitleLabel.Text = "Trạng thái phiên hiện tại:";
            _previewContentLabel.Text =
                (snap.RestrictionText is null
                    ? "Muse đã xác thực khóa phiên và đang được phép thao tác trên máy tính này. "
                    : "Muse đã xác thực khóa phiên với giới hạn: " + snap.RestrictionText +
                      ". Lệnh ngoài giới hạn sẽ bị Agent chặn. ") +
                "Mọi hành động xóa file, ghi đè, đọc clipboard hoặc giao dịch tiền đều bắt buộc hỏi bạn xác nhận. " +
                "Bấm nút Dừng bên trên hoặc nhấn Ctrl + Alt + Shift + Esc bất kỳ lúc nào để ngắt ngay.";

            _newCodeButton.Enabled = true;
            _stopButton.Enabled = true;
        }
        else if (string.IsNullOrEmpty(snap.TailnetIp) || string.IsNullOrEmpty(snap.SessionCode))
        {
            _expiryLabel.Text = "Tự động dò lại mỗi 5 giây";
            SetCodeText("Chưa có địa chỉ Tailscale (100.64.x.x) — đang chờ kết nối mạng...");
            _primaryButton.ButtonStyle = ModernButtonStyle.Primary;
            _primaryButton.Text = "Sao chép mã phiên + hướng dẫn cho Muse";
            _primaryButton.Enabled = false;

            _previewTitleLabel.Text = "Hướng dẫn kết nối:";
            _previewContentLabel.Text =
                "Hãy bật ứng dụng Tailscale và đăng nhập để máy nhận địa chỉ mạng riêng 100.64.x.x. " +
                "Bạn cũng có thể bấm \"Làm lại hướng dẫn\" ở góc dưới để Muse PC Link tự kiểm tra và đăng nhập Tailscale.";

            _newCodeButton.Enabled = false;
            _stopButton.Enabled = snap.SessionState != SessionState.Stopped;
        }
        else
        {
            int mins = Math.Max(1, (int)Math.Ceiling(snap.CodeRemaining.TotalMinutes));
            _expiryLabel.Text = snap.CodeRemaining.TotalSeconds <= 60
                ? $"Còn {(int)Math.Max(1, snap.CodeRemaining.TotalSeconds)} giây"
                : $"Tự làm mới sau {mins} phút";

            SetCodeText(snap.SessionCode);
            _primaryButton.ButtonStyle = ModernButtonStyle.Primary;
            _primaryButton.Text = _copyFeedbackActive
                ? "Đã sao chép mã phiên và câu hướng dẫn"
                : "Sao chép mã phiên + hướng dẫn cho Muse";
            _primaryButton.Enabled = true;

            _previewTitleLabel.Text = "Xem trước nội dung sao chép (gồm câu hướng dẫn mẫu và mã phiên đầy đủ):";
            _previewContentLabel.Text = SessionCode.BuildPreviewText(snap.SessionCode, snap.Restrictions);

            _newCodeButton.Enabled = true;
            _stopButton.Enabled = true;
        }

        LayoutControls();
    }

    private void LayoutControls()
    {
        if (IsDisposed) return;

        int dpi = DeviceDpi > 0 ? DeviceDpi : 96;
        int S(int px) => UiTheme.ScalePx(px, dpi);

        int clientW = S(540);
        int padX = S(28);
        int contentW = clientW - padX * 2;
        int y = 0;

        _root.SuspendLayout();
        try
        {
            // 1. Header: Logo + Tiêu đề + Viên thuốc trạng thái + Dòng phụ tự xuống dòng
            int topY = S(22);
            int logoSz = S(48);
            _logoControl.Bounds = new Rectangle(padX, topY, logoSz, logoSz);

            _statusPill.RefreshMetrics();
            _statusPill.Location = new Point(clientW - padX - _statusPill.Width, topY + S(2));

            int titleLeft = padX + logoSz + S(12);
            _titleLabel.Location = new Point(titleLeft, topY);

            int subTop = Math.Max(_titleLabel.Bottom + S(3), _statusPill.Bottom + S(4));
            int subWidth = Math.Max(S(160), clientW - padX - titleLeft);
            int subHeight = UiTheme.MeasureWrappedTextHeight(_subtitleLabel.Text, _subtitleLabel.Font, subWidth, S(20), S(4));
            _subtitleLabel.Bounds = new Rectangle(titleLeft, subTop, subWidth, subHeight);

            y = Math.Max(_logoControl.Bottom, _subtitleLabel.Bottom) + S(16);

            // 2. Thanh thông báo sự cố (nếu có)
            if (_noticeBanner.Visible)
            {
                int noticePadX = S(12);
                int noticePadY = S(8);
                int noticeInnerW = contentW - noticePadX * 2;
                int noticeTextH = UiTheme.MeasureWrappedTextHeight(_noticeLabel.Text, _noticeLabel.Font, noticeInnerW, S(20), S(4));
                _noticeBanner.Bounds = new Rectangle(padX, y, contentW, noticeTextH + noticePadY * 2);
                _noticeLabel.Bounds = new Rectangle(noticePadX, noticePadY, noticeInnerW, noticeTextH);
                y = _noticeBanner.Bottom + S(14);
            }

            // 2b. Thanh thông báo bản mới (nếu có)
            if (_updateBanner.Visible)
            {
                int upPadX = S(12);
                int upPadY = S(8);
                int upBtnW = Math.Max(S(112), TextRenderer.MeasureText(_updateButton.Text, _updateButton.Font).Width + S(24));
                int upBtnH = S(32);
                int upInnerW = contentW - upPadX * 2 - upBtnW - S(10);
                int upTextH = UiTheme.MeasureWrappedTextHeight(_updateLabel.Text, _updateLabel.Font, upInnerW, S(20), S(4));
                int upProgressH = _updateProgress.Visible ? S(14) : 0;
                int upBannerH = Math.Max(upTextH, upBtnH) + upProgressH + upPadY * 2;
                _updateBanner.Bounds = new Rectangle(padX, y, contentW, upBannerH);
                _updateLabel.Bounds = new Rectangle(upPadX, upPadY, upInnerW, upTextH);
                _updateButton.Bounds = new Rectangle(contentW - upPadX - upBtnW, upPadY, upBtnW, upBtnH);
                if (_updateProgress.Visible)
                    _updateProgress.Bounds = new Rectangle(
                        upPadX, upPadY + Math.Max(upTextH, upBtnH) + S(6),
                        contentW - upPadX * 2, S(8));
                y = _updateBanner.Bottom + S(14);
            }

            // 3. Hàng tiêu đề mã phiên + thời hạn
            _codeHeaderLabel.Location = new Point(padX, y);
            int headerRowH = Math.Max(S(20), _codeHeaderLabel.PreferredHeight);
            int expiryLeft = _codeHeaderLabel.Right + S(8);
            int expiryWidth = Math.Max(S(80), clientW - padX - expiryLeft);
            _expiryLabel.Bounds = new Rectangle(expiryLeft, y, expiryWidth, headerRowH);
            y += headerRowH + S(6);

            // 4. Ô mã phiên chỉ đọc (căn giữa dọc + padding ngang chuẩn DPI)
            UiTheme.LayoutReadOnlyCodeBox(_codeCard, _codeTextBox, padX, y, contentW, dpi);
            y = _codeCard.Bottom + S(14);

            // 5. Nút hành động chính
            _primaryButton.Bounds = new Rectangle(padX, y, contentW, S(44));
            y = _primaryButton.Bottom + S(16);

            // 6. Khung xem trước nội dung sao chép
            int prevTitleH = UiTheme.MeasureWrappedTextHeight(_previewTitleLabel.Text, _previewTitleLabel.Font, contentW, S(18), S(3));
            _previewTitleLabel.Bounds = new Rectangle(padX, y, contentW, prevTitleH);
            y = _previewTitleLabel.Bottom + S(6);

            int prevPadX = S(14);
            int prevPadY = S(12);
            int prevInnerW = contentW - prevPadX * 2;
            int prevTextH = UiTheme.MeasureWrappedTextHeight(_previewContentLabel.Text, _previewContentLabel.Font, prevInnerW, S(82), S(6));
            _previewCard.Bounds = new Rectangle(padX, y, contentW, prevTextH + prevPadY * 2);
            _previewContentLabel.Bounds = new Rectangle(prevPadX, prevPadY, prevInnerW, prevTextH);
            y = _previewCard.Bottom + S(18);

            // 6b. Giới hạn phiên: thư mục được phép + chỉ đọc + dòng trạng thái giới hạn
            _scopeHeaderLabel.Location = new Point(padX, y);
            y = _scopeHeaderLabel.Bottom + S(6);
            int scopeBtnW = Math.Max(S(118), TextRenderer.MeasureText(_scopeChooseButton.Text, _scopeChooseButton.Font).Width + S(22));
            int scopeClearW = Math.Max(S(104), TextRenderer.MeasureText(_scopeClearButton.Text, _scopeClearButton.Font).Width + S(22));
            int scopeTextW = Math.Max(S(140), contentW - scopeBtnW - scopeClearW - S(16));
            _scopeTextBox.Bounds = new Rectangle(padX, y, scopeTextW, S(32));
            _scopeChooseButton.Bounds = new Rectangle(padX + scopeTextW + S(8), y, scopeBtnW, S(32));
            _scopeClearButton.Bounds = new Rectangle(_scopeChooseButton.Right + S(8), y, scopeClearW, S(32));
            y += S(32) + S(8);
            int readOnlyH = _readOnlyToggle.GetPreferredHeight(contentW);
            _readOnlyToggle.Bounds = new Rectangle(padX, y, contentW, readOnlyH);
            y = _readOnlyToggle.Bottom + S(6);
            int restrictionTextH = UiTheme.MeasureWrappedTextHeight(
                _restrictionStatusLabel.Text, _restrictionStatusLabel.Font, contentW, S(18), S(3));
            _restrictionStatusLabel.Bounds = new Rectangle(padX, y, contentW, restrictionTextH);
            y = _restrictionStatusLabel.Bottom + S(14);

            // 7. Hàng nút phụ
            int secBtnH = S(38);
            int newCodeW = Math.Max(S(134), TextRenderer.MeasureText(_newCodeButton.Text, _newCodeButton.Font).Width + S(28));
            int stopW = Math.Max(S(104), TextRenderer.MeasureText(_stopButton.Text, _stopButton.Font).Width + S(28));

            _newCodeButton.Bounds = new Rectangle(padX, y, newCodeW, secBtnH);
            _stopButton.Bounds = new Rectangle(_newCodeButton.Right + S(10), y, stopW, secBtnH);

            int historyW = Math.Max(S(86), TextRenderer.MeasureText(_historyLink.Text, _historyLink.Font).Width + S(8));
            int historyLeft = _stopButton.Right + S(10);
            _historyLink.Bounds = new Rectangle(historyLeft, y, historyW, secBtnH);
            y = _newCodeButton.Bottom + S(2);

            // Hàng liên kết: Hướng dẫn cho AI (mở GitHub) + Làm lại hướng dẫn (onboarding)
            int linkRowH = S(28);
            int aiGuideW = Math.Max(S(120), TextRenderer.MeasureText(_aiGuideLink.Text, _aiGuideLink.Font).Width + S(8));
            _aiGuideLink.Bounds = new Rectangle(padX, y, aiGuideW, linkRowH);
            int guideW = Math.Max(S(130), TextRenderer.MeasureText(_guideLink.Text, _guideLink.Font).Width + S(8));
            _guideLink.Bounds = new Rectangle(clientW - padX - guideW, y, guideW, linkRowH);
            y += linkRowH + S(6);

            // 7b. Công tắc keep-awake
            int keepAwakeH = _keepAwakeToggle.GetPreferredHeight(contentW);
            _keepAwakeToggle.Bounds = new Rectangle(padX, y, contentW, keepAwakeH);
            y = _keepAwakeToggle.Bottom + S(12);

            // 8. Chân cửa sổ: by Vinh Studio + Mời Vinh Studio một ly cà phê
            _footerDivider.Bounds = new Rectangle(padX, y, contentW, 1);
            y += S(10);

            bool showDonate = _donateQr is not null && _donateLink.Visible;
            _footerDotLabel.Visible = showDonate;

            int brandW = _brandLabel.PreferredWidth;
            int brandH = Math.Max(S(18), _brandLabel.PreferredHeight);
            if (showDonate)
            {
                int dotGap = S(7);
                int dotW = _footerDotLabel.PreferredWidth;
                int linkW = _donateLink.PreferredWidth;
                int linkH = Math.Max(brandH, _donateLink.PreferredHeight);
                int rowH = Math.Max(brandH, linkH);
                int totalFooterW = brandW + dotGap + dotW + dotGap + linkW;
                int startX = Math.Max(padX, (clientW - totalFooterW) / 2);

                _brandLabel.Location = new Point(startX, y + (rowH - _brandLabel.PreferredHeight) / 2);
                _footerDotLabel.Location = new Point(startX + brandW + dotGap, y + (rowH - _footerDotLabel.PreferredHeight) / 2);
                _donateLink.Location = new Point(startX + brandW + dotGap + dotW + dotGap, y + (rowH - _donateLink.PreferredHeight) / 2);
                y += rowH + S(14);
            }
            else
            {
                _brandLabel.Location = new Point(Math.Max(padX, (clientW - brandW) / 2), y);
                y += brandH + S(14);
            }
        }
        finally
        {
            _root.ResumeLayout(performLayout: true);
        }

        if (ClientSize.Width != clientW || ClientSize.Height != y)
            ClientSize = new Size(clientW, y);
    }

    private void SetCodeText(string value)
    {
        if (_lastRenderedCode == value) return;
        _lastRenderedCode = value;
        _codeTextBox.Text = value;
        ResetCodeScrollToStart();
    }

    private void ResetCodeScrollToStart()
    {
        try
        {
            _codeTextBox.SelectionStart = 0;
            _codeTextBox.SelectionLength = 0;
        }
        catch
        {
            // Bỏ qua nếu handle chưa sẵn sàng
        }
    }
}

/// <summary>Dữ liệu tổng hợp trạng thái để vẽ MainForm, OnboardingForm và Tray nhất quán.</summary>
internal sealed record AgentUiSnapshot(
    UiVisualState VisualState,
    string StatusText,
    string TrayTooltip,
    string SubtitleText,
    SessionState SessionState,
    bool IsPaused,
    string? TailnetIp,
    int Port,
    string? SessionCode,
    TimeSpan CodeRemaining,
    string? NoticeMessage,
    bool KeepAwakeEnabled = true,
    string? UpdateTag = null,
    string? UpdateUrl = null,
    IReadOnlyList<string>? ScopeFolders = null,
    bool ReadOnly = false)
{
    public SessionRestrictions Restrictions => SessionRestrictions.Create(ScopeFolders, ReadOnly);
    public string? RestrictionText => Restrictions.IsUnrestricted ? null : Restrictions.DescribeVi();
}
