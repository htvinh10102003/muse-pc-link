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
    private string? _updateUrl;

    private readonly Label _codeHeaderLabel;
    private readonly Label _expiryLabel;
    private readonly SurfaceCardPanel _codeCard;
    private readonly TextBox _codeTextBox;

    private readonly ModernButton _primaryButton;

    private readonly Label _previewTitleLabel;
    private readonly SurfaceCardPanel _previewCard;
    private readonly Label _previewContentLabel;

    private readonly ModernButton _newCodeButton;
    private readonly ModernButton _stopButton;
    private readonly LinkLabel _historyLink;
    private readonly LinkLabel _guideLink;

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
        Action onOpenHistory)
    {
        _donateQr = donateQr;
        _getSnapshot = getSnapshot;
        _onNewCode = onNewCode;
        _onEmergencyStop = onEmergencyStop;
        _onOpenOnboarding = onOpenOnboarding;
        _onOpenHistory = onOpenHistory;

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
            Text = "Mở trang tải",
            ButtonStyle = ModernButtonStyle.Secondary,
        };
        _updateButton.Click += OnUpdateButtonClick;
        _updateBanner.Controls.Add(_updateButton);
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

    private void OnUpdateButtonClick(object? sender, EventArgs e)
    {
        // Chỉ mở trang tải chính thức trên trình duyệt; app không tự tải hay chạy file cài đặt.
        string url = _updateUrl ?? UpdateCheck.ReleasesPageUrl;
        if (!url.StartsWith("https://github.com/htvinh10102003/muse-pc-link/releases", StringComparison.OrdinalIgnoreCase))
            url = UpdateCheck.ReleasesPageUrl;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = url,
                UseShellExecute = true,
            });
        }
        catch
        {
            // Trình duyệt không mở được: bỏ qua, người dùng vẫn tự vào trang releases được.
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
            Clipboard.SetText(SessionCode.BuildShareText(snap.SessionCode));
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

        bool hasUpdate = !string.IsNullOrWhiteSpace(snap.UpdateTag);
        _updateBanner.Visible = hasUpdate;
        if (hasUpdate)
        {
            _updateUrl = snap.UpdateUrl;
            _updateLabel.Text =
                $"Đã có Muse PC Link {snap.UpdateTag} (bản hiện tại {AppPaths.AgentVersion}). " +
                "Bấm nút bên phải để mở trang tải chính thức.";
        }

        _statusPill.SetStatus(snap.VisualState, snap.StatusText);
        _subtitleLabel.Text = snap.SubtitleText;

        if (snap.SessionState == SessionState.Armed)
        {
            _expiryLabel.Text = snap.TailnetIp is not null ? $"Tailscale: {snap.TailnetIp}" : "";
            SetCodeText("Phiên đang hoạt động (mã một lần đã sử dụng và đã hủy)");
            _primaryButton.ButtonStyle = ModernButtonStyle.DangerPrimary;
            _primaryButton.Text = "Dừng điều khiển ngay";
            _primaryButton.Enabled = true;

            _previewTitleLabel.Text = "Trạng thái phiên hiện tại:";
            _previewContentLabel.Text =
                "Muse đã xác thực khóa phiên và đang được phép thao tác trên máy tính này. " +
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
            _previewContentLabel.Text = SessionCode.BuildPreviewText(snap.SessionCode);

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
                int upBannerH = Math.Max(upTextH, upBtnH) + upPadY * 2;
                _updateBanner.Bounds = new Rectangle(padX, y, contentW, upBannerH);
                _updateLabel.Bounds = new Rectangle(upPadX, upPadY, upInnerW, upBannerH - upPadY * 2);
                _updateButton.Bounds = new Rectangle(contentW - upPadX - upBtnW, (upBannerH - upBtnH) / 2, upBtnW, upBtnH);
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

            // 7. Hàng nút phụ
            int secBtnH = S(38);
            int newCodeW = Math.Max(S(134), TextRenderer.MeasureText(_newCodeButton.Text, _newCodeButton.Font).Width + S(28));
            int stopW = Math.Max(S(104), TextRenderer.MeasureText(_stopButton.Text, _stopButton.Font).Width + S(28));

            _newCodeButton.Bounds = new Rectangle(padX, y, newCodeW, secBtnH);
            _stopButton.Bounds = new Rectangle(_newCodeButton.Right + S(10), y, stopW, secBtnH);

            int historyW = Math.Max(S(86), TextRenderer.MeasureText(_historyLink.Text, _historyLink.Font).Width + S(8));
            int historyLeft = _stopButton.Right + S(10);
            _historyLink.Bounds = new Rectangle(historyLeft, y, historyW, secBtnH);

            int guideLeft = _historyLink.Right + S(6);
            int guideW = Math.Max(S(100), clientW - padX - guideLeft);
            _guideLink.Bounds = new Rectangle(guideLeft, y, guideW, secBtnH);
            y = _newCodeButton.Bottom + S(16);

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
    string? UpdateTag = null,
    string? UpdateUrl = null);
