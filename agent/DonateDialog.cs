using System.Drawing.Drawing2D;

namespace MusePcLink;

/// <summary>
/// Hộp thoại ủng hộ tối giản, chuyên nghiệp:
///  - Chỉ mở khi người dùng chủ động bấm liên kết ở chân cửa sổ chính (không bao giờ tự bật).
///  - Hiển thị mã QR nhúng trong assembly với tỷ lệ gốc sắc nét, câu cảm ơn ngắn gọn và nút Đóng.
///  - Tự co giãn theo DPI màn hình (100%, 125%, 150%, 200%) không tràn/cắt chữ.
/// </summary>
internal sealed class DonateDialog : Form
{
    private const string BrandText = "by Vinh Studio";
    private const string MessageText = "Quét mã để ủng hộ — hoàn toàn tự nguyện, cảm ơn bạn!";

    private readonly Image _qrImage;
    private readonly SurfaceCardPanel _qrCard;
    private readonly QrCanvasControl _qrCanvas;
    private readonly Label _messageLabel;
    private readonly Label _brandLabel;
    private readonly ModernButton _closeButton;

    public DonateDialog(Image qrImage, Icon? appIcon)
    {
        _qrImage = qrImage ?? throw new ArgumentNullException(nameof(qrImage));

        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "Mời Vinh Studio một ly cà phê";
        if (appIcon is not null)
            Icon = appIcon;
        BackColor = UiTheme.White;
        ForeColor = UiTheme.TextPrimary;
        Font = UiTheme.FontBody(9.5f);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.CenterParent;
        KeyPreview = true;

        _qrCard = new SurfaceCardPanel
        {
            FillColor = UiTheme.Surface,
            StrokeColor = UiTheme.Border,
            CornerRadius = 12,
        };
        _qrCanvas = new QrCanvasControl(_qrImage);
        _qrCard.Controls.Add(_qrCanvas);
        Controls.Add(_qrCard);

        _messageLabel = new Label
        {
            Text = MessageText,
            Font = UiTheme.FontBody(9.5f),
            ForeColor = UiTheme.TextPrimary,
            BackColor = UiTheme.White,
            AutoSize = false,
            TextAlign = ContentAlignment.TopCenter,
        };
        Controls.Add(_messageLabel);

        _brandLabel = new Label
        {
            Text = BrandText,
            Font = UiTheme.FontCaption(8.5f),
            ForeColor = UiTheme.TextMuted,
            BackColor = UiTheme.White,
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleCenter,
        };
        Controls.Add(_brandLabel);

        _closeButton = new ModernButton
        {
            Text = "Đóng",
            ButtonStyle = ModernButtonStyle.Secondary,
            DialogResult = DialogResult.Cancel,
        };
        _closeButton.Click += (_, _) => Close();
        Controls.Add(_closeButton);

        AcceptButton = _closeButton;
        CancelButton = _closeButton;

        LayoutControls();
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        LayoutControls();
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        LayoutControls();
        ActiveControl = _closeButton;
    }

    protected override void OnDpiChanged(DpiChangedEventArgs e)
    {
        base.OnDpiChanged(e);
        LayoutControls();
    }

    private void LayoutControls()
    {
        int dpi = DeviceDpi > 0 ? DeviceDpi : 96;
        int S(int px) => UiTheme.ScalePx(px, dpi);

        int clientW = S(360);
        int padX = S(24);
        int contentW = clientW - padX * 2;
        int y = S(20);

        // Giữ nguyên tỷ lệ gốc của ảnh QR (702 x 881) bên trong khung thẻ sáng.
        int qrDisplayW = S(244);
        double aspect = _qrImage.Width > 0 && _qrImage.Height > 0
            ? (double)_qrImage.Height / _qrImage.Width
            : 1.25;
        int qrDisplayH = Math.Max(S(200), (int)Math.Round(qrDisplayW * aspect));

        int cardPad = S(12);
        int cardW = qrDisplayW + cardPad * 2;
        int cardH = qrDisplayH + cardPad * 2;
        int cardX = (clientW - cardW) / 2;

        _qrCard.Bounds = new Rectangle(cardX, y, cardW, cardH);
        _qrCanvas.Bounds = new Rectangle(cardPad, cardPad, qrDisplayW, qrDisplayH);
        y = _qrCard.Bottom + S(16);

        int msgH = UiTheme.MeasureWrappedTextHeight(_messageLabel.Text, _messageLabel.Font, contentW, S(22), S(6));
        _messageLabel.Bounds = new Rectangle(padX, y, contentW, msgH);
        y = _messageLabel.Bottom + S(4);

        int brandH = Math.Max(S(18), _brandLabel.PreferredHeight);
        _brandLabel.Bounds = new Rectangle(padX, y, contentW, brandH);
        y = _brandLabel.Bottom + S(16);

        int btnW = S(128);
        int btnH = S(38);
        _closeButton.Bounds = new Rectangle((clientW - btnW) / 2, y, btnW, btnH);
        y = _closeButton.Bottom + S(20);

        ClientSize = new Size(clientW, y);
    }

    private sealed class QrCanvasControl : Control
    {
        private readonly Image _image;

        public QrCanvasControl(Image image)
        {
            _image = image;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = UiTheme.Surface;
            TabStop = false;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            var g = e.Graphics;
            g.Clear(BackColor);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;

            float scale = DeviceDpi / 96f;
            int r = Math.Max(6, (int)Math.Round(8 * scale));
            using var clipPath = UiTheme.CreateRoundedRect(new Rectangle(0, 0, Width, Height), r);
            using var oldClip = g.Clip.Clone();
            g.SetClip(clipPath);
            g.DrawImage(_image, new Rectangle(0, 0, Width, Height));
            g.Clip = oldClip;
        }
    }
}
