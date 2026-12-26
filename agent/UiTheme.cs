using System.Drawing.Drawing2D;
using System.Drawing.Text;

namespace MusePcLink;

/// <summary>
/// Trạng thái hiển thị trực quan bằng màu sắc + chữ theo DESIGN-NOTE.md (tuyệt đối không dùng emoji).
/// </summary>
internal enum UiVisualState
{
    Disconnected, // Chưa kết nối Tailscale (xám)
    WaitingMuse,  // Đang chờ Muse (xanh dương)
    Controlling,  // Muse đang điều khiển (tím nhạt)
    Paused,       // Tạm dừng / Khóa máy (xám xanh)
    StoppedError, // Đã dừng / Lỗi (đỏ nhạt)
}

internal static class UiTheme
{
    // Bảng màu theo DESIGN-NOTE.md: nền trắng sạch, xanh dương chủ đạo, điểm nhấn tím nhạt theo logo.
    public static readonly Color White = Color.FromArgb(255, 255, 255);
    public static readonly Color Surface = Color.FromArgb(247, 249, 253);
    public static readonly Color Border = Color.FromArgb(226, 232, 240);
    public static readonly Color BorderStrong = Color.FromArgb(203, 213, 225);

    public static readonly Color PrimaryBlue = Color.FromArgb(22, 104, 243);
    public static readonly Color PrimaryBlueHover = Color.FromArgb(14, 86, 212);
    public static readonly Color PrimaryBlueActive = Color.FromArgb(10, 68, 176);
    public static readonly Color PrimaryBlueSoft = Color.FromArgb(235, 243, 255);

    public static readonly Color AccentPurple = Color.FromArgb(91, 79, 233);
    public static readonly Color AccentPurpleSoft = Color.FromArgb(238, 235, 255);
    public static readonly Color AccentPurpleBorder = Color.FromArgb(212, 206, 252);

    public static readonly Color TextPrimary = Color.FromArgb(15, 23, 42);
    public static readonly Color TextSecondary = Color.FromArgb(71, 85, 105);
    public static readonly Color TextMuted = Color.FromArgb(100, 116, 139);

    public static readonly Color GrayDot = Color.FromArgb(148, 163, 184);
    public static readonly Color GrayPillBg = Color.FromArgb(241, 245, 249);
    public static readonly Color GrayPillText = Color.FromArgb(71, 85, 105);

    public static readonly Color RedDot = Color.FromArgb(220, 38, 38);
    public static readonly Color RedPillBg = Color.FromArgb(254, 242, 242);
    public static readonly Color RedPillBorder = Color.FromArgb(254, 202, 202);
    public static readonly Color RedPillText = Color.FromArgb(185, 28, 28);

    // Banner overlay "Muse đang kiểm soát máy tính" (ControlBannerOverlay): xanh dương logo + chữ trắng khi Muse điều khiển,
    // xám xanh nhạt + chữ xám đậm khi tạm dừng vì người dùng đang thao tác.
    public static readonly Color OverlayActiveBg = PrimaryBlue;
    public static readonly Color OverlayPausedBg = Color.FromArgb(232, 238, 246);
    public static readonly Color OverlayPausedBorder = Color.FromArgb(203, 213, 225);
    public static readonly Color OverlayPausedText = Color.FromArgb(51, 65, 85);

    public static Font FontTitle(float pt = 15f) => new("Segoe UI Semibold", pt, FontStyle.Regular, GraphicsUnit.Point);
    public static Font FontSection(float pt = 10f) => new("Segoe UI Semibold", pt, FontStyle.Regular, GraphicsUnit.Point);
    public static Font FontBody(float pt = 9.5f) => new("Segoe UI", pt, FontStyle.Regular, GraphicsUnit.Point);
    public static Font FontCaption(float pt = 8.75f) => new("Segoe UI", pt, FontStyle.Regular, GraphicsUnit.Point);
    public static Font FontCode(float pt = 9.25f) => new("Consolas", pt, FontStyle.Regular, GraphicsUnit.Point);

    public static int ScalePx(int logicalPx, int dpi) =>
        (int)Math.Round(logicalPx * ((dpi > 0 ? dpi : 96) / 96.0));

    /// <summary>
    /// Đo chiều cao thực tế của đoạn văn tiếng Việt tự xuống dòng trong chiều rộng cho trước (tương thích DPI 100%/125%/150%/200%).
    /// </summary>
    public static int MeasureWrappedTextHeight(string? text, Font font, int maxWidth, int minHeight = 0, int extraBufferPx = 4)
    {
        string sample = string.IsNullOrWhiteSpace(text) ? "Ag" : text;
        int availW = Math.Max(36, maxWidth - 4);
        Size sz = TextRenderer.MeasureText(
            sample,
            font,
            new Size(availW, int.MaxValue),
            TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix);
        return Math.Max(minHeight, sz.Height + extraBufferPx);
    }

    /// <summary>
    /// Cấu hình ô TextBox chỉ đọc hiển thị mã phiên: tắt TabStop để mở cửa sổ không bị tự SelectAll + cuộn ngang cắt mất đầu mã,
    /// đồng thời đặt lề trái/phải nội bộ (EM_SETMARGINS) theo DPI để ký tự đầu không bao giờ bị cắt mép trái.
    /// </summary>
    public static void ConfigureReadOnlyCodeTextBox(TextBox textBox, Color backColor, Font font)
    {
        textBox.BorderStyle = BorderStyle.None;
        textBox.ReadOnly = true;
        textBox.WordWrap = false;
        textBox.TabStop = false;
        textBox.BackColor = backColor;
        textBox.ForeColor = TextPrimary;
        textBox.Font = font;

        void ApplyMarginsAndScrollStart()
        {
            if (!textBox.IsHandleCreated) return;
            int dpi = textBox.DeviceDpi > 0 ? textBox.DeviceDpi : 96;
            int margin = ScalePx(4, dpi);
            Win32Native.SetTextBoxHorizontalMargins(textBox.Handle, margin, margin);
            textBox.SelectionStart = 0;
            textBox.SelectionLength = 0;
        }

        textBox.HandleCreated += (_, _) => ApplyMarginsAndScrollStart();
        textBox.DpiChangedAfterParent += (_, _) => ApplyMarginsAndScrollStart();
    }

    /// <summary>
    /// Căn giữa dọc và chừa padding ngang theo DPI cho ô mã phiên bên trong thẻ bo góc SurfaceCardPanel.
    /// </summary>
    public static void LayoutReadOnlyCodeBox(SurfaceCardPanel card, TextBox textBox, int x, int y, int width, int dpi)
    {
        int padX = ScalePx(14, dpi);
        int tbH = Math.Max(ScalePx(18, dpi), textBox.PreferredHeight);
        int cardH = Math.Max(ScalePx(44, dpi), tbH + ScalePx(18, dpi));

        card.Padding = Padding.Empty;
        card.Bounds = new Rectangle(x, y, width, cardH);

        textBox.Dock = DockStyle.None;
        textBox.Bounds = new Rectangle(padX, (cardH - tbH) / 2, Math.Max(40, width - padX * 2), tbH);

        if (textBox.IsHandleCreated)
        {
            int margin = ScalePx(4, dpi);
            Win32Native.SetTextBoxHorizontalMargins(textBox.Handle, margin, margin);
        }
    }

    public static (Color Dot, Color PillBg, Color PillText) GetStateColors(UiVisualState state) => state switch
    {
        UiVisualState.WaitingMuse => (PrimaryBlue, PrimaryBlueSoft, PrimaryBlueHover),
        UiVisualState.Controlling => (AccentPurple, AccentPurpleSoft, AccentPurple),
        UiVisualState.Paused => (TextMuted, GrayPillBg, TextPrimary),
        UiVisualState.StoppedError => (RedDot, RedPillBg, RedPillText),
        _ => (GrayDot, GrayPillBg, GrayPillText),
    };

    public static GraphicsPath CreateRoundedRect(Rectangle bounds, int radius)
    {
        var path = new GraphicsPath();
        if (radius <= 0 || bounds.Width <= 0 || bounds.Height <= 0)
        {
            path.AddRectangle(bounds);
            return path;
        }
        int d = Math.Min(radius * 2, Math.Min(bounds.Width, bounds.Height));
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
}

/// <summary>Đường kẻ ngang mảnh 1px ngăn cách tinh tế vùng chân trang.</summary>
internal sealed class FooterDividerControl : Control
{
    public FooterDividerControl()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        BackColor = UiTheme.Border;
        Height = 1;
        TabStop = false;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(UiTheme.Border);
    }
}

/// <summary>Hiển thị logo trong suốt sắc nét ở đầu cửa sổ chính và onboarding trên nền trắng.</summary>
internal sealed class BrandLogoControl : Control
{
    private readonly Image? _logo;

    public BrandLogoControl(Image? logo)
    {
        _logo = logo;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        BackColor = UiTheme.White;
        Size = new Size(48, 48);
        TabStop = false;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        e.Graphics.Clear(BackColor);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        e.Graphics.InterpolationMode = InterpolationMode.HighQualityBicubic;
        e.Graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;

        var rect = new Rectangle(0, 0, Width - 1, Height - 1);
        if (_logo is not null)
        {
            e.Graphics.DrawImage(_logo, new Rectangle(0, 0, Width, Height));
        }
        else
        {
            using var path = UiTheme.CreateRoundedRect(rect, 10);
            using var brush = new SolidBrush(UiTheme.PrimaryBlue);
            e.Graphics.FillPath(brush, path);
            using var font = UiTheme.FontTitle(14f);
            TextRenderer.DrawText(e.Graphics, "M", font, rect, UiTheme.White,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        }
    }
}

/// <summary>Nhãn trạng thái dạng viên thuốc: chấm tròn màu + chữ tiếng Việt ngắn gọn, không dùng emoji.</summary>
internal sealed class StatusPillControl : Control
{
    private UiVisualState _state = UiVisualState.Disconnected;
    private string _statusText = "Chưa kết nối";
    private int _measuredDpi;

    public StatusPillControl()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        BackColor = UiTheme.White;
        Font = UiTheme.FontSection(9.25f);
        Height = 30;
        Width = 170;
        TabStop = false;
    }

    public void SetStatus(UiVisualState state, string text)
    {
        string safe = text ?? "";
        int curDpi = DeviceDpi > 0 ? DeviceDpi : 96;
        if (_state == state && _statusText == safe && _measuredDpi == curDpi) return;
        _state = state;
        _statusText = safe;
        UpdateAutoWidth();
        Invalidate();
    }

    public void RefreshMetrics()
    {
        UpdateAutoWidth();
        Invalidate();
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        UpdateAutoWidth();
    }

    protected override void OnDpiChangedAfterParent(EventArgs e)
    {
        base.OnDpiChangedAfterParent(e);
        UpdateAutoWidth();
    }

    private void UpdateAutoWidth()
    {
        int dpi = DeviceDpi > 0 ? DeviceDpi : 96;
        _measuredDpi = dpi;
        float scale = dpi / 96f;
        int padH = (int)Math.Round(28 * scale);
        int dotSpace = (int)Math.Round(14 * scale);
        Size textSz = TextRenderer.MeasureText(_statusText, Font);
        Width = Math.Max((int)Math.Round(110 * scale), textSz.Width + padH + dotSpace);
        Height = Math.Max((int)Math.Round(28 * scale), textSz.Height + (int)Math.Round(10 * scale));
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        var g = e.Graphics;
        g.Clear(Parent?.BackColor ?? UiTheme.White);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

        var (dotColor, bgColor, fgColor) = UiTheme.GetStateColors(_state);
        var pillRect = new Rectangle(0, 0, Width - 1, Height - 1);

        using (var path = UiTheme.CreateRoundedRect(pillRect, Height / 2))
        using (var bgBrush = new SolidBrush(bgColor))
        {
            g.FillPath(bgBrush, path);
        }

        float scale = (DeviceDpi > 0 ? DeviceDpi : 96) / 96f;
        int dotSize = Math.Max(7, (int)Math.Round(8 * scale));
        int leftPad = (int)Math.Round(12 * scale);
        int dotY = (Height - dotSize) / 2;

        using (var dotBrush = new SolidBrush(dotColor))
        {
            g.FillEllipse(dotBrush, leftPad, dotY, dotSize, dotSize);
        }

        var textRect = new Rectangle(
            leftPad + dotSize + (int)Math.Round(7 * scale),
            0,
            Width - leftPad - dotSize - (int)Math.Round(14 * scale),
            Height);

        TextRenderer.DrawText(g, _statusText, Font, textRect, fgColor,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
    }
}

internal enum ModernButtonStyle
{
    Primary,
    Secondary,
    DangerSoft,
    DangerPrimary,
}

/// <summary>Nút bấm phẳng bo góc tối giản, phân cấp rõ nút chính (xanh dương) và nút phụ (viền mảnh).</summary>
internal sealed class ModernButton : Button
{
    private ModernButtonStyle _buttonStyle = ModernButtonStyle.Primary;
    private bool _hovered;
    private bool _pressed;

    public ModernButton()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        Font = UiTheme.FontSection(9.75f);
        Cursor = Cursors.Hand;
        Height = 40;
    }

    public ModernButtonStyle ButtonStyle
    {
        get => _buttonStyle;
        set { _buttonStyle = value; Invalidate(); }
    }

    protected override void OnMouseEnter(EventArgs e)
    {
        base.OnMouseEnter(e);
        _hovered = true;
        Invalidate();
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        base.OnMouseLeave(e);
        _hovered = false;
        _pressed = false;
        Invalidate();
    }

    protected override void OnMouseDown(MouseEventArgs mevent)
    {
        base.OnMouseDown(mevent);
        if (mevent.Button == MouseButtons.Left)
        {
            _pressed = true;
            Invalidate();
        }
    }

    protected override void OnMouseUp(MouseEventArgs mevent)
    {
        base.OnMouseUp(mevent);
        _pressed = false;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs pevent)
    {
        var g = pevent.Graphics;
        g.Clear(Parent?.BackColor ?? UiTheme.White);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

        Color bg, fg, border;
        if (!Enabled)
        {
            bg = Color.FromArgb(241, 245, 249);
            fg = Color.FromArgb(148, 163, 184);
            border = UiTheme.Border;
        }
        else
        {
            switch (_buttonStyle)
            {
                case ModernButtonStyle.Primary:
                    bg = _pressed ? UiTheme.PrimaryBlueActive : (_hovered ? UiTheme.PrimaryBlueHover : UiTheme.PrimaryBlue);
                    fg = UiTheme.White;
                    border = bg;
                    break;
                case ModernButtonStyle.DangerPrimary:
                    bg = _pressed ? Color.FromArgb(153, 27, 27) : (_hovered ? Color.FromArgb(185, 28, 28) : UiTheme.RedDot);
                    fg = UiTheme.White;
                    border = bg;
                    break;
                case ModernButtonStyle.DangerSoft:
                    bg = _pressed ? Color.FromArgb(254, 226, 226) : (_hovered ? UiTheme.RedPillBg : UiTheme.White);
                    fg = UiTheme.RedPillText;
                    border = _hovered ? UiTheme.RedPillBorder : UiTheme.Border;
                    break;
                default:
                    bg = _pressed ? Color.FromArgb(236, 241, 248) : (_hovered ? UiTheme.Surface : UiTheme.White);
                    fg = UiTheme.TextPrimary;
                    border = _hovered ? UiTheme.BorderStrong : UiTheme.Border;
                    break;
            }
        }

        float scale = (DeviceDpi > 0 ? DeviceDpi : 96) / 96f;
        int radius = Math.Max(6, (int)Math.Round(8 * scale));
        int hPad = Math.Max(8, (int)Math.Round(10 * scale));
        var rect = new Rectangle(0, 0, Width - 1, Height - 1);

        using (var path = UiTheme.CreateRoundedRect(rect, radius))
        using (var bgBrush = new SolidBrush(bg))
        using (var borderPen = new Pen(border, 1f))
        {
            g.FillPath(bgBrush, path);
            g.DrawPath(borderPen, path);
        }

        if (Focused && ShowFocusCues)
        {
            var focusRect = Rectangle.Inflate(rect, -3, -3);
            using var focusPath = UiTheme.CreateRoundedRect(focusRect, Math.Max(4, radius - 2));
            using var focusPen = new Pen(
                _buttonStyle is ModernButtonStyle.Primary or ModernButtonStyle.DangerPrimary
                    ? Color.FromArgb(140, 255, 255, 255)
                    : Color.FromArgb(120, UiTheme.PrimaryBlue),
                1f);
            g.DrawPath(focusPen, focusPath);
        }

        TextRenderer.DrawText(g, Text, Font, new Rectangle(hPad, 0, Math.Max(16, Width - hPad * 2), Height), fg,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
    }
}

/// <summary>Khung thẻ bo góc nền sáng, viền mảnh cho vùng mã phiên, xem trước hoặc cài đặt.</summary>
internal sealed class SurfaceCardPanel : Panel
{
    public Color FillColor { get; set; } = UiTheme.Surface;
    public Color StrokeColor { get; set; } = UiTheme.Border;
    public int CornerRadius { get; set; } = 10;

    public SurfaceCardPanel()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        BackColor = UiTheme.Surface;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(Parent?.BackColor ?? UiTheme.White);
        g.SmoothingMode = SmoothingMode.AntiAlias;

        float scale = (DeviceDpi > 0 ? DeviceDpi : 96) / 96f;
        int r = Math.Max(6, (int)Math.Round(CornerRadius * scale));
        var rect = new Rectangle(0, 0, Width - 1, Height - 1);

        using var path = UiTheme.CreateRoundedRect(rect, r);
        using var fill = new SolidBrush(FillColor);
        using var pen = new Pen(StrokeColor, 1f);
        g.FillPath(fill, path);
        g.DrawPath(pen, path);
    }
}

/// <summary>Dòng công tắc bật/tắt (toggle switch) hiện đại cho Màn 3 Onboarding, tự giãn chiều cao theo nội dung & DPI.</summary>
internal sealed class ToggleOptionRow : Control
{
    private bool _checked = true;
    private readonly string _title;
    private readonly string _subtitle;

    public event EventHandler? CheckedChanged;

    public ToggleOptionRow(string title, string subtitle, bool initialChecked = true)
    {
        _title = title;
        _subtitle = subtitle;
        _checked = initialChecked;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
        BackColor = UiTheme.White;
        Cursor = Cursors.Hand;
        Height = 66;
        TabStop = true;
    }

    public bool Checked
    {
        get => _checked;
        set
        {
            if (_checked == value) return;
            _checked = value;
            Invalidate();
            CheckedChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    public int GetPreferredHeight(int width)
    {
        int dpi = DeviceDpi > 0 ? DeviceDpi : 96;
        int padX = UiTheme.ScalePx(16, dpi);
        int padY = UiTheme.ScalePx(11, dpi);
        int gap = UiTheme.ScalePx(3, dpi);
        int switchW = UiTheme.ScalePx(42, dpi);
        int textMaxW = Math.Max(80, width - padX * 3 - switchW);

        using var titleFont = new Font("Segoe UI Semibold", 9.75f * dpi / 72f, FontStyle.Regular, GraphicsUnit.Pixel);
        using var subFont = new Font("Segoe UI", 8.75f * dpi / 72f, FontStyle.Regular, GraphicsUnit.Pixel);

        int titleH = TextRenderer.MeasureText(
            _title,
            titleFont,
            new Size(textMaxW, int.MaxValue),
            TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
        int subH = TextRenderer.MeasureText(
            _subtitle,
            subFont,
            new Size(textMaxW, int.MaxValue),
            TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;

        return Math.Max(UiTheme.ScalePx(64, dpi), padY * 2 + titleH + gap + subH + UiTheme.ScalePx(2, dpi));
    }

    protected override void OnClick(EventArgs e)
    {
        base.OnClick(e);
        Focus();
        Checked = !_checked;
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.KeyCode is Keys.Space or Keys.Enter)
        {
            Checked = !_checked;
            e.Handled = true;
        }
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(Parent?.BackColor ?? UiTheme.White);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

        int dpi = DeviceDpi > 0 ? DeviceDpi : 96;
        float scale = dpi / 96f;
        int radius = (int)Math.Round(10 * scale);
        var cardRect = new Rectangle(0, 0, Width - 1, Height - 1);

        using (var path = UiTheme.CreateRoundedRect(cardRect, radius))
        using (var fill = new SolidBrush(UiTheme.Surface))
        using (var pen = new Pen(Focused ? UiTheme.PrimaryBlue : UiTheme.Border, 1f))
        {
            g.FillPath(fill, path);
            g.DrawPath(pen, path);
        }

        int switchW = (int)Math.Round(42 * scale);
        int switchH = (int)Math.Round(24 * scale);
        int padX = (int)Math.Round(16 * scale);
        int switchX = Width - padX - switchW;
        int switchY = (Height - switchH) / 2;
        var switchRect = new Rectangle(switchX, switchY, switchW, switchH);

        Color trackColor = _checked ? UiTheme.PrimaryBlue : UiTheme.GrayDot;
        using (var swPath = UiTheme.CreateRoundedRect(switchRect, switchH / 2))
        using (var trackBrush = new SolidBrush(trackColor))
        {
            g.FillPath(trackBrush, swPath);
        }

        int knobMargin = Math.Max(2, (int)Math.Round(3 * scale));
        int knobSize = switchH - knobMargin * 2;
        int knobX = _checked ? (switchRect.Right - knobMargin - knobSize) : (switchRect.Left + knobMargin);
        using (var knobBrush = new SolidBrush(UiTheme.White))
        {
            g.FillEllipse(knobBrush, knobX, switchY + knobMargin, knobSize, knobSize);
        }

        int textMaxW = Math.Max(60, switchX - padX * 2);
        int gap = UiTheme.ScalePx(3, dpi);
        using var titleFont = new Font("Segoe UI Semibold", 9.75f * dpi / 72f, FontStyle.Regular, GraphicsUnit.Pixel);
        using var subFont = new Font("Segoe UI", 8.75f * dpi / 72f, FontStyle.Regular, GraphicsUnit.Pixel);

        int titleH = TextRenderer.MeasureText(
            _title,
            titleFont,
            new Size(textMaxW, int.MaxValue),
            TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
        int subH = TextRenderer.MeasureText(
            _subtitle,
            subFont,
            new Size(textMaxW, int.MaxValue),
            TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;

        int blockH = titleH + gap + subH;
        int topY = Math.Max(UiTheme.ScalePx(8, dpi), (Height - blockH) / 2);

        var titleRect = new Rectangle(padX, topY, textMaxW, titleH + 2);
        var subRect = new Rectangle(padX, topY + titleH + gap, textMaxW, subH + 2);

        TextRenderer.DrawText(g, _title, titleFont, titleRect, UiTheme.TextPrimary,
            TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
        TextRenderer.DrawText(g, _subtitle, subFont, subRect, UiTheme.TextSecondary,
            TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
    }
}
