using System.Diagnostics;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.Text.Json.Nodes;
using MusePcAgent.Core;
using ICommandExecutor = MusePcAgent.Core.ICommandExecutor;

namespace MusePcLink;

/// <summary>Chế độ hiển thị của banner overlay trên cùng màn hình chính.</summary>
internal enum BannerMode
{
    Hidden, // Chưa kết nối / đang chờ Muse / đã dừng / khóa máy
    Active, // Phiên Armed: "Muse đang kiểm soát máy tính"
    Paused, // Phiên Armed nhưng người dùng đang thao tác: "Muse đang tạm dừng — bạn đang thao tác"
}

/// <summary>
/// Bộ bọc (decorator) ICommandExecutor chỉ để biết "đang thực thi lệnh" cho banner overlay.
/// Không đổi logic thực thi/phân quyền: CommandProcessor gọi Execute sau khi đã xác thực + phân quyền + ghi intent,
/// bộ bọc chỉ đếm số lệnh đang chạy (Interlocked) và báo sự kiện khi chuyển rảnh &lt;-&gt; bận.
/// system.status bị bỏ qua vì Muse hỏi trạng thái thường xuyên, chỉ đọc, rất nhanh (tránh nhấp nháy vô nghĩa).
/// Sự kiện phát trên thread pool: phía UI phải tự PostToUi và đọc lại IsBusy (tránh sai thứ tự giữa các thread).
/// </summary>
internal sealed class ActivityTrackingExecutor : ICommandExecutor
{
    private readonly ICommandExecutor _inner;
    private int _running;

    public ActivityTrackingExecutor(ICommandExecutor inner)
    {
        _inner = inner;
    }

    public event Action? BusyChanged;

    public bool IsBusy => Volatile.Read(ref _running) > 0;

    public ExecResult Execute(string method, JsonObject prms, ExecContext ctx, CancellationToken ct)
    {
        if (string.Equals(method, "system.status", StringComparison.Ordinal))
            return _inner.Execute(method, prms, ctx, ct);

        if (Interlocked.Increment(ref _running) == 1)
            RaiseBusyChanged();
        try
        {
            return _inner.Execute(method, prms, ctx, ct);
        }
        finally
        {
            if (Interlocked.Decrement(ref _running) == 0)
                RaiseBusyChanged();
        }
    }

    private void RaiseBusyChanged()
    {
        try { BusyChanged?.Invoke(); } catch { /* UI không được làm hỏng luồng thực thi lệnh */ }
    }
}

/// <summary>
/// Banner nhỏ trên cùng, căn giữa màn hình chính, báo cho người dùng biết Muse đang kiểm soát máy.
///  - Click-through hoàn toàn: WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
///    ShowWithoutActivation, WM_NCHITTEST = HTTRANSPARENT, WM_MOUSEACTIVATE = MA_NOACTIVATE.
///    Không có trên taskbar / Alt+Tab (tool window, bỏ WS_EX_APPWINDOW, không tiêu đề).
///  - SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) để screen.capture / chia sẻ màn hình không dính banner (Windows 10 2004+).
///  - Vẽ per-pixel alpha bằng UpdateLayeredWindow (bo góc mịn + bóng đổ nhẹ), kích thước tính theo DPI hiệu dụng
///    của màn hình chính (Per-Monitor V2), tự căn lại khi đổi độ phân giải / scale / vị trí taskbar.
///  - Mọi phương thức public phải gọi trên UI thread (AgentApplicationContext.RefreshAllUi / PostToUi).
/// </summary>
internal sealed class ControlBannerOverlay : Form
{
    // Kích thước logic (pixel ở 100%), nhân theo DPI màn hình chính khi vẽ.
    private const float LogicalHeight = 40f;
    private const float LogicalTopGap = 8f;
    private const float LogicalShadow = 8f;
    private const float LogicalRadius = 12f;
    private const float LogicalMainFontPx = 13f;
    private const float LogicalSubFontPx = 12f;
    private const float SegoeCapHeightEm = 0.70f;

    private const string ActiveMainText = "Muse đang kiểm soát máy tính";
    private const string PausedMainText = "Muse đang tạm dừng — bạn đang thao tác";
    private const string SubText = "Tắt khẩn cấp: Ctrl+Alt+Shift+Esc";

    // Nhịp "thở" của chấm trạng thái khi đang thực thi lệnh: chậm, biên độ vừa phải, không gây rối mắt.
    private static readonly TimeSpan PulsePeriod = TimeSpan.FromMilliseconds(1600);
    private static readonly TimeSpan BusyLinger = TimeSpan.FromMilliseconds(1200);
    private static readonly TimeSpan TopmostReassertInterval = TimeSpan.FromSeconds(3);

    private readonly System.Windows.Forms.Timer _animTimer;
    private readonly Stopwatch _pulseClock = new();
    private readonly Stopwatch _topmostClock = new();

    private BannerMode _mode = BannerMode.Hidden;
    private string? _restrictionText;
    private bool _busy;
    private DateTime _lingerUntilUtc = DateTime.MinValue;
    private bool _animating;
    private bool _relayoutQueued;

    public ControlBannerOverlay()
    {
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.Manual;
        AutoScaleMode = AutoScaleMode.None;
        ControlBox = false;
        MinimizeBox = false;
        MaximizeBox = false;
        Text = ""; // không tiêu đề -> không xuất hiện trong window.list / Alt+Tab
        BackColor = UiTheme.OverlayActiveBg;
        Bounds = new Rectangle(-32000, -32000, 1, 1);

        _animTimer = new System.Windows.Forms.Timer { Interval = 40 };
        _animTimer.Tick += (_, _) => OnAnimTick();
    }

    /// <summary>true nếu Windows chấp nhận WDA_EXCLUDEFROMCAPTURE (ảnh chụp màn hình không chứa banner).</summary>
    public bool CaptureExclusionActive { get; private set; }

    /// <summary>Đã thử áp dụng display affinity ít nhất một lần (để ghi nhật ký kết quả một lần).</summary>
    public bool CaptureExclusionChecked { get; private set; }

    public BannerMode Mode => _mode;

    protected override bool ShowWithoutActivation => true;

    protected override CreateParams CreateParams
    {
        get
        {
            var cp = base.CreateParams;
            cp.Style |= Win32Native.WS_POPUP_I;
            cp.ExStyle |= Win32Native.WS_EX_LAYERED_I
                        | Win32Native.WS_EX_TRANSPARENT_I
                        | Win32Native.WS_EX_TOOLWINDOW_I
                        | Win32Native.WS_EX_TOPMOST_I
                        | Win32Native.WS_EX_NOACTIVATE_I;
            cp.ExStyle &= ~Win32Native.WS_EX_APPWINDOW_I;
            cp.Caption = "";
            return cp;
        }
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        ApplyCaptureExclusion();
    }

    protected override void WndProc(ref Message m)
    {
        switch (m.Msg)
        {
            case Win32Native.WM_NCHITTEST:
                m.Result = new IntPtr(Win32Native.HTTRANSPARENT);
                return;

            case Win32Native.WM_MOUSEACTIVATE:
                m.Result = new IntPtr(Win32Native.MA_NOACTIVATE);
                return;

            case Win32Native.WM_DPICHANGED:
                // Không để WinForms tự co giãn/di chuyển theo rect gợi ý: tự tính lại theo màn hình chính.
                m.Result = IntPtr.Zero;
                QueueRelayout();
                return;

            case Win32Native.WM_DISPLAYCHANGE:
            case Win32Native.WM_SETTINGCHANGE:
                base.WndProc(ref m);
                QueueRelayout(); // đổi độ phân giải / scale / vị trí taskbar (work area)
                return;
        }
        base.WndProc(ref m);
    }

    // Banner tự vẽ bằng UpdateLayeredWindow: bỏ qua vẽ GDI thông thường.
    protected override void OnPaintBackground(PaintEventArgs e) { }
    protected override void OnPaint(PaintEventArgs e) { }

    /// <summary>Đặt chế độ banner theo trạng thái phiên. Gọi mỗi lần UI làm mới; không đổi thì không vẽ lại.</summary>
    public void Apply(BannerMode mode)
    {
        if (IsDisposed) return;

        if (mode == _mode)
        {
            if (_mode != BannerMode.Hidden)
                ReassertTopmost(force: false);
            return;
        }

        _mode = mode;
        if (mode == BannerMode.Hidden)
        {
            StopAnimation();
            if (Visible) Hide();
            return;
        }

        if (mode == BannerMode.Paused)
            StopAnimation();

        Render();
        if (!Visible)
        {
            Show(); // ShowWithoutActivation -> SW_SHOWNOACTIVATE, không cướp focus
            if (!CaptureExclusionActive)
                ApplyCaptureExclusion();
        }
        ReassertTopmost(force: true);
        UpdateAnimationState();
    }

    /// <summary>
    /// Dòng giới hạn phiên hiện kèm banner (vd "chỉ đọc", "giới hạn thư mục: C:\\Work"):
    /// null/rỗng = phiên toàn quyền như cũ. Đổi nội dung thì vẽ lại ngay.
    /// </summary>
    public void SetRestrictionText(string? text)
    {
        if (IsDisposed) return;
        string? normalized = string.IsNullOrWhiteSpace(text) ? null : text.Trim();
        if (normalized is not null && normalized.Length > 64)
            normalized = normalized.Substring(0, 63) + "…";
        if (normalized == _restrictionText) return;
        _restrictionText = normalized;
        if (_mode != BannerMode.Hidden)
            Render();
    }

    /// <summary>Báo đang/hết thực thi lệnh. Chấm trạng thái "thở" nhẹ khi bận, giữ thêm ~1,2s để lệnh ngắn không gây chớp.</summary>
    public void SetExecuting(bool busy)
    {
        if (IsDisposed) return;
        if (busy && !_busy && !_animating)
            _pulseClock.Restart();
        _busy = busy;
        if (!busy)
            _lingerUntilUtc = DateTime.UtcNow + BusyLinger;
        UpdateAnimationState();
    }

    private void UpdateAnimationState()
    {
        bool want = _mode == BannerMode.Active && (_busy || DateTime.UtcNow < _lingerUntilUtc);
        if (want && !_animating)
        {
            _animating = true;
            if (!_pulseClock.IsRunning) _pulseClock.Restart();
            _animTimer.Start();
        }
    }

    private void OnAnimTick()
    {
        if (IsDisposed || _mode != BannerMode.Active)
        {
            StopAnimation();
            return;
        }

        // Chỉ dừng khi đã hết bận + hết thời gian giữ VÀ chấm đang ở gần độ sáng tối đa -> chuyển về tĩnh không giật.
        if (!_busy && DateTime.UtcNow >= _lingerUntilUtc && CurrentPulseIntensity() > 0.96f)
        {
            StopAnimation();
            Render();
            return;
        }
        Render();
    }

    private void StopAnimation()
    {
        _animTimer.Stop();
        _pulseClock.Reset();
        _animating = false;
    }

    /// <summary>1 = sáng nhất (trạng thái tĩnh), 0 = mờ nhất. Bắt đầu từ 1 để chuyển trạng thái mượt.</summary>
    private float CurrentPulseIntensity()
    {
        if (!_animating) return 1f;
        double t = _pulseClock.Elapsed.TotalMilliseconds / PulsePeriod.TotalMilliseconds;
        return (float)(0.5 + 0.5 * Math.Cos(2 * Math.PI * t));
    }

    private void QueueRelayout()
    {
        if (_relayoutQueued || IsDisposed || !IsHandleCreated) return;
        _relayoutQueued = true;
        try
        {
            BeginInvoke(() =>
            {
                _relayoutQueued = false;
                if (!IsDisposed && _mode != BannerMode.Hidden)
                {
                    Render();
                    ReassertTopmost(force: true);
                }
            });
        }
        catch
        {
            _relayoutQueued = false;
        }
    }

    private void ApplyCaptureExclusion()
    {
        if (!IsHandleCreated) return;
        try
        {
            CaptureExclusionActive = Win32Native.SetWindowDisplayAffinity(Handle, Win32Native.WDA_EXCLUDEFROMCAPTURE);
        }
        catch
        {
            CaptureExclusionActive = false;
        }
        // Không fallback WDA_MONITOR: ô đen trong ảnh chụp còn gây nhầm cho Muse hơn là thấy banner.
        CaptureExclusionChecked = true;
    }

    private void ReassertTopmost(bool force)
    {
        if (!IsHandleCreated || !Visible) return;
        if (!force && _topmostClock.IsRunning && _topmostClock.Elapsed < TopmostReassertInterval) return;
        _topmostClock.Restart();
        try
        {
            Win32Native.SetWindowPos(Handle, Win32Native.HWND_TOPMOST, 0, 0, 0, 0,
                Win32Native.SWP_NOMOVE | Win32Native.SWP_NOSIZE | Win32Native.SWP_NOACTIVATE | Win32Native.SWP_NOOWNERZORDER);
        }
        catch
        {
            // Bỏ qua: banner chỉ là chỉ báo phụ
        }
    }

    // =========================================================================
    // Vẽ banner per-pixel alpha + đặt vị trí trên màn hình chính
    // =========================================================================

    private void Render()
    {
        if (IsDisposed || _mode == BannerMode.Hidden) return;
        _ = Handle; // đảm bảo đã có HWND (chưa hiện) trước khi UpdateLayeredWindow

        uint fallbackDpi = DeviceDpi > 0 ? (uint)DeviceDpi : 96u;
        var (screenBounds, work, dpi) = Win32Native.GetPrimaryMonitorInfo(fallbackDpi);
        float s = dpi / 96f;
        int Px(float logical) => Math.Max(1, (int)Math.Round(logical * s));

        bool paused = _mode == BannerMode.Paused;
        string mainText = paused ? PausedMainText : ActiveMainText;
        if (_restrictionText is not null)
            mainText += " · " + _restrictionText;

        int bannerH = Px(LogicalHeight);
        int shadow = Px(LogicalShadow);
        int radius = Px(LogicalRadius);
        int padL = Px(16);
        int padR = Px(18);
        int dotSize = Math.Max(6, Px(8));
        int gapDot = Px(10);
        int gapDivider = Px(12);
        int dividerW = Math.Max(1, Px(1));

        using var mainFont = new Font("Segoe UI Semibold", LogicalMainFontPx * s, FontStyle.Regular, GraphicsUnit.Pixel);
        using var subFont = new Font("Segoe UI", LogicalSubFontPx * s, FontStyle.Regular, GraphicsUnit.Pixel);
        using var fmt = (StringFormat)StringFormat.GenericTypographic.Clone();
        fmt.FormatFlags |= StringFormatFlags.NoWrap | StringFormatFlags.MeasureTrailingSpaces;

        int mainW, subW;
        using (var probe = new Bitmap(1, 1, PixelFormat.Format32bppArgb))
        using (var pg = Graphics.FromImage(probe))
        {
            pg.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
            mainW = (int)Math.Ceiling(pg.MeasureString(mainText, mainFont, int.MaxValue, fmt).Width);
            subW = (int)Math.Ceiling(pg.MeasureString(SubText, subFont, int.MaxValue, fmt).Width);
        }

        int bannerW = padL + dotSize + gapDot + mainW + gapDivider + dividerW + gapDivider + subW + padR;
        int maxBannerW = Math.Max(Px(200), work.Width - Px(32));
        bool showSub = bannerW <= maxBannerW;
        if (!showSub)
            bannerW = Math.Min(maxBannerW, padL + dotSize + gapDot + mainW + padR);

        int winW = bannerW + shadow * 2;
        int winH = bannerH + shadow * 2;
        int winX = work.Left + (work.Width - winW) / 2;
        int winY = Math.Max(screenBounds.Top, work.Top + Px(LogicalTopGap) - shadow);

        Color bg = paused ? UiTheme.OverlayPausedBg : UiTheme.OverlayActiveBg;
        Color border = paused ? UiTheme.OverlayPausedBorder : Color.FromArgb(70, UiTheme.PrimaryBlueActive);
        Color mainColor = paused ? UiTheme.OverlayPausedText : UiTheme.White;
        Color subColor = paused ? UiTheme.TextMuted : Color.FromArgb(214, 255, 255, 255);
        Color dividerColor = paused ? UiTheme.BorderStrong : Color.FromArgb(90, 255, 255, 255);

        using var bmp = new Bitmap(winW, winH, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp))
        {
            g.Clear(Color.Transparent);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.CompositingQuality = CompositingQuality.HighQuality;
            g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;

            var banner = new Rectangle(shadow, shadow, bannerW, bannerH);

            // Bóng đổ mềm, nhạt (nhiều lớp alpha thấp, lệch xuống nhẹ) để banner tách khỏi nền sáng.
            int shadowOffsetY = Px(2);
            for (int i = shadow; i >= 1; i--)
            {
                float k = 1f - i / (float)(shadow + 1);
                int a = (int)Math.Round(14 * k * k);
                if (a <= 0) continue;
                var r = Rectangle.Inflate(banner, i, i);
                r.Offset(0, shadowOffsetY);
                using var sp = UiTheme.CreateRoundedRect(r, radius + i);
                using var sb = new SolidBrush(Color.FromArgb(a, 15, 23, 42));
                g.FillPath(sb, sp);
            }

            using (var path = UiTheme.CreateRoundedRect(banner, radius))
            using (var fill = new SolidBrush(bg))
            using (var pen = new Pen(border, 1f))
            {
                g.FillPath(fill, path);
                g.DrawPath(pen, path);
            }

            // Canh baseline chung cho hai cỡ chữ: tâm chiều cao chữ hoa nằm giữa banner.
            float baseline = banner.Top + bannerH / 2f + SegoeCapHeightEm * mainFont.Size / 2f;
            float mainTop = baseline - AscentPx(mainFont);
            float subTop = baseline - AscentPx(subFont);

            // Chấm trạng thái
            float dotCx = banner.Left + padL + dotSize / 2f;
            float dotCy = banner.Top + bannerH / 2f;
            if (paused)
            {
                using var db = new SolidBrush(UiTheme.GrayDot);
                g.FillEllipse(db, dotCx - dotSize / 2f, dotCy - dotSize / 2f, dotSize, dotSize);
            }
            else
            {
                float intensity = CurrentPulseIntensity();
                if (_animating)
                {
                    // Vòng sáng mờ lan nhẹ khi chấm dịu xuống -> cảm giác "đang làm việc" nhưng không chớp tắt.
                    float haloSize = dotSize * (1f + 0.9f * (1f - intensity));
                    int haloA = (int)Math.Round(70 * (1f - intensity));
                    if (haloA > 0)
                    {
                        using var hb = new SolidBrush(Color.FromArgb(haloA, 255, 255, 255));
                        g.FillEllipse(hb, dotCx - haloSize / 2f, dotCy - haloSize / 2f, haloSize, haloSize);
                    }
                }
                int dotA = (int)Math.Round(255 * (0.40f + 0.60f * intensity));
                using var db = new SolidBrush(Color.FromArgb(dotA, 255, 255, 255));
                g.FillEllipse(db, dotCx - dotSize / 2f, dotCy - dotSize / 2f, dotSize, dotSize);
            }

            float x = banner.Left + padL + dotSize + gapDot;
            int textMaxW = banner.Right - padR - (int)x;
            using (var mb = new SolidBrush(mainColor))
            {
                var mainRect = new RectangleF(x, mainTop, showSub ? mainW + 1 : textMaxW, mainFont.Height * 1.5f);
                using var mfmt = (StringFormat)fmt.Clone();
                mfmt.Trimming = StringTrimming.EllipsisCharacter;
                g.DrawString(mainText, mainFont, mb, mainRect, mfmt);
            }

            if (showSub)
            {
                x += mainW + gapDivider;
                int divH = Px(14);
                using (var dp = new SolidBrush(dividerColor))
                {
                    g.FillRectangle(dp, x, (int)Math.Round(banner.Top + (bannerH - divH) / 2f), dividerW, divH);
                }
                x += dividerW + gapDivider;
                using var subBrush = new SolidBrush(subColor);
                g.DrawString(SubText, subFont, subBrush, new PointF(x, subTop), fmt);
            }
        }

        PushLayeredBitmap(bmp, winX, winY);
    }

    private static float AscentPx(Font f)
    {
        var fam = f.FontFamily;
        int em = fam.GetEmHeight(f.Style);
        return em <= 0 ? f.Size * 0.8f : f.Size * fam.GetCellAscent(f.Style) / em;
    }

    private void PushLayeredBitmap(Bitmap bmp, int x, int y)
    {
        IntPtr screenDc = Win32Native.GetDC(IntPtr.Zero);
        IntPtr memDc = IntPtr.Zero;
        IntPtr hBitmap = IntPtr.Zero;
        IntPtr oldBitmap = IntPtr.Zero;
        try
        {
            memDc = Win32Native.CreateCompatibleDC(screenDc);
            hBitmap = bmp.GetHbitmap(Color.FromArgb(0)); // DIB 32bpp giữ kênh alpha cho UpdateLayeredWindow
            oldBitmap = Win32Native.SelectObject(memDc, hBitmap);

            var size = new Win32Native.SIZE(bmp.Width, bmp.Height);
            var src = new Win32Native.POINT(0, 0);
            var dst = new Win32Native.POINT(x, y);
            var blend = new Win32Native.BLENDFUNCTION
            {
                BlendOp = Win32Native.AC_SRC_OVER,
                BlendFlags = 0,
                SourceConstantAlpha = 250,
                AlphaFormat = Win32Native.AC_SRC_ALPHA,
            };
            Win32Native.UpdateLayeredWindow(Handle, screenDc, ref dst, ref size, memDc, ref src, 0, ref blend, Win32Native.ULW_ALPHA);
        }
        catch
        {
            // Banner là chỉ báo phụ: lỗi vẽ không được làm ảnh hưởng Agent
        }
        finally
        {
            if (memDc != IntPtr.Zero)
            {
                if (oldBitmap != IntPtr.Zero) Win32Native.SelectObject(memDc, oldBitmap);
                Win32Native.DeleteDC(memDc);
            }
            if (hBitmap != IntPtr.Zero) Win32Native.DeleteObject(hBitmap);
            if (screenDc != IntPtr.Zero) Win32Native.ReleaseDC(IntPtr.Zero, screenDc);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            try { _animTimer.Stop(); _animTimer.Dispose(); } catch { }
        }
        base.Dispose(disposing);
    }
}
