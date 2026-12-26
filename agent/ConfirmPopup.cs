using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Popup duyệt CONFIRM trên Windows: cửa sổ nhỏ góc dưới-phải màn hình chính, topmost nhẹ,
/// không cướp focus (ShowWithoutActivation + WS_EX_NOACTIVATE), hiện mô tả lệnh kèm tên máy,
/// nút Duyệt/Từ chối và đếm ngược khớp hạn confirm (10 phút). Duyệt tại popup thì
/// CommandProcessor chạy lệnh luôn trong cùng vòng gọi; từ chối/hết giờ thì hủy.
/// Không hiện được (máy khóa, không desktop, người dùng không có mặt trước máy trong
/// <see cref="PresenceWindow"/>) -> Unavailable để quay về đường confirm_token cũ —
/// nhờ vậy Muse điều khiển từ xa lúc người dùng vắng mặt không bị treo 10 phút mỗi lệnh CONFIRM.
/// Banner điều khiển vẫn hiện song song (popup nằm góc màn hình, banner trên cùng ở giữa).
/// AI không tự duyệt được popup của chính nó: cửa sổ thuộc tiến trình Agent nên
/// input.click/ui.act vào đó bị policy chặn như mọi cửa sổ của Muse PC Link,
/// và popup còn loại khỏi ảnh chụp màn hình (WDA_EXCLUDEFROMCAPTURE).
/// </summary>
internal sealed class WindowsConfirmPrompter : IConfirmPrompter
{
    /// <summary>Có thao tác vật lý trong khoảng này mới coi là người dùng đang trước máy.</summary>
    public static readonly TimeSpan PresenceWindow = TimeSpan.FromMinutes(5);

    private readonly SynchronizationContext _uiSync;
    private readonly Func<DateTimeOffset?> _lastPhysicalInputAt;
    private readonly Func<bool> _isLocked;

    public WindowsConfirmPrompter(
        SynchronizationContext uiSync,
        Func<DateTimeOffset?> lastPhysicalInputAt,
        Func<bool> isLocked)
    {
        _uiSync = uiSync;
        _lastPhysicalInputAt = lastPhysicalInputAt;
        _isLocked = isLocked;
    }

    public ConfirmPromptOutcome Prompt(ConfirmPromptRequest request, CancellationToken ct)
    {
        if (_isLocked() || Win32Native.IsWorkstationLocked())
            return ConfirmPromptOutcome.Unavailable;
        DateTimeOffset? lastInput = _lastPhysicalInputAt();
        if (lastInput is null || DateTimeOffset.UtcNow - lastInput.Value > PresenceWindow)
            return ConfirmPromptOutcome.Unavailable;
        if (Screen.PrimaryScreen is null)
            return ConfirmPromptOutcome.Unavailable;

        var completion = new TaskCompletionSource<ConfirmPromptOutcome>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        ConfirmPopupForm? form = null;
        _uiSync.Post(_ =>
        {
            if (completion.Task.IsCompleted) return; // đã hết giờ/hủy trước khi UI kịp hiện
            try
            {
                form = new ConfirmPopupForm(request, outcome => completion.TrySetResult(outcome));
                form.Show();
            }
            catch
            {
                completion.TrySetResult(ConfirmPromptOutcome.Unavailable);
            }
        }, null);

        using var registration = ct.Register(() =>
        {
            // Phiên kết thúc/khóa máy/dừng khẩn cấp: đóng popup, coi như từ chối.
            _uiSync.Post(_ =>
            {
                try { form?.CloseWith(ConfirmPromptOutcome.Denied); } catch { }
            }, null);
            completion.TrySetResult(ConfirmPromptOutcome.Denied);
        });

        TimeSpan wait = request.ExpiresAt - DateTimeOffset.UtcNow;
        if (wait < TimeSpan.Zero) wait = TimeSpan.Zero;
        // Chờ tối đa hạn confirm; form tự đóng khi đếm ngược về 0 (TimedOut).
        // Cộng thêm đệm 5 giây cho UI đóng/gửi kết quả, quá đó coi như hết giờ.
        if (!completion.Task.Wait(wait + TimeSpan.FromSeconds(5)))
        {
            _uiSync.Post(_ =>
            {
                try { form?.CloseWith(ConfirmPromptOutcome.TimedOut); } catch { }
            }, null);
            return ConfirmPromptOutcome.TimedOut;
        }
        return completion.Task.Result;
    }
}

/// <summary>Cửa sổ popup duyệt: chỉ tạo/hiển thị trên UI thread.</summary>
internal sealed class ConfirmPopupForm : Form
{
    private readonly ConfirmPromptRequest _request;
    private readonly Action<ConfirmPromptOutcome> _onOutcome;
    private readonly Label _countdownLabel;
    private readonly System.Windows.Forms.Timer _timer;
    private bool _outcomeSent;

    public ConfirmPopupForm(ConfirmPromptRequest request, Action<ConfirmPromptOutcome> onOutcome)
    {
        _request = request;
        _onOutcome = onOutcome;

        AutoScaleMode = AutoScaleMode.None; // tự scale theo DeviceDpi ở dưới, tránh co giãn hai lần
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.Manual;
        ShowInTaskbar = false;
        TopMost = true;
        Text = "";
        BackColor = UiTheme.White;
        Font = UiTheme.FontBody(9.5f);

        int dpi = DeviceDpi > 0 ? DeviceDpi : 96;
        int S(int px) => UiTheme.ScalePx(px, dpi);
        int width = S(392);
        int pad = S(16);
        int contentW = width - pad * 2;
        int y = pad;

        var title = new Label
        {
            Text = "Muse cần bạn duyệt",
            Font = UiTheme.FontSection(11f),
            ForeColor = UiTheme.TextPrimary,
            AutoSize = false,
            Bounds = new Rectangle(pad, y, contentW, S(24)),
        };
        Controls.Add(title);
        y = title.Bottom + S(2);

        var machine = new Label
        {
            Text = "Máy: " + request.Machine,
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.TextMuted,
            AutoSize = false,
            Bounds = new Rectangle(pad, y, contentW, S(18)),
        };
        Controls.Add(machine);
        y = machine.Bottom + S(8);

        string description = request.Description;
        if (description.Length > 600)
            description = description.Substring(0, 600) + "…";
        var desc = new Label
        {
            Text = description,
            Font = UiTheme.FontBody(9.5f),
            ForeColor = UiTheme.TextPrimary,
            AutoSize = false,
        };
        int descH = UiTheme.MeasureWrappedTextHeight(description, desc.Font, contentW, S(40), S(6));
        desc.Bounds = new Rectangle(pad, y, contentW, descH);
        Controls.Add(desc);
        y = desc.Bottom + S(10);

        _countdownLabel = new Label
        {
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.TextSecondary,
            AutoSize = false,
            Bounds = new Rectangle(pad, y, contentW, S(18)),
        };
        Controls.Add(_countdownLabel);
        y = _countdownLabel.Bottom + S(10);

        int buttonH = S(38);
        int buttonW = (contentW - S(10)) / 2;
        var denyButton = new ModernButton
        {
            Text = "Từ chối",
            ButtonStyle = ModernButtonStyle.DangerSoft,
            Bounds = new Rectangle(pad, y, buttonW, buttonH),
        };
        denyButton.Click += (_, _) => CloseWith(ConfirmPromptOutcome.Denied);
        Controls.Add(denyButton);

        var approveButton = new ModernButton
        {
            Text = "Duyệt",
            ButtonStyle = ModernButtonStyle.Primary,
            Bounds = new Rectangle(pad + buttonW + S(10), y, contentW - buttonW - S(10), buttonH),
        };
        approveButton.Click += (_, _) => CloseWith(ConfirmPromptOutcome.Approved);
        Controls.Add(approveButton);
        y += buttonH + pad;

        ClientSize = new Size(width, y);

        // Góc dưới-phải vùng làm việc màn hình chính (trên taskbar), chừa lề nhỏ.
        var area = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, width, y);
        Location = new Point(
            Math.Max(area.Left, area.Right - width - S(16)),
            Math.Max(area.Top, area.Bottom - y - S(16)));

        _timer = new System.Windows.Forms.Timer { Interval = 250 };
        _timer.Tick += (_, _) => UpdateCountdown();
        UpdateCountdown();
        _timer.Start();
    }

    protected override bool ShowWithoutActivation => true;

    protected override CreateParams CreateParams
    {
        get
        {
            var cp = base.CreateParams;
            // Không cướp focus, không hiện trên taskbar/Alt+Tab; vẫn bấm chuột được.
            cp.ExStyle |= Win32Native.WS_EX_NOACTIVATE_I | Win32Native.WS_EX_TOOLWINDOW_I;
            cp.ExStyle &= ~Win32Native.WS_EX_APPWINDOW_I;
            return cp;
        }
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        try { Win32Native.SetWindowDisplayAffinity(Handle, Win32Native.WDA_EXCLUDEFROMCAPTURE); }
        catch { /* Windows cũ không hỗ trợ: popup vẫn dùng được */ }
        // Viền mảnh quanh popup không khung.
        try
        {
            using var g = CreateGraphics();
            using var pen = new Pen(UiTheme.BorderStrong);
            g.DrawRectangle(pen, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
        }
        catch { }
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        using var pen = new Pen(UiTheme.BorderStrong);
        e.Graphics.DrawRectangle(pen, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
    }

    private void UpdateCountdown()
    {
        TimeSpan remaining = _request.ExpiresAt - DateTimeOffset.UtcNow;
        if (remaining <= TimeSpan.Zero)
        {
            CloseWith(ConfirmPromptOutcome.TimedOut);
            return;
        }
        _countdownLabel.Text =
            $"Tự hủy sau {remaining.Minutes:00}:{remaining.Seconds:00} nếu không duyệt. " +
            "Duyệt tại đây thì lệnh chạy ngay.";
    }

    public void CloseWith(ConfirmPromptOutcome outcome)
    {
        if (_outcomeSent)
        {
            if (!IsDisposed && Visible) Close();
            return;
        }
        _outcomeSent = true;
        _timer.Stop();
        _onOutcome(outcome);
        if (!IsDisposed)
            Close();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        // Đóng bằng cách khác (Alt+F4 khi được focus...) coi như từ chối.
        if (!_outcomeSent)
        {
            _outcomeSent = true;
            _timer.Stop();
            _onOutcome(ConfirmPromptOutcome.Denied);
        }
        _timer.Dispose();
        base.OnFormClosing(e);
    }
}
