using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Cửa sổ Lịch sử phiên: xem nhật ký phiên gần đây đọc từ audit log hiện có.
/// Chỉ hiện thời gian, tên lệnh và trạng thái kết quả — không hiện params hay nội dung nhạy cảm.
/// Giao diện tối giản theo tông app: nền trắng, chữ Segoe UI, bảng kẻ nhẹ.
/// </summary>
internal sealed class SessionHistoryForm : Form
{
    private readonly ListView _list;
    private readonly Label _noteLabel;
    private readonly ModernButton _refreshButton;
    private readonly ModernButton _closeButton;

    public SessionHistoryForm(Icon appIcon)
    {
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "Lịch sử phiên — " + AppPaths.AppDisplayName;
        Icon = appIcon;
        BackColor = UiTheme.White;
        ForeColor = UiTheme.TextPrimary;
        Font = UiTheme.FontBody(9.5f);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(560, 460);

        var title = new Label
        {
            Text = "Lịch sử phiên gần đây",
            Font = UiTheme.FontTitle(13f),
            ForeColor = UiTheme.TextPrimary,
            AutoSize = true,
            Location = new Point(24, 18),
        };
        Controls.Add(title);

        _noteLabel = new Label
        {
            Text = "Chỉ hiện thời gian, tên lệnh và kết quả. Nội dung lệnh và dữ liệu nhạy cảm không hiển thị tại đây.",
            Font = UiTheme.FontCaption(8.75f),
            ForeColor = UiTheme.TextSecondary,
            AutoSize = false,
            Location = new Point(24, 48),
            Size = new Size(512, 32),
        };
        Controls.Add(_noteLabel);

        _list = new ListView
        {
            View = View.Details,
            FullRowSelect = true,
            GridLines = false,
            HeaderStyle = ColumnHeaderStyle.Nonclickable,
            Font = UiTheme.FontBody(9.25f),
            ForeColor = UiTheme.TextPrimary,
            BackColor = UiTheme.White,
            BorderStyle = BorderStyle.FixedSingle,
            Location = new Point(24, 86),
            Size = new Size(512, 308),
        };
        _list.Columns.Add("Thời gian", 150);
        _list.Columns.Add("Lệnh", 190);
        _list.Columns.Add("Kết quả", 168);
        Controls.Add(_list);

        _refreshButton = new ModernButton
        {
            Text = "Làm mới",
            ButtonStyle = ModernButtonStyle.Secondary,
            Location = new Point(24, 406),
            Size = new Size(120, 38),
        };
        _refreshButton.Click += (_, _) => Reload();
        Controls.Add(_refreshButton);

        _closeButton = new ModernButton
        {
            Text = "Đóng",
            ButtonStyle = ModernButtonStyle.Primary,
            Location = new Point(416, 406),
            Size = new Size(120, 38),
        };
        _closeButton.Click += (_, _) => Close();
        Controls.Add(_closeButton);

        Reload();
    }

    public void Reload()
    {
        var entries = JournalHistory.ReadRecent(AppPaths.LogsDirectory, maxEntries: 200);
        _list.BeginUpdate();
        try
        {
            _list.Items.Clear();
            foreach (var entry in entries)
            {
                string time = entry.TimeUtc.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss");
                var item = new ListViewItem(new[] { time, entry.Method, StatusText(entry) });
                if (entry.Status is "error" or "denied" or "auth_fail")
                    item.ForeColor = UiTheme.RedPillText;
                else if (entry.Status is "need_confirm" or "running")
                    item.ForeColor = UiTheme.TextSecondary;
                _list.Items.Add(item);
            }
            if (entries.Count == 0)
            {
                var empty = new ListViewItem(new[] { "", "Chưa có phiên nào được ghi lại.", "" });
                empty.ForeColor = UiTheme.TextMuted;
                _list.Items.Add(empty);
            }
        }
        finally
        {
            _list.EndUpdate();
        }
    }

    private static string StatusText(JournalEntry entry) => entry.Status switch
    {
        "done" => entry.Method switch
        {
            "session_open" => "Đã mở phiên",
            "session_end" => "Đã kết thúc phiên",
            "emergency_stop" => "Đã dừng khẩn cấp",
            _ => "Hoàn thành",
        },
        "error" => string.IsNullOrEmpty(entry.ErrorCode) ? "Lỗi" : "Lỗi (" + entry.ErrorCode + ")",
        "denied" => "Bị từ chối (policy)",
        "need_confirm" => "Chờ xác nhận",
        "running" => "Đang chạy / chưa có kết quả",
        "auth_fail" => "Sai xác thực",
        _ => entry.Status,
    };
}
