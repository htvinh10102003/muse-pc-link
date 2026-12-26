using System.Net.Http;
using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Tự kiểm tra bản mới qua GitHub Releases API, tối đa 1 lần/ngày:
///  - Mốc kiểm tra + tag mới nhất đã biết lưu trong update-check.json ở thư mục dữ liệu app.
///  - Chỉ thông báo trong cửa sổ chính kèm nút mở trang tải; không tự tải hay chạy file nào.
///  - Lỗi mạng/HTTP/JSON đều im lặng (giữ nguyên trạng thái cũ, thử lại sau 24 giờ).
///  - Mốc kiểm tra được ghi ngay khi bắt đầu gọi mạng để cả lần gọi thất bại cũng tính vào giới hạn 1 lần/ngày.
/// </summary>
internal sealed class UpdateChecker
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(10) };

    private readonly string _statePath;
    private readonly object _lock = new();
    private UpdateCheck.State _state;
    private bool _checking;

    public UpdateChecker(string statePath)
    {
        _statePath = statePath;
        _state = LoadState(statePath);
    }

    /// <summary>Bản mới đang chờ thông báo (nếu tag đã biết mới hơn bản hiện tại), kể cả khi chưa kiểm tra lại hôm nay.</summary>
    public UpdateInfo? PendingUpdate
    {
        get { lock (_lock) return _state.PendingUpdate(AppPaths.AgentVersion); }
    }

    /// <summary>
    /// Kiểm tra nếu đã đủ 24 giờ kể từ lần trước. Chạy nền, không chặn UI;
    /// gọi onUpdateFound (trên thread nền) khi phát hiện bản mới để UI tự làm mới.
    /// </summary>
    public void MaybeCheckInBackground(Action onUpdateFound)
    {
        lock (_lock)
        {
            if (_checking) return;
            if (!UpdateCheck.ShouldCheck(_state.LastCheckedUtc, DateTimeOffset.UtcNow)) return;
            _checking = true;
            // Ghi mốc ngay từ đầu: lần gọi này dù thành công hay lỗi mạng cũng là lần kiểm tra của hôm nay.
            _state = _state with { LastCheckedUtc = DateTimeOffset.UtcNow };
            SaveStateLocked();
        }

        _ = Task.Run(async () =>
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, UpdateCheck.LatestReleaseApiUrl);
                request.Headers.UserAgent.ParseAdd($"MusePCLink/{AppPaths.AgentVersion}");
                request.Headers.Accept.ParseAdd("application/vnd.github+json");
                using var response = await Http.SendAsync(request).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode) return;
                string json = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                var info = UpdateCheck.TryParseRelease(json);
                if (info is null) return;

                bool isNewer;
                lock (_lock)
                {
                    _state = _state with { LatestTag = info.Tag, HtmlUrl = info.HtmlUrl };
                    SaveStateLocked();
                    isNewer = UpdateCheck.IsNewer(info.Tag, AppPaths.AgentVersion);
                }
                if (isNewer)
                    onUpdateFound();
            }
            catch
            {
                // Lỗi mạng: im lặng hoàn toàn, không thông báo, không ghi nhật ký làm phiền.
            }
            finally
            {
                lock (_lock) _checking = false;
            }
        });
    }

    private static UpdateCheck.State LoadState(string path)
    {
        try
        {
            return File.Exists(path)
                ? UpdateCheck.State.FromJson(File.ReadAllText(path))
                : new UpdateCheck.State(null, null, null);
        }
        catch
        {
            return new UpdateCheck.State(null, null, null);
        }
    }

    private void SaveStateLocked()
    {
        try
        {
            string? dir = Path.GetDirectoryName(_statePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string tmp = _statePath + ".tmp";
            File.WriteAllText(tmp, _state.ToJson());
            File.Move(tmp, _statePath, overwrite: true);
        }
        catch
        {
            // Không ghi được mốc kiểm tra thì lần sau kiểm tra lại; không làm hỏng app.
        }
    }
}
