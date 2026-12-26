using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Máy chủ TCP của Agent:
///  - CHỈ bind vào địa chỉ IPv4 thuộc dải Tailscale 100.64.0.0/10 (cổng 47631 mặc định).
///  - TUYỆT ĐỐI không bao giờ nghe trên 0.0.0.0 hay giao diện LAN/Wi-Fi công cộng.
///  - Tự dò lại interface mỗi 5 giây khi chưa có Tailscale hoặc khi IP tailnet thay đổi.
///  - Mỗi kết nối TCP: nhận 1 dòng JSON (<= 8MB) + '\n', xử lý qua CommandProcessor, trả 1 dòng JSON + '\n' rồi đóng.
/// </summary>
internal sealed class TailnetTcpServer : IDisposable
{
    private static readonly TimeSpan RescanInterval = TimeSpan.FromSeconds(5);

    private readonly int _port;
    private readonly CommandProcessor _processor;
    private readonly AuditLogger _audit;
    private readonly object _stateLock = new();
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly SemaphoreSlim _rescanSignal = new(0, 1);

    private TcpListener? _listener;
    private CancellationTokenSource? _listenerCts;
    private IPAddress? _boundIp;
    private Task? _supervisorTask;
    private bool _disposed;

    public event Action? StateChanged;

    public TailnetTcpServer(int port, CommandProcessor processor, AuditLogger audit)
    {
        _port = port;
        _processor = processor;
        _audit = audit;
    }

    public IPAddress? BoundIp
    {
        get { lock (_stateLock) return _boundIp; }
    }

    public string? BoundIpString => BoundIp?.ToString();

    public bool IsListening
    {
        get { lock (_stateLock) return _listener is not null && _boundIp is not null; }
    }

    public void Start()
    {
        if (_supervisorTask is not null) return;
        _supervisorTask = Task.Run(() => SupervisorLoopAsync(_shutdownCts.Token));
    }

    /// <summary>Kích hoạt dò lại interface ngay lập tức (dùng khi onboarding vừa đăng nhập Tailscale hoặc máy thức dậy).</summary>
    public void TriggerRescan()
    {
        try
        {
            if (_rescanSignal.CurrentCount == 0)
                _rescanSignal.Release();
        }
        catch
        {
            // Đã dispose
        }
    }

    /// <summary>
    /// Tìm địa chỉ IPv4 thuộc 100.64.0.0/10 trên các card mạng đang Up.
    /// Ưu tiên adapter Tailscale chính thức nếu máy có nhiều interface ảo.
    /// </summary>
    public static IPAddress? FindTailnetIpv4()
    {
        try
        {
            var interfaces = NetworkInterface.GetAllNetworkInterfaces();
            IPAddress? fallbackCandidate = null;

            foreach (var nic in interfaces)
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                    continue;

                bool isTailscaleAdapter =
                    nic.Name.Contains("Tailscale", StringComparison.OrdinalIgnoreCase) ||
                    nic.Description.Contains("Tailscale", StringComparison.OrdinalIgnoreCase);

                IPInterfaceProperties props;
                try { props = nic.GetIPProperties(); }
                catch { continue; }

                foreach (var uni in props.UnicastAddresses)
                {
                    var addr = uni.Address;
                    if (!TailnetUtil.IsTailnet(addr))
                        continue;

                    if (isTailscaleAdapter)
                        return addr;

                    fallbackCandidate ??= addr;
                }
            }

            return fallbackCandidate;
        }
        catch
        {
            return null;
        }
    }

    private async Task SupervisorLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                EnsureListenerMatchesNetwork(ct);
            }
            catch
            {
                // Không để vòng giám sát dừng nếu 1 lần bind bị lỗi tạm thời
            }

            try
            {
                await _rescanSignal.WaitAsync(RescanInterval, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        StopCurrentListener();
    }

    private void EnsureListenerMatchesNetwork(CancellationToken ct)
    {
        IPAddress? detected = FindTailnetIpv4();
        IPAddress? current;
        bool hasListener;
        lock (_stateLock)
        {
            current = _boundIp;
            hasListener = _listener is not null;
        }

        if (detected is null)
        {
            if (hasListener || current is not null)
            {
                StopCurrentListener();
                TryWriteAudit("tcp_unlisten", new JsonObject { ["reason"] = "tailnet_ip_lost" });
                StateChanged?.Invoke();
            }
            return;
        }

        if (hasListener && current is not null && current.Equals(detected))
            return;

        StopCurrentListener();

        // Chốt chặn cứng: từ chối tuyệt đối mọi địa chỉ không thuộc 100.64.0.0/10 (cấm 0.0.0.0 / LAN).
        if (!TailnetUtil.IsTailnet(detected) || detected.Equals(IPAddress.Any) || detected.Equals(IPAddress.IPv6Any))
            throw new InvalidOperationException("Từ chối bind địa chỉ ngoài dải Tailscale 100.64.0.0/10: " + detected);

        var listener = new TcpListener(detected, _port);
        listener.Server.ExclusiveAddressUse = true;
        listener.Start(backlog: 16);

        var acceptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        lock (_stateLock)
        {
            _listener = listener;
            _listenerCts = acceptCts;
            _boundIp = detected;
        }

        TryWriteAudit("tcp_listen", new JsonObject
        {
            ["ip"] = detected.ToString(),
            ["port"] = _port,
        });

        _ = Task.Run(() => AcceptLoopAsync(listener, detected, acceptCts.Token));
        StateChanged?.Invoke();
    }

    private void StopCurrentListener()
    {
        TcpListener? oldListener;
        CancellationTokenSource? oldCts;
        lock (_stateLock)
        {
            oldListener = _listener;
            oldCts = _listenerCts;
            _listener = null;
            _listenerCts = null;
            _boundIp = null;
        }

        try { oldCts?.Cancel(); } catch { }
        try { oldListener?.Stop(); } catch { }
        try { oldCts?.Dispose(); } catch { }
    }

    private async Task AcceptLoopAsync(TcpListener listener, IPAddress boundIp, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandleClientAsync(client, ct));
            }
        }
        catch (OperationCanceledException)
        {
            // Bình thường khi tắt hoặc đổi IP
        }
        catch (Exception)
        {
            // Adapter Tailscale rớt hoặc reset -> dọn listener hiện tại và báo supervisor quét lại
            bool wasCurrent = false;
            lock (_stateLock)
            {
                if (ReferenceEquals(_listener, listener))
                {
                    _listener = null;
                    _boundIp = null;
                    wasCurrent = true;
                }
            }
            try { listener.Stop(); } catch { }
            if (wasCurrent)
            {
                StateChanged?.Invoke();
                TriggerRescan();
            }
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                client.ReceiveTimeout = 20_000;
                client.SendTimeout = 30_000;

                if (client.Client.RemoteEndPoint is not IPEndPoint remoteEp || !TailnetUtil.IsTailnet(remoteEp.Address))
                {
                    // Chặn thêm ở chiều nguồn kết nối: chỉ chấp nhận peer từ dải Tailscale 100.64.0.0/10
                    return;
                }

                string sourceIp = remoteEp.Address.ToString();
                using NetworkStream stream = client.GetStream();

                var (line, tooLarge) = await ReadSingleLineCappedAsync(stream, CommandProcessor.MaxLineBytes, ct).ConfigureAwait(false);
                string responseJson;
                if (tooLarge)
                {
                    responseJson = _processor.BuildResponse(
                        id: null,
                        status: "error",
                        outcome: "not_executed",
                        result: null,
                        errCode: "bad_request",
                        errMsg: "Dòng lệnh vượt quá 8MB");
                }
                else if (string.IsNullOrWhiteSpace(line))
                {
                    return;
                }
                else
                {
                    responseJson = _processor.Process(line, sourceIp);
                }

                byte[] outBytes = Encoding.UTF8.GetBytes(responseJson + "\n");
                await stream.WriteAsync(outBytes, 0, outBytes.Length, ct).ConfigureAwait(false);
                await stream.FlushAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                // Kết nối đứt đột ngột từ phía client
            }
        }
    }

    private static async Task<(string? Line, bool TooLarge)> ReadSingleLineCappedAsync(
        NetworkStream stream,
        int maxBytes,
        CancellationToken ct)
    {
        using var ms = new MemoryStream(4096);
        byte[] buf = new byte[16384];
        using var readTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readTimeoutCts.CancelAfter(TimeSpan.FromSeconds(20));

        while (true)
        {
            int read = await stream.ReadAsync(buf, 0, buf.Length, readTimeoutCts.Token).ConfigureAwait(false);
            if (read <= 0)
            {
                if (ms.Length == 0) return (null, false);
                break;
            }

            int nlIndex = Array.IndexOf(buf, (byte)'\n', 0, read);
            if (nlIndex >= 0)
            {
                if (ms.Length + nlIndex > maxBytes)
                    return (null, true);
                ms.Write(buf, 0, nlIndex);
                break;
            }

            if (ms.Length + read > maxBytes)
                return (null, true);

            ms.Write(buf, 0, read);
        }

        byte[] raw = ms.ToArray();
        int len = raw.Length;
        if (len > 0 && raw[len - 1] == (byte)'\r')
            len--;
        return (Encoding.UTF8.GetString(raw, 0, len), false);
    }

    private void TryWriteAudit(string evt, JsonObject fields)
    {
        try { _audit.Write(evt, fields); }
        catch { }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _shutdownCts.Cancel(); } catch { }
        StopCurrentListener();
        try { _supervisorTask?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        try { _shutdownCts.Dispose(); } catch { }
        try { _rescanSignal.Dispose(); } catch { }
    }
}
