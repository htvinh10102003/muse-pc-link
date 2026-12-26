using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using MusePcAgent.Core;

namespace MusePcLink;

internal sealed class TailscaleUserException : Exception
{
    public TailscaleUserException(string friendlyMessageVi, Exception? inner = null)
        : base(friendlyMessageVi, inner)
    {
    }
}

internal sealed record TailscaleProgress(string MessageVi, int? Percent = null, bool Indeterminate = true);

/// <summary>
/// Tự động hóa cài đặt & đăng nhập Tailscale cho Onboarding:
///  1. Kiểm tra Tailscale đã cài chưa (Program Files\Tailscale hoặc Windows Service Tailscale)
///     và đã Connected chưa (có địa chỉ IPv4 thuộc 100.64.0.0/10).
///  2. Nếu chưa cài: tìm gói MSI chính thức mới nhất từ pkgs.tailscale.com đúng kiến trúc (amd64/arm64),
///     tải vào thư mục tạm khóa ACL chỉ user hiện tại, kiểm tra chữ ký số Authenticode (WinVerifyTrust +
///     chứng chỉ nhà phát hành Tailscale) TRƯỚC khi chạy, rồi cài im lặng qua 1 hộp UAC:
///     msiexec /i "<msi>" /qn /norestart TS_NOLAUNCH=true TS_UNATTENDEDMODE=always
///  3. Nếu chưa đăng nhập: lấy URL đăng nhập từ tailscale status --json hoặc tailscale login/up,
///     tự mở trình duyệt, dò trạng thái Connected mỗi 2 giây (tối đa 5 phút), sau đó bật unattended.
/// </summary>
internal sealed class TailscaleManager
{
    private static readonly TimeSpan LoginPollInterval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan LoginMaxWait = TimeSpan.FromMinutes(5);

    private static readonly HttpClient Http = CreateHttpClient();

    private readonly AuditLogger _audit;

    public TailscaleManager(AuditLogger audit)
    {
        _audit = audit;
    }

    private static HttpClient CreateHttpClient()
    {
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = true,
            UseProxy = true,
        };
        var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMinutes(4),
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("MusePCLink/1.0 (+Windows)");
        return client;
    }

    public static string? FindTailscaleExe()
    {
        var candidates = new List<string>();
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrEmpty(pf))
            candidates.Add(Path.Combine(pf, "Tailscale", "tailscale.exe"));

        candidates.Add(@"C:\Program Files\Tailscale\tailscale.exe");

        string pfx86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrEmpty(pfx86))
            candidates.Add(Path.Combine(pfx86, "Tailscale", "tailscale.exe"));

        foreach (var path in candidates)
        {
            if (File.Exists(path))
                return path;
        }

        string? pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrEmpty(pathEnv))
        {
            foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                try
                {
                    string p = Path.Combine(dir.Trim(), "tailscale.exe");
                    if (File.Exists(p)) return p;
                }
                catch
                {
                    // Bỏ qua mục PATH hỏng
                }
            }
        }
        return null;
    }

    public static bool IsTailscaleInstalled()
    {
        if (FindTailscaleExe() is not null)
            return true;

        if (Directory.Exists(@"C:\Program Files\Tailscale"))
            return true;

        try
        {
            using var svcKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tailscale", writable: false);
            if (svcKey is not null)
                return true;
        }
        catch
        {
            // Bỏ qua nếu không đọc được khóa dịch vụ
        }
        return false;
    }

    public static bool IsConnected(out IPAddress? tailnetIp)
    {
        tailnetIp = TailnetTcpServer.FindTailnetIpv4();
        return tailnetIp is not null;
    }

    /// <summary>
    /// Thực hiện toàn bộ quy trình đảm bảo Tailscale đã cài đặt và đã đăng nhập Connected.
    /// Bước nào đã xong sẽ tự động bỏ qua ngay lập tức.
    /// </summary>
    public async Task<IPAddress> EnsureReadyAsync(
        IProgress<TailscaleProgress> progress,
        Action<string>? onLoginUrlReady,
        CancellationToken ct)
    {
        if (IsConnected(out var existingIp) && existingIp is not null)
        {
            await TryEnableUnattendedAsync(ct).ConfigureAwait(false);
            return existingIp;
        }

        if (!IsTailscaleInstalled())
        {
            await DownloadVerifyAndInstallAsync(progress, ct).ConfigureAwait(false);
        }

        // Sau khi cài MSI xong, chờ ngắn để dịch vụ tailscaled khởi tạo
        if (IsConnected(out var postInstallIp) && postInstallIp is not null)
        {
            await TryEnableUnattendedAsync(ct).ConfigureAwait(false);
            return postInstallIp;
        }

        return await LoginAndWaitConnectedAsync(progress, onLoginUrlReady, ct).ConfigureAwait(false);
    }

    private async Task DownloadVerifyAndInstallAsync(IProgress<TailscaleProgress> progress, CancellationToken ct)
    {
        string arch = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "amd64";
        progress.Report(new TailscaleProgress("Đang kiểm tra gói cài đặt Tailscale chính thức...", null, true));

        string msiUrl = await ResolveLatestOfficialMsiUrlAsync(arch, ct).ConfigureAwait(false);
        TryAudit("tailscale_msi_url", new JsonObject { ["arch"] = arch, ["url"] = msiUrl });

        // Tạo thư mục tạm riêng và khóa ACL chỉ user hiện tại trước khi tải để chống hoán đổi file tạm (TOCTOU).
        string tempDir = Path.Combine(Path.GetTempPath(), "MusePCLink-TS-" + Guid.NewGuid().ToString("N")[..12]);
        Directory.CreateDirectory(tempDir);
        AclHelper.TryRestrictDirectoryToCurrentUser(tempDir, out _);
        string msiPath = Path.Combine(tempDir, $"tailscale-setup-{arch}.msi");

        try
        {
            await DownloadFileWithProgressAsync(msiUrl, msiPath, progress, ct).ConfigureAwait(false);

            progress.Report(new TailscaleProgress("Đang kiểm tra chữ ký số của Tailscale...", null, true));
            if (!VerifyTailscaleAuthenticode(msiPath, out string verifyReason))
            {
                TryAudit("tailscale_msi_untrusted", new JsonObject { ["reason"] = verifyReason, ["url"] = msiUrl });
                try { File.Delete(msiPath); } catch { }
                throw new TailscaleUserException("Không xác minh được chữ ký số chính thức của bộ cài Tailscale. Vui lòng thử lại.");
            }

            progress.Report(new TailscaleProgress("Đang cài Tailscale (hãy bấm Yes ở hộp thoại cấp quyền Windows)...", null, true));
            await RunMsiInstallerWithUacAsync(msiPath, ct).ConfigureAwait(false);
            TryAudit("tailscale_msi_installed", new JsonObject { ["arch"] = arch });

            // Đợi tối đa 10s để file tailscale.exe và service sẵn sàng sau msiexec
            for (int i = 0; i < 10 && !ct.IsCancellationRequested; i++)
            {
                if (FindTailscaleExe() is not null) break;
                await Task.Delay(1000, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                    Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
                // Có thể msiexec vừa nhả file trễ
            }
        }
    }

    /// <summary>
    /// Cách chọn link MSI chính thức mới nhất từ pkgs.tailscale.com:
    ///  - Ưu tiên 1: Đọc JSON chính thức https://pkgs.tailscale.com/stable/?mode=json (trường MSIs / Version)
    ///    hoặc danh sách HTML tại https://pkgs.tailscale.com/stable/, trích xuất mọi tên file
    ///    tailscale-setup-&lt;version&gt;-&lt;arch&gt;.msi và chọn số phiên bản lớn nhất.
    ///  - Ưu tiên 2 (dự phòng): Nếu trang pkgs.tailscale.com tắt directory listing, đọc trang
    ///    https://tailscale.com/download/windows để tìm đường dẫn trực tiếp tới pkgs.tailscale.com.
    ///  - Mọi kết quả đều bắt buộc giao thức HTTPS và đúng tên miền pkgs.tailscale.com.
    /// </summary>
    private static async Task<string> ResolveLatestOfficialMsiUrlAsync(string arch, CancellationToken ct)
    {
        var filePattern = new Regex(
            $@"tailscale-setup-([0-9]+\.[0-9]+\.[0-9]+)-{Regex.Escape(arch)}\.msi",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        // 1) Thử JSON metadata chính thức tại pkgs.tailscale.com/stable/?mode=json
        try
        {
            using var resp = await Http.GetAsync("https://pkgs.tailscale.com/stable/?mode=json", ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
            {
                string jsonText = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                string? fromJson = PickHighestVersionMsi(jsonText, arch, filePattern);
                if (fromJson is not null)
                    return fromJson;

                // Một số định dạng ?mode=json trả {"Version": "1.78.1", ...}
                if (JsonNode.Parse(jsonText) is JsonObject obj && P.Str(obj, "Version") is string ver &&
                    Regex.IsMatch(ver, @"^[0-9]+\.[0-9]+\.[0-9]+$"))
                {
                    return $"https://pkgs.tailscale.com/stable/tailscale-setup-{ver}-{arch}.msi";
                }
            }
        }
        catch (OperationCanceledException) { throw; }
        catch { /* Chuyển sang bước tiếp theo */ }

        // 2) Thử HTML listing tại https://pkgs.tailscale.com/stable/
        try
        {
            using var resp = await Http.GetAsync("https://pkgs.tailscale.com/stable/", ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
            {
                string html = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                string? fromListing = PickHighestVersionMsi(html, arch, filePattern);
                if (fromListing is not null)
                    return fromListing;
            }
        }
        catch (OperationCanceledException) { throw; }
        catch { /* Chuyển sang bước dự phòng */ }

        // 3) Dự phòng: quét trang https://tailscale.com/download/windows tìm link pkgs.tailscale.com
        try
        {
            using var resp = await Http.GetAsync("https://tailscale.com/download/windows", ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
            {
                string html = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                string? fromDownloadPage = PickHighestVersionMsi(html, arch, filePattern);
                if (fromDownloadPage is not null)
                    return fromDownloadPage;
            }
        }
        catch (OperationCanceledException) { throw; }
        catch { }

        throw new TailscaleUserException("Không kết nối được máy chủ tải Tailscale. Hãy kiểm tra mạng Internet rồi thử lại.");
    }

    private static string? PickHighestVersionMsi(string content, string arch, Regex filePattern)
    {
        Version? bestVer = null;
        string? bestFile = null;
        foreach (Match m in filePattern.Matches(content))
        {
            if (Version.TryParse(m.Groups[1].Value, out var v))
            {
                if (bestVer is null || v > bestVer)
                {
                    bestVer = v;
                    bestFile = $"tailscale-setup-{m.Groups[1].Value}-{arch}.msi";
                }
            }
        }
        return bestFile is null ? null : $"https://pkgs.tailscale.com/stable/{bestFile}";
    }

    private static async Task DownloadFileWithProgressAsync(
        string url,
        string destinationPath,
        IProgress<TailscaleProgress> progress,
        CancellationToken ct)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps ||
            !uri.Host.Equals("pkgs.tailscale.com", StringComparison.OrdinalIgnoreCase))
        {
            throw new TailscaleUserException("Địa chỉ tải Tailscale không hợp lệ.");
        }

        try
        {
            using var resp = await Http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                throw new TailscaleUserException("Không tải được bộ cài Tailscale. Vui lòng kiểm tra mạng và thử lại.");

            // Xác nhận URL sau redirect vẫn thuộc https://*.tailscale.com
            var finalUri = resp.RequestMessage?.RequestUri;
            if (finalUri is not null && (finalUri.Scheme != Uri.UriSchemeHttps ||
                (!finalUri.Host.Equals("tailscale.com", StringComparison.OrdinalIgnoreCase) &&
                 !finalUri.Host.EndsWith(".tailscale.com", StringComparison.OrdinalIgnoreCase))))
            {
                throw new TailscaleUserException("Đường dẫn chuyển hướng tải Tailscale không đáng tin cậy.");
            }

            long? totalBytes = resp.Content.Headers.ContentLength;
            using var netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var fileStream = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None, 32768);
            AclHelper.TryRestrictFileToCurrentUser(destinationPath, out _);

            byte[] buffer = new byte[32768];
            long downloaded = 0;
            int lastReportedPct = -1;

            while (true)
            {
                int read = await netStream.ReadAsync(buffer, 0, buffer.Length, ct).ConfigureAwait(false);
                if (read <= 0) break;
                await fileStream.WriteAsync(buffer, 0, read, ct).ConfigureAwait(false);
                downloaded += read;

                if (totalBytes is long total && total > 0)
                {
                    int pct = (int)Math.Clamp(downloaded * 100L / total, 0L, 100L);
                    if (pct != lastReportedPct)
                    {
                        lastReportedPct = pct;
                        progress.Report(new TailscaleProgress($"Đang tải Tailscale ({pct}%)...", pct, false));
                    }
                }
                else
                {
                    progress.Report(new TailscaleProgress("Đang tải Tailscale...", null, true));
                }
            }

            await fileStream.FlushAsync(ct).ConfigureAwait(false);
            if (downloaded < 512 * 1024)
                throw new TailscaleUserException("Gói tải về không đầy đủ. Vui lòng thử lại.");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (TailscaleUserException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new TailscaleUserException("Tải Tailscale thất bại. Hãy kiểm tra kết nối mạng và thử lại.", ex);
        }
    }

    /// <summary>
    /// Xác minh chữ ký số Authenticode của file MSI:
    ///  1. WinVerifyTrust (WINTRUST_ACTION_GENERIC_VERIFY_V2) với kiểm tra toàn chuỗi thu hồi chứng chỉ == 0.
    ///  2. Chứng chỉ X.509 của người ký còn hạn và thuộc nhà phát hành Tailscale (Subject chứa "Tailscale").
    /// </summary>
    public static bool VerifyTailscaleAuthenticode(string filePath, out string failureReason)
    {
        failureReason = "";
        if (!File.Exists(filePath))
        {
            failureReason = "file_missing";
            return false;
        }

        const uint WTD_UI_NONE = 2;
        const uint WTD_REVOKE_WHOLECHAIN = 1;
        const uint WTD_CHOICE_FILE = 1;
        const uint WTD_STATEACTION_VERIFY = 1;
        const uint WTD_STATEACTION_CLOSE = 2;
        const uint WTD_REVOCATION_CHECK_CHAIN = 0x00000040;

        IntPtr pFilePath = Marshal.StringToCoTaskMemUni(filePath);
        IntPtr pFileInfo = IntPtr.Zero;
        var wtd = new Win32Native.WINTRUST_DATA();
        bool stateOpened = false;

        try
        {
            var fileInfo = new Win32Native.WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<Win32Native.WINTRUST_FILE_INFO>(),
                pcwszFilePath = pFilePath,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero,
            };

            pFileInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf<Win32Native.WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, pFileInfo, fDeleteOld: false);

            wtd = new Win32Native.WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<Win32Native.WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = pFileInfo,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_REVOCATION_CHECK_CHAIN,
            };

            stateOpened = true;
            int status = Win32Native.WinVerifyTrust(IntPtr.Zero, Win32Native.WINTRUST_ACTION_GENERIC_VERIFY_V2, ref wtd);
            if (status != 0)
            {
                failureReason = $"WinVerifyTrust_0x{status:X8}";
                return false;
            }
        }
        finally
        {
            if (stateOpened)
            {
                wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                try { Win32Native.WinVerifyTrust(IntPtr.Zero, Win32Native.WINTRUST_ACTION_GENERIC_VERIFY_V2, ref wtd); }
                catch { }
            }
            if (pFileInfo != IntPtr.Zero) Marshal.FreeCoTaskMem(pFileInfo);
            if (pFilePath != IntPtr.Zero) Marshal.FreeCoTaskMem(pFilePath);
        }

        try
        {
            using var rawCert = X509Certificate.CreateFromSignedFile(filePath);
            using var cert2 = new X509Certificate2(rawCert);
            string subject = cert2.Subject ?? "";
            string simpleName = cert2.GetNameInfo(X509NameType.SimpleName, forIssuer: false) ?? "";

            bool isTailscalePublisher =
                subject.Contains("Tailscale", StringComparison.OrdinalIgnoreCase) ||
                simpleName.Contains("Tailscale", StringComparison.OrdinalIgnoreCase);

            if (!isTailscalePublisher)
            {
                failureReason = "unexpected_publisher:" + simpleName;
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            failureReason = "cert_extract_error:" + ex.GetType().Name;
            return false;
        }
    }

    private static async Task RunMsiInstallerWithUacAsync(string msiPath, CancellationToken ct)
    {
        var psi = new ProcessStartInfo("msiexec.exe")
        {
            UseShellExecute = true,
            Verb = "runas",
            Arguments = $"/i \"{msiPath}\" /qn /norestart TS_NOLAUNCH=true TS_UNATTENDEDMODE=always",
        };

        Process proc;
        try
        {
            proc = Process.Start(psi)
                ?? throw new TailscaleUserException("Không khởi chạy được trình cài đặt Tailscale.");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223) // ERROR_CANCELLED: người dùng bấm No ở hộp UAC
        {
            throw new TailscaleUserException("Bạn đã từ chối cấp quyền cài đặt Tailscale. Hãy bấm Thử lại và chọn Yes.", ex);
        }
        catch (Exception ex)
        {
            throw new TailscaleUserException("Không mở được trình cài đặt Tailscale. Vui lòng thử lại.", ex);
        }

        using (proc)
        {
            using var installTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            installTimeoutCts.CancelAfter(TimeSpan.FromMinutes(5));

            try
            {
                await proc.WaitForExitAsync(installTimeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new TailscaleUserException("Quá trình cài đặt Tailscale mất quá nhiều thời gian. Vui lòng thử lại.");
            }

            // ExitCode 0 = thành công, 3010 = thành công (có gợi ý khởi động lại mềm), 1641 = thành công
            if (proc.ExitCode is not (0 or 3010 or 1641))
            {
                if (proc.ExitCode == 1602)
                    throw new TailscaleUserException("Cài đặt Tailscale đã bị hủy. Hãy bấm Thử lại.");
                throw new TailscaleUserException("Không hoàn tất được cài đặt Tailscale. Vui lòng thử lại.");
            }
        }
    }

    private async Task<IPAddress> LoginAndWaitConnectedAsync(
        IProgress<TailscaleProgress> progress,
        Action<string>? onLoginUrlReady,
        CancellationToken ct)
    {
        string? tsExe = FindTailscaleExe()
            ?? throw new TailscaleUserException("Chưa tìm thấy Tailscale sau khi cài đặt. Vui lòng thử lại.");

        progress.Report(new TailscaleProgress("Đang mở trang đăng nhập Tailscale...", null, true));

        bool browserOpened = false;
        string? discoveredUrl = null;
        var urlRegex = new Regex(@"https://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+", RegexOptions.CultureInvariant);

        void HandleCandidateUrl(string? rawUrl)
        {
            if (string.IsNullOrWhiteSpace(rawUrl)) return;
            string clean = rawUrl.Trim().TrimEnd('.', ',', ')', ']', '"', '\'');
            if (!Uri.TryCreate(clean, UriKind.Absolute, out var u)) return;
            if (u.Scheme != Uri.UriSchemeHttps) return;
            if (!u.Host.Equals("tailscale.com", StringComparison.OrdinalIgnoreCase) &&
                !u.Host.EndsWith(".tailscale.com", StringComparison.OrdinalIgnoreCase))
                return;

            discoveredUrl = clean;
            onLoginUrlReady?.Invoke(clean);
            if (!browserOpened)
            {
                browserOpened = true;
                OpenBrowserSafe(clean);
            }
        }

        // Thử đọc trạng thái hiện tại qua tailscale status --json trước
        string? initialAuthUrl = await QueryStatusAuthUrlAsync(tsExe, ct).ConfigureAwait(false);
        HandleCandidateUrl(initialAuthUrl);

        // Chạy nền `tailscale up` (hoặc `login`) để kích hoạt luồng đăng nhập và thu URL đăng nhập từ stdout/stderr
        Process? loginProc = StartLoginBackgroundProcess(tsExe, line =>
        {
            foreach (Match m in urlRegex.Matches(line))
                HandleCandidateUrl(m.Value);
        });

        try
        {
            progress.Report(new TailscaleProgress("Đang chờ bạn đăng nhập Tailscale trên trình duyệt...", null, true));
            var sw = Stopwatch.StartNew();

            while (sw.Elapsed < LoginMaxWait)
            {
                ct.ThrowIfCancellationRequested();

                if (IsConnected(out var ip) && ip is not null)
                {
                    await TryEnableUnattendedAsync(ct).ConfigureAwait(false);
                    TryAudit("tailscale_connected", new JsonObject { ["ip"] = ip.ToString() });
                    return ip;
                }

                if (!browserOpened || string.IsNullOrEmpty(discoveredUrl))
                {
                    string? polledUrl = await QueryStatusAuthUrlAsync(tsExe, ct).ConfigureAwait(false);
                    HandleCandidateUrl(polledUrl);
                }

                await Task.Delay(LoginPollInterval, ct).ConfigureAwait(false);
            }

            throw new TailscaleUserException("Đã chờ đăng nhập quá 5 phút. Hãy bấm Thử lại để mở lại trang đăng nhập.");
        }
        finally
        {
            if (loginProc is not null)
            {
                try
                {
                    if (!loginProc.HasExited)
                        loginProc.Kill(entireProcessTree: true);
                }
                catch { }
                loginProc.Dispose();
            }
        }
    }

    private static Process? StartLoginBackgroundProcess(string tsExe, Action<string> onOutputLine)
    {
        try
        {
            var psi = new ProcessStartInfo(tsExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };
            psi.ArgumentList.Add("up");
            psi.ArgumentList.Add("--unattended");

            var p = Process.Start(psi);
            if (p is null) return null;

            p.OutputDataReceived += (_, e) => { if (!string.IsNullOrEmpty(e.Data)) onOutputLine(e.Data); };
            p.ErrorDataReceived += (_, e) => { if (!string.IsNullOrEmpty(e.Data)) onOutputLine(e.Data); };
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            return p;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<string?> QueryStatusAuthUrlAsync(string tsExe, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo(tsExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
            };
            psi.ArgumentList.Add("status");
            psi.ArgumentList.Add("--json");

            using var p = Process.Start(psi);
            if (p is null) return null;
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(4));
            string stdout = await p.StandardOutput.ReadToEndAsync(timeoutCts.Token).ConfigureAwait(false);
            await p.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);

            if (JsonNode.Parse(stdout) is JsonObject obj)
            {
                string? authUrl = P.Str(obj, "AuthURL");
                if (!string.IsNullOrWhiteSpace(authUrl))
                    return authUrl;
            }
        }
        catch
        {
            // Bỏ qua khi service vừa mới cài chưa trả status kịp
        }
        return null;
    }

    /// <summary>Bật chế độ unattended sau đăng nhập; theo SPEC nếu lỗi thì bỏ qua và ghi nhật ký.</summary>
    public async Task TryEnableUnattendedAsync(CancellationToken ct)
    {
        string? tsExe = FindTailscaleExe();
        if (tsExe is null) return;

        try
        {
            var psi = new ProcessStartInfo(tsExe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            psi.ArgumentList.Add("set");
            psi.ArgumentList.Add("--unattended=true");

            using var p = Process.Start(psi);
            if (p is null) return;
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
            string stderr = await p.StandardError.ReadToEndAsync(timeoutCts.Token).ConfigureAwait(false);
            await p.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);

            if (p.ExitCode != 0)
            {
                TryAudit("tailscale_unattended_skipped", new JsonObject
                {
                    ["exit_code"] = p.ExitCode,
                    ["note"] = string.IsNullOrWhiteSpace(stderr) ? "non_zero_exit" : stderr.Trim(),
                });
            }
        }
        catch (Exception ex)
        {
            TryAudit("tailscale_unattended_skipped", new JsonObject { ["note"] = ex.Message });
        }
    }

    public static void OpenBrowserSafe(string httpsUrl)
    {
        if (!Uri.TryCreate(httpsUrl, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)
            return;
        try
        {
            Process.Start(new ProcessStartInfo(httpsUrl) { UseShellExecute = true });
        }
        catch
        {
            // Bỏ qua nếu máy chưa đặt trình duyệt mặc định
        }
    }

    private void TryAudit(string evt, JsonObject fields)
    {
        try { _audit.Write(evt, fields); }
        catch { }
    }
}
