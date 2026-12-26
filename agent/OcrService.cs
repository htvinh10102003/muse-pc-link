using System.Drawing.Imaging;
using System.Text.Json.Nodes;
using MusePcAgent.Core;
using Windows.Globalization;
using Windows.Graphics.Imaging;
using Windows.Media.Ocr;
using Windows.Storage.Streams;

namespace MusePcLink;

/// <summary>
/// ui.ocr: chụp cửa sổ (kèm UnionRect popup) rồi nhận dạng chữ bằng Windows.Media.Ocr
/// (engine có sẵn của Windows, không cần cài thêm; cần gói ngôn ngữ OCR tương ứng trong Windows).
/// Mỗi dòng chữ được đăng ký vào cùng UiSnapshotStore với id "o1", "o2"... (IsOcr=true)
/// để ui.act {element_id:"o3", op:"click"} bấm thẳng vào dòng chữ đó.
/// Không có engine/ngôn ngữ -> error ocr_unavailable rõ ràng, không giả lập kết quả.
/// </summary>
internal sealed class OcrService
{
    private const int MaxOcrElements = 200;
    private static readonly TimeSpan OcrTimeout = TimeSpan.FromSeconds(5);

    public const string VietnameseInstallGuidance =
        "Chưa có gói OCR tiếng Việt. Cài bằng: Cài đặt (Settings) > Thời gian & ngôn ngữ (Time & language) > " +
        "Ngôn ngữ & khu vực (Language & region) > Thêm ngôn ngữ (Add a language) > Tiếng Việt; " +
        "sau đó mở Tùy chọn ngôn ngữ (Language options) của Tiếng Việt và tải gói nhận dạng ký tự quang học (OCR) nếu Windows yêu cầu.";

    /// <summary>Trạng thái OCR để hiện trong system.status và màn hình hướng dẫn.</summary>
    public sealed record OcrStatus(
        bool VietnameseAvailable,
        string? SelectedLanguage,
        IReadOnlyList<string> AvailableLanguages);

    private static OcrStatus? _cachedStatus;
    private static DateTimeOffset _cachedStatusAt = DateTimeOffset.MinValue;
    private static readonly object StatusLock = new();

    /// <summary>
    /// Kiểm tra Windows.Media.Ocr có ngôn ngữ tiếng Việt (vi) không; cache 30 giây để
    /// system.status/onboarding gọi thường xuyên không tốn kém, vẫn nhận ra gói vừa cài.
    /// </summary>
    public static OcrStatus GetStatus()
    {
        lock (StatusLock)
        {
            if (_cachedStatus is not null && DateTimeOffset.UtcNow - _cachedStatusAt < TimeSpan.FromSeconds(30))
                return _cachedStatus;

            var languages = new List<string>();
            try
            {
                foreach (var lang in OcrEngine.AvailableRecognizerLanguages)
                    if (!string.IsNullOrEmpty(lang.LanguageTag))
                        languages.Add(lang.LanguageTag);
            }
            catch
            {
                // Không liệt kê được ngôn ngữ: coi như chưa có vi, hướng dẫn cài sẽ được hiện.
            }

            string? vietnamese = languages.FirstOrDefault(
                t => t.Equals("vi", StringComparison.OrdinalIgnoreCase) ||
                     t.StartsWith("vi-", StringComparison.OrdinalIgnoreCase));
            string? selected = vietnamese ?? TryCreateEngine()?.RecognizerLanguage?.LanguageTag;
            _cachedStatus = new OcrStatus(vietnamese is not null, selected, languages);
            _cachedStatusAt = DateTimeOffset.UtcNow;
            return _cachedStatus;
        }
    }

    /// <summary>Dòng trạng thái OCR tiếng Việt cho màn hình hướng dẫn.</summary>
    public static string VietnameseStatusLine()
    {
        var status = GetStatus();
        return status.VietnameseAvailable
            ? $"OCR tiếng Việt: Đã sẵn sàng ({status.SelectedLanguage})."
            : "OCR tiếng Việt: Chưa có gói ngôn ngữ. " + VietnameseInstallGuidance;
    }

    public static JsonObject StatusJson()
    {
        var status = GetStatus();
        var langs = new JsonArray();
        foreach (var l in status.AvailableLanguages) langs.Add(l);
        var obj = new JsonObject
        {
            ["vietnamese_available"] = status.VietnameseAvailable,
            ["selected_language"] = status.SelectedLanguage,
            ["available_languages"] = langs,
        };
        if (!status.VietnameseAvailable)
            obj["install_guidance"] = VietnameseInstallGuidance;
        return obj;
    }

    private readonly ScreenCaptureService _capture;
    private readonly UiSnapshotStore _snapshots;
    private readonly IClock _clock;

    public OcrService(ScreenCaptureService capture, UiSnapshotStore snapshots, IClock clock)
    {
        _capture = capture;
        _snapshots = snapshots;
        _clock = clock;
    }

    public JsonObject Recognize(IntPtr requestedHwnd, string format, CancellationToken ct)
    {
        string normFormat = UiTreeFormatter.NormalizeFormat(format);
        ct.ThrowIfCancellationRequested();

        IntPtr targetHwnd = requestedHwnd != IntPtr.Zero ? requestedHwnd : Win32Native.GetForegroundWindow();
        if (targetHwnd == IntPtr.Zero || !Win32Native.IsWindow(targetHwnd))
            throw new CommandException("window_not_found", "Không tìm thấy cửa sổ đích để OCR.");
        if (Win32Native.IsTaskbarOrShellTrayWindow(targetHwnd))
            throw new CommandException("policy_denied", "Cấm OCR thanh Taskbar, nút Start hoặc khay hệ thống.");

        int pid = Win32Native.GetWindowPid(targetHwnd);
        if (pid == Environment.ProcessId)
            throw new CommandException("policy_denied", "Không được OCR cửa sổ của chính Muse PC Link.");
        if (Win32Native.IsProcessElevated(pid))
            throw new CommandException("target_elevated", "Cửa sổ đích đang chạy quyền quản trị (elevated).");

        string winTitle = CanonicalJson.SanitizeString(Win32Native.GetWindowTitle(targetHwnd));
        string procName = Win32Native.GetProcessNameSafe(pid);

        // Cửa sổ quản lý mật khẩu: trả cảnh báo thay nội dung, không OCR.
        if (PasswordManagerWindow.IsPasswordManager(procName, winTitle))
        {
            return new JsonObject
            {
                ["hwnd"] = targetHwnd.ToInt64(),
                ["pid"] = pid,
                ["title"] = SensitiveTextMasker.Mask(winTitle),
                ["process"] = procName,
                ["format"] = normFormat,
                ["engine_language"] = GetStatus().SelectedLanguage,
                ["count"] = 0,
                ["truncated"] = false,
                ["masked"] = true,
                ["warning"] = PasswordManagerWindow.WarningText,
                ["text"] = PasswordManagerWindow.WarningText,
                ["snapshot_text"] = PasswordManagerWindow.WarningText,
                ["elements"] = new JsonArray(),
            };
        }

        OcrEngine? engine = TryCreateEngine();
        if (engine is null)
        {
            throw new CommandException("ocr_unavailable",
                "Windows chưa có engine OCR khả dụng (thiếu gói ngôn ngữ OCR). " +
                VietnameseInstallGuidance + " Hoặc dùng ui.tree/screen.capture thay thế.");
        }

        using Bitmap raw = _capture.CaptureRawBitmap(targetHwnd, out Rectangle physRect, out _, out _);
        ct.ThrowIfCancellationRequested();

        // OCR ở độ phân giải gốc cho chính xác; chỉ thu nhỏ khi vượt giới hạn engine.
        int maxDim = (int)OcrEngine.MaxImageDimension;
        Bitmap ocrBitmap = raw;
        Bitmap? scaledDown = null;
        if (raw.Width > maxDim || raw.Height > maxDim)
        {
            double ratio = Math.Min((double)maxDim / raw.Width, (double)maxDim / raw.Height);
            scaledDown = new Bitmap(
                Math.Max(1, (int)Math.Round(raw.Width * ratio)),
                Math.Max(1, (int)Math.Round(raw.Height * ratio)),
                PixelFormat.Format32bppArgb);
            using var g = Graphics.FromImage(scaledDown);
            g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
            g.DrawImage(raw, new Rectangle(0, 0, scaledDown.Width, scaledDown.Height));
            ocrBitmap = scaledDown;
        }

        try
        {
            OcrResult ocrResult = RecognizeBitmap(engine, ocrBitmap, ct);

            double scaleX = (double)physRect.Width / ocrBitmap.Width;
            double scaleY = (double)physRect.Height / ocrBitmap.Height;
            DateTimeOffset now = _clock.UtcNow;

            var elements = new JsonArray();
            var compactLines = new List<string>();
            var fullTextLines = new List<string>();
            bool truncated = false;

            int maskedCount = 0;
            foreach (OcrLine line in ocrResult.Lines)
            {
                // Che dữ liệu nhạy cảm ngay khi đọc OCR, trước khi đăng ký nhãn/trả về.
                var maskedLine = SensitiveTextMasker.MaskWithCount(
                    CanonicalJson.SanitizeString(line.Text ?? "").Trim());
                maskedCount += maskedLine.Count;
                string text = maskedLine.Text;
                if (text.Length == 0)
                    continue;
                fullTextLines.Add(text);

                if (elements.Count >= MaxOcrElements)
                {
                    truncated = true;
                    continue;
                }

                // BoundingRect của dòng = hợp các hộp từ (OcrLine không có rect riêng).
                double minX = double.MaxValue, minY = double.MaxValue, maxX = double.MinValue, maxY = double.MinValue;
                foreach (OcrWord word in line.Words)
                {
                    var wr = word.BoundingRect;
                    minX = Math.Min(minX, wr.X);
                    minY = Math.Min(minY, wr.Y);
                    maxX = Math.Max(maxX, wr.X + wr.Width);
                    maxY = Math.Max(maxY, wr.Y + wr.Height);
                }
                if (minX == double.MaxValue)
                    continue;

                var phys = new Rectangle(
                    physRect.X + (int)Math.Round(minX * scaleX),
                    physRect.Y + (int)Math.Round(minY * scaleY),
                    Math.Max(1, (int)Math.Round((maxX - minX) * scaleX)),
                    Math.Max(1, (int)Math.Round((maxY - minY) * scaleY)));

                string label = text.Length > UiAutomationService.MaxNameLength
                    ? text.Substring(0, UiAutomationService.MaxNameLength) + "…"
                    : text;

                var snap = _snapshots.Register(
                    runtimeId: Array.Empty<int>(),
                    name: label,
                    controlType: "OcrText",
                    isPassword: false,
                    hwnd: targetHwnd,
                    pid: pid,
                    windowTitle: winTitle,
                    processName: procName,
                    boundingRect: phys,
                    now: now,
                    isOcr: true);

                elements.Add(new JsonObject
                {
                    ["element_id"] = snap.Id,
                    ["name"] = label,
                    ["control_type"] = "OcrText",
                    ["rect"] = new JsonObject
                    {
                        ["x"] = phys.X,
                        ["y"] = phys.Y,
                        ["w"] = phys.Width,
                        ["h"] = phys.Height,
                    },
                    ["center"] = new JsonObject
                    {
                        ["x"] = phys.Left + phys.Width / 2,
                        ["y"] = phys.Top + phys.Height / 2,
                    },
                });

                compactLines.Add(UiTreeFormatter.FormatCompactLine(
                    snap.Id, "OcrText", label,
                    new IntRect(phys.X, phys.Y, phys.Width, phys.Height)));
            }

            var result = new JsonObject
            {
                ["hwnd"] = targetHwnd.ToInt64(),
                ["pid"] = pid,
                ["title"] = SensitiveTextMasker.Mask(winTitle),
                ["process"] = procName,
                ["format"] = normFormat,
                ["engine_language"] = engine.RecognizerLanguage?.LanguageTag,
                ["vietnamese_available"] = GetStatus().VietnameseAvailable,
                ["count"] = elements.Count,
                ["truncated"] = truncated,
                ["expires_in_s"] = (int)UiSnapshotStore.SnapshotLifetime.TotalSeconds,
                ["text"] = string.Join("\n", fullTextLines),
                ["elements"] = elements,
            };
            if (maskedCount > 0)
                result["sensitive_masked_count"] = maskedCount;
            if (!GetStatus().VietnameseAvailable)
                result["install_guidance"] = VietnameseInstallGuidance;
            if (normFormat == "compact")
                result["snapshot_text"] = string.Join("\n", compactLines);
            return result;
        }
        finally
        {
            scaledDown?.Dispose();
        }
    }

    private static OcrEngine? TryCreateEngine()
    {
        try
        {
            // Tự chọn tiếng Việt nếu máy có gói OCR vi, bất kể ngôn ngữ hồ sơ người dùng là gì;
            // chưa có vi thì mới lùi về ngôn ngữ hồ sơ rồi en-US.
            foreach (var lang in OcrEngine.AvailableRecognizerLanguages)
            {
                string tag = lang.LanguageTag ?? "";
                if (tag.Equals("vi", StringComparison.OrdinalIgnoreCase) ||
                    tag.StartsWith("vi-", StringComparison.OrdinalIgnoreCase))
                {
                    var viEngine = OcrEngine.TryCreateFromLanguage(lang);
                    if (viEngine is not null) return viEngine;
                }
            }
            return OcrEngine.TryCreateFromLanguage(new Language("vi-VN"))
                   ?? OcrEngine.TryCreateFromUserProfileLanguages()
                   ?? OcrEngine.TryCreateFromLanguage(new Language("en-US"));
        }
        catch
        {
            return null;
        }
    }

    private static OcrResult RecognizeBitmap(OcrEngine engine, Bitmap bitmap, CancellationToken ct)
    {
        // WinRT async chạy trên thread pool; chặn có timeout để không vượt ngân sách lệnh (6s ở core).
        var task = Task.Run(async () =>
        {
            using var softwareBitmap = await ToSoftwareBitmapAsync(bitmap).ConfigureAwait(false);
            return await engine.RecognizeAsync(softwareBitmap);
        }, ct);

        try
        {
            if (!task.Wait((int)OcrTimeout.TotalMilliseconds, ct))
                throw new CommandException("timeout", "OCR quá thời gian 5 giây.", "not_executed");
        }
        catch (AggregateException ex) when (ex.InnerException is not null)
        {
            throw new CommandException("ocr_failed", "Engine OCR báo lỗi: " + ex.InnerException.Message);
        }

        return task.Result;
    }

    private static async Task<SoftwareBitmap> ToSoftwareBitmapAsync(Bitmap bitmap)
    {
        using var ms = new MemoryStream();
        bitmap.Save(ms, ImageFormat.Png);
        byte[] png = ms.ToArray();

        using var stream = new InMemoryRandomAccessStream();
        using (var writer = new DataWriter(stream))
        {
            writer.WriteBytes(png);
            await writer.StoreAsync();
            await writer.FlushAsync();
            writer.DetachStream();
        }
        stream.Seek(0);

        BitmapDecoder decoder = await BitmapDecoder.CreateAsync(stream);
        return await decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied);
    }
}
