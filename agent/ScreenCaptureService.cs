using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Text.Json.Nodes;
using MusePcAgent.Core;

namespace MusePcLink;

internal sealed record CaptureItem(
    string CaptureId,
    IntPtr Hwnd,
    Rectangle PhysicalRect,
    int ImageWidth,
    int ImageHeight,
    int ScalingPercent,
    DateTimeOffset CreatedAt)
{
    /// <summary>Popup/menu cùng tiến trình đã hợp vào vùng chụp (UnionRect), để quét phần tử SoM cả trên popup.</summary>
    public IntPtr[] PopupHwnds { get; init; } = Array.Empty<IntPtr>();
}

/// <summary>
/// Lưu metadata các lần chụp màn hình (capture_id -> vùng pixel vật lý + kích thước ảnh JPEG)
/// trong 5 phút để input.click và ui.find quy đổi tọa độ giữa ảnh chụp và màn hình vật lý.
/// </summary>
internal sealed class CaptureStore
{
    public static readonly TimeSpan CaptureLifetime = TimeSpan.FromMinutes(5);
    private const int MaxEntries = 64;

    private readonly IClock _clock;
    private readonly object _lock = new();
    private readonly Dictionary<string, CaptureItem> _items = new(StringComparer.Ordinal);

    public CaptureStore(IClock clock)
    {
        _clock = clock;
    }

    public void Put(CaptureItem item)
    {
        lock (_lock)
        {
            PruneLocked(_clock.UtcNow);
            while (_items.Count >= MaxEntries)
            {
                string oldestKey = _items.OrderBy(kv => kv.Value.CreatedAt).First().Key;
                _items.Remove(oldestKey);
            }
            _items[item.CaptureId] = item;
        }
    }

    public CaptureItem? TryGet(string captureId)
    {
        if (string.IsNullOrEmpty(captureId)) return null;
        lock (_lock)
        {
            PruneLocked(_clock.UtcNow);
            return _items.TryGetValue(captureId, out var item) ? item : null;
        }
    }

    /// <summary>Lấy lần chụp gần nhất còn hạn của đúng cửa sổ hwnd (phục vụ ui.find center_capture).</summary>
    public CaptureItem? TryGetLatestForWindow(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero) return null;
        lock (_lock)
        {
            PruneLocked(_clock.UtcNow);
            return _items.Values
                .Where(i => i.Hwnd == hwnd)
                .OrderByDescending(i => i.CreatedAt)
                .FirstOrDefault();
        }
    }

    public void Clear()
    {
        lock (_lock) _items.Clear();
    }

    private void PruneLocked(DateTimeOffset now)
    {
        foreach (var k in _items.Where(kv => now - kv.Value.CreatedAt >= CaptureLifetime).Select(kv => kv.Key).ToList())
            _items.Remove(k);
    }
}

/// <summary>
/// Chụp ảnh cửa sổ (hợp UnionRect với popup/menu cùng tiến trình; PrintWindow PW_RENDERFULLCONTENT
/// khi không có popup, CopyFromScreen vùng hợp khi có popup) hoặc màn hình chính.
/// Mặc định cạnh dài tối đa 1024 (cho phép 320..1920), JPEG chất lượng 63.
/// Tile diff 32x32 (TilePerceptualDiff): ảnh gần như không đổi so với lần chụp trước cùng cửa sổ
/// -> unchanged=true, không gửi lại image_base64 (force=true để chụp/gửi lại bất kể).
/// include_elements: callback annotate vẽ Set-of-Mark lên ảnh đã thu nhỏ trước khi nén.
/// </summary>
internal sealed class ScreenCaptureService
{
    public const int DefaultMaxLongSide = CaptureCoordinateMapper.DefaultMaxWidth;
    private const long JpegQuality = 63L;

    private readonly CaptureStore _store;
    private readonly IClock _clock;
    private readonly object _tileLock = new();
    private readonly Dictionary<long, (byte[] Grid, string CaptureId, Rectangle Rect, int OutW, int OutH)> _lastTiles = new();

    public ScreenCaptureService(CaptureStore store, IClock clock)
    {
        _store = store;
        _clock = clock;
    }

    public CaptureStore Store => _store;

    /// <summary>Xóa bộ nhớ tile diff (kết thúc phiên) để lần chụp sau luôn gửi ảnh đầy đủ.</summary>
    public void ClearTileCache()
    {
        lock (_tileLock) _lastTiles.Clear();
    }

    public JsonObject Capture(
        IntPtr requestedHwnd,
        int maxWidth,
        bool force,
        bool includeElements,
        Func<CaptureItem, Bitmap, JsonArray>? annotateElements,
        Func<string, bool>? marksExistForCapture,
        CancellationToken ct,
        out CaptureItem capturedItem,
        Rectangle? regionRect = null,
        int? regionScalingPercent = null,
        int? monitorIndex = null,
        (int X, int Y, int W, int H)? cropRect = null)
    {
        ct.ThrowIfCancellationRequested();

        int effectiveMaxWidth = Math.Clamp(maxWidth, CaptureCoordinateMapper.MinMaxWidth, CaptureCoordinateMapper.MaxMaxWidth);
        // regionRect: chụp một màn hình/vùng cắt theo tọa độ vật lý tuyệt đối (monitor_index/crop_rect).
        Bitmap rawBitmap;
        Rectangle physRect;
        int scalingPct;
        IntPtr[] popupHwnds;
        if (regionRect is Rectangle region)
        {
            physRect = region;
            scalingPct = regionScalingPercent ?? Win32Native.GetScalingPercentForWindow(IntPtr.Zero);
            popupHwnds = Array.Empty<IntPtr>();
            rawBitmap = CaptureScreenRect(region);
        }
        else
        {
            rawBitmap = CaptureRawBitmap(requestedHwnd, out physRect, out scalingPct, out popupHwnds);
        }
        using var rawBitmapOwned = rawBitmap;

        ct.ThrowIfCancellationRequested();
        int srcW = rawBitmap.Width;
        int srcH = rawBitmap.Height;
        var (outW, outH) = CaptureCoordinateMapper.ComputeOutputSize(srcW, srcH, effectiveMaxWidth);

        using var scaled = new Bitmap(outW, outH, PixelFormat.Format24bppRgb);
        using (var g = Graphics.FromImage(scaled))
        {
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.SmoothingMode = SmoothingMode.HighQuality;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.CompositingQuality = CompositingQuality.HighQuality;
            g.DrawImage(rawBitmap, new Rectangle(0, 0, outW, outH));
        }

        // Tile diff trên ảnh chưa vẽ mark, để nhãn SoM không tự làm ảnh "thay đổi".
        byte[] grid = ComputeTileGrid(scaled);
        // Vùng chụp màn hình/crop phân biệt theo rect để tile-diff không lẫn với chụp cửa sổ/toàn màn hình.
        long tileKey = regionRect is not null
            ? HashCode.Combine(physRect.X, physRect.Y, physRect.Width, physRect.Height)
            : requestedHwnd.ToInt64();
        TilePerceptualDiff.DiffSummary? diff = null;
        string? previousCaptureId = null;
        lock (_tileLock)
        {
            if (_lastTiles.TryGetValue(tileKey, out var prev) &&
                prev.Rect == physRect && prev.OutW == outW && prev.OutH == outH)
            {
                diff = TilePerceptualDiff.Compare(prev.Grid, grid);
                previousCaptureId = prev.CaptureId;
            }
        }

        // Nếu caller cần elements mà lần chụp trước chưa có mark (chưa từng include_elements)
        // thì phải gửi lại ảnh kèm SoM, không được trả unchanged trống.
        bool unchanged = diff is { Unchanged: true } && !force &&
                         (!includeElements || previousCaptureId is null ||
                          (marksExistForCapture?.Invoke(previousCaptureId) ?? false));

        // unchanged: giữ nguyên capture_id cũ (mark/click mapping cũ còn dùng được), chỉ làm mới hạn lưu.
        string captureId = unchanged && previousCaptureId is not null
            ? previousCaptureId
            : "cap_" + Guid.NewGuid().ToString("N")[..12];
        capturedItem = new CaptureItem(
            CaptureId: captureId,
            Hwnd: requestedHwnd,
            PhysicalRect: physRect,
            ImageWidth: outW,
            ImageHeight: outH,
            ScalingPercent: scalingPct,
            CreatedAt: _clock.UtcNow)
        {
            PopupHwnds = popupHwnds,
        };
        _store.Put(capturedItem);

        lock (_tileLock)
        {
            _lastTiles[tileKey] = (grid, captureId, physRect, outW, outH);
        }

        var result = new JsonObject
        {
            ["capture_id"] = captureId,
            ["width"] = outW,
            ["height"] = outH,
            ["rect"] = new JsonObject
            {
                ["x"] = physRect.X,
                ["y"] = physRect.Y,
                ["w"] = physRect.Width,
                ["h"] = physRect.Height,
            },
            ["scaling"] = Math.Round(scalingPct / 100.0, 2),
            ["scaling_percent"] = scalingPct,
            ["unchanged"] = unchanged,
        };
        if (diff is TilePerceptualDiff.DiffSummary d)
        {
            result["changed_tiles"] = d.ChangedTiles;
            result["diff_ratio"] = d.DiffRatio;
        }
        if (popupHwnds.Length > 0)
            result["popup_count"] = popupHwnds.Length;
        if (monitorIndex is int monIdx)
            result["monitor_index"] = monIdx;
        if (cropRect is { } crop)
            result["crop_rect"] = new JsonObject
            {
                ["x"] = crop.X, ["y"] = crop.Y, ["w"] = crop.W, ["h"] = crop.H,
            };

        if (unchanged)
        {
            // Không gửi image_base64/elements: phía AI dùng lại ảnh + mark của lần chụp trước.
            return result;
        }

        if (includeElements && annotateElements is not null)
        {
            result["elements"] = annotateElements(capturedItem, scaled);
        }

        result["image_base64"] = Convert.ToBase64String(EncodeJpeg(scaled));
        return result;
    }

    /// <summary>
    /// Chụp bitmap thô chưa thu nhỏ/nén của cửa sổ (kèm UnionRect popup cùng tiến trình)
    /// hoặc màn hình chính. Dùng chung cho screen.capture và ui.ocr.
    /// </summary>
    public Bitmap CaptureRawBitmap(IntPtr requestedHwnd, out Rectangle physRect, out int scalingPct, out IntPtr[] popupHwnds)
    {
        popupHwnds = Array.Empty<IntPtr>();

        if (requestedHwnd == IntPtr.Zero)
        {
            var primary = Screen.PrimaryScreen?.Bounds ?? SystemInformation.VirtualScreen;
            physRect = primary.Width > 0 && primary.Height > 0 ? primary : new Rectangle(0, 0, 1920, 1080);
            scalingPct = Win32Native.GetScalingPercentForWindow(IntPtr.Zero);
            return CaptureScreenRect(physRect);
        }

        if (!Win32Native.IsWindow(requestedHwnd))
            throw new CommandException("window_not_found", "Không tìm thấy cửa sổ cần chụp.");
        if (Win32Native.GetWindowPid(requestedHwnd) == Environment.ProcessId)
            throw new CommandException("policy_denied", "Không được chụp trực tiếp cửa sổ của chính Muse PC Link.");
        if (Win32Native.IsIconic(requestedHwnd))
            throw new CommandException("window_minimized", "Cửa sổ đang bị thu nhỏ (minimized); hãy focus cửa sổ trước khi chụp.");

        Win32Native.GetWindowRect(requestedHwnd, out var fullWinRect);
        var visibleBounds = Win32Native.GetVisibleWindowBounds(requestedHwnd);
        Rectangle mainRect = visibleBounds.Width > 0 && visibleBounds.Height > 0
            ? visibleBounds.ToRectangle()
            : fullWinRect.ToRectangle();

        if (mainRect.Width <= 0 || mainRect.Height <= 0)
            throw new CommandException("capture_failed", "Cửa sổ có kích thước bằng 0, không chụp được.");

        scalingPct = Win32Native.GetScalingPercentForWindow(requestedHwnd);

        popupHwnds = FindSameProcessPopups(requestedHwnd, mainRect, out Rectangle unionRect);
        if (popupHwnds.Length > 0 && unionRect != mainRect)
        {
            // Có popup/menu tràn ra ngoài khung chính: chụp theo vùng hợp trên màn hình thật
            // (PrintWindow chỉ vẽ riêng cửa sổ chính, sẽ mất popup).
            physRect = unionRect;
            return CaptureScreenRect(physRect);
        }

        physRect = mainRect;
        return CaptureWindowBitmap(requestedHwnd, fullWinRect.ToRectangle(), ref physRect);
    }

    /// <summary>
    /// Tìm popup/menu/tooltip cùng tiến trình đang hiển thị thuộc về cửa sổ chính
    /// (owned window, menu #32768, tooltip, hoặc WS_POPUP không phải app-window giao với khung chính)
    /// và tính UnionRect kẹp trong màn hình ảo. Cửa sổ app khác cùng tiến trình không bị hợp vào.
    /// </summary>
    private static IntPtr[] FindSameProcessPopups(IntPtr mainHwnd, Rectangle mainRect, out Rectangle unionRect)
    {
        unionRect = mainRect;
        int pid = Win32Native.GetWindowPid(mainHwnd);
        if (pid <= 0)
            return Array.Empty<IntPtr>();

        var popups = new List<IntPtr>();
        var popupRects = new List<IntRect>();
        var mainIntRect = new IntRect(mainRect.X, mainRect.Y, mainRect.Width, mainRect.Height);
        var expandedMain = Rectangle.Inflate(mainRect, 64, 64);

        Win32Native.EnumWindows((hwnd, _) =>
        {
            if (hwnd == mainHwnd) return true;
            if (!Win32Native.IsWindowVisible(hwnd) || Win32Native.IsWindowCloaked(hwnd)) return true;
            if (Win32Native.GetWindowPid(hwnd) != pid) return true;
            if (Win32Native.IsTaskbarOrShellTrayWindow(hwnd)) return true;

            var bounds = Win32Native.GetVisibleWindowBounds(hwnd).ToRectangle();
            if (bounds.Width <= 0 || bounds.Height <= 0) return true;

            long style = Win32Native.GetWindowLongVal(hwnd, Win32Native.GWL_STYLE);
            long exStyle = Win32Native.GetWindowLongVal(hwnd, Win32Native.GWL_EXSTYLE);
            bool isPopupStyle = (style & Win32Native.WS_POPUP) != 0;
            bool isAppWindow = (exStyle & Win32Native.WS_EX_APPWINDOW) != 0;
            string cls = Win32Native.GetWindowClass(hwnd);
            bool isMenuOrTooltip = cls is "#32768" or "tooltips_class32";

            bool ownedByMain = false;
            IntPtr owner = Win32Native.GetWindow(hwnd, Win32Native.GW_OWNER);
            int guard = 0;
            while (owner != IntPtr.Zero && guard++ < 8)
            {
                if (owner == mainHwnd) { ownedByMain = true; break; }
                owner = Win32Native.GetWindow(owner, Win32Native.GW_OWNER);
            }

            bool qualifies = ownedByMain || isMenuOrTooltip ||
                             (isPopupStyle && !isAppWindow && bounds.IntersectsWith(expandedMain));
            if (!qualifies) return true;
            // Owned dialog là cửa sổ app riêng (có tiêu đề, app-window): không hợp, tránh phình vùng chụp.
            if (ownedByMain && isAppWindow && !isPopupStyle) return true;

            popups.Add(hwnd);
            popupRects.Add(new IntRect(bounds.X, bounds.Y, bounds.Width, bounds.Height));
            return true;
        }, IntPtr.Zero);

        if (popups.Count == 0)
            return Array.Empty<IntPtr>();

        var virtualScreen = SystemInformation.VirtualScreen;
        IntRect? clip = virtualScreen.Width > 0 && virtualScreen.Height > 0
            ? new IntRect(virtualScreen.X, virtualScreen.Y, virtualScreen.Width, virtualScreen.Height)
            : null;
        IntRect union = CaptureCoordinateMapper.ComputeUnionRect(mainIntRect, popupRects, clip);
        unionRect = new Rectangle(union.X, union.Y, union.W, union.H);
        return popups.ToArray();
    }

    private static byte[] ComputeTileGrid(Bitmap bmp)
    {
        var rect = new Rectangle(0, 0, bmp.Width, bmp.Height);
        BitmapData data = bmp.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format24bppRgb);
        try
        {
            int stride = Math.Abs(data.Stride);
            byte[] buffer = new byte[stride * bmp.Height];
            System.Runtime.InteropServices.Marshal.Copy(data.Scan0, buffer, 0, buffer.Length);
            return TilePerceptualDiff.ComputeGridFromBgr(buffer, bmp.Width, bmp.Height, stride, 3);
        }
        finally
        {
            bmp.UnlockBits(data);
        }
    }

    /// <summary>Quy đổi điểm (imgX, imgY) trên ảnh chụp capture_id về điểm pixel vật lý trên màn hình.</summary>
    public Point MapImagePointToPhysical(string captureId, double imgX, double imgY)
    {
        var item = _store.TryGet(captureId)
            ?? throw new CommandException("capture_expired",
                $"Mã ảnh chụp '{captureId}' không tồn tại hoặc đã quá hạn 5 phút; hãy gọi lại screen.capture.");

        var capRect = new IntRect(item.PhysicalRect.X, item.PhysicalRect.Y, item.PhysicalRect.Width, item.PhysicalRect.Height);
        var (physX, physY) = CaptureCoordinateMapper.ImagePointToPhysical(capRect, item.ImageWidth, item.ImageHeight, imgX, imgY);
        return new Point(physX, physY);
    }

    private static Bitmap CaptureWindowBitmap(IntPtr hwnd, Rectangle fullWinRect, ref Rectangle physRect)
    {
        // Thử PrintWindow với PW_RENDERFULLCONTENT trước để chỉ chụp riêng cửa sổ đó, không dính cửa sổ đè lên.
        if (fullWinRect.Width > 0 && fullWinRect.Height > 0)
        {
            Bitmap? printed = null;
            try
            {
                printed = new Bitmap(fullWinRect.Width, fullWinRect.Height, PixelFormat.Format32bppArgb);
                bool ok;
                using (var g = Graphics.FromImage(printed))
                {
                    IntPtr hdc = g.GetHdc();
                    try
                    {
                        ok = Win32Native.PrintWindow(hwnd, hdc, Win32Native.PW_RENDERFULLCONTENT);
                    }
                    finally
                    {
                        g.ReleaseHdc(hdc);
                    }
                }

                if (ok && !IsLikelyBlankBitmap(printed))
                {
                    // Cắt bỏ viền bóng DWM vô hình nếu DWMWA_EXTENDED_FRAME_BOUNDS nằm gọn trong fullWinRect
                    var crop = Rectangle.Intersect(physRect, fullWinRect);
                    if (crop.Width > 0 && crop.Height > 0 && crop != fullWinRect)
                    {
                        var localCrop = new Rectangle(crop.X - fullWinRect.X, crop.Y - fullWinRect.Y, crop.Width, crop.Height);
                        var cropped = printed.Clone(localCrop, PixelFormat.Format24bppRgb);
                        printed.Dispose();
                        physRect = crop;
                        return cropped;
                    }
                    physRect = fullWinRect;
                    return printed;
                }
            }
            catch
            {
                // Fallback sang CopyFromScreen bên dưới
            }
            printed?.Dispose();
        }

        // Fallback CopyFromScreen: cắt gọn đúng vùng hiển thị của cửa sổ nằm trong màn hình ảo.
        var virtualScreen = SystemInformation.VirtualScreen;
        if (virtualScreen.Width > 0 && virtualScreen.Height > 0)
        {
            var clipped = Rectangle.Intersect(physRect, virtualScreen);
            if (clipped.Width > 0 && clipped.Height > 0)
                physRect = clipped;
        }
        return CaptureScreenRect(physRect);
    }

    private static Bitmap CaptureScreenRect(Rectangle rect)
    {
        try
        {
            var bmp = new Bitmap(rect.Width, rect.Height, PixelFormat.Format24bppRgb);
            using var g = Graphics.FromImage(bmp);
            g.CopyFromScreen(rect.Left, rect.Top, 0, 0, rect.Size, CopyPixelOperation.SourceCopy);
            return bmp;
        }
        catch (Exception ex)
        {
            throw new CommandException("capture_failed", "Không chụp được màn hình: " + ex.Message);
        }
    }

    private static bool IsLikelyBlankBitmap(Bitmap bmp)
    {
        // Lấy mẫu lưới 6x6 điểm để phát hiện trường hợp PrintWindow trả khung đen rỗng trên một số app DXGI
        int stepX = Math.Max(1, bmp.Width / 7);
        int stepY = Math.Max(1, bmp.Height / 7);
        for (int y = stepY; y < bmp.Height; y += stepY)
        {
            for (int x = stepX; x < bmp.Width; x += stepX)
            {
                Color c = bmp.GetPixel(x, y);
                if (c.R > 4 || c.G > 4 || c.B > 4)
                    return false;
            }
        }
        return true;
    }

    private static byte[] EncodeJpeg(Bitmap bmp)
    {
        using var ms = new MemoryStream();
        var codec = ImageCodecInfo.GetImageEncoders()
            .FirstOrDefault(c => c.FormatID == ImageFormat.Jpeg.Guid);
        if (codec is null)
        {
            bmp.Save(ms, ImageFormat.Jpeg);
            return ms.ToArray();
        }

        using var ep = new EncoderParameters(1);
        ep.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, JpegQuality);
        bmp.Save(ms, codec, ep);
        return ms.ToArray();
    }
}
