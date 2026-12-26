namespace MusePcAgent.Core;

/// <summary>Hình chữ nhật nguyên thuần (không phụ thuộc System.Drawing để chạy đa nền tảng trong Core).</summary>
public readonly record struct IntRect(int X, int Y, int W, int H)
{
    public int Right => X + W;
    public int Bottom => Y + H;
    public int CenterX => X + W / 2;
    public int CenterY => Y + H / 2;
}

/// <summary>
/// Quy đổi hai chiều giữa tọa độ màn hình vật lý và tọa độ ảnh chụp JPEG đã thu nhỏ (screen.capture / ui.find / input.click).
/// Tách thuần ở Core để kiểm thử chính xác ở nhiều mức DPI (100%, 125%, 150%, 200%) và kích thước max_width (320..1920).
/// </summary>
public static class CaptureCoordinateMapper
{
    public const int LegacyDefaultMaxWidth = 1280;
    public const int DefaultMaxWidth = 1024;
    public const int MinMaxWidth = 320;
    public const int MaxMaxWidth = 1920;

    /// <summary>Hợp nhất khung cửa sổ chính với các popup/menu/owned window cùng tiến trình đang hiển thị.</summary>
    public static IntRect ComputeUnionRect(IntRect mainRect, IEnumerable<IntRect>? popupRects, IntRect? screenBounds = null)
    {
        int left = mainRect.X;
        int top = mainRect.Y;
        int right = mainRect.Right;
        int bottom = mainRect.Bottom;

        if (popupRects is not null)
        {
            foreach (var p in popupRects)
            {
                if (p.W <= 0 || p.H <= 0) continue;
                left = Math.Min(left, p.X);
                top = Math.Min(top, p.Y);
                right = Math.Max(right, p.Right);
                bottom = Math.Max(bottom, p.Bottom);
            }
        }

        if (screenBounds is IntRect clip && clip.W > 0 && clip.H > 0)
        {
            int cx1 = Math.Max(left, clip.X);
            int cy1 = Math.Max(top, clip.Y);
            int cx2 = Math.Min(right, clip.Right);
            int cy2 = Math.Min(bottom, clip.Bottom);
            if (cx2 > cx1 && cy2 > cy1)
                return new IntRect(cx1, cy1, cx2 - cx1, cy2 - cy1);
        }

        return new IntRect(left, top, Math.Max(0, right - left), Math.Max(0, bottom - top));
    }

    public static int NormalizeMaxWidth(long? rawMaxWidth)
    {
        if (rawMaxWidth is null)
            return DefaultMaxWidth;
        if (rawMaxWidth.Value <= 0)
            throw new CommandException("bad_params", "max_width phải là số nguyên dương (320..1920).");
        return (int)Math.Clamp(rawMaxWidth.Value, MinMaxWidth, MaxMaxWidth);
    }

    public static (int OutWidth, int OutHeight) ComputeOutputSize(int srcWidth, int srcHeight, int maxWidth = DefaultMaxWidth)
    {
        if (srcWidth <= 0 || srcHeight <= 0)
            throw new ArgumentOutOfRangeException(nameof(srcWidth), "Kích thước ảnh nguồn phải dương.");

        int limit = Math.Clamp(maxWidth, MinMaxWidth, MaxMaxWidth);
        int longSide = Math.Max(srcWidth, srcHeight);
        double ratio = longSide > limit ? (double)limit / longSide : 1.0;
        int outW = Math.Max(1, (int)Math.Round(srcWidth * ratio));
        int outH = Math.Max(1, (int)Math.Round(srcHeight * ratio));
        return (outW, outH);
    }

    public static (int PhysX, int PhysY) ImagePointToPhysical(
        IntRect capturePhysRect,
        int imageWidth,
        int imageHeight,
        double imgX,
        double imgY)
    {
        if (imageWidth <= 0 || imageHeight <= 0 || capturePhysRect.W <= 0 || capturePhysRect.H <= 0)
            throw new CommandException("capture_failed", "Thông tin kích thước ảnh chụp không hợp lệ.");

        if (imgX < 0 || imgY < 0 || imgX > imageWidth || imgY > imageHeight)
        {
            throw new CommandException("bad_params",
                $"Tọa độ ({imgX}, {imgY}) nằm ngoài kích thước ảnh chụp ({imageWidth}x{imageHeight}).");
        }

        double scaleX = (double)capturePhysRect.W / imageWidth;
        double scaleY = (double)capturePhysRect.H / imageHeight;

        int physX = capturePhysRect.X + (int)Math.Round(imgX * scaleX);
        int physY = capturePhysRect.Y + (int)Math.Round(imgY * scaleY);

        physX = Math.Clamp(physX, capturePhysRect.X, Math.Max(capturePhysRect.X, capturePhysRect.Right - 1));
        physY = Math.Clamp(physY, capturePhysRect.Y, Math.Max(capturePhysRect.Y, capturePhysRect.Bottom - 1));
        return (physX, physY);
    }

    public static bool TryPhysicalPointToImage(
        IntRect capturePhysRect,
        int imageWidth,
        int imageHeight,
        int physX,
        int physY,
        out int imgX,
        out int imgY)
    {
        imgX = 0;
        imgY = 0;
        if (capturePhysRect.W <= 0 || capturePhysRect.H <= 0 || imageWidth <= 0 || imageHeight <= 0)
            return false;

        if (physX < capturePhysRect.X || physX >= capturePhysRect.Right ||
            physY < capturePhysRect.Y || physY >= capturePhysRect.Bottom)
        {
            return false;
        }

        imgX = Math.Clamp(
            (int)Math.Round((physX - capturePhysRect.X) * (double)imageWidth / capturePhysRect.W),
            0,
            imageWidth - 1);
        imgY = Math.Clamp(
            (int)Math.Round((physY - capturePhysRect.Y) * (double)imageHeight / capturePhysRect.H),
            0,
            imageHeight - 1);
        return true;
    }

    public static bool TryPhysicalRectToImage(
        IntRect capturePhysRect,
        int imageWidth,
        int imageHeight,
        IntRect elementPhysRect,
        out IntRect clippedPhysRect,
        out IntRect rectCapture,
        out (int X, int Y) centerCapture)
    {
        clippedPhysRect = default;
        rectCapture = default;
        centerCapture = default;

        if (capturePhysRect.W <= 0 || capturePhysRect.H <= 0 || imageWidth <= 0 || imageHeight <= 0)
            return false;
        if (elementPhysRect.W <= 0 || elementPhysRect.H <= 0)
            return false;

        int ix1 = Math.Max(capturePhysRect.X, elementPhysRect.X);
        int iy1 = Math.Max(capturePhysRect.Y, elementPhysRect.Y);
        int ix2 = Math.Min(capturePhysRect.Right, elementPhysRect.Right);
        int iy2 = Math.Min(capturePhysRect.Bottom, elementPhysRect.Bottom);

        if (ix2 <= ix1 || iy2 <= iy1)
            return false;

        clippedPhysRect = new IntRect(ix1, iy1, ix2 - ix1, iy2 - iy1);

        int rx1 = Math.Clamp(
            (int)Math.Round((ix1 - capturePhysRect.X) * (double)imageWidth / capturePhysRect.W),
            0,
            imageWidth - 1);
        int ry1 = Math.Clamp(
            (int)Math.Round((iy1 - capturePhysRect.Y) * (double)imageHeight / capturePhysRect.H),
            0,
            imageHeight - 1);
        int rx2 = Math.Clamp(
            (int)Math.Round((ix2 - capturePhysRect.X) * (double)imageWidth / capturePhysRect.W),
            rx1 + 1,
            imageWidth);
        int ry2 = Math.Clamp(
            (int)Math.Round((iy2 - capturePhysRect.Y) * (double)imageHeight / capturePhysRect.H),
            ry1 + 1,
            imageHeight);

        rectCapture = new IntRect(rx1, ry1, rx2 - rx1, ry2 - ry1);

        int cx = Math.Clamp(
            (int)Math.Round((clippedPhysRect.CenterX - capturePhysRect.X) * (double)imageWidth / capturePhysRect.W),
            0,
            imageWidth - 1);
        int cy = Math.Clamp(
            (int)Math.Round((clippedPhysRect.CenterY - capturePhysRect.Y) * (double)imageHeight / capturePhysRect.H),
            0,
            imageHeight - 1);
        centerCapture = (cx, cy);
        return true;
    }
}
