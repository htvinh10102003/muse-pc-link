using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>Một màn hình vật lý: index theo thứ tự Agent liệt kê, bounds pixel vật lý trên virtual screen.</summary>
public sealed record MonitorInfo(int Index, int X, int Y, int Width, int Height, bool Primary, int? ScalingPercent)
{
    public JsonObject ToJson() => new()
    {
        ["index"] = Index,
        ["bounds"] = new JsonObject { ["x"] = X, ["y"] = Y, ["w"] = Width, ["h"] = Height },
        ["primary"] = Primary,
        ["scaling_percent"] = ScalingPercent,
    };
}

/// <summary>
/// Đa màn hình + crop cho screen.capture (v1.3.0), logic thuần test được:
///  - monitor_index: chọn màn hình theo index trong system.status.monitors (mặc định màn hình chính).
///  - crop_rect {x,y,w,h}: vùng cắt theo tọa độ pixel VẬT LÝ tương đối với góc trên-trái của
///    màn hình được chọn (mặc định màn hình chính). Ngoài biên màn hình -> lỗi rõ, không tự kẹp.
///  - hwnd không dùng chung với monitor_index/crop_rect.
/// </summary>
public static class CaptureGeometry
{
    public sealed record ResolvedCapture(
        MonitorInfo Monitor, int X, int Y, int Width, int Height,
        bool IsCrop, (int X, int Y, int W, int H)? CropRect)
    {
        public JsonObject RectJson() => new()
        {
            ["x"] = X, ["y"] = Y, ["w"] = Width, ["h"] = Height,
        };
    }

    /// <summary>Đọc crop_rect từ params; null nếu không truyền. Sai định dạng -> error.</summary>
    public static (int X, int Y, int W, int H)? TryParseCropRect(JsonObject prms, out string error)
    {
        error = "";
        if (prms["crop_rect"] is null) return null;
        if (prms["crop_rect"] is not JsonObject o)
        {
            error = "crop_rect phải là object {x, y, w, h} (tọa độ pixel vật lý tương đối với màn hình được chọn).";
            return null;
        }
        long? x = P.Long(o, "x"), y = P.Long(o, "y"), w = P.Long(o, "w"), h = P.Long(o, "h");
        if (x is null || y is null || w is null || h is null)
        {
            error = "crop_rect cần đủ x, y, w, h là số nguyên.";
            return null;
        }
        if (x < 0 || y < 0 || w <= 0 || h <= 0 || x > int.MaxValue || y > int.MaxValue ||
            w > int.MaxValue || h > int.MaxValue)
        {
            error = "crop_rect không hợp lệ: x,y >= 0 và w,h > 0 (pixel vật lý).";
            return null;
        }
        return ((int)x, (int)y, (int)w, (int)h);
    }

    /// <summary>
    /// Giải monitor_index + crop_rect thành vùng chụp tuyệt đối trên virtual screen.
    /// Trả null + error rõ khi index ngoài danh sách hoặc crop vượt biên màn hình.
    /// </summary>
    public static ResolvedCapture? Resolve(
        IReadOnlyList<MonitorInfo> monitors, long? monitorIndex,
        (int X, int Y, int W, int H)? crop, out string error)
    {
        error = "";
        if (monitors.Count == 0)
        {
            error = "Không liệt kê được màn hình nào để chụp.";
            return null;
        }

        MonitorInfo monitor;
        if (monitorIndex is long idx)
        {
            var found = monitors.FirstOrDefault(m => m.Index == idx);
            if (found is null)
            {
                error = $"monitor_index {idx} không tồn tại (máy có {monitors.Count} màn hình, " +
                        $"index 0..{monitors.Count - 1}; xem system.status.monitors).";
                return null;
            }
            monitor = found;
        }
        else
        {
            monitor = monitors.FirstOrDefault(m => m.Primary) ?? monitors[0];
        }

        if (crop is null)
            return new ResolvedCapture(monitor, monitor.X, monitor.Y, monitor.Width, monitor.Height, false, null);

        var c = crop.Value;
        if (c.X + (long)c.W > monitor.Width || c.Y + (long)c.H > monitor.Height)
        {
            error = $"crop_rect {{x:{c.X}, y:{c.Y}, w:{c.W}, h:{c.H}}} vượt biên màn hình {monitor.Index} " +
                    $"({monitor.Width}x{monitor.Height} pixel vật lý). Hãy thu nhỏ vùng cắt hoặc chọn màn hình khác.";
            return null;
        }
        return new ResolvedCapture(
            monitor, monitor.X + c.X, monitor.Y + c.Y, c.W, c.H, true, c);
    }
}
