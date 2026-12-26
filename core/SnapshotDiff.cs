namespace MusePcAgent.Core;

/// <summary>
/// Tối ưu snapshot piggyback sau lệnh hành động (v1.2.1): cùng một cửa sổ/app và
/// giao diện thay đổi ít thì chỉ gửi dòng mới/thay đổi (diff); đổi cửa sổ/app,
/// thay đổi lớn hoặc lần đầu trong phiên thì gửi đủ (full, tối đa 60 dòng).
/// Thuần logic, không phụ thuộc Windows, để test đơn vị trên mọi nền tảng.
/// </summary>
public static class SnapshotDiff
{
    public const int MaxFullLines = 60;
    public const int DiffMaxChangedLines = 25;
    public const double DiffMaxChangedRatio = 0.40;

    public sealed record State(long Hwnd, string Process, string Title, IReadOnlyList<string> Lines);

    public sealed record Result(
        string Mode,               // "full" | "diff"
        string Text,
        int AddedCount,
        int RemovedCount,
        bool ForegroundChanged,
        State NewState);

    /// <summary>Bỏ tiền tố #eNNN/#oNNN: id đăng ký mới mỗi lần chụp, diff phải theo nội dung.</summary>
    public static string NormalizeLine(string line)
    {
        int space = line.IndexOf(' ');
        return line.StartsWith('#') && space > 0 ? line.Substring(space + 1) : line;
    }

    /// <summary>
    /// Dòng chỉ có biểu tượng không chữ (vd: #e63 [Text] "" @(x,y)): nội dung trong
    /// ngoặc kép không chứa chữ/số nào. Dòng có id= vẫn giữ vì AI có thể cần nhắm tới.
    /// </summary>
    public static bool IsIconOnlyLine(string line)
    {
        if (line.Contains(" id=\"", StringComparison.Ordinal)) return false;
        int firstQuote = line.IndexOf('"');
        if (firstQuote < 0) return false;
        int secondQuote = line.IndexOf('"', firstQuote + 1);
        if (secondQuote < 0) return false;
        string content = line.Substring(firstQuote + 1, secondQuote - firstQuote - 1);
        // val="..." có chữ/số thì không phải dòng biểu tượng thuần
        int valIdx = line.IndexOf(" val=\"", StringComparison.Ordinal);
        if (valIdx >= 0)
        {
            int valEnd = line.IndexOf('"', valIdx + 6);
            if (valEnd > valIdx)
            {
                string val = line.Substring(valIdx + 6, valEnd - valIdx - 6);
                if (val.Any(char.IsLetterOrDigit)) return false;
            }
        }
        return !content.Any(char.IsLetterOrDigit);
    }

    public static List<string> CleanLines(string? snapshotText, int maxLines = MaxFullLines)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var lines = new List<string>();
        foreach (string raw in (snapshotText ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string line = raw.TrimEnd('\r');
            if (IsIconOnlyLine(line)) continue;
            if (!seen.Add(NormalizeLine(line))) continue;
            lines.Add(line);
            if (lines.Count >= maxLines) break;
        }
        return lines;
    }

    /// <param name="requestedMode">null/"auto" tự quyết; "full" ép đủ; "diff" ép diff khi có trạng thái trước cùng cửa sổ.</param>
    public static Result Decide(
        State? previous,
        long hwnd,
        string process,
        string title,
        string? snapshotText,
        string? requestedMode = null)
    {
        var current = CleanLines(snapshotText);
        var newState = new State(hwnd, process, title, current);
        bool foregroundChanged = previous is null
            || previous.Hwnd != hwnd
            || !string.Equals(previous.Process, process, StringComparison.OrdinalIgnoreCase);

        if (previous is null || foregroundChanged)
        {
            int addedAll = current.Count;
            return new Result("full", string.Join('\n', current), addedAll, 0, foregroundChanged, newState);
        }

        var prevSet = new HashSet<string>(previous.Lines.Select(NormalizeLine), StringComparer.Ordinal);
        var curSet = new HashSet<string>(current.Select(NormalizeLine), StringComparer.Ordinal);
        var addedLines = current.Where(l => !prevSet.Contains(NormalizeLine(l))).ToList();
        int removedCount = previous.Lines.Count(l => !curSet.Contains(NormalizeLine(l)));
        int changed = addedLines.Count + removedCount;
        int baseline = Math.Max(previous.Lines.Count, current.Count);
        bool smallChange = changed < DiffMaxChangedLines
            && (baseline == 0 || changed < DiffMaxChangedRatio * baseline);

        bool wantDiff = requestedMode switch
        {
            "full" => false,
            "diff" => true,
            _ => smallChange,
        };

        if (!wantDiff)
            return new Result("full", string.Join('\n', current), addedLines.Count, removedCount, false, newState);

        var diffLines = new List<string>
        {
            $"[Window] \"{title}\" ({process})",
        };
        diffLines.AddRange(addedLines);
        return new Result("diff", string.Join('\n', diffLines), addedLines.Count, removedCount, false, newState);
    }
}
