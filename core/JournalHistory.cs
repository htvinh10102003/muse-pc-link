using System.Text;
using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>
/// Một dòng lịch sử phiên để hiển thị trong app: CHỈ thời gian, tên lệnh và trạng thái kết quả.
/// Tuyệt đối không mang theo params/nội dung nhạy cảm từ nhật ký.
/// </summary>
public sealed record JournalEntry(
    DateTimeOffset TimeUtc,
    string Method,
    string Status,
    string? Outcome = null,
    string? ErrorCode = null);

/// <summary>
/// Đọc nhật ký audit hiện có (logs/audit-YYYYMMDD.log) thành lịch sử phiên gần đây.
/// Gộp các sự kiện intent/result/deny/need_confirm theo id lệnh thành 1 dòng duy nhất;
/// kèm sự kiện mở/kết thúc phiên. Dòng hỏng bị bỏ qua, không làm hỏng cả danh sách.
/// </summary>
public static class JournalHistory
{
    private const int MaxLinesScanned = 4000;

    public static IReadOnlyList<JournalEntry> ParseLines(IEnumerable<string> lines, int maxEntries = 200)
    {
        var order = new List<string>();
        var byId = new Dictionary<string, JournalEntry>(StringComparer.Ordinal);
        var standalone = new List<JournalEntry>();

        void Upsert(string id, JournalEntry entry)
        {
            if (!byId.ContainsKey(id)) order.Add(id);
            // Giữ thời gian của sự kiện đầu tiên (intent), cập nhật trạng thái mới nhất.
            byId[id] = byId.TryGetValue(id, out var old)
                ? entry with { TimeUtc = old.TimeUtc }
                : entry;
        }

        foreach (var raw in lines)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            JsonObject? rec;
            try { rec = JsonNode.Parse(raw) as JsonObject; }
            catch { continue; }
            if (rec is null) continue;

            string? evt = P.Str(rec, "event");
            if (string.IsNullOrEmpty(evt)) continue;
            if (!TryParseTime(P.Str(rec, "ts"), out var time)) continue;
            string? id = P.Str(rec, "id");
            string? method = P.Str(rec, "method");

            switch (evt)
            {
                case "intent" when id is not null && method is not null:
                    Upsert(id, new JournalEntry(time, method, "running"));
                    break;
                case "result" when id is not null && method is not null:
                {
                    string status = P.Str(rec, "status") ?? "";
                    string? outcome = P.Str(rec, "outcome");
                    string display = status == "ok"
                        ? (outcome == "need_confirm" ? "need_confirm" : "done")
                        : "error";
                    Upsert(id, new JournalEntry(time, method, display, outcome, P.Str(rec, "error_code")));
                    break;
                }
                case "deny" when id is not null && method is not null:
                    Upsert(id, new JournalEntry(time, method, "denied"));
                    break;
                case "need_confirm" when id is not null && method is not null:
                    Upsert(id, new JournalEntry(time, method, "need_confirm"));
                    break;
                case "auth_fail" when method is not null:
                    standalone.Add(new JournalEntry(time, method, "auth_fail", ErrorCode: P.Str(rec, "code")));
                    break;
                case "session_open":
                    standalone.Add(new JournalEntry(time, "session_open", "done"));
                    break;
                case "session_end":
                    standalone.Add(new JournalEntry(time, "session_end", "done", Outcome: P.Str(rec, "reason")));
                    break;
                case "emergency_stop":
                    standalone.Add(new JournalEntry(time, "emergency_stop", "done"));
                    break;
            }
        }

        var all = new List<JournalEntry>();
        foreach (var id in order) all.Add(byId[id]);
        all.AddRange(standalone);
        all.Sort((a, b) => a.TimeUtc.CompareTo(b.TimeUtc));
        if (all.Count > maxEntries)
            all.RemoveRange(0, all.Count - maxEntries);
        all.Reverse(); // mới nhất lên đầu
        return all;
    }

    /// <summary>Đọc các file audit gần nhất trong thư mục nhật ký (mới nhất trước khi quét giới hạn dòng).</summary>
    public static IReadOnlyList<JournalEntry> ReadRecent(string logsDirectory, int maxEntries = 200)
    {
        try
        {
            if (!Directory.Exists(logsDirectory)) return Array.Empty<JournalEntry>();
            var files = Directory.GetFiles(logsDirectory, "audit-*.log");
            Array.Sort(files, StringComparer.Ordinal);

            // Lấy tối đa MaxLinesScanned dòng cuối cùng, giữ đúng thứ tự thời gian.
            var tail = new List<string>();
            for (int f = files.Length - 1; f >= 0 && tail.Count < MaxLinesScanned; f--)
            {
                string[] fileLines;
                try { fileLines = File.ReadAllLines(files[f], Encoding.UTF8); }
                catch { continue; }
                int take = Math.Min(fileLines.Length, MaxLinesScanned - tail.Count);
                var chunk = new List<string>(take);
                for (int i = fileLines.Length - take; i < fileLines.Length; i++)
                    chunk.Add(fileLines[i]);
                chunk.AddRange(tail);
                tail = chunk;
            }
            return ParseLines(tail, maxEntries);
        }
        catch
        {
            return Array.Empty<JournalEntry>();
        }
    }

    private static bool TryParseTime(string? ts, out DateTimeOffset time)
    {
        time = default;
        if (string.IsNullOrEmpty(ts)) return false;
        return DateTimeOffset.TryParse(ts, out time);
    }
}
