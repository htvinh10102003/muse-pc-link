using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace MusePcAgent.Core;

/// <summary>Một macro đã lưu: tên, mô tả và chuỗi bước theo đúng định dạng steps của input.sequence.</summary>
public sealed record MacroDefinition(string Name, string Description, JsonArray Steps, DateTimeOffset UpdatedUtc)
{
    public int StepCount => Steps.Count;
}

/// <summary>
/// Kho macro phía Agent: lưu trong 1 file JSON (macros.json) trong thư mục dữ liệu của app
/// (cạnh exe, cùng nơi với config/nhật ký — thư mục này đã bị chặn truy cập qua lệnh file.*).
/// Tên macro chỉ là khóa trong JSON, không bao giờ dùng làm đường dẫn file; vẫn validate chặt
/// để chặn path traversal và tên dành riêng của Windows nếu sau này đổi cách lưu.
/// Giới hạn: tối đa 50 bước/macro, steps tối đa 256 KB JSON, tối đa 100 macro.
/// </summary>
public sealed class MacroStore
{
    public const int MaxSteps = 50;
    public const int MaxMacros = 100;
    public const int MaxNameLength = 64;
    public const int MaxDescriptionLength = 500;
    public const int MaxStepsJsonBytes = 256 * 1024;

    private static readonly Regex NameRegex = new(
        @"^[\p{L}\p{N}][\p{L}\p{N} _.\-]{0,63}$",
        RegexOptions.Compiled);

    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "con", "prn", "aux", "nul",
        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    };

    private readonly string _path;
    private readonly IClock _clock;
    private readonly object _lock = new();

    public MacroStore(string path, IClock clock)
    {
        _path = path;
        _clock = clock;
    }

    public string FilePath => _path;

    /// <summary>Kiểm tra tên macro an toàn. Trả về tên đã cắt khoảng trắng, hoặc null + lý do lỗi.</summary>
    public static string? ValidateName(string? rawName, out string error)
    {
        error = "";
        string name = (rawName ?? "").Trim();
        if (name.Length == 0)
        {
            error = "Thiếu tên macro (name).";
            return null;
        }
        if (name.Length > MaxNameLength)
        {
            error = $"Tên macro tối đa {MaxNameLength} ký tự.";
            return null;
        }
        if (name.Contains("..") || name.IndexOfAny(new[] { '/', '\\', ':', '*', '?', '"', '<', '>', '|', '\0' }) >= 0 ||
            name.EndsWith('.') || name.EndsWith(' '))
        {
            error = "Tên macro chứa ký tự không an toàn (không dùng /, \\, .., : * ? \" < > |).";
            return null;
        }
        if (!NameRegex.IsMatch(name))
        {
            error = "Tên macro chỉ gồm chữ, số, khoảng trắng, gạch ngang, gạch dưới và dấu chấm; phải bắt đầu bằng chữ hoặc số.";
            return null;
        }
        string baseName = name.Split('.')[0];
        if (ReservedNames.Contains(baseName))
        {
            error = "Tên macro trùng tên dành riêng của Windows (" + baseName + ").";
            return null;
        }
        return name;
    }

    /// <summary>
    /// Kiểm tra steps của macro: mảng 1..50 bước, đúng cú pháp input.sequence, tổng kích thước JSON trong giới hạn.
    /// Chỉ kiểm cú pháp/giới hạn khi lưu; policy từng bước được kiểm khi chạy (macro.run),
    /// vì ngữ cảnh cửa sổ lúc chạy mới quyết định allow/confirm/deny.
    /// </summary>
    public static bool ValidateSteps(JsonNode? stepsNode, out JsonArray steps, out string error)
    {
        steps = new JsonArray();
        error = "";
        if (stepsNode is not JsonArray arr)
        {
            error = "Thiếu mảng steps (chuỗi bước như input.sequence).";
            return false;
        }
        if (arr.Count == 0)
        {
            error = "Macro phải có ít nhất 1 bước.";
            return false;
        }
        if (arr.Count > MaxSteps)
        {
            error = $"Macro tối đa {MaxSteps} bước (nhận {arr.Count}).";
            return false;
        }
        string json = arr.ToJsonString();
        if (Encoding.UTF8.GetByteCount(json) > MaxStepsJsonBytes)
        {
            error = $"Steps của macro vượt quá giới hạn {MaxStepsJsonBytes / 1024} KB JSON.";
            return false;
        }

        var wrapper = new JsonObject { ["steps"] = arr.DeepClone() };
        if (!SequenceRunner.TryParseSteps(wrapper, out _, out var parseErr, MaxSteps))
        {
            error = parseErr;
            return false;
        }

        // Lưu bản sao sạch: bỏ confirm_token lỡ dính trong từng bước (token chỉ dùng 1 lần, không lưu).
        steps = (JsonArray)arr.DeepClone();
        foreach (var item in steps)
            if (item is JsonObject stepObj)
                stepObj.Remove("confirm_token");
        return true;
    }

    public IReadOnlyList<MacroDefinition> List()
    {
        lock (_lock)
        {
            return LoadAll().Values
                .OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
    }

    public MacroDefinition? Get(string name)
    {
        lock (_lock)
        {
            return LoadAll().TryGetValue(name, out var macro) ? Clone(macro) : null;
        }
    }

    /// <summary>Lưu (hoặc ghi đè) macro. Trả về true nếu ghi đè macro đã có.</summary>
    public bool Save(string name, string description, JsonArray steps)
    {
        lock (_lock)
        {
            var all = LoadAll();
            bool overwritten = all.ContainsKey(name);
            if (!overwritten && all.Count >= MaxMacros)
                throw new CommandException("bad_params", $"Đã đạt giới hạn {MaxMacros} macro; hãy xóa bớt bằng macro.delete.");
            all[name] = new MacroDefinition(name, description, (JsonArray)steps.DeepClone(), _clock.UtcNow);
            SaveAll(all);
            return overwritten;
        }
    }

    public bool Delete(string name)
    {
        lock (_lock)
        {
            var all = LoadAll();
            if (!all.Remove(name)) return false;
            SaveAll(all);
            return true;
        }
    }

    /// <summary>Băm nội dung steps để gắn confirm_token với đúng bản macro đã được người dùng xác nhận.</summary>
    public static string StepsHash(JsonArray steps) =>
        Hashing.Sha256Hex(CanonicalJson.Serialize(steps));

    private static MacroDefinition Clone(MacroDefinition m) =>
        m with { Steps = (JsonArray)m.Steps.DeepClone() };

    private Dictionary<string, MacroDefinition> LoadAll()
    {
        var result = new Dictionary<string, MacroDefinition>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(_path)) return result;

        JsonObject root;
        try
        {
            root = JsonNode.Parse(File.ReadAllText(_path, Encoding.UTF8)) as JsonObject
                   ?? throw new InvalidDataException("macros.json không phải JSON object.");
        }
        catch (Exception ex) when (ex is not CommandException)
        {
            throw new CommandException("macro_store_corrupt",
                "File macro (macros.json) bị hỏng, không đọc được: " + ex.Message);
        }

        if (root["macros"] is not JsonArray arr) return result;
        foreach (var item in arr)
        {
            if (item is not JsonObject o) continue;
            string? name = P.Str(o, "name");
            if (ValidateName(name, out _) is not string validName) continue;
            if (!ValidateSteps(o["steps"], out var steps, out _)) continue;
            string description = P.Str(o, "description") ?? "";
            if (description.Length > MaxDescriptionLength)
                description = description.Substring(0, MaxDescriptionLength);
            DateTimeOffset updated = DateTimeOffset.MinValue;
            if (P.Str(o, "updated_utc") is string ts)
                DateTimeOffset.TryParse(ts, out updated);
            result[validName] = new MacroDefinition(validName, description, steps, updated);
        }
        return result;
    }

    private void SaveAll(Dictionary<string, MacroDefinition> all)
    {
        var arr = new JsonArray();
        foreach (var m in all.Values.OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase))
        {
            arr.Add(new JsonObject
            {
                ["name"] = m.Name,
                ["description"] = m.Description,
                ["steps"] = m.Steps.DeepClone(),
                ["updated_utc"] = m.UpdatedUtc.ToString("O"),
            });
        }
        var root = new JsonObject { ["version"] = 1, ["macros"] = arr };
        string? dir = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        string tmp = _path + ".tmp";
        File.WriteAllText(tmp, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
        File.Move(tmp, _path, overwrite: true);
    }
}
