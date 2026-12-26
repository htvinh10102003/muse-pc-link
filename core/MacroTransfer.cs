using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>
/// Xuất/nhập macro (v1.3.0): macro.export / macro.import.
///  - Export: JSON {version:1, exported_utc, macros:[{name, description, steps}]}.
///  - Import: validate từng macro như macro.save (tên an toàn, mô tả ≤500, steps 1..50 đúng cú pháp).
///    preview=true chỉ xem trước (danh sách + trùng tên + tên cuối cùng), không ghi gì.
///    Trùng tên: mode=skip (mặc định, bỏ qua) | overwrite (ghi đè — PolicyEngine bắt CONFIRM)
///    | rename (đổi thành "Tên - 2", "Tên - 3"...; hậu tố hợp lệ với ValidateName). Giới hạn tổng 100 macro kiểm trước khi ghi:
///    vượt giới hạn -> lỗi, không ghi một phần.
/// </summary>
public static class MacroTransfer
{
    public const string ModeSkip = "skip";
    public const string ModeOverwrite = "overwrite";
    public const string ModeRename = "rename";

    public sealed record ImportItem(string Name, string Description, JsonArray Steps);

    public sealed record PreviewEntry(
        string Name, string Description, int StepCount,
        bool Conflict, string Action, string FinalName);

    /// <summary>Chuẩn hóa mode nhập; null/rỗng -> skip. Mode lạ -> null + lỗi.</summary>
    public static string? NormalizeMode(string? raw, out string error)
    {
        error = "";
        string mode = (raw ?? "").Trim().ToLowerInvariant();
        if (mode.Length == 0) return ModeSkip;
        if (mode is ModeSkip or ModeOverwrite or ModeRename) return mode;
        error = "mode nhập macro phải là skip, overwrite hoặc rename (mặc định skip).";
        return null;
    }

    /// <summary>Đóng gói export cho các macro được chọn (names rỗng/null = tất cả).</summary>
    public static JsonObject BuildExport(IReadOnlyList<MacroDefinition> macros, DateTimeOffset exportedUtc)
    {
        var arr = new JsonArray();
        foreach (var m in macros.OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase))
        {
            arr.Add(new JsonObject
            {
                ["name"] = m.Name,
                ["description"] = m.Description,
                ["steps"] = m.Steps.DeepClone(),
            });
        }
        return new JsonObject
        {
            ["version"] = 1,
            ["exported_utc"] = exportedUtc.ToString("O"),
            ["macros"] = arr,
        };
    }

    /// <summary>
    /// Đọc + validate payload nhập từ params macro.import. Chấp nhận:
    /// {macros:[...]} (đúng dạng export) hoặc {data:{macros:[...]}} hoặc {data:"&lt;JSON export&gt;"}.
    /// Trả null + error nếu hỏng bất kỳ macro nào (không nhập một phần khi payload lỗi).
    /// </summary>
    public static List<ImportItem>? TryParseImport(JsonObject prms, out string error)
    {
        error = "";
        JsonNode? node = prms["macros"] is not null ? prms : prms["data"];
        if (node is JsonValue v && v.TryGetValue<string>(out var jsonText))
        {
            try { node = JsonNode.Parse(jsonText); }
            catch (Exception ex)
            {
                error = "data không phải JSON hợp lệ: " + ex.Message;
                return null;
            }
        }
        if (node is not JsonObject root || root["macros"] is not JsonArray arr)
        {
            error = "Thiếu mảng macros (dạng export: {\"macros\":[{\"name\",\"description\",\"steps\"}, ...]}).";
            return null;
        }
        if (arr.Count == 0)
        {
            error = "Danh sách macro nhập rỗng.";
            return null;
        }
        if (arr.Count > MacroStore.MaxMacros)
        {
            error = $"Một lần nhập tối đa {MacroStore.MaxMacros} macro (nhận {arr.Count}).";
            return null;
        }

        var items = new List<ImportItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < arr.Count; i++)
        {
            if (arr[i] is not JsonObject o)
            {
                error = $"Macro thứ {i + 1} trong payload không phải object.";
                return null;
            }
            string? name = MacroStore.ValidateName(P.Str(o, "name"), out var nameErr);
            if (name is null)
            {
                error = $"Macro thứ {i + 1}: {nameErr}";
                return null;
            }
            if (!seen.Add(name))
            {
                error = $"Payload nhập chứa hai macro trùng tên \"{name}\".";
                return null;
            }
            string description = P.Str(o, "description") ?? "";
            if (o["description"] is not null && P.Str(o, "description") is null)
            {
                error = $"Macro \"{name}\": description phải là chuỗi.";
                return null;
            }
            if (description.Length > MacroStore.MaxDescriptionLength)
            {
                error = $"Macro \"{name}\": description tối đa {MacroStore.MaxDescriptionLength} ký tự.";
                return null;
            }
            if (!MacroStore.ValidateSteps(o["steps"], out var steps, out var stepsErr))
            {
                error = $"Macro \"{name}\": {stepsErr}";
                return null;
            }
            items.Add(new ImportItem(name, description, steps));
        }
        return items;
    }

    /// <summary>Xem trước nhập: từng macro sẽ import/skip/overwrite/rename thành tên nào.</summary>
    public static List<PreviewEntry> Preview(
        IReadOnlyList<ImportItem> items, IReadOnlyCollection<string> existingNames, string mode)
    {
        var taken = new HashSet<string>(existingNames, StringComparer.OrdinalIgnoreCase);
        var result = new List<PreviewEntry>();
        foreach (var item in items)
        {
            bool conflict = taken.Contains(item.Name);
            string action;
            string finalName = item.Name;
            if (!conflict)
            {
                action = "import";
            }
            else if (mode == ModeOverwrite)
            {
                action = "overwrite";
            }
            else if (mode == ModeRename)
            {
                action = "rename";
                finalName = UniqueRenamed(item.Name, taken);
            }
            else
            {
                action = "skip";
            }
            if (action != "skip") taken.Add(finalName);
            result.Add(new PreviewEntry(item.Name, item.Description, item.Steps.Count, conflict, action, finalName));
        }
        return result;
    }

    private static string UniqueRenamed(string name, HashSet<string> taken)
    {
        for (int n = 2; ; n++)
        {
            string suffix = $" - {n}";
            string baseName = name.Length + suffix.Length <= MacroStore.MaxNameLength
                ? name
                : name.Substring(0, MacroStore.MaxNameLength - suffix.Length).TrimEnd();
            string candidate = baseName + suffix;
            if (!taken.Contains(candidate)) return candidate;
        }
    }

    /// <summary>
    /// Thực hiện nhập vào store theo preview. Kiểm giới hạn tổng số macro TRƯỚC khi ghi
    /// (vượt -> CommandException, không ghi gì). Trả JSON kết quả kèm danh sách từng macro.
    /// </summary>
    public static JsonObject Apply(MacroStore store, IReadOnlyList<ImportItem> items, string mode)
    {
        var existing = store.List();
        var preview = Preview(items, existing.Select(m => m.Name).ToList(), mode);
        int newCount = preview.Count(p => p.Action is "import" or "rename");
        if (existing.Count + newCount > MacroStore.MaxMacros)
        {
            throw new CommandException("bad_params",
                $"Nhập sẽ vượt giới hạn {MacroStore.MaxMacros} macro (đang có {existing.Count}, " +
                $"sẽ thêm {newCount}); hãy xóa bớt bằng macro.delete hoặc chọn mode skip/overwrite. Chưa ghi macro nào.");
        }

        var byName = items.ToDictionary(i => i.Name, StringComparer.OrdinalIgnoreCase);
        foreach (var entry in preview)
        {
            if (entry.Action == "skip") continue;
            var item = byName[entry.Name];
            store.Save(entry.FinalName, item.Description, item.Steps);
        }
        return ResultJson(preview, mode, previewOnly: false);
    }

    public static JsonObject ResultJson(IReadOnlyList<PreviewEntry> preview, string mode, bool previewOnly)
    {
        var arr = new JsonArray();
        foreach (var p in preview)
        {
            arr.Add(new JsonObject
            {
                ["name"] = p.Name,
                ["description"] = p.Description,
                ["step_count"] = p.StepCount,
                ["conflict"] = p.Conflict,
                ["action"] = p.Action,
                ["final_name"] = p.FinalName,
            });
        }
        return new JsonObject
        {
            ["preview"] = previewOnly,
            ["mode"] = mode,
            ["macros"] = arr,
            ["count"] = preview.Count,
            ["conflicts"] = preview.Count(p => p.Conflict),
            ["imported"] = preview.Count(p => p.Action == "import"),
            ["overwritten"] = preview.Count(p => p.Action == "overwrite"),
            ["renamed"] = preview.Count(p => p.Action == "rename"),
            ["skipped"] = preview.Count(p => p.Action == "skip"),
        };
    }
}
