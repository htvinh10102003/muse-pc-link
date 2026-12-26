using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>Chuẩn hóa mã tham chiếu phần tử UIA/OCR (chấp nhận cả "e12" lẫn "#e12", "o5" lẫn "#o5").</summary>
public static class UiRefUtil
{
    public static string NormalizeId(string? rawId)
    {
        if (string.IsNullOrWhiteSpace(rawId)) return "";
        string s = rawId.Trim();
        if (s.StartsWith('#')) s = s.Substring(1).Trim();
        return s;
    }
}

/// <summary>Mô hình node giao diện trung gian độc lập nền tảng để lọc Semantic Flatten, xuất Compact DSL và kiểm thử trên Linux.</summary>
public sealed class UiRawNode
{
    public string Name { get; init; } = "";
    public string AutomationId { get; init; } = "";
    public string HelpText { get; init; } = "";
    public string ControlType { get; init; } = "Unknown";
    public IntRect Rect { get; init; }
    public bool Enabled { get; init; } = true;
    public bool IsOffscreen { get; init; }
    public bool IsPassword { get; init; }
    public string? Value { get; init; }
    public bool IsInteractivePattern { get; init; }
    public int[] RuntimeId { get; init; } = Array.Empty<int>();
    public List<UiRawNode> Children { get; init; } = new();
}

/// <summary>
/// Xây dựng kết quả ui.tree ở 2 mức chi tiết (semantic mặc định 150 node vs full 300 node)
/// và 2 định dạng (json tương thích ngược vs compact text DSL tiết kiệm ~75-85% token).
/// </summary>
public static class UiTreeFormatter
{
    public const int DefaultSemanticMaxNodes = 150;
    public const int FullDetailMaxNodes = 300;
    public const int DefaultActionSnapshotMaxLines = 60;
    private const int SemanticMaxStaticTextLength = 140;
    private const int CompactMaxValueLength = 60;

    private static readonly HashSet<string> InteractiveTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Button", "SplitButton", "Edit", "CheckBox", "RadioButton", "ComboBox",
        "Hyperlink", "MenuItem", "TabItem", "ListItem", "TreeItem", "DataItem",
        "Slider", "Spinner", "ScrollBar", "Document",
    };

    private static readonly HashSet<string> InputControlTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Edit", "ComboBox", "CheckBox", "RadioButton", "Document", "Slider", "Spinner",
    };

    private static readonly HashSet<string> StaticTextTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Text", "Header", "HeaderItem", "StatusBar", "ToolTip", "TitleBar",
    };

    private static readonly HashSet<string> GenericContainerTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Pane", "Group", "Custom", "Unknown",
    };

    public static bool IsInteractiveControlType(string? controlType) =>
        !string.IsNullOrEmpty(controlType) && InteractiveTypes.Contains(controlType);

    public static bool IsGenericContainerControlType(string? controlType) =>
        string.IsNullOrEmpty(controlType) || GenericContainerTypes.Contains(controlType);

    public static string NormalizeDetail(string? rawDetail)
    {
        if (string.IsNullOrWhiteSpace(rawDetail)) return "semantic";
        string d = rawDetail.Trim().ToLowerInvariant();
        return d switch
        {
            "semantic" or "default" => "semantic",
            "full" => "full",
            _ => throw new CommandException("bad_params", "Tham số detail phải là 'semantic' (mặc định) hoặc 'full'."),
        };
    }

    public static string NormalizeFormat(string? rawFormat)
    {
        if (string.IsNullOrWhiteSpace(rawFormat)) return "json";
        string f = rawFormat.Trim().ToLowerInvariant();
        return f switch
        {
            "json" => "json",
            "compact" => "compact",
            _ => throw new CommandException("bad_params", "Tham số format phải là 'json' (mặc định) hoặc 'compact'."),
        };
    }

    public static (JsonObject? RootJson, string? CompactText, int NodeCount, bool Truncated) Build(
        UiRawNode? rawRoot,
        string detail,
        string format,
        Func<UiRawNode, string> registerNodeId,
        int? maxNodesOverride = null)
    {
        string normDetail = NormalizeDetail(detail);
        string normFormat = NormalizeFormat(format);
        int maxNodes = maxNodesOverride ?? (normDetail == "full" ? FullDetailMaxNodes : DefaultSemanticMaxNodes);

        if (rawRoot is null)
            return (null, normFormat == "compact" ? "" : null, 0, false);

        if (normDetail == "full")
        {
            var prunedRoot = PruneFullLegacy(rawRoot, isRoot: true);
            if (prunedRoot is null)
                return (null, normFormat == "compact" ? "" : null, 0, false);

            int count = 0;
            bool truncated = false;
            if (normFormat == "compact")
            {
                var lines = new List<string>(Math.Min(maxNodes, 64));
                CollectCompactRecursive(prunedRoot, maxNodes, registerNodeId, lines, ref count, ref truncated);
                return (null, string.Join("\n", lines), count, truncated);
            }
            else
            {
                var rootObj = SerializeJsonRecursive(prunedRoot, maxNodes, registerNodeId, ref count, ref truncated);
                return (rootObj, null, count, truncated);
            }
        }
        else
        {
            // Semantic Flatten: chỉ giữ phần tử tương tác + static text ngắn có nội dung, bỏ container rỗng/offscreen.
            var flatNodes = new List<UiRawNode>(Math.Min(maxNodes, 64));
            bool truncated = false;
            CollectSemanticFlat(rawRoot, isRoot: true, maxNodes: maxNodes, flatNodes, ref truncated);

            if (normFormat == "compact")
            {
                var lines = new List<string>(flatNodes.Count);
                foreach (var n in flatNodes)
                {
                    string id = registerNodeId(n);
                    lines.Add(FormatCompactNode(id, n));
                }
                return (null, string.Join("\n", lines), flatNodes.Count, truncated);
            }
            else
            {
                // Giữ cấu trúc root JSON tương thích ngược nhưng children đã được flatten ngữ nghĩa gọn nhẹ.
                int count = 0;
                if (maxNodes <= 0)
                    return (null, null, 0, flatNodes.Count > 0);

                string rootId = registerNodeId(rawRoot);
                count++;
                var childArr = new JsonArray();
                foreach (var item in flatNodes)
                {
                    if (count >= maxNodes)
                    {
                        truncated = true;
                        break;
                    }
                    count++;
                    string itemId = registerNodeId(item);
                    childArr.Add(MakeLeafJson(itemId, item));
                }

                var rootObj = new JsonObject
                {
                    ["id"] = rootId,
                    ["name"] = rawRoot.Name,
                    ["control_type"] = rawRoot.ControlType,
                    ["rect"] = RectToJson(rawRoot.Rect),
                    ["enabled"] = rawRoot.Enabled,
                };
                if (!rawRoot.IsPassword && !string.IsNullOrEmpty(rawRoot.Value))
                    rootObj["value"] = rawRoot.Value;
                rootObj["children"] = childArr;
                return (rootObj, null, count, truncated);
            }
        }
    }

    public static string FormatCompactNode(string id, UiRawNode n)
    {
        string displayName = n.Name;
        if (string.IsNullOrWhiteSpace(displayName) && !string.IsNullOrWhiteSpace(n.HelpText))
            displayName = n.HelpText;

        return FormatCompactLine(
            id: id,
            controlType: n.ControlType,
            name: displayName,
            rect: n.Rect,
            value: n.Value,
            isPassword: n.IsPassword,
            enabled: n.Enabled,
            automationId: n.AutomationId);
    }

    /// <summary>Xuất 1 dòng Compact Text DSL chuẩn: #e12 [Button] "Gửi" @(820,640)</summary>
    public static string FormatCompactLine(
        string id,
        string controlType,
        string? name,
        IntRect rect,
        string? value = null,
        bool isPassword = false,
        bool enabled = true,
        string? automationId = null)
    {
        string cleanId = UiRefUtil.NormalizeId(id);
        string typeTag = string.IsNullOrWhiteSpace(controlType) ? "Unknown" : controlType.Trim();
        string cleanName = EscapeSingleLine(name, SemanticMaxStaticTextLength);

        var sb = new StringBuilder(96);
        sb.Append('#').Append(cleanId)
          .Append(" [").Append(typeTag).Append("] ")
          .Append('"').Append(cleanName).Append('"');

        if (cleanName.Length == 0 && !string.IsNullOrWhiteSpace(automationId))
        {
            sb.Append(" id=\"").Append(EscapeSingleLine(automationId, 48)).Append('"');
        }

        if (isPassword)
        {
            sb.Append(" pwd");
        }
        else if (!string.IsNullOrWhiteSpace(value))
        {
            string cleanVal = EscapeSingleLine(value, CompactMaxValueLength);
            if (cleanVal.Length > 0 && !string.Equals(cleanVal, cleanName, StringComparison.Ordinal))
                sb.Append(" val=\"").Append(cleanVal).Append('"');
        }

        if (!enabled)
            sb.Append(" disabled");

        sb.Append(" @(")
          .Append(rect.CenterX.ToString(CultureInfo.InvariantCulture))
          .Append(',')
          .Append(rect.CenterY.ToString(CultureInfo.InvariantCulture))
          .Append(')');

        return sb.ToString();
    }

    private static string EscapeSingleLine(string? s, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(s)) return "";
        string clean = CanonicalJson.SanitizeString(s).Trim();
        var sb = new StringBuilder(Math.Min(clean.Length, maxLen + 4));
        bool prevSpace = false;
        foreach (char ch in clean)
        {
            if (ch is '\r' or '\n' or '\t')
            {
                if (!prevSpace) { sb.Append(' '); prevSpace = true; }
                continue;
            }
            prevSpace = false;
            if (ch == '"') sb.Append('\'');
            else if (ch >= 0x20) sb.Append(ch);

            if (sb.Length >= maxLen)
            {
                sb.Append('…');
                break;
            }
        }
        return sb.ToString().Trim();
    }

    private static void CollectSemanticFlat(
        UiRawNode node,
        bool isRoot,
        int maxNodes,
        List<UiRawNode> acc,
        ref bool truncated)
    {
        if (acc.Count >= maxNodes)
        {
            truncated = true;
            return;
        }

        bool validVisibleBox = !node.IsOffscreen && node.Rect.W > 0 && node.Rect.H > 0;
        if (!isRoot && validVisibleBox && ShouldKeepSemanticNode(node, out var normalizedNode))
        {
            acc.Add(normalizedNode);
            if (acc.Count >= maxNodes)
            {
                if (node.Children.Count > 0)
                    truncated = true;
                return;
            }
        }

        foreach (var child in node.Children)
        {
            if (acc.Count >= maxNodes)
            {
                truncated = true;
                return;
            }
            CollectSemanticFlat(child, isRoot: false, maxNodes: maxNodes, acc, ref truncated);
        }
    }

    private static bool ShouldKeepSemanticNode(UiRawNode node, out UiRawNode normalized)
    {
        normalized = node;
        string name = node.Name.Trim();
        string help = node.HelpText.Trim();
        string autoId = node.AutomationId.Trim();
        string val = node.IsPassword ? "" : (node.Value?.Trim() ?? "");

        bool interactiveType = IsInteractiveControlType(node.ControlType);
        bool interactive = interactiveType || (node.IsInteractivePattern && !IsGenericContainerControlType(node.ControlType));

        if (interactive)
        {
            // Giữ ô nhập/checkbox kể cả khi chưa có nhãn; với nút/mục danh sách yêu cầu có nhãn hoặc AutomationId/HelpText hoặc kích thước hợp lý.
            bool hasAnyIdentity = name.Length > 0 || help.Length > 0 || autoId.Length > 0 || val.Length > 0;
            if (hasAnyIdentity || InputControlTypes.Contains(node.ControlType))
            {
                if (name.Length == 0 && help.Length > 0)
                {
                    normalized = CloneLeafWithName(node, TruncateText(help, SemanticMaxStaticTextLength));
                }
                else if (name.Length > SemanticMaxStaticTextLength)
                {
                    normalized = CloneLeafWithName(node, TruncateText(name, SemanticMaxStaticTextLength));
                }
                return true;
            }
        }

        // Static text ngắn có nội dung hiển thị thực sự
        if (StaticTextTypes.Contains(node.ControlType))
        {
            string text = name.Length > 0 ? name : val;
            if (text.Length > 0)
            {
                normalized = CloneLeafWithName(node, TruncateText(text, SemanticMaxStaticTextLength));
                return true;
            }
        }

        return false;
    }

    private static UiRawNode CloneLeafWithName(UiRawNode src, string newName) => new()
    {
        Name = newName,
        AutomationId = src.AutomationId,
        HelpText = src.HelpText,
        ControlType = src.ControlType,
        Rect = src.Rect,
        Enabled = src.Enabled,
        IsOffscreen = src.IsOffscreen,
        IsPassword = src.IsPassword,
        Value = src.Value,
        IsInteractivePattern = src.IsInteractivePattern,
        RuntimeId = src.RuntimeId,
        Children = new List<UiRawNode>(),
    };

    private static string TruncateText(string s, int maxLen) =>
        s.Length <= maxLen ? s : s.Substring(0, maxLen) + "…";

    private static UiRawNode? PruneFullLegacy(UiRawNode node, bool isRoot)
    {
        if (!isRoot && node.IsOffscreen && (node.Rect.W <= 0 || node.Rect.H <= 0))
            return null;

        var keptChildren = new List<UiRawNode>();
        foreach (var ch in node.Children)
        {
            var prunedChild = PruneFullLegacy(ch, isRoot: false);
            if (prunedChild is not null)
                keptChildren.Add(prunedChild);
        }

        if (!isRoot)
        {
            if (node.IsOffscreen && keptChildren.Count == 0 && string.IsNullOrEmpty(node.Name) && string.IsNullOrEmpty(node.Value))
                return null;

            bool generic = IsGenericContainerControlType(node.ControlType);
            if (generic && string.IsNullOrEmpty(node.Name) && string.IsNullOrEmpty(node.Value) && keptChildren.Count == 0)
                return null;
            if (generic && string.IsNullOrEmpty(node.Name) && string.IsNullOrEmpty(node.Value) && keptChildren.Count == 1)
                return keptChildren[0];
        }

        return new UiRawNode
        {
            Name = node.Name,
            AutomationId = node.AutomationId,
            HelpText = node.HelpText,
            ControlType = node.ControlType,
            Rect = node.Rect,
            Enabled = node.Enabled,
            IsOffscreen = node.IsOffscreen,
            IsPassword = node.IsPassword,
            Value = node.Value,
            IsInteractivePattern = node.IsInteractivePattern,
            RuntimeId = node.RuntimeId,
            Children = keptChildren,
        };
    }

    private static void CollectCompactRecursive(
        UiRawNode node,
        int maxNodes,
        Func<UiRawNode, string> registerNodeId,
        List<string> lines,
        ref int count,
        ref bool truncated)
    {
        if (count >= maxNodes)
        {
            truncated = true;
            return;
        }
        count++;
        string id = registerNodeId(node);
        lines.Add(FormatCompactNode(id, node));

        foreach (var ch in node.Children)
        {
            if (count >= maxNodes)
            {
                truncated = true;
                return;
            }
            CollectCompactRecursive(ch, maxNodes, registerNodeId, lines, ref count, ref truncated);
        }
    }

    private static JsonObject? SerializeJsonRecursive(
        UiRawNode node,
        int maxNodes,
        Func<UiRawNode, string> registerNodeId,
        ref int count,
        ref bool truncated)
    {
        if (count >= maxNodes)
        {
            truncated = true;
            return null;
        }

        count++;
        string id = registerNodeId(node);
        var childArr = new JsonArray();
        foreach (var child in node.Children)
        {
            if (count >= maxNodes)
            {
                truncated = true;
                break;
            }
            var cj = SerializeJsonRecursive(child, maxNodes, registerNodeId, ref count, ref truncated);
            if (cj is not null) childArr.Add(cj);
        }

        var obj = new JsonObject
        {
            ["id"] = id,
            ["name"] = node.Name,
            ["control_type"] = node.ControlType,
            ["rect"] = RectToJson(node.Rect),
            ["enabled"] = node.Enabled,
        };
        if (!node.IsPassword && node.Value is not null)
            obj["value"] = node.Value;
        obj["children"] = childArr;
        return obj;
    }

    private static JsonObject MakeLeafJson(string id, UiRawNode node)
    {
        var obj = new JsonObject
        {
            ["id"] = id,
            ["name"] = node.Name,
            ["control_type"] = node.ControlType,
            ["rect"] = RectToJson(node.Rect),
            ["enabled"] = node.Enabled,
        };
        if (!node.IsPassword && !string.IsNullOrEmpty(node.Value))
            obj["value"] = node.Value;
        obj["children"] = new JsonArray();
        return obj;
    }

    private static JsonObject RectToJson(IntRect r) => new()
    {
        ["x"] = r.X,
        ["y"] = r.Y,
        ["w"] = r.W,
        ["h"] = r.H,
    };
}

/// <summary>Chấm điểm và giới hạn kết quả cho ui.find (mặc định tối đa 5 kết quả khớp nhất, trần 20).</summary>
public static class UiFindRanker
{
    public const int DefaultMaxResults = 5;
    public const int MaxResultsCeiling = 20;

    public static int NormalizeMaxResults(long? rawMaxResults)
    {
        if (rawMaxResults is null)
            return DefaultMaxResults;
        if (rawMaxResults.Value <= 0)
            throw new CommandException("bad_params", "max_results phải là số nguyên dương (1..20).");
        return (int)Math.Clamp(rawMaxResults.Value, 1L, MaxResultsCeiling);
    }

    public static int ScoreMatch(
        string query,
        string? name,
        string? value,
        string? automationId,
        string? helpText,
        string? controlType,
        bool isPassword)
    {
        if (string.IsNullOrWhiteSpace(query)) return 0;
        string q = query.Trim().Normalize(NormalizationForm.FormC);
        string qAscii = ElementNameClassifier.StripDiacritics(q);

        string n = (name ?? "").Trim().Normalize(NormalizationForm.FormC);
        string h = (helpText ?? "").Trim().Normalize(NormalizationForm.FormC);
        string a = (automationId ?? "").Trim().Normalize(NormalizationForm.FormC);
        string v = isPassword ? "" : (value ?? "").Trim().Normalize(NormalizationForm.FormC);

        bool interactive = UiTreeFormatter.IsInteractiveControlType(controlType);
        int bonus = interactive ? 140 : 0;

        int ScoreField(string text, int baseExact, int basePrefix, int baseContains)
        {
            if (text.Length == 0) return 0;
            int lenBonus = Math.Max(0, 50 - text.Length / 2);
            if (string.Equals(text, q, StringComparison.OrdinalIgnoreCase))
                return baseExact + bonus + lenBonus;
            if (text.StartsWith(q, StringComparison.OrdinalIgnoreCase))
                return basePrefix + bonus + lenBonus;
            if (text.Contains(q, StringComparison.OrdinalIgnoreCase))
                return baseContains + bonus + lenBonus;

            if (qAscii.Length >= 2)
            {
                string tAscii = ElementNameClassifier.StripDiacritics(text);
                if (string.Equals(tAscii, qAscii, StringComparison.OrdinalIgnoreCase))
                    return baseExact - 40 + bonus + lenBonus;
                if (tAscii.Contains(qAscii, StringComparison.OrdinalIgnoreCase))
                    return baseContains - 40 + bonus + lenBonus;
            }
            return 0;
        }

        int best = ScoreField(n, 900, 700, 520);
        best = Math.Max(best, ScoreField(h, 680, 540, 420));
        best = Math.Max(best, ScoreField(a, 640, 500, 390));
        best = Math.Max(best, ScoreField(v, 580, 460, 350));
        return best;
    }
}

/// <summary>Kiểm chứng phần tử còn sống và phát hiện stale_ref cho ui.act.</summary>
public static class UiActVerifier
{
    public const string StaleRefHintVi = "Hãy gọi lại ui.tree (format='compact'), ui.find hoặc ui.ocr để lấy snapshot mới.";

    public sealed record SnapshotTargetInfo(
        string ElementId,
        string Name,
        string ControlType,
        bool IsPassword,
        long Hwnd,
        int Pid,
        IntRect SnapshotRect,
        bool IsOcr);

    public sealed record LiveElementState(
        bool WindowAlive,
        int CurrentPid,
        bool WindowMinimized,
        bool ElementAlive,
        string LiveName,
        bool LiveIsPassword,
        IntRect LiveRect);

    public static (IntRect EffectiveRect, string EffectiveName) VerifyOrThrow(
        string requestedRef,
        string op,
        SnapshotTargetInfo? snapshot,
        LiveElementState live,
        bool confirmedByUser,
        JsonNode? freshSnapshotHint = null)
    {
        if (snapshot is null)
        {
            throw MakeStale(
                $"Tham chiếu '{requestedRef}' không tồn tại hoặc đã hết hạn 5 phút. {StaleRefHintVi}",
                freshSnapshotHint);
        }

        if (!live.WindowAlive)
            throw MakeStale($"Cửa sổ chứa phần tử '{snapshot.ElementId}' đã đóng. {StaleRefHintVi}", freshSnapshotHint);

        if (live.CurrentPid != snapshot.Pid)
            throw MakeStale($"Cửa sổ đích của '{snapshot.ElementId}' đã đổi tiến trình. {StaleRefHintVi}", freshSnapshotHint);

        if (live.WindowMinimized)
            throw MakeStale($"Cửa sổ chứa '{snapshot.ElementId}' đang bị thu nhỏ (minimized). Hãy focus cửa sổ và lấy snapshot mới.", freshSnapshotHint);

        if (!live.ElementAlive)
            throw MakeStale($"Phần tử '{snapshot.ElementId}' không còn tồn tại trên giao diện. {StaleRefHintVi}", freshSnapshotHint);

        if (snapshot.IsPassword || live.LiveIsPassword)
            throw new CommandException("policy_denied", "Không được thao tác vào ô mật khẩu.");

        string snapName = snapshot.Name.Trim();
        string liveName = live.LiveName.Trim();

        // Nếu cả snapshot lẫn live đều có tên mà tên mới đổi hẳn (không chứa nhau) -> phần tử tại vị trí/ID đó đã bị thay thế
        if (!snapshot.IsOcr && snapName.Length > 0 && liveName.Length > 0 &&
            !string.Equals(snapName, liveName, StringComparison.OrdinalIgnoreCase) &&
            !liveName.Contains(snapName, StringComparison.OrdinalIgnoreCase) &&
            !snapName.Contains(liveName, StringComparison.OrdinalIgnoreCase))
        {
            throw MakeStale(
                $"Phần tử '{snapshot.ElementId}' đã đổi nhãn từ \"{snapName}\" sang \"{liveName}\". {StaleRefHintVi}",
                freshSnapshotHint);
        }

        string effectiveName = liveName.Length > 0 ? liveName : snapName;
        if (!confirmedByUser && ElementNameClassifier.IsMoneyOrDelete(effectiveName, out var kw))
        {
            throw new CommandException(
                "policy_denied",
                $"Phần tử \"{effectiveName}\" chứa từ khóa nhạy cảm ({kw}) và cần xác nhận của người dùng.");
        }

        IntRect rect = live.LiveRect;
        if (op == "click" && (rect.W <= 0 || rect.H <= 0))
            throw MakeStale($"Phần tử '{snapshot.ElementId}' không còn vùng hiển thị hợp lệ trên màn hình. {StaleRefHintVi}", freshSnapshotHint);

        return (rect, effectiveName);
    }

    public static CommandException MakeStale(string message, JsonNode? freshSnapshot = null)
    {
        JsonObject? payload = null;
        if (freshSnapshot is not null)
        {
            payload = new JsonObject
            {
                ["hint"] = StaleRefHintVi,
                ["snapshot_text"] = freshSnapshot.DeepClone(),
            };
        }
        return new CommandException("stale_ref", message, "not_executed", payload);
    }
}

/// <summary>
/// Hạ mẫu ảnh về lưới xám 32x32 (1024 ô) và so sánh độ lệch sáng trung bình từng ô (Perceptual Tile Diff):
///  - Bỏ qua nhiễu nhẹ do con trỏ soạn thảo nhấp nháy, đồng hồ nhảy giây hoặc hiệu ứng mờ Mica/Acrylic.
///  - Nếu &lt; 1% số ô thay đổi (&lt;= 10/1024 ô lệch quá ngưỡng sáng) -> unchanged = true.
/// </summary>
public static class TilePerceptualDiff
{
    public const int GridSide = 32;
    public const int GridCells = GridSide * GridSide; // 1024
    public const int DefaultTileLuminanceDelta = 10;
    public const double UnchangedMaxRatio = 0.01; // < 1% ô thay đổi

    public readonly record struct DiffSummary(bool Unchanged, int ChangedTiles, double DiffRatio);

    /// <summary>Tính lưới xám 32x32 từ bộ đệm pixel BGR24 hoặc BGRA32 (LockBits).</summary>
    public static byte[] ComputeGridFromBgr(
        ReadOnlySpan<byte> buffer,
        int width,
        int height,
        int stride,
        int bytesPerPixel)
    {
        if (width <= 0 || height <= 0)
            throw new ArgumentOutOfRangeException(nameof(width), "Kích thước ảnh phải dương.");
        if (bytesPerPixel < 3)
            throw new ArgumentOutOfRangeException(nameof(bytesPerPixel), "Hỗ trợ tối thiểu 24bpp (3 byte/pixel).");

        var grid = new byte[GridCells];

        for (int ty = 0; ty < GridSide; ty++)
        {
            int y0 = ty * height / GridSide;
            int y1 = Math.Max(y0 + 1, (ty + 1) * height / GridSide);
            y1 = Math.Min(height, y1);
            int stepY = Math.Max(1, (y1 - y0) / 4);

            for (int tx = 0; tx < GridSide; tx++)
            {
                int x0 = tx * width / GridSide;
                int x1 = Math.Max(x0 + 1, (tx + 1) * width / GridSide);
                x1 = Math.Min(width, x1);
                int stepX = Math.Max(1, (x1 - x0) / 4);

                long sumLum = 0;
                int samples = 0;

                for (int y = y0; y < y1; y += stepY)
                {
                    int rowOffset = y * stride;
                    for (int x = x0; x < x1; x += stepX)
                    {
                        int idx = rowOffset + x * bytesPerPixel;
                        if (idx + 2 >= buffer.Length) continue;
                        byte b = buffer[idx];
                        byte g = buffer[idx + 1];
                        byte r = buffer[idx + 2];
                        sumLum += (r * 77 + g * 150 + b * 29) >> 8;
                        samples++;
                    }
                }

                grid[ty * GridSide + tx] = samples > 0 ? (byte)Math.Clamp(sumLum / samples, 0, 255) : (byte)0;
            }
        }

        return grid;
    }

    public static DiffSummary Compare(
        ReadOnlySpan<byte> previousGrid,
        ReadOnlySpan<byte> currentGrid,
        int tileDeltaThreshold = DefaultTileLuminanceDelta)
    {
        if (previousGrid.Length != GridCells || currentGrid.Length != GridCells)
            return new DiffSummary(Unchanged: false, ChangedTiles: GridCells, DiffRatio: 1.0);

        int changed = 0;
        for (int i = 0; i < GridCells; i++)
        {
            if (Math.Abs(currentGrid[i] - previousGrid[i]) > tileDeltaThreshold)
                changed++;
        }

        double ratio = (double)changed / GridCells;
        return new DiffSummary(
            Unchanged: ratio < UnchangedMaxRatio,
            ChangedTiles: changed,
            DiffRatio: Math.Round(ratio, 4));
    }
}

/// <summary>Lọc, khử trùng IoU và xếp hạng tối đa 50 phần tử Set-of-Mark (SoM) cho screen.capture(include_elements=true).</summary>
public static class SoMCandidateSelector
{
    public const int MaxMarks = 50;
    public const int MinBoxSidePx = 8;
    public const double MaxBoxAreaFraction = 0.55;

    public sealed record Candidate(
        string ElementId,
        string Name,
        string ControlType,
        bool IsPassword,
        IntRect PhysicalRect,
        IntRect CaptureRect,
        (int X, int Y) CaptureCenter);

    public sealed record MarkedElement(
        int Mark,
        Candidate Item);

    public static List<MarkedElement> SelectTopMarks(
        IReadOnlyList<Candidate> candidates,
        int imageWidth,
        int imageHeight,
        int maxMarks = MaxMarks)
    {
        if (candidates.Count == 0 || imageWidth <= 0 || imageHeight <= 0 || maxMarks <= 0)
            return new List<MarkedElement>();

        double imgArea = (double)imageWidth * imageHeight;
        var scored = new List<(Candidate Item, int Score)>();

        foreach (var c in candidates)
        {
            if (c.CaptureRect.W < MinBoxSidePx || c.CaptureRect.H < MinBoxSidePx)
                continue;

            double boxArea = (double)c.CaptureRect.W * c.CaptureRect.H;
            if (boxArea > imgArea * MaxBoxAreaFraction)
                continue;

            bool interactive = UiTreeFormatter.IsInteractiveControlType(c.ControlType);
            bool hasName = !string.IsNullOrWhiteSpace(c.Name);
            bool generic = UiTreeFormatter.IsGenericContainerControlType(c.ControlType);
            if (generic && !hasName)
                continue;

            int score = 0;
            if (interactive && hasName) score = 300;
            else if (interactive) score = 220;
            else if (string.Equals(c.ControlType, "OcrText", StringComparison.OrdinalIgnoreCase)) score = 160;
            else if (hasName && !generic) score = 150;
            else score = 80;

            scored.Add((c, score));
        }

        // Ưu tiên điểm cao hơn; nếu bằng điểm ưu tiên thứ tự từ trên xuống dưới, trái sang phải
        var ordered = scored
            .OrderByDescending(s => s.Score)
            .ThenBy(s => s.Item.CaptureRect.Y)
            .ThenBy(s => s.Item.CaptureRect.X)
            .ToList();

        var selected = new List<Candidate>(Math.Min(maxMarks, ordered.Count));
        foreach (var (item, _) in ordered)
        {
            if (selected.Count >= maxMarks)
                break;

            bool duplicate = false;
            foreach (var kept in selected)
            {
                if (ComputeIoU(kept.CaptureRect, item.CaptureRect) > 0.78)
                {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate)
                selected.Add(item);
        }

        // Đánh số mark 1..N theo thứ tự đọc tự nhiên (trên -> dưới, trái -> phải) để AI dễ nhìn trên ảnh
        var visualOrder = selected
            .OrderBy(c => c.CaptureRect.Y / 16)
            .ThenBy(c => c.CaptureRect.X)
            .ToList();

        var result = new List<MarkedElement>(visualOrder.Count);
        for (int i = 0; i < visualOrder.Count; i++)
            result.Add(new MarkedElement(i + 1, visualOrder[i]));

        return result;
    }

    public static double ComputeIoU(IntRect a, IntRect b)
    {
        int ix1 = Math.Max(a.X, b.X);
        int iy1 = Math.Max(a.Y, b.Y);
        int ix2 = Math.Min(a.Right, b.Right);
        int iy2 = Math.Min(a.Bottom, b.Bottom);
        if (ix2 <= ix1 || iy2 <= iy1) return 0.0;

        double inter = (double)(ix2 - ix1) * (iy2 - iy1);
        double union = (double)a.W * a.H + (double)b.W * b.H - inter;
        return union <= 0 ? 0.0 : inter / union;
    }
}
