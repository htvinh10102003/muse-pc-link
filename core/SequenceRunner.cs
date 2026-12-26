using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>Điều kiện kiểm tra trạng thái giao diện (expect) trong Guarded Sequence.</summary>
public sealed record SequenceExpectSpec(
    string? ForegroundProcess,
    string? ForegroundTitleContains,
    string? TextContains,
    int TimeoutMs = 600);

/// <summary>Kết quả kiểm tra foreground khớp bước focus trước đó trong Guarded Sequence.</summary>
public sealed record ForegroundGuardState(
    bool Matched,
    long ActualHwnd,
    string? ActualProcess = null,
    string? ActualTitle = null);

/// <summary>Kết quả kiểm tra điều kiện expect trong Guarded Sequence.</summary>
public sealed record SequenceExpectCheckResult(
    bool Matched,
    string? FailureReason = null);

/// <summary>Đặc tả một bước đã kiểm tra cú pháp trong input.sequence.</summary>
public sealed record SequenceStepSpec(
    int Index,
    string Action,
    string? MappedMethod,
    JsonObject StepParams,
    int WaitMs,
    SequenceExpectSpec? Expect = null);

/// <summary>
/// Phân tích, kiểm tra chính sách từng bước và điều phối thực thi cho lệnh gộp Guarded input.sequence:
///  - Hỗ trợ action: click | type | paste | hotkey | scroll | wait | wait_ui_idle | focus | act | expect.
///  - Mỗi bước đều có thể đính kèm trường "expect": {foreground_process?, foreground_title_contains?, text_contains?, timeout_ms?}.
///  - Trước mỗi bước tự kiểm tra cửa sổ foreground vẫn khớp bước focus trước đó (nếu có); lệch -> abort ngay,
///    trả outcome partial + lý do + snapshot_text tại điểm gãy.
///  - Giới hạn tối đa 20 bước, wait tối đa 5000ms mỗi bước, tổng thời gian tối đa 40 giây.
///  - Kiểm tra Policy TỪNG bước như lệnh đơn tương ứng (cả pre-check lẫn live re-check trước mỗi bước).
/// </summary>
public static class SequenceRunner
{
    public const int MaxSteps = 20;
    public const int MaxWaitStepMs = 5000;
    public const int DefaultWaitUiIdleMs = 800;
    public const int DefaultExpectTimeoutMs = 600;
    public static readonly TimeSpan MaxTotalDuration = TimeSpan.FromSeconds(40);

    public static bool TryParseSteps(JsonObject prms, out List<SequenceStepSpec> steps, out string errorReason, int maxSteps = MaxSteps)
    {
        steps = new List<SequenceStepSpec>();
        errorReason = "";

        if (prms["steps"] is not JsonArray arr)
        {
            errorReason = "Thiếu mảng steps trong input.sequence";
            return false;
        }
        if (arr.Count == 0)
        {
            errorReason = "Mảng steps không được rỗng";
            return false;
        }
        if (arr.Count > maxSteps)
        {
            errorReason = $"Số bước vượt quá giới hạn tối đa {maxSteps} bước (nhận {arr.Count})";
            return false;
        }

        for (int i = 0; i < arr.Count; i++)
        {
            if (arr[i] is not JsonObject rawStep)
            {
                errorReason = $"Bước {i + 1}: phần tử step phải là JSON object";
                return false;
            }

            string? action = P.Str(rawStep, "action")?.Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(action))
            {
                errorReason = $"Bước {i + 1}: thiếu trường action";
                return false;
            }

            SequenceExpectSpec? inlineExpect = null;
            if (action != "expect" && rawStep["expect"] is not null)
            {
                if (rawStep["expect"] is not JsonObject expObj)
                {
                    errorReason = $"Bước {i + 1} ({action}): trường expect phải là JSON object";
                    return false;
                }
                if (!TryParseExpectObject(expObj, i, action, out inlineExpect, out errorReason))
                    return false;
            }

            var cleanParams = (JsonObject)rawStep.DeepClone();
            cleanParams.Remove("action");
            cleanParams.Remove("confirm_token");
            cleanParams.Remove("expect");

            switch (action)
            {
                case "click":
                {
                    bool hasMark = cleanParams["mark"] is not null;
                    if (hasMark)
                    {
                        if (P.Long(cleanParams, "mark") is not long mk || mk < 1)
                        {
                            errorReason = $"Bước {i + 1} (click): mark phải là số nguyên dương";
                            return false;
                        }
                    }
                    else if (P.Double(cleanParams, "x") is null || P.Double(cleanParams, "y") is null)
                    {
                        errorReason = $"Bước {i + 1} (click): thiếu tọa độ số x, y (hoặc mark)";
                        return false;
                    }

                    if (cleanParams["button"] is not null)
                    {
                        string? btn = P.Str(cleanParams, "button")?.ToLowerInvariant();
                        if (btn is not ("left" or "right" or "middle"))
                        {
                            errorReason = $"Bước {i + 1} (click): button phải là left, right hoặc middle";
                            return false;
                        }
                    }
                    if (cleanParams["hwnd"] is not null && P.Long(cleanParams, "hwnd") is null)
                    {
                        errorReason = $"Bước {i + 1} (click): hwnd phải là số nguyên";
                        return false;
                    }
                    steps.Add(new SequenceStepSpec(i, action, "input.click", cleanParams, 0, inlineExpect));
                    break;
                }

                case "type":
                {
                    if (P.Str(cleanParams, "text") is null)
                    {
                        errorReason = $"Bước {i + 1} (type): thiếu chuỗi text";
                        return false;
                    }
                    steps.Add(new SequenceStepSpec(i, action, "input.type", cleanParams, 0, inlineExpect));
                    break;
                }

                case "paste":
                {
                    if (P.Str(cleanParams, "text") is null)
                    {
                        errorReason = $"Bước {i + 1} (paste): thiếu chuỗi text";
                        return false;
                    }
                    steps.Add(new SequenceStepSpec(i, action, "input.paste", cleanParams, 0, inlineExpect));
                    break;
                }

                case "hotkey":
                {
                    var keys = P.StrList(cleanParams, "keys");
                    if (keys is null || keys.Count == 0)
                    {
                        errorReason = $"Bước {i + 1} (hotkey): thiếu danh sách phím keys";
                        return false;
                    }
                    steps.Add(new SequenceStepSpec(i, action, "input.hotkey", cleanParams, 0, inlineExpect));
                    break;
                }

                case "scroll":
                {
                    if (P.Long(cleanParams, "delta") is null)
                    {
                        errorReason = $"Bước {i + 1} (scroll): thiếu số nguyên delta";
                        return false;
                    }
                    bool hasX = cleanParams["x"] is not null;
                    bool hasY = cleanParams["y"] is not null;
                    if (hasX != hasY)
                    {
                        errorReason = $"Bước {i + 1} (scroll): phải truyền đủ cả x và y nếu chỉ định tọa độ";
                        return false;
                    }
                    if (hasX && (P.Double(cleanParams, "x") is null || P.Double(cleanParams, "y") is null))
                    {
                        errorReason = $"Bước {i + 1} (scroll): tọa độ x, y phải là số";
                        return false;
                    }
                    steps.Add(new SequenceStepSpec(i, action, "input.scroll", cleanParams, 0, inlineExpect));
                    break;
                }

                case "focus":
                {
                    if (P.Long(cleanParams, "hwnd") is not long h || h == 0)
                    {
                        errorReason = $"Bước {i + 1} (focus): thiếu hwnd hợp lệ";
                        return false;
                    }
                    steps.Add(new SequenceStepSpec(i, action, "window.focus", cleanParams, 0, inlineExpect));
                    break;
                }

                case "act":
                {
                    string? elId = P.Str(cleanParams, "element_id");
                    long? mark = P.Long(cleanParams, "mark");
                    if (string.IsNullOrWhiteSpace(elId) && (mark is null || mark.Value < 1))
                    {
                        errorReason = $"Bước {i + 1} (act): phải truyền element_id hoặc mark >= 1";
                        return false;
                    }
                    string op = (P.Str(cleanParams, "op") ?? "click").Trim().ToLowerInvariant();
                    if (op is not ("click" or "invoke" or "set_value"))
                    {
                        errorReason = $"Bước {i + 1} (act): op phải là click, invoke hoặc set_value";
                        return false;
                    }
                    if (op == "set_value" && P.Str(cleanParams, "value") is null)
                    {
                        errorReason = $"Bước {i + 1} (act): op='set_value' bắt buộc có tham số value";
                        return false;
                    }
                    steps.Add(new SequenceStepSpec(i, action, "ui.act", cleanParams, 0, inlineExpect));
                    break;
                }

                case "wait":
                {
                    if (P.Long(cleanParams, "ms") is not long ms || ms < 0 || ms > MaxWaitStepMs)
                    {
                        errorReason = $"Bước {i + 1} (wait): ms phải nằm trong khoảng 0..{MaxWaitStepMs}";
                        return false;
                    }
                    steps.Add(new SequenceStepSpec(i, action, null, cleanParams, (int)ms, inlineExpect));
                    break;
                }

                case "wait_ui_idle":
                {
                    long maxMs = DefaultWaitUiIdleMs;
                    if (cleanParams["max_ms"] is not null || cleanParams["ms"] is not null)
                    {
                        long? rawMax = P.Long(cleanParams, "max_ms") ?? P.Long(cleanParams, "ms");
                        if (rawMax is null || rawMax.Value < 0 || rawMax.Value > MaxWaitStepMs)
                        {
                            errorReason = $"Bước {i + 1} (wait_ui_idle): max_ms phải nằm trong khoảng 0..{MaxWaitStepMs}";
                            return false;
                        }
                        maxMs = rawMax.Value;
                    }
                    steps.Add(new SequenceStepSpec(i, action, null, cleanParams, (int)maxMs, inlineExpect));
                    break;
                }

                case "expect":
                {
                    JsonObject expSource = rawStep["expect"] is JsonObject nested ? nested : cleanParams;
                    if (!TryParseExpectObject(expSource, i, "expect", out var standaloneExpect, out errorReason))
                        return false;
                    steps.Add(new SequenceStepSpec(i, action, null, cleanParams, 0, standaloneExpect));
                    break;
                }

                default:
                    errorReason = $"Bước {i + 1}: action không được hỗ trợ '{action}' (hỗ trợ click, type, paste, hotkey, scroll, wait, wait_ui_idle, focus, act, expect)";
                    return false;
            }
        }

        return true;
    }

    private static bool TryParseExpectObject(
        JsonObject expObj,
        int stepIndex,
        string actionName,
        out SequenceExpectSpec? spec,
        out string errorReason)
    {
        spec = null;
        errorReason = "";

        string? fgProc = P.Str(expObj, "foreground_process")?.Trim();
        string? fgTitle = P.Str(expObj, "foreground_title_contains")?.Trim();
        string? textContains = P.Str(expObj, "text_contains")?.Trim();

        if (string.IsNullOrEmpty(fgProc) && string.IsNullOrEmpty(fgTitle) && string.IsNullOrEmpty(textContains))
        {
            errorReason = $"Bước {stepIndex + 1} ({actionName}): expect phải có ít nhất một trong foreground_process, foreground_title_contains hoặc text_contains";
            return false;
        }

        int timeoutMs = DefaultExpectTimeoutMs;
        if (expObj["timeout_ms"] is not null)
        {
            if (P.Long(expObj, "timeout_ms") is not long tms || tms < 0 || tms > MaxWaitStepMs)
            {
                errorReason = $"Bước {stepIndex + 1} ({actionName}): expect.timeout_ms phải nằm trong khoảng 0..{MaxWaitStepMs}";
                return false;
            }
            timeoutMs = (int)tms;
        }

        spec = new SequenceExpectSpec(
            ForegroundProcess: string.IsNullOrEmpty(fgProc) ? null : fgProc,
            ForegroundTitleContains: string.IsNullOrEmpty(fgTitle) ? null : fgTitle,
            TextContains: string.IsNullOrEmpty(textContains) ? null : textContains,
            TimeoutMs: timeoutMs);
        return true;
    }

    /// <summary>So khớp điều kiện expect với dữ kiện cửa sổ active hiện tại (thuần logic, test được trên Linux).</summary>
    public static SequenceExpectCheckResult EvaluateExpectSnapshot(
        SequenceExpectSpec expect,
        string? actualProcess,
        string? actualTitle,
        string? visibleText)
    {
        if (!string.IsNullOrEmpty(expect.ForegroundProcess))
        {
            string expProc = NormalizeProcessName(expect.ForegroundProcess);
            string actProc = NormalizeProcessName(actualProcess);
            if (!string.Equals(expProc, actProc, StringComparison.OrdinalIgnoreCase))
            {
                return new SequenceExpectCheckResult(
                    false,
                    $"Kỳ vọng tiến trình foreground '{expect.ForegroundProcess}' nhưng thực tế là '{actualProcess ?? "(không có)"}'.");
            }
        }

        if (!string.IsNullOrEmpty(expect.ForegroundTitleContains))
        {
            string expTitle = expect.ForegroundTitleContains.Normalize(NormalizationForm.FormC);
            string actTitle = (actualTitle ?? "").Normalize(NormalizationForm.FormC);
            if (!actTitle.Contains(expTitle, StringComparison.OrdinalIgnoreCase))
            {
                return new SequenceExpectCheckResult(
                    false,
                    $"Kỳ vọng tiêu đề cửa sổ chứa \"{expect.ForegroundTitleContains}\" nhưng thực tế là \"{actualTitle ?? ""}\".");
            }
        }

        if (!string.IsNullOrEmpty(expect.TextContains))
        {
            string expText = expect.TextContains.Normalize(NormalizationForm.FormC);
            string hay = ((actualTitle ?? "") + "\n" + (visibleText ?? "")).Normalize(NormalizationForm.FormC);
            if (!hay.Contains(expText, StringComparison.OrdinalIgnoreCase))
            {
                return new SequenceExpectCheckResult(
                    false,
                    $"Không tìm thấy nội dung kỳ vọng \"{expect.TextContains}\" trên cửa sổ đang active.");
            }
        }

        return new SequenceExpectCheckResult(true);
    }

    private static string NormalizeProcessName(string? proc)
    {
        if (string.IsNullOrWhiteSpace(proc)) return "";
        string p = proc.Trim();
        if (p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && p.Length > 4)
            p = p.Substring(0, p.Length - 4);
        return p;
    }

    public static ExecResult Execute(
        JsonObject rawSequenceParams,
        ExecContext ctx,
        PolicyEngine policy,
        Func<string, JsonObject, ExecContext, CancellationToken, ExecResult> runStep,
        Action<int, CancellationToken>? waitStep,
        Func<(bool Blocked, string Code, string Message)>? checkEnvironmentBeforeStep,
        CancellationToken ct,
        Func<long, ForegroundGuardState>? checkForegroundGuard = null,
        Action<int, CancellationToken>? waitUiIdle = null,
        Func<SequenceExpectSpec, CancellationToken, SequenceExpectCheckResult>? evaluateExpect = null,
        Func<string?>? captureBreakSnapshot = null,
        int maxSteps = MaxSteps,
        string confirmMethod = "input.sequence",
        JsonObject? confirmParams = null)
    {
        if (!TryParseSteps(rawSequenceParams, out var steps, out var parseErr, maxSteps))
            throw new CommandException("bad_params", parseErr);

        var sw = Stopwatch.StartNew();
        var stepResults = new JsonArray();
        int completed = 0;
        long? expectedForegroundHwnd = null;

        JsonObject BuildAbortResult(string reason)
        {
            var obj = BuildResultObject(stepResults, completed);
            obj["aborted"] = true;
            obj["aborted_reason"] = reason;
            if (captureBreakSnapshot is not null)
            {
                try
                {
                    string? snap = captureBreakSnapshot();
                    if (!string.IsNullOrEmpty(snap))
                        obj["snapshot_text"] = snap;
                }
                catch
                {
                    // Không làm hỏng phản hồi abort nếu đọc snapshot phụ gặp lỗi
                }
            }
            return obj;
        }

        foreach (var spec in steps)
        {
            ct.ThrowIfCancellationRequested();

            if (sw.Elapsed >= MaxTotalDuration)
            {
                const string timeoutMsg = "Chuỗi thao tác vượt quá tổng thời gian cho phép.";
                stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "not_executed", "timeout", timeoutMsg));
                string fullMsg = $"Bước {spec.Index + 1} ({spec.Action}): {timeoutMsg}";
                return new ExecResult(
                    completed > 0 ? "partial" : "not_executed",
                    BuildAbortResult(fullMsg),
                    "timeout",
                    fullMsg);
            }

            if (checkEnvironmentBeforeStep is not null)
            {
                var envCheck = checkEnvironmentBeforeStep();
                if (envCheck.Blocked)
                {
                    // Với bước wait/wait_ui_idle, chỉ chặn cứng khi máy khóa màn hình; paused sẽ chặn ở bước thao tác kế tiếp.
                    if (spec.MappedMethod is not null || envCheck.Code == "locked")
                    {
                        stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "not_executed", envCheck.Code, envCheck.Message));
                        string fullMsg = $"Bước {spec.Index + 1} ({spec.Action}): {envCheck.Message}";
                        return new ExecResult(
                            completed > 0 ? "partial" : "not_executed",
                            BuildAbortResult(fullMsg),
                            envCheck.Code,
                            fullMsg);
                    }
                }
            }

            // Guardrail foreground: nếu trước đó đã có bước focus(hwnd), mọi bước tiếp theo (trừ bước focus mới)
            // bắt buộc cửa sổ foreground vẫn thuộc đúng mục tiêu đó; nếu popup lạ cướp focus -> abort ngay.
            if (expectedForegroundHwnd is long expFg && expFg != 0 &&
                spec.Action != "focus" &&
                checkForegroundGuard is not null)
            {
                var fgState = checkForegroundGuard(expFg);
                if (!fgState.Matched)
                {
                    string actualDesc = string.IsNullOrEmpty(fgState.ActualProcess)
                        ? $"hwnd={fgState.ActualHwnd}"
                        : $"hwnd={fgState.ActualHwnd} ({fgState.ActualProcess}: \"{fgState.ActualTitle ?? ""}\")";
                    string guardMsg = $"Cửa sổ foreground đã lệch khỏi hwnd={expFg} sang {actualDesc}; đã hủy các bước còn lại.";
                    stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "not_executed", "foreground_mismatch", guardMsg));
                    string fullMsg = $"Bước {spec.Index + 1} ({spec.Action}): {guardMsg}";
                    return new ExecResult(
                        completed > 0 ? "partial" : "not_executed",
                        BuildAbortResult(fullMsg),
                        "foreground_mismatch",
                        fullMsg);
                }
            }

            if (spec.Action == "wait")
            {
                long remainingMs = (long)(MaxTotalDuration - sw.Elapsed).TotalMilliseconds;
                if (spec.WaitMs > remainingMs)
                {
                    int partialWait = (int)Math.Max(0, remainingMs);
                    if (partialWait > 0)
                        (waitStep ?? DefaultWait)(partialWait, ct);

                    const string timeoutMsg = "Bước wait vượt quá tổng thời gian còn lại của chuỗi thao tác.";
                    stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "not_executed", "timeout", timeoutMsg));
                    string fullMsg = $"Bước {spec.Index + 1} (wait): {timeoutMsg}";
                    return new ExecResult(
                        completed > 0 ? "partial" : "not_executed",
                        BuildAbortResult(fullMsg),
                        "timeout",
                        fullMsg);
                }

                if (spec.WaitMs > 0)
                    (waitStep ?? DefaultWait)(spec.WaitMs, ct);

                if (!CheckInlineExpectOrAbort(spec, evaluateExpect, stepResults, completed, stepAlreadyRan: false, BuildAbortResult, ct, out var abortWaitRes))
                    return abortWaitRes!;

                stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "done"));
                completed++;
                continue;
            }

            if (spec.Action == "wait_ui_idle")
            {
                int maxWait = (int)Math.Min(spec.WaitMs, Math.Max(0L, (long)(MaxTotalDuration - sw.Elapsed).TotalMilliseconds));
                if (maxWait > 0)
                {
                    if (waitUiIdle is not null)
                        waitUiIdle(maxWait, ct);
                    else
                        (waitStep ?? DefaultWait)(Math.Min(maxWait, 50), ct);
                }

                if (!CheckInlineExpectOrAbort(spec, evaluateExpect, stepResults, completed, stepAlreadyRan: false, BuildAbortResult, ct, out var abortIdleRes))
                    return abortIdleRes!;

                stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "done"));
                completed++;
                continue;
            }

            if (spec.Action == "expect")
            {
                if (!CheckInlineExpectOrAbort(spec, evaluateExpect, stepResults, completed, stepAlreadyRan: false, BuildAbortResult, ct, out var abortExpRes))
                    return abortExpRes!;

                stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "done"));
                completed++;
                continue;
            }

            // Kiểm tra lại Policy ngay trước khi chạy bước này (bắt trường hợp bước trước vừa focus sang terminal/ô mật khẩu/cửa sổ cấm).
            PolicyDecision liveDecision = policy.Evaluate(spec.MappedMethod!, spec.StepParams);
            if (liveDecision.Decision == Decision.Deny)
            {
                string denyCode = liveDecision.Code is "bad_params" or "unknown_method" or "target_elevated"
                    ? liveDecision.Code
                    : "policy_denied";
                stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "not_executed", denyCode, liveDecision.Reason));
                string fullMsg = $"Bước {spec.Index + 1} ({spec.Action}): {liveDecision.Reason}";
                return new ExecResult(
                    completed > 0 ? "partial" : "not_executed",
                    BuildAbortResult(fullMsg),
                    denyCode,
                    fullMsg);
            }

            if (liveDecision.Decision == Decision.Confirm && !ctx.ConfirmedByUser)
            {
                string desc = $"Bước {spec.Index + 1} ({spec.Action}): {liveDecision.DescriptionVi ?? liveDecision.Reason}";
                if (ctx.ConfirmStore is null)
                {
                    stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "not_executed", "policy_denied", desc));
                    return new ExecResult(
                        completed > 0 ? "partial" : "not_executed",
                        BuildAbortResult(desc),
                        "policy_denied",
                        desc);
                }

                // macro.run truyền confirmMethod/confirmParams riêng để token gắn với tên + băm nội dung macro,
                // không dùng lại được nếu macro đã bị sửa sau khi người dùng xác nhận.
                var issued = ctx.ConfirmStore.Issue(confirmMethod, confirmParams ?? rawSequenceParams);
                var confirmRes = new JsonObject
                {
                    ["description"] = desc,
                    ["confirm_token"] = issued.Token,
                    ["expires_at"] = issued.ExpiresAt.ToUnixTimeSeconds(),
                    ["machine"] = Environment.MachineName,
                    ["target_machine"] = Environment.MachineName,
                    ["step_index"] = spec.Index,
                    ["completed"] = completed,
                    ["steps"] = stepResults,
                };
                return new ExecResult("need_confirm", confirmRes);
            }

            // Tắt piggyback snapshot trên từng bước lẻ để chỉ chụp snapshot_text 1 lần ở cuối sequence (hoặc tại điểm gãy).
            var stepRunParams = (JsonObject)spec.StepParams.DeepClone();
            stepRunParams["snapshot"] = false;

            ExecResult stepExec;
            try
            {
                stepExec = runStep(spec.MappedMethod!, stepRunParams, ctx, ct);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (CommandException ce)
            {
                stepResults.Add(MakeStepRecord(spec.Index, spec.Action, ce.Outcome, ce.Code, ce.Message));
                string seqOutcome = (completed > 0 || ce.Outcome == "partial") ? "partial" : ce.Outcome;
                string fullMsg = $"Bước {spec.Index + 1} ({spec.Action}): {ce.Message}";
                return new ExecResult(
                    seqOutcome,
                    BuildAbortResult(fullMsg),
                    ce.Code,
                    fullMsg);
            }
            catch (Exception ex)
            {
                stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "unknown", "internal", ex.Message));
                string fullMsg = $"Bước {spec.Index + 1} ({spec.Action}): {ex.Message}";
                return new ExecResult(
                    completed > 0 ? "partial" : "unknown",
                    BuildAbortResult(fullMsg),
                    "internal",
                    fullMsg);
            }

            if (stepExec.ErrorCode is not null || stepExec.Outcome != "done")
            {
                string errCode = stepExec.ErrorCode ?? "step_failed";
                string errMsg = stepExec.ErrorMessage ?? errCode;
                stepResults.Add(MakeStepRecord(spec.Index, spec.Action, stepExec.Outcome, errCode, errMsg));
                string seqOutcome = (completed > 0 || stepExec.Outcome == "partial") ? "partial" : stepExec.Outcome;
                string fullMsg = $"Bước {spec.Index + 1} ({spec.Action}): {errMsg}";
                return new ExecResult(
                    seqOutcome,
                    BuildAbortResult(fullMsg),
                    errCode,
                    fullMsg);
            }

            if (spec.Action == "focus" && P.Long(spec.StepParams, "hwnd") is long focusedHwnd && focusedHwnd != 0)
            {
                expectedForegroundHwnd = focusedHwnd;
            }

            // Kiểm tra inline expect sau khi bước này đã thực thi xong
            if (!CheckInlineExpectOrAbort(spec, evaluateExpect, stepResults, completed + 1, stepAlreadyRan: true, BuildAbortResult, ct, out var abortPostStepRes))
                return abortPostStepRes!;

            stepResults.Add(MakeStepRecord(spec.Index, spec.Action, "done"));
            completed++;
        }

        return ExecResult.Done(BuildResultObject(stepResults, completed));
    }

    private static bool CheckInlineExpectOrAbort(
        SequenceStepSpec spec,
        Func<SequenceExpectSpec, CancellationToken, SequenceExpectCheckResult>? evaluateExpect,
        JsonArray stepResults,
        int completedCountIfRan,
        bool stepAlreadyRan,
        Func<string, JsonObject> buildAbortResult,
        CancellationToken ct,
        out ExecResult? abortResult)
    {
        abortResult = null;
        if (spec.Expect is null || evaluateExpect is null)
            return true;

        var check = evaluateExpect(spec.Expect, ct);
        if (check.Matched)
            return true;

        string reason = string.IsNullOrWhiteSpace(check.FailureReason)
            ? "Điều kiện expect không thỏa mãn."
            : check.FailureReason!;
        string stepOutcome = stepAlreadyRan ? "partial" : "not_executed";
        stepResults.Add(MakeStepRecord(spec.Index, spec.Action, stepOutcome, "expect_failed", reason));

        string fullMsg = $"Bước {spec.Index + 1} ({spec.Action}): {reason}";
        string overallOutcome = (completedCountIfRan > 0 || stepAlreadyRan) ? "partial" : "not_executed";
        abortResult = new ExecResult(
            overallOutcome,
            buildAbortResult(fullMsg),
            "expect_failed",
            fullMsg);
        return false;
    }

    private static void DefaultWait(int ms, CancellationToken ct)
    {
        if (ms <= 0) return;
        if (ct.WaitHandle.WaitOne(ms))
            ct.ThrowIfCancellationRequested();
    }

    private static JsonObject MakeStepRecord(int index, string action, string outcome, string? errCode = null, string? errMsg = null)
    {
        var rec = new JsonObject
        {
            ["index"] = index,
            ["action"] = action,
            ["outcome"] = outcome,
        };
        if (errCode is not null)
        {
            rec["error"] = new JsonObject
            {
                ["code"] = errCode,
                ["message"] = errMsg ?? errCode,
            };
        }
        return rec;
    }

    private static JsonObject BuildResultObject(JsonArray steps, int completed) => new()
    {
        ["steps"] = steps,
        ["completed"] = completed,
    };
}
