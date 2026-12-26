using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>Lỗi khi thực thi lệnh (executor ném ra).</summary>
public sealed class CommandException : Exception
{
    public string Code { get; }
    public string Outcome { get; }
    public JsonNode? Result { get; }

    public CommandException(string code, string message, string outcome = "not_executed", JsonNode? result = null) : base(message)
    {
        Code = code; Outcome = outcome; Result = result;
    }
}

public sealed record ExecResult(string Outcome, JsonNode? Result, string? ErrorCode = null, string? ErrorMessage = null)
{
    public static ExecResult Done(JsonNode? result) => new("done", result);
}

public sealed record ExecContext(
    string SessionId,
    string SourceIp,
    bool SessionActive,
    bool ConfirmedByUser,
    ConfirmTokenStore? ConfirmStore = null,
    SessionRestrictions? Restrictions = null);

public interface ICommandExecutor
{
    ExecResult Execute(string method, JsonObject prms, ExecContext ctx, CancellationToken ct);
}

public sealed record AgentIdentity(byte[] Seed, byte[] PublicKey)
{
    public string PublicKeyBase64 => Convert.ToBase64String(PublicKey);
}

public static class TailnetUtil
{
    /// <summary>100.64.0.0/10 (CGNAT, dải Tailscale dùng cho IPv4 tailnet).</summary>
    public static bool IsTailnet(IPAddress? ip)
    {
        if (ip is null || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        return b[0] == 100 && (b[1] & 0xC0) == 64;
    }
}

/// <summary>Cấu hình cạnh exe (app tự ghi, người dùng không sửa tay).</summary>
public sealed class AgentConfig
{
    public int Port { get; set; } = 47631;
    public int IdleTimeoutMinutes { get; set; } = 60;
    public bool Autostart { get; set; } = true;
    public bool HotkeyEnabled { get; set; } = true;
    /// <summary>Giữ máy thức (không sleep) trong lúc phiên Armed. Mặc định bật; tắt được trong app.</summary>
    public bool KeepAwake { get; set; } = true;
    public bool OnboardingDone { get; set; }

    public static AgentConfig Load(string path)
    {
        try
        {
            if (!File.Exists(path)) return new AgentConfig();
            var o = JsonNode.Parse(File.ReadAllText(path, Encoding.UTF8)) as JsonObject;
            if (o is null) return new AgentConfig();
            var c = new AgentConfig();
            if (P.Long(o, "port") is long port && port is > 0 and < 65536) c.Port = (int)port;
            if (P.Long(o, "idle_timeout_minutes") is long idle && idle is >= 1 and <= 24 * 60) c.IdleTimeoutMinutes = (int)idle;
            if (P.Bool(o, "autostart") is bool a) c.Autostart = a;
            if (P.Bool(o, "hotkey_enabled") is bool h) c.HotkeyEnabled = h;
            if (P.Bool(o, "keep_awake") is bool ka) c.KeepAwake = ka;
            if (P.Bool(o, "onboarding_done") is bool d) c.OnboardingDone = d;
            return c;
        }
        catch
        {
            return new AgentConfig();
        }
    }

    public JsonObject ToJson() => new()
    {
        ["port"] = Port,
        ["idle_timeout_minutes"] = IdleTimeoutMinutes,
        ["autostart"] = Autostart,
        ["hotkey_enabled"] = HotkeyEnabled,
        ["keep_awake"] = KeepAwake,
        ["onboarding_done"] = OnboardingDone,
    };

    public void Save(string path)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, ToJson().ToJsonString(new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
    }
}

/// <summary>
/// Xử lý 1 dòng lệnh: parse -> khóa nguồn -> chống trùng -> xác thực phiên/chữ ký -> seq -> deadline ->
/// khóa màn hình -> tạm dừng -> phân quyền/xác nhận -> ghi nhật ký TRƯỚC -> thực thi (watchdog) -> ghi kết quả -> ký -> cache.
/// Thuần logic, test được trên Linux với executor/facts giả.
/// </summary>
public sealed class CommandProcessor
{
    public const int MaxLineBytes = 8 * 1024 * 1024;

    private readonly SessionManager _sessions;
    private readonly AgentIdentity _identity;
    private readonly PolicyEngine _policy;
    private readonly ICommandExecutor _executor;
    private readonly AuditLogger _audit;
    private readonly IClock _clock;
    private readonly ConfirmTokenStore _confirms;
    private readonly DedupeCache _cache;
    private readonly LockoutTracker _lockout;
    private readonly object _execLock = new();
    private CancellationTokenSource? _inflight;
    private readonly IConfirmPrompter? _confirmPrompter;
    // Một popup duyệt tại một thời điểm: lệnh CONFIRM thứ hai trong lúc popup đang chờ
    // nhận lỗi confirm_busy rõ ràng (không xếp hàng âm thầm, không hiện hai popup).
    private readonly SemaphoreSlim _confirmGate = new(1, 1);
    private CancellationTokenSource? _confirmWait;

    public event Action<string>? Notice; // thông báo cho UI (vd bị khóa nguồn)

    public CommandProcessor(SessionManager sessions, AgentIdentity identity, PolicyEngine policy, ICommandExecutor executor,
        AuditLogger audit, IClock clock, ConfirmTokenStore? confirms = null, DedupeCache? cache = null, LockoutTracker? lockout = null,
        IConfirmPrompter? confirmPrompter = null)
    {
        _confirmPrompter = confirmPrompter;
        _sessions = sessions;
        _identity = identity;
        _policy = policy;
        _executor = executor;
        _audit = audit;
        _clock = clock;
        _confirms = confirms ?? new ConfirmTokenStore(clock);
        _cache = cache ?? new DedupeCache(256);
        _lockout = lockout ?? new LockoutTracker(clock);
        _sessions.SessionEnded += _ =>
        {
            CancelInFlight();
            _confirms.Clear();
        };
    }

    public ConfirmTokenStore Confirms => _confirms;
    public LockoutTracker Lockout => _lockout;

    public void CancelInFlight()
    {
        try { Volatile.Read(ref _inflight)?.Cancel(); } catch { }
        // Phiên kết thúc/khóa máy/dừng khẩn cấp cũng đóng popup duyệt đang chờ.
        try { Volatile.Read(ref _confirmWait)?.Cancel(); } catch { }
    }

    // ---------- Kết quả ----------

    public string BuildResponse(string? id, string status, string outcome, JsonNode? result, string? errCode, string? errMsg)
    {
        var obj = new JsonObject
        {
            ["id"] = id,
            ["status"] = status,
            ["outcome"] = outcome,
            ["result"] = result,
            ["error"] = errCode is null ? null : new JsonObject { ["code"] = errCode, ["message"] = errMsg ?? errCode },
        };
        var sig = Ed25519.Sign(_identity.Seed, CanonicalJson.SerializeToUtf8(obj));
        obj["signature"] = Convert.ToBase64String(sig);
        return CanonicalJson.Serialize(obj);
    }

    private string Error(string? id, string code, string message, string outcome = "not_executed", JsonNode? result = null) =>
        BuildResponse(id, "error", outcome, result, code, message);

    private void TryAudit(string evt, JsonObject fields)
    {
        try { _audit.Write(evt, fields); } catch { /* sự kiện phụ: không chặn */ }
    }

    private string AuthFail(string ip, string? id, string? method, string code, string message)
    {
        bool nowLocked = _lockout.RecordFailure(ip);
        TryAudit("auth_fail", new JsonObject { ["src"] = ip, ["id"] = id, ["method"] = method, ["code"] = code });
        if (nowLocked)
        {
            TryAudit("lockout", new JsonObject { ["src"] = ip, ["minutes"] = (int)_lockout.LockDuration.TotalMinutes });
            Notice?.Invoke($"Đã khóa nguồn {ip} trong {(int)_lockout.LockDuration.TotalMinutes} phút vì gửi sai chữ ký nhiều lần.");
        }
        return Error(id, code, message);
    }

    // ---------- Xử lý ----------

    public string Process(string line, string sourceIp)
    {
        if (_lockout.IsLockedOut(sourceIp))
            return Error(null, "locked_out", "Nguồn này đang bị khóa tạm thời do sai chữ ký nhiều lần");

        JsonObject env;
        try
        {
            if (Encoding.UTF8.GetByteCount(line) > MaxLineBytes) return Error(null, "bad_request", "Dòng lệnh vượt quá 8MB");
            env = CanonicalJson.ParseStrict(line) as JsonObject ?? throw new FormatException("Phong bì phải là JSON object");
        }
        catch (Exception ex)
        {
            return Error(null, "bad_request", "JSON không hợp lệ: " + ex.Message);
        }

        string? id = P.Str(env, "id");
        string? method = P.Str(env, "method");
        string? sessionId = P.Str(env, "session_id");
        long? seq = P.Long(env, "seq");
        long? deadline = P.Long(env, "deadline_ms");
        byte[]? sig = B64.TryDecode(P.Str(env, "signature"));
        JsonObject prms = env["params"] as JsonObject ?? new JsonObject();

        if (string.IsNullOrEmpty(id) || id.Length > 100) return Error(null, "bad_request", "Thiếu id hợp lệ");
        if (string.IsNullOrEmpty(method) || string.IsNullOrEmpty(sessionId) || sessionId.Length > 100 || seq is null || deadline is null || sig is null)
            return Error(id, "bad_request", "Thiếu trường bắt buộc (method/session_id/seq/deadline_ms/signature)");
        if (env["params"] is not null and not JsonObject) return Error(id, "bad_request", "params phải là object");

        byte[] signed;
        try
        {
            var copy = (JsonObject)env.DeepClone();
            copy.Remove("signature");
            signed = CanonicalJson.SerializeToUtf8(copy);
        }
        catch (Exception ex)
        {
            return Error(id, "bad_request", "Không canonical hóa được: " + ex.Message);
        }

        // Chống trùng: id đã thấy -> trả kết quả cũ (sau khi xác minh chữ ký với đúng khóa đã dùng).
        if (_cache.TryGet(id, out var cached) && cached is not null)
        {
            if (cached.ClaudePublicKey is not null && Ed25519.Verify(cached.ClaudePublicKey, signed, sig))
                return cached.ResponseLine;
            return AuthFail(sourceIp, id, method, "bad_signature", "Chữ ký không hợp lệ");
        }

        _sessions.ExpireIdleIfNeeded();
        byte[] pinnedKey;
        bool sessionActive = true;
        var active = _sessions.Active;
        if (active is not null && active.Id == sessionId)
        {
            if (!Ed25519.Verify(active.ClaudePublicKey, signed, sig))
                return AuthFail(sourceIp, id, method, "bad_signature", "Chữ ký không hợp lệ");
            pinnedKey = active.ClaudePublicKey;
            if (!_sessions.CheckAndAdvanceSeq(sessionId, seq.Value))
                return Finish(id, pinnedKey, Error(id, "stale_seq", "seq phải lớn hơn seq cuối của phiên"));
        }
        else if (_sessions.TryGetEnded(sessionId, out var ended) && ended is not null)
        {
            if (!Ed25519.Verify(ended.ClaudePublicKey, signed, sig))
                return AuthFail(sourceIp, id, method, "bad_signature", "Chữ ký không hợp lệ");
            pinnedKey = ended.ClaudePublicKey;
            if (method == "system.status")
            {
                sessionActive = false; // cho phép xem trạng thái (vd biết máy đang khóa)
            }
            else if (_sessions.IsLocked)
                return Finish(id, pinnedKey, Error(id, "locked", "Máy đang khóa màn hình; chờ người dùng mở khóa và gửi mã phiên mới"));
            else
                return Finish(id, pinnedKey, Error(id, "session_ended", "Phiên đã kết thúc; hãy xin người dùng mã phiên mới"));
        }
        else
        {
            byte[]? cpk = B64.TryDecode(P.Str(env, "claude_public_key"));
            byte[]? proof = B64.TryDecode(P.Str(env, "session_proof"));
            if (cpk is null || proof is null)
                return Error(id, "session_unknown", "Phiên không tồn tại; lệnh đầu phiên phải kèm claude_public_key và session_proof");
            var r = _sessions.TryOpen(sessionId, cpk, proof, seq.Value, () => Ed25519.Verify(cpk, signed, sig));
            switch (r)
            {
                case OpenResult.Ok:
                    pinnedKey = cpk;
                    TryAudit("session_open", new JsonObject
                    {
                        ["session"] = sessionId, ["src"] = sourceIp,
                        ["claude_key_fp"] = Hashing.Sha256Hex(cpk).Substring(0, 16),
                        ["scope"] = new JsonArray((_sessions.Active?.Restrictions.ScopeFolders
                            ?? Array.Empty<string>()).Select(f => (JsonNode)JsonValue.Create(f)).ToArray()),
                        ["read_only"] = _sessions.Active?.Restrictions.ReadOnly ?? false,
                    });
                    break;
                case OpenResult.Locked:
                    return Error(id, "locked", "Máy đang khóa màn hình");
                case OpenResult.CodeExpired:
                    return Error(id, "code_expired", "Mã phiên đã hết hạn; hãy xin người dùng mã phiên mới");
                case OpenResult.CodeUsed:
                case OpenResult.NoCode:
                    return Error(id, "code_used", "Mã phiên đã được dùng hoặc không còn hiệu lực; hãy xin người dùng mã phiên mới");
                case OpenResult.BadProof:
                    return AuthFail(sourceIp, id, method, "bad_signature", "session_proof không hợp lệ (sai mã phiên?)");
                default:
                    return AuthFail(sourceIp, id, method, "bad_signature", "Chữ ký không hợp lệ");
            }
        }

        long nowMs = _clock.UtcNow.ToUnixTimeMilliseconds();
        if (deadline.Value < nowMs)
            return Finish(id, pinnedKey, Error(id, "deadline_exceeded", "Lệnh đã quá hạn deadline_ms"));

        if (_sessions.IsLocked && method != "system.status")
            return Finish(id, pinnedKey, Error(id, "locked", "Máy đang khóa màn hình"));

        if (!Methods.All.Contains(method))
            return Finish(id, pinnedKey, Error(id, "unknown_method", "Lệnh không được hỗ trợ: " + method));

        if (Methods.UiControl.Contains(method) && _sessions.IsPaused)
            return Finish(id, pinnedKey, Error(id, "paused", "Người dùng đang thao tác chuột/phím; Agent tạm dừng. Thử lại sau vài giây."));

        // ---- Phân quyền ----
        // Giới hạn phiên (scope/chỉ đọc) lấy từ phiên đang chạy; system.status luôn đọc được
        // để AI biết mình đang bị giới hạn thế nào (kết quả kèm scope/read_only).
        var restrictions = _sessions.Active?.Restrictions;
        PolicyDecision decision;
        try { decision = method == "system.status" ? PolicyDecision.Allow() : _policy.Evaluate(method, prms, restrictions); }
        catch (Exception ex) { decision = PolicyDecision.Deny("policy_denied", "Không kiểm tra được quyền (từ chối an toàn): " + ex.Message); }

        var safeParams = AuditSanitizer.SanitizeParams(method, prms);
        bool confirmedByUser = false;
        if (decision.Decision == Decision.Allow && P.Str(prms, "confirm_token") is string allowToken &&
            !string.IsNullOrEmpty(allowToken))
        {
            // Lệnh tĩnh ALLOW nhưng kèm confirm_token: đây là lần gửi lại sau need_confirm phát sinh
            // giữa chừng khi chạy (input.sequence/macro.run gặp bước CONFIRM lúc thực thi thật).
            // Token khớp fingerprint thì ghi nhận đã xác nhận để executor không hỏi lại vòng lặp;
            // token sai/hết hạn thì bỏ qua, bước CONFIRM thật sẽ phát token mới.
            confirmedByUser = _confirms.Consume(
                allowToken, method, _policy.GetConfirmFingerprintParams(method, prms))
                == ConfirmTokenStore.ConsumeResult.Ok;
        }
        if (decision.Decision == Decision.Deny)
        {
            TryAudit("deny", new JsonObject { ["id"] = id, ["method"] = method, ["params"] = safeParams, ["reason"] = decision.Reason, ["session"] = sessionId });
            string code = decision.Code is "bad_params" or "unknown_method" or "target_elevated" ? decision.Code : "policy_denied";
            return Finish(id, pinnedKey, Error(id, code, decision.Reason));
        }
        if (decision.Decision == Decision.Confirm)
        {
            string? token = P.Str(prms, "confirm_token");
            if (string.IsNullOrEmpty(token))
            {
                // Popup duyệt trên Windows (người dùng đang trước máy): duyệt tại popup thì lệnh
                // chạy luôn trong cùng vòng gọi này, không cần confirm_token vòng chat.
                // Popup không hiện được (máy khóa/không desktop/người dùng vắng mặt) -> rơi về
                // need_confirm + confirm_token như cũ. Từ chối/hết giờ -> hủy, lỗi rõ.
                // Lưu ý đồng thời: chờ popup KHÔNG giữ _execLock nên lệnh khác (kể cả
                // system.status/job.status) vẫn chạy; chỉ một popup tại một thời điểm.
                if (_confirmPrompter is not null)
                {
                    if (!_confirmGate.Wait(0))
                    {
                        TryAudit("confirm_busy", new JsonObject { ["id"] = id, ["method"] = method, ["params"] = safeParams.DeepClone(), ["description"] = decision.DescriptionVi, ["session"] = sessionId });
                        return Finish(id, pinnedKey, Error(id, "confirm_busy",
                            "Đang có một yêu cầu duyệt khác chờ trên màn hình máy " + Environment.MachineName +
                            "; lệnh này chưa chạy. Chờ yêu cầu kia được duyệt/từ chối/hết hạn rồi gửi lại."));
                    }
                    try
                    {
                        var expiresAt = _clock.UtcNow + _confirms.Lifetime;
                        ConfirmPromptOutcome promptOutcome;
                        using var confirmCts = new CancellationTokenSource();
                        Volatile.Write(ref _confirmWait, confirmCts);
                        try
                        {
                            promptOutcome = _confirmPrompter.Prompt(
                                new ConfirmPromptRequest(method, decision.DescriptionVi ?? decision.Reason,
                                    Environment.MachineName, expiresAt),
                                confirmCts.Token);
                        }
                        catch
                        {
                            promptOutcome = ConfirmPromptOutcome.Unavailable;
                        }
                        finally
                        {
                            Volatile.Write(ref _confirmWait, null);
                        }

                        switch (promptOutcome)
                        {
                            case ConfirmPromptOutcome.Approved:
                                // Phiên có thể đã kết thúc/khóa máy trong lúc chờ popup (kể cả
                                // bấm Duyệt cùng lúc dừng khẩn cấp): kiểm lại trước khi chạy.
                                // Không kiểm lại paused/deadline: bấm Duyệt là thao tác vật lý
                                // (sẽ tự gây paused) và thời gian chờ duyệt nằm trong vòng gọi.
                                if (_sessions.Active?.Id != sessionId || _sessions.IsLocked)
                                {
                                    TryAudit("deny", new JsonObject { ["id"] = id, ["method"] = method, ["params"] = safeParams.DeepClone(), ["reason"] = "Phiên đã kết thúc/khóa máy trong lúc chờ duyệt popup", ["session"] = sessionId });
                                    return Finish(id, pinnedKey, Error(id, "session_ended",
                                        "Phiên đã kết thúc hoặc máy đã khóa trong lúc chờ duyệt; lệnh chưa chạy."));
                                }
                                TryAudit("confirm_popup_approved", new JsonObject { ["id"] = id, ["method"] = method, ["params"] = safeParams.DeepClone(), ["description"] = decision.DescriptionVi, ["session"] = sessionId });
                                confirmedByUser = true;
                                break;
                            case ConfirmPromptOutcome.Denied:
                                TryAudit("confirm_popup_denied", new JsonObject { ["id"] = id, ["method"] = method, ["params"] = safeParams.DeepClone(), ["description"] = decision.DescriptionVi, ["session"] = sessionId });
                                return Finish(id, pinnedKey, Error(id, "confirm_denied",
                                    "Người dùng đã từ chối yêu cầu này trên máy " + Environment.MachineName + "; lệnh chưa chạy."));
                            case ConfirmPromptOutcome.TimedOut:
                                TryAudit("confirm_popup_timeout", new JsonObject { ["id"] = id, ["method"] = method, ["params"] = safeParams.DeepClone(), ["description"] = decision.DescriptionVi, ["session"] = sessionId });
                                return Finish(id, pinnedKey, Error(id, "confirm_timeout",
                                    "Hết hạn duyệt trên máy " + Environment.MachineName + " mà không có phản hồi; lệnh chưa chạy. Gửi lại nếu vẫn cần."));
                            default: // Unavailable -> đường confirm_token cũ ở dưới
                                TryAudit("confirm_popup_unavailable", new JsonObject { ["id"] = id, ["method"] = method, ["session"] = sessionId });
                                break;
                        }
                    }
                    finally
                    {
                        _confirmGate.Release();
                    }
                    if (confirmedByUser)
                        goto ExecuteCommand;
                }
                var issued = _confirms.Issue(method, _policy.GetConfirmFingerprintParams(method, prms));
                TryAudit("need_confirm", new JsonObject { ["id"] = id, ["method"] = method, ["params"] = safeParams, ["description"] = decision.DescriptionVi, ["session"] = sessionId });
                var res = new JsonObject
                {
                    ["description"] = decision.DescriptionVi,
                    ["confirm_token"] = issued.Token,
                    ["expires_at"] = issued.ExpiresAt.ToUnixTimeSeconds(),
                    ["machine"] = Environment.MachineName,
                    ["target_machine"] = Environment.MachineName,
                };
                return Finish(id, pinnedKey, BuildResponse(id, "ok", "need_confirm", res, null, null));
            }
            var cr = _confirms.Consume(token, method, _policy.GetConfirmFingerprintParams(method, prms));
            if (cr != ConfirmTokenStore.ConsumeResult.Ok)
            {
                string why = cr switch
                {
                    ConfirmTokenStore.ConsumeResult.Expired => "confirm_token đã hết hạn",
                    ConfirmTokenStore.ConsumeResult.Mismatch => "confirm_token không khớp lệnh/tham số",
                    _ => "confirm_token không hợp lệ hoặc đã dùng",
                };
                TryAudit("deny", new JsonObject { ["id"] = id, ["method"] = method, ["params"] = safeParams, ["reason"] = why, ["session"] = sessionId });
                return Finish(id, pinnedKey, Error(id, "policy_denied", why));
            }
            confirmedByUser = true;
        }

        ExecuteCommand:
        // ---- Ghi nhật ký TRƯỚC khi chạy ----
        try
        {
            _audit.Write("intent", new JsonObject
            {
                ["id"] = id, ["method"] = method, ["params"] = safeParams, ["session"] = sessionId, ["seq"] = seq.Value,
                ["src"] = sourceIp, ["policy"] = decision.Decision == Decision.Confirm ? "confirm" : "allow", ["confirmed"] = confirmedByUser,
            });
        }
        catch (AuditUnavailableException ex)
        {
            Notice?.Invoke("Không ghi được nhật ký — Agent từ chối chạy lệnh. " + ex.Message);
            return Finish(id, pinnedKey, Error(id, "audit_unavailable", "Không ghi được nhật ký nên không chạy lệnh"));
        }

        // ---- Thực thi với watchdog ----
        var execParams = (JsonObject)prms.DeepClone();
        execParams.Remove("confirm_token");
        var ctx = new ExecContext(sessionId, sourceIp, sessionActive, confirmedByUser, _confirms, restrictions);
        var sw = Stopwatch.StartNew();
        ExecResult outcome;
        lock (_execLock)
        {
            using var cts = new CancellationTokenSource();
            Volatile.Write(ref _inflight, cts);
            try
            {
                var budget = Methods.Budget(method, execParams);
                var task = Task.Run(() => _executor.Execute(method, execParams, ctx, cts.Token));
                bool finished;
                try { finished = task.Wait(budget); }
                catch (AggregateException) { finished = true; }
                if (!finished)
                {
                    cts.Cancel();
                    outcome = new ExecResult(Methods.ReadOnly.Contains(method) ? "not_executed" : "unknown", null, "timeout",
                        $"Quá thời gian cho phép ({budget.TotalSeconds:0.#}s)");
                }
                else if (task.IsFaulted)
                {
                    var ex = task.Exception!.GetBaseException();
                    outcome = ex switch
                    {
                        CommandException ce => new ExecResult(ce.Outcome, ce.Result, ce.Code, ce.Message),
                        OperationCanceledException => new ExecResult(Methods.ReadOnly.Contains(method) ? "not_executed" : "unknown", null, "cancelled", "Lệnh bị hủy (phiên kết thúc/dừng khẩn cấp)"),
                        _ => new ExecResult(Methods.ReadOnly.Contains(method) ? "not_executed" : "unknown", null, "internal", ex.GetType().Name + ": " + ex.Message),
                    };
                }
                else outcome = task.Result;
            }
            finally
            {
                Volatile.Write(ref _inflight, null);
            }
        }
        sw.Stop();

        string status = outcome.ErrorCode is null ? "ok" : "error";
        TryAudit("result", new JsonObject
        {
            ["id"] = id, ["method"] = method, ["status"] = status, ["outcome"] = outcome.Outcome,
            ["error_code"] = outcome.ErrorCode, ["duration_ms"] = sw.ElapsedMilliseconds,
        });
        return Finish(id, pinnedKey, BuildResponse(id, status, outcome.Outcome, outcome.Result, outcome.ErrorCode, outcome.ErrorMessage));
    }

    private string Finish(string id, byte[] pinnedKey, string response)
    {
        _cache.Put(id, response, pinnedKey);
        return response;
    }

    /// <summary>Xác minh chữ ký kết quả (dùng trong test / công cụ).</summary>
    public static bool VerifyResponse(string responseLine, byte[] agentPublicKey)
    {
        var o = CanonicalJson.ParseStrict(responseLine) as JsonObject;
        if (o is null) return false;
        var sig = B64.TryDecode(P.Str(o, "signature"));
        o.Remove("signature");
        return Ed25519.Verify(agentPublicKey, CanonicalJson.SerializeToUtf8(o), sig);
    }

    public static string UnixMs(DateTimeOffset t) => t.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
}
