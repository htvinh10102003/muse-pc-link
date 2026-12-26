using System.Security.Cryptography;

namespace MusePcAgent.Core;

public enum SessionState
{
    /// <summary>Máy mở khóa, có mã phiên đang chờ, chưa có Muse.</summary>
    Ready,
    /// <summary>Muse đã mở phiên (khóa Muse đã ghim).</summary>
    Armed,
    /// <summary>Máy khóa màn hình / sleep / đổi session: không nhận lệnh điều khiển.</summary>
    Locked,
    /// <summary>Người dùng vừa bấm Dừng / kill switch. Đã có mã mới chờ (hành xử như Ready).</summary>
    Stopped,
}

public enum EndReason
{
    UserStop,
    NewCode,
    ScreenLocked,
    IdleTimeout,
    Shutdown,
}

public enum OpenResult
{
    Ok,
    Locked,
    NoCode,
    CodeExpired,
    CodeUsed,
    BadProof,
    BadSignature,
}

public sealed class PendingCode
{
    public byte[] Secret { get; }
    public DateTimeOffset CreatedAt { get; }
    public DateTimeOffset ExpiresAt { get; }
    public bool Used { get; internal set; }
    /// <summary>Giới hạn phiên gắn với mã này (scope thư mục + chỉ đọc, v1.3.0).</summary>
    public SessionRestrictions Restrictions { get; }

    internal PendingCode(byte[] secret, DateTimeOffset created, DateTimeOffset expires,
        SessionRestrictions? restrictions = null)
    {
        Restrictions = restrictions ?? SessionRestrictions.Unrestricted;
        Secret = secret; CreatedAt = created; ExpiresAt = expires;
    }

    public bool IsExpired(DateTimeOffset now) => now >= ExpiresAt;
}

public sealed class ActiveSession
{
    public string Id { get; }
    public byte[] ClaudePublicKey { get; }
    public long LastSeq { get; internal set; }
    public DateTimeOffset OpenedAt { get; }
    public DateTimeOffset LastActivity { get; internal set; }
    /// <summary>Giới hạn của phiên đang chạy (kế thừa từ mã phiên đã mở).</summary>
    public SessionRestrictions Restrictions { get; }

    internal ActiveSession(string id, byte[] key, long seq, DateTimeOffset now,
        SessionRestrictions? restrictions = null)
    {
        Id = id; ClaudePublicKey = key; LastSeq = seq; OpenedAt = now; LastActivity = now;
        Restrictions = restrictions ?? SessionRestrictions.Unrestricted;
    }
}

public sealed record EndedSession(string Id, byte[] ClaudePublicKey, EndReason Reason, DateTimeOffset EndedAt);

/// <summary>
/// Máy trạng thái phiên thuần (không phụ thuộc Windows), đồng hồ tiêm vào được.
///  - Luôn có đúng 1 mã phiên chờ khi Ready/Stopped; mã hết hạn (mặc định 15 phút) -> tự sinh mã mới.
///  - Mở phiên: mã chưa hết hạn/chưa dùng + HMAC đúng + chữ ký đúng -> ghim khóa Muse, đánh dấu mã đã dùng.
///  - Kết thúc phiên (Dừng / mã mới / khóa màn hình / nhàn rỗi): bỏ ghim, hủy bí mật, sinh mã mới (trừ khi Locked).
/// </summary>
public sealed class SessionManager
{
    private readonly object _lock = new();
    private readonly IClock _clock;
    private readonly LinkedList<EndedSession> _ended = new();
    private const int MaxEnded = 64;
    private PendingCode? _pending;
    private ActiveSession? _active;
    // Giới hạn người dùng đang chọn trong app cho mã phiên kế tiếp (giữ qua các lần sinh mã mới
    // cho tới khi người dùng đổi lựa chọn; phiên đang chạy không bị ảnh hưởng).
    private SessionRestrictions _nextRestrictions = SessionRestrictions.Unrestricted;
    private SessionState _state = SessionState.Ready;
    private DateTimeOffset _lastPhysicalInput = DateTimeOffset.MinValue;

    public TimeSpan CodeLifetime { get; }
    public TimeSpan IdleTimeout { get; set; }
    public TimeSpan PauseAfterUserInput { get; set; } = TimeSpan.FromSeconds(5);
    public EndReason? LastEndReason { get; private set; }

    /// <summary>Phát ra khi trạng thái/mã thay đổi (gọi ngoài khóa).</summary>
    public event Action? Changed;
    /// <summary>Phát ra khi một phiên kết thúc (để Agent hủy lệnh đang chạy, nhả phím, giết tiến trình con...).</summary>
    public event Action<EndedSession>? SessionEnded;
    public event Action<ActiveSession>? SessionOpened;

    public SessionManager(IClock clock, TimeSpan? codeLifetime = null, TimeSpan? idleTimeout = null)
    {
        _clock = clock;
        CodeLifetime = codeLifetime ?? TimeSpan.FromMinutes(15);
        IdleTimeout = idleTimeout ?? TimeSpan.FromMinutes(60);
        _pending = NewCode();
    }

    public SessionState State { get { lock (_lock) return _state; } }
    public ActiveSession? Active { get { lock (_lock) return _active; } }

    public bool IsLocked => State == SessionState.Locked;

    private PendingCode NewCode()
    {
        var now = _clock.UtcNow;
        return new PendingCode(RandomNumberGenerator.GetBytes(32), now, now + CodeLifetime, _nextRestrictions);
    }

    /// <summary>Giới hạn sẽ gắn cho mã phiên kế tiếp (lựa chọn hiện tại trong app).</summary>
    public SessionRestrictions NextRestrictions
    {
        get { lock (_lock) return _nextRestrictions; }
    }

    /// <summary>
    /// Người dùng đổi scope/chỉ đọc trong app: mã đang chờ bị hủy và sinh mã mới mang giới hạn mới
    /// (mã cũ đã sao chép không dùng được nữa). Phiên đang Armed giữ nguyên giới hạn của nó;
    /// lựa chọn mới áp cho mã kế tiếp sau khi phiên kết thúc.
    /// </summary>
    public void SetNextRestrictions(SessionRestrictions restrictions)
    {
        bool changed = false;
        lock (_lock)
        {
            _nextRestrictions = restrictions ?? SessionRestrictions.Unrestricted;
            if (_state is SessionState.Ready or SessionState.Stopped)
            {
                if (_pending is not null) CryptographicOperations.ZeroMemory(_pending.Secret);
                _pending = NewCode();
                changed = true;
            }
        }
        if (changed) Changed?.Invoke();
    }

    /// <summary>Giới hạn hiệu lực hiện tại: của phiên đang chạy, hoặc của mã đang chờ.</summary>
    public SessionRestrictions CurrentRestrictions
    {
        get
        {
            lock (_lock)
                return _active?.Restrictions ?? _pending?.Restrictions ?? _nextRestrictions;
        }
    }

    /// <summary>Lấy mã chờ hiện tại; tự sinh mới nếu hết hạn/đã dùng. Null khi Armed hoặc Locked.</summary>
    public PendingCode? GetPendingCode()
    {
        bool changed = false;
        PendingCode? result;
        lock (_lock)
        {
            if (_state is SessionState.Armed or SessionState.Locked) return null;
            var now = _clock.UtcNow;
            if (_pending is null || _pending.Used || _pending.IsExpired(now))
            {
                _pending = NewCode();
                changed = true;
            }
            result = _pending;
        }
        if (changed) Changed?.Invoke();
        return result;
    }

    /// <summary>Kiểm tra và kết thúc phiên đang chạy nếu đã quá thời gian nhàn rỗi.</summary>
    public void ExpireIdleIfNeeded()
    {
        EndedSession? ended = null;
        lock (_lock)
        {
            var now = _clock.UtcNow;
            if (_state == SessionState.Armed && _active is not null && IdleTimeout > TimeSpan.Zero && now - _active.LastActivity >= IdleTimeout)
                ended = EndLocked(EndReason.IdleTimeout, now, regenerate: true);
        }
        if (ended is not null)
        {
            SessionEnded?.Invoke(ended);
            Changed?.Invoke();
        }
    }

    /// <summary>Gọi định kỳ (mỗi giây): kiểm tra nhàn rỗi và hết hạn mã.</summary>
    public void Tick()
    {
        EndedSession? ended = null;
        bool changed = false;
        lock (_lock)
        {
            var now = _clock.UtcNow;
            if (_state == SessionState.Armed && _active is not null && IdleTimeout > TimeSpan.Zero && now - _active.LastActivity >= IdleTimeout)
            {
                ended = EndLocked(EndReason.IdleTimeout, now, regenerate: true);
                changed = true;
            }
            else if (_state is SessionState.Ready or SessionState.Stopped && (_pending is null || _pending.IsExpired(now) || _pending.Used))
            {
                _pending = NewCode();
                changed = true;
            }
        }
        if (ended is not null) SessionEnded?.Invoke(ended);
        if (changed) Changed?.Invoke();
    }

    /// <summary>
    /// Thử mở phiên. verifySignature: kiểm chữ ký lệnh bằng claudePublicKey (chạy trong khóa để nguyên tử).
    /// </summary>
    public OpenResult TryOpen(string sessionId, byte[] claudePublicKey, byte[]? proof, long seq, Func<bool> verifySignature)
    {
        ActiveSession? opened = null;
        OpenResult res;
        lock (_lock)
        {
            var now = _clock.UtcNow;
            if (_state == SessionState.Locked) return OpenResult.Locked;
            if (_state == SessionState.Armed) return OpenResult.CodeUsed;
            var code = _pending;
            if (code is null) return OpenResult.NoCode;
            if (code.Used) return OpenResult.CodeUsed;
            if (code.IsExpired(now)) return OpenResult.CodeExpired;
            if (claudePublicKey.Length != 32 || !SessionProof.Verify(code.Secret, claudePublicKey, sessionId, proof))
                return OpenResult.BadProof;
            if (!verifySignature()) return OpenResult.BadSignature;

            code.Used = true;
            CryptographicOperations.ZeroMemory(code.Secret); // hủy bí mật: không mở phiên thứ hai bằng mã cũ
            _pending = null;
            _active = new ActiveSession(sessionId, (byte[])claudePublicKey.Clone(), seq, now, code.Restrictions);
            _state = SessionState.Armed;
            LastEndReason = null;
            opened = _active;
            res = OpenResult.Ok;
        }
        SessionOpened?.Invoke(opened);
        Changed?.Invoke();
        return res;
    }

    /// <summary>Kiểm tra seq tăng dần trong phiên; hợp lệ thì cập nhật và đánh dấu hoạt động.</summary>
    public bool CheckAndAdvanceSeq(string sessionId, long seq)
    {
        lock (_lock)
        {
            if (_active is null || _active.Id != sessionId) return false;
            if (seq <= _active.LastSeq) return false;
            _active.LastSeq = seq;
            _active.LastActivity = _clock.UtcNow;
            return true;
        }
    }

    public void Touch(string sessionId)
    {
        lock (_lock)
        {
            if (_active is not null && _active.Id == sessionId) _active.LastActivity = _clock.UtcNow;
        }
    }

    public bool TryGetEnded(string sessionId, out EndedSession? ended)
    {
        lock (_lock)
        {
            foreach (var e in _ended)
                if (e.Id == sessionId) { ended = e; return true; }
        }
        ended = null;
        return false;
    }

    private EndedSession? EndLocked(EndReason reason, DateTimeOffset now, bool regenerate)
    {
        EndedSession? ended = null;
        if (_active is not null)
        {
            ended = new EndedSession(_active.Id, _active.ClaudePublicKey, reason, now);
            _ended.AddFirst(ended);
            while (_ended.Count > MaxEnded) _ended.RemoveLast();
            _active = null;
        }
        if (_pending is not null) CryptographicOperations.ZeroMemory(_pending.Secret);
        _pending = regenerate ? NewCode() : null;
        LastEndReason = reason;
        if (reason == EndReason.ScreenLocked) _state = SessionState.Locked;
        else if (reason is EndReason.UserStop) _state = SessionState.Stopped;
        else if (_state != SessionState.Locked) _state = SessionState.Ready;
        return ended;
    }

    /// <summary>Kết thúc phiên (nếu có), hủy bí mật, sinh mã mới.</summary>
    public void End(EndReason reason)
    {
        EndedSession? ended;
        lock (_lock)
        {
            if (_state == SessionState.Locked && reason != EndReason.ScreenLocked)
            {
                // Đang khóa: vẫn hủy mọi thứ nhưng không sinh mã (sẽ sinh khi mở khóa).
                ended = EndLocked(reason, _clock.UtcNow, regenerate: false);
                _state = SessionState.Locked;
            }
            else ended = EndLocked(reason, _clock.UtcNow, regenerate: reason != EndReason.ScreenLocked && reason != EndReason.Shutdown);
        }
        if (ended is not null) SessionEnded?.Invoke(ended);
        Changed?.Invoke();
    }

    /// <summary>Người dùng bấm "Tạo mã phiên mới": kết thúc phiên đang chạy (nếu có) và sinh mã mới.</summary>
    public void RegenerateCode() => End(EndReason.NewCode);

    public void Lock()
    {
        EndedSession? ended;
        lock (_lock)
        {
            ended = EndLocked(EndReason.ScreenLocked, _clock.UtcNow, regenerate: false);
            _state = SessionState.Locked;
        }
        if (ended is not null) SessionEnded?.Invoke(ended);
        Changed?.Invoke();
    }

    public void Unlock()
    {
        lock (_lock)
        {
            if (_state != SessionState.Locked) return;
            _state = SessionState.Ready;
            _pending = NewCode();
        }
        Changed?.Invoke();
    }

    /// <summary>Ghi nhận chuột/phím vật lý (không phải SendInput của Agent).</summary>
    public void NotePhysicalInput()
    {
        lock (_lock) _lastPhysicalInput = _clock.UtcNow;
    }

    /// <summary>Đang có người dùng thao tác máy -> tạm dừng lệnh điều khiển giao diện.</summary>
    public bool IsPaused
    {
        get
        {
            lock (_lock)
                return _state == SessionState.Armed && _clock.UtcNow - _lastPhysicalInput < PauseAfterUserInput;
        }
    }

    /// <summary>Tên trạng thái cho giao thức (system.status.session_state).</summary>
    public string StateName
    {
        get
        {
            var s = State;
            if (s == SessionState.Armed && IsPaused) return "paused";
            return s switch
            {
                SessionState.Ready => "ready",
                SessionState.Armed => "armed",
                SessionState.Locked => "locked",
                SessionState.Stopped => "stopped",
                _ => "unknown",
            };
        }
    }
}
