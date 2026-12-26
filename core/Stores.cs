using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>Cache 256 id gần nhất kèm kết quả (chống chạy lại khi Bridge gửi lại).</summary>
public sealed class DedupeCache
{
    public sealed record Entry(string Id, string ResponseLine, byte[]? ClaudePublicKey);

    private readonly int _capacity;
    private readonly Dictionary<string, LinkedListNode<Entry>> _map = new(StringComparer.Ordinal);
    private readonly LinkedList<Entry> _lru = new();
    private readonly object _lock = new();

    public DedupeCache(int capacity = 256) { _capacity = capacity; }

    public int Count { get { lock (_lock) return _map.Count; } }

    public bool TryGet(string id, out Entry? entry)
    {
        lock (_lock)
        {
            if (_map.TryGetValue(id, out var node))
            {
                _lru.Remove(node);
                _lru.AddFirst(node);
                entry = node.Value;
                return true;
            }
        }
        entry = null;
        return false;
    }

    public void Put(string id, string responseLine, byte[]? claudePublicKey)
    {
        lock (_lock)
        {
            if (_map.TryGetValue(id, out var existing))
            {
                _lru.Remove(existing);
                _map.Remove(id);
            }
            var node = new LinkedListNode<Entry>(new Entry(id, responseLine, claudePublicKey));
            _lru.AddFirst(node);
            _map[id] = node;
            while (_map.Count > _capacity)
            {
                var last = _lru.Last!;
                _lru.RemoveLast();
                _map.Remove(last.Value.Id);
            }
        }
    }
}

/// <summary>Đếm sai chữ ký theo IP nguồn: 3 lần trong 60s -> khóa nguồn 10 phút.</summary>
public sealed class LockoutTracker
{
    private readonly IClock _clock;
    private readonly Dictionary<string, Queue<DateTimeOffset>> _fails = new();
    private readonly Dictionary<string, DateTimeOffset> _lockedUntil = new();
    private readonly object _lock = new();

    public int MaxFailures { get; init; } = 3;
    public TimeSpan Window { get; init; } = TimeSpan.FromSeconds(60);
    public TimeSpan LockDuration { get; init; } = TimeSpan.FromMinutes(10);

    public LockoutTracker(IClock clock) { _clock = clock; }

    public bool IsLockedOut(string ip)
    {
        lock (_lock)
        {
            if (_lockedUntil.TryGetValue(ip, out var until))
            {
                if (_clock.UtcNow < until) return true;
                _lockedUntil.Remove(ip);
            }
            return false;
        }
    }

    /// <summary>Ghi nhận 1 lần sai; trả true nếu lần này làm nguồn bị khóa.</summary>
    public bool RecordFailure(string ip)
    {
        lock (_lock)
        {
            var now = _clock.UtcNow;
            if (!_fails.TryGetValue(ip, out var q)) _fails[ip] = q = new Queue<DateTimeOffset>();
            q.Enqueue(now);
            while (q.Count > 0 && now - q.Peek() > Window) q.Dequeue();
            if (q.Count >= MaxFailures)
            {
                _lockedUntil[ip] = now + LockDuration;
                q.Clear();
                return true;
            }
            return false;
        }
    }
}

/// <summary>
/// confirm_token cho nhóm XÁC NHẬN: ngẫu nhiên, gắn fingerprint = SHA256(method + canonical(params bỏ confirm_token)),
/// hạn 10 phút, dùng 1 lần (kể cả khi đưa sai fingerprint, token cũng bị hủy).
/// </summary>
public sealed class ConfirmTokenStore
{
    public sealed record Issued(string Token, DateTimeOffset ExpiresAt, string Fingerprint);

    private readonly IClock _clock;
    private readonly Dictionary<string, Issued> _tokens = new(StringComparer.Ordinal);
    private readonly object _lock = new();
    public TimeSpan Lifetime { get; init; } = TimeSpan.FromMinutes(10);
    public int MaxTokens { get; init; } = 200;

    public ConfirmTokenStore(IClock clock) { _clock = clock; }

    public static string Fingerprint(string method, JsonObject? prms)
    {
        var copy = prms is null ? new JsonObject() : (JsonObject)prms.DeepClone();
        copy.Remove("confirm_token");
        return Hashing.Sha256Hex(method + CanonicalJson.Serialize(copy));
    }

    public Issued Issue(string method, JsonObject? prms)
    {
        lock (_lock)
        {
            var now = _clock.UtcNow;
            foreach (var k in _tokens.Where(kv => kv.Value.ExpiresAt <= now).Select(kv => kv.Key).ToList()) _tokens.Remove(k);
            while (_tokens.Count >= MaxTokens)
            {
                var oldest = _tokens.OrderBy(kv => kv.Value.ExpiresAt).First().Key;
                _tokens.Remove(oldest);
            }
            var token = "ct_" + Base64Url.Encode(RandomNumberGenerator.GetBytes(24));
            var issued = new Issued(token, now + Lifetime, Fingerprint(method, prms));
            _tokens[token] = issued;
            return issued;
        }
    }

    public enum ConsumeResult { Ok, Unknown, Expired, Mismatch }

    public ConsumeResult Consume(string? token, string method, JsonObject? prms)
    {
        if (string.IsNullOrEmpty(token)) return ConsumeResult.Unknown;
        lock (_lock)
        {
            if (!_tokens.Remove(token, out var issued)) return ConsumeResult.Unknown;
            if (_clock.UtcNow >= issued.ExpiresAt) return ConsumeResult.Expired;
            var fp = Fingerprint(method, prms);
            if (!CryptographicOperations.FixedTimeEquals(
                    System.Text.Encoding.ASCII.GetBytes(fp), System.Text.Encoding.ASCII.GetBytes(issued.Fingerprint)))
                return ConsumeResult.Mismatch;
            return ConsumeResult.Ok;
        }
    }

    public void Clear() { lock (_lock) _tokens.Clear(); }
}
