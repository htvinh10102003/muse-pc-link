using System.Security.Cryptography;
using System.Text;
using NSec.Cryptography;

namespace MusePcAgent.Core;

/// <summary>Bọc Ed25519 (RFC 8032) bằng NSec.Cryptography. Khóa riêng lưu dạng seed 32 byte.</summary>
public static class Ed25519
{
    private static readonly SignatureAlgorithm Alg = SignatureAlgorithm.Ed25519;

    public const int SeedSize = 32;
    public const int PublicKeySize = 32;
    public const int SignatureSize = 64;

    public static (byte[] Seed, byte[] PublicKey) GenerateKeyPair()
    {
        var seed = RandomNumberGenerator.GetBytes(SeedSize);
        return (seed, PublicKeyFromSeed(seed));
    }

    public static byte[] PublicKeyFromSeed(byte[] seed)
    {
        if (seed is null || seed.Length != SeedSize) throw new ArgumentException("Seed Ed25519 phải 32 byte");
        using var key = Key.Import(Alg, seed, KeyBlobFormat.RawPrivateKey);
        return key.PublicKey.Export(KeyBlobFormat.RawPublicKey);
    }

    public static byte[] Sign(byte[] seed, ReadOnlySpan<byte> message)
    {
        if (seed is null || seed.Length != SeedSize) throw new ArgumentException("Seed Ed25519 phải 32 byte");
        using var key = Key.Import(Alg, seed, KeyBlobFormat.RawPrivateKey);
        return Alg.Sign(key, message);
    }

    public static bool Verify(byte[]? publicKey, ReadOnlySpan<byte> message, byte[]? signature)
    {
        if (publicKey is null || signature is null) return false;
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize) return false;
        try
        {
            if (!PublicKey.TryImport(Alg, publicKey, KeyBlobFormat.RawPublicKey, out var pk) || pk is null) return false;
            return Alg.Verify(pk, message, signature);
        }
        catch
        {
            return false;
        }
    }
}

public static class Base64Url
{
    public static string Encode(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string s)
    {
        if (s is null) throw new FormatException("base64url rỗng");
        string t = s.Trim().Replace('-', '+').Replace('_', '/');
        switch (t.Length % 4)
        {
            case 2: t += "=="; break;
            case 3: t += "="; break;
            case 1: throw new FormatException("base64url sai độ dài");
        }
        return Convert.FromBase64String(t);
    }
}

public static class B64
{
    public static byte[]? TryDecode(string? s)
    {
        if (string.IsNullOrEmpty(s)) return null;
        try { return Convert.FromBase64String(s); } catch { return null; }
    }
}

public static class Hashing
{
    public static string Sha256Hex(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
    public static string Sha256Hex(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
}

/// <summary>
/// session_proof = HMAC-SHA256(session_secret, claude_public_key_bytes || utf8(session_id)), base64.
/// Chứng minh Bridge đang giữ mã phiên (bí mật) và gắn với đúng khóa Muse + session_id.
/// </summary>
public static class SessionProof
{
    public static byte[] Compute(byte[] sessionSecret, byte[] claudePublicKey, string sessionId)
    {
        var sid = Encoding.UTF8.GetBytes(sessionId);
        var msg = new byte[claudePublicKey.Length + sid.Length];
        Buffer.BlockCopy(claudePublicKey, 0, msg, 0, claudePublicKey.Length);
        Buffer.BlockCopy(sid, 0, msg, claudePublicKey.Length, sid.Length);
        return HMACSHA256.HashData(sessionSecret, msg);
    }

    public static string ComputeBase64(byte[] sessionSecret, byte[] claudePublicKey, string sessionId) =>
        Convert.ToBase64String(Compute(sessionSecret, claudePublicKey, sessionId));

    public static bool Verify(byte[] sessionSecret, byte[] claudePublicKey, string sessionId, byte[]? proof)
    {
        if (proof is null || proof.Length != 32) return false;
        var expected = Compute(sessionSecret, claudePublicKey, sessionId);
        return CryptographicOperations.FixedTimeEquals(expected, proof);
    }
}

public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemClock : IClock
{
    public static readonly SystemClock Instance = new();
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

/// <summary>Đồng hồ giả cho test (tiêm vào được).</summary>
public sealed class ManualClock : IClock
{
    public DateTimeOffset UtcNow { get; set; }
    public ManualClock(DateTimeOffset start) { UtcNow = start; }
    public void Advance(TimeSpan by) => UtcNow = UtcNow.Add(by);
}
