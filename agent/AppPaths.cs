using System.Diagnostics;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using MusePcAgent.Core;

namespace MusePcLink;

/// <summary>
/// Quản lý đường dẫn cạnh file thực thi thật (kể cả khi chạy dạng single-file self-extract),
/// tài nguyên nhúng (logo/icon), khóa Ed25519 của Agent, ACL chỉ user hiện tại và HKCU Run autostart.
/// </summary>
internal static class AppPaths
{
    public const string AppDisplayName = "Muse PC Link";
    public const string AgentVersion = "1.3.1";
    public const string RunRegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string RunRegistryValueName = "MusePCLink";

    public static string ExePath { get; } = ResolveExePath();
    public static string BaseDirectory { get; } = Path.GetDirectoryName(ExePath) ?? AppContext.BaseDirectory;
    public static string ConfigPath { get; } = Path.Combine(BaseDirectory, "config.json");
    public static string KeysPath { get; } = Path.Combine(BaseDirectory, "agent-keys.json");
    public static string LogsDirectory { get; } = Path.Combine(BaseDirectory, "logs");
    /// <summary>Kho macro (macro.save/list/run/delete) trong thư mục dữ liệu app cạnh exe.</summary>
    public static string MacrosPath { get; } = Path.Combine(BaseDirectory, "macros.json");
    /// <summary>
    /// Thư mục tin cậy cho chắn rò rỉ (file.read trong các thư mục này không che [REDACTED:*]).
    /// Người dùng tự sửa tay; mặc định file chứa mảng rỗng [] = không tin cậy thư mục nào.
    /// </summary>
    public static string TrustedFoldersPath { get; } = Path.Combine(BaseDirectory, TrustedFolders.FileName);
    /// <summary>Mốc kiểm tra bản mới gần nhất (tối đa 1 lần/ngày) trong thư mục dữ liệu app cạnh exe.</summary>
    public static string UpdateCheckPath { get; } = Path.Combine(BaseDirectory, "update-check.json");

    /// <summary>Tạo trusted-folders.json rỗng ([]) cạnh exe nếu chưa có để người dùng biết chỗ khai báo.</summary>
    public static void EnsureTrustedFoldersFile()
    {
        try
        {
            if (!File.Exists(TrustedFoldersPath))
                File.WriteAllText(TrustedFoldersPath, "[]" + Environment.NewLine, new UTF8Encoding(false));
        }
        catch
        {
            // Thư mục chỉ đọc: coi như không có thư mục tin cậy (fail-closed).
        }
    }

    private static string ResolveExePath()
    {
        string? candidate = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(candidate))
        {
            try { candidate = Process.GetCurrentProcess().MainModule?.FileName; }
            catch { candidate = null; }
        }
        if (string.IsNullOrWhiteSpace(candidate))
            candidate = Path.Combine(AppContext.BaseDirectory, "MusePCLink.exe");
        return Path.GetFullPath(candidate);
    }

    public static Image? LoadEmbeddedLogo()
    {
        try
        {
            using var stream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream("MusePcLink.Resources.logo-transparent.png");
            if (stream is null) return null;
            using var tmp = Image.FromStream(stream);
            return new Bitmap(tmp);
        }
        catch
        {
            return null;
        }
    }

    public static Image? LoadEmbeddedDonateQr()
    {
        try
        {
            using var stream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream("MusePcLink.Resources.donate-qr.png");
            if (stream is null) return null;
            using var tmp = Image.FromStream(stream);
            return new Bitmap(tmp);
        }
        catch
        {
            return null;
        }
    }

    public static Icon LoadEmbeddedIcon()
    {
        try
        {
            using var stream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream("MusePcLink.Resources.app.ico");
            if (stream is not null)
                return new Icon(stream);
        }
        catch
        {
            // Fallback dưới
        }
        try
        {
            if (File.Exists(ExePath))
            {
                var extracted = Icon.ExtractAssociatedIcon(ExePath);
                if (extracted is not null) return extracted;
            }
        }
        catch
        {
            // Fallback hệ thống
        }
        return (Icon)SystemIcons.Shield.Clone();
    }
}

/// <summary>Đặt quyền NTFS ACL chỉ cho phép đúng tài khoản Windows hiện tại đọc/ghi.</summary>
internal static class AclHelper
{
    public static bool TryRestrictFileToCurrentUser(string filePath, out string? error)
    {
        error = null;
        try
        {
            if (!File.Exists(filePath)) return false;
            using var identity = WindowsIdentity.GetCurrent();
            var userSid = identity.User;
            if (userSid is null) return false;

            var fi = new FileInfo(filePath);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                userSid,
                FileSystemRights.FullControl,
                InheritanceFlags.None,
                PropagationFlags.None,
                AccessControlType.Allow));
            fi.SetAccessControl(security);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static bool TryRestrictDirectoryToCurrentUser(string dirPath, out string? error)
    {
        error = null;
        try
        {
            Directory.CreateDirectory(dirPath);
            using var identity = WindowsIdentity.GetCurrent();
            var userSid = identity.User;
            if (userSid is null) return false;

            var di = new DirectoryInfo(dirPath);
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                userSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            di.SetAccessControl(security);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }
}

/// <summary>Lưu và nạp cặp khóa Ed25519 của Agent trong agent-keys.json cạnh exe (ACL chỉ user hiện tại).</summary>
internal static class AgentKeyStore
{
    public static AgentIdentity LoadOrCreate(string path, out string? aclWarning)
    {
        aclWarning = null;
        if (File.Exists(path))
        {
            if (!AclHelper.TryRestrictFileToCurrentUser(path, out var err1))
                aclWarning = err1;

            var text = File.ReadAllText(path, Encoding.UTF8);
            var obj = CanonicalJson.ParseStrict(text) as JsonObject
                ?? throw new InvalidDataException("agent-keys.json không phải JSON object hợp lệ.");
            byte[]? seed = B64.TryDecode(P.Str(obj, "private_key_seed"));
            byte[]? pub = B64.TryDecode(P.Str(obj, "public_key"));
            if (seed is null || seed.Length != Ed25519.SeedSize)
                throw new InvalidDataException("agent-keys.json thiếu private_key_seed 32 byte.");
            byte[] derived = Ed25519.PublicKeyFromSeed(seed);
            if (pub is not null && !derived.SequenceEqual(pub))
                throw new InvalidDataException("public_key trong agent-keys.json không khớp với private_key_seed.");
            return new AgentIdentity(seed, derived);
        }

        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? AppPaths.BaseDirectory);
        var (newSeed, newPub) = Ed25519.GenerateKeyPair();
        var payload = new JsonObject
        {
            ["private_key_seed"] = Convert.ToBase64String(newSeed),
            ["public_key"] = Convert.ToBase64String(newPub),
            ["created_utc"] = DateTimeOffset.UtcNow.ToString("O"),
        };
        string json = payload.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + Environment.NewLine;

        string tmpPath = path + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        try
        {
            // Tạo file rỗng, khóa ACL chỉ user hiện tại TRƯỚC khi ghi khóa bí mật xuống đĩa.
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Flush();
            }
            if (!AclHelper.TryRestrictFileToCurrentUser(tmpPath, out var errTmp))
                aclWarning = errTmp;

            File.WriteAllText(tmpPath, json, new UTF8Encoding(false));
            File.Move(tmpPath, path, overwrite: true);
            if (!AclHelper.TryRestrictFileToCurrentUser(path, out var errFinal))
                aclWarning ??= errFinal;
        }
        finally
        {
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
        }

        return new AgentIdentity(newSeed, newPub);
    }

    public static void SaveConfigRestricted(AgentConfig config, string path, out string? aclWarning)
    {
        aclWarning = null;
        config.Save(path);
        if (!AclHelper.TryRestrictFileToCurrentUser(path, out var err))
            aclWarning = err;
    }
}

/// <summary>Quản lý tự khởi động cùng Windows qua HKCU\Software\Microsoft\Windows\CurrentVersion\Run.</summary>
internal static class AutostartRegistry
{
    public static bool IsEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(AppPaths.RunRegistryKey, writable: false);
            var val = key?.GetValue(AppPaths.RunRegistryValueName) as string;
            return !string.IsNullOrWhiteSpace(val);
        }
        catch
        {
            return false;
        }
    }

    public static bool Apply(bool enable, out string? error)
    {
        error = null;
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(AppPaths.RunRegistryKey, writable: true);
            if (key is null)
            {
                error = "Không mở được khóa Registry HKCU Run.";
                return false;
            }
            if (enable)
            {
                string command = $"\"{AppPaths.ExePath}\" --minimized";
                key.SetValue(AppPaths.RunRegistryValueName, command, RegistryValueKind.String);
            }
            else
            {
                if (key.GetValue(AppPaths.RunRegistryValueName) is not null)
                    key.DeleteValue(AppPaths.RunRegistryValueName, throwOnMissingValue: false);
            }
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }
}
