using System.Text;

namespace MusePcAgent.Core;

/// <summary>
/// file.patch: thay đúng 1 đoạn văn bản duy nhất trong file text.
///  - old_text phải khớp đúng 1 lần: 0 lần -> patch_not_found, nhiều lần -> patch_ambiguous (nêu số lần).
///  - Trước khi ghi, tự lưu bản gốc cạnh file thành "&lt;file&gt;.bak" (ghi đè .bak cũ).
///  - Giữ nguyên encoding và BOM (UTF-8 có/không BOM, UTF-16 LE/BE có BOM; file không BOM
///    phải là UTF-8 hợp lệ, không đoán bảng mã ANSI để tránh làm hỏng file).
///  - Giữ nguyên kiểu xuống dòng của file: nếu old_text dùng \n mà file dùng CRLF (hoặc ngược lại)
///    thì tự đổi old_text/new_text sang kiểu của file trước khi khớp/thay.
/// Policy: áp nhất quán với file.write — đường dẫn nhạy cảm bị cấm; file đã tồn tại (patch luôn
/// sửa file đã có) phải qua CONFIRM của người dùng trước khi ghi.
/// </summary>
public static class FilePatcher
{
    public const long MaxFileBytes = 10 * 1024 * 1024;
    public const int MaxTextChars = 256 * 1024;

    public sealed record PatchResult(string BackupPath, string EncodingName, long BytesWritten, int Occurrences);

    public static PatchResult Apply(string fullPath, string oldText, string newText, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(oldText))
            throw new CommandException("bad_params", "Thiếu old_text (đoạn văn bản cũ cần thay).");
        if (oldText.Length > MaxTextChars || newText.Length > MaxTextChars)
            throw new CommandException("bad_params", $"old_text/new_text tối đa {MaxTextChars / 1024} nghìn ký tự mỗi đoạn.");
        if (string.Equals(oldText, newText, StringComparison.Ordinal))
            throw new CommandException("bad_params", "old_text và new_text giống hệt nhau, không có gì để thay.");
        if (!File.Exists(fullPath))
            throw new CommandException("not_found", "File không tồn tại: " + fullPath);

        byte[] originalBytes;
        try
        {
            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length > MaxFileBytes)
                throw new CommandException("bad_params",
                    $"File quá lớn để patch ({fs.Length} byte, tối đa {MaxFileBytes / (1024 * 1024)} MB).");
            originalBytes = new byte[fs.Length];
            int read = 0;
            while (read < originalBytes.Length)
            {
                ct.ThrowIfCancellationRequested();
                int r = fs.Read(originalBytes, read, originalBytes.Length - read);
                if (r <= 0) break;
                read += r;
            }
            if (read < originalBytes.Length)
                Array.Resize(ref originalBytes, read);
        }
        catch (CommandException) { throw; }
        catch (UnauthorizedAccessException ex)
        {
            throw new CommandException("access_denied", "Không có quyền đọc file: " + ex.Message);
        }
        catch (IOException ex)
        {
            throw new CommandException("io_error", "Lỗi đọc file: " + ex.Message);
        }

        var (encoding, bom, encodingName) = DetectEncoding(originalBytes);
        string content;
        try
        {
            content = encoding.GetString(originalBytes, bom.Length, originalBytes.Length - bom.Length);
        }
        catch (DecoderFallbackException)
        {
            throw new CommandException("bad_params",
                "File không phải văn bản UTF-8/UTF-16 hợp lệ; file.patch chỉ sửa file text.");
        }

        // Khớp chính xác trước; không thấy thì thử đổi kiểu xuống dòng của old_text sang kiểu của file.
        string search = oldText;
        string replacement = newText;
        int occurrences = CountOccurrences(content, search);
        if (occurrences == 0)
        {
            string fileNewline = DetectNewline(content);
            string convertedOld = ConvertNewlines(oldText, fileNewline);
            if (!string.Equals(convertedOld, oldText, StringComparison.Ordinal))
            {
                int convertedCount = CountOccurrences(content, convertedOld);
                if (convertedCount > 0)
                {
                    search = convertedOld;
                    replacement = ConvertNewlines(newText, fileNewline);
                    occurrences = convertedCount;
                }
            }
        }

        if (occurrences == 0)
            throw new CommandException("patch_not_found",
                "Không tìm thấy old_text trong file (khớp 0 lần). Hãy đọc lại file bằng file.read rồi patch đúng đoạn hiện tại.");
        if (occurrences > 1)
            throw new CommandException("patch_ambiguous",
                $"old_text khớp {occurrences} lần trong file; hãy mở rộng đoạn old_text kèm ngữ cảnh xung quanh để khớp đúng 1 lần duy nhất.");

        string patched = content.Replace(search, replacement, StringComparison.Ordinal);
        byte[] patchedBody = encoding.GetBytes(patched);
        byte[] patchedBytes = new byte[bom.Length + patchedBody.Length];
        bom.CopyTo(patchedBytes, 0);
        patchedBody.CopyTo(patchedBytes, bom.Length);

        string backupPath = fullPath + ".bak";
        ct.ThrowIfCancellationRequested();
        try
        {
            // Lưu .bak (bản gốc nguyên byte) TRƯỚC khi chạm vào file chính.
            File.WriteAllBytes(backupPath, originalBytes);
            using var outFs = new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.None);
            outFs.Write(patchedBytes, 0, patchedBytes.Length);
            outFs.Flush(true);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new CommandException("access_denied", "Không có quyền ghi file/.bak: " + ex.Message);
        }
        catch (IOException ex)
        {
            throw new CommandException("io_error", "Lỗi ghi file (bản gốc còn ở .bak nếu đã lưu được): " + ex.Message);
        }

        return new PatchResult(backupPath, encodingName, patchedBytes.Length, 1);
    }

    private static (Encoding Encoding, byte[] Bom, string Name) DetectEncoding(byte[] bytes)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            return (new UTF8Encoding(false, throwOnInvalidBytes: true), new byte[] { 0xEF, 0xBB, 0xBF }, "utf-8-bom");
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            return (new UnicodeEncoding(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true),
                new byte[] { 0xFF, 0xFE }, "utf-16le");
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            return (new UnicodeEncoding(bigEndian: true, byteOrderMark: false, throwOnInvalidBytes: true),
                new byte[] { 0xFE, 0xFF }, "utf-16be");
        return (new UTF8Encoding(false, throwOnInvalidBytes: true), Array.Empty<byte>(), "utf-8");
    }

    private static int CountOccurrences(string haystack, string needle)
    {
        int count = 0;
        int idx = 0;
        while (idx <= haystack.Length - needle.Length)
        {
            int found = haystack.IndexOf(needle, idx, StringComparison.Ordinal);
            if (found < 0) break;
            count++;
            idx = found + needle.Length;
        }
        return count;
    }

    private static string DetectNewline(string content)
    {
        int crlf = 0, lfOnly = 0;
        for (int i = 0; i < content.Length; i++)
        {
            if (content[i] != '\n') continue;
            if (i > 0 && content[i - 1] == '\r') crlf++;
            else lfOnly++;
        }
        return crlf >= lfOnly && crlf > 0 ? "\r\n" : "\n";
    }

    private static string ConvertNewlines(string text, string newline) =>
        text.Replace("\r\n", "\n").Replace("\r", "\n").Replace("\n", newline);
}
