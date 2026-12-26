using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace MusePcAgent.Core;

/// <summary>Kết quả trích văn bản tài liệu (doc.read).</summary>
public sealed record DocReadResult(
    string Format,          // "pdf" | "docx"
    string Text,
    bool Truncated,         // bị cắt vì max_chars hoặc max_pages
    int? TotalPages,        // PDF: tổng số trang nhận diện được; DOCX: null
    int? PagesRead);        // PDF: số trang đã trích

/// <summary>
/// Đọc PDF/DOCX phía Agent, không dependency ngoài (chỉ stdlib .NET):
///  - DOCX: System.IO.Compression + XML — đoạn văn (w:p) và bảng cơ bản
///    (hàng ngăn bằng xuống dòng, cột ngăn bằng " | "). Không đọc header/footer/footnote.
///  - PDF: parser tối thiểu lớp văn bản — cây trang Catalog/Pages/Kids (fallback: mọi
///    content stream theo thứ tự file), giải FlateDecode bằng zlib, trích chuỗi Tj/TJ/'/",
///    hỗ trợ ToUnicode CMap cơ bản (bfchar/bfrange) cho font subset kiểu Word xuất PDF.
///    PDF quét ảnh/không có lớp văn bản -> lỗi pdf_no_text_layer; PDF mã hóa -> pdf_encrypted.
/// Giới hạn: mặc định 20 trang (trần 100), tối đa 200.000 ký tự trả về.
/// Policy (đường dẫn nhạy cảm DENY, che [REDACTED:*] trừ thư mục tin cậy) do
/// PolicyEngine + executor cưỡng chế như file.read; lớp này chỉ trích văn bản thuần.
/// </summary>
public static class DocReader
{
    public const int DefaultMaxPages = 20;
    public const int MaxPagesCap = 100;
    public const int DefaultMaxChars = 200_000;
    public const int MaxCharsCap = 200_000;
    /// <summary>Trần kích thước file tài liệu nhận đọc (chống file khổng lồ/zip bomb phía DOCX còn trần riêng).</summary>
    public const long MaxDocFileBytes = 64L * 1024 * 1024;
    private const long MaxDocxXmlBytes = 64L * 1024 * 1024;
    private const int MaxPdfStreamBytes = 32 * 1024 * 1024;

    public static int NormalizeMaxPages(long? raw) =>
        raw is long v ? (int)Math.Clamp(v, 1L, MaxPagesCap) : DefaultMaxPages;

    public static int NormalizeMaxChars(long? raw) =>
        raw is long v ? (int)Math.Clamp(v, 1L, MaxCharsCap) : DefaultMaxChars;

    /// <summary>Đọc theo đuôi file (.pdf/.docx). Ném CommandException với mã lỗi rõ ràng.</summary>
    public static DocReadResult Read(string path, int maxPages, int maxChars, CancellationToken ct = default)
    {
        string ext = Path.GetExtension(path).ToLowerInvariant();
        if (ext is not (".pdf" or ".docx"))
            throw new CommandException("unsupported_doc_type",
                "doc.read chỉ hỗ trợ file .pdf và .docx (nhận được: " + (ext.Length == 0 ? "không có đuôi" : ext) + "). File text thường dùng file.read.");
        var info = new FileInfo(path);
        if (!info.Exists)
            throw new CommandException("not_found", "File không tồn tại: " + path);
        if (info.Length > MaxDocFileBytes)
            throw new CommandException("doc_too_large",
                $"File tài liệu {info.Length / (1024 * 1024)} MB vượt trần {MaxDocFileBytes / (1024 * 1024)} MB của doc.read.");
        byte[] bytes = File.ReadAllBytes(path);
        ct.ThrowIfCancellationRequested();
        return ext == ".docx"
            ? ReadDocx(bytes, maxChars, ct)
            : ReadPdf(bytes, maxPages, maxChars, ct);
    }

    private static (string Text, bool Truncated) CapChars(string text, int maxChars)
    {
        text = text.Trim('\r', '\n', ' ', '\t');
        if (text.Length <= maxChars) return (text, false);
        return (text.Substring(0, maxChars), true);
    }

    // =========================================================================
    // DOCX: zip + word/document.xml
    // =========================================================================

    public static DocReadResult ReadDocx(byte[] bytes, int maxChars, CancellationToken ct = default)
    {
        XDocument doc;
        try
        {
            using var ms = new MemoryStream(bytes, writable: false);
            using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
            var entry = zip.GetEntry("word/document.xml")
                ?? throw new CommandException("doc_parse_error",
                    "File .docx không có word/document.xml (không phải DOCX hợp lệ hoặc là .doc cũ đổi đuôi).");
            if (entry.Length > MaxDocxXmlBytes)
                throw new CommandException("doc_too_large", "Nội dung XML trong DOCX vượt trần an toàn (nghi zip bomb).");
            using var entryStream = entry.Open();
            using var capped = new MemoryStream();
            CopyCapped(entryStream, capped, MaxDocxXmlBytes);
            capped.Position = 0;
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, // chống XXE/billion laughs
                XmlResolver = null,
                MaxCharactersInDocument = MaxDocxXmlBytes,
            };
            using var reader = XmlReader.Create(capped, settings);
            doc = XDocument.Load(reader);
        }
        catch (CommandException) { throw; }
        catch (Exception ex) when (ex is InvalidDataException or XmlException or IOException)
        {
            throw new CommandException("doc_parse_error", "Không đọc được DOCX: " + ex.Message);
        }

        ct.ThrowIfCancellationRequested();
        XNamespace w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
        var body = doc.Root?.Element(w + "body")
            ?? throw new CommandException("doc_parse_error", "DOCX thiếu phần thân văn bản (w:body).");

        var lines = new List<string>();
        foreach (var child in body.Elements())
        {
            ct.ThrowIfCancellationRequested();
            if (child.Name == w + "p")
            {
                lines.Add(ParagraphText(child, w));
            }
            else if (child.Name == w + "tbl")
            {
                lines.AddRange(TableLines(child, w));
            }
            // sectPr và phần tử khác: bỏ qua
        }
        // Gộp nhiều dòng trống liên tiếp thành tối đa một dòng trống.
        var cleaned = new List<string>();
        foreach (string line in lines)
        {
            if (line.Length == 0 && (cleaned.Count == 0 || cleaned[^1].Length == 0))
                continue;
            cleaned.Add(line);
        }
        var (text, truncated) = CapChars(string.Join("\n", cleaned), maxChars);
        return new DocReadResult("docx", text, truncated, null, null);
    }

    private static void CopyCapped(Stream src, Stream dst, long cap)
    {
        byte[] buf = new byte[81920];
        long total = 0;
        int r;
        while ((r = src.Read(buf, 0, buf.Length)) > 0)
        {
            total += r;
            if (total > cap)
                throw new CommandException("doc_too_large", "Nội dung giải nén trong DOCX vượt trần an toàn (nghi zip bomb).");
            dst.Write(buf, 0, r);
        }
    }

    private static string ParagraphText(XElement paragraph, XNamespace w)
    {
        var sb = new StringBuilder();
        foreach (var node in paragraph.Descendants())
        {
            if (node.Name == w + "t")
                sb.Append(node.Value);
            else if (node.Name == w + "tab")
                sb.Append('\t');
            else if (node.Name == w + "br" || node.Name == w + "cr")
                sb.Append('\n');
            // w:instrText (mã trường), w:delText (văn bản đã xóa trong track changes): không lấy
        }
        return sb.ToString().TrimEnd();
    }

    private static IEnumerable<string> TableLines(XElement table, XNamespace w)
    {
        foreach (var row in table.Elements(w + "tr"))
        {
            var cells = new List<string>();
            foreach (var cell in row.Elements(w + "tc"))
            {
                var parts = new List<string>();
                foreach (var child in cell.Elements())
                {
                    if (child.Name == w + "p")
                    {
                        string t = ParagraphText(child, w).Replace("\n", " ").Trim();
                        if (t.Length > 0) parts.Add(t);
                    }
                    else if (child.Name == w + "tbl")
                    {
                        // Bảng lồng: gộp các hàng thành một ô, hàng ngăn bằng " / "
                        parts.Add(string.Join(" / ", TableLines(child, w)));
                    }
                }
                cells.Add(string.Join(" ", parts));
            }
            yield return string.Join(" | ", cells).TrimEnd();
        }
    }

    // =========================================================================
    // PDF: parser tối thiểu lớp văn bản
    // =========================================================================

    private sealed class PdfObject
    {
        public required int Number;
        public required string Dict;      // phần trước stream (Latin-1)
        public byte[]? StreamRaw;         // byte thô của stream nếu có
    }

    public static DocReadResult ReadPdf(byte[] bytes, int maxPages, int maxChars, CancellationToken ct = default)
    {
        if (bytes.Length < 8 || Encoding.Latin1.GetString(bytes, 0, Math.Min(1024, bytes.Length)).IndexOf("%PDF-", StringComparison.Ordinal) < 0)
            throw new CommandException("doc_parse_error", "File không bắt đầu bằng chữ ký %PDF- (không phải PDF hợp lệ).");

        // Latin-1: mỗi byte thành đúng một ký tự, giữ nguyên vị trí để cắt stream theo byte.
        string latin = Encoding.Latin1.GetString(bytes);
        if (Regex.IsMatch(latin, @"/Encrypt\b"))
            throw new CommandException("pdf_encrypted",
                "PDF có mã hóa/mật khẩu (/Encrypt); doc.read không giải mã được. Hãy mở bằng trình đọc PDF và xuất bản không mật khẩu.");

        var objects = ParseObjects(bytes, latin);
        ct.ThrowIfCancellationRequested();

        var toUnicode = CollectToUnicode(objects, ct);
        var pageContents = CollectPageContents(objects, latin);
        int totalPages = pageContents.Count;
        if (totalPages == 0)
            throw new CommandException("pdf_no_text_layer",
                "Không tìm thấy trang/nội dung văn bản nào trong PDF (có thể là PDF quét ảnh). Hãy dùng ui.ocr trên cửa sổ trình đọc PDF.");

        var sb = new StringBuilder();
        int pagesRead = 0;
        bool truncated = false;
        foreach (var contentStreams in pageContents)
        {
            if (pagesRead >= maxPages)
            {
                truncated = true;
                break;
            }
            ct.ThrowIfCancellationRequested();
            var pageText = new StringBuilder();
            foreach (byte[] streamBytes in contentStreams)
            {
                string extracted = ExtractTextFromContentStream(streamBytes, toUnicode);
                if (extracted.Length > 0)
                {
                    if (pageText.Length > 0 && !pageText.ToString().EndsWith('\n'))
                        pageText.Append('\n');
                    pageText.Append(extracted);
                }
            }
            pagesRead++;
            string page = pageText.ToString().Trim('\r', '\n', ' ', '\t');
            if (page.Length == 0) continue;
            if (sb.Length > 0) sb.Append("\n\n");
            sb.Append(page);
            if (sb.Length >= maxChars)
            {
                truncated = truncated || pagesRead < totalPages;
                break;
            }
        }

        var (text, capped) = CapChars(sb.ToString(), maxChars);
        if (text.Length == 0)
            throw new CommandException("pdf_no_text_layer",
                "PDF không có lớp văn bản trích được (thường là PDF quét ảnh/scan). Hãy dùng ui.ocr trên cửa sổ trình đọc PDF, hoặc OCR file trước.");
        return new DocReadResult("pdf", text, truncated || capped, totalPages, pagesRead);
    }

    private static Dictionary<int, PdfObject> ParseObjects(byte[] bytes, string latin)
    {
        var objects = new Dictionary<int, PdfObject>();
        foreach (Match m in Regex.Matches(latin, @"(?m)(?:^|\r|\n)\s*(\d+)\s+(\d+)\s+obj\b"))
        {
            int number = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
            int bodyStart = m.Index + m.Length;
            int endObj = latin.IndexOf("endobj", bodyStart, StringComparison.Ordinal);
            if (endObj < 0) continue;
            int streamKw = latin.IndexOf("stream", bodyStart, StringComparison.Ordinal);
            string dict;
            byte[]? streamRaw = null;
            if (streamKw >= 0 && streamKw < endObj &&
                (streamKw == bodyStart || latin[streamKw - 1] is '\r' or '\n' or ' ' or '>'))
            {
                dict = latin.Substring(bodyStart, streamKw - bodyStart);
                int dataStart = streamKw + "stream".Length;
                // Sau "stream" là CRLF hoặc LF (một ký tự xuống dòng duy nhất theo chuẩn).
                if (dataStart + 1 < bytes.Length && bytes[dataStart] == (byte)'\r' && bytes[dataStart + 1] == (byte)'\n')
                    dataStart += 2;
                else if (dataStart < bytes.Length && bytes[dataStart] is (byte)'\n' or (byte)'\r')
                    dataStart += 1;
                int dataEnd = latin.IndexOf("endstream", dataStart, StringComparison.Ordinal);
                if (dataEnd >= dataStart)
                {
                    // Bỏ xuống dòng ngay trước endstream (không thuộc dữ liệu).
                    int trimmedEnd = dataEnd;
                    if (trimmedEnd > dataStart && bytes[trimmedEnd - 1] == (byte)'\n') trimmedEnd--;
                    if (trimmedEnd > dataStart && bytes[trimmedEnd - 1] == (byte)'\r') trimmedEnd--;
                    int len = Math.Min(trimmedEnd - dataStart, MaxPdfStreamBytes);
                    streamRaw = bytes.AsSpan(dataStart, len).ToArray();
                }
            }
            else
            {
                dict = latin.Substring(bodyStart, endObj - bodyStart);
            }
            // Object stream nén (/ObjStm, PDF 1.5+ object streams) không được giải ở parser tối thiểu:
            // trang/font nằm trong đó sẽ không thấy -> rơi về fallback content stream hoặc pdf_no_text_layer.
            objects[number] = new PdfObject { Number = number, Dict = dict, StreamRaw = streamRaw };
        }
        return objects;
    }

    private static byte[]? DecodeStream(PdfObject obj)
    {
        if (obj.StreamRaw is null) return null;
        if (Regex.IsMatch(obj.Dict, @"/FlateDecode\b|/Fl\b"))
        {
            try
            {
                using var input = new MemoryStream(obj.StreamRaw);
                using var zlib = new ZLibStream(input, CompressionMode.Decompress);
                using var output = new MemoryStream();
                CopyCappedPdf(zlib, output);
                return output.ToArray();
            }
            catch
            {
                // Một số PDF ghi raw DEFLATE không header zlib: thử lại bằng DeflateStream.
                try
                {
                    using var input = new MemoryStream(obj.StreamRaw);
                    using var deflate = new DeflateStream(input, CompressionMode.Decompress);
                    using var output = new MemoryStream();
                    CopyCappedPdf(deflate, output);
                    return output.ToArray();
                }
                catch
                {
                    return null;
                }
            }
        }
        if (Regex.IsMatch(obj.Dict, @"/Filter\b"))
            return null; // Lọc khác (LZW/ASCII85/JBIG2...): parser tối thiểu không giải.
        return obj.StreamRaw;
    }

    private static void CopyCappedPdf(Stream src, Stream dst)
    {
        byte[] buf = new byte[81920];
        long total = 0;
        int r;
        while ((r = src.Read(buf, 0, buf.Length)) > 0)
        {
            total += r;
            if (total > MaxPdfStreamBytes)
                throw new InvalidDataException("stream PDF giải nén vượt trần an toàn");
            dst.Write(buf, 0, r);
        }
    }

    /// <summary>Danh sách trang theo thứ tự đọc; mỗi trang là danh sách content stream đã giải nén.</summary>
    private static List<List<byte[]>> CollectPageContents(Dictionary<int, PdfObject> objects, string latin)
    {
        var pages = new List<List<byte[]>>();
        // Đường chính: Catalog -> /Pages -> Kids đệ quy tới /Type /Page.
        int? pagesRoot = null;
        foreach (var obj in objects.Values)
        {
            if (Regex.IsMatch(obj.Dict, @"/Type\s*/Catalog\b"))
            {
                var m = Regex.Match(obj.Dict, @"/Pages\s+(\d+)\s+\d+\s+R");
                if (m.Success)
                    pagesRoot = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
                break;
            }
        }
        if (pagesRoot is int root && objects.ContainsKey(root))
        {
            var visited = new HashSet<int>();
            CollectKids(root, objects, pages, visited, depth: 0);
            if (pages.Count > 0)
                return pages;
        }

        // Fallback 1: mọi object /Type /Page theo thứ tự số object.
        foreach (var obj in objects.Values.OrderBy(o => o.Number))
        {
            if (Regex.IsMatch(obj.Dict, @"/Type\s*/Page\b(?!s)"))
                pages.Add(ContentStreamsOf(obj, objects));
        }
        if (pages.Count > 0)
            return pages;

        // Fallback 2: mọi stream chứa toán tử vẽ chữ Tj/TJ coi như một trang (PDF tối giản/xref hỏng).
        foreach (var obj in objects.Values.OrderBy(o => o.Number))
        {
            byte[]? decoded = DecodeStream(obj);
            if (decoded is null || decoded.Length == 0) continue;
            string s = Encoding.Latin1.GetString(decoded);
            if (s.Contains(" Tj") || s.Contains(" TJ") || s.Contains("BT"))
                pages.Add(new List<byte[]> { decoded });
        }
        return pages;
    }

    private static void CollectKids(int number, Dictionary<int, PdfObject> objects,
        List<List<byte[]>> pages, HashSet<int> visited, int depth)
    {
        if (depth > 32 || !visited.Add(number)) return;
        if (!objects.TryGetValue(number, out var obj)) return;
        bool isPage = Regex.IsMatch(obj.Dict, @"/Type\s*/Page\b(?!s)");
        var kidsMatch = Regex.Match(obj.Dict, @"/Kids\s*\[(.*?)\]", RegexOptions.Singleline);
        if (isPage || !kidsMatch.Success)
        {
            if (isPage || Regex.IsMatch(obj.Dict, @"/Contents\b"))
                pages.Add(ContentStreamsOf(obj, objects));
            return;
        }
        foreach (Match kid in Regex.Matches(kidsMatch.Groups[1].Value, @"(\d+)\s+\d+\s+R"))
            CollectKids(int.Parse(kid.Groups[1].Value, CultureInfo.InvariantCulture), objects, pages, visited, depth + 1);
    }

    private static List<byte[]> ContentStreamsOf(PdfObject page, Dictionary<int, PdfObject> objects)
    {
        var result = new List<byte[]>();
        var contents = Regex.Match(page.Dict, @"/Contents\s+(\[(.*?)\]|(\d+)\s+\d+\s+R)", RegexOptions.Singleline);
        if (!contents.Success)
        {
            // Trang tự chứa stream (PDF tối giản).
            byte[]? own = DecodeStream(page);
            if (own is not null) result.Add(own);
            return result;
        }
        if (contents.Groups[3].Success)
        {
            AddDecoded(int.Parse(contents.Groups[3].Value, CultureInfo.InvariantCulture));
        }
        else
        {
            foreach (Match r in Regex.Matches(contents.Groups[2].Value, @"(\d+)\s+\d+\s+R"))
                AddDecoded(int.Parse(r.Groups[1].Value, CultureInfo.InvariantCulture));
        }
        return result;

        void AddDecoded(int number)
        {
            if (objects.TryGetValue(number, out var contentObj))
            {
                byte[]? decoded = DecodeStream(contentObj);
                if (decoded is not null) result.Add(decoded);
            }
        }
    }

    // ---- ToUnicode CMap cơ bản (font subset: mã glyph 2 byte -> Unicode) ----

    private static Dictionary<int, string> CollectToUnicode(Dictionary<int, PdfObject> objects, CancellationToken ct)
    {
        var map = new Dictionary<int, string>();
        foreach (var obj in objects.Values)
        {
            ct.ThrowIfCancellationRequested();
            if (obj.StreamRaw is null) continue;
            byte[]? decoded = DecodeStream(obj);
            if (decoded is null) continue;
            string s = Encoding.Latin1.GetString(decoded);
            if (!s.Contains("beginbfchar") && !s.Contains("beginbfrange")) continue;

            foreach (Match section in Regex.Matches(s, @"beginbfchar(.*?)endbfchar", RegexOptions.Singleline))
            {
                foreach (Match pair in Regex.Matches(section.Groups[1].Value, @"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>"))
                {
                    if (TryParseHexInt(pair.Groups[1].Value, out int code))
                        map[code] = DecodeUtf16BeHex(pair.Groups[2].Value);
                }
            }
            foreach (Match section in Regex.Matches(s, @"beginbfrange(.*?)endbfrange", RegexOptions.Singleline))
            {
                // Dạng <lo> <hi> <dstStart> và dạng <lo> <hi> [<d1> <d2> ...]
                foreach (Match range in Regex.Matches(section.Groups[1].Value,
                             @"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(?:<([0-9A-Fa-f]+)>|\[(.*?)\])",
                             RegexOptions.Singleline))
                {
                    if (!TryParseHexInt(range.Groups[1].Value, out int lo) ||
                        !TryParseHexInt(range.Groups[2].Value, out int hi) || hi < lo || hi - lo > 65535)
                        continue;
                    if (range.Groups[3].Success)
                    {
                        string dst = DecodeUtf16BeHex(range.Groups[3].Value);
                        if (dst.Length == 0) continue;
                        for (int code = lo; code <= hi; code++)
                        {
                            // Tăng ký tự cuối của chuỗi đích theo độ lệch (đủ cho dải chữ thường gặp).
                            var chars = dst.ToCharArray();
                            chars[^1] = (char)(chars[^1] + (code - lo));
                            map[code] = new string(chars);
                        }
                    }
                    else
                    {
                        var dsts = Regex.Matches(range.Groups[4].Value, @"<([0-9A-Fa-f]+)>");
                        for (int i = 0; i < dsts.Count && lo + i <= hi; i++)
                            map[lo + i] = DecodeUtf16BeHex(dsts[i].Groups[1].Value);
                    }
                }
            }
        }
        return map;
    }

    private static bool TryParseHexInt(string hex, out int value) =>
        int.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);

    private static string DecodeUtf16BeHex(string hex)
    {
        if (hex.Length % 2 == 1) hex = "0" + hex;
        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = byte.Parse(hex.AsSpan(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        if (bytes.Length % 2 == 0 && bytes.Length >= 2)
            return Encoding.BigEndianUnicode.GetString(bytes);
        return Encoding.Latin1.GetString(bytes);
    }

    // ---- Trích chuỗi vẽ chữ trong content stream ----

    private static string ExtractTextFromContentStream(byte[] content, Dictionary<int, string> toUnicode)
    {
        string s = Encoding.Latin1.GetString(content);
        var sb = new StringBuilder();
        var operands = new List<object>(); // byte[] (chuỗi), List<object> (mảng TJ), double (số), string (tên /X)
        int i = 0;
        while (i < s.Length)
        {
            char c = s[i];
            if (char.IsWhiteSpace(c) || c == '\0') { i++; continue; }
            if (c == '%') // chú thích tới cuối dòng
            {
                while (i < s.Length && s[i] is not ('\n' or '\r')) i++;
                continue;
            }
            if (c == '(')
            {
                operands.Add(ParseLiteralString(s, ref i));
                continue;
            }
            if (c == '<' && i + 1 < s.Length && s[i + 1] != '<')
            {
                operands.Add(ParseHexString(s, ref i));
                continue;
            }
            if (c == '<' && i + 1 < s.Length && s[i + 1] == '<')
            {
                int end = s.IndexOf(">>", i + 2, StringComparison.Ordinal);
                i = end < 0 ? s.Length : end + 2;
                operands.Clear();
                continue;
            }
            if (c == '[')
            {
                operands.Add(ParseArray(s, ref i));
                continue;
            }
            if (c == ']') { i++; continue; }
            if (c == '/')
            {
                int start = i;
                i++; // bỏ '/' (chính nó là delimiter, không tự tiến được)
                while (i < s.Length && !IsPdfDelimiter(s[i])) i++;
                operands.Add(s.Substring(start, i - start));
                continue;
            }
            // Từ (số hoặc toán tử)
            int wStart = i;
            while (i < s.Length && !IsPdfDelimiter(s[i])) i++;
            if (i == wStart) { i++; continue; }
            string word = s.Substring(wStart, i - wStart);
            if (double.TryParse(word, NumberStyles.Float, CultureInfo.InvariantCulture, out double num) &&
                word.Any(ch => char.IsDigit(ch)))
            {
                operands.Add(num);
                continue;
            }
            ApplyOperator(word, operands, sb, toUnicode);
            operands.Clear();
        }
        return sb.ToString();
    }

    private static bool IsPdfDelimiter(char c) =>
        char.IsWhiteSpace(c) || c is '(' or ')' or '<' or '>' or '[' or ']' or '{' or '}' or '/' or '%';

    private static void ApplyOperator(string op, List<object> operands, StringBuilder sb,
        Dictionary<int, string> toUnicode)
    {
        switch (op)
        {
            case "Tj":
            case "'":  // xuống dòng + vẽ chuỗi
            case "\"": // đặt khoảng cách từ/ký tự + xuống dòng + vẽ chuỗi
                if (op is "'" or "\"") AppendNewline(sb);
                if (operands.LastOrDefault() is byte[] str)
                    sb.Append(DecodePdfString(str, toUnicode));
                break;
            case "TJ":
                if (operands.LastOrDefault() is List<object> arr)
                {
                    foreach (object item in arr)
                    {
                        if (item is byte[] part)
                            sb.Append(DecodePdfString(part, toUnicode));
                        else if (item is double adjust && adjust < -250 &&
                                 sb.Length > 0 && !char.IsWhiteSpace(sb[^1]))
                            sb.Append(' '); // khoảng dịch âm lớn = khoảng trắng giữa từ
                    }
                }
                break;
            case "Td":
            case "TD":
                // Dịch vị trí: dịch dọc đáng kể coi như xuống dòng mới.
                if (operands.Count >= 2 && operands[^1] is double ty && Math.Abs(ty) > 1)
                    AppendNewline(sb);
                else if (operands.Count >= 2 && operands[^2] is double tx && Math.Abs(tx) > 1 &&
                         sb.Length > 0 && !char.IsWhiteSpace(sb[^1]))
                    sb.Append(' ');
                break;
            case "T*":
            case "ET":
                AppendNewline(sb);
                break;
        }
    }

    private static void AppendNewline(StringBuilder sb)
    {
        if (sb.Length > 0 && sb[^1] != '\n')
            sb.Append('\n');
    }

    private static byte[] ParseLiteralString(string s, ref int i)
    {
        // s[i] == '('; xử lý ngoặc lồng + escape \n \r \t \( \) \\ \ddd + nối dòng bằng \
        var bytes = new List<byte>();
        int depth = 1;
        i++;
        while (i < s.Length && depth > 0)
        {
            char c = s[i++];
            if (c == '\\' && i < s.Length)
            {
                char e = s[i++];
                switch (e)
                {
                    case 'n': bytes.Add((byte)'\n'); break;
                    case 'r': bytes.Add((byte)'\r'); break;
                    case 't': bytes.Add((byte)'\t'); break;
                    case 'b': bytes.Add(8); break;
                    case 'f': bytes.Add(12); break;
                    case '(' or ')' or '\\': bytes.Add((byte)e); break;
                    case '\r':
                        if (i < s.Length && s[i] == '\n') i++;
                        break;
                    case '\n':
                        break;
                    default:
                        if (e is >= '0' and <= '7')
                        {
                            int val = e - '0';
                            for (int k = 0; k < 2 && i < s.Length && s[i] is >= '0' and <= '7'; k++)
                                val = val * 8 + (s[i++] - '0');
                            bytes.Add((byte)(val & 0xFF));
                        }
                        else bytes.Add((byte)e);
                        break;
                }
            }
            else if (c == '(')
            {
                depth++;
                bytes.Add((byte)c);
            }
            else if (c == ')')
            {
                depth--;
                if (depth > 0) bytes.Add((byte)c);
            }
            else
            {
                bytes.Add((byte)c); // Latin-1: ký tự = byte gốc
            }
        }
        return bytes.ToArray();
    }

    private static byte[] ParseHexString(string s, ref int i)
    {
        // s[i] == '<' đơn
        i++;
        var hex = new StringBuilder();
        while (i < s.Length && s[i] != '>')
        {
            if (!char.IsWhiteSpace(s[i])) hex.Append(s[i]);
            i++;
        }
        if (i < s.Length) i++; // bỏ '>'
        string h = hex.ToString();
        if (h.Length % 2 == 1) h += "0";
        var bytes = new byte[h.Length / 2];
        for (int k = 0; k < bytes.Length; k++)
        {
            if (!byte.TryParse(h.AsSpan(k * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out bytes[k]))
                bytes[k] = 0;
        }
        return bytes;
    }

    private static List<object> ParseArray(string s, ref int i)
    {
        // s[i] == '['; phần tử: chuỗi literal/hex, số, tên
        var items = new List<object>();
        i++;
        while (i < s.Length)
        {
            char c = s[i];
            if (char.IsWhiteSpace(c)) { i++; continue; }
            if (c == ']') { i++; break; }
            if (c == '(') { items.Add(ParseLiteralString(s, ref i)); continue; }
            if (c == '<' && i + 1 < s.Length && s[i + 1] != '<') { items.Add(ParseHexString(s, ref i)); continue; }
            if (c == '/')
            {
                int start = i;
                i++; // bỏ '/'
                while (i < s.Length && !IsPdfDelimiter(s[i])) i++;
                items.Add(s.Substring(start, i - start));
                continue;
            }
            int wStart = i;
            while (i < s.Length && !IsPdfDelimiter(s[i])) i++;
            if (i == wStart) { i++; continue; }
            string word = s.Substring(wStart, i - wStart);
            if (double.TryParse(word, NumberStyles.Float, CultureInfo.InvariantCulture, out double num))
                items.Add(num);
        }
        return items;
    }

    private static string DecodePdfString(byte[] bytes, Dictionary<int, string> toUnicode)
    {
        if (bytes.Length == 0) return "";
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);

        // Font subset 2 byte/mã kèm ToUnicode: nếu phần lớn cặp byte tra được CMap thì dùng CMap.
        if (toUnicode.Count > 0 && bytes.Length % 2 == 0 && bytes.Length >= 2)
        {
            int pairs = bytes.Length / 2;
            int hits = 0;
            for (int k = 0; k < pairs; k++)
            {
                int code = (bytes[k * 2] << 8) | bytes[k * 2 + 1];
                if (toUnicode.ContainsKey(code)) hits++;
            }
            if (hits > 0 && hits >= pairs * 0.6)
            {
                var sb = new StringBuilder();
                for (int k = 0; k < pairs; k++)
                {
                    int code = (bytes[k * 2] << 8) | bytes[k * 2 + 1];
                    if (toUnicode.TryGetValue(code, out string? mapped))
                        sb.Append(mapped);
                    else if (bytes[k * 2] == 0 && bytes[k * 2 + 1] is >= 0x20 and < 0x7F)
                        sb.Append((char)bytes[k * 2 + 1]);
                    // mã không tra được: bỏ qua thay vì phun ký tự điều khiển
                }
                return sb.ToString();
            }
        }

        // Font đơn byte WinAnsiEncoding xấp xỉ: Latin-1 + bảng CP1252 cho 0x80..0x9F.
        var result = new StringBuilder(bytes.Length);
        foreach (byte b in bytes)
        {
            if (b is >= 0x80 and <= 0x9F)
                result.Append(Cp1252High[b - 0x80]);
            else if (b >= 0x20 || b is (byte)'\n' or (byte)'\r' or (byte)'\t')
                result.Append((char)b);
            // byte điều khiển khác: bỏ
        }
        return result.ToString();
    }

    private static readonly char[] Cp1252High =
    {
        '€', '\u0081', '‚', 'ƒ', '„', '…', '†', '‡',
        'ˆ', '‰', 'Š', '‹', 'Œ', '\u008D', 'Ž', '\u008F',
        '\u0090', '‘', '’', '“', '”', '•', '–', '—',
        '˜', '™', 'š', '›', 'œ', '\u009D', 'ž', 'Ÿ',
    };
}
