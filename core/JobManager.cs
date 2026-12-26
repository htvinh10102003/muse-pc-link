using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;

namespace MusePcAgent.Core;

/// <summary>
/// Job shell chạy nền (job.start/status/cancel): lệnh dài không giữ vòng gọi shell.exec.
/// Thuần .NET (chạy cả Linux cho test lẫn Windows): chạy trực tiếp argv[0] qua ArgumentList,
/// tuyệt đối không qua cmd /c — cùng cách shell.exec. Policy CONFIRM/DENY do PolicyEngine
/// cưỡng chế trước khi tới đây (job.start phân quyền như shell.exec).
///  - Tối đa <see cref="MaxConcurrentJobs"/> job đang chạy; vượt -> lỗi job_limit rõ ràng.
///  - Mỗi job tự hủy sau thời gian tối đa (mặc định/trần 30 phút).
///  - Log stdout+stderr gộp theo thứ tự dòng tới, mỗi dòng đánh dấu [stdout]/[stderr],
///    giữ tối đa <see cref="MaxLogBytes"/> byte gần nhất; đọc theo offset tuyệt đối
///    (offset/next_offset), đoạn bị cắt đầu được báo bằng log_dropped_bytes.
///  - job.cancel / hết giờ / phiên kết thúc: giết cả cây tiến trình.
/// </summary>
public sealed class JobManager : IDisposable
{
    public const int DefaultMaxConcurrentJobs = 4;
    public const int DefaultMaxLogBytes = 1024 * 1024; // 1 MB/job
    public const int MaxStatusChunkBytes = 64 * 1024;
    public static readonly TimeSpan DefaultMaxDuration = TimeSpan.FromMinutes(30);
    private const int MaxRetainedFinishedJobs = 32;

    private readonly object _lock = new();
    private readonly Dictionary<string, Job> _jobs = new(StringComparer.Ordinal);
    private readonly IClock _clock;
    private readonly Action<Process>? _onProcessStarted;
    private readonly Action<string, JsonObject>? _onAudit;
    private bool _disposed;

    public int MaxConcurrentJobs { get; }
    public int MaxLogBytes { get; }
    public TimeSpan MaxDuration { get; }

    /// <param name="onProcessStarted">Đăng ký tiến trình với ProcessTracker của Agent (kill switch giết theo).</param>
    /// <param name="onAudit">Ghi sự kiện vòng đời job (job_start/job_done/job_cancelled) vào audit; tự nuốt lỗi.</param>
    public JobManager(
        IClock? clock = null,
        int maxConcurrentJobs = DefaultMaxConcurrentJobs,
        int maxLogBytes = DefaultMaxLogBytes,
        TimeSpan? maxDuration = null,
        Action<Process>? onProcessStarted = null,
        Action<string, JsonObject>? onAudit = null)
    {
        _clock = clock ?? SystemClock.Instance;
        MaxConcurrentJobs = Math.Max(1, maxConcurrentJobs);
        MaxLogBytes = Math.Max(4096, maxLogBytes);
        MaxDuration = maxDuration is { } d && d > TimeSpan.Zero ? d : DefaultMaxDuration;
        _onProcessStarted = onProcessStarted;
        _onAudit = onAudit;
    }

    public int RunningCount
    {
        get { lock (_lock) return _jobs.Values.Count(j => j.State == "running"); }
    }

    /// <summary>
    /// Khởi chạy job, trả job_id ngay. timeoutMs null -> trần MaxDuration; có giá trị thì kẹp 1s..MaxDuration.
    /// Ném CommandException: job_limit (đủ job đang chạy), exec_failed (không khởi chạy được), bad_params.
    /// </summary>
    public JsonObject Start(IReadOnlyList<string> argv, string? cwd, long? timeoutMs, string sessionId)
    {
        if (argv is null || argv.Count == 0 || string.IsNullOrWhiteSpace(argv[0]))
            throw new CommandException("bad_params", "Thiếu mảng argv.");
        TimeSpan duration = timeoutMs is long t
            ? TimeSpan.FromMilliseconds(Math.Clamp(t, 1000L, (long)MaxDuration.TotalMilliseconds))
            : MaxDuration;

        var psi = new ProcessStartInfo(argv[0])
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        if (!string.IsNullOrWhiteSpace(cwd))
            psi.WorkingDirectory = cwd;
        for (int i = 1; i < argv.Count; i++)
            psi.ArgumentList.Add(argv[i]);

        lock (_lock)
        {
            if (_disposed)
                throw new CommandException("exec_failed", "Agent đang tắt; không khởi chạy job mới.");
            int running = _jobs.Values.Count(j => j.State == "running");
            if (running >= MaxConcurrentJobs)
                throw new CommandException("job_limit",
                    $"Đang có {running} job chạy nền (tối đa {MaxConcurrentJobs}); chờ job xong hoặc job.cancel bớt rồi thử lại.");
        }

        Process proc;
        try
        {
            proc = Process.Start(psi)
                ?? throw new CommandException("exec_failed", "Không khởi chạy được tiến trình: " + argv[0]);
        }
        catch (CommandException) { throw; }
        catch (Exception ex)
        {
            throw new CommandException("exec_failed", $"Không chạy được '{argv[0]}': {ex.Message}");
        }

        var job = new Job(
            id: "job_" + Guid.NewGuid().ToString("N"),
            argv: argv.ToArray(),
            cwd: cwd,
            sessionId: sessionId,
            process: proc,
            startedAt: _clock.UtcNow,
            deadline: _clock.UtcNow + duration,
            maxLogBytes: MaxLogBytes);

        lock (_lock)
        {
            // Kiểm lại giới hạn sau khi spawn (hai job.start đồng thời cùng qua vòng kiểm đầu):
            // vượt trần thì giết ngay tiến trình vừa spawn, không để chạy lậu ngoài sổ.
            int running = _jobs.Values.Count(j => j.State == "running");
            if (_disposed || running >= MaxConcurrentJobs)
            {
                TryKillTree(proc);
                proc.Dispose();
                throw new CommandException("job_limit",
                    $"Đang có {running} job chạy nền (tối đa {MaxConcurrentJobs}); chờ job xong hoặc job.cancel bớt rồi thử lại.");
            }
            _jobs[job.Id] = job;
            PruneFinishedLocked();
        }

        try { _onProcessStarted?.Invoke(proc); } catch { }
        try { proc.StandardInput.Close(); } catch { }

        Audit("job_start", job, new JsonObject
        {
            ["timeout_ms"] = (long)duration.TotalMilliseconds,
        });

        _ = Task.Run(() => RunJobAsync(job, duration));

        return new JsonObject
        {
            ["job_id"] = job.Id,
            ["state"] = "running",
            ["pid"] = SafePid(proc),
            ["started_at"] = job.StartedAt.ToUnixTimeSeconds(),
            ["timeout_ms"] = (long)duration.TotalMilliseconds,
            ["command"] = job.CommandSummary,
        };
    }

    /// <summary>
    /// Trạng thái + một đoạn log từ offset tuyệt đối (byte). offset âm/thiếu -> 0;
    /// offset nhỏ hơn phần log còn giữ -> trả từ đầu phần còn giữ, offset thực tế nằm ở
    /// trường offset và log_dropped_bytes cho biết đã mất bao nhiêu byte đầu.
    /// Mỗi lần tối đa <see cref="MaxStatusChunkBytes"/> byte; next_offset để đọc tiếp.
    /// </summary>
    public JsonObject Status(string? jobId, long? offset)
    {
        var job = GetJobOrThrow(jobId);
        long want = Math.Max(0L, offset ?? 0L);
        var (log, actualOffset, nextOffset, dropped, total) = job.ReadLog(want, MaxStatusChunkBytes);
        var result = new JsonObject
        {
            ["job_id"] = job.Id,
            ["state"] = job.State,
            ["exit_code"] = job.ExitCode is int ec ? ec : null,
            ["timed_out"] = job.TimedOut,
            ["command"] = job.CommandSummary,
            ["started_at"] = job.StartedAt.ToUnixTimeSeconds(),
            ["finished_at"] = job.FinishedAt?.ToUnixTimeSeconds(),
            ["log"] = log,
            ["offset"] = actualOffset,
            ["next_offset"] = nextOffset,
            ["log_total_bytes"] = total,
            ["log_dropped_bytes"] = dropped,
            ["log_truncated"] = dropped > 0,
        };
        if (job.CancelReason is not null)
            result["cancel_reason"] = job.CancelReason;
        return result;
    }

    /// <summary>Hủy job đang chạy (giết cây tiến trình). Job đã xong -> trả trạng thái hiện tại, cancelled=false.</summary>
    public JsonObject Cancel(string? jobId, string reason = "user_cancel")
    {
        var job = GetJobOrThrow(jobId);
        bool wasRunning = job.RequestCancel(reason);
        if (wasRunning)
            Audit("job_cancelled", job, new JsonObject { ["reason"] = reason });
        return new JsonObject
        {
            ["job_id"] = job.Id,
            ["state"] = job.State,
            ["cancelled"] = wasRunning,
            ["exit_code"] = job.ExitCode is int ec ? ec : null,
        };
    }

    /// <summary>Hủy mọi job đang chạy (phiên kết thúc/khóa máy/dừng khẩn cấp/Agent thoát).</summary>
    public int CancelAll(string reason)
    {
        List<Job> running;
        lock (_lock)
            running = _jobs.Values.Where(j => j.State == "running").ToList();
        int n = 0;
        foreach (var job in running)
        {
            if (job.RequestCancel(reason))
            {
                n++;
                Audit("job_cancelled", job, new JsonObject { ["reason"] = reason });
            }
        }
        return n;
    }

    public void Dispose()
    {
        lock (_lock) _disposed = true;
        CancelAll("agent_exit");
    }

    private Job GetJobOrThrow(string? jobId)
    {
        if (string.IsNullOrWhiteSpace(jobId))
            throw new CommandException("bad_params", "Thiếu tham số job_id.");
        lock (_lock)
        {
            if (_jobs.TryGetValue(jobId.Trim(), out var job))
                return job;
        }
        throw new CommandException("job_not_found",
            "Không tìm thấy job " + jobId.Trim() + " (job chỉ sống trong phiên/Agent hiện tại, job cũ đã xong lâu có thể đã bị dọn).");
    }

    private void PruneFinishedLocked()
    {
        var finished = _jobs.Values
            .Where(j => j.State != "running")
            .OrderBy(j => j.FinishedAt ?? j.StartedAt)
            .ToList();
        while (finished.Count > MaxRetainedFinishedJobs)
        {
            var old = finished[0];
            finished.RemoveAt(0);
            _jobs.Remove(old.Id);
            old.DisposeProcess();
        }
    }

    private async Task RunJobAsync(Job job, TimeSpan duration)
    {
        var proc = job.Process;
        var stdoutTask = PumpLinesAsync(proc.StandardOutput, "[stdout] ", job);
        var stderrTask = PumpLinesAsync(proc.StandardError, "[stderr] ", job);
        try
        {
            using var timeoutCts = new CancellationTokenSource(duration);
            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Hết thời gian tối đa: tự hủy như job.cancel nhưng ghi rõ timed_out.
                job.MarkTimedOut();
                TryKillTree(proc);
                try { await proc.WaitForExitAsync().ConfigureAwait(false); } catch { }
            }
        }
        catch
        {
            // Tiến trình lỗi bất thường: chốt trạng thái ở finally theo exit code/cờ hủy.
        }
        finally
        {
            try { await Task.WhenAll(stdoutTask, stderrTask).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
            catch { /* ống log không đóng kịp: bỏ phần đuôi, không treo job */ }
            int? exitCode = null;
            try { if (proc.HasExited) exitCode = proc.ExitCode; } catch { }
            job.Finish(exitCode, _clock.UtcNow);
            Audit("job_done", job, new JsonObject
            {
                ["state"] = job.State,
                ["exit_code"] = exitCode,
                ["timed_out"] = job.TimedOut,
                ["log_total_bytes"] = job.LogTotalBytes,
                ["duration_ms"] = (long)((job.FinishedAt ?? _clock.UtcNow) - job.StartedAt).TotalMilliseconds,
            });
            lock (_lock) PruneFinishedLocked();
        }
    }

    private static async Task PumpLinesAsync(StreamReader reader, string marker, Job job)
    {
        try
        {
            string? line;
            while ((line = await reader.ReadLineAsync().ConfigureAwait(false)) is not null)
                job.AppendLog(marker + line + "\n");
        }
        catch
        {
            // Ống bị đóng khi giết tiến trình: kết thúc bơm log.
        }
    }

    private void Audit(string evt, Job job, JsonObject extra)
    {
        if (_onAudit is null) return;
        try
        {
            var fields = new JsonObject
            {
                ["job_id"] = job.Id,
                ["command"] = job.CommandSummary,
                ["session"] = job.SessionId,
            };
            foreach (var kv in extra)
                fields[kv.Key] = kv.Value?.DeepClone();
            _onAudit(evt, fields);
        }
        catch { /* audit phụ của job không được làm hỏng job */ }
    }

    private static int? SafePid(Process proc)
    {
        try { return proc.Id; } catch { return null; }
    }

    internal static void TryKillTree(Process proc)
    {
        try
        {
            if (!proc.HasExited)
                proc.Kill(entireProcessTree: true);
        }
        catch { /* đã thoát */ }
    }

    private sealed class Job
    {
        private readonly object _lock = new();
        private readonly int _maxLogBytes;
        private byte[] _logBuf = Array.Empty<byte>(); // đệm log còn giữ (byte UTF-8), _logHead.._logHead+_logLen
        private int _logHead;
        private int _logLen;
        private long _logStartOffset;              // offset tuyệt đối của byte đầu còn giữ
        private long _logTotalBytes;               // tổng byte đã ghi (kể cả phần đã cắt)
        private string _state = "running";
        private int? _exitCode;
        private bool _cancelRequested;
        private bool _timedOut;
        private string? _cancelReason;
        private DateTimeOffset? _finishedAt;

        public Job(string id, string[] argv, string? cwd, string sessionId, Process process,
            DateTimeOffset startedAt, DateTimeOffset deadline, int maxLogBytes)
        {
            Id = id;
            Argv = argv;
            Cwd = cwd;
            SessionId = sessionId;
            Process = process;
            StartedAt = startedAt;
            Deadline = deadline;
            _maxLogBytes = maxLogBytes;
            string joined = string.Join(" ", argv);
            CommandSummary = joined.Length > 300 ? joined.Substring(0, 300) + "…" : joined;
        }

        public string Id { get; }
        public string[] Argv { get; }
        public string? Cwd { get; }
        public string SessionId { get; }
        public Process Process { get; }
        public DateTimeOffset StartedAt { get; }
        public DateTimeOffset Deadline { get; }
        public string CommandSummary { get; }

        public string State { get { lock (_lock) return _state; } }
        public int? ExitCode { get { lock (_lock) return _exitCode; } }
        public bool TimedOut { get { lock (_lock) return _timedOut; } }
        public string? CancelReason { get { lock (_lock) return _cancelReason; } }
        public DateTimeOffset? FinishedAt { get { lock (_lock) return _finishedAt; } }
        public long LogTotalBytes { get { lock (_lock) return _logTotalBytes; } }

        public void AppendLog(string text)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(text);
            lock (_lock)
            {
                _logTotalBytes += bytes.Length;
                if (bytes.Length >= _maxLogBytes)
                {
                    // Một dòng khổng lồ: chỉ giữ đuôi vừa trần.
                    _logBuf = bytes.AsSpan(bytes.Length - _maxLogBytes).ToArray();
                    _logHead = 0;
                    _logLen = _logBuf.Length;
                    _logStartOffset = _logTotalBytes - _logLen;
                    return;
                }
                int overflow = _logLen + bytes.Length - _maxLogBytes;
                if (overflow > 0)
                {
                    // Cắt đầu theo ranh giới ký tự UTF-8 để đoạn log còn lại decode sạch.
                    int cut = overflow;
                    while (cut < _logLen && (_logBuf[_logHead + cut] & 0xC0) == 0x80) cut++;
                    _logHead += cut;
                    _logLen -= cut;
                    _logStartOffset += cut;
                }
                EnsureCapacityLocked(bytes.Length);
                bytes.CopyTo(_logBuf, _logHead + _logLen);
                _logLen += bytes.Length;
            }
        }

        private void EnsureCapacityLocked(int extra)
        {
            if (_logHead + _logLen + extra <= _logBuf.Length) return;
            if (_logLen + extra <= _logBuf.Length)
            {
                // Dồn phần còn giữ về đầu đệm thay vì cấp phát mới.
                Array.Copy(_logBuf, _logHead, _logBuf, 0, _logLen);
                _logHead = 0;
                return;
            }
            int cap = Math.Max(8192, _logBuf.Length * 2);
            while (cap < _logLen + extra) cap *= 2;
            var next = new byte[Math.Min(cap, _maxLogBytes + extra)];
            Array.Copy(_logBuf, _logHead, next, 0, _logLen);
            _logBuf = next;
            _logHead = 0;
        }

        public (string Log, long ActualOffset, long NextOffset, long Dropped, long Total) ReadLog(long wantOffset, int maxChunk)
        {
            lock (_lock)
            {
                long actual = Math.Max(wantOffset, _logStartOffset);
                if (actual >= _logTotalBytes)
                    return ("", actual, actual, _logStartOffset, _logTotalBytes);
                int startIdx = (int)(actual - _logStartOffset);
                // Offset rơi giữa ký tự UTF-8 nhiều byte: nhảy tới ranh giới ký tự kế tiếp.
                while (startIdx < _logLen && (_logBuf[_logHead + startIdx] & 0xC0) == 0x80)
                {
                    startIdx++;
                    actual++;
                }
                int len = Math.Min(maxChunk, _logLen - startIdx);
                // Không cắt giữa ký tự ở đuôi đoạn (trừ khi đoạn chạm cuối log).
                if (startIdx + len < _logLen)
                {
                    int trimmed = len;
                    while (trimmed > 0 && (_logBuf[_logHead + startIdx + trimmed] & 0xC0) == 0x80) trimmed--;
                    if (trimmed > 0) len = trimmed;
                }
                string text = Encoding.UTF8.GetString(_logBuf, _logHead + startIdx, len);
                return (text, actual, actual + len, _logStartOffset, _logTotalBytes);
            }
        }

        /// <summary>Đánh dấu hủy + giết cây tiến trình. Trả false nếu job đã xong/đang hủy.</summary>
        public bool RequestCancel(string reason)
        {
            lock (_lock)
            {
                if (_state != "running" || _cancelRequested) return false;
                _cancelRequested = true;
                _cancelReason = reason;
            }
            TryKillTree(Process);
            return true;
        }

        public void MarkTimedOut()
        {
            lock (_lock)
            {
                _timedOut = true;
                _cancelRequested = true;
                _cancelReason ??= "timeout";
            }
        }

        public void Finish(int? exitCode, DateTimeOffset now)
        {
            lock (_lock)
            {
                if (_state != "running") return;
                _exitCode = exitCode;
                _finishedAt = now;
                _state = _cancelRequested
                    ? "cancelled"
                    : exitCode == 0 ? "done" : "failed";
            }
        }

        public void DisposeProcess()
        {
            try { Process.Dispose(); } catch { }
        }
    }
}
