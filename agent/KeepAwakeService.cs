namespace MusePcLink;

/// <summary>
/// Giữ máy thức trong lúc phiên Armed (keep-awake): SetThreadExecutionState với
/// ES_CONTINUOUS | ES_SYSTEM_REQUIRED — hệ thống không vào sleep, nhưng KHÔNG ép màn hình
/// sáng (không ES_DISPLAY_REQUIRED) và không chặn người dùng khóa máy/tắt máy thủ công.
/// Trạng thái gắn với thread gọi nên mọi lần áp dụng phải trên UI thread (thread sống lâu
/// của Agent); AgentApplicationContext đối chiếu mỗi giây (armed + công tắc bật -> giữ,
/// còn lại -> trả) nên đóng phiên/khóa/kill/tắt công tắc đều tự nhả trong tối đa 1 giây,
/// cộng thêm nhả ngay khi phiên kết thúc/thoát app.
/// </summary>
internal sealed class KeepAwakeService
{
    private bool _applied;

    /// <summary>true khi đang thực sự giữ máy thức (đã áp ES_SYSTEM_REQUIRED thành công).</summary>
    public bool IsActive => _applied;

    /// <summary>Áp/trả trạng thái giữ thức. Chỉ gọi trên UI thread. Idempotent.</summary>
    public void Apply(bool keepAwake)
    {
        if (keepAwake == _applied) return;
        uint flags = keepAwake
            ? Win32Native.ES_CONTINUOUS | Win32Native.ES_SYSTEM_REQUIRED
            : Win32Native.ES_CONTINUOUS;
        uint previous = Win32Native.SetThreadExecutionState(flags);
        // previous == 0 là lỗi: giữ nguyên cờ cũ để lần đối chiếu sau thử lại.
        if (previous != 0)
            _applied = keepAwake;
    }

    /// <summary>Nhả ngay (phiên kết thúc/thoát app). Chỉ gọi trên UI thread.</summary>
    public void Release() => Apply(false);
}
