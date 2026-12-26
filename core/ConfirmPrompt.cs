namespace MusePcAgent.Core;

/// <summary>Kết quả hỏi duyệt CONFIRM trực tiếp trên máy Windows (popup góc màn hình).</summary>
public enum ConfirmPromptOutcome
{
    /// <summary>Người dùng bấm Duyệt tại popup: lệnh chạy luôn trong cùng vòng gọi.</summary>
    Approved,
    /// <summary>Người dùng bấm Từ chối (hoặc đóng popup): hủy lệnh.</summary>
    Denied,
    /// <summary>Hết hạn confirm mà không ai bấm: hủy lệnh.</summary>
    TimedOut,
    /// <summary>
    /// Không hiện được popup (máy khóa, không có desktop tương tác, người dùng không có mặt
    /// trước máy, hoặc lỗi UI): CommandProcessor quay về đường confirm_token cũ (need_confirm).
    /// </summary>
    Unavailable,
}

/// <summary>Một yêu cầu duyệt CONFIRM gửi tới lớp UI của Agent.</summary>
public sealed record ConfirmPromptRequest(
    string Method,
    string Description,
    string Machine,
    DateTimeOffset ExpiresAt);

/// <summary>
/// Cầu nối CommandProcessor (core, test được trên Linux) với popup duyệt của Agent Windows.
/// Cài đặt thật (agent/ConfirmPopup.cs) hiện cửa sổ nhỏ góc màn hình, không cướp focus,
/// đếm ngược tới <see cref="ConfirmPromptRequest.ExpiresAt"/> (khớp hạn confirm_token hiện tại)
/// và chờ tối đa tới hạn đó. Chỉ một popup tại một thời điểm: CommandProcessor giữ cổng
/// (confirm_busy cho lệnh CONFIRM thứ hai) nên cài đặt không phải tự xếp hàng.
/// ct bị hủy khi phiên kết thúc / dừng khẩn cấp / khóa máy: cài đặt phải đóng popup và trả về
/// (Denied hoặc TimedOut đều được; CommandProcessor kiểm lại phiên trước khi chạy).
/// </summary>
public interface IConfirmPrompter
{
    ConfirmPromptOutcome Prompt(ConfirmPromptRequest request, CancellationToken ct);
}
