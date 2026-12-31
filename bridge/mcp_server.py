#!/usr/bin/env python3
"""
Muse PC Link — Adapter MCP (Model Context Protocol) qua stdio, Python 3 stdlib thuần.

Chạy:  python3 bridge/mcp_server.py [--target nha|cty] [--proxy URL | --direct]
       python3 bridge/mcp_server.py --selftest   (tự kiểm giao thức bằng pipe, không cần Agent)

- Giao thức: JSON-RPC 2.0 mỗi dòng một message trên stdin/stdout (chuẩn MCP stdio).
  Hỗ trợ initialize, notifications/initialized, ping, tools/list, tools/call.
  Mọi log/chẩn đoán ra stderr, stdout chỉ chứa message JSON-RPC.
- Chỉ 6 tool cốt lõi (observe/interact/file_ops/shell/macro/machines), chọn việc bằng
  tham số action — schema tools/list gọn để tiết kiệm context; mọi khả năng của bộ
  20 tool cũ vẫn đủ qua action tương ứng. Mỗi tool nhận thêm target tùy chọn để ghi đè
  máy đích cho riêng lệnh đó (mặc định máy ghim bằng --target hoặc phiên gần nhất).
- Tái dùng bridge/muse_pc.py bằng import (phiên, ký Ed25519, proxy Tailscale, builder params);
  không sao chép giao thức Agent. Cấu hình mẫu cũ (command/args --target) giữ nguyên.
- Kết quả tool: content text JSON gọn {status, outcome, target, machine, result, error}
  (bỏ id/chữ ký); lỗi Bridge/Agent trả isError=true kèm mã lỗi + gợi ý + target.
- observe action=capture: nếu Agent trả ảnh, content gồm một mục image (base64 JPEG) +
  một mục text metadata JSON; unchanged/không ảnh thì chỉ text. include_image=false: chỉ metadata.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

# Import muse_pc.py cùng thư mục dù server được khởi động từ cwd nào.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import muse_pc  # noqa: E402

SERVER_NAME = "muse-pc-link"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

# --- Khai báo 6 tool cốt lõi (mô tả + schema ngắn để tiết kiệm context) ---

_S = {"type": "string"}
_I = {"type": "integer"}
_N = {"type": "number"}
_B = {"type": "boolean"}
_TARGET = _S  # target: máy đích ghi đè cho riêng lệnh này (nha/cty)
_CONFIRM = _S  # confirm_token khi Agent yêu cầu xác nhận


# Annotation MCP: khai đúng bản chất tool để client cảnh báo trước khi gọi.
# Tool chỉ đọc: không đổi trạng thái, gọi lại an toàn, không chạm thế giới ngoài.
_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False,
              "idempotentHint": True, "openWorldHint": False}
# Tool thao tác: có thể đổi/xóa trạng thái trên PC (kể cả qua mạng), gọi lại
# không bảo đảm cho cùng kết quả.
_MUTATING = {"readOnlyHint": False, "destructiveHint": True,
             "idempotentHint": False, "openWorldHint": True}


def _tool(name: str, description: str, actions: list[str], properties: dict[str, Any],
          annotations: dict[str, bool], action_required: bool = True) -> dict[str, Any]:
    props: dict[str, Any] = {"action": {"type": "string", "enum": actions}}
    props.update(properties)
    props["target"] = _TARGET
    return {
        "name": name,
        "description": description,
        "annotations": dict(annotations),
        "inputSchema": {
            "type": "object",
            "properties": props,
            **({"required": ["action"]} if action_required else {}),
            "additionalProperties": False,
        },
    }


TOOLS: list[dict[str, Any]] = [
    _tool(
        "observe",
        "Quan sát PC. action: status|windows|snapshot(status+windows+tree)|tree|find(query)|ocr|capture(ảnh JPEG). "
        "Tham số tùy action: hwnd, detail=semantic|full, compact, query, max_results, max_width, elements, force, "
        "include_image, monitor_index, crop_rect{x,y,w,h}.",
        ["status", "windows", "snapshot", "tree", "find", "ocr", "capture"],
        {"hwnd": _I, "detail": _S, "compact": _B, "query": _S, "max_results": _I,
         "max_width": _I, "elements": _B, "force": _B, "include_image": _B,
         "monitor_index": _I,
         "crop_rect": {"type": "object"}},
        _READ_ONLY,
    ),
    _tool(
        "interact",
        "Thao tác UI. action: act(element_id|mark, op=click|invoke|set-value, value)|click(x,y)|type(text)|paste(text)|"
        "hotkey(keys)|sequence(steps)|focus(hwnd)|scroll(delta)|launch(app,args)|clipboard_read|clipboard_write(text)|shutdown(restart).",
        ["act", "click", "type", "paste", "hotkey", "sequence", "focus", "scroll",
         "launch", "clipboard_read", "clipboard_write", "shutdown"],
        {"element_id": _S, "op": _S, "value": _S, "mark": _I, "capture_id": _S, "hwnd": _I,
         "x": _N, "y": _N, "button": _S, "double": _B, "text": _S,
         "keys": {"anyOf": [{"type": "array", "items": _S}, _S]},
         "steps": {"type": "array", "items": {"type": "object"}},
         "delta": _I, "app": _S, "args": {"type": "array", "items": _S}, "restart": _B,
         "confirm_token": _CONFIRM},
        _MUTATING,
    ),
    _tool(
        "file_ops",
        "File trên PC. action: read(path,offset,length)|list(path)|search(root,pattern,content_query,modified_after,"
        "modified_before,within_days,max_results,max_content_bytes,recursive)|doc_read(path,max_pages,max_chars; PDF/DOCX)|"
        "write(path,content,encoding)|patch(path,search,replace)|delete(path)|move(from,to)|mkdir(path).",
        ["read", "list", "search", "doc_read", "write", "patch", "delete", "move", "mkdir"],
        {"path": _S, "root": _S, "offset": _I, "length": _I, "content": _S, "encoding": _S,
         "search": _S, "replace": _S, "from": _S, "to": _S, "pattern": _S, "content_query": _S,
         "modified_after": _S, "modified_before": _S, "within_days": _I, "max_results": _I,
         "max_content_bytes": _I, "recursive": _B, "max_pages": _I, "max_chars": _I,
         "confirm_token": _CONFIRM},
        _MUTATING,
    ),
    _tool(
        "shell",
        "Chạy chương trình bằng argv trực tiếp, không qua cmd. action: exec (mặc định, chờ tối đa 120s)|"
        "job_start(argv,cwd,timeout_ms<=1800000; chạy nền, trả job_id)|job_status(job_id,offset; log theo đoạn)|"
        "job_cancel(job_id).",
        ["exec", "job_start", "job_status", "job_cancel"],
        {"argv": {"type": "array", "items": _S}, "cwd": _S, "timeout_ms": _I, "job_id": _S,
         "offset": _I, "confirm_token": _CONFIRM},
        _MUTATING,
        action_required=False,
    ),
    _tool(
        "macro",
        "Macro phía Agent. action: list|run(name)|save(name,steps,description)|delete(name)|"
        "export(names?)|import(macros,mode=skip|overwrite|rename,preview).",
        ["list", "run", "save", "delete", "export", "import"],
        {"name": _S, "steps": {"type": "array", "items": {"type": "object"}},
         "description": _S, "names": {"type": "array", "items": _S},
         "macros": {"type": "array", "items": {"type": "object"}},
         "mode": _S, "preview": _B, "confirm_token": _CONFIRM},
        _MUTATING,
    ),
    _tool(
        "machines",
        "Máy/phiên đã lưu phía Bridge. action=list: tên target, tên máy, máy mặc định (không chạm Agent).",
        ["list"],
        {},
        _READ_ONLY,
        action_required=False,
    ),
]

TOOL_NAMES = frozenset(t["name"] for t in TOOLS)


def tools_list_bytes() -> int:
    """Kích thước JSON gọn của tools/list result (để đo tiết kiệm context)."""
    return len(json.dumps({"tools": TOOLS}, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


# --- Kiểm kiểu tham số tool (ném ValueError -> isError) ---

def _req_str(args: dict[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or val == "":
        raise ValueError(f"Tham số '{key}' phải là chuỗi không rỗng.")
    return val


def _opt_str(args: dict[str, Any], key: str) -> Optional[str]:
    val = args.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"Tham số '{key}' phải là chuỗi.")
    return val


def _opt_int(args: dict[str, Any], key: str) -> Optional[int]:
    val = args.get(key)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Tham số '{key}' phải là số nguyên.")
    return val


def _opt_bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    val = args.get(key)
    if val is None:
        return default
    if not isinstance(val, bool):
        raise ValueError(f"Tham số '{key}' phải là boolean.")
    return val


def _hwnd_str(args: dict[str, Any]) -> Optional[str]:
    hwnd = _opt_int(args, "hwnd")
    return None if hwnd is None else str(hwnd)


def _action(args: dict[str, Any], tool: str, allowed: tuple[str, ...], default: Optional[str] = None) -> str:
    action = args.get("action", default)
    if not isinstance(action, str) or action not in allowed:
        raise ValueError(
            f"Tool '{tool}' cần action thuộc {{{', '.join(allowed)}}}; nhận được {action!r}."
        )
    return action


class McpContext:
    """Cấu hình vòng đời server: máy đích (--target) + đường truyền proxy/direct."""

    def __init__(self, target: Optional[str] = None, proxy: Optional[str] = None, direct: bool = False):
        self.target = muse_pc.validate_target_name(target) if target else None
        self.proxy = proxy
        self.direct = direct

    def call(self, method: str, params: dict[str, Any], target: Optional[str] = None) -> dict[str, Any]:
        return muse_pc.send_agent_command(
            method,
            params,
            explicit_proxy=self.proxy,
            direct=self.direct,
            target=target or self.target,
        )


def _target_override(args: dict[str, Any]) -> Optional[str]:
    raw = _opt_str(args, "target")
    return muse_pc.validate_target_name(raw) if raw else None


def _resp_payload(resp: dict[str, Any]) -> dict[str, Any]:
    """Rút gọn phong bì Agent cho MCP: bỏ id/chữ ký, giữ status/outcome/target/machine/result/error."""
    result = resp.get("result")
    payload: dict[str, Any] = {
        "status": resp.get("status"),
        "outcome": resp.get("outcome"),
        "target": resp.get("target") or (result.get("target") if isinstance(result, dict) else None),
        "machine": resp.get("machine") or (result.get("machine") if isinstance(result, dict) else None),
        "result": result,
        "error": resp.get("error"),
    }
    return payload


def _text_content(payload: Any) -> dict[str, Any]:
    return {"type": "text", "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":"))}


def _agent_result(
    ctx: McpContext, method: str, params: dict[str, Any], target: Optional[str] = None
) -> tuple[list[dict[str, Any]], bool]:
    resp = ctx.call(method, params, target=target)
    return [_text_content(_resp_payload(resp))], resp.get("status") != "ok"


def call_tool(ctx: McpContext, name: str, args: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """Thực thi 1 tool cốt lõi theo action; trả (content, is_error)."""
    target = _target_override(args)
    confirm = _opt_str(args, "confirm_token")

    if name == "observe":
        action = _action(args, name, ("status", "windows", "snapshot", "tree", "find", "ocr", "capture"))
        if action == "status":
            return _agent_result(ctx, "system.status", {}, target)
        if action == "windows":
            return _agent_result(ctx, "window.list", {}, target)
        if action == "snapshot":
            status_resp = ctx.call("system.status", {}, target=target)
            windows_resp = ctx.call("window.list", {}, target=target)
            tree_resp = ctx.call(
                "ui.tree", muse_pc.build_snapshot_tree_params(_hwnd_str(args)), target=target
            )
            merged, all_ok = muse_pc.merge_snapshot_results(status_resp, windows_resp, tree_resp)
            merged["target"] = status_resp.get("target") or target or ctx.target
            merged["machine"] = status_resp.get("machine")
            return [_text_content(merged)], not all_ok
        if action == "tree":
            params = muse_pc.build_tree_params(_hwnd_str(args), _opt_str(args, "detail"), _opt_bool(args, "compact"))
            return _agent_result(ctx, "ui.tree", params, target)
        if action == "find":
            params = muse_pc.build_find_params(_req_str(args, "query"), _hwnd_str(args), _opt_int(args, "max_results"))
            return _agent_result(ctx, "ui.find", params, target)
        if action == "ocr":
            params = muse_pc.build_ocr_params(_hwnd_str(args), _opt_bool(args, "compact"))
            return _agent_result(ctx, "ui.ocr", params, target)
        # capture
        try:
            params = muse_pc.build_capture_params(
                _hwnd_str(args), _opt_int(args, "max_width"), _opt_bool(args, "elements"),
                _opt_bool(args, "force"),
                monitor_index=_opt_int(args, "monitor_index"), crop=args.get("crop_rect"),
            )
        except muse_pc.BridgeError as err:
            raise ValueError(err.message) from err
        resp = ctx.call("screen.capture", params, target=target)
        payload = _resp_payload(resp)
        result = payload.get("result")
        image_b64 = result.get("image_base64") if isinstance(result, dict) else None
        if isinstance(image_b64, str) and image_b64 and _opt_bool(args, "include_image", default=True):
            meta = dict(result)
            meta.pop("image_base64", None)
            payload = dict(payload, result=meta)
            mime = str(result.get("mime_type") or result.get("mimeType") or "image/jpeg")
            return [{"type": "image", "data": image_b64, "mimeType": mime}, _text_content(payload)], resp.get("status") != "ok"
        if isinstance(result, dict) and "image_base64" in result:
            meta = dict(result)
            img = meta.pop("image_base64")
            meta["image_omitted"] = True
            meta["image_base64_chars"] = len(img) if isinstance(img, str) else 0
            payload = dict(payload, result=meta)
        return [_text_content(payload)], resp.get("status") != "ok"

    if name == "interact":
        action = _action(
            args, name,
            ("act", "click", "type", "paste", "hotkey", "sequence", "focus", "scroll",
             "launch", "clipboard_read", "clipboard_write", "shutdown"),
        )
        if action == "act":
            op = _opt_str(args, "op")
            params = muse_pc.build_act_params(
                element_id=_opt_str(args, "element_id"),
                op=op.replace("_", "-") if op else None,
                value=_opt_str(args, "value"),
                mark=_opt_int(args, "mark"),
                capture_id=_opt_str(args, "capture_id"),
                confirm_token=confirm,
            )
            return _agent_result(ctx, "ui.act", params, target)
        if action == "click":
            x, y = args.get("x"), args.get("y")
            for label, val in (("x", x), ("y", y)):
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    raise ValueError(f"Tham số '{label}' phải là số.")
            params: dict[str, Any] = {"x": x, "y": y}
            if _opt_str(args, "capture_id"):
                params["capture_id"] = args["capture_id"]
            if _opt_int(args, "hwnd") is not None:
                params["hwnd"] = args["hwnd"]
            if _opt_str(args, "button"):
                if args["button"] not in ("left", "right", "middle"):
                    raise ValueError("Tham số 'button' phải là left, right hoặc middle.")
                params["button"] = args["button"]
            if _opt_bool(args, "double"):
                params["double"] = True
            return _agent_result(ctx, "input.click", muse_pc._with_confirm(params, confirm), target)
        if action == "type":
            params = muse_pc._with_confirm({"text": _req_str(args, "text")}, confirm)
            return _agent_result(ctx, "input.type", params, target)
        if action == "paste":
            params = muse_pc.build_paste_params(_req_str(args, "text"), confirm)
            return _agent_result(ctx, "input.paste", params, target)
        if action == "hotkey":
            raw_keys = args.get("keys")
            parts: list[str] = []
            if isinstance(raw_keys, str):
                parts = [p.strip() for p in raw_keys.split("+") if p.strip()]
            elif isinstance(raw_keys, list):
                for item in raw_keys:
                    if not isinstance(item, str):
                        raise ValueError("Tham số 'keys' phải là mảng chuỗi hoặc chuỗi 'ctrl+s'.")
                    parts.extend(p.strip() for p in item.split("+") if p.strip())
            if not parts:
                raise ValueError("Tham số 'keys' không được rỗng.")
            params = muse_pc._with_confirm({"keys": parts}, confirm)
            return _agent_result(ctx, "input.hotkey", params, target)
        if action == "sequence":
            steps = args.get("steps")
            if not isinstance(steps, list):
                raise ValueError("Tham số 'steps' phải là mảng các bước.")
            params = muse_pc.parse_sequence_params(json.dumps(steps, ensure_ascii=False), None)
            return _agent_result(ctx, "input.sequence", muse_pc._with_confirm(params, confirm), target)
        if action == "focus":
            hwnd = _opt_int(args, "hwnd")
            if hwnd is None:
                raise ValueError("Tham số 'hwnd' bắt buộc cho action=focus.")
            return _agent_result(ctx, "window.focus", {"hwnd": hwnd}, target)
        if action == "scroll":
            delta = _opt_int(args, "delta")
            if delta is None:
                raise ValueError("Tham số 'delta' bắt buộc cho action=scroll.")
            params = {"delta": delta}
            for key in ("x", "y"):
                val = args.get(key)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    params[key] = val
            return _agent_result(ctx, "input.scroll", params, target)
        if action == "launch":
            params = {"app": _req_str(args, "app")}
            extra = args.get("args")
            if extra is not None:
                if not isinstance(extra, list) or not all(isinstance(a, str) for a in extra):
                    raise ValueError("Tham số 'args' phải là mảng chuỗi.")
                if extra:
                    params["args"] = extra
            return _agent_result(ctx, "app.launch", params, target)
        if action == "clipboard_read":
            return _agent_result(ctx, "clipboard.read", muse_pc._with_confirm({}, confirm), target)
        if action == "clipboard_write":
            text = args.get("text")
            if not isinstance(text, str):
                raise ValueError("Tham số 'text' phải là chuỗi.")
            return _agent_result(ctx, "clipboard.write", {"text": text}, target)
        # shutdown
        params = muse_pc._with_confirm(
            {"action": "restart" if _opt_bool(args, "restart") else "shutdown"}, confirm
        )
        return _agent_result(ctx, "system.shutdown", params, target)

    if name == "file_ops":
        action = _action(args, name, ("read", "list", "search", "doc_read", "write", "patch", "delete", "move", "mkdir"))
        if action == "read":
            params = {"path": _req_str(args, "path")}
            if _opt_int(args, "offset") is not None:
                params["offset"] = args["offset"]
            if _opt_int(args, "length") is not None:
                params["length"] = args["length"]
            return _agent_result(ctx, "file.read", params, target)
        if action == "list":
            return _agent_result(ctx, "file.list", {"path": _req_str(args, "path")}, target)
        if action == "search":
            recursive = args.get("recursive")
            if recursive is not None and not isinstance(recursive, bool):
                raise ValueError("Tham số 'recursive' phải là boolean.")
            params = muse_pc.build_file_search_params(
                root=_opt_str(args, "root") or _opt_str(args, "path"),
                pattern=_opt_str(args, "pattern"),
                content_query=_opt_str(args, "content_query"),
                modified_after=_opt_str(args, "modified_after"),
                modified_before=_opt_str(args, "modified_before"),
                within_days=_opt_int(args, "within_days"),
                max_results=_opt_int(args, "max_results"),
                max_content_bytes=_opt_int(args, "max_content_bytes"),
                recursive=recursive,
            )
            return _agent_result(ctx, "file.search", params, target)
        if action == "doc_read":
            try:
                params = muse_pc.build_doc_read_params(
                    _req_str(args, "path"),
                    max_pages=_opt_int(args, "max_pages"),
                    max_chars=_opt_int(args, "max_chars"),
                )
            except muse_pc.BridgeError as err:
                raise ValueError(err.message) from err
            return _agent_result(ctx, "doc.read", params, target)
        if action == "write":
            content = args.get("content")
            if not isinstance(content, str):
                raise ValueError("Tham số 'content' phải là chuỗi (được rỗng).")
            params = {"path": _req_str(args, "path"), "content": content}
            if _opt_str(args, "encoding"):
                params["encoding"] = args["encoding"]
            return _agent_result(ctx, "file.write", muse_pc._with_confirm(params, confirm), target)
        if action == "patch":
            replace = args.get("replace")
            if not isinstance(replace, str):
                raise ValueError("Tham số 'replace' phải là chuỗi (được rỗng để xóa đoạn).")
            params = muse_pc.build_file_patch_params(
                _req_str(args, "path"),
                search=_req_str(args, "search"),
                replace=replace,
                confirm_token=confirm,
            )
            return _agent_result(ctx, "file.patch", params, target)
        if action == "delete":
            params = muse_pc._with_confirm({"path": _req_str(args, "path")}, confirm)
            return _agent_result(ctx, "file.delete", params, target)
        if action == "move":
            params = muse_pc._with_confirm(
                {"from": _req_str(args, "from"), "to": _req_str(args, "to")}, confirm
            )
            return _agent_result(ctx, "file.move", params, target)
        # mkdir
        return _agent_result(ctx, "file.mkdir", {"path": _req_str(args, "path")}, target)

    if name == "shell":
        action = _action(args, name, ("exec", "job_start", "job_status", "job_cancel"), default="exec")
        if action in ("job_status", "job_cancel"):
            try:
                params = muse_pc.build_job_status_params(
                    _req_str(args, "job_id"),
                    offset=_opt_int(args, "offset") if action == "job_status" else None,
                )
            except muse_pc.BridgeError as err:
                raise ValueError(err.message) from err
            method = "job.status" if action == "job_status" else "job.cancel"
            return _agent_result(ctx, method, params, target)
        argv = args.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ValueError("Tham số 'argv' phải là mảng chuỗi không rỗng.")
        timeout_ms = _opt_int(args, "timeout_ms")
        if action == "job_start":
            try:
                params = muse_pc.build_job_start_params(
                    argv, cwd=_opt_str(args, "cwd"), timeout_ms=timeout_ms, confirm_token=confirm,
                )
            except muse_pc.BridgeError as err:
                raise ValueError(err.message) from err
            return _agent_result(ctx, "job.start", params, target)
        params = {"argv": argv}
        if _opt_str(args, "cwd"):
            params["cwd"] = args["cwd"]
        if timeout_ms is not None:
            if not (1 <= timeout_ms <= 120000):
                raise ValueError("Tham số 'timeout_ms' phải trong khoảng 1..120000 (job_start nhận tới 1800000).")
            params["timeout_ms"] = timeout_ms
        return _agent_result(ctx, "shell.exec", muse_pc._with_confirm(params, confirm), target)

    if name == "macro":
        action = _action(args, name, ("list", "run", "save", "delete", "export", "import"))
        if action == "list":
            return _agent_result(ctx, "macro.list", {}, target)
        if action == "export":
            names = args.get("names")
            if names is not None and (not isinstance(names, list)
                                      or not all(isinstance(n, str) for n in names)):
                raise ValueError("Tham số 'names' phải là mảng chuỗi tên macro (thiếu/rỗng = xuất tất cả).")
            try:
                params = muse_pc.build_macro_export_params(names)
            except muse_pc.BridgeError as err:
                raise ValueError(err.message) from err
            return _agent_result(ctx, "macro.export", params, target)
        if action == "import":
            macros = args.get("macros")
            if not isinstance(macros, list) or not macros:
                raise ValueError(
                    "Tham số 'macros' bắt buộc: mảng {name,description,steps} từ macro export. "
                    "Gọi preview=true trước để xem trùng tên, rồi mới nhập thật.")
            preview = args.get("preview")
            if preview is not None and not isinstance(preview, bool):
                raise ValueError("Tham số 'preview' phải là boolean.")
            try:
                params = muse_pc.build_macro_import_params(
                    macros, mode=_opt_str(args, "mode"), preview=bool(preview),
                    confirm_token=confirm)
            except muse_pc.BridgeError as err:
                raise ValueError(err.message) from err
            return _agent_result(ctx, "macro.import", params, target)
        if action == "save":
            steps = args.get("steps")
            if not isinstance(steps, list):
                raise ValueError("Tham số 'steps' phải là mảng các bước.")
            params = muse_pc.build_macro_save_params(
                _req_str(args, "name"), steps, _opt_str(args, "description"), confirm
            )
            return _agent_result(ctx, "macro.save", params, target)
        method = "macro.run" if action == "run" else "macro.delete"
        params = muse_pc.build_macro_name_params(_req_str(args, "name"), confirm)
        return _agent_result(ctx, method, params, target)

    if name == "machines":
        _action(args, name, ("list",), default="list")
        listing = muse_pc.list_targets()
        if target:
            listing["targets"] = [e for e in listing["targets"] if e.get("name") == target]
            listing["count"] = len(listing["targets"])
        listing["pinned_target"] = ctx.target
        return [_text_content(listing)], False

    raise KeyError(name)



# --- Tầng JSON-RPC / MCP ---

def _result_response(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_message(ctx: McpContext, msg: Any) -> Optional[dict[str, Any]]:
    """Xử lý 1 message MCP; trả response dict hoặc None (notification không cần trả lời)."""
    if not isinstance(msg, dict):
        return _error_response(None, -32600, "Invalid Request: message phải là JSON object.")
    method = msg.get("method")
    has_id = "id" in msg
    req_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if not isinstance(method, str) or not method:
        return _error_response(req_id if has_id else None, -32600, "Invalid Request: thiếu method.")
    if method.startswith("notifications/"):
        return None  # gồm notifications/initialized

    if method == "initialize":
        client_version = params.get("protocolVersion")
        target_note = ctx.target or "phiên kết nối gần nhất"
        return _result_response(
            req_id,
            {
                "protocolVersion": client_version if isinstance(client_version, str) and client_version else DEFAULT_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": muse_pc.BRIDGE_VERSION},
                "instructions": (
                    f"Điều khiển PC qua Muse PC Link (target: {target_note}). 6 tool cốt lõi, chọn việc bằng action: "
                    "observe/interact/file_ops/shell/macro/machines. Ưu tiên observe snapshot/find rồi interact act; "
                    "capture khi cần nhìn màn hình. Mọi kết quả kèm target/machine; CONFIRM nêu tên máy đích."
                ),
            },
        )
    if method == "ping":
        return _result_response(req_id, {})
    if method == "tools/list":
        return _result_response(req_id, {"tools": TOOLS})
    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(tool_name, str) or tool_name not in TOOL_NAMES:
            return _error_response(req_id, -32602, f"Invalid params: tool không tồn tại: {tool_name!r}")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _error_response(req_id, -32602, "Invalid params: arguments phải là JSON object.")
        try:
            content, is_error = call_tool(ctx, tool_name, arguments)
        except muse_pc.BridgeError as err:
            payload: dict[str, Any] = {
                "status": "error",
                "target": arguments.get("target") or ctx.target,
                "error": {"code": err.code, "message": err.message},
            }
            if err.hint:
                payload["hint"] = err.hint
            content, is_error = [_text_content(payload)], True
        except (ValueError, TypeError, KeyError) as exc:
            payload = {
                "status": "error",
                "target": arguments.get("target") or ctx.target,
                "error": {"code": "bad_tool_args", "message": str(exc)},
            }
            content, is_error = [_text_content(payload)], True
        return _result_response(req_id, {"content": content, "isError": is_error})

    if not has_id:
        return None
    return _error_response(req_id, -32601, f"Method not found: {method}")


def serve(ctx: McpContext) -> int:
    """Vòng lặp stdio: đọc từng dòng JSON-RPC từ stdin, ghi response từng dòng ra stdout."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    print(f"[{SERVER_NAME}] MCP stdio sẵn sàng (target={ctx.target or 'gần nhất'})", file=sys.stderr, flush=True)
    for line in sys.stdin:
        text = line.strip()
        if not text:
            continue
        try:
            msg = json.loads(text)
        except ValueError as exc:
            response: Optional[dict[str, Any]] = _error_response(None, -32700, f"Parse error: {exc}")
        else:
            response = handle_message(ctx, msg)
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


def run_selftest() -> int:
    """
    Tự kiểm: (1) ánh xạ action -> method bằng context giả (không chạm Agent/mạng),
    (2) giao thức bằng pipe: spawn chính server này với MUSE_PC_HOME tạm rỗng
    (observe status phải trả isError not_connected kèm target), kiểm từng phản hồi.
    """
    passed = 0
    failed = 0

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"[PASS] {name}")
        else:
            failed += 1
            print(f"[FAIL] {name} {detail}".rstrip())

    # (1) Ánh xạ action của 6 tool cốt lõi -> method Agent (giữ mọi khả năng 20 tool cũ + mới)
    class FakeCtx(McpContext):
        def __init__(self) -> None:
            super().__init__(target="nha")
            self.calls: list[tuple[str, dict[str, Any], Optional[str]]] = []

        def call(self, method: str, params: dict[str, Any], target: Optional[str] = None) -> dict[str, Any]:
            self.calls.append((method, params, target))
            result: dict[str, Any] = {"machine": "PC-NHA", "target": target or self.target}
            if method == "screen.capture":
                result["image_base64"] = "aGVsbG8="
                result["mime_type"] = "image/jpeg"
            return {"status": "ok", "outcome": "done", "result": result, "error": None,
                    "target": target or self.target, "machine": "PC-NHA"}

    fake = FakeCtx()
    cases: list[tuple[str, dict[str, Any], str]] = [
        ("observe", {"action": "status"}, "system.status"),
        ("observe", {"action": "windows"}, "window.list"),
        ("observe", {"action": "tree", "compact": True}, "ui.tree"),
        ("observe", {"action": "find", "query": "Lưu"}, "ui.find"),
        ("observe", {"action": "ocr"}, "ui.ocr"),
        ("observe", {"action": "capture", "elements": True}, "screen.capture"),
        ("interact", {"action": "act", "element_id": "e1"}, "ui.act"),
        ("interact", {"action": "click", "x": 1, "y": 2}, "input.click"),
        ("interact", {"action": "type", "text": "hi"}, "input.type"),
        ("interact", {"action": "paste", "text": "hi"}, "input.paste"),
        ("interact", {"action": "hotkey", "keys": "ctrl+s"}, "input.hotkey"),
        ("interact", {"action": "sequence", "steps": [{"action": "wait", "ms": 1}]}, "input.sequence"),
        ("interact", {"action": "focus", "hwnd": 5}, "window.focus"),
        ("interact", {"action": "scroll", "delta": -120}, "input.scroll"),
        ("interact", {"action": "launch", "app": "notepad.exe"}, "app.launch"),
        ("interact", {"action": "clipboard_read"}, "clipboard.read"),
        ("interact", {"action": "clipboard_write", "text": "x"}, "clipboard.write"),
        ("interact", {"action": "shutdown"}, "system.shutdown"),
        ("file_ops", {"action": "read", "path": "C:\\a.txt"}, "file.read"),
        ("file_ops", {"action": "list", "path": "C:\\"}, "file.list"),
        ("file_ops", {"action": "search", "root": "C:\\Work", "pattern": "*.csv",
                      "content_query": "AME", "within_days": 7}, "file.search"),
        ("file_ops", {"action": "write", "path": "C:\\a.txt", "content": "x"}, "file.write"),
        ("file_ops", {"action": "patch", "path": "C:\\a.txt", "search": "a", "replace": "b"}, "file.patch"),
        ("file_ops", {"action": "delete", "path": "C:\\a.txt"}, "file.delete"),
        ("file_ops", {"action": "move", "from": "C:\\a.txt", "to": "C:\\b.txt"}, "file.move"),
        ("file_ops", {"action": "mkdir", "path": "C:\\new"}, "file.mkdir"),
        ("shell", {"argv": ["git", "status"]}, "shell.exec"),
        ("shell", {"action": "job_start", "argv": ["git", "pull"], "timeout_ms": 600000}, "job.start"),
        ("shell", {"action": "job_status", "job_id": "job_x", "offset": 10}, "job.status"),
        ("shell", {"action": "job_cancel", "job_id": "job_x"}, "job.cancel"),
        ("file_ops", {"action": "doc_read", "path": "C:\\bao-cao.pdf", "max_pages": 50}, "doc.read"),
        ("macro", {"action": "list"}, "macro.list"),
        ("macro", {"action": "run", "name": "m1"}, "macro.run"),
        ("macro", {"action": "save", "name": "m1", "steps": [{"action": "wait", "ms": 1}]}, "macro.save"),
        ("macro", {"action": "delete", "name": "m1"}, "macro.delete"),
        ("macro", {"action": "export"}, "macro.export"),
        ("macro", {"action": "export", "names": ["m1"]}, "macro.export"),
        ("macro", {"action": "import", "preview": True,
                   "macros": [{"name": "m1", "description": "", "steps": [{"action": "wait", "ms": 1}]}]},
         "macro.import"),
        ("observe", {"action": "capture", "monitor_index": 1,
                     "crop_rect": {"x": 0, "y": 0, "w": 800, "h": 600}}, "screen.capture"),
    ]
    mapping_ok = True
    mapping_detail = ""
    for tool_name, tool_args, expected_method in cases:
        fake.calls.clear()
        try:
            content, is_error = call_tool(fake, tool_name, dict(tool_args))
        except Exception as exc:  # noqa: BLE001 - selftest ghi nhận mọi lỗi ánh xạ
            mapping_ok = False
            mapping_detail = f"({tool_name}/{tool_args.get('action')}: {exc})"
            break
        if is_error or not fake.calls or fake.calls[-1][0] != expected_method:
            mapping_ok = False
            mapping_detail = f"({tool_name}/{tool_args.get('action')} -> {fake.calls})"
            break
        payload = json.loads(content[-1]["text"])
        if payload.get("target") != "nha" or payload.get("machine") != "PC-NHA":
            mapping_ok = False
            mapping_detail = f"(thiếu target/machine: {payload})"
            break
    check(f"ánh xạ {len(cases)} action -> method Agent, kết quả kèm target/machine", mapping_ok, mapping_detail)

    # capture trả content image + metadata; search truyền đúng params; target ghi đè từng lệnh
    content, _ = call_tool(fake, "observe", {"action": "capture"})
    check("observe capture trả image + text metadata (không lặp base64)",
          content[0].get("type") == "image" and "image_base64" not in content[1]["text"])
    fake.calls.clear()
    call_tool(fake, "file_ops", {"action": "search", "root": "C:\\Work", "pattern": "*.csv",
                                 "content_query": "AME", "within_days": 7, "target": "cty"})
    check("file_ops search params + target ghi đè cty",
          fake.calls[-1][0] == "file.search"
          and fake.calls[-1][1] == {"root": "C:\\Work", "pattern": "*.csv",
                                    "content_query": "AME", "within_days": 7}
          and fake.calls[-1][2] == "cty",
          f"({fake.calls})")
    for bad_tool, bad_args in (
        ("observe", {"action": "khong-co"}),
        ("file_ops", {"action": "search"}),  # thiếu root
        ("interact", {"action": "click"}),  # thiếu x/y
        ("shell", {"action": "exec", "argv": []}),
        ("shell", {"action": "job_status"}),  # thiếu job_id
        ("shell", {"action": "job_start", "argv": ["git"], "timeout_ms": 9999999}),
        ("file_ops", {"action": "doc_read", "path": "C:\\a.pdf", "max_pages": 0}),
    ):
        try:
            call_tool(fake, bad_tool, dict(bad_args))
            check(f"{bad_tool} {bad_args} phải lỗi tham số", False)
        except (ValueError, muse_pc.BridgeError):
            check(f"{bad_tool} action/tham số xấu bị từ chối: {bad_args.get('action')}", True)

    check("tools/list gọn: 6 tool cốt lõi", len(TOOLS) == 6 and TOOL_NAMES == {
        "observe", "interact", "file_ops", "shell", "macro", "machines"})

    # Annotation đủ 4 hint boolean cho từng tool, đúng mức nguy hiểm đã khai:
    # observe/machines chỉ đọc; interact/file_ops/shell/macro thao tác được.
    _expected_annotations = {
        "observe": _READ_ONLY, "machines": _READ_ONLY,
        "interact": _MUTATING, "file_ops": _MUTATING,
        "shell": _MUTATING, "macro": _MUTATING,
    }
    for _t in TOOLS:
        _ann = _t.get("annotations") or {}
        check(f"tool {_t['name']} đủ 4 annotation boolean đúng khai báo",
              _ann == _expected_annotations[_t["name"]]
              and set(_ann) == {"readOnlyHint", "destructiveHint",
                                "idempotentHint", "openWorldHint"}
              and all(isinstance(v, bool) for v in _ann.values()))
    print(f"    [đo] tools/list: {len(TOOLS)} tool, {tools_list_bytes()} byte JSON gọn "
          f"(bộ cũ 20 tool, 6659 byte)")

    # (2) Giao thức qua pipe với home rỗng
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-selftest", "version": "0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "observe", "arguments": {"action": "status"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
         "params": {"name": "machines", "arguments": {"action": "list"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
         "params": {"name": "status", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 7, "method": "method/la"},
    ]
    stdin_text = "\n".join(json.dumps(r, ensure_ascii=False) for r in requests) + "\n{json hỏng\n"

    with tempfile.TemporaryDirectory(prefix="muse-mcp-selftest-") as td:
        env = dict(os.environ)
        env["MUSE_PC_HOME"] = td  # home rỗng: không phiên, không chạm máy thật
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--target", "nha"],
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            env=env,
        )

    check("server thoát mã 0 khi stdin đóng", proc.returncode == 0,
          f"(rc={proc.returncode}, stderr={proc.stderr[:200]!r})")
    responses: list[dict[str, Any]] = []
    parse_ok = True
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        try:
            responses.append(json.loads(line))
        except ValueError:
            parse_ok = False
    check("stdout chỉ chứa dòng JSON-RPC hợp lệ", parse_ok and len(responses) == 8,
          f"(nhận {len(responses)} dòng)")
    by_id = {r.get("id"): r for r in responses if isinstance(r, dict)}

    init = by_id.get(1, {}).get("result", {})
    check(
        "initialize: protocolVersion + serverInfo + capabilities.tools",
        init.get("protocolVersion") == "2024-11-05"
        and init.get("serverInfo", {}).get("name") == SERVER_NAME
        and "tools" in init.get("capabilities", {}),
        f"({init!r})",
    )
    check("notifications/initialized không có response riêng", len(responses) == 8 and None in by_id)

    tools = by_id.get(2, {}).get("result", {}).get("tools", [])
    names = {t.get("name") for t in tools if isinstance(t, dict)}
    expected = {"observe", "interact", "file_ops", "shell", "macro", "machines"}
    check("tools/list đủ 6 tool cốt lõi", names == expected,
          f"(thiếu={sorted(expected - names)}, thừa={sorted(names - expected)})")
    check(
        "mọi tool có description + inputSchema object + action enum (trừ shell/machines vẫn có)",
        all(
            isinstance(t.get("description"), str) and t["description"]
            and t.get("inputSchema", {}).get("type") == "object"
            and t.get("inputSchema", {}).get("properties", {}).get("action", {}).get("enum")
            for t in tools
        ),
    )
    check("ping trả result rỗng", by_id.get(3, {}).get("result") == {})

    call_status = by_id.get(4, {}).get("result", {})
    status_text = ""
    if call_status.get("content"):
        status_text = str(call_status["content"][0].get("text", ""))
    check(
        "tools/call observe status (chưa connect) -> isError not_connected kèm target nha",
        call_status.get("isError") is True and "not_connected" in status_text and '"target":"nha"' in status_text,
        f"({status_text[:200]!r})",
    )
    call_machines = by_id.get(5, {}).get("result", {})
    machines_text = ""
    if call_machines.get("content"):
        machines_text = str(call_machines["content"][0].get("text", ""))
    check(
        "tools/call machines list (home rỗng) -> count 0, pinned_target nha, không cần Agent",
        call_machines.get("isError") is False and '"count":0' in machines_text
        and '"pinned_target":"nha"' in machines_text,
        f"({machines_text[:200]!r})",
    )
    check(
        "tools/call tool cũ 'status' -> JSON-RPC error -32602",
        by_id.get(6, {}).get("error", {}).get("code") == -32602,
    )
    check(
        "method lạ -> JSON-RPC error -32601",
        by_id.get(7, {}).get("error", {}).get("code") == -32601,
    )
    check(
        "dòng JSON hỏng -> parse error -32700 id null",
        by_id.get(None, {}).get("error", {}).get("code") == -32700,
    )

    print(f"=== MCP Selftest: {passed} PASS, {failed} FAIL ===")
    return 0 if failed == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="mcp_server.py",
        description="Muse PC Link — MCP server stdio (JSON-RPC) bọc Bridge muse_pc.py.",
    )
    parser.add_argument("--target", metavar="TÊN", help="Ghim phiên/máy đích (vd: nha, cty); mặc định phiên gần nhất")
    parser.add_argument("--proxy", help="Ghi đè địa chỉ proxy HTTP CONNECT (mặc định HTTPS_PROXY đổi cổng 3130)")
    parser.add_argument("--direct", action="store_true", help="Kết nối TCP trực tiếp không qua proxy")
    parser.add_argument("--selftest", action="store_true", help="Tự kiểm giao thức MCP bằng pipe rồi thoát")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()
    try:
        ctx = McpContext(target=args.target, proxy=args.proxy, direct=args.direct)
    except muse_pc.BridgeError as err:
        print(f"[{SERVER_NAME}] {err.message}", file=sys.stderr)
        return 2
    try:
        return serve(ctx)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
