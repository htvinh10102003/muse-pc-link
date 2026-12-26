#!/usr/bin/env python3
"""
Muse PC Link — Adapter MCP (Model Context Protocol) qua stdio, Python 3 stdlib thuần.

Chạy:  python3 bridge/mcp_server.py [--target nha|cty] [--proxy URL | --direct]
       python3 bridge/mcp_server.py --selftest   (tự kiểm giao thức bằng pipe, không cần Agent)

- Giao thức: JSON-RPC 2.0 mỗi dòng một message trên stdin/stdout (chuẩn MCP stdio).
  Hỗ trợ initialize, notifications/initialized, ping, tools/list, tools/call.
  Mọi log/chẩn đoán ra stderr, stdout chỉ chứa message JSON-RPC.
- Tái dùng bridge/muse_pc.py bằng import (phiên, ký Ed25519, proxy Tailscale, builder params);
  không sao chép giao thức Agent. Phiên dùng là phiên Bridge hiện có; --target ghim một
  máy (nha/cty...) cho cả vòng đời server, không truyền thì phiên kết nối gần nhất.
- Kết quả tool: content text JSON gọn {status, outcome, result, error} (bỏ id/chữ ký cho
  tiết kiệm context); lỗi Bridge/Agent trả isError=true kèm mã lỗi + gợi ý.
- capture: nếu Agent trả ảnh, content gồm một mục image (base64 JPEG) + một mục text
  metadata JSON (không lặp image_base64 trong text); nếu màn hình unchanged/không có ảnh
  thì chỉ text JSON. Đặt include_image=false để chỉ lấy metadata.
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

# --- Khai báo tool (mô tả ngắn để tiết kiệm context) ---

_STR = {"type": "string"}
_INT = {"type": "integer"}
_NUM = {"type": "number"}
_BOOL = {"type": "boolean"}
_HWND = {"type": "integer", "description": "hwnd cửa sổ; bỏ trống = cửa sổ active"}
_CONFIRM = {"type": "string", "description": "confirm_token nếu Agent yêu cầu xác nhận"}


def _tool(name: str, description: str, properties: dict[str, Any], required: Optional[list[str]] = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "inputSchema": schema}


TOOLS: list[dict[str, Any]] = [
    _tool("status", "Trạng thái máy/phiên PC (system.status).", {}),
    _tool("windows", "Liệt kê cửa sổ đang hiển thị (window.list).", {}),
    _tool("snapshot", "Gộp status + windows + cây UI rút gọn trong 1 kết quả.", {"hwnd": _HWND}),
    _tool(
        "tree",
        "Cây UI Automation của cửa sổ (ui.tree).",
        {
            "hwnd": _HWND,
            "detail": {"type": "string", "enum": ["semantic", "full"]},
            "compact": _BOOL,
        },
    ),
    _tool(
        "find",
        "Tìm phần tử UI theo tên/text (ui.find), mặc định 5 kết quả.",
        {"query": _STR, "hwnd": _HWND, "max_results": _INT},
        ["query"],
    ),
    _tool(
        "act",
        "Thao tác phần tử theo element_id (tree/find/ocr) hoặc mark (capture): click/invoke/set-value.",
        {
            "element_id": _STR,
            "op": {"type": "string", "enum": ["click", "invoke", "set-value"]},
            "value": _STR,
            "mark": _INT,
            "capture_id": _STR,
            "confirm_token": _CONFIRM,
        },
    ),
    _tool(
        "click",
        "Click chuột theo tọa độ (kèm capture_id hoặc hwnd để quy đổi).",
        {
            "x": _NUM,
            "y": _NUM,
            "capture_id": _STR,
            "hwnd": _HWND,
            "button": {"type": "string", "enum": ["left", "right", "middle"]},
            "double": _BOOL,
            "confirm_token": _CONFIRM,
        },
        ["x", "y"],
    ),
    _tool("type", "Gõ văn bản Unicode (input.type).", {"text": _STR, "confirm_token": _CONFIRM}, ["text"]),
    _tool("paste", "Dán văn bản qua clipboard + Ctrl+V (input.paste).", {"text": _STR, "confirm_token": _CONFIRM}, ["text"]),
    _tool(
        "hotkey",
        "Tổ hợp phím, vd keys=[\"ctrl\",\"s\"] hoặc \"ctrl+s\" (input.hotkey).",
        {
            "keys": {"anyOf": [{"type": "array", "items": _STR}, _STR]},
            "confirm_token": _CONFIRM,
        },
        ["keys"],
    ),
    _tool(
        "sequence",
        "Chuỗi tối đa 20 bước thao tác (input.sequence); mỗi bước là object có 'action'.",
        {
            "steps": {"type": "array", "items": {"type": "object"}},
            "confirm_token": _CONFIRM,
        },
        ["steps"],
    ),
    _tool(
        "shell",
        "Chạy chương trình bằng argv trực tiếp, không qua cmd (shell.exec).",
        {
            "argv": {"type": "array", "items": _STR},
            "cwd": _STR,
            "timeout_ms": _INT,
            "confirm_token": _CONFIRM,
        },
        ["argv"],
    ),
    _tool(
        "file_read",
        "Đọc file trên PC, đọc theo đoạn offset/length nếu lớn (file.read).",
        {"path": _STR, "offset": _INT, "length": _INT},
        ["path"],
    ),
    _tool("file_list", "Liệt kê thư mục trên PC (file.list).", {"path": _STR}, ["path"]),
    _tool(
        "file_write",
        "Ghi file trên PC (file.write); ghi đè cần confirm_token.",
        {"path": _STR, "content": _STR, "encoding": _STR, "confirm_token": _CONFIRM},
        ["path", "content"],
    ),
    _tool(
        "file_patch",
        "Thay đoạn search bằng replace trong file trên PC (file.patch).",
        {"path": _STR, "search": _STR, "replace": _STR, "confirm_token": _CONFIRM},
        ["path", "search", "replace"],
    ),
    _tool("macro_run", "Chạy macro đã lưu phía Agent (macro.run).", {"name": _STR, "confirm_token": _CONFIRM}, ["name"]),
    _tool("macro_list", "Liệt kê macro đã lưu phía Agent (macro.list).", {}),
    _tool(
        "ocr",
        "Đọc chữ trên cửa sổ bằng OCR khi cây UI không đủ (ui.ocr).",
        {"hwnd": _HWND, "compact": _BOOL},
    ),
    _tool(
        "capture",
        "Chụp màn hình/cửa sổ (screen.capture); trả ảnh JPEG (content image) + metadata JSON, "
        "hoặc JSON unchanged. include_image=false chỉ lấy metadata.",
        {
            "hwnd": _HWND,
            "max_width": _INT,
            "elements": _BOOL,
            "force": _BOOL,
            "include_image": _BOOL,
        },
    ),
]

TOOL_NAMES = frozenset(t["name"] for t in TOOLS)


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


class McpContext:
    """Cấu hình vòng đời server: máy đích (--target) + đường truyền proxy/direct."""

    def __init__(self, target: Optional[str] = None, proxy: Optional[str] = None, direct: bool = False):
        self.target = muse_pc.validate_target_name(target) if target else None
        self.proxy = proxy
        self.direct = direct

    def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        return muse_pc.send_agent_command(
            method,
            params,
            explicit_proxy=self.proxy,
            direct=self.direct,
            target=self.target,
        )


def _resp_payload(resp: dict[str, Any]) -> dict[str, Any]:
    """Rút gọn phong bì Agent cho MCP: bỏ id/chữ ký, giữ status/outcome/result/error."""
    return {
        "status": resp.get("status"),
        "outcome": resp.get("outcome"),
        "result": resp.get("result"),
        "error": resp.get("error"),
    }


def _text_content(payload: Any) -> dict[str, Any]:
    return {"type": "text", "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":"))}


def _agent_result(ctx: McpContext, method: str, params: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    resp = ctx.call(method, params)
    return [_text_content(_resp_payload(resp))], resp.get("status") != "ok"


def call_tool(ctx: McpContext, name: str, args: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """Thực thi 1 tool; trả (content, is_error). Lỗi tham số/Bridge ném exception cho tầng trên bọc."""
    if name == "status":
        return _agent_result(ctx, "system.status", {})
    if name == "windows":
        return _agent_result(ctx, "window.list", {})
    if name == "snapshot":
        status_resp = ctx.call("system.status", {})
        windows_resp = ctx.call("window.list", {})
        tree_resp = ctx.call("ui.tree", muse_pc.build_snapshot_tree_params(_hwnd_str(args)))
        merged, all_ok = muse_pc.merge_snapshot_results(status_resp, windows_resp, tree_resp)
        return [_text_content(merged)], not all_ok
    if name == "tree":
        params = muse_pc.build_tree_params(_hwnd_str(args), _opt_str(args, "detail"), _opt_bool(args, "compact"))
        return _agent_result(ctx, "ui.tree", params)
    if name == "find":
        params = muse_pc.build_find_params(_req_str(args, "query"), _hwnd_str(args), _opt_int(args, "max_results"))
        return _agent_result(ctx, "ui.find", params)
    if name == "act":
        params = muse_pc.build_act_params(
            element_id=_opt_str(args, "element_id"),
            op=_opt_str(args, "op"),
            value=_opt_str(args, "value"),
            mark=_opt_int(args, "mark"),
            capture_id=_opt_str(args, "capture_id"),
            confirm_token=_opt_str(args, "confirm_token"),
        )
        return _agent_result(ctx, "ui.act", params)
    if name == "click":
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
        return _agent_result(ctx, "input.click", muse_pc._with_confirm(params, _opt_str(args, "confirm_token")))
    if name == "type":
        params = muse_pc._with_confirm({"text": _req_str(args, "text")}, _opt_str(args, "confirm_token"))
        return _agent_result(ctx, "input.type", params)
    if name == "paste":
        params = muse_pc.build_paste_params(_req_str(args, "text"), _opt_str(args, "confirm_token"))
        return _agent_result(ctx, "input.paste", params)
    if name == "hotkey":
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
        params = muse_pc._with_confirm({"keys": parts}, _opt_str(args, "confirm_token"))
        return _agent_result(ctx, "input.hotkey", params)
    if name == "sequence":
        steps = args.get("steps")
        if not isinstance(steps, list):
            raise ValueError("Tham số 'steps' phải là mảng các bước.")
        params = muse_pc.parse_sequence_params(json.dumps(steps, ensure_ascii=False), None)
        return _agent_result(ctx, "input.sequence", muse_pc._with_confirm(params, _opt_str(args, "confirm_token")))
    if name == "shell":
        argv = args.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ValueError("Tham số 'argv' phải là mảng chuỗi không rỗng.")
        params = {"argv": argv}
        if _opt_str(args, "cwd"):
            params["cwd"] = args["cwd"]
        timeout_ms = _opt_int(args, "timeout_ms")
        if timeout_ms is not None:
            if not (1 <= timeout_ms <= 120000):
                raise ValueError("Tham số 'timeout_ms' phải trong khoảng 1..120000.")
            params["timeout_ms"] = timeout_ms
        return _agent_result(ctx, "shell.exec", muse_pc._with_confirm(params, _opt_str(args, "confirm_token")))
    if name == "file_read":
        params = {"path": _req_str(args, "path")}
        if _opt_int(args, "offset") is not None:
            params["offset"] = args["offset"]
        if _opt_int(args, "length") is not None:
            params["length"] = args["length"]
        return _agent_result(ctx, "file.read", params)
    if name == "file_list":
        return _agent_result(ctx, "file.list", {"path": _req_str(args, "path")})
    if name == "file_write":
        content = args.get("content")
        if not isinstance(content, str):
            raise ValueError("Tham số 'content' phải là chuỗi (được rỗng).")
        params = {"path": _req_str(args, "path"), "content": content}
        if _opt_str(args, "encoding"):
            params["encoding"] = args["encoding"]
        return _agent_result(ctx, "file.write", muse_pc._with_confirm(params, _opt_str(args, "confirm_token")))
    if name == "file_patch":
        replace = args.get("replace")
        if not isinstance(replace, str):
            raise ValueError("Tham số 'replace' phải là chuỗi (được rỗng để xóa đoạn).")
        params = muse_pc.build_file_patch_params(
            _req_str(args, "path"),
            search=_req_str(args, "search"),
            replace=replace,
            confirm_token=_opt_str(args, "confirm_token"),
        )
        return _agent_result(ctx, "file.patch", params)
    if name == "macro_run":
        params = muse_pc.build_macro_name_params(_req_str(args, "name"), _opt_str(args, "confirm_token"))
        return _agent_result(ctx, "macro.run", params)
    if name == "macro_list":
        return _agent_result(ctx, "macro.list", {})
    if name == "ocr":
        params = muse_pc.build_ocr_params(_hwnd_str(args), _opt_bool(args, "compact"))
        return _agent_result(ctx, "ui.ocr", params)
    if name == "capture":
        params = muse_pc.build_capture_params(
            _hwnd_str(args),
            _opt_int(args, "max_width"),
            _opt_bool(args, "elements"),
            _opt_bool(args, "force"),
        )
        resp = ctx.call("screen.capture", params)
        payload = _resp_payload(resp)
        result = payload.get("result")
        image_b64 = result.get("image_base64") if isinstance(result, dict) else None
        if isinstance(image_b64, str) and image_b64 and _opt_bool(args, "include_image", default=True):
            meta = dict(result)
            meta.pop("image_base64", None)
            payload = dict(payload, result=meta)
            mime = str(result.get("mime_type") or result.get("mimeType") or "image/jpeg")
            content = [
                {"type": "image", "data": image_b64, "mimeType": mime},
                _text_content(payload),
            ]
            return content, resp.get("status") != "ok"
        if isinstance(result, dict) and "image_base64" in result:
            meta = dict(result)
            img = meta.pop("image_base64")
            meta["image_omitted"] = True
            meta["image_base64_chars"] = len(img) if isinstance(img, str) else 0
            payload = dict(payload, result=meta)
        return [_text_content(payload)], resp.get("status") != "ok"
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
                "instructions": f"Điều khiển PC qua Muse PC Link (target: {target_note}). Ưu tiên snapshot/find/act; capture khi cần nhìn màn hình.",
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
            payload: dict[str, Any] = {"status": "error", "error": {"code": err.code, "message": err.message}}
            if err.hint:
                payload["hint"] = err.hint
            content, is_error = [_text_content(payload)], True
        except (ValueError, TypeError, KeyError) as exc:
            payload = {"status": "error", "error": {"code": "bad_tool_args", "message": str(exc)}}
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
    Tự kiểm giao thức bằng pipe: spawn chính server này với MUSE_PC_HOME tạm rỗng
    (tools/call status phải trả isError not_connected, không chạm Agent thật/mạng),
    gửi initialize + notifications/initialized + tools/list + ping + tools/call +
    method lạ + dòng JSON hỏng, kiểm từng phản hồi.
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
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "status", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "khong-co", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 6, "method": "method/la"},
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

    check("server thoát mã 0 khi stdin đóng", proc.returncode == 0, f"(rc={proc.returncode}, stderr={proc.stderr[:200]!r})")
    responses: list[dict[str, Any]] = []
    parse_ok = True
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        try:
            responses.append(json.loads(line))
        except ValueError:
            parse_ok = False
    check("stdout chỉ chứa dòng JSON-RPC hợp lệ", parse_ok and len(responses) == 7, f"(nhận {len(responses)} dòng)")
    by_id = {r.get("id"): r for r in responses if isinstance(r, dict)}

    init = by_id.get(1, {}).get("result", {})
    check(
        "initialize: protocolVersion + serverInfo + capabilities.tools",
        init.get("protocolVersion") == "2024-11-05"
        and init.get("serverInfo", {}).get("name") == SERVER_NAME
        and "tools" in init.get("capabilities", {}),
        f"({init!r})",
    )
    check("notifications/initialized không có response riêng", len(responses) == 7 and None in by_id)

    tools = by_id.get(2, {}).get("result", {}).get("tools", [])
    names = {t.get("name") for t in tools if isinstance(t, dict)}
    expected = {
        "status", "windows", "snapshot", "tree", "find", "act", "click", "type", "paste",
        "hotkey", "sequence", "shell", "file_read", "file_list", "file_write", "file_patch",
        "macro_run", "macro_list", "ocr", "capture",
    }
    check("tools/list đủ 20 tool chính", names == expected, f"(thiếu={sorted(expected - names)}, thừa={sorted(names - expected)})")
    check(
        "mọi tool có description + inputSchema object",
        all(
            isinstance(t.get("description"), str) and t["description"]
            and t.get("inputSchema", {}).get("type") == "object"
            for t in tools
        ),
    )
    check("ping trả result rỗng", by_id.get(3, {}).get("result") == {})

    call_status = by_id.get(4, {}).get("result", {})
    status_text = ""
    if call_status.get("content"):
        status_text = str(call_status["content"][0].get("text", ""))
    check(
        "tools/call status (chưa connect) -> isError not_connected, không cần Agent thật",
        call_status.get("isError") is True and "not_connected" in status_text,
        f"({status_text[:160]!r})",
    )
    check(
        "tools/call tool lạ -> JSON-RPC error -32602",
        by_id.get(5, {}).get("error", {}).get("code") == -32602,
    )
    check(
        "method lạ -> JSON-RPC error -32601",
        by_id.get(6, {}).get("error", {}).get("code") == -32601,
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
