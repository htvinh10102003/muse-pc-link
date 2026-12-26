#!/usr/bin/env python3
"""
Muse PC Link — Bridge CLI (Python 3 stdlib thuần, không dependency ngoài).

Chức năng:
  - Ed25519 thuần Python theo RFC 8032 (ký + xác minh nghiêm ngặt, khớp NSec/libsodium).
  - Canonical JSON khớp byte-for-byte với MusePcAgent.Core.CanonicalJson phía C#.
  - Quản lý khóa Muse tại bridge/keys/claude_ed25519.json (quyền 0600) và phiên tại bridge/session.json (quyền 0600).
  - Kết nối TCP qua proxy Tailscale (đọc HTTPS_PROXY, đổi cổng sang 3130, HTTP CONNECT tới host:port).
  - Đầy đủ lệnh con: connect, pubkey, status, windows, snapshot, tree, find, ocr, capture, focus,
    invoke, set-value, click-element, act, click, type, paste, hotkey, scroll, sequence, launch,
    file-list, file-read, file-write, file-delete, file-move, file-mkdir, file-search, doc-read,
    shell, job-start, job-status, job-cancel, clipboard-read,
    clipboard-write, shutdown, raw, selftest. v1.3.0: macro-export/macro-import, capture
    --monitor/--crop, mã phiên mang scope/read-only.
  - v1.1.0 tiết kiệm token: JSON in ra mặc định gọn một dòng (thêm --pretty ở cấp toàn cục
    trước lệnh con hoặc ngay trong từng lệnh để in thụt lề), find mặc định tối đa 5 kết quả,
    capture mặc định max-width 1024 (thêm --force để bỏ qua tile-diff unchanged phía Agent),
    tree --detail full --compact, snapshot gộp status+windows+tree rút gọn trong 1 JSON.
  - v1.2.0 hai máy: connect --name nha/cty lưu phiên tại bridge/sessions/<tên>.json (quyền 0600),
    mọi lệnh nhận --target <tên> (mặc định phiên kết nối gần nhất; session.json cũ là phiên
    'default' tương thích ngược), lệnh targets liệt kê phiên đã lưu. Thêm macro-save/list/run/
    delete (macro.* phía Agent), file-patch (file.patch) và adapter MCP ở bridge/mcp_server.py.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import re
import socket
import stat
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Callable, Optional, Tuple

SESSION_CODE_PREFIX = "muse-pc://"
BRIDGE_VERSION = "1.3.1"

# Console Windows mặc định cp1252 không in được tiếng Việt; ép UTF-8 cho stdout/stderr.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError, OSError):
        pass
MAX_LINE_BYTES = 8 * 1024 * 1024 + 65536
DEFAULT_PROXY_PORT = 3130
DEFAULT_CONNECT_TIMEOUT_S = 15.0


class BridgeError(Exception):
    """Lỗi phía Bridge với mã lỗi có cấu trúc và gợi ý tiếng Việt rõ ràng."""

    def __init__(self, code: str, message: str, hint: Optional[str] = None, details: Optional[dict[str, Any]] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint
        self.details = details


# =============================================================================
# 1. Ed25519 thuần Python theo RFC 8032 §5.1 (tọa độ mở rộng X, Y, Z, T)
# =============================================================================

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_D2 = (2 * _D) % _P
_I = pow(2, (_P - 1) // 4, _P)
_NEUTRAL = (0, 1, 1, 0)

Point = Tuple[int, int, int, int]


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y < 0 or y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    x2 = (u * pow(v, _P - 2, _P)) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_B: Point = (_BX, _BY, 1, (_BX * _BY) % _P)


def _point_add(p1: Point, p2: Point) -> Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (_D2 * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_double(p1: Point) -> Point:
    x1, y1, z1, _ = p1
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    xy = (x1 + y1) % _P
    e = (h - (xy * xy) % _P) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(scalar: int, pt: Point) -> Point:
    res = _NEUTRAL
    cur = pt
    s = scalar
    while s > 0:
        if s & 1:
            res = _point_add(res, cur)
        cur = _point_double(cur)
        s >>= 1
    return res


def _point_eq(p1: Point, p2: Point) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def _point_encode(pt: Point) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    ax = (x * zi) % _P
    ay = (y * zi) % _P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _point_decode(data: bytes) -> Optional[Point]:
    if not isinstance(data, (bytes, bytearray)) or len(data) != 32:
        return None
    n = int.from_bytes(data, "little")
    y = n & ((1 << 255) - 1)
    sign = (n >> 255) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _clamp_seed(seed: bytes) -> Tuple[int, bytes]:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Seed Ed25519 phải đúng 32 byte")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_pubkey_from_seed(seed: bytes) -> bytes:
    a, _ = _clamp_seed(seed)
    return _point_encode(_point_mul(a, _B))


def ed25519_generate_keypair() -> Tuple[bytes, bytes]:
    seed = os.urandom(32)
    return seed, ed25519_pubkey_from_seed(seed)


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _clamp_seed(seed)
    pub = _point_encode(_point_mul(a, _B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_bytes = _point_encode(_point_mul(r, _B))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if not isinstance(public_key, (bytes, bytearray)) or not isinstance(signature, (bytes, bytearray)):
        return False
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_bytes = bytes(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    a_pt = _point_decode(public_key)
    r_pt = _point_decode(r_bytes)
    if a_pt is None or r_pt is None:
        return False
    # Khớp libsodium/NSec: từ chối khóa công khai bậc nhỏ ([8]A == O)
    a8 = _point_double(_point_double(_point_double(a_pt)))
    if _point_eq(a8, _NEUTRAL):
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + bytes(public_key) + message).digest(), "little") % _L
    lhs = _point_mul(8 * s, _B)
    rhs_inner = _point_add(r_pt, _point_mul(k, a_pt))
    rhs = _point_double(_point_double(_point_double(rhs_inner)))
    return _point_eq(lhs, rhs)


# =============================================================================
# 2. Canonical JSON, Base64url, HMAC SessionProof & SessionCode
# =============================================================================

def canonical_json(obj: Any) -> str:
    """Canonical JSON khớp byte-for-byte với MusePcAgent.Core.CanonicalJson phía C#."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def canonical_json_bytes(obj: Any) -> bytes:
    return canonical_json(obj).encode("utf-8")


def parse_strict_json(text: str) -> Any:
    """Parse JSON cấm khóa trùng và cấm NaN/Infinity."""

    def no_dup_pairs(pairs: list[Tuple[str, Any]]) -> dict[str, Any]:
        d: dict[str, Any] = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f"Khóa JSON bị trùng: {k}")
            d[k] = v
        return d

    def bad_const(c: str) -> Any:
        raise ValueError(f"Giá trị số JSON không hợp lệ: {c}")

    return json.loads(text, object_pairs_hook=no_dup_pairs, parse_constant=bad_const)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    t = s.strip()
    rem = len(t) % 4
    if rem == 1:
        raise ValueError("base64url sai độ dài")
    if rem == 2:
        t += "=="
    elif rem == 3:
        t += "="
    return base64.urlsafe_b64decode(t.encode("ascii"))


def b64_decode_exact(s: Any, expected_len: Optional[int], name: str) -> bytes:
    if not isinstance(s, str) or not s:
        raise ValueError(f"Thiếu hoặc sai kiểu trường {name}")
    try:
        raw = base64.b64decode(s.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"{name} không phải base64 hợp lệ: {exc}") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"{name} phải đúng {expected_len} byte (nhận {len(raw)} byte)")
    return raw


def compute_session_proof(session_secret: bytes, claude_public_key: bytes, session_id: str) -> bytes:
    return hmac.new(session_secret, claude_public_key + session_id.encode("utf-8"), hashlib.sha256).digest()


def compute_session_proof_b64(session_secret: bytes, claude_public_key: bytes, session_id: str) -> str:
    return base64.b64encode(compute_session_proof(session_secret, claude_public_key, session_id)).decode("ascii")


def encode_session_code(info: dict[str, Any]) -> str:
    payload = {
        "v": int(info["v"]),
        "host": str(info["host"]),
        "port": int(info["port"]),
        "agent_public_key": str(info["agent_public_key"]),
        "session_secret": str(info["session_secret"]),
        "machine": str(info.get("machine", "")),
        "expires_at": int(info["expires_at"]),
    }
    scope = info.get("scope")
    if isinstance(scope, list) and scope:
        payload["scope"] = [str(x) for x in scope]
    if info.get("read_only"):
        payload["read_only"] = True
    return SESSION_CODE_PREFIX + b64url_encode(canonical_json_bytes(payload))


def decode_session_code(code: str) -> dict[str, Any]:
    if not isinstance(code, str) or not code.strip():
        raise BridgeError("invalid_session_code", "Mã phiên rỗng.")
    c = code.strip()
    if not c.lower().startswith(SESSION_CODE_PREFIX):
        raise BridgeError("invalid_session_code", f"Mã phiên phải bắt đầu bằng {SESSION_CODE_PREFIX}")
    payload_b64 = c[len(SESSION_CODE_PREFIX):].strip().rstrip("/")
    try:
        raw_json = b64url_decode(payload_b64).decode("utf-8")
        obj = parse_strict_json(raw_json)
    except Exception as exc:
        raise BridgeError("invalid_session_code", f"Không giải mã được mã phiên: {exc}") from exc
    if not isinstance(obj, dict):
        raise BridgeError("invalid_session_code", "Nội dung mã phiên không phải JSON object.")
    v = obj.get("v")
    if v != 1 or isinstance(v, bool):
        raise BridgeError("invalid_session_code", f"Phiên bản mã phiên không hỗ trợ: {v}")
    host = obj.get("host")
    port = obj.get("port")
    expires_at = obj.get("expires_at")
    machine = obj.get("machine", "")
    if not isinstance(host, str) or not host.strip():
        raise BridgeError("invalid_session_code", "Mã phiên thiếu host hợp lệ.")
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise BridgeError("invalid_session_code", f"Cổng trong mã phiên không hợp lệ: {port}")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise BridgeError("invalid_session_code", "Mã phiên thiếu expires_at hợp lệ.")
    try:
        b64_decode_exact(obj.get("agent_public_key"), 32, "agent_public_key")
        b64_decode_exact(obj.get("session_secret"), 32, "session_secret")
    except ValueError as exc:
        raise BridgeError("invalid_session_code", str(exc)) from exc
    scope_raw = obj.get("scope")
    scope = [str(x).strip() for x in scope_raw if isinstance(x, str) and str(x).strip()] \
        if isinstance(scope_raw, list) else []
    return {
        "v": 1,
        "host": host.strip(),
        "port": port,
        "agent_public_key": obj["agent_public_key"],
        "session_secret": obj["session_secret"],
        "machine": str(machine) if machine is not None else "",
        "expires_at": expires_at,
        # Giới hạn phiên v1.3.0; mã cũ không có -> scope rỗng, read_only False (toàn quyền).
        "scope": scope,
        "read_only": obj.get("read_only") is True,
    }


# =============================================================================
# 3. Lưu trữ khóa (bridge/keys/claude_ed25519.json) & phiên (bridge/session.json) quyền 0600
# =============================================================================

def bridge_home() -> Path:
    env_home = os.environ.get("MUSE_PC_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve()
    return Path(__file__).resolve().parent


def key_file_path(home: Optional[Path] = None) -> Path:
    return (home or bridge_home()) / "keys" / "claude_ed25519.json"


DEFAULT_TARGET = "default"
_TARGET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def validate_target_name(name: Any) -> str:
    """
    Tên phiên/máy an toàn làm tên file: 1..32 ký tự a-z, 0-9, '_' hoặc '-', bắt đầu bằng
    chữ/số (chuẩn hóa về chữ thường). 'default' là phiên cũ bridge/session.json.
    Chặn mọi dạng path traversal ('../x', 'a/b', tên bắt đầu bằng dấu chấm/gạch).
    """
    if not isinstance(name, str) or not name.strip():
        raise BridgeError(
            "bad_target_name",
            "Tên phiên (--name/--target) không được rỗng.",
            hint="Đặt tên ngắn không dấu, vd: --name nha hoặc --name cty.",
        )
    normalized = name.strip().lower()
    if normalized == DEFAULT_TARGET:
        return DEFAULT_TARGET
    if not _TARGET_NAME_RE.match(normalized):
        raise BridgeError(
            "bad_target_name",
            f"Tên phiên không hợp lệ: {name!r}",
            hint="Tên phiên chỉ gồm 1..32 ký tự a-z, 0-9, '_' hoặc '-', bắt đầu bằng chữ/số (vd: nha, cty, pc-2).",
        )
    return normalized


def sessions_dir(home: Optional[Path] = None) -> Path:
    return (home or bridge_home()) / "sessions"


def session_file_path(home: Optional[Path] = None, target: Optional[str] = None) -> Path:
    """
    Đường dẫn file phiên: không truyền target hoặc target='default' -> bridge/session.json
    (tương thích ngược); target khác -> bridge/sessions/<tên>.json.
    """
    base = home or bridge_home()
    if target is None:
        return base / "session.json"
    name = validate_target_name(target)
    if name == DEFAULT_TARGET:
        return base / "session.json"
    return base / "sessions" / f"{name}.json"


def _last_target_path(home: Optional[Path] = None) -> Path:
    # Dấu chấm đầu tên file: không bao giờ trùng tên phiên hợp lệ (validate cấm).
    return sessions_dir(home) / ".last.json"


def _read_last_target(home: Optional[Path] = None) -> Optional[str]:
    """Phiên kết nối gần nhất (do connect ghi); None nếu chưa có/hỏng/file phiên đã bị xóa."""
    lp = _last_target_path(home)
    try:
        obj = parse_strict_json(lp.read_text(encoding="utf-8"))
        name = validate_target_name(obj.get("target")) if isinstance(obj, dict) else None
    except Exception:
        return None
    if name is not None and session_file_path(home, name).exists():
        return name
    return None


def _write_last_target(home: Optional[Path], name: str) -> None:
    write_json_600(_last_target_path(home), {"target": name, "updated_at": int(time.time())})


def _named_session_files(home: Optional[Path] = None) -> list[Tuple[str, Path]]:
    """Các file phiên có tên trong bridge/sessions/ (bỏ qua file ẩn/pointer và tên không hợp lệ)."""
    sd = sessions_dir(home)
    found: list[Tuple[str, Path]] = []
    try:
        entries = sorted(sd.glob("*.json"))
    except OSError:
        return found
    for path in entries:
        stem = path.name[: -len(".json")]
        if stem.startswith("."):
            continue
        try:
            name = validate_target_name(stem)
        except BridgeError:
            continue
        if name != DEFAULT_TARGET:
            found.append((name, path))
    return found


def resolve_target_name(home: Optional[Path] = None, target: Optional[str] = None) -> str:
    """
    Xác định phiên sẽ dùng: --target tường minh > phiên kết nối gần nhất (pointer của connect)
    > session.json cũ ('default') > phiên có tên sửa gần nhất > 'default' (để load_session báo
    lỗi not_connected với gợi ý connect). Chỉ connect mới đổi phiên mặc định; lệnh chạy với
    --target tường minh không âm thầm đổi mặc định cho các lệnh sau.
    """
    if target is not None:
        return validate_target_name(target)
    last = _read_last_target(home)
    if last is not None:
        return last
    if session_file_path(home).exists():
        return DEFAULT_TARGET
    named = [(name, path) for name, path in _named_session_files(home) if path.exists()]
    if named:
        return max(named, key=lambda item: item[1].stat().st_mtime)[0]
    return DEFAULT_TARGET


def store_session(
    session_data: dict[str, Any],
    home: Optional[Path] = None,
    target: Optional[str] = None,
) -> Path:
    """Lưu phiên (quyền 0600) theo tên và ghi nhận là phiên mặc định gần nhất. Trả đường dẫn file."""
    name = validate_target_name(target) if target is not None else DEFAULT_TARGET
    data = dict(session_data)
    data["target"] = name
    sp = session_file_path(home, name)
    write_json_600(sp, data)
    _write_last_target(home, name)
    return sp


def list_targets(home: Optional[Path] = None) -> dict[str, Any]:
    """
    Liệt kê phiên đã lưu (tên, máy, host/port, thời gian kết nối/cập nhật/hết hạn, đã mở chưa).
    TUYỆT ĐỐI không kèm session_secret. Phiên cũ thiếu connected_at thì lấy mtime của file.
    """
    candidates: list[Tuple[str, Path]] = [(DEFAULT_TARGET, session_file_path(home))]
    candidates.extend(_named_session_files(home))
    existing = [(name, path) for name, path in candidates if path.exists()]
    default_name = resolve_target_name(home) if existing else None

    entries: list[dict[str, Any]] = []
    for name, path in existing:
        try:
            mtime = int(path.stat().st_mtime)
        except OSError:
            mtime = 0
        entry: dict[str, Any] = {
            "name": name,
            "is_default": name == default_name,
            "session_file": str(path),
        }
        try:
            obj = parse_strict_json(path.read_text(encoding="utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("không phải JSON object")
            entry.update(
                {
                    "machine": str(obj.get("machine", "")),
                    "host": obj.get("host"),
                    "port": obj.get("port"),
                    "opened": bool(obj.get("opened", False)),
                    "connected_at": int(obj["connected_at"]) if isinstance(obj.get("connected_at"), int) else mtime,
                    "updated_at": int(obj["updated_at"]) if isinstance(obj.get("updated_at"), int) else mtime,
                    "expires_at": obj.get("expires_at") if isinstance(obj.get("expires_at"), int) else None,
                    "scope": obj.get("scope") if isinstance(obj.get("scope"), list) else [],
                    "read_only": bool(obj.get("read_only")),
                }
            )
        except Exception as exc:
            entry.update({"machine": "", "opened": False, "connected_at": mtime, "updated_at": mtime, "error": str(exc)})
        entries.append(entry)

    entries.sort(key=lambda e: int(e.get("updated_at") or 0), reverse=True)
    return {"default_target": default_name, "count": len(entries), "targets": entries}


def write_json_600(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.name in ("keys", "sessions"):
        try:
            os.chmod(path.parent, 0o700)
        except (OSError, TypeError):
            pass
    content = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.chmod(fd, 0o600)
    except (AttributeError, OSError, TypeError):
        try:
            os.chmod(str(tmp_path), 0o600)
        except (OSError, TypeError):
            pass
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(str(tmp_path), 0o600)
        os.replace(str(tmp_path), str(path))
        os.chmod(str(path), 0o600)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except (OSError, TypeError):
            pass
        raise


def load_or_create_keys(home: Optional[Path] = None) -> Tuple[bytes, bytes, Path]:
    kp = key_file_path(home)
    if kp.exists():
        try:
            os.chmod(str(kp), 0o600)
        except (OSError, TypeError):
            pass
        try:
            obj = parse_strict_json(kp.read_text(encoding="utf-8"))
            seed = b64_decode_exact(obj.get("private_key_seed"), 32, "private_key_seed")
            pub = b64_decode_exact(obj.get("public_key"), 32, "public_key")
            derived = ed25519_pubkey_from_seed(seed)
            if derived != pub:
                raise ValueError("public_key không khớp với private_key_seed")
            return seed, pub, kp
        except Exception as exc:
            raise BridgeError("bad_key_file", f"File khóa Muse bị lỗi ({kp}): {exc}") from exc

    seed, pub = ed25519_generate_keypair()
    write_json_600(
        kp,
        {
            "private_key_seed": base64.b64encode(seed).decode("ascii"),
            "public_key": base64.b64encode(pub).decode("ascii"),
        },
    )
    return seed, pub, kp


def load_session(
    home: Optional[Path] = None, target: Optional[str] = None
) -> Tuple[dict[str, Any], Path]:
    name = resolve_target_name(home, target)
    sp = session_file_path(home, name)
    connect_hint = (
        "python3 bridge/muse_pc.py connect <mã phiên>"
        if name == DEFAULT_TARGET
        else f"python3 bridge/muse_pc.py connect --name {name} <mã phiên>"
    )
    if not sp.exists():
        raise BridgeError(
            "not_connected",
            f"Chưa kết nối phiên '{name}' (chưa có {sp}).",
            hint=f"Hãy xin người dùng mã phiên muse-pc://... rồi chạy: {connect_hint}",
        )
    try:
        os.chmod(str(sp), 0o600)
    except OSError:
        pass
    try:
        obj = parse_strict_json(sp.read_text(encoding="utf-8"))
        if not isinstance(obj, dict):
            raise ValueError("session.json không phải object")
        b64_decode_exact(obj.get("agent_public_key"), 32, "agent_public_key")
        b64_decode_exact(obj.get("session_secret"), 32, "session_secret")
        if not isinstance(obj.get("host"), str) or not isinstance(obj.get("port"), int):
            raise ValueError("Thiếu host/port")
        if not isinstance(obj.get("session_id"), str) or not isinstance(obj.get("seq"), int):
            raise ValueError("Thiếu session_id/seq")
        return obj, sp
    except BridgeError:
        raise
    except Exception as exc:
        raise BridgeError(
            "bad_session_file",
            f"File phiên bị hỏng ({sp}): {exc}",
            hint=f"Hãy xin mã phiên mới và chạy lại: {connect_hint}",
        ) from exc


# =============================================================================
# 4. Kết nối TCP qua proxy Tailscale (HTTPS_PROXY -> đổi cổng 3130 -> HTTP CONNECT)
# =============================================================================

def resolve_tailscale_proxy(
    explicit_proxy: Optional[str] = None,
    direct: bool = False,
    env: Optional[dict[str, str]] = None,
) -> Optional[Tuple[str, int, Optional[str]]]:
    """
    Xác định (proxy_host, proxy_port, proxy_auth_header) để thực hiện HTTP CONNECT.
    Theo SPEC: đọc HTTPS_PROXY và đổi cổng sang 3130.
    """
    environ = os.environ if env is None else env
    if direct or environ.get("MUSE_PC_DIRECT") in ("1", "true", "TRUE", "yes"):
        return None

    override = explicit_proxy or environ.get("MUSE_PC_PROXY")
    if override:
        raw = override.strip()
        keep_port = True
    else:
        raw = (
            environ.get("HTTPS_PROXY")
            or environ.get("https_proxy")
            or environ.get("HTTP_PROXY")
            or environ.get("http_proxy")
            or ""
        ).strip()
        keep_port = False

    if not raw:
        return None

    url_str = raw if "://" in raw else f"http://{raw}"
    parsed = urllib.parse.urlsplit(url_str)
    host = parsed.hostname
    if not host:
        raise BridgeError("bad_proxy", f"Không phân tích được địa chỉ proxy từ cấu hình: {raw}")

    if keep_port and parsed.port:
        port = parsed.port
    else:
        try:
            port = int(environ.get("MUSE_PC_PROXY_PORT", str(DEFAULT_PROXY_PORT)))
        except ValueError as exc:
            raise BridgeError("bad_proxy", "MUSE_PC_PROXY_PORT không phải số nguyên hợp lệ.") from exc

    auth_header: Optional[str] = None
    if parsed.username is not None:
        user = urllib.parse.unquote(parsed.username)
        pwd = urllib.parse.unquote(parsed.password or "")
        token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        auth_header = f"Basic {token}"

    return host, port, auth_header


def _format_host_port(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def open_tunnel_and_exchange(
    target_host: str,
    target_port: int,
    request_line_bytes: bytes,
    timeout_s: float,
    explicit_proxy: Optional[str] = None,
    direct: bool = False,
) -> bytes:
    """Mở kết nối TCP (qua proxy Tailscale cổng 3130 hoặc trực tiếp), gửi 1 dòng JSON và đọc 1 dòng kết quả."""
    proxy_info = resolve_tailscale_proxy(explicit_proxy=explicit_proxy, direct=direct)
    sock: Optional[socket.socket] = None
    buf = bytearray()

    try:
        if proxy_info is not None:
            proxy_host, proxy_port, auth_header = proxy_info
            try:
                sock = socket.create_connection((proxy_host, proxy_port), timeout=DEFAULT_CONNECT_TIMEOUT_S)
            except OSError as exc:
                raise BridgeError(
                    "proxy_unreachable",
                    f"Không kết nối được tới proxy Tailscale tại {proxy_host}:{proxy_port}: {exc}",
                    hint="Kiểm tra kết nối Tailscale của máy Muse và biến môi trường HTTPS_PROXY.",
                ) from exc

            sock.settimeout(timeout_s)
            hp = _format_host_port(target_host, target_port)
            headers = [
                f"CONNECT {hp} HTTP/1.1",
                f"Host: {hp}",
                "Proxy-Connection: Keep-Alive",
            ]
            if auth_header:
                headers.append(f"Proxy-Authorization: {auth_header}")
            connect_req = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii")
            sock.sendall(connect_req)

            header_buf = bytearray()
            while b"\r\n\r\n" not in header_buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise BridgeError(
                        "proxy_connect_failed",
                        f"Proxy Tailscale ({proxy_host}:{proxy_port}) đóng kết nối khi đang HTTP CONNECT tới {hp}.",
                        hint="Kiểm tra máy Windows đang bật Muse PC Link, Tailscale đã Connected ở cả hai đầu và ACL cho phép cổng 47631.",
                    )
                header_buf.extend(chunk)
                if len(header_buf) > 65536:
                    raise BridgeError("proxy_connect_failed", "Phản hồi HTTP CONNECT từ proxy vượt quá 64KB.")

            sep_idx = header_buf.index(b"\r\n\r\n")
            raw_hdr = bytes(header_buf[:sep_idx]).decode("iso-8859-1", errors="replace")
            leftover = header_buf[sep_idx + 4:]
            if leftover:
                buf.extend(leftover)

            status_line = raw_hdr.split("\r\n", 1)[0].strip()
            parts = status_line.split(" ", 2)
            status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            if status_code != 200:
                raise BridgeError(
                    "proxy_connect_failed",
                    f"HTTP CONNECT qua proxy {proxy_host}:{proxy_port} tới {hp} thất bại: {status_line}",
                    hint="Kiểm tra máy Windows đang mở, Muse PC Link đang chạy, Muse đã được duyệt vào tailnet và địa chỉ/cổng đúng.",
                )
        else:
            try:
                sock = socket.create_connection((target_host, target_port), timeout=DEFAULT_CONNECT_TIMEOUT_S)
            except OSError as exc:
                no_proxy_note = " (HTTPS_PROXY chưa đặt nên đã thử kết nối TCP trực tiếp)" if not direct else ""
                raise BridgeError(
                    "connection_failed",
                    f"Không kết nối được tới Muse PC Link tại {target_host}:{target_port}{no_proxy_note}: {exc}",
                    hint="Kiểm tra Tailscale đã kết nối, Muse PC Link đang chạy trên máy Windows và biến môi trường HTTPS_PROXY.",
                ) from exc
            sock.settimeout(timeout_s)

        sock.sendall(request_line_bytes)

        while True:
            nl = buf.find(b"\n")
            if nl >= 0:
                return bytes(buf[:nl])
            if len(buf) > MAX_LINE_BYTES:
                raise BridgeError("response_too_large", "Dòng phản hồi từ Agent vượt quá giới hạn 8MB.")
            chunk = sock.recv(65536)
            if not chunk:
                if buf:
                    return bytes(buf)
                raise BridgeError(
                    "empty_response",
                    "Agent đóng kết nối mà không trả dữ liệu.",
                    hint="Kiểm tra Muse PC Link trên máy Windows có còn chạy không.",
                )
            buf.extend(chunk)
    except socket.timeout as exc:
        raise BridgeError(
            "timeout",
            f"Quá thời gian chờ phản hồi ({timeout_s:.0f}s) từ {target_host}:{target_port}.",
            hint="Lệnh có thể chưa rõ trạng thái trên máy Windows; hãy kiểm tra lại bằng status/windows/capture trước khi chạy lại lệnh có tác dụng phụ.",
        ) from exc
    except OSError as exc:
        raise BridgeError("network_error", f"Lỗi mạng khi giao tiếp với Agent: {exc}") from exc
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# =============================================================================
# 5. Thực thi lệnh giao thức & xác minh chữ ký Agent
# =============================================================================

_RENEW_HINTS: dict[str, str] = {
    "code_expired": "Mã phiên đã hết hạn (quá 15 phút). Hãy báo người dùng mở Muse PC Link, bấm 'Tạo mã mới' và gửi mã phiên mới.",
    "code_used": "Mã phiên này đã được dùng hoặc không còn hiệu lực. Hãy xin người dùng gửi mã phiên mới.",
    "session_ended": "Phiên điều khiển đã kết thúc (người dùng bấm Dừng, tạo mã mới, khóa máy hoặc nhàn rỗi quá hạn). Hãy xin người dùng mã phiên mới rồi chạy connect.",
    "session_unknown": "Agent không nhận ra phiên hiện tại (có thể ứng dụng vừa khởi động lại). Hãy xin người dùng mã phiên mới rồi chạy connect.",
    "locked": "Máy tính Windows đang khóa màn hình. Hãy nhờ người dùng mở khóa máy và gửi mã phiên mới nếu phiên đã kết thúc.",
    "locked_out": "Nguồn kết nối đang bị Agent khóa tạm thời 10 phút do sai chữ ký/mã phiên nhiều lần. Hãy kiểm tra lại mã phiên và chờ hết thời gian khóa.",
}

# Các mã lỗi cho thấy TryOpen chưa mở được phiên trên Agent -> giữ opened=False.
_OPEN_FAILED_CODES = frozenset(
    {"locked", "code_expired", "code_used", "bad_signature", "session_unknown", "locked_out", "bad_request"}
)


# Lệnh có thể bị PolicyEngine xếp CONFIRM: khi không kèm confirm_token, Agent có thể hiện
# popup duyệt trên Windows và chờ tối đa hạn confirm (10 phút) trong cùng vòng gọi, nên
# deadline + timeout socket của Bridge phải chứa cả thời gian chờ duyệt đó. Kèm
# confirm_token rồi thì không chờ popup nữa.
_CONFIRM_POPUP_WAIT_MS = 600_000
_CONFIRM_CAPABLE_METHODS = frozenset({
    "ui.invoke", "ui.set_value", "ui.click_element", "ui.act",
    "input.click", "input.type", "input.paste", "input.hotkey", "input.sequence",
    "clipboard.read", "file.write", "file.patch", "file.delete", "file.move",
    "macro.run", "shell.exec", "job.start", "system.shutdown",
})


def _budget_ms_for(method: str, params: dict[str, Any]) -> int:
    if method == "shell.exec":
        tms = params.get("timeout_ms")
        base = int(tms) if isinstance(tms, int) and tms > 0 else 30000
        budget = max(30000, min(base, 120000) + 15000)
    elif method == "macro.run":
        budget = 120000
    elif method == "input.sequence":
        budget = 60000
    elif method == "doc.read":
        budget = 75000
    elif method.startswith("file.") or method.startswith("job."):
        budget = 45000
    else:
        budget = 30000
    if method in _CONFIRM_CAPABLE_METHODS and not params.get("confirm_token"):
        budget += _CONFIRM_POPUP_WAIT_MS
    return budget


def annotate_target(resp: dict[str, Any], target_name: str, machine: Any = None) -> dict[str, Any]:
    """
    Chèn target/machine rõ ràng vào JSON kết quả Bridge (sau khi đã xác minh chữ ký Agent):
    phong bì ngoài có target + machine, result (nếu là object) cũng có target/machine nếu
    Agent chưa tự ghi. Nhờ vậy mọi kết quả/CONFIRM đều biết đang nói về máy nào (nha/cty).
    """
    result = resp.get("result") if isinstance(resp.get("result"), dict) else None
    machine_name = ""
    if result and isinstance(result.get("machine"), str) and result["machine"]:
        machine_name = result["machine"]
    elif isinstance(machine, str) and machine:
        machine_name = machine
    resp.setdefault("target", target_name)
    if machine_name:
        resp.setdefault("machine", machine_name)
    if result is not None:
        result.setdefault("target", target_name)
        if machine_name:
            result.setdefault("machine", machine_name)
    return resp


def send_agent_command(
    method: str,
    params: dict[str, Any],
    home: Optional[Path] = None,
    explicit_proxy: Optional[str] = None,
    direct: bool = False,
    target: Optional[str] = None,
) -> dict[str, Any]:
    target_name = resolve_target_name(home, target)
    session, sp = load_session(home, target_name)
    claude_seed, claude_pub, _ = load_or_create_keys(home)
    agent_pub = b64_decode_exact(session["agent_public_key"], 32, "agent_public_key")
    session_secret = b64_decode_exact(session["session_secret"], 32, "session_secret")

    was_opened = bool(session.get("opened", False))
    if not was_opened:
        expires_at = session.get("expires_at")
        if isinstance(expires_at, int) and not session.get("allow_expired") and time.time() >= expires_at:
            raise BridgeError(
                "code_expired",
                f"Mã phiên '{target_name}' đã hết hạn trước khi mở phiên.",
                hint=_RENEW_HINTS["code_expired"],
            )

    next_seq = int(session["seq"]) + 1
    session["seq"] = next_seq
    session["target"] = target_name
    session["updated_at"] = int(time.time())
    write_json_600(sp, session)

    budget_ms = _budget_ms_for(method, params)
    now_ms = int(time.time() * 1000)
    envelope: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "method": method,
        "params": params,
        "session_id": session["session_id"],
        "seq": next_seq,
        "deadline_ms": now_ms + budget_ms,
    }
    if not was_opened:
        envelope["claude_public_key"] = base64.b64encode(claude_pub).decode("ascii")
        envelope["session_proof"] = compute_session_proof_b64(session_secret, claude_pub, session["session_id"])

    sig = ed25519_sign(claude_seed, canonical_json_bytes(envelope))
    envelope["signature"] = base64.b64encode(sig).decode("ascii")
    wire = canonical_json_bytes(envelope) + b"\n"

    raw_resp = open_tunnel_and_exchange(
        target_host=session["host"],
        target_port=int(session["port"]),
        request_line_bytes=wire,
        timeout_s=(budget_ms / 1000.0) + 10.0,
        explicit_proxy=explicit_proxy,
        direct=direct,
    )

    if raw_resp.startswith(b"muse:"):
        proxy_msg = raw_resp.decode("utf-8", errors="replace").strip()
        pinfo = resolve_tailscale_proxy(explicit_proxy=explicit_proxy, direct=direct)
        via = f"{pinfo[0]}:{pinfo[1]}" if pinfo else "direct"
        raise BridgeError(
            "tailscale_permission_off",
            f"Proxy Tailscale của Muse ({via}) chặn kết nối TCP: {proxy_msg}",
            hint="Hãy nhắc người dùng bật quyền kết nối TCP/Tailscale cho Muse trong Muse settings -> Permissions và kiểm tra thiết bị Muse đã được duyệt vào tailnet.",
        )

    try:
        resp_text = raw_resp.decode("utf-8").strip()
        resp = parse_strict_json(resp_text)
    except Exception as exc:
        preview = raw_resp[:120].decode("utf-8", errors="replace")
        raise BridgeError(
            "invalid_agent_response",
            f"Phản hồi từ Agent không phải JSON hợp lệ: {exc} (dữ liệu đầu: {preview!r})",
        ) from exc

    if not isinstance(resp, dict):
        raise BridgeError("invalid_agent_response", "Phản hồi từ Agent không phải JSON object.")

    sig_b64 = resp.get("signature")
    try:
        resp_sig = b64_decode_exact(sig_b64, 64, "signature")
    except ValueError as exc:
        raise BridgeError("bad_agent_signature", f"Phản hồi từ Agent thiếu chữ ký hợp lệ: {exc}") from exc

    unsigned_resp = dict(resp)
    unsigned_resp.pop("signature", None)
    if not ed25519_verify(agent_pub, canonical_json_bytes(unsigned_resp), resp_sig):
        raise BridgeError(
            "bad_agent_signature",
            "Xác minh chữ ký Ed25519 của Agent THẤT BẠI! Kết quả bị từ chối vì không khớp agent_public_key đã ghim.",
            hint="Nếu người dùng vừa cài lại Muse PC Link, hãy xin mã phiên mới và chạy connect lại.",
        )

    err_obj = resp.get("error") if isinstance(resp.get("error"), dict) else None
    err_code = err_obj.get("code") if err_obj else None

    if not was_opened and (resp.get("status") == "ok" or (err_code not in _OPEN_FAILED_CODES)):
        session["opened"] = True
        write_json_600(sp, session)

    return annotate_target(resp, target_name, session.get("machine"))


# =============================================================================
# 6. CLI Subcommands
# =============================================================================

def _parse_int_auto(val: str, name: str = "giá trị") -> int:
    try:
        return int(str(val).strip(), 0)
    except ValueError as exc:
        raise BridgeError("bad_cli_args", f"{name} không phải số nguyên hợp lệ: {val}") from exc


def _parse_number(val: str, name: str = "tọa độ") -> int | float:
    s = str(val).strip()
    try:
        return int(s)
    except ValueError:
        try:
            f = float(s)
            if not (f == f and abs(f) != float("inf")):
                raise ValueError("NaN/Inf")
            return int(f) if f.is_integer() else f
        except ValueError as exc:
            raise BridgeError("bad_cli_args", f"{name} không phải số hợp lệ: {val}") from exc


def _with_confirm(params: dict[str, Any], token: Optional[str]) -> dict[str, Any]:
    if token:
        params["confirm_token"] = token
    return params


def parse_sequence_params(spec: Optional[str], file_opt: Optional[str]) -> dict[str, Any]:
    """Đọc cấu hình input.sequence từ chuỗi JSON ([...] hoặc {"steps":[...]}) hoặc file JSON."""
    if file_opt is not None and spec is not None:
        raise BridgeError("bad_cli_args", "Chỉ truyền chuỗi/file vị trí HOẶC --file cho lệnh sequence, không truyền cả hai.")

    raw_text: str
    if file_opt is not None:
        fp = Path(file_opt)
        if not fp.is_file():
            raise BridgeError("bad_cli_args", f"Không tìm thấy file JSON sequence: {fp}")
        raw_text = fp.read_text(encoding="utf-8")
    elif spec is not None and spec.strip():
        s = spec.strip()
        if s.startswith("@"):
            fp = Path(s[1:])
            if not fp.is_file():
                raise BridgeError("bad_cli_args", f"Không tìm thấy file JSON sequence: {fp}")
            raw_text = fp.read_text(encoding="utf-8")
        elif s.startswith("[") or s.startswith("{"):
            raw_text = s
        else:
            fp = Path(s)
            if not fp.is_file():
                raise BridgeError(
                    "bad_cli_args",
                    f"Tham số sequence không phải JSON hợp lệ và không tìm thấy file: {spec}",
                )
            raw_text = fp.read_text(encoding="utf-8")
    else:
        raise BridgeError("bad_cli_args", "Thiếu chuỗi JSON hoặc đường dẫn file cho lệnh sequence.")

    try:
        parsed = parse_strict_json(raw_text)
    except Exception as exc:
        raise BridgeError("bad_cli_args", f"JSON sequence không hợp lệ: {exc}") from exc

    if isinstance(parsed, list):
        steps = parsed
    elif isinstance(parsed, dict) and isinstance(parsed.get("steps"), list):
        steps = parsed["steps"]
    else:
        raise BridgeError(
            "bad_cli_args",
            'Dữ liệu sequence phải là mảng JSON các bước [...] hoặc object {"steps": [...]}.',
        )

    if not (1 <= len(steps) <= 20):
        raise BridgeError("bad_cli_args", f"Số bước trong sequence phải từ 1 đến 20 (nhận {len(steps)}).")

    for idx, item in enumerate(steps):
        if not isinstance(item, dict) or not isinstance(item.get("action"), str) or not item["action"].strip():
            raise BridgeError("bad_cli_args", f"Bước {idx + 1} trong sequence phải là object có trường 'action'.")

    return {"steps": steps}


def _emit_json(obj: Any, stream: Any = None, pretty: bool = False) -> None:
    """In JSON ra stdout/stderr: mặc định gọn một dòng (tiết kiệm token), --pretty thì thụt lề 2 khoảng trắng."""
    out = sys.stdout if stream is None else stream
    if pretty:
        out.write(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")
    else:
        out.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
    out.flush()


def _pretty(args: argparse.Namespace) -> bool:
    return bool(getattr(args, "pretty", False))


# --- Bộ dựng params thuần cho các lệnh v1.1.0 (tách riêng để selftest kiểm không cần mạng) ---

DEFAULT_FIND_MAX_RESULTS = 5
DEFAULT_CAPTURE_MAX_WIDTH = 1024


def build_find_params(query: str, hwnd: Optional[str] = None, max_results: Optional[int] = None) -> dict[str, Any]:
    """ui.find: mặc định truyền max_results=5 khi người gọi không chỉ định (trần phía Agent là 20)."""
    prms: dict[str, Any] = {"query": query}
    if hwnd is not None:
        prms["hwnd"] = _parse_int_auto(hwnd, "hwnd")
    if max_results is None:
        prms["max_results"] = DEFAULT_FIND_MAX_RESULTS
    else:
        if not (1 <= max_results <= 100):
            raise BridgeError("bad_cli_args", "--max-results phải nằm trong khoảng 1..100 (Agent kẹp trần 20).")
        prms["max_results"] = max_results
    return prms


def build_tree_params(
    hwnd: Optional[str] = None,
    detail: Optional[str] = None,
    compact: bool = False,
) -> dict[str, Any]:
    """ui.tree: không truyền gì -> {} (Agent mặc định semantic/JSON, tương thích lệnh cũ)."""
    prms: dict[str, Any] = {}
    if hwnd is not None:
        prms["hwnd"] = _parse_int_auto(hwnd, "hwnd")
    if detail is not None:
        d = detail.strip().lower()
        if d not in ("semantic", "full"):
            raise BridgeError("bad_cli_args", "--detail phải là 'semantic' hoặc 'full'.")
        prms["detail"] = d
    if compact:
        prms["format"] = "compact"
    return prms


def build_ocr_params(hwnd: Optional[str] = None, compact: bool = False) -> dict[str, Any]:
    """ui.ocr: đọc chữ trên cửa sổ (mặc định cửa sổ active) khi cây UIA không đủ."""
    prms: dict[str, Any] = {}
    if hwnd is not None:
        prms["hwnd"] = _parse_int_auto(hwnd, "hwnd")
    if compact:
        prms["format"] = "compact"
    return prms


def parse_crop_rect(raw: Any) -> dict[str, int]:
    """--crop x,y,w,h (pixel vật lý tương đối với màn hình được chọn) -> crop_rect {x,y,w,h}."""
    if isinstance(raw, dict):
        try:
            x, y, w, h = (int(raw[k]) for k in ("x", "y", "w", "h"))
        except (KeyError, TypeError, ValueError):
            raise BridgeError("bad_cli_args", "crop_rect phải có đủ x, y, w, h là số nguyên.")
    elif isinstance(raw, (list, tuple)) and len(raw) == 4:
        try:
            x, y, w, h = (int(v) for v in raw)
        except (TypeError, ValueError):
            raise BridgeError("bad_cli_args", "--crop phải dạng x,y,w,h với số nguyên, vd: --crop 0,0,800,600.")
    elif isinstance(raw, str):
        parts = [part.strip() for part in raw.split(",")]
        if len(parts) != 4:
            raise BridgeError("bad_cli_args", "--crop phải dạng x,y,w,h, vd: --crop 0,0,800,600.")
        try:
            x, y, w, h = (int(part) for part in parts)
        except ValueError:
            raise BridgeError("bad_cli_args", "--crop phải dạng x,y,w,h với số nguyên, vd: --crop 0,0,800,600.")
    else:
        raise BridgeError("bad_cli_args", "--crop phải dạng x,y,w,h, vd: --crop 0,0,800,600.")
    if x < 0 or y < 0 or w <= 0 or h <= 0:
        raise BridgeError("bad_cli_args", "--crop không hợp lệ: x,y >= 0 và w,h > 0 (pixel vật lý).")
    return {"x": x, "y": y, "w": w, "h": h}


def build_capture_params(
    hwnd: Optional[str] = None,
    max_width: Optional[int] = None,
    elements: bool = False,
    force: bool = False,
    monitor_index: Optional[int] = None,
    crop: Any = None,
) -> dict[str, Any]:
    """screen.capture: mặc định max_width=1024; --force bỏ qua tile-diff (luôn trả ảnh kể cả unchanged).
    monitor_index chọn màn hình (system.status.monitors), crop cắt vùng pixel vật lý trên màn hình đó."""
    prms: dict[str, Any] = {}
    if hwnd is not None and (monitor_index is not None or crop is not None):
        raise BridgeError(
            "bad_cli_args",
            "Không dùng hwnd chung với --monitor/--crop: chụp cửa sổ (hwnd) hoặc màn hình/vùng cắt (--monitor/--crop).",
        )
    if hwnd is not None:
        prms["hwnd"] = _parse_int_auto(hwnd, "hwnd")
    if monitor_index is not None:
        if isinstance(monitor_index, bool) or not isinstance(monitor_index, int) or monitor_index < 0:
            raise BridgeError("bad_cli_args", "--monitor phải là số nguyên >= 0 (xem status -> monitors).")
        prms["monitor_index"] = monitor_index
    if crop is not None:
        prms["crop_rect"] = parse_crop_rect(crop)
    if max_width is None:
        prms["max_width"] = DEFAULT_CAPTURE_MAX_WIDTH
    else:
        if not (320 <= max_width <= 1920):
            raise BridgeError("bad_cli_args", "--max-width phải nằm trong khoảng 320..1920.")
        prms["max_width"] = max_width
    if elements:
        prms["include_elements"] = True
    if force:
        prms["force"] = True
    return prms


def build_paste_params(text: str, confirm_token: Optional[str] = None) -> dict[str, Any]:
    """input.paste: dán văn bản qua clipboard + Ctrl+V (nhanh hơn type với chuỗi dài)."""
    return _with_confirm({"text": text}, confirm_token)


MAX_MACRO_STEPS = 50


def validate_macro_name(name: Any) -> str:
    """Tên macro phía Agent: chuỗi 1..128 ký tự, không chứa ký tự điều khiển (cho phép tiếng Việt)."""
    if not isinstance(name, str) or not name.strip():
        raise BridgeError("bad_cli_args", "Tên macro không được rỗng.")
    cleaned = name.strip()
    if len(cleaned) > 128 or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise BridgeError("bad_cli_args", "Tên macro tối đa 128 ký tự và không chứa ký tự điều khiển.")
    return cleaned


def validate_macro_steps(steps: Any) -> list[dict[str, Any]]:
    """Bước macro cùng định dạng bước input.sequence: mảng object có trường 'action'."""
    if not isinstance(steps, list) or not (1 <= len(steps) <= MAX_MACRO_STEPS):
        raise BridgeError(
            "bad_cli_args",
            f"Macro phải có 1..{MAX_MACRO_STEPS} bước (mảng JSON các object có 'action').",
        )
    for idx, item in enumerate(steps):
        if not isinstance(item, dict) or not isinstance(item.get("action"), str) or not item["action"].strip():
            raise BridgeError("bad_cli_args", f"Bước {idx + 1} của macro phải là object có trường 'action'.")
    return steps


def parse_macro_steps_file(file_opt: str) -> Tuple[list[dict[str, Any]], Optional[str]]:
    """
    Đọc file steps.json cho macro-save: mảng bước [...] hoặc object {"steps": [...],
    "description": "..."} (description trong file dùng khi không truyền --description).
    Trả (steps, description_trong_file).
    """
    fp = Path(file_opt)
    if not fp.is_file():
        raise BridgeError("bad_cli_args", f"Không tìm thấy file JSON macro: {fp}")
    try:
        parsed = parse_strict_json(fp.read_text(encoding="utf-8"))
    except Exception as exc:
        raise BridgeError("bad_cli_args", f"JSON macro không hợp lệ: {exc}") from exc
    description: Optional[str] = None
    if isinstance(parsed, list):
        steps = parsed
    elif isinstance(parsed, dict) and isinstance(parsed.get("steps"), list):
        steps = parsed["steps"]
        if isinstance(parsed.get("description"), str) and parsed["description"].strip():
            description = parsed["description"].strip()
    else:
        raise BridgeError(
            "bad_cli_args",
            'File macro phải là mảng JSON các bước [...] hoặc object {"steps": [...]}.',
        )
    return validate_macro_steps(steps), description


def build_macro_save_params(
    name: str,
    steps: list[dict[str, Any]],
    description: Optional[str] = None,
    confirm_token: Optional[str] = None,
) -> dict[str, Any]:
    """macro.save: lưu macro có tên phía Agent để macro-run lại sau."""
    prms: dict[str, Any] = {"name": validate_macro_name(name), "steps": validate_macro_steps(steps)}
    if description is not None and str(description).strip():
        prms["description"] = str(description).strip()
    return _with_confirm(prms, confirm_token)


def build_macro_name_params(name: str, confirm_token: Optional[str] = None) -> dict[str, Any]:
    """macro.run / macro.delete: chỉ cần tên macro (+ confirm_token nếu Agent yêu cầu)."""
    return _with_confirm({"name": validate_macro_name(name)}, confirm_token)


def build_macro_export_params(names: Optional[list[str]] = None) -> dict[str, Any]:
    """macro.export: names rỗng/thiếu = xuất tất cả macro phía Agent."""
    if not names:
        return {}
    return {"names": [validate_macro_name(n) for n in names]}


MACRO_IMPORT_MODES = ("skip", "overwrite", "rename")


def parse_macro_import_file(file_opt: str) -> list[dict[str, Any]]:
    """
    Đọc file export macro cho macro-import: {"macros":[{"name","description","steps"}, ...]}
    (đúng dạng macro-export --out ghi ra). Validate cơ bản phía Bridge; Agent validate chặt như macro.save.
    """
    fp = Path(file_opt)
    if not fp.is_file():
        raise BridgeError("bad_cli_args", f"Không tìm thấy file macro để nhập: {fp}")
    try:
        parsed = parse_strict_json(fp.read_text(encoding="utf-8"))
    except Exception as exc:
        raise BridgeError("bad_cli_args", f"JSON macro nhập không hợp lệ: {exc}") from exc
    macros = parsed.get("macros") if isinstance(parsed, dict) else None
    if not isinstance(macros, list) or not macros:
        raise BridgeError(
            "bad_cli_args",
            'File nhập macro phải dạng {"macros":[{"name","description","steps"}, ...]} (từ macro-export).',
        )
    for idx, item in enumerate(macros):
        if not isinstance(item, dict):
            raise BridgeError("bad_cli_args", f"Macro thứ {idx + 1} trong file nhập không phải object.")
        validate_macro_name(item.get("name"))
        validate_macro_steps(item.get("steps"))
        if "description" in item and item["description"] is not None and not isinstance(item["description"], str):
            raise BridgeError("bad_cli_args", f"Macro thứ {idx + 1}: description phải là chuỗi.")
    return macros


def build_macro_import_params(
    macros: list[dict[str, Any]],
    mode: Optional[str] = None,
    preview: bool = False,
    confirm_token: Optional[str] = None,
) -> dict[str, Any]:
    """macro.import: mode skip (mặc định)|overwrite|rename; preview=true chỉ xem trước, không ghi."""
    normalized_mode = (mode or "skip").strip().lower()
    if normalized_mode not in MACRO_IMPORT_MODES:
        raise BridgeError("bad_cli_args", "--mode phải là skip, overwrite hoặc rename (mặc định skip).")
    if not isinstance(macros, list) or not macros:
        raise BridgeError("bad_cli_args", "Danh sách macro nhập rỗng.")
    prms: dict[str, Any] = {"macros": macros, "mode": normalized_mode}
    if preview:
        prms["preview"] = True
    return _with_confirm(prms, confirm_token)


def _read_local_text_exact(file_opt: str, label: str) -> str:
    fp = Path(file_opt)
    if not fp.is_file():
        raise BridgeError("bad_cli_args", f"Không tìm thấy file {label}: {fp}")
    try:
        return fp.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BridgeError("bad_cli_args", f"Không đọc được file {label} (UTF-8): {fp}: {exc}") from exc


def build_file_patch_params(
    path: str,
    search: Optional[str] = None,
    replace: Optional[str] = None,
    search_file: Optional[str] = None,
    replace_file: Optional[str] = None,
    confirm_token: Optional[str] = None,
) -> dict[str, Any]:
    """
    file.patch: thay đúng đoạn 'search' bằng 'replace' trong file phía Agent.
    Mỗi phía lấy từ chuỗi trực tiếp (--search/--replace) HOẶC file cục bộ
    (--search-file/--replace-file, đọc nguyên văn UTF-8, không cắt khoảng trắng).
    search không được rỗng; replace được rỗng (xóa đoạn).
    """
    if (search is None) == (search_file is None):
        raise BridgeError("bad_cli_args", "file-patch cần đúng một trong --search hoặc --search-file.")
    if (replace is None) == (replace_file is None):
        raise BridgeError("bad_cli_args", "file-patch cần đúng một trong --replace hoặc --replace-file.")
    search_text = search if search is not None else _read_local_text_exact(str(search_file), "--search-file")
    replace_text = replace if replace is not None else _read_local_text_exact(str(replace_file), "--replace-file")
    if not search_text:
        raise BridgeError("bad_cli_args", "Đoạn --search không được rỗng.")
    if not isinstance(path, str) or not path.strip():
        raise BridgeError("bad_cli_args", "Thiếu đường dẫn file cho file-patch.")
    prms: dict[str, Any] = {"path": path, "old_text": search_text, "new_text": replace_text}
    return _with_confirm(prms, confirm_token)


def build_file_search_params(
    root: Optional[str] = None,
    pattern: Optional[str] = None,
    content_query: Optional[str] = None,
    modified_after: Optional[str] = None,
    modified_before: Optional[str] = None,
    within_days: Optional[int] = None,
    max_results: Optional[int] = None,
    max_content_bytes: Optional[int] = None,
    recursive: Optional[bool] = None,
) -> dict[str, Any]:
    """file.search: root bắt buộc; pattern glob tên file; lọc ngày sửa; tìm chuỗi trong text/CSV."""
    if not isinstance(root, str) or not root.strip():
        raise BridgeError("bad_cli_args", "file-search bắt buộc truyền thư mục gốc (root).")
    prms: dict[str, Any] = {"root": root}
    if pattern:
        if "/" in pattern or "\\" in pattern:
            raise BridgeError("bad_cli_args", "--pattern là glob trên tên file (vd *.csv), không chứa dấu / hoặc \\.")
        prms["pattern"] = pattern
    if content_query:
        if len(content_query) > 500:
            raise BridgeError("bad_cli_args", "--content-query tối đa 500 ký tự.")
        prms["content_query"] = content_query
    if modified_after:
        prms["modified_after"] = modified_after
    if modified_before:
        prms["modified_before"] = modified_before
    if within_days is not None:
        if not (1 <= within_days <= 3650):
            raise BridgeError("bad_cli_args", "--within-days phải trong khoảng 1..3650.")
        prms["within_days"] = within_days
    if max_results is not None:
        if max_results <= 0:
            raise BridgeError("bad_cli_args", "--max-results phải là số nguyên dương (mặc định 100, trần 500).")
        prms["max_results"] = min(max_results, 500)
    if max_content_bytes is not None:
        if max_content_bytes <= 0:
            raise BridgeError("bad_cli_args", "--max-content-bytes phải là số nguyên dương (mặc định 1048576, trần 5242880).")
        prms["max_content_bytes"] = min(max_content_bytes, 5 * 1024 * 1024)
    if recursive is not None:
        prms["recursive"] = bool(recursive)
    return prms


def build_job_start_params(
    argv: list[str],
    cwd: Optional[str] = None,
    timeout_ms: Optional[int] = None,
    confirm_token: Optional[str] = None,
) -> dict[str, Any]:
    """Params job.start: như shell.exec nhưng job chạy nền (timeout_ms = thời gian chạy tối đa, trần 30 phút)."""
    if not argv or not all(isinstance(a, str) and a for a in argv[:1]):
        raise BridgeError("bad_cli_args", "job-start bắt buộc có lệnh sau '--', vd: job-start -- git pull")
    params: dict[str, Any] = {"argv": list(argv)}
    if cwd:
        params["cwd"] = cwd
    if timeout_ms is not None:
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not (1 <= timeout_ms <= 1_800_000):
            raise BridgeError("bad_cli_args", "--timeout-ms của job-start phải trong khoảng 1..1800000 (30 phút).")
        params["timeout_ms"] = timeout_ms
    return _with_confirm(params, confirm_token)


def build_job_status_params(job_id: str, offset: Optional[int] = None) -> dict[str, Any]:
    if not job_id or not isinstance(job_id, str):
        raise BridgeError("bad_cli_args", "job-status/job-cancel bắt buộc truyền job_id.")
    params: dict[str, Any] = {"job_id": job_id}
    if offset is not None:
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise BridgeError("bad_cli_args", "--offset phải là số nguyên >= 0 (lấy từ next_offset lần đọc trước).")
        params["offset"] = offset
    return params


def build_doc_read_params(
    path: str,
    max_pages: Optional[int] = None,
    max_chars: Optional[int] = None,
) -> dict[str, Any]:
    """Params doc.read: trích văn bản PDF/DOCX phía Agent (mặc định 20 trang, trần 100 trang/200k ký tự)."""
    if not path or not isinstance(path, str):
        raise BridgeError("bad_cli_args", "doc-read bắt buộc truyền đường dẫn file .pdf/.docx.")
    params: dict[str, Any] = {"path": path}
    if max_pages is not None:
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages <= 0:
            raise BridgeError("bad_cli_args", "--max-pages phải là số nguyên dương (mặc định 20, trần 100).")
        params["max_pages"] = min(max_pages, 100)
    if max_chars is not None:
        if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars <= 0:
            raise BridgeError("bad_cli_args", "--max-chars phải là số nguyên dương (trần 200000).")
        params["max_chars"] = min(max_chars, 200_000)
    return params


def _normalize_element_ref(raw: Optional[str]) -> Optional[str]:
    """Chấp nhận cả 'e12' lẫn '#e12' (compact DSL in kèm '#'), gửi Agent mã trần."""
    if raw is None:
        return None
    s = raw.strip()
    if s.startswith("#"):
        s = s[1:].strip()
    return s or None


def build_act_params(
    element_id: Optional[str] = None,
    op: Optional[str] = None,
    value: Optional[str] = None,
    mark: Optional[int] = None,
    capture_id: Optional[str] = None,
    confirm_token: Optional[str] = None,
) -> dict[str, Any]:
    """
    ui.act: thao tác 1 phần tử theo element_id (tree/find/ocr) hoặc mark (capture --elements).
    --op click|invoke|set-value (mặc định click; có --value mà không --op thì hiểu là set-value).
    """
    norm_id = _normalize_element_ref(element_id)
    if norm_id is None and mark is None:
        raise BridgeError(
            "bad_cli_args",
            "Lệnh act cần <element_id> (vd: act e12) hoặc --mark N kèm --capture-id từ capture --elements.",
        )
    if mark is not None and mark < 1:
        raise BridgeError("bad_cli_args", "--mark phải là số nguyên dương (>= 1).")

    cli_op = op.strip().lower() if op else None
    if cli_op is not None and cli_op not in ("click", "invoke", "set-value", "set_value"):
        raise BridgeError("bad_cli_args", "--op phải là click, invoke hoặc set-value.")
    if cli_op is None:
        cli_op = "set-value" if value is not None else "click"
    if cli_op in ("set-value", "set_value") and value is None:
        raise BridgeError("bad_cli_args", "--op set-value bắt buộc kèm --value <giá trị>.")
    if cli_op in ("click", "invoke") and value is not None:
        raise BridgeError("bad_cli_args", "--value chỉ dùng với --op set-value.")

    prms: dict[str, Any] = {"op": "set_value" if cli_op in ("set-value", "set_value") else cli_op}
    if norm_id is not None:
        prms["element_id"] = norm_id
    if mark is not None:
        prms["mark"] = mark
    if capture_id:
        prms["capture_id"] = capture_id
    if value is not None:
        prms["value"] = value
    return _with_confirm(prms, confirm_token)


def build_snapshot_tree_params(hwnd: Optional[str] = None) -> dict[str, Any]:
    """Phần tree của snapshot: luôn rút gọn semantic + compact DSL để tiết kiệm token."""
    return build_tree_params(hwnd=hwnd, detail="semantic", compact=True)


def merge_snapshot_results(
    status_resp: dict[str, Any],
    windows_resp: dict[str, Any],
    tree_resp: dict[str, Any],
) -> tuple[dict[str, Any], bool]:
    """
    Gộp 3 phong bì kết quả (system.status + window.list + ui.tree rút gọn) thành 1 JSON duy nhất:
    {"status": <result>, "windows": <result>, "tree": <result>}.
    Mục nào lỗi thì mục đó là {"error": {...}, "outcome": ...} và cờ ok tổng = False.
    """
    merged: dict[str, Any] = {}
    all_ok = True
    for key, resp in (("status", status_resp), ("windows", windows_resp), ("tree", tree_resp)):
        if resp.get("status") == "ok":
            merged[key] = resp.get("result")
        else:
            all_ok = False
            err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
            merged[key] = {
                "error": {
                    "code": str(err.get("code") or "agent_error"),
                    "message": str(err.get("message") or "Agent trả về lỗi."),
                },
                "outcome": resp.get("outcome"),
            }
    return merged, all_ok


def cmd_pubkey(args: argparse.Namespace) -> int:
    _, pub, kp = load_or_create_keys()
    pub_b64 = base64.b64encode(pub).decode("ascii")
    if getattr(args, "raw", False):
        sys.stdout.write(pub_b64 + "\n")
        sys.stdout.flush()
    else:
        _emit_json({"public_key": pub_b64, "key_file": str(kp)}, pretty=_pretty(args))
    return 0


def cmd_connect(args: argparse.Namespace) -> int:
    # --name (hoặc --target ở cấp toàn cục/trong lệnh) đặt tên phiên: nha, cty...
    # Không đặt tên -> phiên 'default' tại bridge/session.json như cũ.
    name_opt = getattr(args, "name", None)
    target_opt = getattr(args, "target", None)
    if name_opt and target_opt and validate_target_name(name_opt) != validate_target_name(target_opt):
        raise BridgeError("bad_cli_args", "--name và --target khác nhau; chỉ truyền một tên phiên.")
    target_name = validate_target_name(name_opt or target_opt) if (name_opt or target_opt) else DEFAULT_TARGET

    info = decode_session_code(args.code)
    now_s = int(time.time())
    if not args.allow_expired and now_s >= info["expires_at"]:
        raise BridgeError(
            "code_expired",
            f"Mã phiên đã hết hạn lúc unix={info['expires_at']} (hiện tại={now_s}).",
            hint=_RENEW_HINTS["code_expired"],
        )

    _, claude_pub, _ = load_or_create_keys()
    session_id = str(uuid.uuid4())
    session_data: dict[str, Any] = {
        "host": info["host"],
        "port": info["port"],
        "agent_public_key": info["agent_public_key"],
        "session_secret": info["session_secret"],
        "machine": info["machine"],
        "expires_at": info["expires_at"],
        "session_id": session_id,
        "seq": 0,
        "opened": False,
        "connected_at": now_s,
        "updated_at": now_s,
        "scope": info.get("scope") or [],
        "read_only": bool(info.get("read_only")),
    }
    if args.allow_expired:
        session_data["allow_expired"] = True
    sp = store_session(session_data, target=target_name)

    # Tóm tắt JSON (TUYỆT ĐỐI không in session_secret).
    _emit_json(
        {
            "status": "connected_pending_open",
            "target": target_name,
            "host": info["host"],
            "port": info["port"],
            "machine": info["machine"],
            "session_id": session_id,
            "expires_at": info["expires_at"],
            "expires_in_seconds": max(0, info["expires_at"] - now_s),
            "agent_public_key": info["agent_public_key"],
            "claude_public_key": base64.b64encode(claude_pub).decode("ascii"),
            "session_file": str(sp),
            "scope": info.get("scope") or [],
            "read_only": bool(info.get("read_only")),
        },
        pretty=_pretty(args),
    )
    return 0


def cmd_targets(args: argparse.Namespace) -> int:
    """targets: liệt kê phiên đã lưu (tên, máy, thời gian); --target <tên> lọc đúng một phiên."""
    data = list_targets()
    filter_opt = getattr(args, "target", None)
    if filter_opt:
        wanted = validate_target_name(filter_opt)
        data = {
            "default_target": data["default_target"],
            "count": sum(1 for e in data["targets"] if e["name"] == wanted),
            "targets": [e for e in data["targets"] if e["name"] == wanted],
        }
    _emit_json(data, pretty=_pretty(args))
    return 0


def _emit_agent_error(resp: dict[str, Any], pretty: bool = False) -> str:
    """In JSON lỗi của Agent ra stderr (kèm gợi ý xin mã mới nếu thuộc nhóm hết phiên), trả mã lỗi."""
    err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
    code = str(err.get("code") or "agent_error")
    msg = str(err.get("message") or "Agent trả về lỗi.")
    err_payload: dict[str, Any] = {"status": "error", "error": {"code": code, "message": msg}}
    if resp.get("target"):
        err_payload["target"] = resp["target"]
    if resp.get("machine"):
        err_payload["machine"] = resp["machine"]
    if code in _RENEW_HINTS:
        err_payload["hint"] = _RENEW_HINTS[code]
    _emit_json(err_payload, sys.stderr, pretty=pretty)
    return code


ACTION_METHODS = {
    "window.focus", "ui.invoke", "ui.set_value", "ui.click_element", "ui.act",
    "input.click", "input.type", "input.paste", "input.hotkey", "input.scroll",
    "input.sequence", "macro.run", "app.launch",
}


def _with_snapshot_mode(args: argparse.Namespace, method: str, params: dict[str, Any]) -> dict[str, Any]:
    mode = getattr(args, "snapshot_mode", None)
    if mode and method in ACTION_METHODS and "snapshot" not in params:
        params = dict(params)
        params["snapshot"] = mode
    return params


def _run_remote(args: argparse.Namespace, method: str, params: dict[str, Any], out_file: Optional[str] = None) -> int:
    params = _with_snapshot_mode(args, method, params)
    resp = send_agent_command(
        method=method,
        params=params,
        explicit_proxy=getattr(args, "proxy", None),
        direct=getattr(args, "direct", False),
        target=getattr(args, "target", None),
    )

    display_resp = dict(resp)
    if out_file and isinstance(display_resp.get("result"), dict) and "image_base64" in display_resp["result"]:
        res_copy = dict(display_resp["result"])
        img_b64 = res_copy.pop("image_base64")
        if isinstance(img_b64, str) and img_b64:
            img_bytes = base64.b64decode(img_b64.encode("ascii"))
            out_path = Path(out_file)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(img_bytes)
            res_copy["saved_to"] = str(out_path)
            res_copy["bytes"] = len(img_bytes)
        display_resp["result"] = res_copy

    _emit_json(display_resp, sys.stdout, pretty=_pretty(args))

    if resp.get("status") != "ok":
        _emit_agent_error(resp, pretty=_pretty(args))
        return 1
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    """
    snapshot: gộp system.status + window.list + ui.tree rút gọn (semantic/compact) thành 1 JSON duy nhất
    {"status": ..., "windows": ..., "tree": ...} trong một lần gọi Bridge (3 lệnh giao thức nối tiếp).
    Mục nào lỗi (vd máy khóa: status vẫn ok, windows/tree lỗi locked) vẫn in đủ 3 mục và thoát mã 1.
    """
    proxy = getattr(args, "proxy", None)
    direct = getattr(args, "direct", False)
    target = getattr(args, "target", None)
    status_resp = send_agent_command("system.status", {}, explicit_proxy=proxy, direct=direct, target=target)
    windows_resp = send_agent_command("window.list", {}, explicit_proxy=proxy, direct=direct, target=target)
    tree_resp = send_agent_command(
        "ui.tree",
        build_snapshot_tree_params(getattr(args, "hwnd", None)),
        explicit_proxy=proxy,
        direct=direct,
        target=target,
    )
    merged, all_ok = merge_snapshot_results(status_resp, windows_resp, tree_resp)
    if status_resp.get("target"):
        merged["target"] = status_resp["target"]
    if status_resp.get("machine"):
        merged["machine"] = status_resp["machine"]
    _emit_json(merged, sys.stdout, pretty=_pretty(args))
    if not all_ok:
        for resp in (status_resp, windows_resp, tree_resp):
            if resp.get("status") != "ok":
                _emit_agent_error(resp, pretty=_pretty(args))
                break
        return 1
    return 0


# =============================================================================
# 7. Selftest (Vector RFC 8032 + Canonical JSON + Vector chéo C# + Proxy + 0600)
# =============================================================================

# Vector cố định dùng chung byte-for-byte với tests/Program.cs phía C#
CROSS_AGENT_SEED_B64 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
CROSS_AGENT_PUB_B64 = "ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ="
CROSS_CLAUDE_SEED_B64 = "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A="
CROSS_CLAUDE_PUB_B64 = "5/FioQvsVZr+oZXk3OhLaVaNXSywlj60RsBoXisX8vA="
CROSS_SECRET_B64 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A="
CROSS_SESSION_ID = "550e8400-e29b-41d4-a716-446655440000"
CROSS_SESSION_CODE = (
    "muse-pc://eyJhZ2VudF9wdWJsaWNfa2V5IjoiZWJWV0xvL21WUGxBZUxFUzZLbUxwNUFmaFRybWxiN1g0T09SQzYwRWxtUT0iLCJleHBpcmVzX2F0IjoxODkzNDU2MDAwLCJob3N0IjoiMTAwLjY0LjAuMjAiLCJtYWNoaW5lIjoiVEVTVC1QQyIsInBvcnQiOjQ3NjMxLCJzZXNzaW9uX3NlY3JldCI6IlFVSkRSRVZHUjBoSlNrdE1UVTVQVUZGU1UxUlZWbGRZV1ZwYlhGMWVYMkE9IiwidiI6MX0"
)
CROSS_PROOF_B64 = "t/pTg3xyqKT+WUVVfppTV98c2vPwq9UNMaPvCfjiQ84="
CROSS_ENV_CANONICAL = (
    '{"claude_public_key":"5/FioQvsVZr+oZXk3OhLaVaNXSywlj60RsBoXisX8vA=","deadline_ms":1893456000123,'
    '"id":"11111111-2222-3333-4444-555555555555","method":"input.type",'
    '"params":{"meta":{"a":[true,false,null,0,-42,1.0,-0.0,0.0001,1e-05,1000000000000000.0,1e+16],'
    '"\ue000":"pua","\U0001f600":"emoji"},'
    '"text":"Xin chào Muse PC Link — Đặng Văn Vinh \U0001f600\U0001f680\\n\\t\\"\\\\/\\u0000\\u001f\x7f\u2028"},'
    '"seq":1,"session_id":"550e8400-e29b-41d4-a716-446655440000",'
    '"session_proof":"t/pTg3xyqKT+WUVVfppTV98c2vPwq9UNMaPvCfjiQ84="}'
)
CROSS_ENV_SHA256 = "0c82beddaa02d7f3f8560aa7329dfca9750d40f4da80a743fd708aee28aab280"
CROSS_ENV_SIG_B64 = "MOcndcl6GhlbrZDEAf4Mhur26tAbUFGU+gTHy410HkgKa3fDew0qGapmff3XOjJ7FOc+f9PrUUXAAw9reT9dBw=="
CROSS_RESP_CANONICAL = (
    '{"error":null,"id":"11111111-2222-3333-4444-555555555555","outcome":"need_confirm",'
    '"result":{"confirm_token":"ct_cross_lang_vector_01",'
    '"description":"Muse muốn gõ văn bản có xuống dòng vào cửa sổ dòng lệnh pwsh","expires_at":1893456600},'
    '"status":"ok"}'
)
CROSS_RESP_SHA256 = "b606c6a5ba03994a112a7fb0066eaa12b34a69bc5c3e542efe4dc75b7df854f7"
CROSS_RESP_SIG_B64 = "XR/Gra82hG+pBt+4cCxfTxxd3buXfNmM8+WXIp7raOCCfASDdfDQSoHJJ5HJ0vGnE7KgwhDyuitCGRRugDs1DA=="


def run_selftest() -> int:
    passed = 0
    failed = 0

    def check(name: str, fn: Callable[[], None]) -> None:
        nonlocal passed, failed
        try:
            fn()
            passed += 1
            print(f"[PASS] {name}")
        except Exception as exc:
            failed += 1
            print(f"[FAIL] {name}: {type(exc).__name__}: {exc}")

    def t_rfc8032() -> None:
        vectors = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
            (
                "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
                "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
            ),
        ]
        for idx, (seed_h, pub_h, msg_h, sig_h) in enumerate(vectors, 1):
            seed = bytes.fromhex(seed_h)
            pub = ed25519_pubkey_from_seed(seed)
            assert pub.hex() == pub_h, f"Vector {idx} pubkey sai"
            msg = bytes.fromhex(msg_h)
            sig = ed25519_sign(seed, msg)
            assert sig.hex() == sig_h, f"Vector {idx} chữ ký sai"
            assert ed25519_verify(pub, msg, sig), f"Vector {idx} verify thất bại"

    def t_ed25519_negative() -> None:
        seed1, pub1 = ed25519_generate_keypair()
        _, pub2 = ed25519_generate_keypair()
        msg = b"Muse PC Link negative test"
        sig = ed25519_sign(seed1, msg)
        assert ed25519_verify(pub1, msg, sig)
        assert not ed25519_verify(pub2, msg, sig), "Sai khóa phải thất bại"
        assert not ed25519_verify(pub1, msg + b"!", sig), "Sửa thông điệp phải thất bại"

        bad_sig = bytearray(sig)
        bad_sig[0] ^= 1
        assert not ed25519_verify(pub1, msg, bytes(bad_sig)), "Sửa R phải thất bại"

        # Chống malleability: S + L >= L phải bị từ chối
        s_val = int.from_bytes(sig[32:], "little")
        malleable_sig = sig[:32] + (s_val + _L).to_bytes(32, "little")
        assert not ed25519_verify(pub1, msg, malleable_sig), "S >= L phải bị từ chối"

        # Khóa công khai bậc nhỏ (điểm trung hòa y=1 -> 0x01 || 31 byte 0) phải bị từ chối
        neutral_pk = b"\x01" + b"\x00" * 31
        assert not ed25519_verify(neutral_pk, msg, sig), "Khóa bậc nhỏ phải bị từ chối"

        # y >= P (không chuẩn hóa) phải bị từ chối
        non_canon_pk = _P.to_bytes(32, "little")
        assert not ed25519_verify(non_canon_pk, msg, sig), "y >= P phải bị từ chối"

    def t_canonical_json_edges() -> None:
        obj = {"\U0001f600": 4, "\ue000": 3, "é": 2, "a": 1}
        assert canonical_json(obj) == '{"a":1,"é":2,"\ue000":3,"😀":4}'

        floats = {"floats": [0.0, -0.0, 1.0, -1.5, 0.0001, 1e-5, 9.999e-5, 1e15, 1e16, -1e-5, 3.141592653589793]}
        assert (
            canonical_json(floats)
            == '{"floats":[0.0,-0.0,1.0,-1.5,0.0001,1e-05,9.999e-05,1000000000000000.0,1e+16,-1e-05,3.141592653589793]}'
        )

        # Cấm NaN và cấm khóa trùng
        got_nan_err = False
        try:
            canonical_json({"x": float("nan")})
        except ValueError:
            got_nan_err = True
        assert got_nan_err, "Phải từ chối NaN"

        got_dup_err = False
        try:
            parse_strict_json('{"a":1,"a":2}')
        except ValueError:
            got_dup_err = True
        assert got_dup_err, "Phải từ chối khóa JSON trùng"

    def t_cross_language_vectors() -> None:
        agent_seed = base64.b64decode(CROSS_AGENT_SEED_B64)
        agent_pub = ed25519_pubkey_from_seed(agent_seed)
        assert base64.b64encode(agent_pub).decode() == CROSS_AGENT_PUB_B64

        claude_seed = base64.b64decode(CROSS_CLAUDE_SEED_B64)
        claude_pub = ed25519_pubkey_from_seed(claude_seed)
        assert base64.b64encode(claude_pub).decode() == CROSS_CLAUDE_PUB_B64

        secret = base64.b64decode(CROSS_SECRET_B64)
        proof_b64 = compute_session_proof_b64(secret, claude_pub, CROSS_SESSION_ID)
        assert proof_b64 == CROSS_PROOF_B64

        # SessionCode encode/decode khớp C#
        code = encode_session_code(
            {
                "v": 1,
                "host": "100.64.0.20",
                "port": 47631,
                "agent_public_key": CROSS_AGENT_PUB_B64,
                "session_secret": CROSS_SECRET_B64,
                "machine": "TEST-PC",
                "expires_at": 1893456000,
            }
        )
        assert code == CROSS_SESSION_CODE
        decoded = decode_session_code(code)
        assert decoded["host"] == "100.64.0.20" and decoded["port"] == 47631 and decoded["machine"] == "TEST-PC"

        # Phong bì lệnh canonical JSON + SHA256 + chữ ký Ed25519 khớp C#
        env_obj = {
            "session_proof": CROSS_PROOF_B64,
            "claude_public_key": CROSS_CLAUDE_PUB_B64,
            "deadline_ms": 1893456000123,
            "seq": 1,
            "session_id": CROSS_SESSION_ID,
            "method": "input.type",
            "id": "11111111-2222-3333-4444-555555555555",
            "params": {
                "text": "Xin chào Muse PC Link — Đặng Văn Vinh \U0001f600\U0001f680\n\t\"\\/\x00\x1f\x7f\u2028",
                "meta": {
                    "\U0001f600": "emoji",
                    "\ue000": "pua",
                    "a": [True, False, None, 0, -42, 1.0, -0.0, 0.0001, 1e-05, 1e15, 1e16],
                },
            },
        }
        c_env = canonical_json(env_obj)
        assert c_env == CROSS_ENV_CANONICAL
        assert hashlib.sha256(c_env.encode("utf-8")).hexdigest() == CROSS_ENV_SHA256
        sig_env = base64.b64encode(ed25519_sign(claude_seed, c_env.encode("utf-8"))).decode()
        assert sig_env == CROSS_ENV_SIG_B64
        assert ed25519_verify(claude_pub, c_env.encode("utf-8"), base64.b64decode(CROSS_ENV_SIG_B64))

        # Kết quả Agent canonical JSON + SHA256 + chữ ký Ed25519 khớp C#
        resp_obj = {
            "status": "ok",
            "id": "11111111-2222-3333-4444-555555555555",
            "outcome": "need_confirm",
            "error": None,
            "result": {
                "expires_at": 1893456600,
                "description": "Muse muốn gõ văn bản có xuống dòng vào cửa sổ dòng lệnh pwsh",
                "confirm_token": "ct_cross_lang_vector_01",
            },
        }
        c_resp = canonical_json(resp_obj)
        assert c_resp == CROSS_RESP_CANONICAL
        assert hashlib.sha256(c_resp.encode("utf-8")).hexdigest() == CROSS_RESP_SHA256
        sig_resp = base64.b64encode(ed25519_sign(agent_seed, c_resp.encode("utf-8"))).decode()
        assert sig_resp == CROSS_RESP_SIG_B64
        assert ed25519_verify(agent_pub, c_resp.encode("utf-8"), base64.b64decode(CROSS_RESP_SIG_B64))

    def t_storage_permissions_and_cli_parsing() -> None:
        with tempfile.TemporaryDirectory(prefix="muse-bridge-selftest-") as td:
            home = Path(td)
            seed, pub, kp = load_or_create_keys(home)
            assert len(seed) == 32 and len(pub) == 32
            assert os.name == "nt" or stat.S_IMODE(kp.stat().st_mode) == 0o600, "Khóa Muse phải có quyền 0600"

            sp = session_file_path(home)
            write_json_600(
                sp,
                {
                    "host": "100.64.0.10",
                    "port": 47631,
                    "agent_public_key": CROSS_AGENT_PUB_B64,
                    "session_secret": CROSS_SECRET_B64,
                    "session_id": CROSS_SESSION_ID,
                    "seq": 0,
                    "opened": False,
                },
            )
            assert os.name == "nt" or stat.S_IMODE(sp.stat().st_mode) == 0o600, "session.json phải có quyền 0600"

        # Kiểm parser CLI với các ca dễ vấp: scroll âm, click tọa độ âm, hotkey, shell -- argv
        parser = build_parser()
        ns_scroll = parser.parse_args(["scroll", "-120"])
        assert ns_scroll.delta == -120
        ns_click = parser.parse_args(["click", "--x", "-15", "--y", "240", "--button", "right", "--double"])
        assert ns_click.x == "-15" and ns_click.double is True
        ns_shell = parser.parse_args(["shell", "--cwd", "C:\\Work", "--timeout-ms", "5000", "--", "git", "status", "-s"])
        assert ns_shell.argv == ["--", "git", "status", "-s"]

        # Kiểm các lệnh mới v1.1.0: find, click-element, capture --max-width --elements, sequence (chuỗi & file)
        ns_find = parser.parse_args(["find", "Lưu", "--hwnd", "0x200b0", "--max-results", "15"])
        assert ns_find.query == "Lưu" and _parse_int_auto(ns_find.hwnd) == 0x200B0 and ns_find.max_results == 15

        ns_ce = parser.parse_args(["click-element", "e7", "--button", "right", "--double", "--confirm-token", "ct_1"])
        assert ns_ce.element_id == "e7" and ns_ce.button == "right" and ns_ce.double is True and ns_ce.confirm_token == "ct_1"

        ns_cap = parser.parse_args(["capture", "131248", "--max-width", "960", "--elements", "--out", "/tmp/c.jpg"])
        assert ns_cap.hwnd == "131248" and ns_cap.max_width == 960 and ns_cap.elements is True

        seq_inline = parse_sequence_params('[{"action":"wait","ms":250},{"action":"hotkey","keys":["ctrl","s"]}]', None)
        assert len(seq_inline["steps"]) == 2 and seq_inline["steps"][0]["ms"] == 250

        with tempfile.TemporaryDirectory(prefix="muse-seq-selftest-") as td_seq:
            seq_file = Path(td_seq) / "steps.json"
            seq_file.write_text('{"steps":[{"action":"focus","hwnd":123},{"action":"type","text":"Xin chào"}]}', encoding="utf-8")
            seq_from_path = parse_sequence_params(str(seq_file), None)
            assert len(seq_from_path["steps"]) == 2 and seq_from_path["steps"][1]["text"] == "Xin chào"
            seq_from_at = parse_sequence_params("@" + str(seq_file), None)
            assert seq_from_at == seq_from_path
            seq_from_flag = parse_sequence_params(None, str(seq_file))
            assert seq_from_flag == seq_from_path

        too_many_err = False
        try:
            parse_sequence_params(json.dumps([{"action": "wait", "ms": 10}] * 21), None)
        except BridgeError:
            too_many_err = True
        assert too_many_err, "sequence > 20 bước phải bị từ chối ở Bridge"

    def t_proxy_port_3130_and_tunnel() -> None:
        # 1) Đổi cổng HTTPS_PROXY sang 3130
        p1 = resolve_tailscale_proxy(env={"HTTPS_PROXY": "http://100.64.1.1:8080"})
        assert p1 == ("100.64.1.1", 3130, None)

        p2 = resolve_tailscale_proxy(env={"https_proxy": "http://u:p@proxy.local:3128"})
        assert p2 is not None and p2[0] == "proxy.local" and p2[1] == 3130 and p2[2] == "Basic dTpw"

        p3 = resolve_tailscale_proxy(direct=True, env={"HTTPS_PROXY": "http://100.64.1.1:8080"})
        assert p3 is None

        # 2) Kiểm end-to-end qua HTTP CONNECT proxy giả + Agent giả trên loopback
        agent_seed = base64.b64decode(CROSS_AGENT_SEED_B64)
        agent_pub = base64.b64decode(CROSS_AGENT_PUB_B64)
        secret = base64.b64decode(CROSS_SECRET_B64)
        received_envelopes: list[dict[str, Any]] = []

        agent_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            agent_srv.bind(("127.0.0.1", 0))
            agent_srv.listen(4)
            agent_port = agent_srv.getsockname()[1]

            proxy_srv.bind(("127.0.0.1", 0))
            proxy_srv.listen(4)
            proxy_port = proxy_srv.getsockname()[1]
        except PermissionError:
            agent_srv.close()
            proxy_srv.close()
            return

        def agent_worker() -> None:
            for _ in range(2):
                conn, _ = agent_srv.accept()
                with conn:
                    data = b""
                    while b"\n" not in data:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                    env = parse_strict_json(data.decode("utf-8").strip())
                    received_envelopes.append(env)
                    resp: dict[str, Any] = {
                        "id": env["id"],
                        "status": "ok",
                        "outcome": "done",
                        "result": {"seq_seen": env["seq"], "method": env["method"]},
                        "error": None,
                    }
                    sig = ed25519_sign(agent_seed, canonical_json_bytes(resp))
                    resp["signature"] = base64.b64encode(sig).decode("ascii")
                    conn.sendall(canonical_json_bytes(resp) + b"\n")

        def proxy_worker() -> None:
            for _ in range(2):
                client, _ = proxy_srv.accept()
                with client:
                    hdr = b""
                    while b"\r\n\r\n" not in hdr:
                        chunk = client.recv(4096)
                        if not chunk:
                            return
                        hdr += chunk
                    first_line = hdr.split(b"\r\n", 1)[0].decode("ascii")
                    assert first_line == f"CONNECT 100.64.0.20:{agent_port} HTTP/1.1"
                    # Chuyển tiếp tới agent_srv cục bộ
                    with socket.create_connection(("127.0.0.1", agent_port), timeout=5.0) as upstream:
                        client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        req = hdr.split(b"\r\n\r\n", 1)[1]
                        while b"\n" not in req:
                            c = client.recv(65536)
                            if not c:
                                break
                            req += c
                        upstream.sendall(req)
                        rep = b""
                        while b"\n" not in rep:
                            c = upstream.recv(65536)
                            if not c:
                                break
                            rep += c
                        client.sendall(rep)

        t_agent = threading.Thread(target=agent_worker, daemon=True)
        t_proxy = threading.Thread(target=proxy_worker, daemon=True)
        t_agent.start()
        t_proxy.start()

        old_https_proxy = os.environ.get("HTTPS_PROXY")
        old_proxy_port = os.environ.get("MUSE_PC_PROXY_PORT")
        try:
            with tempfile.TemporaryDirectory(prefix="muse-e2e-") as td:
                home = Path(td)
                _, claude_pub, _ = load_or_create_keys(home)
                write_json_600(
                    session_file_path(home),
                    {
                        "host": "100.64.0.20",
                        "port": agent_port,
                        "agent_public_key": base64.b64encode(agent_pub).decode("ascii"),
                        "session_secret": base64.b64encode(secret).decode("ascii"),
                        "machine": "TEST-PC",
                        "expires_at": int(time.time()) + 900,
                        "session_id": CROSS_SESSION_ID,
                        "seq": 0,
                        "opened": False,
                    },
                )
                # Giả lập HTTPS_PROXY ở cổng 9999 -> Bridge phải tự đổi sang MUSE_PC_PROXY_PORT (proxy_port)
                os.environ["HTTPS_PROXY"] = "http://127.0.0.1:9999"
                os.environ["MUSE_PC_PROXY_PORT"] = str(proxy_port)

                r1 = send_agent_command("system.status", {}, home=home)
                assert r1["status"] == "ok" and r1["result"]["seq_seen"] == 1
                assert r1["target"] == "default" and r1["machine"] == "TEST-PC", "kết quả phải kèm target/machine"
                assert r1["result"]["target"] == "default" and r1["result"]["machine"] == "TEST-PC"
                assert "claude_public_key" in received_envelopes[0] and "session_proof" in received_envelopes[0]
                expected_proof = compute_session_proof_b64(secret, claude_pub, CROSS_SESSION_ID)
                assert received_envelopes[0]["session_proof"] == expected_proof

                # Lệnh thứ 2: opened=True -> không gửi kèm session_proof nữa, seq tăng lên 2
                r2 = send_agent_command("window.list", {}, home=home)
                assert r2["status"] == "ok" and r2["result"]["seq_seen"] == 2
                assert "session_proof" not in received_envelopes[1] and "claude_public_key" not in received_envelopes[1]

            t_agent.join(timeout=3.0)
            t_proxy.join(timeout=3.0)
        finally:
            if old_https_proxy is None:
                os.environ.pop("HTTPS_PROXY", None)
            else:
                os.environ["HTTPS_PROXY"] = old_https_proxy
            if old_proxy_port is None:
                os.environ.pop("MUSE_PC_PROXY_PORT", None)
            else:
                os.environ["MUSE_PC_PROXY_PORT"] = old_proxy_port
            agent_srv.close()
            proxy_srv.close()

    def t_v110_cli_parsing_and_params() -> None:
        parser = build_parser()

        def expect_bridge_error(fn: Callable[[], Any], label: str) -> None:
            # Builder ném BridgeError; argparse ném SystemExit (kèm usage ra stderr -> nuốt khi selftest).
            import contextlib

            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    fn()
            except (BridgeError, SystemExit):
                return
            raise AssertionError(f"Phải ném BridgeError/SystemExit: {label}")

        # file-read --offset/--length (v1.1.1 đọc theo đoạn)
        ns_fr = parser.parse_args(["file-read", "C:\\data\\big.log", "--offset", "1048576", "--length", "65536"])
        assert ns_fr.offset == 1048576 and ns_fr.length == 65536
        ns_fr0 = parser.parse_args(["file-read", "C:\\data\\small.txt"])
        assert ns_fr0.offset is None and ns_fr0.length is None

        # paste <text> [--confirm-token]
        ns_paste = parser.parse_args(["paste", "Xin chào dài", "--confirm-token", "ct_p"])
        assert build_paste_params(ns_paste.text, ns_paste.confirm_token) == {
            "text": "Xin chào dài",
            "confirm_token": "ct_p",
        }
        assert build_paste_params("abc") == {"text": "abc"}

        # act: mặc định click, '#e12' chuẩn hóa, set-value, suy op từ --value, mark + capture-id
        ns_act = parser.parse_args(["act", "#e12"])
        assert build_act_params(ns_act.element_id, ns_act.op, ns_act.value, ns_act.mark, ns_act.capture_id) == {
            "op": "click",
            "element_id": "e12",
        }
        ns_act_sv = parser.parse_args(["act", "e3", "--op", "set-value", "--value", "Hà Nội"])
        assert build_act_params(ns_act_sv.element_id, ns_act_sv.op, ns_act_sv.value) == {
            "op": "set_value",
            "element_id": "e3",
            "value": "Hà Nội",
        }
        assert build_act_params("o5", value="x")["op"] == "set_value", "có --value không --op -> set_value"
        assert build_act_params("e1", op="invoke") == {"op": "invoke", "element_id": "e1"}
        ns_act_mark = parser.parse_args(["act", "--mark", "7", "--capture-id", "cap_1", "--confirm-token", "ct_a"])
        assert build_act_params(
            ns_act_mark.element_id, ns_act_mark.op, ns_act_mark.value,
            ns_act_mark.mark, ns_act_mark.capture_id, ns_act_mark.confirm_token,
        ) == {"op": "click", "mark": 7, "capture_id": "cap_1", "confirm_token": "ct_a"}
        expect_bridge_error(lambda: build_act_params(), "act thiếu element_id lẫn mark")
        expect_bridge_error(lambda: build_act_params("e1", op="set-value"), "set-value thiếu --value")
        expect_bridge_error(lambda: build_act_params("e1", op="click", value="x"), "--value với op click")
        expect_bridge_error(lambda: build_act_params(mark=0), "mark = 0")
        expect_bridge_error(lambda: parser.parse_args(["act", "e1", "--op", "hover"]), "--op ngoài danh sách")

        # ocr [--hwnd] [--compact]
        assert build_ocr_params() == {}
        ns_ocr = parser.parse_args(["ocr", "--hwnd", "0x200b0", "--compact"])
        assert build_ocr_params(ns_ocr.hwnd, ns_ocr.compact) == {"hwnd": 0x200B0, "format": "compact"}

        # tree: cũ tương thích {} ; --detail full --compact
        assert build_tree_params() == {}
        ns_tree = parser.parse_args(["tree", "--detail", "full", "--compact"])
        assert build_tree_params(ns_tree.hwnd, ns_tree.detail, ns_tree.compact) == {
            "detail": "full",
            "format": "compact",
        }
        ns_tree_hwnd = parser.parse_args(["tree", "131248", "--detail", "semantic"])
        assert build_tree_params(ns_tree_hwnd.hwnd, ns_tree_hwnd.detail, ns_tree_hwnd.compact) == {
            "hwnd": 131248,
            "detail": "semantic",
        }
        expect_bridge_error(lambda: parser.parse_args(["tree", "--detail", "huge"]), "--detail ngoài danh sách")

        # capture: mặc định max_width=1024, --force, giá trị chỉ định giữ nguyên
        assert build_capture_params() == {"max_width": 1024}
        ns_cap_force = parser.parse_args(["capture", "--force", "--elements"])
        assert build_capture_params(ns_cap_force.hwnd, ns_cap_force.max_width, ns_cap_force.elements, ns_cap_force.force) == {
            "max_width": 1024,
            "include_elements": True,
            "force": True,
        }
        assert build_capture_params("99", 1280) == {"hwnd": 99, "max_width": 1280}
        expect_bridge_error(lambda: build_capture_params(max_width=100), "max-width dưới 320")

        # find: mặc định truyền max_results=5, chỉ định thì giữ nguyên
        assert build_find_params("Lưu") == {"query": "Lưu", "max_results": 5}
        ns_find_def = parser.parse_args(["find", "Lưu"])
        assert ns_find_def.max_results is None
        assert build_find_params(ns_find_def.query, ns_find_def.hwnd, ns_find_def.max_results)["max_results"] == 5
        assert build_find_params("Lưu", "0x10", 15) == {"query": "Lưu", "hwnd": 16, "max_results": 15}
        expect_bridge_error(lambda: build_find_params("x", max_results=0), "max-results = 0")

        # snapshot: parser + params tree rút gọn + gộp 3 kết quả thành 1 JSON
        ns_snap = parser.parse_args(["snapshot", "--hwnd", "42"])
        assert ns_snap.hwnd == "42"
        assert build_snapshot_tree_params(ns_snap.hwnd) == {"hwnd": 42, "detail": "semantic", "format": "compact"}
        assert build_snapshot_tree_params() == {"detail": "semantic", "format": "compact"}
        merged, ok = merge_snapshot_results(
            {"status": "ok", "outcome": "done", "result": {"machine": "PC"}},
            {"status": "ok", "outcome": "done", "result": {"windows": [], "count": 0}},
            {"status": "ok", "outcome": "done", "result": {"snapshot_text": "#e1 [Button] \"Lưu\" @(1,2)"}},
        )
        assert ok and merged["status"]["machine"] == "PC" and merged["windows"]["count"] == 0
        assert merged["tree"]["snapshot_text"].startswith("#e1")
        merged_err, ok_err = merge_snapshot_results(
            {"status": "ok", "outcome": "done", "result": {"locked": True}},
            {"status": "error", "outcome": "not_executed", "error": {"code": "locked", "message": "Máy đang khóa"}},
            {"status": "error", "outcome": "not_executed", "error": {"code": "locked", "message": "Máy đang khóa"}},
        )
        assert not ok_err and merged_err["status"]["locked"] is True
        assert merged_err["windows"]["error"]["code"] == "locked" and merged_err["tree"]["outcome"] == "not_executed"

        # JSON gọn một dòng mặc định; --pretty toàn cục hoặc từng lệnh
        buf = io.StringIO()
        _emit_json({"a": 1, "b": {"c": "Xin chào"}}, buf)
        assert buf.getvalue() == '{"a":1,"b":{"c":"Xin chào"}}\n', "mặc định JSON gọn một dòng"
        buf_pretty = io.StringIO()
        _emit_json({"a": 1}, buf_pretty, pretty=True)
        assert buf_pretty.getvalue() == '{\n  "a": 1\n}\n', "--pretty thụt lề"
        assert parser.parse_args(["status"]).pretty is False
        assert parser.parse_args(["--pretty", "status"]).pretty is True, "--pretty toàn cục trước lệnh con"
        assert parser.parse_args(["status", "--pretty"]).pretty is True, "--pretty trong lệnh con"
        assert parser.parse_args(["--pretty", "tree", "--compact"]).pretty is True
        assert parser.parse_args(["capture", "--force", "--pretty"]).pretty is True
        assert parser.parse_args(["connect", "muse-pc://x", "--pretty"]).pretty is True
        assert parser.parse_args(["pubkey", "--pretty"]).pretty is True
        assert parser.parse_args(["launch", "--pretty", "notepad.exe"]).pretty is True
        assert _argv_wants_pretty(["shell", "--", "echo", "--pretty"]) is False, "--pretty sau '--' là argv của shell"
        assert _argv_wants_pretty(["--pretty", "shell", "--", "git"]) is True

        # Tương thích lệnh cũ vẫn parse nguyên vẹn
        assert parser.parse_args(["invoke", "e1"]).element_id == "e1"
        assert parser.parse_args(["set-value", "e2", "v"]).value == "v"
        assert parser.parse_args(["type", "abc"]).text == "abc"
        assert parser.parse_args(["clipboard-write", "abc"]).text == "abc"
        assert parser.parse_args(["tree", "123"]).hwnd == "123"
        assert parser.parse_args(["capture", "123"]).max_width is None

    def t_v120_targets_macro_file_patch() -> None:
        import contextlib

        parser = build_parser()

        def expect_error(fn: Callable[[], Any], label: str) -> None:
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    fn()
            except (BridgeError, SystemExit):
                return
            raise AssertionError(f"Phải ném BridgeError/SystemExit: {label}")

        # Parse: connect --name cả hai vị trí, --target toàn cục/trong lệnh, targets
        assert parser.parse_args(["connect", "--name", "nha", "muse-pc://x"]).name == "nha"
        assert parser.parse_args(["connect", "muse-pc://x", "--name", "cty"]).name == "cty"
        assert parser.parse_args(["connect", "--target", "nha", "muse-pc://x"]).name == "nha"
        assert parser.parse_args(["--target", "nha", "status"]).target == "nha"
        assert parser.parse_args(["status", "--target", "cty"]).target == "cty"
        assert parser.parse_args(["--target", "nha", "status", "--target", "cty"]).target == "cty"
        assert parser.parse_args(["status"]).target is None
        assert parser.parse_args(["targets"]).subcmd == "targets"
        assert parser.parse_args(["targets", "--target", "nha"]).target == "nha"
        assert parser.parse_args(["snapshot", "--target", "nha"]).target == "nha"
        assert parser.parse_args(["shell", "--target", "cty", "--", "git", "status"]).target == "cty"
        assert parser.parse_args(["launch", "--target", "nha", "notepad.exe"]).target == "nha"

        # Validate tên phiên: chuẩn hóa thường, chặn traversal/ký tự lạ
        assert validate_target_name("NHA") == "nha"
        assert validate_target_name(" pc-2_x ") == "pc-2_x"
        assert validate_target_name("default") == "default"
        for bad in ("../evil", "a/b", "a\\b", "-nha", ".last", "", "  ", "x" * 33, "nhà", "a b", "a.json"):
            expect_error(lambda b=bad: validate_target_name(b), f"tên phiên xấu {bad!r}")

        def fake_session(machine: str, connected_at: int) -> dict[str, Any]:
            return {
                "host": "100.64.0.20",
                "port": 47631,
                "agent_public_key": CROSS_AGENT_PUB_B64,
                "session_secret": CROSS_SECRET_B64,
                "machine": machine,
                "expires_at": connected_at + 900,
                "session_id": CROSS_SESSION_ID,
                "seq": 0,
                "opened": False,
                "connected_at": connected_at,
                "updated_at": connected_at,
            }

        # Lưu/đọc nhiều phiên: default (session.json) + nha + cty, mặc định = kết nối gần nhất
        with tempfile.TemporaryDirectory(prefix="muse-targets-") as td:
            home = Path(td)
            sp_default = store_session(fake_session("PC-DEFAULT", 1000), home=home)
            assert sp_default == home / "session.json"
            assert resolve_target_name(home) == "default"
            sp_nha = store_session(fake_session("PC-NHA", 2000), home=home, target="nha")
            assert sp_nha == home / "sessions" / "nha.json"
            assert os.name == "nt" or stat.S_IMODE(sp_nha.stat().st_mode) == 0o600, "sessions/<tên>.json phải 0600"
            store_session(fake_session("PC-CTY", 3000), home=home, target="cty")
            assert resolve_target_name(home) == "cty", "mặc định là phiên kết nối gần nhất"
            assert load_session(home)[0]["machine"] == "PC-CTY"
            assert load_session(home, "nha")[0]["machine"] == "PC-NHA"
            assert load_session(home, "default")[0]["machine"] == "PC-DEFAULT"
            assert load_session(home, "CTY")[0]["machine"] == "PC-CTY", "tên không phân biệt hoa thường"
            expect_error(lambda: load_session(home, "khong-co"), "phiên chưa kết nối")
            expect_error(lambda: load_session(home, "../evil"), "target traversal")

            listing = list_targets(home)
            assert listing["count"] == 3 and listing["default_target"] == "cty"
            by_name = {e["name"]: e for e in listing["targets"]}
            assert by_name["nha"]["machine"] == "PC-NHA" and by_name["nha"]["connected_at"] == 2000
            assert by_name["cty"]["is_default"] is True and by_name["nha"]["is_default"] is False
            assert CROSS_SECRET_B64 not in json.dumps(listing), "targets không được lộ session_secret"

            # Pointer hỏng/file phiên bị xóa -> rơi về session.json cũ, không sập
            (home / "sessions" / "cty.json").unlink()
            assert resolve_target_name(home) == "default"

        # Tương thích ngược: chỉ có session.json kiểu cũ (không target/connected_at)
        with tempfile.TemporaryDirectory(prefix="muse-legacy-") as td:
            home = Path(td)
            legacy = fake_session("PC-CU", 0)
            legacy.pop("connected_at")
            legacy.pop("updated_at")
            write_json_600(session_file_path(home), legacy)
            assert resolve_target_name(home) == "default"
            assert load_session(home)[0]["machine"] == "PC-CU"
            listing = list_targets(home)
            assert listing["count"] == 1 and listing["targets"][0]["name"] == "default"
            assert listing["targets"][0]["connected_at"] > 0, "thiếu connected_at thì lấy mtime"

        # Macro: parse lệnh + file steps (mảng và object kèm description) + builder params
        ns_ms = parser.parse_args(["macro-save", "mo-zalo", "--file", "steps.json", "--description", "Mở Zalo"])
        assert ns_ms.name == "mo-zalo" and ns_ms.file_opt == "steps.json" and ns_ms.description == "Mở Zalo"
        assert parser.parse_args(["macro-list"]).subcmd == "macro-list"
        assert parser.parse_args(["macro-run", "mo-zalo", "--target", "nha"]).target == "nha"
        assert parser.parse_args(["macro-delete", "mo-zalo"]).name == "mo-zalo"
        expect_error(lambda: parser.parse_args(["macro-save", "x"]), "macro-save thiếu --file")

        with tempfile.TemporaryDirectory(prefix="muse-macro-") as td:
            steps_file = Path(td) / "steps.json"
            steps_file.write_text(
                '{"description":"Mở Zalo rồi chờ","steps":[{"action":"launch","app":"zalo"},'
                '{"action":"wait","ms":500}]}',
                encoding="utf-8",
            )
            steps, file_desc = parse_macro_steps_file(str(steps_file))
            assert len(steps) == 2 and file_desc == "Mở Zalo rồi chờ"
            assert build_macro_save_params("mo-zalo", steps, file_desc) == {
                "name": "mo-zalo",
                "steps": steps,
                "description": "Mở Zalo rồi chờ",
            }
            list_file = Path(td) / "list.json"
            list_file.write_text('[{"action":"hotkey","keys":["ctrl","s"]}]', encoding="utf-8")
            steps2, desc2 = parse_macro_steps_file(str(list_file))
            assert len(steps2) == 1 and desc2 is None
            assert build_macro_name_params("mo-zalo", "ct_1") == {"name": "mo-zalo", "confirm_token": "ct_1"}
            empty_file = Path(td) / "empty.json"
            empty_file.write_text("[]", encoding="utf-8")
            expect_error(lambda: parse_macro_steps_file(str(empty_file)), "macro 0 bước")
            bad_file = Path(td) / "bad.json"
            bad_file.write_text('[{"ms":1}]', encoding="utf-8")
            expect_error(lambda: parse_macro_steps_file(str(bad_file)), "bước macro thiếu action")
            expect_error(lambda: parse_macro_steps_file(str(Path(td) / "khong-co.json")), "file macro không tồn tại")
            expect_error(lambda: build_macro_name_params("  "), "tên macro rỗng")
        assert _budget_ms_for("macro.run", {}) >= 60000

        # file-patch: parse + builder chuỗi/file, replace rỗng được, trùng/thiếu phía thì lỗi
        ns_fp = parser.parse_args(["file-patch", "C:\\a.txt", "--search", "cũ", "--replace", "mới"])
        assert build_file_patch_params(ns_fp.path, ns_fp.search, ns_fp.replace) == {
            "path": "C:\\a.txt",
            "old_text": "cũ",
            "new_text": "mới",
        }
        assert build_file_patch_params("C:\\a.txt", search="x", replace="")["new_text"] == ""
        with tempfile.TemporaryDirectory(prefix="muse-patch-") as td:
            s_file = Path(td) / "search.txt"
            r_file = Path(td) / "replace.txt"
            s_file.write_text("dòng 1\n  thụt lề\n", encoding="utf-8")
            r_file.write_text("dòng mới\n", encoding="utf-8")
            ns_fpf = parser.parse_args(
                ["file-patch", "C:\\a.txt", "--search-file", str(s_file), "--replace-file", str(r_file)]
            )
            prms = build_file_patch_params(
                ns_fpf.path, ns_fpf.search, ns_fpf.replace, ns_fpf.search_file, ns_fpf.replace_file
            )
            assert prms["old_text"] == "dòng 1\n  thụt lề\n", "search-file giữ nguyên văn kể cả xuống dòng cuối"
            assert prms["new_text"] == "dòng mới\n"
            # Trộn chuỗi + file hai phía khác nhau vẫn được
            assert build_file_patch_params("p", search="a", replace_file=str(r_file))["new_text"] == "dòng mới\n"
        expect_error(lambda: build_file_patch_params("p", search="a", search_file="f", replace="b"), "cả --search lẫn --search-file")
        expect_error(lambda: build_file_patch_params("p", search="a"), "thiếu --replace")
        expect_error(lambda: build_file_patch_params("p", replace="b"), "thiếu --search")
        expect_error(lambda: build_file_patch_params("p", search="", replace="b"), "search rỗng")
        expect_error(lambda: build_file_patch_params("p", search="a", replace_file="/khong/co.txt"), "replace-file không tồn tại")

    print("=== Muse PC Link — Bridge Selftest (Python 3 stdlib) ===")
    check("Ed25519 RFC 8032 §7.1 test vectors", t_rfc8032)
    check("Ed25519 từ chối sai khóa, chữ ký sửa, S >= L, y >= P & khóa bậc nhỏ", t_ed25519_negative)
    check("Canonical JSON: Unicode code point sort, repr(float), cấm NaN & khóa trùng", t_canonical_json_edges)
    check("Vector chéo C# <-> Python: Canonical JSON + Ed25519 + HMAC + SessionCode", t_cross_language_vectors)
    check("Lưu khóa/phiên quyền 0600 & phân tích tham số CLI", t_storage_permissions_and_cli_parsing)
    check("Proxy Tailscale (HTTPS_PROXY đổi cổng 3130 HTTP CONNECT) & luồng mở phiên", t_proxy_port_3130_and_tunnel)
    check("CLI v1.1.0: paste/act/ocr/tree --detail --compact/capture --force 1024/find mặc định 5/snapshot/--pretty", t_v110_cli_parsing_and_params)
    def t_v121_snapshot_mode() -> None:
        parser = build_parser()
        assert parser.parse_args(["act", "e12", "--snapshot", "diff"]).snapshot_mode == "diff"
        assert parser.parse_args(["paste", "hello", "--snapshot", "none"]).snapshot_mode == "none"
        assert parser.parse_args(["sequence", "[]", "--snapshot", "full"]).snapshot_mode == "full"
        assert parser.parse_args(["macro-run", "m1", "--snapshot", "diff"]).snapshot_mode == "diff"
        assert parser.parse_args(["act", "e12"]).snapshot_mode is None
        ns = parser.parse_args(["click", "--x", "1", "--y", "2", "--snapshot", "diff"])
        assert _with_snapshot_mode(ns, "input.click", {"x": 1}) == {"x": 1, "snapshot": "diff"}
        assert _with_snapshot_mode(ns, "file.read", {"path": "a"}) == {"path": "a"}
        assert _with_snapshot_mode(ns, "input.click", {"snapshot": "full"}) == {"snapshot": "full"}

    check("CLI v1.2.0: hai máy --name/--target/targets + macro-*/file-patch parse, lưu/đọc phiên 0600", t_v120_targets_macro_file_patch)
    check("CLI v1.2.1: --snapshot full/diff/none cho lệnh hành động", t_v121_snapshot_mode)

    def t_v130_file_search_and_target() -> None:
        parser = build_parser()
        ns = parser.parse_args([
            "file-search", "C:\\Work", "--pattern", "*.csv", "--content-query", "AME 2001",
            "--within-days", "7", "--max-results", "50", "--target", "nha",
        ])
        assert ns.subcmd == "file-search" and ns.target == "nha" and ns.no_recursive is False
        assert build_file_search_params(
            root=ns.root, pattern=ns.pattern, content_query=ns.content_query,
            within_days=ns.within_days, max_results=ns.max_results,
        ) == {"root": "C:\\Work", "pattern": "*.csv", "content_query": "AME 2001",
              "within_days": 7, "max_results": 50}
        # Trần max_results/max_content_bytes, recursive, lọc ngày
        assert build_file_search_params(root="C:\\W", max_results=9999)["max_results"] == 500
        assert build_file_search_params(root="C:\\W", max_content_bytes=99_000_000)["max_content_bytes"] == 5 * 1024 * 1024
        assert build_file_search_params(root="C:\\W", recursive=False)["recursive"] is False
        assert build_file_search_params(
            root="C:\\W", modified_after="2026-12-01", modified_before="2026-12-31",
        ) == {"root": "C:\\W", "modified_after": "2026-12-01", "modified_before": "2026-12-31"}
        for bad in (
            lambda: build_file_search_params(root=""),
            lambda: build_file_search_params(root="C:\\W", pattern="sub\\*.csv"),
            lambda: build_file_search_params(root="C:\\W", within_days=0),
            lambda: build_file_search_params(root="C:\\W", max_results=0),
            lambda: build_file_search_params(root="C:\\W", content_query="x" * 501),
        ):
            try:
                bad()
            except BridgeError:
                pass
            else:
                raise AssertionError("build_file_search_params phải từ chối tham số xấu")
        # annotate_target: chèn target/machine vào phong bì + result, không ghi đè machine của Agent
        resp = annotate_target(
            {"status": "ok", "outcome": "need_confirm", "result": {"description": "[Máy: PC-NHA] Xóa?"}},
            "nha", "PC-NHA",
        )
        assert resp["target"] == "nha" and resp["machine"] == "PC-NHA"
        assert resp["result"]["target"] == "nha" and resp["result"]["machine"] == "PC-NHA"
        resp2 = annotate_target(
            {"status": "ok", "result": {"machine": "PC-THAT"}}, "cty", "PC-CU",
        )
        assert resp2["machine"] == "PC-THAT" and resp2["result"]["machine"] == "PC-THAT"
        resp3 = annotate_target({"status": "error", "result": None}, "nha", None)
        assert resp3["target"] == "nha" and "machine" not in resp3

    check("v1.3.0 file-search parse/builder + annotate target/machine", t_v130_file_search_and_target)

    def t_v130_cluster_b() -> None:
        parser = build_parser()
        ns = parser.parse_args(["job-start", "--cwd", "C:\\Work", "--timeout-ms", "600000",
                                "--target", "nha", "--", "git", "pull"])
        assert ns.subcmd == "job-start" and ns.target == "nha" and ns.argv == ["--", "git", "pull"]
        assert build_job_start_params(["git", "pull"], cwd="C:\\Work", timeout_ms=600000) == {
            "argv": ["git", "pull"], "cwd": "C:\\Work", "timeout_ms": 600000}
        assert parser.parse_args(["job-status", "job_abc", "--offset", "128"]).offset == 128
        assert build_job_status_params("job_abc", offset=128) == {"job_id": "job_abc", "offset": 128}
        assert parser.parse_args(["job-cancel", "job_abc"]).subcmd == "job-cancel"
        ns_doc = parser.parse_args(["doc-read", "C:\\Work\\bao-cao.pdf", "--max-pages", "50"])
        assert ns_doc.subcmd == "doc-read" and ns_doc.max_pages == 50
        assert build_doc_read_params("C:\\a.pdf", max_pages=999, max_chars=999999) == {
            "path": "C:\\a.pdf", "max_pages": 100, "max_chars": 200000}
        for bad in (
            lambda: build_job_start_params([]),
            lambda: build_job_start_params(["git"], timeout_ms=1_800_001),
            lambda: build_job_status_params(""),
            lambda: build_job_status_params("job_x", offset=-1),
            lambda: build_doc_read_params(""),
            lambda: build_doc_read_params("C:\\a.pdf", max_pages=0),
        ):
            try:
                bad()
            except BridgeError:
                pass
            else:
                raise AssertionError("builder cụm B phải từ chối tham số xấu")
        # Ngân sách chờ popup duyệt CONFIRM (10 phút) chỉ khi chưa kèm confirm_token
        assert _budget_ms_for("file.delete", {"path": "C:\\a"}) == 45000 + 600000
        assert _budget_ms_for("file.delete", {"path": "C:\\a", "confirm_token": "ct_x"}) == 45000
        assert _budget_ms_for("job.start", {"argv": ["git"]}) == 45000 + 600000
        assert _budget_ms_for("job.status", {"job_id": "job_x"}) == 45000
        assert _budget_ms_for("doc.read", {"path": "C:\\a.pdf"}) == 75000
        assert _budget_ms_for("system.status", {}) == 30000

    check("v1.3.0 cụm B: job-start/status/cancel + doc-read parse/builder + ngân sách popup",
          t_v130_cluster_b)

    def t_v130_cluster_c() -> None:
        parser = build_parser()
        # capture --monitor/--crop
        ns = parser.parse_args(["capture", "--monitor", "1", "--crop", "0,0,800,600"])
        assert ns.monitor_index == 1 and ns.crop == "0,0,800,600"
        assert build_capture_params(monitor_index=1, crop="0,0,800,600") == {
            "max_width": 1024, "monitor_index": 1,
            "crop_rect": {"x": 0, "y": 0, "w": 800, "h": 600}}
        assert build_capture_params(crop={"x": 10, "y": 20, "w": 300, "h": 200})["crop_rect"] == {
            "x": 10, "y": 20, "w": 300, "h": 200}
        assert build_capture_params() == {"max_width": 1024}
        # macro-export/import parse + builder
        ns_me = parser.parse_args(["macro-export", "m1", "m2", "--out", "macros.json"])
        assert ns_me.names == ["m1", "m2"] and ns_me.out == "macros.json"
        assert build_macro_export_params() == {}
        assert build_macro_export_params(["m1"]) == {"names": ["m1"]}
        ns_mi = parser.parse_args(["macro-import", "--file", "macros.json", "--mode", "rename"])
        assert ns_mi.mode == "rename" and ns_mi.preview is False and ns_mi.yes is False
        macros = [{"name": "m1", "description": "Mô tả", "steps": [{"action": "wait", "ms": 1}]}]
        assert build_macro_import_params(macros) == {"macros": macros, "mode": "skip"}
        assert build_macro_import_params(macros, mode="overwrite", preview=True) == {
            "macros": macros, "mode": "overwrite", "preview": True}
        with tempfile.TemporaryDirectory(prefix="muse-macro-import-") as td:
            f = Path(td) / "macros.json"
            f.write_text(json.dumps({"version": 1, "macros": macros}), encoding="utf-8")
            assert parse_macro_import_file(str(f)) == macros
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({"macros": [{"name": "m1", "steps": []}]}), encoding="utf-8")
            try:
                parse_macro_import_file(str(bad))
            except BridgeError:
                pass
            else:
                raise AssertionError("file nhập macro steps rỗng phải bị từ chối")
        # Mã phiên mang scope/read-only; mã cũ không có -> toàn quyền
        info = decode_session_code(CROSS_SESSION_CODE)
        assert info["scope"] == [] and info["read_only"] is False
        scoped = dict(info)
        scoped["scope"] = ["C:\\Work"]
        scoped["read_only"] = True
        decoded = decode_session_code(encode_session_code(scoped))
        assert decoded["scope"] == ["C:\\Work"] and decoded["read_only"] is True
        for bad in (
            lambda: build_capture_params(hwnd="99", monitor_index=1),
            lambda: build_capture_params(monitor_index=-1),
            lambda: build_capture_params(crop="0,0,0,600"),
            lambda: build_capture_params(crop="1,2,3"),
            lambda: build_macro_import_params(macros, mode="ghi-de"),
            lambda: build_macro_import_params([]),
            lambda: parse_macro_import_file("/khong/co/macros.json"),
        ):
            try:
                bad()
            except BridgeError:
                pass
            else:
                raise AssertionError("builder cụm C phải từ chối tham số xấu")

    check("v1.3.0 cụm C: capture --monitor/--crop + macro-export/import + mã phiên scope/read-only",
          t_v130_cluster_c)
    print(f"=== Tổng kết: {passed} PASS, {failed} FAIL ===")
    return 0 if failed == 0 else 1


# =============================================================================
# 8. Xây dựng bộ phân tích dòng lệnh (argparse)
# =============================================================================

def _add_pretty_opt(p: argparse.ArgumentParser, is_root: bool = False) -> None:
    # default=SUPPRESS ở lệnh con: --pretty toàn cục (trước lệnh con) không bị ghi đè,
    # còn --pretty ngay trong lệnh con vẫn bật được. Không truyền gì -> JSON gọn một dòng.
    p.add_argument(
        "--pretty",
        action="store_true",
        default=False if is_root else argparse.SUPPRESS,
        help="In JSON thụt lề dễ đọc (mặc định: JSON gọn một dòng để tiết kiệm token)",
    )


def _add_target_opt(p: argparse.ArgumentParser, is_root: bool = False) -> None:
    # default=SUPPRESS ở lệnh con như --pretty: --target toàn cục không bị ghi đè,
    # --target ngay trong lệnh con vẫn thắng. Không truyền -> phiên kết nối gần nhất.
    p.add_argument(
        "--target",
        default=None if is_root else argparse.SUPPRESS,
        metavar="TÊN",
        help="Tên phiên/máy đích (vd: nha, cty; mặc định phiên kết nối gần nhất, xem lệnh targets)",
    )


def _add_transport_opts(p: argparse.ArgumentParser, is_root: bool = False) -> None:
    p.add_argument(
        "--proxy",
        default=None if is_root else argparse.SUPPRESS,
        help="Ghi đè địa chỉ proxy HTTP CONNECT (mặc định lấy HTTPS_PROXY đổi sang cổng 3130)",
    )
    p.add_argument(
        "--direct",
        action="store_true",
        default=False if is_root else argparse.SUPPRESS,
        help="Kết nối TCP trực tiếp không qua HTTP CONNECT proxy",
    )
    _add_target_opt(p, is_root=is_root)
    _add_pretty_opt(p, is_root=is_root)


def _add_snapshot_opt(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--snapshot",
        dest="snapshot_mode",
        choices=["full", "diff", "none"],
        help="Snapshot kèm kết quả: full=đủ 60 dòng, diff=chỉ dòng thay đổi, none=không kèm (mặc định tự động)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muse_pc.py",
        description="Muse PC Link — Bridge CLI (Python 3 stdlib thuần) để điều khiển máy Windows qua Tailscale.",
    )
    _add_transport_opts(parser, is_root=True)
    sub = parser.add_subparsers(dest="subcmd", required=True)

    # connect [--name nha|cty] <mã> — không --name thì phiên 'default' ở bridge/session.json
    p_conn = sub.add_parser(
        "connect",
        help="Giải mã mã phiên muse-pc:// và lưu phiên (quyền 600); --name đặt tên máy (nha/cty)",
    )
    p_conn.add_argument("code", help="Mã phiên muse-pc://...")
    p_conn.add_argument(
        "--name",
        "--target",
        dest="name",
        metavar="TÊN",
        help="Tên phiên/máy (vd: nha, cty) lưu tại bridge/sessions/<tên>.json; mặc định 'default'",
    )
    p_conn.add_argument("--allow-expired", action="store_true", help="Cho phép lưu mã đã quá hạn (chỉ dùng khi kiểm thử)")
    _add_pretty_opt(p_conn)

    # targets [--target TÊN] — liệt kê phiên đã lưu
    p_tg = sub.add_parser("targets", help="Liệt kê phiên/máy đã lưu: tên, máy, thời gian, phiên mặc định")
    _add_target_opt(p_tg)
    _add_pretty_opt(p_tg)

    # pubkey
    p_pk = sub.add_parser("pubkey", help="In khóa công khai Ed25519 của Muse (tự sinh khóa quyền 600 nếu chưa có)")
    p_pk.add_argument("--raw", action="store_true", help="Chỉ in chuỗi base64 thay vì JSON")
    _add_target_opt(p_pk)
    _add_pretty_opt(p_pk)

    # status
    p_st = sub.add_parser("status", help="Lấy trạng thái máy và phiên (system.status)")
    _add_transport_opts(p_st)

    # windows
    p_win = sub.add_parser("windows", help="Liệt kê các cửa sổ đang hiển thị (window.list)")
    _add_transport_opts(p_win)

    # snapshot [--hwnd H] — gộp status + windows + tree rút gọn thành 1 JSON
    p_snap = sub.add_parser(
        "snapshot",
        help="Gộp trạng thái máy + danh sách cửa sổ + cây UI rút gọn (semantic/compact) thành 1 JSON",
    )
    p_snap.add_argument("--hwnd", help="Mã cửa sổ hwnd cho phần tree (mặc định cửa sổ đang active)")
    _add_transport_opts(p_snap)

    # tree [hwnd] [--detail semantic|full] [--compact]
    p_tree = sub.add_parser("tree", help="Đọc cây giao diện UI Automation (ui.tree; mặc định semantic/JSON)")
    p_tree.add_argument("hwnd", nargs="?", help="Mã cửa sổ hwnd (tùy chọn, thập phân hoặc 0x...)")
    p_tree.add_argument(
        "--detail",
        choices=["semantic", "full"],
        help="semantic: rút gọn tối đa 150 phần tử tương tác (mặc định); full: đầy đủ tối đa 300 node",
    )
    p_tree.add_argument("--compact", action="store_true", help="Xuất compact text DSL (#e12 [Button] \"Lưu\" @(x,y)) thay vì JSON cây")
    _add_transport_opts(p_tree)

    # find <query> [--hwnd H] [--max-results N]
    p_find = sub.add_parser("find", help="Tìm phần tử UIA theo tên/text không phân biệt hoa thường (ui.find)")
    p_find.add_argument("query", help="Từ khóa tên/text cần tìm")
    p_find.add_argument("--hwnd", help="Mã cửa sổ hwnd (mặc định cửa sổ đang active)")
    p_find.add_argument("--max-results", type=int, help="Số kết quả tối đa (mặc định 5, Agent kẹp trần 20)")
    _add_transport_opts(p_find)

    # ocr [--hwnd H] [--compact]
    p_ocr = sub.add_parser("ocr", help="Đọc chữ trên cửa sổ bằng OCR (ui.ocr) khi cây UIA không đủ")
    p_ocr.add_argument("--hwnd", help="Mã cửa sổ hwnd (mặc định cửa sổ đang active)")
    p_ocr.add_argument("--compact", action="store_true", help="Xuất compact text DSL (#o5 [OcrText] \"...\" @(x,y))")
    _add_transport_opts(p_ocr)

    # capture [hwnd] [--max-width N] [--elements] [--force] [--out file]
    p_cap = sub.add_parser("capture", help="Chụp màn hình hoặc cửa sổ JPEG (screen.capture)")
    p_cap.add_argument("hwnd", nargs="?", help="Mã cửa sổ hwnd (tùy chọn)")
    p_cap.add_argument("--max-width", type=int, help="Giới hạn cạnh dài ảnh JPEG (320..1920, mặc định 1024)")
    p_cap.add_argument("--elements", action="store_true", help="Kèm danh sách phần tử UIA có tên theo tọa độ ảnh (đánh số mark)")
    p_cap.add_argument(
        "--force",
        action="store_true",
        help="Luôn trả ảnh kể cả khi màn hình không đổi (bỏ qua tile-diff unchanged phía Agent)",
    )
    p_cap.add_argument("--monitor", type=int, dest="monitor_index",
                       help="Chụp màn hình theo index trong status.monitors (mặc định màn hình chính)")
    p_cap.add_argument("--crop", help="Cắt vùng x,y,w,h pixel vật lý trên màn hình được chọn, vd: --crop 0,0,800,600")
    p_cap.add_argument("--out", help="Lưu ảnh JPEG ra file; stdout chỉ in metadata")
    _add_transport_opts(p_cap)

    # focus <hwnd>
    p_foc = sub.add_parser("focus", help="Đưa cửa sổ lên foreground (window.focus)")
    p_foc.add_argument("hwnd", help="Mã cửa sổ hwnd")
    _add_transport_opts(p_foc)
    _add_snapshot_opt(p_foc)

    # invoke <element_id> [--confirm-token T]
    p_inv = sub.add_parser("invoke", help="Bấm/kích hoạt phần tử theo mã snapshot ui.tree/ui.find/capture (ui.invoke)")
    p_inv.add_argument("element_id", help="Mã phần tử (vd: e1)")
    p_inv.add_argument("--confirm-token", help="Token xác nhận từ người dùng nếu nút thuộc nhóm tiền/xóa")
    _add_transport_opts(p_inv)
    _add_snapshot_opt(p_inv)

    # set-value <element_id> <value> [--confirm-token T]
    p_sv = sub.add_parser("set-value", help="Điền giá trị vào phần tử UI (ui.set_value)")
    p_sv.add_argument("element_id", help="Mã phần tử (vd: e2)")
    p_sv.add_argument("value", help="Giá trị cần điền")
    p_sv.add_argument("--confirm-token", help="Token xác nhận nếu phần tử thuộc nhóm cần xác nhận")
    _add_transport_opts(p_sv)
    _add_snapshot_opt(p_sv)

    # click-element <element_id> [--button left|right|middle] [--double] [--confirm-token T]
    p_cel = sub.add_parser("click-element", help="Click chuột vào tâm phần tử theo mã snapshot (ui.click_element)")
    p_cel.add_argument("element_id", help="Mã phần tử từ find/tree/capture --elements (vd: e3)")
    p_cel.add_argument("--button", choices=["left", "right", "middle"], help="Nút chuột (mặc định: left)")
    p_cel.add_argument("--double", action="store_true", help="Click đúp")
    p_cel.add_argument("--confirm-token", help="Token xác nhận nếu tên phần tử thuộc nhóm tiền/xóa")
    _add_transport_opts(p_cel)
    _add_snapshot_opt(p_cel)

    # act [element_id] [--op click|invoke|set-value] [--value V] [--mark N] [--capture-id ID] [--confirm-token T]
    p_act = sub.add_parser(
        "act",
        help="Thao tác 1 phần tử theo element_id hoặc mark, kèm kiểm tra stale_ref phía Agent (ui.act)",
    )
    p_act.add_argument("element_id", nargs="?", help="Mã phần tử từ tree/find/ocr (vd: e12 hoặc #e12, o5); bỏ trống nếu dùng --mark")
    p_act.add_argument(
        "--op",
        choices=["click", "invoke", "set-value"],
        help="Thao tác: click (mặc định), invoke, hoặc set-value (bắt buộc kèm --value)",
    )
    p_act.add_argument("--value", help="Giá trị cần điền khi --op set-value (có --value mà không --op thì hiểu là set-value)")
    p_act.add_argument("--mark", type=int, help="Số mark từ capture --elements (dùng thay element_id)")
    p_act.add_argument("--capture-id", help="Mã capture_id của ảnh chứa mark")
    p_act.add_argument("--confirm-token", help="Token xác nhận nếu tên phần tử thuộc nhóm tiền/xóa")
    _add_transport_opts(p_act)
    _add_snapshot_opt(p_act)

    # click --x --y [--capture-id ID | --hwnd H] [--button right] [--double]
    p_clk = sub.add_parser("click", help="Click chuột theo tọa độ ảnh chụp hoặc cửa sổ (input.click)")
    p_clk.add_argument("--x", required=True, help="Tọa độ X")
    p_clk.add_argument("--y", required=True, help="Tọa độ Y")
    grp_clk = p_clk.add_mutually_exclusive_group()
    grp_clk.add_argument("--capture-id", help="Mã capture_id từ lệnh capture")
    grp_clk.add_argument("--hwnd", help="Mã cửa sổ hwnd")
    p_clk.add_argument("--button", choices=["left", "right", "middle"], help="Nút chuột (mặc định: left)")
    p_clk.add_argument("--double", action="store_true", help="Click đúp")
    _add_transport_opts(p_clk)
    _add_snapshot_opt(p_clk)

    # type <text> [--confirm-token T]
    p_typ = sub.add_parser("type", help="Gõ văn bản Unicode trực tiếp (input.type)")
    p_typ.add_argument("text", help="Chuỗi văn bản cần gõ")
    p_typ.add_argument("--confirm-token", help="Token xác nhận (khi gõ xuống dòng vào terminal)")
    _add_transport_opts(p_typ)
    _add_snapshot_opt(p_typ)

    # paste <text> [--confirm-token T]
    p_paste = sub.add_parser("paste", help="Dán văn bản qua clipboard + Ctrl+V, nhanh hơn type với chuỗi dài (input.paste)")
    p_paste.add_argument("text", help="Chuỗi văn bản cần dán")
    p_paste.add_argument("--confirm-token", help="Token xác nhận (khi dán xuống dòng vào terminal)")
    _add_transport_opts(p_paste)
    _add_snapshot_opt(p_paste)

    # hotkey <ctrl+s> [--confirm-token T]
    p_hk = sub.add_parser("hotkey", help="Gửi tổ hợp phím tắt (input.hotkey), vd: ctrl+s")
    p_hk.add_argument("keys", nargs="+", help="Tổ hợp phím (vd: ctrl+s hoặc ctrl s)")
    p_hk.add_argument("--confirm-token", help="Token xác nhận (vd: alt+f4)")
    _add_transport_opts(p_hk)
    _add_snapshot_opt(p_hk)

    # scroll <delta> [--x X] [--y Y]
    p_scr = sub.add_parser("scroll", help="Cuộn chuột tại điểm hoặc giữa cửa sổ đang active (input.scroll)")
    p_scr.add_argument("delta", type=int, help="Độ cuộn (dương: lên, âm: xuống, vd -120)")
    p_scr.add_argument("--x", help="Tọa độ X (tùy chọn)")
    p_scr.add_argument("--y", help="Tọa độ Y (tùy chọn)")
    _add_transport_opts(p_scr)
    _add_snapshot_opt(p_scr)

    # sequence <json_or_file> [--file F] [--confirm-token T]
    p_seq = sub.add_parser("sequence", help="Chạy chuỗi thao tác gộp tối đa 20 bước (input.sequence)")
    p_seq.add_argument("spec", nargs="?", help="Chuỗi JSON ([...] hoặc {\"steps\":[...]}) hoặc đường dẫn file JSON")
    p_seq.add_argument("--file", dest="file_opt", help="Đọc danh sách bước từ file JSON")
    p_seq.add_argument("--confirm-token", help="Token xác nhận cho toàn bộ chuỗi thao tác")
    _add_transport_opts(p_seq)
    _add_snapshot_opt(p_seq)

    # launch [--pretty] <app> [args...] (cờ của Bridge phải đứng trước <app>; sau <app> là tham số của ứng dụng)
    p_lch = sub.add_parser("launch", help="Mở ứng dụng hoặc URL (app.launch)")
    _add_transport_opts(p_lch)
    _add_snapshot_opt(p_lch)
    p_lch.add_argument("app", help="Tên hoặc đường dẫn ứng dụng / URL")
    p_lch.add_argument("args", nargs=argparse.REMAINDER, help="Tham số truyền cho ứng dụng")

    # file-list <path>
    p_fl = sub.add_parser("file-list", help="Liệt kê thư mục (file.list)")
    p_fl.add_argument("path", help="Đường dẫn thư mục")
    _add_transport_opts(p_fl)

    # file-read <path> [--offset N] [--length N] (đọc theo đoạn, tối đa 1 MB/đoạn)
    p_fr = sub.add_parser("file-read", help="Đọc nội dung file, đọc theo đoạn nếu file lớn (file.read)")
    p_fr.add_argument("path", help="Đường dẫn file")
    p_fr.add_argument("--offset", type=int, help="Vị trí byte bắt đầu đọc (mặc định 0)")
    p_fr.add_argument("--length", type=int, help="Số byte tối đa của đoạn (mặc định/tối đa 1048576)")
    _add_transport_opts(p_fr)

    # file-write <path> (--content TEXT | --content-file F) [--encoding ENC] [--confirm-token T]
    p_fw = sub.add_parser("file-write", help="Ghi file mới hoặc ghi đè có xác nhận (file.write)")
    p_fw.add_argument("path", help="Đường dẫn file đích")
    grp_fw = p_fw.add_mutually_exclusive_group(required=True)
    grp_fw.add_argument("--content", help="Nội dung chuỗi cần ghi")
    grp_fw.add_argument("--content-file", help="Đọc nội dung từ file cục bộ trên máy Muse")
    p_fw.add_argument("--encoding", help="Bảng mã (mặc định utf-8, hoặc base64 cho dữ liệu nhị phân)")
    p_fw.add_argument("--confirm-token", help="Token xác nhận khi ghi đè file đã có")
    _add_transport_opts(p_fw)

    # file-delete <path> [--confirm-token T]
    p_fd = sub.add_parser("file-delete", help="Xóa file/thư mục — luôn cần xác nhận (file.delete)")
    p_fd.add_argument("path", help="Đường dẫn cần xóa")
    p_fd.add_argument("--confirm-token", help="Token xác nhận từ người dùng")
    _add_transport_opts(p_fd)

    # file-move <from> <to> [--confirm-token T]
    p_fm = sub.add_parser("file-move", help="Di chuyển/đổi tên file hoặc thư mục (file.move)")
    p_fm.add_argument("src", metavar="from", help="Đường dẫn nguồn")
    p_fm.add_argument("dst", metavar="to", help="Đường dẫn đích")
    p_fm.add_argument("--confirm-token", help="Token xác nhận nếu đích đã tồn tại")
    _add_transport_opts(p_fm)

    # file-mkdir <path>
    p_fmk = sub.add_parser("file-mkdir", help="Tạo thư mục mới (file.mkdir)")
    p_fmk.add_argument("path", help="Đường dẫn thư mục cần tạo")
    _add_transport_opts(p_fmk)

    # file-patch <path> (--search S | --search-file F) (--replace R | --replace-file F)
    p_fp = sub.add_parser(
        "file-patch",
        help="Thay một đoạn văn bản trong file phía Agent (file.patch); đoạn lấy từ chuỗi hoặc file cục bộ",
    )
    p_fp.add_argument("path", help="Đường dẫn file đích trên máy Windows")
    p_fp.add_argument("--search", help="Đoạn văn bản cần tìm (nguyên văn)")
    p_fp.add_argument("--search-file", help="File cục bộ chứa đoạn cần tìm (UTF-8, nguyên văn)")
    p_fp.add_argument("--replace", help="Đoạn thay thế (được để rỗng để xóa đoạn search)")
    p_fp.add_argument("--replace-file", help="File cục bộ chứa đoạn thay thế (UTF-8, nguyên văn)")
    p_fp.add_argument("--confirm-token", help="Token xác nhận nếu Agent yêu cầu")
    _add_transport_opts(p_fp)

    # file-search <root> [--pattern *.csv] [--content-query X] [--within-days N] ...
    p_fs = sub.add_parser(
        "file-search",
        help="Tìm file theo mẫu tên/ngày sửa/nội dung text-CSV dưới thư mục gốc (file.search)",
    )
    p_fs.add_argument("root", help="Thư mục gốc tìm kiếm (bắt buộc)")
    p_fs.add_argument("--pattern", help="Mẫu glob trên tên file, vd *.csv hoặc bao-cao-*.xlsx (mặc định *)")
    p_fs.add_argument("--content-query", help="Chuỗi cần tìm trong nội dung file text/CSV (không phân biệt hoa thường)")
    p_fs.add_argument("--modified-after", help="Chỉ file sửa từ ngày/giờ ISO-8601 này (vd 2026-12-01)")
    p_fs.add_argument("--modified-before", help="Chỉ file sửa tới ngày/giờ ISO-8601 này")
    p_fs.add_argument("--within-days", type=int, help="Chỉ file sửa trong N ngày gần nhất")
    p_fs.add_argument("--max-results", type=int, help="Số kết quả tối đa (mặc định 100, trần 500)")
    p_fs.add_argument("--max-content-bytes", type=int, help="File lớn hơn mức này không quét nội dung (mặc định 1048576)")
    p_fs.add_argument("--no-recursive", action="store_true", help="Chỉ tìm ngay trong thư mục gốc, không vào thư mục con")
    _add_transport_opts(p_fs)

    # doc-read <path> [--max-pages N] [--max-chars N]
    p_doc = sub.add_parser(
        "doc-read",
        help="Trích văn bản PDF/DOCX phía Agent (doc.read; mặc định 20 trang, trần 100 trang/200k ký tự)",
    )
    p_doc.add_argument("path", help="Đường dẫn file .pdf hoặc .docx trên máy Windows")
    p_doc.add_argument("--max-pages", type=int, help="Số trang PDF tối đa (mặc định 20, trần 100)")
    p_doc.add_argument("--max-chars", type=int, help="Số ký tự tối đa trả về (mặc định/trần 200000)")
    _add_transport_opts(p_doc)

    # macro-save <tên> --file steps.json [--description ...] / macro-list / macro-run / macro-delete
    p_ms = sub.add_parser("macro-save", help="Lưu macro có tên phía Agent từ file steps JSON (macro.save)")
    p_ms.add_argument("name", help="Tên macro")
    p_ms.add_argument("--file", dest="file_opt", required=True, help="File JSON các bước ([...] hoặc {\"steps\":[...]})")
    p_ms.add_argument("--description", help="Mô tả macro (mặc định lấy description trong file nếu có)")
    p_ms.add_argument("--confirm-token", help="Token xác nhận nếu ghi đè macro đã có")
    _add_transport_opts(p_ms)

    p_ml = sub.add_parser("macro-list", help="Liệt kê macro đã lưu phía Agent (macro.list)")
    _add_transport_opts(p_ml)

    p_mr = sub.add_parser("macro-run", help="Chạy macro đã lưu phía Agent (macro.run)")
    p_mr.add_argument("name", help="Tên macro")
    p_mr.add_argument("--confirm-token", help="Token xác nhận cho macro thuộc nhóm cần duyệt")
    _add_transport_opts(p_mr)
    _add_snapshot_opt(p_mr)

    p_md = sub.add_parser("macro-delete", help="Xóa macro đã lưu phía Agent (macro.delete)")
    p_md.add_argument("name", help="Tên macro")
    p_md.add_argument("--confirm-token", help="Token xác nhận nếu Agent yêu cầu")
    _add_transport_opts(p_md)

    p_me = sub.add_parser("macro-export", help="Xuất macro phía Agent thành JSON (macro.export); không tên = tất cả")
    p_me.add_argument("names", nargs="*", help="Tên macro cần xuất (để trống = tất cả)")
    p_me.add_argument("--out", help="Ghi JSON export ra file này; stdout chỉ in tóm tắt")
    _add_transport_opts(p_me)

    p_mi = sub.add_parser(
        "macro-import",
        help="Nhập macro từ file export (macro.import): xem trước trước, --yes mới ghi thật",
    )
    p_mi.add_argument("--file", dest="file_opt", required=True, help="File JSON từ macro-export")
    p_mi.add_argument("--mode", choices=list(MACRO_IMPORT_MODES), default="skip",
                      help="Trùng tên: skip (mặc định) | overwrite (cần xác nhận) | rename")
    p_mi.add_argument("--preview", action="store_true", help="Chỉ xem trước danh sách + trùng tên, không ghi")
    p_mi.add_argument("--yes", action="store_true",
                      help="Đã xem preview và xác nhận nhập thật (thiếu --yes chỉ in preview)")
    p_mi.add_argument("--confirm-token", help="Token xác nhận khi mode=overwrite ghi đè macro đã có")
    _add_transport_opts(p_mi)

    # shell [--cwd DIR] [--timeout-ms N] [--confirm-token T] -- <argv...>
    p_sh = sub.add_parser("shell", help="Chạy lệnh trực tiếp bằng mảng argv, không qua cmd /c (shell.exec)")
    p_sh.add_argument("--cwd", help="Thư mục làm việc")
    p_sh.add_argument("--timeout-ms", type=int, help="Giới hạn thời gian chạy (<= 120000 ms)")
    p_sh.add_argument("--confirm-token", help="Token xác nhận cho lệnh thuộc nhóm cần duyệt")
    _add_transport_opts(p_sh)
    p_sh.add_argument("argv", nargs=argparse.REMAINDER, help="Đặt sau '--': chương trình và các tham số")

    # job-start [--cwd DIR] [--timeout-ms N] [--confirm-token T] -- <argv...>
    p_js = sub.add_parser(
        "job-start",
        help="Chạy lệnh dài ở nền, trả job_id ngay (job.start; tối đa 4 job, 30 phút/job)",
    )
    p_js.add_argument("--cwd", help="Thư mục làm việc")
    p_js.add_argument("--timeout-ms", type=int, help="Thời gian chạy tối đa của job (<= 1800000 ms = 30 phút)")
    p_js.add_argument("--confirm-token", help="Token xác nhận cho lệnh thuộc nhóm cần duyệt")
    _add_transport_opts(p_js)
    p_js.add_argument("argv", nargs=argparse.REMAINDER, help="Đặt sau '--': chương trình và các tham số")

    # job-status <job_id> [--offset N]
    p_jst = sub.add_parser("job-status", help="Trạng thái + log theo đoạn của job nền (job.status)")
    p_jst.add_argument("job_id", help="job_id nhận từ job-start")
    p_jst.add_argument("--offset", type=int, help="Đọc log từ offset này (lấy next_offset của lần đọc trước)")
    _add_transport_opts(p_jst)

    # job-cancel <job_id>
    p_jc = sub.add_parser("job-cancel", help="Hủy job nền, giết cả cây tiến trình (job.cancel)")
    p_jc.add_argument("job_id", help="job_id nhận từ job-start")
    _add_transport_opts(p_jc)

    # clipboard-read [--confirm-token T]
    p_cr = sub.add_parser("clipboard-read", help="Đọc clipboard — cần xác nhận (clipboard.read)")
    p_cr.add_argument("--confirm-token", help="Token xác nhận")
    _add_transport_opts(p_cr)

    # clipboard-write <text>
    p_cw = sub.add_parser("clipboard-write", help="Ghi văn bản vào clipboard (clipboard.write)")
    p_cw.add_argument("text", help="Nội dung ghi vào clipboard")
    _add_transport_opts(p_cw)

    # shutdown [--restart] [--confirm-token T]
    p_sd = sub.add_parser("shutdown", help="Tắt hoặc khởi động lại máy — cần xác nhận (system.shutdown)")
    p_sd.add_argument("--restart", action="store_true", help="Khởi động lại thay vì tắt máy")
    p_sd.add_argument("--confirm-token", help="Token xác nhận")
    _add_transport_opts(p_sd)

    # raw <method> <params-json> [--confirm-token T]
    p_raw = sub.add_parser("raw", help="Gửi lệnh bất kỳ theo tên method và JSON params")
    p_raw.add_argument("method", help="Tên method giao thức (vd: system.status)")
    p_raw.add_argument("params_json", nargs="?", default="{}", help="Chuỗi JSON object cho params (mặc định: {})")
    p_raw.add_argument("--confirm-token", help="Token xác nhận (sẽ gộp vào params.confirm_token)")
    _add_transport_opts(p_raw)

    # selftest
    p_self = sub.add_parser("selftest", help="Chạy bộ tự kiểm tra Ed25519 RFC 8032, Canonical JSON, HMAC, Proxy & vector chéo C#")
    _add_target_opt(p_self)
    _add_pretty_opt(p_self)

    return parser


def dispatch(argv: list[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.subcmd

    if cmd == "selftest":
        return run_selftest()
    if cmd == "pubkey":
        return cmd_pubkey(args)
    if cmd == "connect":
        return cmd_connect(args)
    if cmd == "targets":
        return cmd_targets(args)
    if cmd == "status":
        return _run_remote(args, "system.status", {})
    if cmd == "windows":
        return _run_remote(args, "window.list", {})
    if cmd == "snapshot":
        return cmd_snapshot(args)
    if cmd == "tree":
        return _run_remote(args, "ui.tree", build_tree_params(args.hwnd, args.detail, args.compact))
    if cmd == "find":
        return _run_remote(args, "ui.find", build_find_params(args.query, args.hwnd, args.max_results))
    if cmd == "ocr":
        return _run_remote(args, "ui.ocr", build_ocr_params(args.hwnd, args.compact))
    if cmd == "capture":
        prms = build_capture_params(
            args.hwnd, args.max_width, args.elements, args.force,
            monitor_index=getattr(args, "monitor_index", None), crop=getattr(args, "crop", None),
        )
        return _run_remote(args, "screen.capture", prms, out_file=args.out)
    if cmd == "focus":
        return _run_remote(args, "window.focus", {"hwnd": _parse_int_auto(args.hwnd, "hwnd")})
    if cmd == "invoke":
        return _run_remote(args, "ui.invoke", _with_confirm({"element_id": args.element_id}, args.confirm_token))
    if cmd == "set-value":
        return _run_remote(
            args,
            "ui.set_value",
            _with_confirm({"element_id": args.element_id, "value": args.value}, args.confirm_token),
        )
    if cmd == "click-element":
        prms = {"element_id": args.element_id}
        if args.button:
            prms["button"] = args.button
        if args.double:
            prms["double"] = True
        return _run_remote(args, "ui.click_element", _with_confirm(prms, args.confirm_token))
    if cmd == "act":
        prms = build_act_params(
            element_id=args.element_id,
            op=args.op,
            value=args.value,
            mark=args.mark,
            capture_id=args.capture_id,
            confirm_token=args.confirm_token,
        )
        return _run_remote(args, "ui.act", prms)
    if cmd == "click":
        prms = {"x": _parse_number(args.x, "x"), "y": _parse_number(args.y, "y")}
        if args.capture_id:
            prms["capture_id"] = args.capture_id
        if args.hwnd is not None:
            prms["hwnd"] = _parse_int_auto(args.hwnd, "hwnd")
        if args.button:
            prms["button"] = args.button
        if args.double:
            prms["double"] = True
        return _run_remote(args, "input.click", prms)
    if cmd == "type":
        return _run_remote(args, "input.type", _with_confirm({"text": args.text}, args.confirm_token))
    if cmd == "paste":
        return _run_remote(args, "input.paste", build_paste_params(args.text, args.confirm_token))
    if cmd == "hotkey":
        keys: list[str] = []
        for item in args.keys:
            for part in item.split("+"):
                p = part.strip()
                if p:
                    keys.append(p)
        if not keys:
            raise BridgeError("bad_cli_args", "Thiếu tổ hợp phím cho lệnh hotkey.")
        return _run_remote(args, "input.hotkey", _with_confirm({"keys": keys}, args.confirm_token))
    if cmd == "scroll":
        prms = {"delta": int(args.delta)}
        if args.x is not None:
            prms["x"] = _parse_number(args.x, "x")
        if args.y is not None:
            prms["y"] = _parse_number(args.y, "y")
        return _run_remote(args, "input.scroll", prms)
    if cmd == "sequence":
        seq_prms = parse_sequence_params(args.spec, args.file_opt)
        return _run_remote(args, "input.sequence", _with_confirm(seq_prms, args.confirm_token))
    if cmd == "launch":
        extra = list(args.args or [])
        if extra and extra[0] == "--":
            extra = extra[1:]
        prms = {"app": args.app}
        if extra:
            prms["args"] = extra
        return _run_remote(args, "app.launch", prms)
    if cmd == "file-list":
        return _run_remote(args, "file.list", {"path": args.path})
    if cmd == "file-read":
        prms_fr: dict[str, Any] = {"path": args.path}
        if getattr(args, "offset", None) is not None:
            prms_fr["offset"] = args.offset
        if getattr(args, "length", None) is not None:
            prms_fr["length"] = args.length
        return _run_remote(args, "file.read", prms_fr)
    if cmd == "file-write":
        if args.content_file is not None:
            cf = Path(args.content_file)
            if not cf.exists():
                raise BridgeError("bad_cli_args", f"Không tìm thấy file cục bộ --content-file: {cf}")
            if (args.encoding or "").lower() == "base64":
                content_str = base64.b64encode(cf.read_bytes()).decode("ascii")
            else:
                enc = args.encoding or "utf-8"
                content_str = cf.read_text(encoding=enc)
        else:
            content_str = args.content
        prms = {"path": args.path, "content": content_str}
        if args.encoding:
            prms["encoding"] = args.encoding
        return _run_remote(args, "file.write", _with_confirm(prms, args.confirm_token))
    if cmd == "file-delete":
        return _run_remote(args, "file.delete", _with_confirm({"path": args.path}, args.confirm_token))
    if cmd == "file-move":
        return _run_remote(args, "file.move", _with_confirm({"from": args.src, "to": args.dst}, args.confirm_token))
    if cmd == "file-mkdir":
        return _run_remote(args, "file.mkdir", {"path": args.path})
    if cmd == "file-patch":
        prms = build_file_patch_params(
            args.path,
            search=args.search,
            replace=args.replace,
            search_file=args.search_file,
            replace_file=args.replace_file,
            confirm_token=args.confirm_token,
        )
        return _run_remote(args, "file.patch", prms)
    if cmd == "file-search":
        prms = build_file_search_params(
            root=args.root,
            pattern=args.pattern,
            content_query=args.content_query,
            modified_after=args.modified_after,
            modified_before=args.modified_before,
            within_days=args.within_days,
            max_results=args.max_results,
            max_content_bytes=args.max_content_bytes,
            recursive=False if args.no_recursive else None,
        )
        return _run_remote(args, "file.search", prms)
    if cmd == "doc-read":
        prms = build_doc_read_params(args.path, max_pages=args.max_pages, max_chars=args.max_chars)
        return _run_remote(args, "doc.read", prms)
    if cmd == "macro-save":
        steps, file_description = parse_macro_steps_file(args.file_opt)
        description = args.description if args.description is not None else file_description
        prms = build_macro_save_params(args.name, steps, description, args.confirm_token)
        return _run_remote(args, "macro.save", prms)
    if cmd == "macro-list":
        return _run_remote(args, "macro.list", {})
    if cmd == "macro-run":
        return _run_remote(args, "macro.run", build_macro_name_params(args.name, args.confirm_token))
    if cmd == "macro-delete":
        return _run_remote(args, "macro.delete", build_macro_name_params(args.name, args.confirm_token))
    if cmd == "macro-export":
        prms = build_macro_export_params(list(args.names or []))
        if not args.out:
            return _run_remote(args, "macro.export", prms)
        resp = send_agent_command(
            method="macro.export", params=prms,
            explicit_proxy=getattr(args, "proxy", None),
            direct=getattr(args, "direct", False),
            target=getattr(args, "target", None),
        )
        if resp.get("status") != "ok":
            _emit_json(resp, sys.stdout, pretty=_pretty(args))
            _emit_agent_error(resp, pretty=_pretty(args))
            return 1
        result = resp.get("result") if isinstance(resp.get("result"), dict) else {}
        export_data = result.get("export")
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(export_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        _emit_json(
            {"status": "ok", "outcome": resp.get("outcome"), "target": resp.get("target"),
             "machine": resp.get("machine"),
             "result": {"saved_to": str(out_path), "count": result.get("count"),
                        "names": result.get("names")}},
            sys.stdout, pretty=_pretty(args),
        )
        return 0
    if cmd == "macro-import":
        macros = parse_macro_import_file(args.file_opt)
        # Chưa --yes (hoặc --preview): chỉ xem trước, tuyệt đối không ghi.
        preview_only = bool(args.preview) or not args.yes
        prms = build_macro_import_params(
            macros, mode=args.mode, preview=preview_only, confirm_token=args.confirm_token)
        rc = _run_remote(args, "macro.import", prms)
        if rc == 0 and preview_only and not args.preview:
            _emit_json(
                {"status": "preview_only",
                 "hint": "Đây mới là xem trước (chưa ghi macro nào). Kiểm tra danh sách/trùng tên ở trên, "
                         "rồi chạy lại kèm --yes để nhập thật"
                         + (" (mode=overwrite còn cần xác nhận của người dùng)." if args.mode == "overwrite" else ".")},
                sys.stderr, pretty=_pretty(args),
            )
        return rc
    if cmd == "shell":
        sh_argv = list(args.argv or [])
        if sh_argv and sh_argv[0] == "--":
            sh_argv = sh_argv[1:]
        if not sh_argv:
            raise BridgeError("bad_cli_args", "Thiếu lệnh cần chạy. Ví dụ: muse_pc.py shell -- git status")
        prms = {"argv": sh_argv}
        if args.cwd:
            prms["cwd"] = args.cwd
        if args.timeout_ms is not None:
            if not (1 <= args.timeout_ms <= 120000):
                raise BridgeError("bad_cli_args", "--timeout-ms phải nằm trong khoảng 1..120000.")
            prms["timeout_ms"] = args.timeout_ms
        return _run_remote(args, "shell.exec", _with_confirm(prms, args.confirm_token))
    if cmd == "job-start":
        job_argv = list(args.argv or [])
        if job_argv and job_argv[0] == "--":
            job_argv = job_argv[1:]
        prms = build_job_start_params(
            job_argv, cwd=args.cwd, timeout_ms=args.timeout_ms, confirm_token=args.confirm_token,
        )
        return _run_remote(args, "job.start", prms)
    if cmd == "job-status":
        return _run_remote(args, "job.status", build_job_status_params(args.job_id, offset=args.offset))
    if cmd == "job-cancel":
        return _run_remote(args, "job.cancel", build_job_status_params(args.job_id))
    if cmd == "clipboard-read":
        return _run_remote(args, "clipboard.read", _with_confirm({}, args.confirm_token))
    if cmd == "clipboard-write":
        return _run_remote(args, "clipboard.write", {"text": args.text})
    if cmd == "shutdown":
        action = "restart" if args.restart else "shutdown"
        return _run_remote(args, "system.shutdown", _with_confirm({"action": action}, args.confirm_token))
    if cmd == "raw":
        try:
            raw_params = parse_strict_json(args.params_json)
        except Exception as exc:
            raise BridgeError("bad_cli_args", f"params-json không phải JSON hợp lệ: {exc}") from exc
        if not isinstance(raw_params, dict):
            raise BridgeError("bad_cli_args", "params-json phải là JSON object (vd: '{\"hwnd\":123}').")
        return _run_remote(args, args.method, _with_confirm(raw_params, args.confirm_token))

    raise BridgeError("unknown_subcommand", f"Lệnh con không hỗ trợ: {cmd}")


def _argv_wants_pretty(argv: list[str]) -> bool:
    """--pretty xuất hiện trước dấu '--' (sau '--' là argv của shell/launch, không phải cờ của Bridge)."""
    for tok in argv:
        if tok == "--":
            break
        if tok == "--pretty":
            return True
    return False


def main() -> int:
    pretty = _argv_wants_pretty(sys.argv[1:])
    try:
        return dispatch(sys.argv[1:])
    except BridgeError as err:
        payload: dict[str, Any] = {
            "status": "error",
            "error": {"code": err.code, "message": err.message},
        }
        if err.hint:
            payload["hint"] = err.hint
        if err.details:
            payload["details"] = err.details
        _emit_json(payload, sys.stderr, pretty=pretty)
        return 2
    except KeyboardInterrupt:
        _emit_json(
            {"status": "error", "error": {"code": "interrupted", "message": "Đã hủy lệnh bởi Ctrl+C."}},
            sys.stderr,
            pretty=pretty,
        )
        return 130


if __name__ == "__main__":
    sys.exit(main())
