#!/usr/bin/env python3
"""Muse PC Link — xlsx_peek: xem nhanh file Excel .xlsx ngay trên máy người dùng.

Python stdlib thuần (zipfile + xml), không dependency ngoài. AI chạy qua lệnh
shell của Muse PC Link để chỉ lấy phần cần thiết của file Excel nặng, thay vì
kéo cả file về qua file-read (giới hạn 1 MB/đoạn).

Cách dùng:
  python xlsx_peek.py <file.xlsx> [--sheet NAME] [--rows N] [--grep TEXT] [--max-cols N]

In JSON gọn một dòng:
  {"file": ..., "sheets": [{"name": ..., "rows": R, "cols": C}, ...],
   "sheet": <sheet đã chọn>, "rows": [[ô, ô, ...], ...]}
Với --grep: "rows" là [{"row": <số dòng 1-based>, "cells": [...]}, ...]
chỉ gồm dòng chứa TEXT (không phân biệt hoa thường).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError, OSError):
        pass

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
      "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships"}
MAX_CELL_CHARS = 200
MAX_OUTPUT_ROWS = 500


def fail(message: str) -> int:
    print(json.dumps({"ok": False, "error": message}, ensure_ascii=False))
    return 1


def col_index(ref: str) -> int:
    """'BC12' -> 54 (0-based)."""
    letters = re.match(r"[A-Z]+", ref or "")
    if not letters:
        return 0
    n = 0
    for ch in letters.group(0):
        n = n * 26 + (ord(ch) - 64)
    return n - 1


def load_shared_strings(zf: zipfile.ZipFile) -> list[str]:
    try:
        data = zf.read("xl/sharedStrings.xml")
    except KeyError:
        return []
    root = ET.fromstring(data)
    out: list[str] = []
    for si in root.findall("m:si", NS):
        out.append("".join(t.text or "" for t in si.iter(f"{{{NS['m']}}}t")))
    return out


def sheet_targets(zf: zipfile.ZipFile) -> list[tuple[str, str]]:
    """[(tên sheet, đường dẫn xml trong zip)] theo thứ tự workbook."""
    try:
        wb = ET.fromstring(zf.read("xl/workbook.xml"))
        rels = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
    except KeyError as exc:
        raise ValueError(f"Thiếu {exc.args[0]} — không phải file .xlsx hợp lệ") from exc
    rel_map = {rel.get("Id"): rel.get("Target") or "" for rel in rels}
    result: list[tuple[str, str]] = []
    for sheet in wb.iter(f"{{{NS['m']}}}sheet"):
        name = sheet.get("name") or ""
        rid = sheet.get(f"{{{NS['r']}}}id") or ""
        target = rel_map.get(rid, "")
        if target.startswith("/"):
            path = target.lstrip("/")
        elif target.startswith("xl/"):
            path = target
        else:
            path = "xl/" + target
        result.append((name, path))
    if not result:
        raise ValueError("Workbook không có sheet nào")
    return result


def parse_sheet(zf: zipfile.ZipFile, path: str, shared: list[str]) -> list[list[str]]:
    try:
        root = ET.fromstring(zf.read(path))
    except KeyError as exc:
        raise ValueError(f"Thiếu {path} trong file .xlsx") from exc
    rows: list[list[str]] = []
    for row in root.iter(f"{{{NS['m']}}}row"):
        cells: dict[int, str] = {}
        max_col = -1
        for c in row.findall("m:c", NS):
            idx = col_index(c.get("r") or "")
            max_col = max(max_col, idx)
            ctype = c.get("t") or ""
            if ctype == "inlineStr":
                value = "".join(t.text or "" for t in c.iter(f"{{{NS['m']}}}t"))
            else:
                v = c.find("m:v", NS)
                raw = (v.text or "") if v is not None else ""
                if ctype == "s" and raw.strip().isdigit():
                    pos = int(raw)
                    value = shared[pos] if 0 <= pos < len(shared) else ""
                elif ctype == "b":
                    value = "TRUE" if raw == "1" else "FALSE"
                else:
                    value = raw
            cells[idx] = value[:MAX_CELL_CHARS]
        rows.append([cells.get(i, "") for i in range(max_col + 1)])
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description="Xem nhanh file .xlsx (stdlib thuần)")
    ap.add_argument("file", help="Đường dẫn file .xlsx")
    ap.add_argument("--sheet", help="Tên sheet cần xem (mặc định sheet đầu tiên)")
    ap.add_argument("--rows", type=int, default=30, help="Số dòng tối đa trả về (mặc định 30)")
    ap.add_argument("--grep", help="Chỉ trả dòng chứa text này (không phân biệt hoa thường)")
    ap.add_argument("--max-cols", type=int, default=20, help="Số cột tối đa mỗi dòng (mặc định 20)")
    args = ap.parse_args()

    path = Path(args.file)
    if not path.is_file():
        return fail(f"Không tìm thấy file: {path}")
    if args.rows <= 0 or args.max_cols <= 0:
        return fail("--rows và --max-cols phải > 0")
    limit = min(args.rows, MAX_OUTPUT_ROWS)

    try:
        with zipfile.ZipFile(path) as zf:
            shared = load_shared_strings(zf)
            targets = sheet_targets(zf)
            all_rows: dict[str, list[list[str]]] = {}
            sheets_meta: list[dict[str, Any]] = []
            for name, target in targets:
                rows = parse_sheet(zf, target, shared)
                all_rows[name] = rows
                sheets_meta.append({
                    "name": name,
                    "rows": len(rows),
                    "cols": max((len(r) for r in rows), default=0),
                })
    except zipfile.BadZipFile:
        return fail("File không phải .xlsx (không mở được như zip). File .xls cũ cần mở bằng Excel rồi lưu lại dạng .xlsx.")
    except (ValueError, ET.ParseError) as exc:
        return fail(f"Không đọc được file .xlsx: {exc}")

    chosen = args.sheet or targets[0][0]
    if chosen not in all_rows:
        return fail(f"Không có sheet '{chosen}'. Các sheet hiện có: {', '.join(all_rows)}")
    rows = all_rows[chosen]

    if args.grep:
        needle = args.grep.lower()
        matched = [
            {"row": i + 1, "cells": r[: args.max_cols]}
            for i, r in enumerate(rows)
            if any(needle in cell.lower() for cell in r)
        ]
        out_rows: Any = matched[:limit]
        extra = {"grep": args.grep, "matched": len(matched)}
    else:
        out_rows = [r[: args.max_cols] for r in rows[:limit]]
        extra = {}

    print(json.dumps({
        "ok": True,
        "file": str(path),
        "sheets": sheets_meta,
        "sheet": chosen,
        **extra,
        "rows": out_rows,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
