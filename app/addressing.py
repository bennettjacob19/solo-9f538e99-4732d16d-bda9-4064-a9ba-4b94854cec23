"""地址解析、规范化与内容哈希。

所有进入系统的绝对地址都会被规范化为 Python ``int``（64 位无符号范围），
这样 ``0x7f..`` 与 ``"0x7f.."``、十进制字符串等不同写法不会影响去重与归组。
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable, List, Optional, Sequence

# Linux 64 位用户态/内核态地址按 64 位无符号整数接收。
MAX_ADDR = (1 << 64) - 1


class AddressError(ValueError):
    """地址无法解析或超出 64 位范围。"""


def parse_address(value: Any) -> int:
    """把 int / 十六进制字符串 / 十进制字符串解析为绝对地址整数。

    字符串以 ``0x``/``0X`` 开头按十六进制解析，否则按十进制解析；
    布尔值不接受（``bool`` 是 ``int`` 子类，避免 ``True`` 被当成 1）。
    """
    if isinstance(value, bool):
        raise AddressError(f"地址不能是布尔值: {value!r}")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise AddressError("地址字符串为空")
        try:
            if text.lower().startswith("0x"):
                number = int(text, 16)
            else:
                number = int(text, 10)
        except ValueError as exc:  # pragma: no cover - 仅错误路径
            raise AddressError(f"无法解析地址 {value!r}") from exc
    else:
        raise AddressError(f"地址必须是整数或十六进制字符串，得到 {type(value).__name__}")

    if number < 0 or number > MAX_ADDR:
        raise AddressError(f"地址超出 64 位无符号范围: {value!r}")
    return number


def parse_frames(values: Sequence[Any]) -> List[int]:
    """按原始顺序把栈帧地址列表规范化为 int 列表。"""
    return [parse_address(v) for v in values]


def format_address(value: int) -> str:
    """统一的十六进制展示形式（小写、带 0x）。"""
    return f"0x{int(value):x}"


def normalize_build_id(build_id: str) -> str:
    """GNU Build ID 规范化：去空白、转小写。

    Build ID 本身是字节序列的十六进制表示，大小写不影响同一性。
    """
    if not isinstance(build_id, str):
        raise AddressError("GNU Build ID 必须是字符串")
    normalized = build_id.strip().lower()
    if not normalized:
        raise AddressError("GNU Build ID 不能为空")
    return normalized


def canonical_json(payload: Any) -> str:
    """稳定的规范化 JSON（键排序、无空白、非 ASCII 不转义），用于哈希与签名。"""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def report_content_hash(process_start_id: str, frames: Sequence[int]) -> str:
    """报告“内容”指纹：进程启动标识 + 有序栈帧（不含报告号本身）。"""
    return sha256_hex(
        canonical_json(
            {
                "process_start_id": process_start_id,
                "frames": [int(f) for f in frames],
            }
        )
    )


def map_payload_hash(process_start_id: str, revision: int, modules: Iterable[dict]) -> str:
    """装载表内容指纹：进程启动标识 + 修订号 + 规范化后的模块清单。"""
    normalized_modules = [
        {
            "name": m.get("name") or None,
            "build_id": normalize_build_id(m["build_id"]),
            "base": int(m["base"]),
            "start": int(m["start"]),
            "end": int(m["end"]),
        }
        for m in modules
    ]
    return sha256_hex(
        canonical_json(
            {
                "process_start_id": process_start_id,
                "revision": int(revision),
                "modules": normalized_modules,
            }
        )
    )


def manifest_payload_hash(sets: Iterable[dict], note: Optional[str] = None) -> str:
    """发布清单内容指纹：各套 {套号, {待查模块名: Build ID}} + 备注。

    套与模块均排序后哈希，因此同样的内容以不同顺序提交也视为同一清单
    （幂等 duplicate），不会因为键序差异误增轮次。
    """
    normalized = sorted(
        (
            str(s["set_id"]),
            tuple(sorted((name, normalize_build_id(bid)) for name, bid in s["modules"].items())),
        )
        for s in sets
    )
    return sha256_hex(canonical_json({"sets": normalized, "note": note or ""}))
