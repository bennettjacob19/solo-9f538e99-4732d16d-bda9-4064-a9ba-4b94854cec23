"""核心归组逻辑（不依赖 Web 框架与数据库，便于单元测试）。

归组规则（严格对应需求）：

1. 每份报告按其 ``process_start_id`` 取该进程启动**当前生效的最新修订版**装载表；
2. 对栈帧按提交顺序逐个解析：
   - 找到装载区间 ``[start, end)`` 包含该绝对地址的模块；
   - 记录该模块的 GNU Build ID（小写规范化）与模块内偏移 ``addr - base``；
3. 全部栈帧都能定位时，以**有序的 (Build ID, 模块内偏移) 序列**作为整串签名；
   签名完全相同的报告归入同一组（与绝对地址、ASLR 基址无关）；
4. 只要有任一栈帧无法定位（没有装载表 / 地址不在任何装载区间内），
   该报告进入 ``unresolved``（定位不全）单列，并给出逐帧原因。

本模块只做纯计算；数据快照由调用方（API 层）在同一个 SQLite 读事务中取出，
因此一次查询里的分组、报告清单与计数天然来自同一状态。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .addressing import canonical_json, format_address, normalize_build_id, sha256_hex

# 无法定位的原因码
REASON_NO_TABLE = "no_load_table"
REASON_OUTSIDE_INTERVAL = "address_outside_load_interval"


@dataclass(frozen=True)
class Module:
    name: Optional[str]
    build_id: str
    base: int
    start: int
    end: int

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "Module":
        return cls(
            name=row.get("name"),
            build_id=normalize_build_id(row["build_id"]),
            base=int(row["base"]),
            start=int(row["start"]),
            end=int(row["end"]),
        )

    def contains(self, address: int) -> bool:
        return self.start <= address < self.end

    def offset_of(self, address: int) -> int:
        """模块内偏移 = 绝对地址 - 基址。"""
        return address - self.base


@dataclass(frozen=True)
class LoadTable:
    process_start_id: str
    revision: int
    modules: Tuple[Module, ...]

    @classmethod
    def from_payload(cls, process_start_id: str, revision: int, modules: Sequence[Mapping[str, Any]]) -> "LoadTable":
        return cls(
            process_start_id=process_start_id,
            revision=int(revision),
            modules=tuple(Module.from_row(m) for m in modules),
        )


def parse_load_tables(rows: Sequence[Mapping[str, Any]]) -> Dict[str, LoadTable]:
    """把“每个进程最新修订版”的数据库行（含 modules_json）解析为 LoadTable 映射。"""
    import json

    tables: Dict[str, LoadTable] = {}
    for row in rows:
        modules = json.loads(row["modules_json"])
        tables[row["process_start_id"]] = LoadTable.from_payload(
            row["process_start_id"], row["revision"], modules
        )
    return tables


def resolve_frame(address: int, table: Optional[LoadTable]) -> Tuple[Optional[Module], str]:
    """返回 (命中模块, 原因码)。命中时原因码为空串。

    区间互不重叠（提交时校验），因此至多一个模块命中；
    若存在重叠（理论上不会发生），取起点最大（最具体）的模块。
    """
    if table is None:
        return None, REASON_NO_TABLE
    candidates = [m for m in table.modules if m.contains(address)]
    if not candidates:
        return None, REASON_OUTSIDE_INTERVAL
    if len(candidates) > 1:
        candidates.sort(key=lambda m: m.start, reverse=True)
    return candidates[0], ""


def resolve_report(
    report_id: str,
    process_start_id: str,
    frames: Sequence[int],
    tables: Mapping[str, LoadTable],
) -> Dict[str, Any]:
    """解析单份报告，返回可直接序列化的解析结果。

    返回字典含：
    - ``all_resolved``：是否所有栈帧都定位成功；
    - ``signature``：有序签名元素列表 [{frame_index, build_id, offset}, ...]；
    - ``resolved_frames``：每帧的定位明细；
    - ``missing_frames``：未定位帧及原因。
    """
    table = tables.get(process_start_id)
    resolved_frames: List[Dict[str, Any]] = []
    missing_frames: List[Dict[str, Any]] = []
    signature: List[Dict[str, Any]] = []

    for index, address in enumerate(frames):
        module, reason = resolve_frame(address, table)
        if module is None:
            missing_frames.append(
                {
                    "frame_index": index,
                    "address": address,
                    "address_hex": format_address(address),
                    "reason": reason,
                    "detail": (
                        f"进程启动标识 {process_start_id} 没有已提交的装载表"
                        if reason == REASON_NO_TABLE
                        else f"地址 {format_address(address)} 不在修订 {table.revision if table else '?'} "
                        f"装载表的任何装载区间内"
                    ),
                }
            )
            continue

        offset = module.offset_of(address)
        frame_entry = {
            "frame_index": index,
            "address": address,
            "address_hex": format_address(address),
            "build_id": module.build_id,
            "module_name": module.name,
            "base": module.base,
            "base_hex": format_address(module.base),
            "interval_start": module.start,
            "interval_end": module.end,
            "offset": offset,
            "offset_hex": hex(offset) if offset >= 0 else f"-0x{-offset:x}",
        }
        resolved_frames.append(frame_entry)
        signature.append(
            {
                "frame_index": index,
                "build_id": module.build_id,
                "offset": offset,
                "offset_hex": frame_entry["offset_hex"],
            }
        )

    return {
        "report_id": report_id,
        "process_start_id": process_start_id,
        "frames": list(frames),
        "frame_count": len(frames),
        "table_revision": table.revision if table is not None else None,
        "all_resolved": not missing_frames,
        "signature": signature,
        "resolved_frames": resolved_frames,
        "missing_frames": missing_frames,
    }


def signature_key(signature: Sequence[Mapping[str, Any]]) -> str:
    """整串签名的稳定字符串（仅 Build ID 与模块内偏移，按帧顺序）。"""
    return canonical_json([[item["build_id"], int(item["offset"])] for item in signature])


def group_id_for(signature: Sequence[Mapping[str, Any]]) -> str:
    """由整串签名派生确定性组 ID（同一签名永远得到同一组 ID）。"""
    return "g-" + sha256_hex(signature_key(signature))[:12]


def build_groups(
    reports: Sequence[Mapping[str, Any]],
    tables: Mapping[str, LoadTable],
) -> Dict[str, Any]:
    """在给定快照（报告列表 + 当前装载表）上计算分组结果。

    ``reports`` 每项需含 ``report_id`` / ``process_start_id`` / ``frames``(int 列表)。
    所有计数与清单都在本函数同一次计算中产生。
    """
    grouped: Dict[str, Dict[str, Any]] = {}
    unresolved: List[Dict[str, Any]] = []
    resolved_count = 0

    # 按报告号排序，保证输出顺序与组内清单顺序确定性。
    for report in sorted(reports, key=lambda r: r["report_id"]):
        result = resolve_report(
            report["report_id"],
            report["process_start_id"],
            report["frames"],
            tables,
        )
        if not result["all_resolved"]:
            unresolved.append(
                {
                    "report_id": result["report_id"],
                    "process_start_id": result["process_start_id"],
                    "frames": result["frames"],
                    "frames_hex": [format_address(a) for a in result["frames"]],
                    "frame_count": result["frame_count"],
                    "table_revision": result["table_revision"],
                    "reason": (
                        REASON_NO_TABLE
                        if any(m["reason"] == REASON_NO_TABLE for m in result["missing_frames"])
                        else REASON_OUTSIDE_INTERVAL
                    ),
                    "missing_frames": result["missing_frames"],
                }
            )
            continue

        resolved_count += 1
        gid = group_id_for(result["signature"])
        group = grouped.get(gid)
        if group is None:
            group = {
                "group_id": gid,
                "signature": result["signature"],
                "signature_string": signature_key(result["signature"]),
                "report_count": 0,
                "reports": [],
            }
            grouped[gid] = group
        group["reports"].append(
            {
                "report_id": result["report_id"],
                "process_start_id": result["process_start_id"],
                "frames": result["frames"],
                "frames_hex": [format_address(a) for a in result["frames"]],
                "frame_count": result["frame_count"],
                "table_revision": result["table_revision"],
                "resolved_frames": result["resolved_frames"],
            }
        )
        group["report_count"] = len(group["reports"])

    groups = [grouped[gid] for gid in sorted(grouped)]
    for group in groups:
        group["reports"] = sorted(group["reports"], key=lambda r: r["report_id"])
        group["report_count"] = len(group["reports"])
    unresolved.sort(key=lambda r: r["report_id"])

    return {
        "groups": groups,
        "unresolved": unresolved,
        "summary": {
            "reports_total": len(reports),
            "resolved_reports": resolved_count,
            "unresolved_reports": len(unresolved),
            "groups": len(groups),
        },
    }


def state_fingerprint(reports: Sequence[Mapping[str, Any]], tables: Mapping[str, LoadTable]) -> str:
    """状态指纹：报告内容哈希 + 各进程当前表修订/内容哈希的规范化摘要。

    同一状态下重复查询指纹不变；补交/更正产生新修订后指纹变化。
    """
    report_part = sorted(
        (r["report_id"], r.get("content_hash", "")) for r in reports
    )
    table_part = sorted(
        (pid, t.revision, sha256_hex(canonical_json([[m.build_id, m.base, m.start, m.end, m.name] for m in t.modules])))
        for pid, t in tables.items()
    )
    return sha256_hex(canonical_json({"reports": report_part, "tables": table_part}))[:16]
