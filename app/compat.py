"""混装核查（发布清单相容性）纯逻辑。

值班员要回答的问题：某次进程启动产生的所有崩溃报告，栈帧落到的“待查模块”
的 GNU Build ID，是否整批出自同一套允许的发布清单？

数据快照由 API 层在同一个 SQLite 只读事务中取出（该进程的全部报告、
现用装载表、当前发布清单），本模块只做纯计算，分两步：

1. ``locate_process_frames``：按进程启动标识，用**现用装载表**定位该进程
   所有崩溃报告的栈帧。定位结果与清单无关——服务运行期间，若该进程的报告
   和装载表都未变（由 ``location_fingerprint`` 判定），只换了清单的复查
   可直接沿用上次的定位结果。
2. ``evaluate_manifest``：把定位结果与当前清单逐套比对——
   - 某套清单与任一“已定位的待查模块”构建不符 → 该套被排除，
     并记录能排除它的报告号与帧序号；
   - 没有一套清单与所有已定位的待查模块构建相符 → **不相容**；
   - 仍有相容清单，但存在无法确定模块名的帧，或有待查模块没有任何
     已定位帧 → **证据不足**；
   - 否则 → **符合**。
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .addressing import canonical_json, format_address, sha256_hex
from .grouping import REASON_NO_TABLE, LoadTable, resolve_frame

VERDICT_COMPATIBLE = "compatible"
VERDICT_INCOMPATIBLE = "incompatible"
VERDICT_INSUFFICIENT = "insufficient_evidence"

VERDICT_LABELS = {
    VERDICT_COMPATIBLE: "符合",
    VERDICT_INCOMPATIBLE: "不相容",
    VERDICT_INSUFFICIENT: "证据不足",
}

# 命中装载区间但该模块没有名字 → 无法确定模块名
REASON_MODULE_NAME_MISSING = "module_name_missing"

# 每套清单的排除证据条数、每个构建的观测帧样例数上限（防止超大进程撑爆响应）。
EVIDENCE_LIMIT = 50
OBSERVED_IN_LIMIT = 10


def location_fingerprint(
    process_start_id: str,
    reports: Sequence[Mapping[str, Any]],
    map_revision: Optional[int],
    map_payload_hash: Optional[str],
) -> str:
    """定位结果缓存键：只取决于该进程的报告集合与现用装载表。

    报告在本服务中不可变（同号同内容幂等、异内容 409），
    ``(report_id, content_hash)`` 完整刻画一份报告；装载表用
    ``(revision, payload_hash)``。两者都未变时指纹不变，复查可安全沿用
    上次的定位结果——即使发布清单已经更换（清单不参与定位）。
    """
    return sha256_hex(
        canonical_json(
            {
                "process_start_id": process_start_id,
                "reports": sorted((r["report_id"], r["content_hash"]) for r in reports),
                "map": (
                    None
                    if map_revision is None
                    else {"revision": int(map_revision), "payload_hash": map_payload_hash}
                ),
            }
        )
    )[:16]


def locate_process_frames(
    process_start_id: str,
    reports: Sequence[Mapping[str, Any]],
    table: Optional[LoadTable],
) -> Dict[str, Any]:
    """用现用装载表定位该进程所有报告的栈帧（与清单无关，可缓存）。

    每帧产出：是否命中装载区间、模块名（可能为 None）、Build ID、模块内偏移。
    无法确定模块名的帧（无装载表 / 地址在区间外 / 命中模块未命名）单独汇总。
    """
    located_reports: List[Dict[str, Any]] = []
    undeterminable: List[Dict[str, Any]] = []

    for report in sorted(reports, key=lambda r: r["report_id"]):
        frames_detail: List[Dict[str, Any]] = []
        for index, address in enumerate(report["frames"]):
            module, reason = resolve_frame(address, table)
            if module is None:
                undeterminable.append(
                    {
                        "report_id": report["report_id"],
                        "frame_index": index,
                        "address_hex": format_address(address),
                        "reason": reason,
                        "detail": (
                            f"进程启动标识 {process_start_id} 没有已提交的装载表"
                            if reason == REASON_NO_TABLE
                            else f"地址 {format_address(address)} 不在现用装载表"
                            f"（修订 {table.revision if table else '?'}）的任何装载区间内"
                        ),
                    }
                )
                frames_detail.append(
                    {
                        "frame_index": index,
                        "address_hex": format_address(address),
                        "located": False,
                        "module_name": None,
                        "reason": reason,
                    }
                )
                continue

            offset = module.offset_of(address)
            if module.name is None:
                undeterminable.append(
                    {
                        "report_id": report["report_id"],
                        "frame_index": index,
                        "address_hex": format_address(address),
                        "reason": REASON_MODULE_NAME_MISSING,
                        "detail": f"地址 {format_address(address)} 命中装载区间，"
                        f"但现用装载表（修订 {table.revision}）中该模块没有名字",
                    }
                )
            frames_detail.append(
                {
                    "frame_index": index,
                    "address_hex": format_address(address),
                    "located": True,
                    "module_name": module.name,
                    "build_id": module.build_id,
                    "offset": offset,
                    "offset_hex": hex(offset) if offset >= 0 else f"-0x{-offset:x}",
                }
            )

        located_reports.append(
            {
                "report_id": report["report_id"],
                "frame_count": len(report["frames"]),
                "frames": frames_detail,
            }
        )

    return {
        "process_start_id": process_start_id,
        "map_revision": table.revision if table is not None else None,
        "reports_total": len(located_reports),
        "reports": located_reports,
        "undeterminable_frames": undeterminable,
    }


def _collect_observations(
    location: Mapping[str, Any], checked: set
) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """汇总待查模块的观测：模块名 -> 实际 Build ID -> [出现的报告号/帧序号]。"""
    observations: Dict[str, Dict[str, List[Dict[str, Any]]]] = {name: {} for name in checked}
    for rep in location["reports"]:
        for frame in rep["frames"]:
            name = frame.get("module_name")
            if not frame.get("located") or name is None or name not in checked:
                continue
            bucket = observations[name].setdefault(frame["build_id"], [])
            bucket.append({"report_id": rep["report_id"], "frame_index": frame["frame_index"]})
    return observations


def evaluate_manifest(
    location: Mapping[str, Any],
    manifest_sets: Sequence[Mapping[str, Any]],
) -> Tuple[str, Dict[str, Any]]:
    """把定位结果与当前清单逐套比对，返回 ``(verdict, evaluation)``。

    ``manifest_sets`` 须已通过提交校验（至少一套、各套模块名批次一致）。
    """
    checked_modules = sorted(manifest_sets[0]["modules"].keys())
    checked = set(checked_modules)
    observations = _collect_observations(location, checked)

    compatible_sets: List[str] = []
    excluded_sets: List[Dict[str, Any]] = []
    for mset in manifest_sets:
        expected = mset["modules"]
        evidence: List[Dict[str, Any]] = []
        evidence_total = 0
        for name in checked_modules:
            want = expected[name]
            for build_id, frames in observations[name].items():
                if build_id == want:
                    continue
                for f in frames:
                    evidence_total += 1
                    if len(evidence) < EVIDENCE_LIMIT:
                        evidence.append(
                            {
                                "report_id": f["report_id"],
                                "frame_index": f["frame_index"],
                                "module_name": name,
                                "observed_build_id": build_id,
                                "expected_build_id": want,
                            }
                        )
        if evidence_total:
            excluded_sets.append(
                {
                    "set_id": mset["set_id"],
                    "excluded_by": evidence,
                    "excluded_by_total": evidence_total,
                    "evidence_truncated": evidence_total > len(evidence),
                }
            )
        else:
            compatible_sets.append(mset["set_id"])

    modules_without_frames = [name for name in checked_modules if not observations[name]]
    undeterminable = location["undeterminable_frames"]

    if not compatible_sets:
        verdict = VERDICT_INCOMPATIBLE
    elif undeterminable or modules_without_frames:
        verdict = VERDICT_INSUFFICIENT
    else:
        verdict = VERDICT_COMPATIBLE

    observations_summary = {
        name: [
            {
                "build_id": build_id,
                "frames_total": len(frames),
                "observed_in": frames[:OBSERVED_IN_LIMIT],
                "observed_in_truncated": len(frames) > OBSERVED_IN_LIMIT,
            }
            for build_id, frames in sorted(observations[name].items())
        ]
        for name in checked_modules
    }

    evaluation = {
        "checked_modules": checked_modules,
        "sets_total": len(manifest_sets),
        "compatible_sets": compatible_sets,
        "excluded_sets": excluded_sets,
        "observations": observations_summary,
        "modules_without_located_frames": modules_without_frames,
    }
    return verdict, evaluation


def verdict_message(
    verdict: str,
    compatible_sets: Sequence[str],
    undeterminable_count: int,
    modules_without_frames: Sequence[str],
) -> str:
    if verdict == VERDICT_INCOMPATIBLE:
        return "没有一套清单与所有已定位的待查模块构建相符：进程混装了不相容的模块"
    if verdict == VERDICT_INSUFFICIENT:
        parts: List[str] = []
        if undeterminable_count:
            parts.append(f"{undeterminable_count} 个栈帧无法确定模块名")
        if modules_without_frames:
            parts.append("待查模块 " + "、".join(modules_without_frames) + " 没有已定位的栈帧")
        return f"仍有相容清单 {list(compatible_sets)}，但" + "；".join(parts) + "，证据不足"
    return f"所有已定位的待查模块构建与清单 {list(compatible_sets)} 相符，证据完整"
