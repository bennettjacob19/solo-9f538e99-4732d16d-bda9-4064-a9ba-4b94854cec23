#!/usr/bin/env python3
"""端到端自测：对运行中的崩溃归组服务跑完整业务场景。

只用 Python 标准库，可在宿主机直接运行，也可对 Docker Compose 暴露的端口运行：

    python3 scripts/self_test.py http://127.0.0.1:8000

覆盖需求与交付要求的全部关键路径：
  1. 同号同内容幂等只计一次；同号内容冲突 409 退回；
  2. 装载表按进程启动标识提交，修订号单调；迟到旧表 409 且不覆盖新版；
  3. 换基址（ASLR）：绝对地址不同、Build ID+偏移整串相同 → 同组；
  4. 不同构建：偏移相同、Build ID 不同 → 不同组；
  5. 定位不全（无表 / 帧在区间外）→ unresolved 单列并给逐帧原因；
  6. 更正装载表（新修订）生效后，报告从 unresolved 移入正确组；
  7. 单次 /api/groups 响应内分组、清单、计数自洽，重复查询状态指纹一致；
  8. 混装核查：发布清单整批更换（校验失败继续用原清单）、不相容逐套证据、
     证据不足、补表改判、只换清单的复查沿用上次的栈帧定位结果；
  9. 并发：上报/改表/换清单与核查并行，每次核查基于同一快照、判定结构合法。

每次运行使用唯一 ID 后缀；归组本身是内容寻址的（不同运行的同签名报告会
按设计合并），因此本脚本的场景断言一律按本次 RUN 前缀过滤出自己的 5 份报告，
同时对服务返回的原始全量响应做全局自洽校验——可对同一个持久化数据库重复执行。
退出码 0 = 全部断言通过；1 = 存在失败。
"""
from __future__ import annotations

import json
import sys
import time
import uuid
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8000"

# ---- 固定的构建标识与地址场景（逻辑偏移在各进程间保持一致） ----
BUILD_A = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"   # 构建 A（应用）
BUILD_B = "b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"   # 构建 B（应用，不同构建）
BUILD_LIBC = "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"  # 公共 libc

APP_OFF = 0x123
LIBC_OFF = 0x1234

BASE1_APP = 0x555555554000   # 进程 P1 的应用基址
BASE1_LIBC = 0x7F0000000000  # 进程 P1 的 libc 基址
BASE2_APP = 0x555555556000   # 进程 P2：ASLR 换基址后的应用基址
BASE2_LIBC = 0x7F1111110000  # 进程 P2：换基址后的 libc 基址

CORR_LIBC_BASE = 0x7F2222220000
CORR_APP_NEW_BASE = 0x555555560000  # 更正表中的正确应用基址
CORR_R4_APP_ADDR = CORR_APP_NEW_BASE + APP_OFF   # 0x555555560123
CORR_R4_LIBC_ADDR = CORR_LIBC_BASE + LIBC_OFF    # 0x7f2222221234

RUN = time.strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6]
RUN_REPORT_PREFIX = f"R-{RUN}-"

P_BASE1 = f"P-{RUN}-base1"
P_BASE2 = f"P-{RUN}-base2"
P_BUILD2 = f"P-{RUN}-build2"
P_CORR = f"P-{RUN}-corr"
P_UNKNOWN = f"P-{RUN}-unknown"
P_STALE = f"P-{RUN}-stale"

R1 = f"R-{RUN}-1-base1"
R2 = f"R-{RUN}-2-base2"
R3 = f"R-{RUN}-3-buildB"
R4 = f"R-{RUN}-4-correct"
R5 = f"R-{RUN}-5-notable"

EXPECTED_SIG_A = [[BUILD_A, APP_OFF], [BUILD_LIBC, LIBC_OFF]]
EXPECTED_SIG_B = [[BUILD_B, APP_OFF], [BUILD_LIBC, LIBC_OFF]]
ALL_RUN_PIDS = {P_BASE1, P_BASE2, P_BUILD2, P_CORR, P_UNKNOWN, P_STALE}

checks: List[Tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    checks.append((name, bool(cond), detail))
    flag = "PASS" if cond else "FAIL"
    print(f"  [{flag}] {name}" + (f"  -- {detail}" if detail and not cond else ""))


def call(method: str, path: str, body: Optional[dict] = None,
         base: str = BASE) -> Tuple[int, Any]:
    url = base + path
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return exc.code, parsed


def raw_get(path: str) -> Tuple[int, str]:
    with urllib.request.urlopen(BASE + path, timeout=15) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def module(build_id: str, base: int, size: int, name: str) -> dict:
    return {"name": name, "build_id": build_id, "base": hex(base),
            "start": hex(base), "end": hex(base + size)}


def map_body(pid: str, revision: int, modules: List[dict]) -> dict:
    return {"process_start_id": pid, "revision": revision, "modules": modules}


def report_body(rid: str, pid: str, frames: List[int]) -> dict:
    return {"report_id": rid, "process_start_id": pid,
            "frames": [hex(f) for f in frames]}  # 故意用十六进制字符串提交


def sig_pairs(group: dict) -> List[List[Any]]:
    return [[f["build_id"], f["offset"]] for f in group["signature"]]


def find_group(groups: List[dict], expected_sig: List[List[Any]]) -> Optional[dict]:
    for g in groups:
        if sig_pairs(g) == expected_sig:
            return g
    return None


def scope_to_run(resp: dict) -> Tuple[List[dict], List[dict], dict]:
    """从全局 /api/groups 响应中切出本次 RUN 的场景视图。

    同签名组会跨运行合并，因此把每组的报告清单过滤为本轮 ID 并重算计数，
    保证本脚本的精确断言不受库里其它数据影响。
    """
    groups: List[dict] = []
    for g in resp.get("groups", []):
        my_reports = [r for r in g.get("reports", [])
                      if r["report_id"].startswith(RUN_REPORT_PREFIX)]
        if my_reports:
            gg = dict(g)
            gg["reports"] = my_reports
            gg["report_count"] = len(my_reports)
            groups.append(gg)
    unresolved = [u for u in resp.get("unresolved", [])
                  if u["report_id"].startswith(RUN_REPORT_PREFIX)]
    summary = {
        "reports_total": 5,
        "resolved_reports": sum(g["report_count"] for g in groups),
        "unresolved_reports": len(unresolved),
        "groups": len(groups),
    }
    return groups, unresolved, summary


def check_global_self_consistency(resp: dict) -> None:
    """校验原始全量响应里 分组/清单/计数 同源自洽。"""
    raw_groups = resp.get("groups", [])
    raw_unresolved = resp.get("unresolved", [])
    raw_summary = resp.get("summary", {})
    ok = all(g["report_count"] == len(g["reports"]) for g in raw_groups)
    ok &= sum(g["report_count"] for g in raw_groups) == raw_summary.get("resolved_reports")
    ok &= len(raw_unresolved) == raw_summary.get("unresolved_reports")
    ok &= raw_summary.get("reports_total") == (
        raw_summary.get("resolved_reports", 0) + raw_summary.get("unresolved_reports", 0))
    check("同一状态自洽：每组 count==清单长度，计数合计与 summary 一致", ok,
          f"summary={raw_summary}")


def section(title: str) -> None:
    print(f"\n=== {title} ===")


def print_grouping(groups: List[dict], unresolved: List[dict]) -> None:
    print("\n  ── 本次运行的归组快照（按 RUN 过滤）──")
    for g in groups:
        sig = " -> ".join(f"{bid[:8]}…+0x{off:x}" for bid, off in sig_pairs(g))
        print(f"  {g['group_id']}  count={g['report_count']}  sig=[{sig}]")
        for r in g["reports"]:
            print(f"      - {r['report_id']} @ {r['process_start_id']}  "
                  f"frames={','.join(r['frames_hex'])}")
    for u in unresolved:
        print(f"  UNRESOLVED {u['report_id']} @ {u['process_start_id']} "
              f"reason={u['reason']} missing="
              f"{[m['frame_index'] for m in u['missing_frames']]}")


def main() -> int:
    print(f"目标服务: {BASE}")
    print(f"本次运行 ID 后缀: {RUN}")

    # ---------- 0. 服务与 /docs ----------
    section("0. 健康检查与 /docs")
    status, health = call("GET", "/healthz")
    check("GET /healthz 200 且 status=ok", status == 200 and health.get("status") == "ok",
          f"status={status} body={health}")
    try:
        docs_status, docs_html = raw_get("/docs")
        check("GET /docs 返回 Swagger UI", docs_status == 200 and "swagger" in docs_html.lower(),
              f"status={docs_status}")
    except Exception as exc:  # noqa: BLE001
        check("GET /docs 返回 Swagger UI", False, repr(exc))
    status, spec = call("GET", "/openapi.json")
    check("OpenAPI 含全部核心路径",
          status == 200 and all(p in spec.get("paths", {}) for p in
                                ["/api/reports", "/api/maps", "/api/groups",
                                 "/api/manifest", "/api/compat-check/{process_start_id}",
                                 "/healthz"]),
          f"status={status}")

    # ---------- 1. 提交初始装载表 ----------
    section("1. 提交各进程启动标识的装载表（revision=1）")
    initial_maps = [
        (P_BASE1, map_body(P_BASE1, 1, [
            module(BUILD_A, BASE1_APP, 0x4000, "app"),
            module(BUILD_LIBC, BASE1_LIBC, 0x29000, "libc.so.6"),
        ])),
        (P_BASE2, map_body(P_BASE2, 1, [
            module(BUILD_A, BASE2_APP, 0x4000, "app"),
            module(BUILD_LIBC, BASE2_LIBC, 0x29000, "libc.so.6"),
        ])),
        (P_BUILD2, map_body(P_BUILD2, 1, [
            module(BUILD_B, BASE1_APP, 0x4000, "app"),   # 同地址、不同 Build ID
            module(BUILD_LIBC, BASE1_LIBC, 0x29000, "libc.so.6"),
        ])),
        (P_CORR, map_body(P_CORR, 1, [
            # 旧/错表：app 区间 [0x555555554000,0x555555558000) 不覆盖 R4 的 0x555555560123
            module(BUILD_A, 0x555555554000, 0x4000, "app"),
            module(BUILD_LIBC, CORR_LIBC_BASE, 0x9000, "libc.so.6"),
        ])),
    ]
    for pid, body in initial_maps:
        status, data = call("POST", "/api/maps", body)
        check(f"装载表 {pid[-12:]} rev1 接收", status == 201 and data.get("status") == "accepted",
              f"status={status} body={data}")

    # P_STALE：先有 rev2 新版，稍后用迟到的 rev1 测试旧表拒绝
    stale_rev2 = map_body(P_STALE, 2, [module(BUILD_A, 0x500000000000, 0x4000, "app")])
    status, data = call("POST", "/api/maps", stale_rev2)
    check("P_STALE 先提交 rev2 新版", status == 201, f"status={status} body={data}")

    # ---------- 2. 提交报告 ----------
    section("2. 提交崩溃报告（帧地址一律用十六进制字符串）")
    reports = [
        (R1, P_BASE1, [BASE1_APP + APP_OFF, BASE1_LIBC + LIBC_OFF]),
        (R2, P_BASE2, [BASE2_APP + APP_OFF, BASE2_LIBC + LIBC_OFF]),
        (R3, P_BUILD2, [BASE1_APP + APP_OFF, BASE1_LIBC + LIBC_OFF]),
        (R4, P_CORR, [CORR_R4_APP_ADDR, CORR_R4_LIBC_ADDR]),
        (R5, P_UNKNOWN, [0x7F9999999000]),
    ]
    for rid, pid, frames in reports:
        status, data = call("POST", "/api/reports", report_body(rid, pid, frames))
        check(f"报告 {rid[-16:]} 接收", status == 201 and data.get("status") == "accepted",
              f"status={status} body={data}")

    # ---------- 3. 首次归组：换基址 / 不同构建 / 定位不全 ----------
    section("3. 首次 GET /api/groups：换基址同组、不同构建分组、定位不全单列")
    status, groups_resp = call("GET", "/api/groups")
    check("GET /api/groups 200", status == 200, f"status={status}")
    fp_before = groups_resp.get("state_fingerprint")
    check_global_self_consistency(groups_resp)
    groups, unresolved, summary = scope_to_run(groups_resp)

    check("本运行汇总计数 total=5 / groups=2 / resolved=3 / unresolved=2",
          summary == {"reports_total": 5, "resolved_reports": 3,
                      "unresolved_reports": 2, "groups": 2},
          f"scoped_summary={summary}")

    g_a = find_group(groups, EXPECTED_SIG_A)
    check("换基址：R1(P1) 与 R2(P2，ASLR 基址不同) 整串相同归入同一组",
          g_a is not None and {r["report_id"] for r in g_a["reports"]} == {R1, R2}
          and g_a["report_count"] == 2,
          f"groupA={json.dumps(g_a, ensure_ascii=False)[:400] if g_a else None}")

    g_b = find_group(groups, EXPECTED_SIG_B)
    check("不同构建：R3 的 app Build ID=B 与 A 串偏移相同但分到不同组",
          g_b is not None and [r["report_id"] for r in g_b["reports"]] == [R3]
          and g_b["report_count"] == 1,
          f"groupB={json.dumps(g_b, ensure_ascii=False)[:400] if g_b else None}")

    un_ids = {u["report_id"] for u in unresolved}
    check("定位不全单列：R4（旧错表）与 R5（无装载表）进入 unresolved",
          un_ids == {R4, R5}, f"unresolved={un_ids}")
    r4u = next((u for u in unresolved if u["report_id"] == R4), None)
    check("R4 逐帧原因：第 0 帧 address_outside_load_interval",
          r4u is not None and len(r4u.get("missing_frames", [])) == 1
          and r4u["missing_frames"][0]["frame_index"] == 0
          and r4u["missing_frames"][0]["reason"] == "address_outside_load_interval",
          f"r4={json.dumps(r4u, ensure_ascii=False)[:500] if r4u else None}")
    r5u = next((u for u in unresolved if u["report_id"] == R5), None)
    check("R5 原因：no_load_table",
          r5u is not None and r5u.get("reason") == "no_load_table", f"r5={r5u}")

    # 重复查询（无写入）指纹与内容一致
    status, groups_resp2 = call("GET", "/api/groups")
    check("无写入时重复查询状态指纹不变（同源快照）",
          status == 200 and groups_resp2.get("state_fingerprint") == fp_before
          and bool(fp_before),
          f"fp1={fp_before} fp2={groups_resp2.get('state_fingerprint')}")
    print_grouping(groups, unresolved)

    # ---------- 4. 幂等与内容冲突 ----------
    section("4. 同号同内容幂等；同号内容冲突退回；同修订号异内容冲突")
    # 用十进制 int 与十六进制字符串混合重放 R1（规范化后内容相同）
    status, data = call("POST", "/api/reports", {
        "report_id": R1, "process_start_id": P_BASE1,
        "frames": [BASE1_APP + APP_OFF, "0x7f0000001234"],
    })
    check("R1 同号同内容（不同地址写法）重放 → 200 duplicate",
          status == 200 and data.get("status") == "duplicate", f"status={status} data={data}")

    status, data = call("POST", "/api/maps", initial_maps[0][1])
    check("P_BASE1 rev1 同内容重放 → 200 duplicate",
          status == 200 and data.get("status") == "duplicate", f"status={status} data={data}")

    status, data = call("POST", "/api/reports", report_body(
        R1, P_BASE1, [BASE1_APP + APP_OFF + 1, BASE1_LIBC + LIBC_OFF]))
    check("R1 同号但帧内容不同 → 409 report_content_conflict",
          status == 409 and data.get("error", {}).get("code") == "report_content_conflict",
          f"status={status} data={data}")

    conflicting_map = map_body(P_CORR, 1, [
        module(BUILD_A, 0x555555554000, 0x5000, "app"),  # 区间长度变了 → 内容不同
        module(BUILD_LIBC, CORR_LIBC_BASE, 0x9000, "libc.so.6"),
    ])
    status, data = call("POST", "/api/maps", conflicting_map)
    check("P_CORR rev1 同修订号不同内容 → 409 map_revision_conflict",
          status == 409 and data.get("error", {}).get("code") == "map_revision_conflict",
          f"status={status} data={data}")

    status, after_conflict = call("GET", "/api/groups")
    ac_groups, _ac_un, ac_sum = scope_to_run(after_conflict)
    g_a_now = find_group(ac_groups, EXPECTED_SIG_A)
    r1_in_group = next((r for g in ac_groups for r in g["reports"] if r["report_id"] == R1), None)
    check("冲突退回后本运行状态不变：5 份仍在、A 组仍 2 份、R1 原始帧未被篡改",
          ac_sum == {"reports_total": 5, "resolved_reports": 3,
                     "unresolved_reports": 2, "groups": 2}
          and g_a_now is not None and g_a_now["report_count"] == 2
          and r1_in_group is not None
          and r1_in_group["frames"] == [BASE1_APP + APP_OFF, BASE1_LIBC + LIBC_OFF],
          f"scoped_summary={ac_sum}")
    check("冲突退回后状态指纹不变",
          bool(fp_before) and after_conflict.get("state_fingerprint") == fp_before,
          f"fp={after_conflict.get('state_fingerprint')} vs {fp_before}")

    # ---------- 5. 更正生效 → 移组 ----------
    section("5. 提交 P_CORR 修订号 2 的更正装载表 → R4 移组")
    corrected = map_body(P_CORR, 2, [
        module(BUILD_A, CORR_APP_NEW_BASE, 0x4000, "app"),  # 正确区间/基址，Build A
        module(BUILD_LIBC, CORR_LIBC_BASE, 0x9000, "libc.so.6"),
    ])
    status, data = call("POST", "/api/maps", corrected)
    check("P_CORR rev2 更正表接收并生效",
          status == 201 and data.get("status") == "accepted" and data.get("current_revision") == 2,
          f"status={status} data={data}")

    status, mcur = call("GET", f"/api/maps/{P_CORR}")
    cur_modules = {m["name"]: m for m in mcur.get("current", {}).get("modules", [])}
    check("GET 装载表当前修订=2 且 app 基址已更正",
          status == 200 and mcur.get("current", {}).get("revision") == 2
          and cur_modules.get("app", {}).get("base") == CORR_APP_NEW_BASE,
          f"status={status} body={mcur}")

    status, corrected_resp = call("GET", "/api/groups")
    fp_after = corrected_resp.get("state_fingerprint")
    check_global_self_consistency(corrected_resp)
    groups5, un5, sum5 = scope_to_run(corrected_resp)
    check("更正后状态指纹变化（新表已进入同一状态）",
          bool(fp_before) and fp_after != fp_before, f"before={fp_before} after={fp_after}")
    check("更正后本运行计数：total=5 / groups=2 / resolved=4 / unresolved=1",
          sum5 == {"reports_total": 5, "resolved_reports": 4,
                   "unresolved_reports": 1, "groups": 2}, f"scoped_summary={sum5}")

    g_a2 = find_group(groups5, EXPECTED_SIG_A)
    check("更正移组：R4 已从 unresolved 移入 A 组，A 组清单={R1,R2,R4}、count=3",
          g_a2 is not None and {r["report_id"] for r in g_a2["reports"]} == {R1, R2, R4}
          and g_a2["report_count"] == 3,
          f"groupA={json.dumps(g_a2, ensure_ascii=False)[:600] if g_a2 else None}")
    un_ids2 = {u["report_id"] for u in un5}
    check("更正后本运行 unresolved 仅剩 R5", un_ids2 == {R5}, f"unresolved={un_ids2}")
    r4_after = next((r for g in groups5 for r in g["reports"] if r["report_id"] == R4), None)
    check("R4 在新表下解析偏移正确（app +0x123 / libc +0x1234）",
          r4_after is not None
          and [[f["build_id"], f["offset"]] for f in r4_after["resolved_frames"]] == EXPECTED_SIG_A,
          f"r4={json.dumps(r4_after, ensure_ascii=False)[:500] if r4_after else None}")
    print_grouping(groups5, un5)

    # ---------- 6. 迟到旧表防护 ----------
    section("6. 迟到旧表不能覆盖新版（含历史版本重放）")
    old_rev1 = map_body(P_STALE, 1, [module(BUILD_A, 0x400000000000, 0x4000, "app")])
    status, data = call("POST", "/api/maps", old_rev1)
    check("P_STALE 迟到的 rev1（当前已是 rev2）→ 409 stale_revision",
          status == 409 and data.get("error", {}).get("code") == "stale_revision"
          and data["error"]["details"].get("current_revision") == 2
          and data["error"]["details"].get("submitted_revision") == 1,
          f"status={status} data={data}")
    status, mstale = call("GET", f"/api/maps/{P_STALE}")
    check("被拒旧表未覆盖：P_STALE 当前仍是 rev2",
          mstale.get("current", {}).get("revision") == 2
          and mstale["current"]["modules"][0]["base"] == 0x500000000000,
          f"body={mstale}")

    # 重放 P_CORR 已存在的 rev1 原始内容：幂等 duplicate，但当前版本不得回退
    status, data = call("POST", "/api/maps", initial_maps[3][1])
    check("P_CORR 历史 rev1 原样重放 → 200 duplicate（不回退当前版本）",
          status == 200 and data.get("status") == "duplicate", f"status={status} data={data}")
    status, mcorr = call("GET", f"/api/maps/{P_CORR}")
    check("重放旧版后 P_CORR 当前仍是 rev2 更正表",
          mcorr.get("current", {}).get("revision") == 2
          and mcorr["current"]["modules"][0]["base"] == CORR_APP_NEW_BASE, f"body={mcorr}")
    status, regroups = call("GET", "/api/groups")
    g6_groups, _g6_un, _g6_sum = scope_to_run(regroups)
    g_a3 = find_group(g6_groups, EXPECTED_SIG_A)
    check("旧版重放后归组仍为更正后的状态（本运行 R4 留在 A 组 count=3、指纹不变）",
          g_a3 is not None and g_a3["report_count"] == 3
          and regroups.get("state_fingerprint") == fp_after,
          f"fp={regroups.get('state_fingerprint')} after={fp_after}")

    status, data = call("POST", "/api/maps", corrected)
    check("P_CORR rev2 同内容重放 → 200 duplicate",
          status == 200 and data.get("status") == "duplicate", f"status={status} data={data}")
    status, data = call("POST", "/api/maps", map_body(P_CORR, 2, [
        module(BUILD_A, CORR_APP_NEW_BASE, 0x4100, "app"),  # 同 rev2 不同内容
        module(BUILD_LIBC, CORR_LIBC_BASE, 0x9000, "libc.so.6"),
    ]))
    check("P_CORR rev2 同修订号异内容 → 409 map_revision_conflict",
          status == 409 and data.get("error", {}).get("code") == "map_revision_conflict",
          f"status={status} data={data}")

    # ---------- 7. 其它接口与校验 ----------
    section("7. 输入校验与辅助查询")
    status, data = call("POST", "/api/reports", {
        "report_id": f"R-{RUN}-bad", "process_start_id": P_BASE1,
        "frames": ["0xZZZ"],
    })
    check("非法栈帧地址 → 422 validation_error（错误体可 JSON 序列化）",
          status == 422 and data.get("error", {}).get("code") == "validation_error"
          and bool(data["error"]["details"]["errors"]),
          f"status={status} data={str(data)[:300]}")
    status, data = call("GET", f"/api/maps/{P_UNKNOWN}")
    check("无装载表进程查询 → 404 map_not_found",
          status == 404 and data.get("error", {}).get("code") == "map_not_found",
          f"status={status} data={data}")
    status, data = call("GET", f"/api/reports?process_start_id={P_BASE1}")
    check("GET /api/reports 按进程过滤 → 恰有 R1",
          status == 200 and data.get("count") == 1
          and data["reports"][0]["report_id"] == R1, f"status={status} data={str(data)[:300]}")
    status, data = call("GET", "/api/maps")
    listed = {m["process_start_id"]: m["revision"] for m in data.get("maps", [])}
    my_listed = {pid: rev for pid, rev in listed.items() if pid in ALL_RUN_PIDS}
    check("GET /api/maps 含本运行全部有表进程且当前修订正确（corr/stale=2，其余=1）",
          status == 200 and my_listed == {
              P_BASE1: 1, P_BASE2: 1, P_BUILD2: 1, P_CORR: 2, P_STALE: 2},
          f"my_listed={my_listed}")
    status, data = call("GET", f"/api/maps/{P_CORR}?history=true")
    revs = [v["revision"] for v in data.get("history", [])]
    check("装载表历史包含 rev2、rev1（倒序）",
          status == 200 and revs == [2, 1], f"revs={revs}")

    # ---------- 8. 混装核查（发布清单） ----------
    section("8. 混装核查：清单整批更换 / 不相容证据 / 证据不足 / 补表改判 / 只换清单复查")

    BUILD_X = "d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f607"  # 不在任何清单里的构建
    P_MIX = f"P-{RUN}-mix"     # 混装现场：同一进程两个不同构建的 app
    P_FIX = f"P-{RUN}-fix"     # 补表改判
    P_CONC = f"P-{RUN}-conc"   # 并发
    K_MIX1 = f"K-{RUN}-mix1"
    K_MIX2 = f"K-{RUN}-mix2"
    K_FIX = f"K-{RUN}-fix"
    SET1 = f"S1-{RUN}-appA"
    SET2 = f"S2-{RUN}-appB"
    SET3 = f"S3-{RUN}-onlyB"
    SET4 = f"S4-{RUN}-onlyX"

    def manifest_body(sets, note=None):
        body = {"sets": [{"set_id": sid, "modules": mods} for sid, mods in sets]}
        if note is not None:
            body["note"] = note
        return body

    def current_manifest_round():
        s, d = call("GET", "/api/manifest")
        return d.get("current", {}).get("round_id") if s == 200 else None

    M1 = manifest_body([
        (SET1, {"app": BUILD_A, "libc.so.6": BUILD_LIBC}),
        (SET2, {"app": BUILD_B, "libc.so.6": BUILD_LIBC}),
    ], note=f"run {RUN} 首轮清单")

    # 8.1 原清单基线；无清单时核查端点应 404
    round0 = current_manifest_round()
    check("读取原清单基线（全新库为 404，重复运行为上一轮）",
          round0 is None or isinstance(round0, int), f"round0={round0}")
    status, chk = call("GET", f"/api/compat-check/{P_BASE1}")
    if round0 is None:
        check("无清单时核查 → 404 manifest_not_found",
              status == 404 and chk.get("error", {}).get("code") == "manifest_not_found",
              f"status={status} body={chk}")
    else:
        check("已有清单时核查端点可用（沿用上一轮运行的清单）",
              status == 200 and chk.get("verdict") in
              ("compatible", "incompatible", "insufficient_evidence"),
              f"status={status} verdict={chk.get('verdict')}")

    # 8.2 校验失败继续用原清单
    bad_names = {"sets": [
        {"set_id": "bad-1", "modules": {"app": BUILD_A}},
        {"set_id": "bad-2", "modules": {"app": BUILD_A, "libc.so.6": BUILD_LIBC}},
    ]}
    status, data = call("PUT", "/api/manifest", bad_names)
    check("各套待查模块名不一致 → 422 validation_error",
          status == 422 and data.get("error", {}).get("code") == "validation_error",
          f"status={status} data={str(data)[:300]}")
    check("校验失败继续用原清单（轮次不变）", current_manifest_round() == round0,
          f"round={current_manifest_round()} vs {round0}")
    dup_ids = {"sets": [
        {"set_id": "dup", "modules": {"app": BUILD_A}},
        {"set_id": "dup", "modules": {"app": BUILD_B}},
    ]}
    status, data = call("PUT", "/api/manifest", dup_ids)
    check("套号重复 → 422 且轮次仍不变",
          status == 422 and current_manifest_round() == round0,
          f"status={status} round={current_manifest_round()}")

    # 8.3 整批更换为 M1；同内容重放幂等
    status, data = call("PUT", "/api/manifest", M1)
    round1 = data.get("round_id")
    check("整批更换清单 M1 → 201，新轮次生效且模块名批次正确",
          status == 201 and data.get("status") == "accepted" and isinstance(round1, int)
          and (round0 is None or round1 > round0)
          and data.get("module_names") == ["app", "libc.so.6"],
          f"status={status} data={data}")
    status, data = call("PUT", "/api/manifest", M1)
    check("同内容清单重放 → 200 duplicate 且不新增轮次",
          status == 200 and data.get("status") == "duplicate" and data.get("round_id") == round1
          and current_manifest_round() == round1,
          f"status={status} data={data}")
    status, cur = call("GET", "/api/manifest")
    check("GET /api/manifest 当前轮次与套号正确",
          status == 200 and cur["current"]["round_id"] == round1
          and {s["set_id"] for s in cur["current"]["sets"]} == {SET1, SET2},
          f"status={status} current={str(cur.get('current'))[:200]}")

    # 8.4 混装现场：P_MIX 同一进程出现两个不同构建的 app → 不相容，逐套给出证据
    MIX_APP1, MIX_APP2, MIX_LIBC = 0x600000000000, 0x600000100000, 0x7F3333330000
    status, data = call("POST", "/api/maps", map_body(P_MIX, 1, [
        module(BUILD_A, MIX_APP1, 0x4000, "app"),
        module(BUILD_B, MIX_APP2, 0x4000, "app"),   # 同名 app、不同构建：混装现场
        module(BUILD_LIBC, MIX_LIBC, 0x29000, "libc.so.6"),
    ]))
    check("P_MIX 装载表（两个不同构建的 app）接收", status == 201, f"status={status} data={data}")
    for rid, app_base in ((K_MIX1, MIX_APP1), (K_MIX2, MIX_APP2)):
        status, data = call("POST", "/api/reports",
                            report_body(rid, P_MIX, [app_base + APP_OFF, MIX_LIBC + LIBC_OFF]))
        check(f"报告 {rid} 接收", status == 201, f"status={status} data={data}")

    status, chk = call("GET", f"/api/compat-check/{P_MIX}")
    excl = {e["set_id"]: e for e in chk.get("evaluation", {}).get("excluded_sets", [])}
    check("混装核查：P_MIX 判不相容（没有一套清单与所有已定位构建相符）",
          status == 200 and chk.get("verdict") == "incompatible"
          and chk.get("verdict_label") == "不相容"
          and chk.get("evaluation", {}).get("compatible_sets") == [],
          f"status={status} verdict={chk.get('verdict')} body={str(chk)[:300]}")
    check("每套清单都给出能排除它的报告号和帧序号",
          set(excl) == {SET1, SET2}
          and any(ev["report_id"] == K_MIX2 and ev["frame_index"] == 0
                  and ev["module_name"] == "app" and ev["observed_build_id"] == BUILD_B
                  for ev in excl[SET1]["excluded_by"])
          and any(ev["report_id"] == K_MIX1 and ev["frame_index"] == 0
                  and ev["module_name"] == "app" and ev["observed_build_id"] == BUILD_A
                  for ev in excl[SET2]["excluded_by"]),
          f"excluded={str(excl)[:400]}")
    mix_fp = chk.get("location", {}).get("fingerprint")
    check("首次核查定位结果未命中缓存",
          chk.get("location", {}).get("reused_from_cache") is False
          and chk.get("snapshot", {}).get("manifest_round") == round1
          and bool(mix_fp),
          f"location={str(chk.get('location'))[:200]}")
    status, chk2 = call("GET", f"/api/compat-check/{P_MIX}")
    check("状态未变复查：沿用上次的栈帧定位结果（缓存命中、指纹一致、判定不变）",
          status == 200 and chk2.get("location", {}).get("reused_from_cache") is True
          and chk2.get("location", {}).get("fingerprint") == mix_fp
          and chk2.get("verdict") == "incompatible",
          f"reused={chk2.get('location', {}).get('reused_from_cache')}")

    # 8.5 符合：P_BASE1 的 app=A/libc=C 与 S1 相符
    status, chk = call("GET", f"/api/compat-check/{P_BASE1}")
    base1_fp = chk.get("location", {}).get("fingerprint")
    check("P_BASE1 符合清单 S1（证据完整）",
          status == 200 and chk.get("verdict") == "compatible"
          and chk.get("verdict_label") == "符合"
          and chk.get("evaluation", {}).get("compatible_sets") == [SET1],
          f"status={status} verdict={chk.get('verdict')} eval={str(chk.get('evaluation'))[:300]}")
    check("P_BASE1 的 S2 被 R1 第 0 帧排除（证据含观测/期望 Build ID）",
          any(ev["report_id"] == R1 and ev["frame_index"] == 0
              and ev["observed_build_id"] == BUILD_A and ev["expected_build_id"] == BUILD_B
              for e in chk.get("evaluation", {}).get("excluded_sets", []) if e["set_id"] == SET2
              for ev in e["excluded_by"]),
          f"excluded={str(chk.get('evaluation', {}).get('excluded_sets'))[:300]}")

    # 8.6 证据不足：无装载表的进程
    status, chk = call("GET", f"/api/compat-check/{P_UNKNOWN}")
    check("无装载表进程 → 证据不足",
          status == 200 and chk.get("verdict") == "insufficient_evidence"
          and chk.get("verdict_label") == "证据不足",
          f"status={status} verdict={chk.get('verdict')}")
    check("证据不足明细：全部待查模块无已定位帧 + 帧无法确定模块名",
          chk.get("evaluation", {}).get("modules_without_located_frames") == ["app", "libc.so.6"]
          and any(f["report_id"] == R5 and f["frame_index"] == 0 and f["reason"] == "no_load_table"
                  for f in chk.get("location", {}).get("undeterminable_frames", [])),
          f"eval={str(chk.get('evaluation'))[:200]} undet={str(chk.get('location', {}).get('undeterminable_frames'))[:200]}")

    # 8.7 补表改判：先无表（证据不足），补交装载表后符合
    FIX_APP, FIX_LIBC = 0x700000000000, 0x7F4444440000
    status, data = call("POST", "/api/reports",
                        report_body(K_FIX, P_FIX, [FIX_APP + APP_OFF, FIX_LIBC + LIBC_OFF]))
    check("P_FIX 报告接收（此时无装载表）", status == 201, f"status={status} data={data}")
    status, chk = call("GET", f"/api/compat-check/{P_FIX}")
    check("补表前：P_FIX 证据不足",
          status == 200 and chk.get("verdict") == "insufficient_evidence",
          f"status={status} verdict={chk.get('verdict')}")
    status, data = call("POST", "/api/maps", map_body(P_FIX, 1, [
        module(BUILD_A, FIX_APP, 0x4000, "app"),
        module(BUILD_LIBC, FIX_LIBC, 0x29000, "libc.so.6"),
    ]))
    check("补交 P_FIX 装载表 rev1", status == 201, f"status={status} data={data}")
    status, chk = call("GET", f"/api/compat-check/{P_FIX}")
    check("补表改判：P_FIX 变为符合（指纹变化→重新定位，未用缓存）",
          status == 200 and chk.get("verdict") == "compatible"
          and chk.get("location", {}).get("reused_from_cache") is False
          and chk.get("evaluation", {}).get("compatible_sets") == [SET1],
          f"status={status} verdict={chk.get('verdict')} reused={chk.get('location', {}).get('reused_from_cache')}")

    # 8.8 只换清单的复查：报告与装载表未动，复查沿用上次定位结果，按新清单改判
    M2 = manifest_body([
        (SET3, {"app": BUILD_B, "libc.so.6": BUILD_LIBC}),
        (SET4, {"app": BUILD_X, "libc.so.6": BUILD_LIBC}),
    ], note=f"run {RUN} 次轮：不再允许 app=A")
    status, data = call("PUT", "/api/manifest", M2)
    round2 = data.get("round_id")
    check("整批更换为 M2（只允许 app=B/X）→ 新轮次",
          status == 201 and isinstance(round2, int) and round2 > round1,
          f"status={status} round2={round2}")
    status, chk = call("GET", f"/api/compat-check/{P_BASE1}")
    check("只换清单的复查：沿用上次的栈帧定位结果（缓存命中、指纹不变）",
          status == 200 and chk.get("location", {}).get("reused_from_cache") is True
          and chk.get("location", {}).get("fingerprint") == base1_fp,
          f"reused={chk.get('location', {}).get('reused_from_cache')} fp={chk.get('location', {}).get('fingerprint')}")
    check("只换清单的复查：按新清单改判不相容，每套证据仍指向 R1 第 0 帧",
          chk.get("verdict") == "incompatible"
          and chk.get("snapshot", {}).get("manifest_round") == round2
          and len(chk.get("evaluation", {}).get("excluded_sets", [])) == 2
          and all(any(ev["report_id"] == R1 and ev["frame_index"] == 0 for ev in e["excluded_by"])
                  for e in chk.get("evaluation", {}).get("excluded_sets", [])),
          f"verdict={chk.get('verdict')} excluded={str(chk.get('evaluation', {}).get('excluded_sets'))[:300]}")

    # 8.9 换回与 M1 相同内容的清单（新轮次）→ P_BASE1 恢复符合
    M3 = manifest_body([
        (SET1, {"app": BUILD_A, "libc.so.6": BUILD_LIBC}),
        (SET2, {"app": BUILD_B, "libc.so.6": BUILD_LIBC}),
    ], note=f"run {RUN} 恢复首轮清单内容")
    status, data = call("PUT", "/api/manifest", M3)
    round3 = data.get("round_id")
    check("换回首轮清单内容 → 新轮次（历史轮次保留）",
          status == 201 and isinstance(round3, int) and round3 > round2,
          f"status={status} round3={round3}")
    status, chk = call("GET", f"/api/compat-check/{P_BASE1}")
    check("恢复清单后 P_BASE1 再次符合（仍命中缓存）",
          status == 200 and chk.get("verdict") == "compatible"
          and chk.get("location", {}).get("reused_from_cache") is True
          and chk.get("snapshot", {}).get("manifest_round") == round3,
          f"verdict={chk.get('verdict')}")
    status, hist = call("GET", "/api/manifest?history=true")
    hist_rounds = [h["round_id"] for h in hist.get("history", [])]
    check("清单历史含本轮全部轮次（倒序，含 M1/M2/M3）",
          status == 200 and all(r in hist_rounds for r in (round1, round2, round3))
          and hist_rounds == sorted(hist_rounds, reverse=True),
          f"rounds={hist_rounds}")

    # ---------- 9. 并发：上报/改表/换清单与核查并行 ----------
    section("9. 并发：上报、改表、换清单与核查并行，每次核查基于同一快照")
    import threading

    CONC_APP, CONC_LIBC = 0x710000000000, 0x7F5555550000
    CONC_SET_A, CONC_SET_B = f"CONC-A-{RUN}", f"CONC-B-{RUN}"
    call("POST", "/api/maps", map_body(P_CONC, 1, [
        module(BUILD_A, CONC_APP, 0x4000, "app"),
        module(BUILD_LIBC, CONC_LIBC, 0x29000, "libc.so.6"),
    ]))
    call("POST", "/api/reports",
         report_body(f"K-{RUN}-conc-0", P_CONC, [CONC_APP + APP_OFF, CONC_LIBC + LIBC_OFF]))

    conc_errors: List[str] = []
    conc_verdicts: List[str] = []

    def conc_reports():
        for i in range(1, 6):
            s, d = call("POST", "/api/reports",
                        report_body(f"K-{RUN}-conc-{i}", P_CONC,
                                    [CONC_APP + APP_OFF + i, CONC_LIBC + LIBC_OFF]))
            if s != 201:
                conc_errors.append(f"report{i}: HTTP {s} {str(d)[:120]}")

    def conc_maps():
        for rev in range(2, 7):
            s, d = call("POST", "/api/maps", map_body(P_CONC, rev, [
                module(BUILD_A, CONC_APP, 0x4000 + rev * 0x100, "app"),
                module(BUILD_LIBC, CONC_LIBC, 0x29000, "libc.so.6"),
            ]))
            if s != 201:
                conc_errors.append(f"map rev{rev}: HTTP {s} {str(d)[:120]}")

    def conc_manifest():
        for i in range(4):
            s, d = call("PUT", "/api/manifest", manifest_body([
                (CONC_SET_A, {"app": BUILD_A, "libc.so.6": BUILD_LIBC}),
                (CONC_SET_B, {"app": BUILD_B, "libc.so.6": BUILD_LIBC}),
            ], note=f"conc {RUN} {i}"))
            if s != 201:
                conc_errors.append(f"manifest{i}: HTTP {s} {str(d)[:120]}")

    def conc_checks():
        for _ in range(8):
            s, d = call("GET", f"/api/compat-check/{P_CONC}")
            if s != 200:
                conc_errors.append(f"check: HTTP {s} {str(d)[:120]}")
                continue
            verdict = d.get("verdict")
            evaluation = d.get("evaluation", {})
            snapshot = d.get("snapshot", {})
            if verdict not in ("compatible", "incompatible", "insufficient_evidence"):
                conc_errors.append(f"非法判定: {verdict}")
            if not isinstance(snapshot.get("manifest_round"), int) \
                    or not isinstance(snapshot.get("reports_total"), int):
                conc_errors.append(f"snapshot 结构异常: {snapshot}")
            # 判定与证据自洽：不相容 ⟺ 没有相容套；不相容时每套都有排除证据
            if (verdict == "incompatible") != (evaluation.get("compatible_sets") == []):
                conc_errors.append(f"判定与相容套不一致: {verdict} {evaluation.get('compatible_sets')}")
            if verdict == "incompatible" and not all(
                    e.get("excluded_by") for e in evaluation.get("excluded_sets", [])):
                conc_errors.append("不相容但存在无证据的被排除套")
            conc_verdicts.append(str(verdict))

    threads = [threading.Thread(target=f)
               for f in (conc_reports, conc_maps, conc_manifest, conc_checks, conc_checks)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("并行期间无任何 5xx/异常/结构非法响应", not conc_errors,
          "; ".join(conc_errors[:5]))
    check("两个核查线程共完成 16 次合法判定",
          len(conc_verdicts) == 16, f"got {len(conc_verdicts)}: {conc_verdicts}")

    status, chk = call("GET", f"/api/compat-check/{P_CONC}")
    check("并发落定后 P_CONC 符合（app=A 与末轮清单 CONC-A 相符，证据完整）",
          status == 200 and chk.get("verdict") == "compatible"
          and chk.get("evaluation", {}).get("compatible_sets") == [CONC_SET_A]
          and chk.get("snapshot", {}).get("reports_total") == 6
          and chk.get("snapshot", {}).get("map_revision") == 6,
          f"verdict={chk.get('verdict')} snapshot={chk.get('snapshot')}")

    # ---------- 汇总 ----------
    total = len(checks)
    passed = sum(1 for _, ok, _ in checks if ok)
    print("\n" + "=" * 64)
    print(f"SELF-TEST {BASE} 运行 {RUN}：{passed}/{total} 通过")
    if passed != total:
        print("失败项：")
        for name, ok, detail in checks:
            if not ok:
                print(f"  - {name} {('-- ' + detail) if detail else ''}")
        print("SELF-TEST RESULT: FAIL")
        return 1
    print("SELF-TEST RESULT: PASS（换基址 / 不同构建 / 更正移组 / 混装核查 / 补表改判 / 只换清单复查 / 并发 等全部断言通过）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
