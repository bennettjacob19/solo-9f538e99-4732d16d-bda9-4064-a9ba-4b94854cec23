"""归组核心逻辑的单元测试（不依赖网络/数据库）。

运行：
    python3 -m unittest discover -s tests -t . -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.addressing import parse_address, parse_frames, report_content_hash  # noqa: E402
from app.grouping import (  # noqa: E402
    LoadTable,
    build_groups,
    group_id_for,
    resolve_report,
    signature_key,
)

BUILD_A = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"
BUILD_B = "b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"
BUILD_LIBC = "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"


def table(pid, revision, modules):
    return LoadTable.from_payload(pid, revision, modules)


def mod(build_id, base, start=None, end=None, name=None):
    start = base if start is None else start
    end = base + 0x4000 if end is None else end
    return {"name": name, "build_id": build_id, "base": base, "start": start, "end": end}


class AddressParseTests(unittest.TestCase):
    def test_hex_and_decimal_and_string_forms(self):
        self.assertEqual(parse_address(0x1234), 0x1234)
        self.assertEqual(parse_address("0x555555554123"), 0x555555554123)
        self.assertEqual(parse_address("0XDEADBEEF"), 0xDEADBEEF)
        self.assertEqual(parse_address("4660"), 4660)
        self.assertEqual(parse_frames(["0x10", 16, "0x0010"]), [16, 16, 16])

    def test_reject_bad_and_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_address("not-an-address")
        with self.assertRaises(ValueError):
            parse_address(True)
        with self.assertRaises(ValueError):
            parse_address(1 << 65)


class GroupingTests(unittest.TestCase):
    def setUp(self):
        # 进程 P1：基址 BASE1；P2：不同 ASLR 基址 BASE2，逻辑偏移相同
        self.base1_app = 0x555555554000
        self.base1_libc = 0x7F0000000000
        self.base2_app = 0x555555556000
        self.base2_libc = 0x7F1111110000

        self.tables = {
            "P1": table("P1", 1, [
                mod(BUILD_A, self.base1_app, end=self.base1_app + 0x4000, name="app"),
                mod(BUILD_LIBC, self.base1_libc, end=self.base1_libc + 0x29000, name="libc.so.6"),
            ]),
            "P2": table("P2", 1, [
                mod(BUILD_A, self.base2_app, end=self.base2_app + 0x4000, name="app"),
                mod(BUILD_LIBC, self.base2_libc, end=self.base2_libc + 0x29000, name="libc.so.6"),
            ]),
            "P_BUILD2": table("P_BUILD2", 1, [
                mod(BUILD_B, self.base1_app, end=self.base1_app + 0x4000, name="app"),
                mod(BUILD_LIBC, self.base1_libc, end=self.base1_libc + 0x29000, name="libc.so.6"),
            ]),
            "P_CORR": table("P_CORR", 1, [
                # 错误的旧表：app 区间不覆盖真实帧地址
                mod(BUILD_A, 0x555555554000, end=0x555555558000, name="app"),
                mod(BUILD_LIBC, 0x7F2222220000, end=0x7F2222229000, name="libc.so.6"),
            ]),
            "P_CORR2": table("P_CORR", 2, [
                # 更正后的新表：区间/基址正确
                mod(BUILD_A, 0x555555560000, end=0x555555564000, name="app"),
                mod(BUILD_LIBC, 0x7F2222220000, end=0x7F2222229000, name="libc.so.6"),
            ]),
        }

        self.r1 = {
            "report_id": "R1", "process_start_id": "P1",
            "frames": [self.base1_app + 0x123, self.base1_libc + 0x1234],
            "content_hash": "h1",
        }
        self.r2 = {
            "report_id": "R2", "process_start_id": "P2",
            "frames": [self.base2_app + 0x123, self.base2_libc + 0x1234],
            "content_hash": "h2",
        }
        self.r3 = {
            "report_id": "R3", "process_start_id": "P_BUILD2",
            # 绝对地址与 R1 相同，但进程表声明的 app Build ID 不同
            "frames": [self.base1_app + 0x123, self.base1_libc + 0x1234],
            "content_hash": "h3",
        }
        self.r4 = {
            "report_id": "R4", "process_start_id": "P_CORR",
            "frames": [0x555555560123, 0x7F2222221234],
            "content_hash": "h4",
        }
        self.r5 = {
            "report_id": "R5", "process_start_id": "P_UNKNOWN",
            "frames": [0x7F9999999000],
            "content_hash": "h5",
        }

    def test_base_change_groups_together(self):
        """换基址（ASLR）：绝对地址不同，但 Build ID + 偏移整串相同 → 同组。"""
        res1 = resolve_report("R1", "P1", self.r1["frames"], self.tables)
        res2 = resolve_report("R2", "P2", self.r2["frames"], self.tables)
        self.assertTrue(res1["all_resolved"] and res2["all_resolved"])
        self.assertEqual(signature_key(res1["signature"]), signature_key(res2["signature"]))
        self.assertEqual(group_id_for(res1["signature"]), group_id_for(res2["signature"]))
        # 偏移量确实是相对基址的
        self.assertEqual(res1["signature"][0]["offset"], 0x123)
        self.assertEqual(res2["signature"][0]["offset"], 0x123)
        self.assertEqual(res1["signature"][1]["offset"], 0x1234)

    def test_different_build_separates_groups(self):
        """不同构建：偏移相同但 Build ID 不同 → 不同组。"""
        res1 = resolve_report("R1", "P1", self.r1["frames"], self.tables)
        res3 = resolve_report("R3", "P_BUILD2", self.r3["frames"], self.tables)
        self.assertNotEqual(signature_key(res1["signature"]), signature_key(res3["signature"]))
        self.assertEqual(res3["signature"][0]["build_id"], BUILD_B)

    def test_partial_resolution_goes_unresolved(self):
        """旧错误表下 R4 的 app 帧落在区间外 → 定位不全单列，且给出帧级原因。"""
        result = build_groups([self.r1, self.r2, self.r3, self.r4, self.r5], self.tables)
        unresolved_ids = {u["report_id"] for u in result["unresolved"]}
        self.assertEqual(unresolved_ids, {"R4", "R5"})
        r4_un = next(u for u in result["unresolved"] if u["report_id"] == "R4")
        self.assertEqual(len(r4_un["missing_frames"]), 1)
        self.assertEqual(r4_un["missing_frames"][0]["frame_index"], 0)
        self.assertEqual(r4_un["missing_frames"][0]["reason"], "address_outside_load_interval")
        r5_un = next(u for u in result["unresolved"] if u["report_id"] == "R5")
        self.assertEqual(r5_un["reason"], "no_load_table")
        # 两个完整组：A 串(R1,R2) 与 B 串(R3)
        self.assertEqual(result["summary"]["groups"], 2)
        counts = {g["group_id"]: g["report_count"] for g in result["groups"]}
        g_a = next(g for g in result["groups"] if {r["report_id"] for r in g["reports"]} == {"R1", "R2"})
        g_b = next(g for g in result["groups"] if g["reports"][0]["report_id"] == "R3")
        self.assertEqual(g_a["report_count"], 2)
        self.assertEqual(g_b["report_count"], 1)
        self.assertEqual(result["summary"]["reports_total"], 5)
        self.assertEqual(result["summary"]["resolved_reports"], 3)
        self.assertEqual(result["summary"]["unresolved_reports"], 2)
        self.assertEqual(sum(counts.values()), 3)

    def test_correction_moves_report_into_group(self):
        """更正表（revision 2）生效后，R4 从 unresolved 移入 A 组。"""
        tables_before = dict(self.tables)
        tables_after = dict(self.tables)
        tables_after["P_CORR"] = self.tables["P_CORR2"]

        before = build_groups([self.r1, self.r2, self.r4], tables_before)
        self.assertIn("R4", {u["report_id"] for u in before["unresolved"]})

        after = build_groups([self.r1, self.r2, self.r4], tables_after)
        self.assertEqual(after["unresolved"], [])
        g_a = next(g for g in after["groups"] if {r["report_id"] for r in g["reports"]} == {"R1", "R2", "R4"})
        self.assertEqual(g_a["report_count"], 3)
        # R4 修正后的签名与 R1/R2 完全一致
        self.assertEqual(g_a["signature_string"], signature_key(
            resolve_report("R4", "P_CORR", self.r4["frames"], tables_after)["signature"]
        ))

    def test_frame_order_matters(self):
        """帧顺序不同 → 整串不同 → 不同组。"""
        r_reversed = dict(self.r1, frames=list(reversed(self.r1["frames"])))
        result = build_groups([self.r1, r_reversed], self.tables)
        self.assertEqual(len(result["groups"]), 2)
        self.assertEqual(result["summary"]["resolved_reports"], 2)

    def test_content_hash_stable_across_address_forms(self):
        h1 = report_content_hash("P1", [0x555555554123, 0x7F0000001234])
        h2 = report_content_hash("P1", parse_frames(["0x555555554123", "0x7f0000001234"]))
        self.assertEqual(h1, h2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
