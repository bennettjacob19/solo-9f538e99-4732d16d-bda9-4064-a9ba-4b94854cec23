"""混装核查纯逻辑的单元测试（不依赖网络/数据库）。

运行：
    python3 -m unittest discover -s tests -t . -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.compat import (  # noqa: E402
    REASON_MODULE_NAME_MISSING,
    VERDICT_COMPATIBLE,
    VERDICT_INCOMPATIBLE,
    VERDICT_INSUFFICIENT,
    evaluate_manifest,
    locate_process_frames,
    location_fingerprint,
    verdict_message,
)
from app.grouping import REASON_NO_TABLE, REASON_OUTSIDE_INTERVAL, LoadTable  # noqa: E402

BUILD_A = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"
BUILD_B = "b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"
BUILD_C = "c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"

APP1 = 0x600000000000
APP2 = 0x600000100000
LIBC = 0x7F3333330000


def table(pid, revision, modules):
    return LoadTable.from_payload(pid, revision, modules)


def mod(build_id, base, size=0x4000, name=None):
    return {"name": name, "build_id": build_id, "base": base, "start": base, "end": base + size}


def rep(rid, frames):
    return {"report_id": rid, "frames": list(frames), "content_hash": "h-" + rid}


MANIFEST = [
    {"set_id": "S1", "modules": {"app": BUILD_A, "libc.so.6": BUILD_C}},
    {"set_id": "S2", "modules": {"app": BUILD_B, "libc.so.6": BUILD_C}},
]


class LocateTests(unittest.TestCase):
    def test_no_table_frames_undeterminable(self):
        location = locate_process_frames("P", [rep("R1", [0x1234, 0x5678])], None)
        self.assertEqual(location["map_revision"], None)
        self.assertEqual(len(location["undeterminable_frames"]), 2)
        self.assertTrue(all(f["reason"] == REASON_NO_TABLE for f in location["undeterminable_frames"]))
        self.assertTrue(all(not f["located"] for f in location["reports"][0]["frames"]))

    def test_unnamed_module_is_undeterminable_but_located(self):
        tbl = table("P", 3, [mod(BUILD_A, APP1, name=None)])
        location = locate_process_frames("P", [rep("R1", [APP1 + 0x10])], tbl)
        frame = location["reports"][0]["frames"][0]
        self.assertTrue(frame["located"])
        self.assertIsNone(frame["module_name"])
        self.assertEqual(frame["build_id"], BUILD_A)
        self.assertEqual(len(location["undeterminable_frames"]), 1)
        self.assertEqual(location["undeterminable_frames"][0]["reason"], REASON_MODULE_NAME_MISSING)

    def test_named_module_offsets(self):
        tbl = table("P", 1, [mod(BUILD_A, APP1, name="app"), mod(BUILD_C, LIBC, name="libc.so.6")])
        location = locate_process_frames("P", [rep("R1", [APP1 + 0x123, LIBC + 0x1234])], tbl)
        frames = location["reports"][0]["frames"]
        self.assertEqual(frames[0]["module_name"], "app")
        self.assertEqual(frames[0]["offset"], 0x123)
        self.assertEqual(frames[1]["module_name"], "libc.so.6")
        self.assertEqual(frames[1]["offset"], 0x1234)
        self.assertEqual(location["undeterminable_frames"], [])


class EvaluateTests(unittest.TestCase):
    def setUp(self):
        # 同一进程装载了两个不同构建的 app（同名不同 Build ID）+ 公共 libc
        self.mix_table = table("P_MIX", 1, [
            mod(BUILD_A, APP1, name="app"),
            mod(BUILD_B, APP2, name="app"),
            mod(BUILD_C, LIBC, name="libc.so.6"),
        ])
        self.plain_table = table("P1", 1, [
            mod(BUILD_A, APP1, name="app"),
            mod(BUILD_C, LIBC, name="libc.so.6"),
        ])

    def test_compatible_single_set(self):
        location = locate_process_frames(
            "P1", [rep("R1", [APP1 + 0x123, LIBC + 0x1234])], self.plain_table
        )
        verdict, ev = evaluate_manifest(location, MANIFEST)
        self.assertEqual(verdict, VERDICT_COMPATIBLE)
        self.assertEqual(ev["compatible_sets"], ["S1"])
        self.assertEqual(ev["checked_modules"], ["app", "libc.so.6"])
        # S2 被 R1 第 0 帧（app 实际为构建 A）排除
        self.assertEqual(len(ev["excluded_sets"]), 1)
        excluded = ev["excluded_sets"][0]
        self.assertEqual(excluded["set_id"], "S2")
        self.assertEqual(
            [(e["report_id"], e["frame_index"], e["module_name"]) for e in excluded["excluded_by"]],
            [("R1", 0, "app")],
        )
        self.assertEqual(excluded["excluded_by"][0]["observed_build_id"], BUILD_A)
        self.assertEqual(excluded["excluded_by"][0]["expected_build_id"], BUILD_B)

    def test_incompatible_mixed_builds_with_per_set_evidence(self):
        reports = [
            rep("R1", [APP1 + 0x123, LIBC + 0x1234]),   # app = 构建 A
            rep("R2", [APP2 + 0x123, LIBC + 0x1234]),   # app = 构建 B（混装）
        ]
        location = locate_process_frames("P_MIX", reports, self.mix_table)
        verdict, ev = evaluate_manifest(location, MANIFEST)
        self.assertEqual(verdict, VERDICT_INCOMPATIBLE)
        self.assertEqual(ev["compatible_sets"], [])
        excluded = {e["set_id"]: e for e in ev["excluded_sets"]}
        self.assertEqual(set(excluded), {"S1", "S2"})
        # S1 被 R2 第 0 帧排除；S2 被 R1 第 0 帧排除
        self.assertEqual([(e["report_id"], e["frame_index"]) for e in excluded["S1"]["excluded_by"]],
                         [("R2", 0)])
        self.assertEqual([(e["report_id"], e["frame_index"]) for e in excluded["S2"]["excluded_by"]],
                         [("R1", 0)])

    def test_insufficient_when_frame_undeterminable(self):
        # 一帧在区间外：无法确定模块名 → 即使有相容套也是证据不足
        location = locate_process_frames(
            "P1", [rep("R1", [APP1 + 0x123, LIBC + 0x1234, 0xDEADBEEF])], self.plain_table
        )
        self.assertEqual(location["undeterminable_frames"][0]["reason"], REASON_OUTSIDE_INTERVAL)
        verdict, ev = evaluate_manifest(location, MANIFEST)
        self.assertEqual(verdict, VERDICT_INSUFFICIENT)
        self.assertEqual(ev["compatible_sets"], ["S1"])

    def test_insufficient_when_checked_module_has_no_frames(self):
        # 清单还查了 libm.so，但所有报告都没有帧落到它 → 证据不足
        manifest = [
            {"set_id": "S1", "modules": {"app": BUILD_A, "libc.so.6": BUILD_C, "libm.so": BUILD_C}},
            {"set_id": "S2", "modules": {"app": BUILD_B, "libc.so.6": BUILD_C, "libm.so": BUILD_C}},
        ]
        location = locate_process_frames(
            "P1", [rep("R1", [APP1 + 0x123, LIBC + 0x1234])], self.plain_table
        )
        verdict, ev = evaluate_manifest(location, manifest)
        self.assertEqual(verdict, VERDICT_INSUFFICIENT)
        self.assertEqual(ev["modules_without_located_frames"], ["libm.so"])

    def test_no_reports_is_insufficient(self):
        location = locate_process_frames("P_EMPTY", [], self.plain_table)
        verdict, ev = evaluate_manifest(location, MANIFEST)
        self.assertEqual(verdict, VERDICT_INSUFFICIENT)
        self.assertEqual(ev["modules_without_located_frames"], ["app", "libc.so.6"])

    def test_observations_summary(self):
        reports = [rep("R1", [APP1 + 1, LIBC + 2]), rep("R2", [APP1 + 3, LIBC + 4])]
        location = locate_process_frames("P1", reports, self.plain_table)
        _verdict, ev = evaluate_manifest(location, MANIFEST)
        app_obs = ev["observations"]["app"]
        self.assertEqual(len(app_obs), 1)
        self.assertEqual(app_obs[0]["build_id"], BUILD_A)
        self.assertEqual(app_obs[0]["frames_total"], 2)
        self.assertEqual(
            [(f["report_id"], f["frame_index"]) for f in app_obs[0]["observed_in"]],
            [("R1", 0), ("R2", 0)],
        )

    def test_verdict_messages(self):
        self.assertIn("不相容", verdict_message(VERDICT_INCOMPATIBLE, [], 0, []))
        self.assertIn("证据不足", verdict_message(VERDICT_INSUFFICIENT, ["S1"], 2, ["libm.so"]))
        self.assertIn("相符", verdict_message(VERDICT_COMPATIBLE, ["S1"], 0, []))


class FingerprintTests(unittest.TestCase):
    def test_same_inputs_same_fingerprint(self):
        reports = [rep("R1", [1, 2]), rep("R2", [3])]
        fp1 = location_fingerprint("P", reports, 2, "hash2")
        fp2 = location_fingerprint("P", list(reversed(reports)), 2, "hash2")
        self.assertEqual(fp1, fp2)  # 报告顺序无关（按报告号排序）

    def test_reports_or_map_change_changes_fingerprint(self):
        reports = [rep("R1", [1, 2])]
        base = location_fingerprint("P", reports, 2, "hash2")
        self.assertNotEqual(base, location_fingerprint("P", reports + [rep("R2", [3])], 2, "hash2"))
        self.assertNotEqual(base, location_fingerprint("P", reports, 3, "hash3"))
        self.assertNotEqual(base, location_fingerprint("P", reports, None, None))
        # 报告内容变化（content_hash 变化）也会改变指纹
        changed = [dict(reports[0], content_hash="other")]
        self.assertNotEqual(base, location_fingerprint("P", changed, 2, "hash2"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
