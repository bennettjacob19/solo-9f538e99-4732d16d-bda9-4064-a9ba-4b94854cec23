#!/usr/bin/env bash
# 用 curl 走一遍核心演示流程（与 scripts/self_test.py 同一业务场景的手工版）。
# 用法: BASE=http://127.0.0.1:8000 bash scripts/demo.sh
# 想从干净状态演示: docker compose down -v 后重新 up（或删除 data/crash_groups.db*）。
set -euo pipefail
BASE="${BASE:-http://127.0.0.1:8000}"
PY="${PYTHON:-python3}"

j() { "$PY" -m json.tool; }
say() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$1"; }
post() { curl -sS -H 'Content-Type: application/json' "$@"; }

say "0. 健康检查与文档"
curl -sS "$BASE/healthz" | j
echo "Swagger UI: $BASE/docs"

say "1. 提交装载表：P-base1 / P-base2（换 ASLR 基址）/ P-build2（不同 Build ID）/ P-corr（旧错表 rev1）"
post -X POST "$BASE/api/maps" -d '{
  "process_start_id":"demo-p-base1","revision":1,"modules":[
    {"name":"app","build_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","base":"0x555555554000","start":"0x555555554000","end":"0x555555558000"},
    {"name":"libc.so.6","build_id":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6","base":"0x7f0000000000","start":"0x7f0000000000","end":"0x7f0000029000"}]}' | j
post -X POST "$BASE/api/maps" -d '{
  "process_start_id":"demo-p-base2","revision":1,"modules":[
    {"name":"app","build_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","base":"0x555555556000","start":"0x555555556000","end":"0x55555555a000"},
    {"name":"libc.so.6","build_id":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6","base":"0x7f1111110000","start":"0x7f1111110000","end":"0x7f11111129000"}]}' | j
post -X POST "$BASE/api/maps" -d '{
  "process_start_id":"demo-p-build2","revision":1,"modules":[
    {"name":"app","build_id":"b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","base":"0x555555554000","start":"0x555555554000","end":"0x555555558000"},
    {"name":"libc.so.6","build_id":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6","base":"0x7f0000000000","start":"0x7f0000000000","end":"0x7f0000029000"}]}' | j
post -X POST "$BASE/api/maps" -d '{
  "process_start_id":"demo-p-corr","revision":1,"modules":[
    {"name":"app","build_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","base":"0x555555554000","start":"0x555555554000","end":"0x555555558000"},
    {"name":"libc.so.6","build_id":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6","base":"0x7f2222220000","start":"0x7f2222220000","end":"0x7f2222229000"}]}' | j

say "2. 提交 5 份报告（帧地址按顺序）"
post -X POST "$BASE/api/reports" -d '{"report_id":"demo-r1","process_start_id":"demo-p-base1","frames":["0x555555554123","0x7f0000001234"]}' | j
post -X POST "$BASE/api/reports" -d '{"report_id":"demo-r2","process_start_id":"demo-p-base2","frames":["0x555555556123","0x7f1111111234"]}' | j
post -X POST "$BASE/api/reports" -d '{"report_id":"demo-r3","process_start_id":"demo-p-build2","frames":["0x555555554123","0x7f0000001234"]}' | j
post -X POST "$BASE/api/reports" -d '{"report_id":"demo-r4","process_start_id":"demo-p-corr","frames":["0x555555560123","0x7f2222221234"]}' | j
post -X POST "$BASE/api/reports" -d '{"report_id":"demo-r5","process_start_id":"demo-p-unknown","frames":["0x7f9999999000"]}' | j

say "3. 首次归组：R1/R2 因换基址而同组；R3 因不同 Build 另组；R4/R5 定位不全单列"
curl -sS "$BASE/api/groups" | j

say "4. 幂等与冲突演示：R1 重放(duplicate)；R1 改帧(409)"
post -X POST "$BASE/api/reports" -d '{"report_id":"demo-r1","process_start_id":"demo-p-base1","frames":["0x555555554123","0x7f0000001234"]}' | j
post -s -o /tmp/conflict.json -w '冲突提交 HTTP %{http_code}\n' -X POST "$BASE/api/reports" \
  -d '{"report_id":"demo-r1","process_start_id":"demo-p-base1","frames":["0x555555554124","0x7f0000001234"]}'
cat /tmp/conflict.json | j

say "5. 更正装载表 rev2：修正 demo-p-corr 的 app 区间/基址 → R4 移组"
post -X POST "$BASE/api/maps" -d '{
  "process_start_id":"demo-p-corr","revision":2,"modules":[
    {"name":"app","build_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","base":"0x555555560000","start":"0x555555560000","end":"0x555555564000"},
    {"name":"libc.so.6","build_id":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6","base":"0x7f2222220000","start":"0x7f2222220000","end":"0x7f2222229000"}]}' | j
curl -sS "$BASE/api/groups" | j

say "6. 迟到旧表拒绝：demo-p-stale 先有 rev2，再交 rev1 → 409 stale_revision"
post -X POST "$BASE/api/maps" -d '{"process_start_id":"demo-p-stale","revision":2,"modules":[
  {"name":"app","build_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","base":"0x500000000000","start":"0x500000000000","end":"0x500000004000"}]}' >/dev/null
post -s -o /tmp/stale.json -w '旧表提交 HTTP %{http_code}\n' -X POST "$BASE/api/maps" -d '{
  "process_start_id":"demo-p-stale","revision":1,"modules":[
    {"name":"app","build_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","base":"0x400000000000","start":"0x400000000000","end":"0x400000004000"}]}'
cat /tmp/stale.json | j

say "7. 混装核查：整批更换本轮发布清单（两套，同一批待查模块名）"
post -X PUT "$BASE/api/manifest" -d '{
  "sets":[
    {"set_id":"release-2026w49-a","modules":{"app":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","libc.so.6":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"}},
    {"set_id":"release-2026w49-b","modules":{"app":"b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","libc.so.6":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"}}],
  "note":"2026-W49 发布窗口"}' | j
echo "── 校验失败演示：两套模块名不一致 → 422，原清单继续生效"
post -s -o /tmp/badmanifest.json -w '非法清单 HTTP %{http_code}\n' -X PUT "$BASE/api/manifest" -d '{
  "sets":[
    {"set_id":"x1","modules":{"app":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"}},
    {"set_id":"x2","modules":{"app":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","libc.so.6":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"}}]}'
cat /tmp/badmanifest.json | j
curl -sS "$BASE/api/manifest" | j

say "8. 核查 demo-p-base1（app=构建A）→ 符合 release-2026w49-a"
curl -sS "$BASE/api/compat-check/demo-p-base1" | j

say "9. 混装现场：demo-p-mix 同一进程装载两个不同构建的 app → 不相容，逐套给出报告号+帧序号"
post -X POST "$BASE/api/maps" -d '{
  "process_start_id":"demo-p-mix","revision":1,"modules":[
    {"name":"app","build_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","base":"0x600000000000","start":"0x600000000000","end":"0x600000004000"},
    {"name":"app","build_id":"b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","base":"0x600000100000","start":"0x600000100000","end":"0x600000104000"},
    {"name":"libc.so.6","build_id":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6","base":"0x7f3333330000","start":"0x7f3333330000","end":"0x7f3333359000"}]}' | j
post -X POST "$BASE/api/reports" -d '{"report_id":"demo-r6","process_start_id":"demo-p-mix","frames":["0x600000000123","0x7f3333331234"]}' | j
post -X POST "$BASE/api/reports" -d '{"report_id":"demo-r7","process_start_id":"demo-p-mix","frames":["0x600000100123","0x7f3333331234"]}' | j
curl -sS "$BASE/api/compat-check/demo-p-mix" | j

say "10. 补表改判：demo-p-fix 先无装载表（证据不足），补交后符合"
post -X POST "$BASE/api/reports" -d '{"report_id":"demo-r8","process_start_id":"demo-p-fix","frames":["0x700000000123","0x7f4444441234"]}' | j
curl -sS "$BASE/api/compat-check/demo-p-fix" | j
post -X POST "$BASE/api/maps" -d '{
  "process_start_id":"demo-p-fix","revision":1,"modules":[
    {"name":"app","build_id":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","base":"0x700000000000","start":"0x700000000000","end":"0x700000004000"},
    {"name":"libc.so.6","build_id":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6","base":"0x7f4444440000","start":"0x7f4444440000","end":"0x7f4444469000"}]}' | j
curl -sS "$BASE/api/compat-check/demo-p-fix" | j

say "11. 只换清单的复查：报告/装载表未动，复查沿用上次定位结果（reused_from_cache=true），按新清单改判"
post -X PUT "$BASE/api/manifest" -d '{
  "sets":[
    {"set_id":"release-2026w50-b","modules":{"app":"b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","libc.so.6":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"}},
    {"set_id":"release-2026w50-x","modules":{"app":"d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f607","libc.so.6":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"}}],
  "note":"2026-W50：不再允许 app 构建 A"}' | j
curl -sS "$BASE/api/compat-check/demo-p-base1" | j
echo "── 恢复首轮清单，便于重复演示"
post -X PUT "$BASE/api/manifest" -d '{
  "sets":[
    {"set_id":"release-2026w49-a","modules":{"app":"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","libc.so.6":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"}},
    {"set_id":"release-2026w49-b","modules":{"app":"b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4","libc.so.6":"c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"}}],
  "note":"恢复 2026-W49 清单"}' | j

say "完成。完整断言版自测: python3 scripts/self_test.py $BASE"
