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

say "完成。完整断言版自测: python3 scripts/self_test.py $BASE"
