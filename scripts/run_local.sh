#!/usr/bin/env bash
# 不使用 Docker 时的本地启动脚本（先安装依赖：python3 -m pip install -r requirements.txt）。
set -euo pipefail
cd "$(dirname "$0")/.."
export DB_PATH="${DB_PATH:-data/crash_groups.db}"
PORT="${PORT:-8000}"
echo "启动崩溃归组服务: http://127.0.0.1:${PORT}/docs  (DB=${DB_PATH})"
exec python3 -m uvicorn app.main:app --host 0.0.0.0 --port "${PORT}"
