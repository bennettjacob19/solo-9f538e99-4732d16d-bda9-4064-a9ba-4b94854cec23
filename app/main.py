"""FastAPI 应用：崩溃报告与进程装载表的接收、归组查询。

启动（本地）：
    DB_PATH=data/crash_groups.db uvicorn app.main:app --host 0.0.0.0 --port 8000
容器：
    docker compose up --build
然后浏览器打开 http://127.0.0.1:8000/docs 交互式演示。
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, Optional

from fastapi import Depends, FastAPI, Query
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

from . import __version__
from .addressing import canonical_json, map_payload_hash, report_content_hash
from .db import connect, init_db
from .errors import ApiError, ConflictError, StaleRevisionError, api_error_handler, validation_error_handler
from .grouping import build_groups, parse_load_tables, state_fingerprint
from .models import MapCreate, ReportCreate


@contextmanager
def transaction(conn: sqlite3.Connection, immediate: bool = False) -> Iterator[sqlite3.Connection]:
    """显式事务边界。

    - ``immediate=False``：普通 ``BEGIN``，读事务在首次读时建立 SQLite 快照，
      用于 /api/groups 这类“分组/清单/计数必须同源”的查询；
    - ``immediate=True``：``BEGIN IMMEDIATE``，写事务一开始就拿写锁，
      保证“查重-插入”在并发下也不会产生重复号。
    """
    conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
    try:
        yield conn
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise


def get_conn() -> Iterator[sqlite3.Connection]:
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


@asynccontextmanager
async def lifespan(_app: FastAPI) -> Iterator[None]:
    conn = connect()
    try:
        init_db(conn)
    finally:
        conn.close()
    yield


app = FastAPI(
    title="崩溃栈归组服务 Crash Grouping",
    version=__version__,
    description=(
        "滚动发布期间，帮助值班员把同一根因的崩溃按 Linux 栈帧归一化后归组。\n\n"
        "**核心规则**\n"
        "1. `POST /api/reports` 接收报告号、进程启动标识、有序栈帧绝对地址；"
        "同号同内容幂等只计一次，同号内容冲突返回 409。\n"
        "2. `POST /api/maps` 凭进程启动标识另行提交装载表（装载区间、基址、GNU Build ID、修订号）；"
        "修订号单调递增，迟到的旧表返回 409 且不覆盖新版。\n"
        "3. `GET /api/groups` 在同一 SQLite 快照事务内按栈帧顺序解析 "
        "`(Build ID, 模块内偏移=地址-基址)`，整串相同归一组；任一帧定位不全的报告进入 `unresolved` 单列。\n"
        "4. 补交装载表或提交更高修订的更正表后，再次查询即按新表归组。"
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins="*",
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_exception_handler(ApiError, api_error_handler)
app.add_exception_handler(RequestValidationError, validation_error_handler)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _map_to_public(row: sqlite3.Row, include_modules: bool = True) -> Dict[str, Any]:
    modules = json.loads(row["modules_json"])
    result: Dict[str, Any] = {
        "process_start_id": row["process_start_id"],
        "revision": row["revision"],
        "payload_hash": row["payload_hash"],
        "created_at": row["created_at"],
    }
    if include_modules:
        result["modules"] = modules
    return result


@app.get("/healthz", tags=["运维"])
def healthz(conn: sqlite3.Connection = Depends(get_conn)) -> Dict[str, str]:
    conn.execute("SELECT 1").fetchone()
    return {"status": "ok", "service": "crash-grouper", "version": __version__, "time": _now_iso()}


@app.get("/", response_class=HTMLResponse, tags=["演示"])
def index() -> str:
    return """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>崩溃栈归组服务</title>
<style>
 body{font-family:-apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;
   max-width:860px;margin:48px auto;padding:0 24px;color:#1f2937;line-height:1.7}
 h1{font-size:28px;margin-bottom:8px} .sub{color:#6b7280;margin-top:0}
 a.btn{display:inline-block;margin:8px 8px 8px 0;padding:10px 18px;border-radius:8px;
   background:#2563eb;color:#fff;text-decoration:none;font-weight:600}
 a.btn.secondary{background:#e5e7eb;color:#111827}
 code{background:#f3f4f6;padding:2px 6px;border-radius:4px}
 .card{border:1px solid #e5e7eb;border-radius:12px;padding:16px 20px;margin:16px 0}
 ol li{margin:6px 0}
</style></head><body>
<h1>崩溃栈归组服务</h1>
<p class="sub">FastAPI + SQLite · 按 (GNU Build ID, 模块内偏移) 的有序整串归组</p>
<p>
  <a class="btn" href="/docs">打开 /docs 交互式演示（Swagger UI）</a>
  <a class="btn secondary" href="/redoc">ReDoc 文档</a>
  <a class="btn secondary" href="/api/groups">查看当前归组结果</a>
  <a class="btn secondary" href="/healthz">健康检查</a>
</p>
<div class="card"><strong>推荐演示路径（在 /docs 中依次 Try it out）</strong>
<ol>
  <li><code>POST /api/maps</code> 提交各进程启动标识的装载表（含 revision）。</li>
  <li><code>POST /api/reports</code> 提交报告号 + process_start_id + 栈帧绝对地址。</li>
  <li><code>GET /api/groups</code> 查看分组、每组报告清单与计数，以及定位不全单列。</li>
  <li>对同一进程提交更高 <code>revision</code> 的更正装载表，再次 <code>GET /api/groups</code>，观察报告移组。</li>
  <li>重复提交同号同内容报告 → 200 duplicate；同号改内容 → 409；旧修订表 → 409 stale_revision。</li>
</ol></div>
<div class="card"><strong>命令行自测</strong>
<pre style="background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow:auto">
python3 scripts/self_test.py http://127.0.0.1:8000</pre>
</div>
</body></html>"""


# ---------------------------------------------------------------------------
# 报告
# ---------------------------------------------------------------------------

@app.post("/api/reports", tags=["崩溃报告"], status_code=201,
          summary="提交崩溃报告（报告号 + 进程启动标识 + 有序栈帧绝对地址）")
def create_report(payload: ReportCreate, conn: sqlite3.Connection = Depends(get_conn)):
    frames = list(payload.frames)  # 已由模型校验器规范化为 List[int]
    content_hash = report_content_hash(payload.process_start_id, frames)

    with transaction(conn, immediate=True):
        existing = conn.execute(
            "SELECT content_hash FROM reports WHERE report_id = ?",
            (payload.report_id,),
        ).fetchone()

        if existing is not None:
            if existing["content_hash"] == content_hash:
                # 同号同内容：幂等，只计一次。
                return JSONResponse(
                    status_code=200,
                    content={
                        "status": "duplicate",
                        "report_id": payload.report_id,
                        "message": "同号同内容报告已存在，按幂等处理，不重复计数",
                        "content_hash": content_hash,
                    },
                )
            raise ConflictError(
                "report_content_conflict",
                f"报告号 {payload.report_id} 已存在但内容不同，内容冲突，退回本次提交",
                {
                    "report_id": payload.report_id,
                    "existing_content_hash": existing["content_hash"],
                    "submitted_content_hash": content_hash,
                },
            )

        conn.execute(
            """
            INSERT INTO reports (report_id, process_start_id, frames_json, content_hash, frame_count)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                payload.report_id,
                payload.process_start_id,
                canonical_json(frames),
                content_hash,
                len(frames),
            ),
        )

    return {
        "status": "accepted",
        "report_id": payload.report_id,
        "process_start_id": payload.process_start_id,
        "frame_count": len(frames),
        "content_hash": content_hash,
        "message": "报告已接收；调用 GET /api/groups 查看归组结果",
    }


@app.get("/api/reports", tags=["崩溃报告"], summary="列出已接收的报告")
def list_reports(
    process_start_id: Optional[str] = Query(None, description="按进程启动标识过滤"),
    conn: sqlite3.Connection = Depends(get_conn),
) -> Dict[str, Any]:
    sql = "SELECT * FROM reports"
    params: list[Any] = []
    if process_start_id:
        sql += " WHERE process_start_id = ?"
        params.append(process_start_id)
    sql += " ORDER BY report_id"
    rows = conn.execute(sql, params).fetchall()
    reports = [
        {
            "report_id": r["report_id"],
            "process_start_id": r["process_start_id"],
            "frames": json.loads(r["frames_json"]),
            "frame_count": r["frame_count"],
            "content_hash": r["content_hash"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]
    return {"count": len(reports), "reports": reports}


# ---------------------------------------------------------------------------
# 装载表
# ---------------------------------------------------------------------------

@app.post("/api/maps", tags=["装载表"], status_code=201,
          summary="提交某进程启动标识的装载表（区间/基址/Build ID/修订号）")
def create_map(payload: MapCreate, conn: sqlite3.Connection = Depends(get_conn)):
    modules = payload.normalized_modules()
    payload_hash = map_payload_hash(payload.process_start_id, payload.revision, modules)

    with transaction(conn, immediate=True):
        exact = conn.execute(
            "SELECT payload_hash FROM map_versions WHERE process_start_id = ? AND revision = ?",
            (payload.process_start_id, payload.revision),
        ).fetchone()

        if exact is not None:
            if exact["payload_hash"] == payload_hash:
                return JSONResponse(
                    status_code=200,
                    content={
                        "status": "duplicate",
                        "process_start_id": payload.process_start_id,
                        "revision": payload.revision,
                        "message": "同一修订号同一内容的装载表已存在，按幂等处理",
                        "payload_hash": payload_hash,
                    },
                )
            raise ConflictError(
                "map_revision_conflict",
                f"进程 {payload.process_start_id} 的修订号 {payload.revision} 已存在但表内容不同",
                {
                    "process_start_id": payload.process_start_id,
                    "revision": payload.revision,
                    "existing_payload_hash": exact["payload_hash"],
                    "submitted_payload_hash": payload_hash,
                },
            )

        current = conn.execute(
            "SELECT MAX(revision) AS max_rev FROM map_versions WHERE process_start_id = ?",
            (payload.process_start_id,),
        ).fetchone()["max_rev"]

        if current is not None and payload.revision < current:
            # 迟到的旧表：拒绝，绝不覆盖新版（也不写入历史，避免歧义）。
            raise StaleRevisionError(payload.process_start_id, payload.revision, int(current))

        conn.execute(
            """
            INSERT INTO map_versions (process_start_id, revision, modules_json, payload_hash)
            VALUES (?, ?, ?, ?)
            """,
            (
                payload.process_start_id,
                payload.revision,
                canonical_json(modules),
                payload_hash,
            ),
        )

    return {
        "status": "accepted",
        "process_start_id": payload.process_start_id,
        "revision": payload.revision,
        "current_revision": payload.revision,
        "module_count": len(modules),
        "payload_hash": payload_hash,
        "message": "装载表已生效；归组查询将使用该进程的最新修订版",
    }


@app.get("/api/maps", tags=["装载表"], summary="列出各进程启动标识当前生效的装载表")
def list_maps(conn: sqlite3.Connection = Depends(get_conn)) -> Dict[str, Any]:
    rows = conn.execute(
        """
        SELECT mv.* FROM map_versions mv
        JOIN (SELECT process_start_id, MAX(revision) AS max_rev
              FROM map_versions GROUP BY process_start_id) cur
          ON cur.process_start_id = mv.process_start_id AND cur.max_rev = mv.revision
        ORDER BY mv.process_start_id
        """
    ).fetchall()
    tables = [_map_to_public(r) for r in rows]
    return {"count": len(tables), "maps": tables}


@app.get("/api/maps/{process_start_id}", tags=["装载表"],
         summary="查询某进程启动标识的当前装载表（history=true 附带全部修订）")
def get_map(
    process_start_id: str,
    history: bool = Query(False, description="为 true 时返回该进程的全部修订版本"),
    conn: sqlite3.Connection = Depends(get_conn),
) -> Dict[str, Any]:
    current_row = conn.execute(
        """
        SELECT * FROM map_versions
        WHERE process_start_id = ?
        ORDER BY revision DESC LIMIT 1
        """,
        (process_start_id,),
    ).fetchone()
    if current_row is None:
        raise ApiError(
            404,
            "map_not_found",
            f"进程启动标识 {process_start_id} 没有任何装载表",
            {"process_start_id": process_start_id},
        )

    result: Dict[str, Any] = {"current": _map_to_public(current_row)}
    if history:
        rows = conn.execute(
            "SELECT * FROM map_versions WHERE process_start_id = ? ORDER BY revision DESC",
            (process_start_id,),
        ).fetchall()
        result["history"] = [_map_to_public(r) for r in rows]
    return result


# ---------------------------------------------------------------------------
# 归组查询（核心）
# ---------------------------------------------------------------------------

@app.get("/api/groups", tags=["归组"],
         summary="按当前同一状态计算分组、报告清单与计数")
def get_groups(conn: sqlite3.Connection = Depends(get_conn)) -> Dict[str, Any]:
    # 整个计算放在同一个只读快照事务里：报告与装载表在同一快照上读取，
    # 后续 Python 归组也基于这份快照，保证分组/清单/次数同源。
    with transaction(conn, immediate=False):
        report_rows = conn.execute(
            """
            SELECT report_id, process_start_id, frames_json, content_hash
            FROM reports ORDER BY report_id
            """
        ).fetchall()

        map_rows = conn.execute(
            """
            SELECT mv.process_start_id, mv.revision, mv.modules_json, mv.payload_hash
            FROM map_versions mv
            JOIN (SELECT process_start_id, MAX(revision) AS max_rev
                  FROM map_versions GROUP BY process_start_id) cur
              ON cur.process_start_id = mv.process_start_id
             AND cur.max_rev = mv.revision
            ORDER BY mv.process_start_id
            """
        ).fetchall()

        reports = [
            {
                "report_id": r["report_id"],
                "process_start_id": r["process_start_id"],
                "frames": json.loads(r["frames_json"]),
                "content_hash": r["content_hash"],
            }
            for r in report_rows
        ]
        tables = parse_load_tables(map_rows)
        grouping = build_groups(reports, tables)
        fingerprint = state_fingerprint(reports, tables)
        revisions = {pid: table.revision for pid, table in sorted(tables.items())}

    return {
        "generated_at": _now_iso(),
        "state_fingerprint": fingerprint,
        "snapshot": {
            "read_consistency": "single_sqlite_snapshot_transaction",
            "reports_total": len(reports),
            "map_processes": len(tables),
            "current_map_revisions": revisions,
        },
        **grouping,
    }


# ---------------------------------------------------------------------------
# 短路径别名（不写入 OpenAPI；/docs 中展示的规范路径仍是 /api 前缀版本）。
# 让只记得 /reports、/maps、/groups 的调用方或外部探针也能直接工作。
# ---------------------------------------------------------------------------
for _alias_path, _alias_endpoint, _alias_methods in (
    ("/reports", create_report, ("POST",)),
    ("/reports", list_reports, ("GET",)),
    ("/maps", create_map, ("POST",)),
    ("/maps", list_maps, ("GET",)),
    ("/maps/{process_start_id}", get_map, ("GET",)),
    ("/groups", get_groups, ("GET",)),
):
    app.add_api_route(
        _alias_path,
        _alias_endpoint,
        methods=list(_alias_methods),
        include_in_schema=False,
    )
