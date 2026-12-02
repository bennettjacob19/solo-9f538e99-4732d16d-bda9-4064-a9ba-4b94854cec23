"""SQLite 持久层。

设计要点：
- 每份报告一行，``report_id`` 为主键；内容指纹用于“同号同内容只计一次 / 内容冲突退回”。
- 每张装载表按 ``(process_start_id, revision)`` 唯一存储全部历史版本；
  当前生效表 = 同进程 ``revision`` 最大的一行，迟到的低修订号在 API 层被拒绝。
- 发布清单按 ``round_id`` 自增逐轮追加；当前生效清单 = 最大轮次；
  提交内容校验失败时不写入任何行，原清单继续生效。
- 每个请求使用独立连接；查询分组/混装核查时在同一个显式只读事务内读取
  报告、当前表与当前清单，配合 SQLite WAL 的快照隔离，保证结果同源。
"""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Optional

DEFAULT_DB_PATH = os.environ.get("DB_PATH", "data/crash_groups.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    report_id          TEXT PRIMARY KEY,
    process_start_id   TEXT NOT NULL,
    frames_json        TEXT NOT NULL,
    content_hash       TEXT NOT NULL,
    frame_count        INTEGER NOT NULL,
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS map_versions (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    process_start_id   TEXT NOT NULL,
    revision           INTEGER NOT NULL,
    modules_json       TEXT NOT NULL,
    payload_hash       TEXT NOT NULL,
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (process_start_id, revision)
);

CREATE INDEX IF NOT EXISTS idx_map_versions_proc_rev
    ON map_versions (process_start_id, revision DESC);

-- 发布清单：每次“整批更换”追加一轮（校验失败不写入，原清单继续生效），
-- 当前生效清单 = round_id 最大的一轮；历史轮次全部保留可溯。
CREATE TABLE IF NOT EXISTS manifest_rounds (
    round_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    sets_json     TEXT NOT NULL,
    note          TEXT,
    payload_hash  TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
"""


def resolve_db_path(db_path: Optional[str] = None) -> Path:
    path = Path(db_path or DEFAULT_DB_PATH)
    if str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    return path


def connect(db_path: Optional[str] = None) -> sqlite3.Connection:
    """打开一个连接。

    ``isolation_level=None`` 表示 autocommit，事务边界由代码显式
    ``BEGIN`` / ``COMMIT`` / ``ROLLBACK`` 控制，避免 sqlite3 模块隐式事务
    与我们的快照读取互相干扰。
    """
    path = resolve_db_path(db_path)
    conn = sqlite3.connect(
        str(path),
        timeout=15.0,
        check_same_thread=False,
        isolation_level=None,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    # WAL 让读事务不阻塞写、写不阻塞读；每次连接设置一次也无害。
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()
