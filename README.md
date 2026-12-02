# 崩溃栈归组服务（Crash Grouper）

滚动发布期间，值班员需要把“同一种崩溃”的报告找出来一起排查，并核查崩溃进程是否
**混装了不相容的模块**。本服务用 **FastAPI + SQLite** 接收崩溃报告（报告号、进程启动
标识、Linux 栈帧绝对地址）与按进程启动标识另行提交的**装载表**（装载区间、基址、
GNU Build ID、修订号），把绝对地址归一化为 **(GNU Build ID, 模块内偏移)** 的有序序列：
整串相同的报告归入一组，定位不全的报告单列。发布组可整批更换 SQLite 中本轮允许的
**发布清单**（各套清单用同一批待查模块名，分别列出各模块的 GNU Build ID），值班员随后
对任一进程启动标识做**混装核查**：用现用装载表定位该进程所有崩溃报告的栈帧，与当前
清单逐套比对，判定 **符合 / 不相容 / 证据不足**。

- 启动方式：Docker Compose（推荐）或本地 uvicorn
- 演示入口：<http://localhost:8000/docs>（FastAPI 自动生成的 Swagger UI，可直接 Try it out）
- 自测：`python3 scripts/self_test.py http://127.0.0.1:8000`（纯标准库，80 项断言）

---

## 1. 需求与实现对照

| 需求 | 实现 | 关键行为 |
| --- | --- | --- |
| 接收报告号、进程启动标识、栈帧绝对地址 | `POST /api/reports`（`app/models.py`、`app/main.py`） | 地址接受整数或 `0x..` 字符串，统一规范化为 64 位 int；帧顺序保留 |
| 同号同内容只计一次 | `reports` 表以 `report_id` 为主键 + `content_hash` | 同号同内容重放返回 `200 duplicate`，不新增行、不重复计数 |
| 内容冲突就退回 | 同上 | 同 `report_id` 但内容指纹不同 → `409 report_content_conflict`，原数据不变 |
| 装载表凭进程启动标识另行提交，含区间/基址/Build ID/修订号 | `POST /api/maps` → `map_versions` 表 | 每模块校验 `start < end`、`start ≤ base < end`、同表区间不重叠；Build ID 归一化小写 |
| 迟到的旧表不能覆盖新版 | 修订号单调规则 + 当前表取 `MAX(revision)` | `revision < 当前最大修订` → `409 stale_revision`（带 current/submitted）；同修订号同内容幂等、异内容 `409 map_revision_conflict`；全部版本留痕，查询只用最新版 |
| 按栈帧顺序比对 Build ID 和模块内偏移 | `app/grouping.py::resolve_report` | 逐帧用 `[start, end)` 找模块，`offset = addr - base`，Build ID 小写；签名为有序 `[(build_id, offset), ...]` |
| 整串相同的报告归一组 | `build_groups` | 签名 canonical JSON 为键，`group_id = g- + sha256(签名)[:12]`（确定性，跨运行/跨库一致）；**键中不含绝对地址、模块名、进程标识**，因此 ASLR 换基址不影响归组 |
| 定位不全的单列 | 响应顶层 `unresolved` | 任一帧无法定位即进入单列，给出 `reason`（`no_load_table` / `address_outside_load_interval`）与逐帧 `missing_frames` |
| 分组、报告清单、次数取自同一状态 | `GET /api/groups` | 报告与当前表在**同一个 SQLite 只读快照事务**中读取，归组在该快照数据上一次计算；响应含 `state_fingerprint` 与 `summary`，组内 `report_count` 与清单长度一致 |
| 补交或更正生效后按新表归组 | 归组始终读取每进程 `MAX(revision)` | 更高修订的更正表提交后，再次查询即按新表归组（自测验证 R4 从 unresolved 移入目标组） |
| **发布组整批更换本轮允许的发布清单** | `PUT /api/manifest` → `manifest_rounds` 表 | 整批替换、逐轮留痕（`round_id` 自增），当前清单取最大轮次；同内容重放 `200 duplicate` 不增轮次 |
| **各套清单使用同一批待查模块名，分别列出各模块 Build ID；校验失败继续用原清单** | `ManifestReplace` 模型校验（`app/models.py`） | 套号唯一、每套 ≥1 模块、**各套模块名批次必须一致**、Build ID 非空归一化；任一失败 → `422 validation_error`，不写入任何行，`GET /api/manifest` 仍是原轮次 |
| **按进程启动标识，用现用装载表定位该进程所有崩溃报告的栈帧** | `GET /api/compat-check/{process_start_id}` + `app/compat.py::locate_process_frames` | 逐帧解析 `(模块名, Build ID, 模块内偏移)`；无法确定模块名的帧（无表/区间外/模块未命名）单独汇总 |
| **没有一套清单与所有已定位的待查模块构建相符 → 不相容，并为每套清单指出能排除它的报告号和帧序号** | `app/compat.py::evaluate_manifest` | 每套清单与全部“待查模块观测”逐一比对；被排除的套在 `excluded_by` 中给出 `{report_id, frame_index, module_name, observed_build_id, expected_build_id}` |
| **仍有相容清单时，无法确定模块名的帧或没有已定位帧的待查模块 → 证据不足，其余符合** | 同上 | `undeterminable_frames` 非空或 `modules_without_located_frames` 非空 → `insufficient_evidence`；否则 `compatible` |
| **上报、改表、换清单可与核查并行；每次核查用同一份当时已提交的状态** | 核查在同一 SQLite 只读快照事务内取报告+现用表+当前清单；写路径 `BEGIN IMMEDIATE` | WAL 快照隔离：并发压测（多线程同时上报/改表/换清单/核查）无任何 5xx，每次核查判定与证据自洽 |
| **报告和装载表未变、只换了清单时，复查沿用上次的栈帧定位结果** | 进程内缓存 `_LOCATION_CACHE`：`pid → (location_fingerprint, location)` | 指纹 = 该进程报告集合 `(report_id, content_hash)` + 现用表 `(revision, payload_hash)`；命中时响应 `location.reused_from_cache=true`；清单比对每次仍用当前清单现算 |
| Docker Compose 启动，从 /docs 演示 | `Dockerfile`、`docker-compose.yml` | 非 root 运行、命名卷持久化 SQLite、`/healthz` 健康检查；启动后访问 `/docs` |
| 交付前自测换基址/不同构建/更正移组/混装核查/补表改判/只换清单复查 | `scripts/self_test.py`、`tests/` | 见第 6 节实测结果 |

---

## 2. 目录结构

```
.
├── app/
│   ├── __init__.py
│   ├── main.py        # FastAPI 路由、事务边界、定位缓存、异常处理、/docs
│   ├── models.py      # Pydantic 请求模型（报告/装载表/发布清单）与校验
│   ├── addressing.py  # 地址解析、Build ID 规范化、canonical JSON、各类内容哈希
│   ├── db.py          # SQLite 连接、schema（reports/map_versions/manifest_rounds）、WAL
│   ├── grouping.py    # 纯归组逻辑（解析/签名/分组/状态指纹），可单测
│   ├── compat.py      # 纯混装核查逻辑（栈帧定位/清单逐套比对/判定），可单测
│   └── errors.py      # 统一错误信封与 422/409 处理
├── scripts/
│   ├── self_test.py   # 端到端断言自测（纯标准库，80 项，可重复运行）
│   ├── demo.sh        # curl 手工演示完整场景（含混装核查全流程）
│   └── run_local.sh   # 不用 Docker 时的本地启动脚本
├── tests/
│   ├── __init__.py
│   ├── test_grouping.py  # 8 个归组单元测试（地址解析/换基址/异构建/移组/顺序）
│   └── test_compat.py    # 12 个混装核查单元测试（定位/判定/证据/指纹）
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .dockerignore
└── .gitignore
```

---

## 3. 快速开始

### 方式 A：Docker Compose（交付规定方式）

```bash
docker compose up --build
# 服务地址 http://localhost:8000
# 交互文档 http://localhost:8000/docs
# 健康检查 http://localhost:8000/healthz
```

- SQLite 数据存于命名卷 `crash-grouper-data`（容器内 `/data/crash_groups.db`），容器重建不丢数据。
- 想从干净状态重新演示：`docker compose down -v`（删除卷）后再 `docker compose up --build`。
- Compose 内置健康检查（用容器内 Python 标准库访问 `/healthz`，不依赖 curl）。

### 方式 B：本地直接运行（本沙箱实测方式）

```bash
python3 -m pip install -r requirements.txt   # 实测版本：fastapi 0.115.6 / uvicorn 0.34.0 / pydantic 2.14.4
bash scripts/run_local.sh                       # 默认 DB=data/crash_groups.db，端口 8000
# 或：DB_PATH=/tmp/crash.db python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

> 本机环境为 Debian 12 + Python 3.11.2（无 pip/ensurepip 时可用 `get-pip.py --user` 引导；
> Debian PEP 668 环境加 `PIP_BREAK_SYSTEM_PACKAGES=1`）。应用代码同时兼容 Python 3.11 与
> 镜像使用的 3.12。

---

## 4. /docs 演示脚本（与 `scripts/demo.sh` 同一组数据）

在 Swagger UI 中按以下顺序操作（所有地址也可直接用整数）：

**① 提交装载表** `POST /api/maps`（4 个进程，各带 revision）

| 进程启动标识 | revision | app 基址/区间 | app Build ID | libc 基址 |
| --- | --- | --- | --- | --- |
| `demo-p-base1` | 1 | `0x555555554000`–`0x555555558000`，base 同起点 | `a1b2…c3d4`（构建 A） | `0x7f0000000000` |
| `demo-p-base2` | 1 | `0x555555556000`–`0x55555555a000`（**换基址**） | `a1b2…c3d4`（构建 A） | `0x7f1111110000` |
| `demo-p-build2` | 1 | `0x555555554000`–`0x555555558000` | `b2c3…c3d4`（**不同构建**） | `0x7f0000000000` |
| `demo-p-corr` | 1（旧错表） | app 区间 `0x555555554000`–`0x555555558000`（不覆盖真实帧） | `a1b2…c3d4` | `0x7f2222220000` |

**② 提交报告** `POST /api/reports`

| 报告号 | 进程 | 栈帧绝对地址（按顺序） | 期望 |
| --- | --- | --- | --- |
| `demo-r1` | `demo-p-base1` | `0x555555554123`, `0x7f0000001234` | 签名 A：`(A,+0x123) → (libc,+0x1234)` |
| `demo-r2` | `demo-p-base2` | `0x555555556123`, `0x7f1111111234` | 偏移与 r1 完全相同（基址整体平移）→ 与 r1 **同组** |
| `demo-r3` | `demo-p-build2` | `0x555555554123`, `0x7f0000001234` | 偏移相同但 app Build ID=B → **另成一组** |
| `demo-r4` | `demo-p-corr` | `0x555555560123`, `0x7f2222221234` | rev1 下 app 帧在区间外 → **定位不全** |
| `demo-r5` | `demo-p-unknown` | `0x7f9999999000` | 无装载表 → **定位不全** |

**③ 查询归组** `GET /api/groups`：得到 2 个组（A 组 `[r1,r2]` count=2；B 组 `[r3]` count=1），
`unresolved=[r4,r5]`，r4 带 `address_outside_load_interval`（第 0 帧）、r5 带 `no_load_table`。

**④ 幂等/冲突**：重复提交 `demo-r1`（同样两帧，甚至换十进制写法）→ `200 duplicate`；
把 r1 第二帧改成 `…124` 再交 → `409 report_content_conflict`，分组不变。

**⑤ 更正移组**：对 `demo-p-corr` 提交 `revision=2` 的更正表
（app 区间/基址改为 `0x555555560000`–`0x555555564000`，Build ID 仍为 A），
再查 `GET /api/groups`：A 组变为 `[r1,r2,r4]` count=3，`unresolved` 只剩 r5；
`state_fingerprint` 同步变化。

**⑥ 旧表防护**：给 `demo-p-stale` 先交 rev2，再补交 rev1 → `409 stale_revision`
（`details.current_revision=2`），`GET /api/maps/demo-p-stale` 仍是 rev2。

**⑦ 整批更换发布清单** `PUT /api/manifest`：两套清单 `release-2026w49-a`（app=构建A）、
`release-2026w49-b`（app=构建B），待查模块名都是 `{app, libc.so.6}` → `201`，`round_id=1`。
故意提交两套模块名不一致的清单 → `422 validation_error`，`GET /api/manifest` 仍是第 1 轮
（**校验失败继续用原清单**）。

**⑧ 混装核查·符合** `GET /api/compat-check/demo-p-base1`：`verdict=compatible`（符合），
`compatible_sets=["release-2026w49-a"]`；`release-2026w49-b` 被 `demo-r1` 第 0 帧排除
（观测 app=构建A ≠ 期望构建B）。

**⑨ 混装核查·不相容**：`demo-p-mix` 的装载表里有两个不同构建的同名 `app`
（`0x600000000000` 处构建A、`0x600000100000` 处构建B），报告 `demo-r6`/`demo-r7` 分别命中
两者 → `GET /api/compat-check/demo-p-mix` 判 `incompatible`（不相容）：
两套清单都被排除，`excluded_by` 分别指向 `demo-r7` 第 0 帧与 `demo-r6` 第 0 帧。

**⑩ 补表改判**：`demo-p-fix` 先只交报告 `demo-r8`（无装载表）→ 核查 `insufficient_evidence`
（证据不足：全部待查模块无已定位帧）；补交 `demo-p-fix` 装载表后再查 → `compatible`
（指纹变化 → 重新定位，`reused_from_cache=false`）。

**⑪ 只换清单的复查**：`PUT /api/manifest` 换成只允许 app=构建B/X 的新清单（第 2 轮），
再查 `GET /api/compat-check/demo-p-base1` → `incompatible`，且
`location.reused_from_cache=true`、`location.fingerprint` 与 ⑧ 相同
（**报告和装载表未变，沿用上次的栈帧定位结果**，仅按新清单重新比对）。
最后把清单换回首轮内容（第 3 轮），便于重复演示。

也可以直接运行 `bash scripts/demo.sh` 自动执行上述 curl 流程（带 json 美化与状态码）。

---

## 5. API 一览

| 方法与路径 | 说明 |
| --- | --- |
| `GET /healthz` | 健康检查（含一次 `SELECT 1`） |
| `POST /api/reports` | 提交报告；201 accepted / 200 duplicate / 409 内容冲突 / 422 校验失败 |
| `GET /api/reports?process_start_id=` | 报告清单（可按进程过滤） |
| `POST /api/maps` | 提交装载表；201 accepted / 200 duplicate / 409 旧修订或同修订异内容 / 422 |
| `GET /api/maps` | 各进程当前生效表（`MAX(revision)`） |
| `GET /api/maps/{process_start_id}?history=true` | 当前表；`history=true` 附带全部修订（倒序） |
| `GET /api/groups` | 归组查询：同一快照状态下的分组、每组报告清单与计数、unresolved、summary、fingerprint |
| `PUT /api/manifest` | **整批更换本轮发布清单**；201 accepted / 200 duplicate / 422 校验失败（原清单继续生效） |
| `GET /api/manifest?history=true` | 当前生效清单；`history=true` 附带全部历史轮次（倒序）；无清单 → 404 |
| `GET /api/compat-check/{process_start_id}` | **混装核查**：符合 / 不相容（逐套排除证据）/ 证据不足；无清单 → 404 |
| `GET /` | 中文导航页（链接到 /docs、/api/groups 等） |
| `GET /docs` `/redoc` `/openapi.json` | FastAPI 自带文档 |
| `/reports`、`/maps`、`/groups`、`/manifest`、`/compat-check/{id}`（及 `/maps/{id}`） | 不带 `/api` 前缀的短路径别名（不进 OpenAPI） |

统一错误信封：

```json
{ "error": { "code": "stale_revision", "message": "...", "details": { "submitted_revision": 1, "current_revision": 2 } } }
```

`GET /api/groups` 响应结构（摘要）：

```json
{
  "generated_at": "2026-12-02T13:54:00Z",
  "state_fingerprint": "c8d13a2552619081",
  "snapshot": { "read_consistency": "single_sqlite_snapshot_transaction",
                "reports_total": 5, "map_processes": 5,
                "current_map_revisions": { "P-...-corr": 2, "P-...-base1": 1 } },
  "summary": { "reports_total": 5, "resolved_reports": 4, "unresolved_reports": 1, "groups": 2 },
  "groups": [
    { "group_id": "g-8231a8f6b804",
      "signature": [ {"frame_index": 0, "build_id": "a1b2…", "offset": 291, "offset_hex": "0x123"}, … ],
      "signature_string": "[[\"a1b2…\",291],[\"c3d4…\",4660]]",
      "report_count": 3,
      "reports": [ { "report_id": "demo-r1", "process_start_id": "demo-p-base1",
                     "frames": [93824992231715, 139637976732212], "frames_hex": ["0x…","0x…"],
                     "table_revision": 1, "resolved_frames": [ …每帧 Build ID/基址/区间/偏移… ] } ] }
  ],
  "unresolved": [ { "report_id": "demo-r5", "reason": "no_load_table",
                    "missing_frames": [ {"frame_index": 0, "address_hex": "0x7f99…", "reason": "no_load_table", "detail": "…"} ] } ]
}
```

`GET /api/compat-check/{process_start_id}` 响应结构（摘要，混装判例）：

```json
{
  "process_start_id": "demo-p-mix",
  "checked_at": "2026-12-02T20:46:00Z",
  "verdict": "incompatible",
  "verdict_label": "不相容",
  "message": "没有一套清单与所有已定位的待查模块构建相符：进程混装了不相容的模块",
  "snapshot": { "read_consistency": "single_sqlite_snapshot_transaction",
                "reports_total": 2, "map_revision": 1, "manifest_round": 1 },
  "location": { "fingerprint": "3df19dee859d6fc1", "reused_from_cache": false,
                "map_revision": 1, "reports_total": 2,
                "reports": [ { "report_id": "demo-r6", "frame_count": 2,
                               "frames": [ {"frame_index": 0, "address_hex": "0x600000000123",
                                            "located": true, "module_name": "app",
                                            "build_id": "a1b2…", "offset": 291, "offset_hex": "0x123"}, … ] } ],
                "undeterminable_frames": [] },
  "evaluation": { "manifest_round": 1, "checked_modules": ["app", "libc.so.6"], "sets_total": 2,
                  "compatible_sets": [],
                  "excluded_sets": [
                    { "set_id": "release-2026w49-a",
                      "excluded_by": [ {"report_id": "demo-r7", "frame_index": 0, "module_name": "app",
                                        "observed_build_id": "b2c3…", "expected_build_id": "a1b2…"} ],
                      "excluded_by_total": 1, "evidence_truncated": false },
                    { "set_id": "release-2026w49-b",
                      "excluded_by": [ {"report_id": "demo-r6", "frame_index": 0, "module_name": "app",
                                        "observed_build_id": "a1b2…", "expected_build_id": "b2c3…"} ],
                      "excluded_by_total": 1, "evidence_truncated": false } ],
                  "observations": { "app": [ {"build_id": "a1b2…", "frames_total": 1,
                                              "observed_in": [{"report_id": "demo-r6", "frame_index": 0}]}, … ],
                                    "libc.so.6": [ … ] },
                  "modules_without_located_frames": [] }
}
```

判定规则（`verdict`）：

- `incompatible`（不相容）：没有一套清单与所有已定位的待查模块构建相符；
  每套被排除的清单都在 `excluded_by` 中给出能排除它的**报告号和帧序号**（含观测/期望 Build ID）。
- `insufficient_evidence`（证据不足）：仍有相容清单，但存在无法确定模块名的帧
  （`location.undeterminable_frames`：`no_load_table` / `address_outside_load_interval` /
  `module_name_missing`），或有待查模块没有任何已定位帧
  （`evaluation.modules_without_located_frames`）。
- `compatible`（符合）：有相容清单且证据完整。

### 归组算法要点

1. 按 `process_start_id` 取该进程 `revision` 最大的装载表（没有表 → 全部帧 `no_load_table`）。
2. 对每一帧（保持提交顺序）找满足 `start ≤ addr < end` 的模块；找不到 → 该帧
   `address_outside_load_interval`，整份报告进入 `unresolved`。
3. 命中帧计算 `offset = addr - base`，Build ID 去空白转小写；签名元素只保留
   `(build_id, offset)` 与帧序。
4. 仅当**所有帧**都定位成功才参与分组；签名的 canonical JSON 相同即同组，组 ID 由签名哈希派生。
5. 一次 `/api/groups` 调用在一个显式 `BEGIN` 只读事务内取齐报告与当前表（SQLite WAL
   快照隔离），Python 归组只使用这份快照；响应里的分组、清单、计数与 `state_fingerprint`
   同源。写路径用 `BEGIN IMMEDIATE` + 主键/唯一约束保证查重-插入的并发安全。

### 混装核查要点

1. **定位（可缓存）**：按进程启动标识取该进程全部报告与现用装载表，逐帧解析
   `(模块名, Build ID, 偏移)`；定位结果只取决于报告集合与现用表，与清单无关。
2. **缓存沿用**：`location_fingerprint = sha256(报告号+内容指纹集合, 现用表修订+内容指纹)`。
   服务运行期间报告和装载表都未变（指纹相同）时，复查直接沿用上次的定位结果
   （`location.reused_from_cache=true`）；只换清单不会触发重新定位，补报告/改表会。
3. **比对（每次现算）**：把“待查模块 → 实际观测到的 Build ID 集合”与当前清单逐套比对；
   任一观测与某套期望不符即排除该套并记录证据帧。
4. **快照一致**：一次核查的报告、现用表、当前清单在同一个 SQLite 只读事务中读取，
   上报/改表/换清单与核查并行时互不影响，每次核查看到的是同一份当时已提交的状态。

---

## 6. 自测与实测结果（2026-12-02，本交付沙箱）

**环境**：Debian GNU/Linux 12 (bookworm)，x86_64，Python 3.11.2，SQLite 3.40.1；
依赖按 `requirements.txt` 同版本安装：FastAPI 0.115.6、Uvicorn 0.34.0、Pydantic 2.14.4、Starlette 0.41.3。
沙箱内**没有 docker / docker compose 二进制且无 root**，因此 Compose 未在本机实际 build/up
（见第 8 节待补项）；应用以 uvicorn 按容器相同的启动命令实测。

### 6.1 单元测试（纯逻辑）

```
$ python3 -m unittest discover -s tests -t . -v
...
Ran 20 tests in 0.002s
OK
```

- `tests/test_grouping.py`（8 个）：地址多写法解析与越界拒绝；换基址同签名/同组 ID；
  不同 Build ID 分组；旧错表部分定位进 unresolved 且帧级原因正确；revision 2 更正后
  R4 移入目标组；帧顺序不同则不同组；内容哈希跨地址写法稳定。
- `tests/test_compat.py`（12 个）：无表/未命名模块/命名模块的帧定位；符合判定与排除证据
  （精确到报告号+帧序号）；混装（同一进程两个 app 构建）判不相容且逐套证据正确；
  无法确定模块名的帧 → 证据不足；待查模块无已定位帧 → 证据不足；无报告进程 → 证据不足；
  观测汇总；判定文案；定位指纹的稳定性与敏感性（报告集合/表修订变化即变，顺序无关）。

### 6.2 端到端自测（对真实 HTTP 服务 + 真实 SQLite）

```
$ python3 -I scripts/self_test.py http://127.0.0.1:8000
SELF-TEST http://127.0.0.1:8000 运行 20261202204628-ee0ecb：80/80 通过
SELF-TEST RESULT: PASS（换基址 / 不同构建 / 更正移组 / 混装核查 / 补表改判 / 只换清单复查 / 并发 等全部断言通过）
```

- 全新数据库首轮：**80/80 PASS**（日志 `/tmp/compat-final/selftest-fresh.log`）。
- 同一持久库不改代码再跑一轮（脚本按本次 RUN 前缀隔离场景断言）：**80/80 PASS**
  （`/tmp/compat-final/selftest-repeat.log`），证明脚本可重复执行、幂等数据不干扰。

三大归组必测场景的实测输出（最终轮）：

- **换基址**：`[P-…-base1]` 帧 `0x555555554123,0x7f0000001234`（基址 `…4000`/`0x7f00…`）
  与 `[P-…-base2]` 帧 `0x555555556123,0x7f1111111234`（基址平移到 `…6000`/`0x7f11…`）
  解析出的签名均为 `[a1b2…, 0x123] → [c3d4…(libc), 0x1234]`，归入同一确定性组
  `g-8231a8f6b804`（count=2，清单恰为 R1,R2）。
- **不同构建**：R3 与 R1 绝对地址完全相同、逻辑偏移相同，但所属进程装载表中 app 的
  GNU Build ID 为 `b2c3…`，归入 `g-9cba8c64d8c5`（count=1），与 A 组严格分开。
- **更正移组**：R4 在 P-CORR rev1（错误区间）下进入 `unresolved`
  （第 0 帧 `address_outside_load_interval`）；提交 rev2 更正表后，
  `GET /api/groups` 计数由 `resolved=3/unresolved=2` 变为 `resolved=4/unresolved=1`，
  R4 进入 `g-8231a8f6b804`，A 组清单变为 `{R1,R2,R4}` count=3，指纹同步变化；
  随后重放 rev1 原始内容仅返回 duplicate 且当前修订仍为 2、归组不回退；
  新进程先有 rev2 再交 rev1 得到 `409 stale_revision`。

混装核查必测场景的实测输出（最终轮，自测第 8 节）：

- **清单整批更换与校验失败保护**：两套模块名不一致的清单 → `422 validation_error`；
  套号重复 → `422`；两次失败后 `GET /api/manifest` 轮次不变（继续用原清单）。
  合法清单 M1（S1: app=A、S2: app=B，libc 均为 C）→ `201` 新轮次；同内容重放 →
  `200 duplicate` 不增轮次。
- **不相容**：P-MIX 同一进程装载两个不同构建的同名 `app`，报告 K-…-mix1（命中构建A）、
  K-…-mix2（命中构建B）→ `verdict=incompatible`；S1 的 `excluded_by` 指向
  `K-…-mix2` 第 0 帧（观测 B ≠ 期望 A），S2 指向 `K-…-mix1` 第 0 帧（观测 A ≠ 期望 B）。
- **符合**：P-BASE1（app=A/libc=C）→ `compatible`，`compatible_sets=[S1]`，
  S2 被 R1 第 0 帧排除。
- **证据不足**：无装载表进程 P-UNKNOWN → `insufficient_evidence`，
  `modules_without_located_frames=[app, libc.so.6]`，R5 第 0 帧 `no_load_table`。
- **补表改判**：P-FIX 先只有报告（无表）→ `insufficient_evidence`；补交 rev1 装载表后
  复查 → `compatible`（指纹变化 → 重新定位，`reused_from_cache=false`）。
- **只换清单的复查**：P-BASE1 报告/装载表未动，仅 `PUT /api/manifest` 换成不允许 app=A
  的第 2 轮清单 → 复查 `reused_from_cache=true`、`location.fingerprint` 与上次完全相同，
  判定按新清单变为 `incompatible`，两套证据仍指向 R1 第 0 帧；换回首轮内容（第 3 轮）
  后恢复 `compatible`。清单历史 `GET /api/manifest?history=true` 含全部轮次（倒序）。

并发实测（自测第 9 节）：5 个线程并行——1 个持续上报新报告、1 个连续提交装载表
rev2–rev6、1 个连续整批更换清单 4 轮、2 个各做 8 次混装核查——**16 次核查全部返回
合法判定且判定与证据自洽，全程无任何 5xx/异常**；并发落定后 P-CONC 为 `compatible`
（`reports_total=6`、`map_revision=6`、与末轮清单 CONC-A 相符）。

其它实测：

- `bash scripts/demo.sh`（curl 手工流程，固定 `demo-*` ID，干净库）退出码 0；
  冲突提交与旧表提交均打印 `HTTP 409`，非法清单打印 `HTTP 422`；五次核查判定依次为
  符合 → 不相容 → 证据不足 →（补表后）符合 →（只换清单后）不相容且 `reused_from_cache=true`。
- **并发幂等竞赛**：12 个线程同时用同一新报告号提交完全相同内容 →
  状态分布 `{201 accepted: 1, 200 duplicate: 11}`，该进程下库中仅 1 行。
- **嵌套 DB 目录**：`DB_PATH=/tmp/gsb-nested/a/b/crash.db` 时自动创建多级父目录并初始化 schema。
- **接口/文档**：`GET /docs` 返回含 Swagger UI 的页面（200）；`/openapi.json` 含全部路径
  （含 `/api/manifest`、`/api/compat-check/{process_start_id}`）；非法地址 `0xZZZ` 返回
  `422 validation_error` 且错误体可正常 JSON 序列化；未知进程查表返回 `404 map_not_found`；
  无清单时核查返回 `404 manifest_not_found`；`docker-compose.yml` 通过 PyYAML 结构校验。

### 6.3 自测过程中发现并修复的缺陷（如实记录）

首轮端到端自测暴露 2 个真实缺陷，均已修复并回归全绿：

1. `GET /api/groups` 的“每进程最大修订”子查询别名是 `max_rev`，JOIN 条件误写
   `cur.max_revision` → `sqlite3.OperationalError: no such column`，该端点 500。
   已改为 `cur.max_rev`（`app/main.py`）。
2. 自定义 422 处理器直接 `JSONResponse(exc.errors())`，而 Pydantic 错误 `ctx` 里携带
   `AddressError` 异常对象，导致 JSON 序列化 `TypeError`，非法地址也变成 500。
   已在 `app/errors.py` 中用 `json.dumps(..., default=str)` 先净化错误结构。

修复后连续多轮自测全绿（本轮交付：单元 20/20、端到端 80/80）。

---

## 7. 交付前核对（改动清单）

交付物全部位于 `/workspace`（git 仓库 `main` 分支，基线提交 `5cf341c` 为平台归档）：

```
app/__init__.py app/addressing.py app/compat.py app/db.py app/errors.py app/grouping.py
app/main.py app/models.py
scripts/self_test.py scripts/demo.sh scripts/run_local.sh
tests/__init__.py tests/test_grouping.py tests/test_compat.py
Dockerfile docker-compose.yml requirements.txt .dockerignore .gitignore README.md
```

本次在既有平台上的改动：

- 新增 `app/compat.py`（混装核查纯逻辑）、`tests/test_compat.py`（12 个单元测试）；
- `app/db.py` 新增 `manifest_rounds` 表（`CREATE TABLE IF NOT EXISTS`，老库平滑升级）；
- `app/models.py` 新增 `ManifestSetIn`/`ManifestReplace`（套号唯一、各套同一批待查模块名）；
- `app/addressing.py` 新增 `manifest_payload_hash`；
- `app/main.py` 新增 `PUT/GET /api/manifest`、`GET /api/compat-check/{process_start_id}`、
  定位结果进程内缓存、短路径别名、首页与 API 描述更新；版本号 1.0.0 → 1.1.0；
- `scripts/self_test.py` 新增第 8 节（混装核查 29 项断言）与第 9 节（并发 3 项断言），
  总计 48 → 80 项；`scripts/demo.sh` 新增第 7–11 步混装核查演示；
- `docker-compose.yml` 镜像标签同步为 `crash-grouper:1.1.0`。

核对动作与结果：

- `python3 -m py_compile app/*.py scripts/self_test.py tests/*.py` → 通过；
- `bash -n scripts/demo.sh scripts/run_local.sh` → 通过；
- `python3 -m unittest discover -s tests -t .` → 20/20 OK；
- `scripts/self_test.py` 对运行中服务 → 80/80 PASS（全新库与重复运行各一轮）；
- `bash scripts/demo.sh` 对干净库 → 退出码 0，五种判定路径全部走到；
- `docker-compose.yml` YAML 解析与字段核对 → 通过；
- `.gitignore` 已忽略 `__pycache__/`、`data/`、`*.db*`；`.dockerignore` 排除 `.git`、
  测试/脚本/文档与本地数据，镜像只含 `requirements.txt` 与 `app/`。

> 按惯例未自动创建 git commit（用户未要求）；所有改动当前在工作区，可随时 `git add` 提交。

---

## 8. 已实现、实测结论与待补项

### 已实现（对应题面全部硬性要求）

- FastAPI + SQLite 的报告接收与装载表接收，字段与题面一致（报告号、进程启动标识、
  Linux 栈帧绝对地址；装载区间、基址、GNU Build ID、修订号）。
- 同号同内容幂等只计一次；同号内容冲突 409 退回；同修订号同内容幂等、异内容冲突。
- 装载表按进程启动标识独立提交、全版本留痕、修订单调；迟到旧表 409 且绝不覆盖当前新版。
- 按栈帧顺序解析 `(Build ID, 模块内偏移=地址-基址)`，整串相同归一组；定位不全报告单列并给帧级原因。
- `/api/groups` 在单一 SQLite 快照事务内产出分组、清单与计数，附状态指纹；
  补交/更正（新修订）后立即按新表归组——换基址、不同构建、更正移组三场景均有自动化断言与实测输出。
- **发布清单整批更换**：`PUT /api/manifest` 一轮一换、逐轮留痕；各套清单强制同一批
  待查模块名、分别列出各模块 GNU Build ID；校验失败 422，原清单继续生效（不写入任何行）。
- **混装核查**：`GET /api/compat-check/{process_start_id}` 按进程启动标识用现用装载表
  定位该进程所有崩溃报告的栈帧；没有一套清单与所有已定位的待查模块构建相符即报
  **不相容**，并为每套清单指出能排除它的**报告号和帧序号**（含观测/期望 Build ID）；
  仍有相容清单时，无法确定模块名的帧或没有已定位帧的待查模块 → **证据不足**，其余 **符合**。
- **并行与快照**：上报、改表、换清单与核查可并行；每次核查在同一个 SQLite 只读快照
  事务内取报告+现用表+当前清单（WAL 快照隔离），写路径 `BEGIN IMMEDIATE`。
- **复查沿用**：服务运行期间，若该进程的报告和装载表都未变（指纹只含这两者），
  只换了清单的复查沿用上次的栈帧定位结果（`location.reused_from_cache=true`），
  清单比对每次仍按当前清单现算。
- Dockerfile + docker-compose.yml（端口 8000、命名卷、健康检查、非 root），`/docs` 可交互演示；
  另附 curl 演示脚本、80 项端到端自测、20 项单元测试。

### 实测结果

- 单元测试 20/20 通过；端到端自测 80/80 通过（全新库与重复运行均绿）；curl demo 退出 0；
  12 线程同号并发竞赛为 1×201 + 11×200 且仅 1 行；5 线程并行“上报+改表+换清单+核查”
  全程无 5xx、16 次核查判定全部合法自洽；过程中发现的 2 个缺陷已修复回归。
- 三大归组场景结论：**换基址**（R1/R2 绝对地址随 ASLR 平移、偏移一致）同组；
  **不同构建**（同偏移、Build ID A/B 不同）异组；**更正移组**（rev1 定位不全 → rev2 后
  R4 进入 A 组）。
- 混装核查场景结论：**不相容**（同一进程两个 app 构建，逐套证据精确到报告号+帧序号）；
  **符合**（单一构建且证据完整）；**证据不足**（无表/模块无已定位帧）；
  **补表改判**（补交装载表后证据不足 → 符合，缓存失效重新定位）；
  **只换清单的复查**（沿用上次定位结果、指纹不变，按新清单改判）。

### 待补项 / 已知限制

1. **Docker 未在本沙箱实跑**：环境无 `docker`/`docker compose` 且无 root，无法执行
   `docker compose up --build`；compose 文件已做 YAML/字段校验，应用已用与
   `requirements.txt` 同版本依赖在 Python 3.11 下以相同 uvicorn 命令实测。
   在有 Docker 的机器上执行 `docker compose up --build` 即可从 `http://localhost:8000/docs` 演示；
   建议 CI 增加 `docker compose up -d --build && python3 scripts/self_test.py http://localhost:8000`。
2. **/docs 静态资源走公网 CDN**（FastAPI 默认 jsdelivr）；在完全离线的内网演示环境，
   可把 `swagger-ui-dist` 的 `swagger-ui-bundle.js`/`swagger-ui.css` 放入 `app/static/`
   并以 `swagger_js_url/swagger_css_url` 改挂本地 `/static`（当前未内置 vendored 资源）。
3. **定位缓存为进程内存**：`location.reused_from_cache` 的“沿用”只在服务运行期间有效，
   重启后首轮核查重新定位（结果一致，只是多算一次）；多 worker 部署时各 worker 各有
   一份缓存（指纹保证正确性，不影响判定）。如需跨进程共享可换 Redis 等外部缓存。
4. **发布清单为全局单例**（全服务同一轮），与“本轮允许”语义一致；若未来需要按
   产品线/业务分组维护多套清单，可在 `manifest_rounds` 加作用域列。
5. **暂无鉴权与多租户**：定位为值班内网工具；如需接入 SSO/Token 或操作审计，可在路由层加依赖。
6. **报告不可更正**：题面规定同号内容冲突即退回，因此报告本身没有“改内容”端点；
   更正通过装载表新修订实现（已覆盖“更正移组”与“补表改判”）。若未来需要报告勘误，
   可引入“报告号 + 版本”或单独更正单。
7. **归组与核查在应用层全量计算**：当前数据量（值班场景）足够；已对
   `map_versions(process_start_id, revision DESC)` 建索引，报告按主键/排序读取，
   核查定位结果有指纹缓存；若报告量达到百万级，可增加分页/增量物化。
8. 自测脚本假设服务已启动（不负责拉起进程）；本地两条命令即可：
   `bash scripts/run_local.sh` 与 `python3 scripts/self_test.py`。
