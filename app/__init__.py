"""崩溃栈归组服务（FastAPI + SQLite）。

业务术语：
- 报告号 report_id：崩溃报告的唯一编号。
- 进程启动标识 process_start_id：一次进程启动的唯一标识，装载表按它提交与查询。
- 栈帧绝对地址 frames：按栈帧顺序排列的 Linux 用户态绝对地址。
- 装载表 map：某进程启动的模块装载信息（装载区间、基址、GNU Build ID、修订号）。
"""

__version__ = "1.0.0"
