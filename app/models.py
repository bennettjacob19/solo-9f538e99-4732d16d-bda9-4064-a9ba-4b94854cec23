"""HTTP 请求/响应的数据模型。"""
from __future__ import annotations

from typing import Any, List, Optional, Union

from pydantic import BaseModel, Field, field_validator, model_validator

from .addressing import parse_address, parse_frames

# 地址允许 JSON 整数，或带/不带 0x 的字符串（字符串按十六进制还是十进制由 0x 前缀决定）。
AddressInput = Union[int, str]


class ReportCreate(BaseModel):
    """崩溃报告提交体。

    - ``report_id``：报告号；
    - ``process_start_id``：进程启动标识（与装载表的关联键）；
    - ``frames``：按栈帧顺序排列的 Linux 绝对地址，至少 1 帧。
    """

    report_id: str = Field(..., min_length=1, max_length=200, description="报告号，全局唯一")
    process_start_id: str = Field(..., min_length=1, max_length=200, description="进程启动标识")
    frames: List[AddressInput] = Field(
        ...,
        min_length=1,
        max_length=1024,
        description="栈帧绝对地址，按栈帧顺序；支持 12345 或 \"0x7f..\" 写法",
    )

    @field_validator("report_id", "process_start_id")
    @classmethod
    def _strip_required(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("不能为空字符串")
        return value

    @field_validator("frames")
    @classmethod
    def _normalize_frames(cls, value: List[Any]) -> List[int]:
        # 校验后 frames 即为规范化的 List[int]
        return parse_frames(value)


class ModuleMapIn(BaseModel):
    """单个模块的装载信息。

    提交后 ``base/start/end`` 会被原地规范化为 64 位整数。
    """

    name: Optional[str] = Field(None, max_length=300, description="模块名（仅展示用，不参与归组键）")
    build_id: str = Field(..., min_length=1, max_length=128, description="GNU Build ID（十六进制字符串）")
    base: AddressInput = Field(..., description="模块基址（ELF 装载基址）；模块内偏移 = 栈帧地址 - base")
    start: AddressInput = Field(..., description="装载区间起点（含）")
    end: AddressInput = Field(..., description="装载区间终点（不含）")

    @model_validator(mode="after")
    def _normalize_and_check(self) -> "ModuleMapIn":
        base = parse_address(self.base)
        start = parse_address(self.start)
        end = parse_address(self.end)
        if end <= start:
            raise ValueError(f"装载区间必须满足 end > start: [{start:#x}, {end:#x})")
        # 基址是模块的装载基准，应落在该模块装载区间内（含起点、不含终点）。
        if not (start <= base < end):
            raise ValueError(
                "基址必须落在装载区间 [start, end) 内: "
                f"base={base:#x}, interval=[{start:#x},{end:#x})"
            )
        self.base, self.start, self.end = base, start, end
        self.build_id = self.build_id.strip().lower()
        if not self.build_id:
            raise ValueError("GNU Build ID 不能为空")
        if self.name is not None:
            self.name = self.name.strip() or None
        return self

    def normalized(self) -> dict:
        return {
            "name": self.name,
            "build_id": self.build_id,
            "base": int(self.base),
            "start": int(self.start),
            "end": int(self.end),
        }


class MapCreate(BaseModel):
    """装载表提交体：凭进程启动标识另行提交，带修订号。"""

    process_start_id: str = Field(..., min_length=1, max_length=200)
    revision: int = Field(..., ge=1, le=2_000_000_000, description="修订号，单调递增；迟到的旧修订会被退回")
    modules: List[ModuleMapIn] = Field(..., min_length=1, max_length=512)

    @field_validator("process_start_id")
    @classmethod
    def _strip_proc(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("不能为空字符串")
        return value

    @model_validator(mode="after")
    def _check_non_overlapping(self) -> "MapCreate":
        intervals = sorted((int(m.start), int(m.end), m.name or m.build_id) for m in self.modules)
        for prev, cur in zip(intervals, intervals[1:]):
            if cur[0] < prev[1]:
                raise ValueError(
                    f"同一装载表内模块装载区间重叠: "
                    f"[{prev[0]:#x},{prev[1]:#x}) ({prev[2]}) 与 "
                    f"[{cur[0]:#x},{cur[1]:#x}) ({cur[2]})"
                )
        return self

    def normalized_modules(self) -> List[dict]:
        return [m.normalized() for m in self.modules]
