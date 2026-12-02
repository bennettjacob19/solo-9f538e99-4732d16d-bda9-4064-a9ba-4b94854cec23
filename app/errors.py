"""统一的业务错误与 FastAPI 异常处理。"""
from __future__ import annotations

import json
from typing import Any, Optional

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class ApiError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}


class ConflictError(ApiError):
    def __init__(self, code: str, message: str, details: Optional[dict[str, Any]] = None) -> None:
        super().__init__(409, code, message, details)


class StaleRevisionError(ConflictError):
    def __init__(self, process_start_id: str, submitted: int, current: int) -> None:
        super().__init__(
            "stale_revision",
            f"装载表修订号 {submitted} 落后于当前生效修订号 {current}，迟到的旧表不能覆盖新版",
            {
                "process_start_id": process_start_id,
                "submitted_revision": submitted,
                "current_revision": current,
            },
        )


async def api_error_handler(_request: Request, exc: ApiError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message, "details": exc.details}},
    )


async def validation_error_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    # Pydantic 错误的 ctx 中可能携带异常对象（如 AddressError），
    # 直接交给 JSONResponse 会序列化失败，这里统一转成可 JSON 化的结构。
    safe_errors = json.loads(json.dumps(exc.errors(), default=str, ensure_ascii=False))
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "validation_error",
                "message": "请求参数校验失败",
                "details": {"errors": safe_errors},
            }
        },
    )
