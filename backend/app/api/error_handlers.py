"""Centralized exception handlers returning standardized ErrorResponse payloads."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.exceptions import InkSentryError
from app.core.logging import correlation_id_ctx, get_logger
from app.schemas.responses import ErrorBodyDTO, ErrorDetailDTO, ErrorResponse

logger = get_logger("inksentry.errors")


def _get_correlation_id(request: Request) -> str:
    return getattr(request.state, "correlation_id", correlation_id_ctx.get())


def register_exception_handlers(app: FastAPI) -> None:
    """Attach safe, non-leaking exception handlers to the FastAPI app."""

    @app.exception_handler(InkSentryError)
    async def handle_inksentry_error(request: Request, exc: InkSentryError) -> JSONResponse:
        cid = _get_correlation_id(request)
        details = [
            ErrorDetailDTO(field=str(d.get("field", "input")), issue=str(d.get("issue", "invalid")))
            for d in exc.details
        ]
        body = ErrorResponse(
            error=ErrorBodyDTO(
                code=exc.error_code,
                message=exc.message,
                correlation_id=cid,
                details=details,
            )
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=body.model_dump(mode="json"),
            headers=getattr(exc, "headers", None) or None,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        cid = _get_correlation_id(request)
        details: list[ErrorDetailDTO] = []
        for err in exc.errors()[:20]:
            loc = ".".join(str(part) for part in err.get("loc", ("body",)))
            msg = str(err.get("msg", "Invalid input"))
            details.append(ErrorDetailDTO(field=loc[:128], issue=msg[:256]))

        body = ErrorResponse(
            error=ErrorBodyDTO(
                code="VALIDATION_ERROR",
                message="Request validation failed.",
                correlation_id=cid,
                details=details,
            )
        )
        return JSONResponse(status_code=422, content=body.model_dump(mode="json"))

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        cid = _get_correlation_id(request)
        body = ErrorResponse(
            error=ErrorBodyDTO(
                code=f"HTTP_{exc.status_code}",
                message=str(exc.detail) if exc.detail else "HTTP error occurred.",
                correlation_id=cid,
                details=[],
            )
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=body.model_dump(mode="json"),
            headers=getattr(exc, "headers", None) or None,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        cid = _get_correlation_id(request)
        # Log exception type only; never expose stack traces or raw user payloads to clients.
        logger.error(
            f"unhandled_exception type={type(exc).__name__}",
            extra={"event": "unhandled_exception", "correlation_id": cid},
        )
        body = ErrorResponse(
            error=ErrorBodyDTO(
                code="INTERNAL_ERROR",
                message="An unexpected internal error occurred.",
                correlation_id=cid,
                details=[],
            )
        )
        return JSONResponse(status_code=500, content=body.model_dump(mode="json"))
