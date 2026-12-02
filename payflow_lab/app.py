"""PayFlow lab entry point. Run with:  python -m uvicorn payflow_lab.app:app --reload"""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request

from event_pipeline.schema import EventType
from payflow_lab import api_keys, auth, lab_search, mfa, payments, payouts
from payflow_lab.config import DEV_PEPPER, settings
from payflow_lab.db import init_db
from payflow_lab.event_log import EventLog, redact_query


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


def check_safe_to_start(lab_vulnerable: bool) -> None:
    """Refuse to run in production with lab-only settings."""
    if settings.is_production and lab_vulnerable:
        raise RuntimeError("LAB_VULNERABLE=1 is not allowed in production")
    if settings.is_production and settings.iban_pepper == DEV_PEPPER:
        raise RuntimeError("set a real IBAN_PEPPER in production")


def create_app(
    event_log_path: str | Path | None = None,
    run_init_db: bool = True,
    lab_vulnerable: bool | None = None,
) -> FastAPI:
    lab_vulnerable = settings.lab_vulnerable if lab_vulnerable is None else lab_vulnerable
    check_safe_to_start(lab_vulnerable)
    application = FastAPI(title="PayFlow Europe (lab)", lifespan=lifespan if run_init_db else None)
    application.state.event_log = EventLog(event_log_path or settings.event_log_path)
    application.include_router(auth.router)
    application.include_router(mfa.router)
    application.include_router(api_keys.router)
    application.include_router(payments.router)
    application.include_router(payouts.router)
    application.include_router(lab_search.safe_router)
    if lab_vulnerable:
        application.include_router(lab_search.vulnerable_router)

    @application.middleware("http")
    async def log_every_request(request: Request, call_next):
        """Every request becomes one WEB_REQUEST event, after the response is known."""
        response = await call_next(request)
        request.app.state.event_log.emit(
            request,
            EventType.WEB_REQUEST,
            getattr(request.state, "actor_id", "anonymous"),
            request.url.path,
            resource_type="endpoint",
            role="merchant" if hasattr(request.state, "actor_id") else "external",
            metadata={
                "method": request.method,
                "query": redact_query(request.url.query),
                "status": response.status_code,
                "user_agent": request.headers.get("user-agent", "")[:200],
            },
        )
        return response

    @application.get("/health")
    def health():
        return {"status": "ok"}

    return application


app = create_app()
