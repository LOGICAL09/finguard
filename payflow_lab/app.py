"""PayFlow lab entry point. Run with:  python -m uvicorn payflow_lab.app:app --reload"""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from payflow_lab import auth
from payflow_lab.db import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


def create_app() -> FastAPI:
    application = FastAPI(title="PayFlow Europe (lab)", lifespan=lifespan)
    application.include_router(auth.router)

    @application.get("/health")
    def health():
        return {"status": "ok"}

    return application


app = create_app()
