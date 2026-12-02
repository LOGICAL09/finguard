"""FinGuard dashboard web app.

Run it (with the lab's log present) from the project root:
    python -m uvicorn finguard_dashboard.app:app --port 8050 --reload
Then open http://localhost:8050

It reads logs/events.jsonl, so generate some data first, e.g.:
    python -m attack_simulator.replay takeover
"""

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from finguard_dashboard.engine import build_incidents, load_events, summarise

STATIC_DIR = Path(__file__).parent / "static"
DEFAULT_LOG = os.getenv("PAYFLOW_EVENT_LOG", "logs/events.jsonl")


def create_app(event_log_path: str | Path = DEFAULT_LOG) -> FastAPI:
    app = FastAPI(title="FinGuard dashboard")
    app.state.event_log_path = str(event_log_path)

    @app.get("/api/overview")
    def overview():
        events = load_events(app.state.event_log_path)
        incidents = build_incidents(events)
        return {"summary": summarise(events, incidents), "incidents": incidents}

    @app.get("/api/incidents/{incident_id}")
    def incident_detail(incident_id: str):
        events = load_events(app.state.event_log_path)
        for inc in build_incidents(events):
            if inc["id"] == incident_id:
                return inc
        raise HTTPException(status_code=404, detail="incident not found")

    @app.get("/")
    def home():
        return FileResponse(STATIC_DIR / "index.html")

    app.mount("/", StaticFiles(directory=STATIC_DIR), name="static")
    return app


app = create_app()
