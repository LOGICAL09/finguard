import json

from fastapi.testclient import TestClient

from finguard_dashboard.app import create_app
from finguard_dashboard.engine import build_incidents, load_events, summarise


def write_log(path, events):
    path.write_text("".join(json.dumps(e) + "\n" for e in events))


def event(etype, user, ts, query=None, resource="x"):
    e = {
        "event_id": f"e{ts}",
        "event_type": etype,
        "timestamp": f"2026-12-02T10:00:{ts:02d}+00:00",
        "actor": {"user_id": user, "role": "merchant"},
        "source": {"ip": "203.0.113.5", "device_id": "DEV-EVIL", "country": "BR"},
        "target": {"resource_id": resource, "resource_type": "endpoint"},
        "metadata": {},
    }
    if query is not None:
        e["metadata"]["query"] = query
    return e


def test_sql_injection_becomes_a_scored_incident(tmp_path):
    log = tmp_path / "events.jsonl"
    write_log(log, [event("WEB_REQUEST", "user-2", 1, query="q=' or 1=1 --")])
    events = load_events(log)
    incidents = build_incidents(events)
    assert len(incidents) == 1
    assert incidents[0]["severity"] in {"MEDIUM", "HIGH", "CRITICAL"}
    assert any(b["alert_type"] == "SQL_INJECTION_ATTEMPT" for b in incidents[0]["breakdown"])


def test_incidents_are_sorted_by_score_desc(tmp_path):
    log = tmp_path / "events.jsonl"
    write_log(
        log,
        [
            event("API_KEY_CREATED", "user-9", 1, resource="api-keys/1"),  # low score
            event("WEB_REQUEST", "user-2", 2, query="q=' or 1=1 --"),  # higher score
        ],
    )
    incidents = build_incidents(load_events(log))
    scores = [i["score"] for i in incidents]
    assert scores == sorted(scores, reverse=True)


def test_summary_counts_by_severity(tmp_path):
    log = tmp_path / "events.jsonl"
    write_log(log, [event("WEB_REQUEST", "user-2", 1, query="q=' or 1=1 --")])
    events = load_events(log)
    summary = summarise(events, build_incidents(events))
    assert summary["events"] == 1
    assert sum(summary["by_severity"].values()) == summary["incidents"]


def test_api_overview_and_detail(tmp_path):
    log = tmp_path / "events.jsonl"
    write_log(log, [event("WEB_REQUEST", "user-2", 1, query="q=' or 1=1 --")])
    client = TestClient(create_app(event_log_path=log))

    overview = client.get("/api/overview").json()
    assert overview["summary"]["incidents"] == 1
    incident_id = overview["incidents"][0]["id"]

    detail = client.get(f"/api/incidents/{incident_id}")
    assert detail.status_code == 200
    assert detail.json()["id"] == incident_id
    assert client.get("/api/incidents/INC-9999").status_code == 404


def test_home_page_loads(tmp_path):
    log = tmp_path / "events.jsonl"
    log.write_text("")
    client = TestClient(create_app(event_log_path=log))
    page = client.get("/")
    assert page.status_code == 200
    assert "FinGuard" in page.text
