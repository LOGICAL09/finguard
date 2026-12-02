"""Turn a raw event log into scored, explained incidents for the dashboard.

Nothing new is detected here: this only wires together the engine FinGuard already has
(detection_engine, correlation_engine, risk_engine) so the dashboard and the tests see
exactly the same results.
"""

from pathlib import Path

from correlation_engine.correlate import correlate
from detection_engine.rules import run_rules
from event_pipeline.schema import Event
from payflow_lab.event_log import EventLog
from risk_engine.explain import explain_incident
from risk_engine.score import calculate_risk, severity_label


def load_events(path: str | Path) -> list[Event]:
    return EventLog(path).read()


def _event_view(alert) -> dict:
    e = alert.event
    return {
        "time": e.timestamp.isoformat(),
        "alert_type": alert.alert_type,
        "reason": alert.reason,
        "actor": e.actor.user_id,
        "ip": e.source.ip,
        "country": e.source.country,
        "device": e.source.device_id,
        "resource": e.target.resource_id,
    }


def build_incidents(events: list[Event]) -> list[dict]:
    """Run every event through the rules, group the alerts, score and explain them.

    Profiles are left empty on purpose: profile-based rules (new device, new country)
    arrive with proper baselines in week 6. Today the dashboard shows what the current
    rules catch, which is exactly the honest picture.
    """
    alerts = [a for e in events for a in run_rules(e, {})]
    incidents = []
    for incident in correlate(alerts):
        score, breakdown = calculate_risk(incident)
        incidents.append(
            {
                "id": incident.incident_id,
                "account": incident.user_id,
                "score": score,
                "severity": severity_label(score),
                "signal_count": len(incident.alerts),
                "first_seen": incident.alerts[0].event.timestamp.isoformat(),
                "last_seen": incident.alerts[-1].event.timestamp.isoformat(),
                "explanation": explain_incident(incident, score, breakdown),
                "breakdown": [
                    {"alert_type": name, "points": pts, "reason": reason}
                    for name, pts, reason in breakdown
                ],
                "timeline": [_event_view(a) for a in incident.alerts],
            }
        )
    # Highest risk first; that is what an analyst wants at the top.
    incidents.sort(key=lambda i: i["score"], reverse=True)
    return incidents


_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def summarise(events: list[Event], incidents: list[dict]) -> dict:
    counts = dict.fromkeys(_SEVERITY_ORDER, 0)
    for inc in incidents:
        counts[inc["severity"]] += 1
    return {
        "events": len(events),
        "incidents": len(incidents),
        "by_severity": counts,
    }
