from datetime import datetime

from attack_simulator.generator import account_takeover, make_event, normal_day
from correlation_engine.correlate import correlate
from detection_engine.rules import build_profiles, run_rules
from event_pipeline.schema import EventType
from risk_engine.score import calculate_risk, is_incident, severity_label

DAY = datetime(2026, 10, 14)


def incident_for(attack_events):
    """Run attack events through rules and correlation."""
    profiles = build_profiles(normal_day(DAY))
    alerts = []
    for event in attack_events:
        alerts.extend(run_rules(event, profiles))
    return correlate(alerts)


def test_full_attack_is_critical():
    attack_events = account_takeover(DAY.replace(hour=14, minute=5))
    incident = incident_for(attack_events)[0]

    score, breakdown = calculate_risk(incident)

    assert score == 100  # many strong signals together, capped at 100
    assert severity_label(score) == "CRITICAL"
    assert is_incident(score)
    assert len(breakdown) == 6


def test_lone_weak_signal_is_not_an_incident():
    # A single new-device login, same country: one weak signal on its own.
    profiles = build_profiles(normal_day(DAY))
    login = make_event(
        EventType.LOGIN,
        "EMP-SUPPORT-01",
        DAY.replace(hour=10),
        device_id="DEV-UNSEEN",  # new device, but nothing else unusual
    )
    alerts = run_rules(login, profiles)
    incident = correlate(alerts)[0]

    score, _ = calculate_risk(incident)

    assert score == 20  # NEW_DEVICE_LOGIN alone
    assert not is_incident(score)  # below the threshold: not raised to an analyst
    assert severity_label(score) == "LOW"
