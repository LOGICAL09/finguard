from datetime import datetime

from attack_simulator.generator import account_takeover, brute_force_attack, make_event, normal_day
from correlation_engine.correlate import correlate
from detection_engine.rules import build_profiles, detect_brute_force, run_rules
from event_pipeline.schema import EventType
from incident_response.playbook import classify_incident, pending_approvals, run_playbook
from risk_engine.score import calculate_risk

DAY = datetime(2026, 10, 14)


def incident_for(attack_events):
    profiles = build_profiles(normal_day(DAY))
    alerts = []
    for event in attack_events:
        alerts.extend(run_rules(event, profiles))
    return correlate(alerts)[0]


def test_full_attack_runs_the_account_takeover_playbook():
    incident = incident_for(account_takeover(DAY.replace(hour=14, minute=5)))
    score, _ = calculate_risk(incident)

    audit_log = run_playbook(incident, score)

    assert classify_incident(incident) == "ACCOUNT_TAKEOVER"
    assert len(audit_log) == 6


def test_dangerous_steps_wait_for_approval_safe_steps_run():
    incident = incident_for(account_takeover(DAY.replace(hour=14, minute=5)))
    score, _ = calculate_risk(incident)

    audit_log = run_playbook(incident, score)
    by_action = {entry["action"]: entry for entry in audit_log}

    # money/account steps must never run on their own
    assert by_action["HOLD_PAYOUT"]["status"] == "PENDING_APPROVAL"
    assert by_action["REVOKE_API_KEY"]["status"] == "PENDING_APPROVAL"
    # safe internal steps are done by the engine
    assert by_action["NOTIFY_SECURITY"]["status"] == "EXECUTED"
    assert by_action["FLAG_FOR_REVIEW"]["status"] == "EXECUTED"
    # four dangerous steps are pending
    assert len(pending_approvals(audit_log)) == 4


def test_credential_attack_blocks_the_source_ip():
    events = brute_force_attack(DAY.replace(hour=11))
    incident = correlate(detect_brute_force(events))[0]
    score, _ = calculate_risk(incident)

    audit_log = run_playbook(incident, score)
    by_action = {entry["action"]: entry for entry in audit_log}

    assert classify_incident(incident) == "CREDENTIAL_ATTACK"
    assert by_action["BLOCK_SOURCE_IP"]["status"] == "PENDING_APPROVAL"


def test_weak_incident_does_not_trigger_playbook():
    # One lone new-device login: scores 20, below the incident threshold.
    login = make_event(
        EventType.LOGIN, "EMP-SUPPORT-01", DAY.replace(hour=10), device_id="DEV-UNSEEN"
    )
    incident = incident_for([login])
    score, _ = calculate_risk(incident)

    assert run_playbook(incident, score) == []
