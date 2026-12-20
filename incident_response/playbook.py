"""Decide what to DO about an incident, safely.

Each playbook is a list of response steps. A step that touches money or an
account (hold a payout, block an IP, revoke a key) is DANGEROUS: a human must
approve it, so the engine never does it on its own -- it records the step as
PENDING_APPROVAL. Safe, internal steps (notify the team, flag for review) the
engine does itself and records as EXECUTED. Every step, either way, lands in an
audit log: who/what/when/why.

Part 2 will connect the approved dangerous steps to the PayFlow lab (for real).
Here we build the decision and the audit trail.
"""

from risk_engine.score import is_incident

# Each step: (action, description, dangerous?)
# dangerous=True  -> touches money/account -> needs human approval (PENDING_APPROVAL)
# dangerous=False -> safe internal action  -> engine does it now (EXECUTED)
PLAYBOOKS = {
    "ACCOUNT_TAKEOVER": [
        ("HOLD_PAYOUT", "Hold any pending payout before money leaves", True),
        ("REVOKE_API_KEY", "Revoke the suspicious API key", True),
        ("FORCE_LOGOUT", "Force logout of all active sessions", True),
        ("REVERT_ROLE", "Revert the role to its previous level", True),
        ("NOTIFY_SECURITY", "Notify the security team", False),
        ("FLAG_FOR_REVIEW", "Flag the account for manual review", False),
    ],
    "CREDENTIAL_ATTACK": [
        ("BLOCK_SOURCE_IP", "Block the attacking source IP", True),
        ("NOTIFY_SECURITY", "Notify the security team", False),
        ("FLAG_FOR_REVIEW", "Flag the targeted accounts for review", False),
    ],
    "WEB_ATTACK": [
        ("BLOCK_SOURCE_IP", "Block the attacking source IP", True),
        ("NOTIFY_SECURITY", "Notify the security team", False),
    ],
    "SUSPICIOUS_ACTIVITY": [
        ("NOTIFY_SECURITY", "Notify the security team", False),
        ("FLAG_FOR_REVIEW", "Flag for manual review", False),
    ],
}


def classify_incident(incident):
    """Decide what type of incident this is, from its evidence."""
    types = {alert.alert_type for alert in incident.alerts}

    login_anomaly = "NEW_DEVICE_LOGIN" in types or "UNUSUAL_LOCATION" in types

    # A stolen/compromised account: either it climbed to admin, or the same
    # account appeared in two places at once.
    if (login_anomaly and "PRIVILEGE_ESCALATION" in types) or "IMPOSSIBLE_TRAVEL" in types:
        return "ACCOUNT_TAKEOVER"

    if "BRUTE_FORCE" in types or "PASSWORD_SPRAY" in types:
        return "CREDENTIAL_ATTACK"

    web = {"SQL_INJECTION_ATTEMPT", "XSS_ATTEMPT", "PATH_TRAVERSAL_ATTEMPT", "SCANNER_ACTIVITY"}
    if types & web:
        return "WEB_ATTACK"

    return "SUSPICIOUS_ACTIVITY"


def _source_ip(incident):
    for alert in incident.alerts:
        ip = alert.event.source.ip
        if ip and ip != "unknown":
            return ip
    return "unknown"


def run_playbook(incident, score):
    """Decide and record the response for one incident. Returns an audit log.

    Only RAISED incidents (score at/above the week-6 threshold) get a response.
    Dangerous steps are recorded PENDING_APPROVAL (a human must approve); safe
    steps are recorded EXECUTED (the engine did them).
    """
    audit_log = []

    if not is_incident(score):
        return audit_log  # below threshold: not even raised, so no response

    incident_type = classify_incident(incident)
    steps = PLAYBOOKS.get(incident_type, PLAYBOOKS["SUSPICIOUS_ACTIVITY"])
    action_time = incident.alerts[-1].event.timestamp
    source_ip = _source_ip(incident)

    for action, description, dangerous in steps:
        audit_log.append(
            {
                "incident_id": incident.incident_id,
                "incident_type": incident_type,
                "action": action,
                "description": description,
                # dangerous actions wait for a human; safe ones are done now
                "status": "PENDING_APPROVAL" if dangerous else "EXECUTED",
                "human_approval_required": dangerous,
                "target_user": incident.user_id,
                "target_ip": source_ip,
                "timestamp": action_time,
            }
        )

    return audit_log


def pending_approvals(audit_log):
    """The dangerous steps still waiting for a human to approve them."""
    return [entry for entry in audit_log if entry["status"] == "PENDING_APPROVAL"]
