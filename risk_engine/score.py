# How many points each piece of evidence adds to an incident's risk.
#
# The weight reflects two things: how dangerous the signal is, and how often
# it ALSO happens for an innocent reason. Signals that are often legitimate
# (a new phone, a work trip) get a small weight; signals that almost never
# have an innocent explanation (SQL injection, impossible travel) get a large
# one. A lone weak signal stays below the incident threshold; a strong signal,
# or several weak ones together, crosses it.
RISK_POINTS = {
    # weak on their own (common for innocent reasons)
    "NEW_DEVICE_LOGIN": 20,
    "UNUSUAL_LOCATION": 20,
    "NEW_API_KEY": 20,
    "MFA_CHANGED": 25,
    "SENSITIVE_RESOURCE_ACCESS": 25,
    # strong on their own (rarely innocent)
    "SCANNER_ACTIVITY": 40,
    "XSS_ATTEMPT": 40,
    "PATH_TRAVERSAL_ATTEMPT": 40,
    "PRIVILEGE_ESCALATION": 40,
    "BRUTE_FORCE": 45,
    "PASSWORD_SPRAY": 45,  # nosec B105 - risk weight, not a password (key just contains "PASSWORD")
    "SQL_INJECTION_ATTEMPT": 50,
    "IMPOSSIBLE_TRAVEL": 50,
}

# An incident counts as real only when its score reaches this line. It sits
# ABOVE a single weak signal (20-25) and AT/BELOW any single strong signal
# (40+), so one new device or one new country alone is NOT an incident, but a
# real attack always is.
INCIDENT_THRESHOLD = 40


def calculate_risk(incident):
    """Add up the points for an incident. Return the score and the breakdown."""
    breakdown = []  # one entry per piece of evidence: (name, points, reason)
    seen = set()  # alert types we already counted
    total = 0

    for alert in incident.alerts:
        # Count each type of evidence only once per incident
        if alert.alert_type in seen:
            continue
        seen.add(alert.alert_type)

        points = RISK_POINTS.get(alert.alert_type, 0)  # unknown type adds 0
        breakdown.append((alert.alert_type, points, alert.reason))
        total += points

    score = min(total, 100)  # the score never goes above 100
    return score, breakdown


def is_incident(score):
    """True if the score is high enough to raise a real incident for an analyst."""
    return score >= INCIDENT_THRESHOLD


def severity_label(score):
    """Turn a score into a word the analyst understands."""
    if score <= 30:
        return "LOW"
    if score <= 60:
        return "MEDIUM"
    if score <= 80:
        return "HIGH"
    return "CRITICAL"
