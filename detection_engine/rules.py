from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import unquote_plus

from detection_engine.geo import min_travel_hours
from event_pipeline.schema import Event, EventType

# Text patterns that often appear in SQL injection attempts
SQLI_PATTERNS = ["' or ", " or 1=1", "union select", "; drop ", "sleep("]
XSS_PATTERNS = ["<script", "onerror=", "onload=", "javascript:"]
PATH_TRAVERSAL_PATTERNS = ["../", "..\\", "/etc/passwd"]


@dataclass
class Alert:
    alert_type: str  # the name of the rule that fired
    event: Event  # the event that triggered it
    reason: str  # a plain-language explanation


def build_profiles(history):
    """Learn what is normal for each user, using clean history only."""
    profiles = {}
    for event in history:
        if event.event_type == EventType.LOGIN:
            user_id = event.actor.user_id
            if user_id not in profiles:
                profiles[user_id] = {"devices": set(), "countries": set()}
            profiles[user_id]["devices"].add(event.source.device_id)
            profiles[user_id]["countries"].add(event.source.country)
    return profiles


def run_rules(event, profiles):
    """Check ONE event against all rules and return a list of alerts."""
    alerts = []

    # Safely fetch profile if profiles dictionary is provided
    profile = profiles.get(event.actor.user_id) if profiles and event.actor else None

    # Rules about logins (we need the user's normal profile)
    if event.event_type == EventType.LOGIN and profile is not None:
        if event.source.device_id not in profile["devices"]:
            alerts.append(
                Alert(
                    "NEW_DEVICE_LOGIN",
                    event,
                    "Login from a new device not seen before for this user",
                )
            )
        if event.source.country not in profile["countries"]:
            alerts.append(
                Alert(
                    "UNUSUAL_LOCATION",
                    event,
                    "Login from a new country not seen before for this user",
                )
            )

    # Rule about role changes
    if event.event_type == EventType.ROLE_CHANGED:
        if event.metadata.get("new_role") == "admin":
            alerts.append(
                Alert(
                    "PRIVILEGE_ESCALATION",
                    event,
                    "Role was upgraded to admin",
                )
            )

    # Rule: MFA settings were changed
    if event.event_type == EventType.MFA_CHANGED:
        alerts.append(
            Alert(
                "MFA_CHANGED",
                event,
                "MFA settings were changed",
            )
        )

    # Rule: a new API key was created
    if event.event_type == EventType.API_KEY_CREATED:
        alerts.append(
            Alert(
                "NEW_API_KEY",
                event,
                "A new API key was created",
            )
        )

    # Rule: a production resource was opened
    if event.event_type == EventType.RESOURCE_ACCESS:
        if event.target and event.target.resource_id.startswith("prod"):
            alerts.append(
                Alert(
                    "SENSITIVE_RESOURCE_ACCESS",
                    event,
                    "A production resource was accessed",
                )
            )

    # Rule: a web request that looks like a web attack
    if event.event_type == EventType.WEB_REQUEST:
        raw_query = event.metadata.get("q") or event.metadata.get("query", "")
        query = unquote_plus(raw_query).lower()

        for pattern in SQLI_PATTERNS:
            if pattern in query:
                alerts.append(
                    Alert(
                        "SQL_INJECTION_ATTEMPT",
                        event,
                        f"web request to {event.target.resource_id} "
                        "contains an SQL injection pattern",
                    )
                )
                break

        for pattern in XSS_PATTERNS:
            if pattern in query:
                alerts.append(
                    Alert(
                        "XSS_ATTEMPT",
                        event,
                        f"web request to {event.target.resource_id} contains an XSS pattern",
                    )
                )
                break

        for pattern in PATH_TRAVERSAL_PATTERNS:
            if pattern in query:
                alerts.append(
                    Alert(
                        "PATH_TRAVERSAL_ATTEMPT",
                        event,
                        f"web request to {event.target.resource_id} "
                        "contains a path traversal pattern",
                    )
                )
                break

    return alerts


def detect_brute_force(events, window_minutes=5, threshold=5):
    """Find users with many failed logins in short time."""
    window = timedelta(minutes=window_minutes)
    alerts = []

    # Collect the failed logins of each user
    failed_by_user = {}
    for event in events:
        if event.event_type == EventType.LOGIN_FAILED:
            user_id = event.actor.user_id
            if user_id not in failed_by_user:
                failed_by_user[user_id] = []
            failed_by_user[user_id].append(event)

    # Look for `threshold` failures inside one time window
    for failed_events in failed_by_user.values():
        failed_events.sort(key=lambda ev: ev.timestamp)

        for i in range(len(failed_events) - threshold + 1):
            first = failed_events[i]
            last = failed_events[i + threshold - 1]
            if last.timestamp - first.timestamp <= window:
                alerts.append(
                    Alert(
                        "BRUTE_FORCE",
                        last,
                        f"{threshold} or more failed logins within {window_minutes} minutes",
                    )
                )
                break  # one alert per user is enough

    return alerts


def detect_password_spray(events, window_minutes=10, distinct_users=5):
    """Find ONE source IP that fails login against MANY different accounts.

    This is the opposite shape of brute force. Brute force hammers ONE
    account with many guesses, so detect_brute_force groups by user. A
    password spray tries ONE common password against MANY accounts, so
    each account sees only a failure or two -- the per-user detector never
    reaches its threshold and misses it. Here we group by source IP instead
    and count how many DIFFERENT accounts it attacked inside the window.
    """
    window = timedelta(minutes=window_minutes)
    alerts = []

    # Collect the failed logins of each source IP
    failed_by_ip = {}
    for event in events:
        if event.event_type == EventType.LOGIN_FAILED:
            ip = event.source.ip
            failed_by_ip.setdefault(ip, []).append(event)

    # Look for `distinct_users` different victims from one IP inside one window
    for ip_events in failed_by_ip.values():
        ip_events.sort(key=lambda ev: ev.timestamp)

        for i in range(len(ip_events)):
            window_end = ip_events[i].timestamp + window
            victims = set()
            last = ip_events[i]
            for ev in ip_events[i:]:
                if ev.timestamp > window_end:
                    break
                victims.add(ev.actor.user_id)
                last = ev

            if len(victims) >= distinct_users:
                alerts.append(
                    Alert(
                        "PASSWORD_SPRAY",
                        last,
                        f"{len(victims)} different accounts failed login from one "
                        f"source ({ip_events[i].source.ip}) within {window_minutes} minutes",
                    )
                )
                break  # one alert per IP is enough

    return alerts


def detect_impossible_travel(events):
    """Find a user whose two logins are too far apart to travel between in time.

    We look at each user's logins in order. For every neighbouring pair from
    DIFFERENT countries, we ask geo.min_travel_hours: what is the fastest a
    person could get from one country to the other? If the real gap between the
    two logins is SMALLER than that, the person would have had to teleport --
    so the account is almost certainly being used from two places at once.

    Unknown countries are skipped (we do not guess when we cannot measure).
    """
    alerts = []

    # Collect the logins of each user
    logins_by_user = {}
    for event in events:
        if event.event_type == EventType.LOGIN and event.actor:
            logins_by_user.setdefault(event.actor.user_id, []).append(event)

    for logins in logins_by_user.values():
        logins.sort(key=lambda ev: ev.timestamp)

        for earlier, later in zip(logins, logins[1:], strict=False):
            needed_hours = min_travel_hours(earlier.source.country, later.source.country)
            if needed_hours is None:
                continue  # one of the countries is unknown; cannot judge

            actual_gap = later.timestamp - earlier.timestamp
            actual_hours = actual_gap.total_seconds() / 3600

            if actual_hours < needed_hours:
                alerts.append(
                    Alert(
                        "IMPOSSIBLE_TRAVEL",
                        later,
                        f"login from {earlier.source.country} then {later.source.country} "
                        f"only {actual_hours:.1f}h apart; the trip needs at least "
                        f"{needed_hours:.1f}h",
                    )
                )
                break  # one alert per user is enough

    return alerts


def detect_scanner(events, window_minutes=2, threshold=8):
    """Find visitors who get 'page not found' for many different pages, fast."""
    window = timedelta(minutes=window_minutes)
    alerts = []

    # Collect the 404 requests of each visitor
    not_found_by_visitor = {}
    for event in events:
        if event.event_type == EventType.WEB_REQUEST and event.metadata.get("status") == 404:
            visitor = event.actor.user_id
            if visitor not in not_found_by_visitor:
                not_found_by_visitor[visitor] = []
            not_found_by_visitor[visitor].append(event)

    # Look for `threshold` different pages inside one time window
    for not_found_events in not_found_by_visitor.values():
        not_found_events.sort(key=lambda ev: ev.timestamp)

        for i in range(len(not_found_events) - threshold + 1):
            group = not_found_events[i : i + threshold]
            gap = group[-1].timestamp - group[0].timestamp

            different_pages = set()
            for ev in group:
                different_pages.add(ev.target.resource_id)

            if gap <= window and len(different_pages) >= threshold:
                alerts.append(
                    Alert(
                        "SCANNER_ACTIVITY",
                        group[-1],
                        f"{threshold} or more different pages "
                        f"not found within {window_minutes} minutes",
                    )
                )
                break  # one alert per visitor is enough

    return alerts
