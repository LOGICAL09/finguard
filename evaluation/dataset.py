"""Build a labelled dataset: realistic normal traffic plus known attacks.

The key idea is GROUND TRUTH. We generate the events ourselves, so we know exactly
which ones belong to an attack. That answer key (the labels) lets us measure the rules.
The rules never see the labels.

Normal traffic on purpose includes activity that LOOKS suspicious but is harmless:
a employee on a new phone, a employee travelling abroad, a genuine bank change, a big
festive payout, a customer named O'Brien. These create the false-positive pressure a
real detection system must survive.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from attack_simulator.generator import (
    account_takeover,
    brute_force_attack,
    make_event,
    normal_day,
    path_traversal_attack,
    scanner_attack,
    sql_injection_attack,
    xss_attack,
)
from event_pipeline.schema import Event, EventType


@dataclass
class LabeledDataset:
    clean_history: list[Event]  # past normal days, used only to learn profiles
    events: list[Event]  # the test day the rules run on
    # event_id -> scenario name for every attack event. Missing id == normal event.
    attack_labels: dict[str, str] = field(default_factory=dict)
    scenarios: set[str] = field(default_factory=set)

    def is_attack(self, event: Event) -> bool:
        return event.event_id in self.attack_labels

    @property
    def normal_events(self) -> list[Event]:
        return [e for e in self.events if not self.is_attack(e)]


# ---- realistic benign activity that resembles an attack (should NOT be an incident) ----


def travelling_employee(ts: datetime) -> list[Event]:
    """A real employee logs in from a nearby country, hours after their home login.

    New country (so the location rule still fires), but the gap from their
    morning NL login is large enough that the trip is physically plausible --
    impossible-travel must NOT fire on this.
    """
    return [make_event(EventType.LOGIN, "EMP-DEV-01", ts, country="DE", ip="203.0.113.50")]


def employee_new_phone(ts: datetime) -> list[Event]:
    """A real employee signs in from a brand-new device."""
    return [make_event(EventType.LOGIN, "EMP-ADMIN-01", ts, device_id="DEV-NEWPHONE")]


def genuine_bank_change(ts: datetime) -> list[Event]:
    """A real merchant updates their payout bank account."""
    return [
        make_event(
            EventType.PAYOUT_ACCOUNT_CHANGED,
            "EMP-SUPPORT-01",
            ts,
            resource_id="merchants/1/payout-account",
            resource_type="payout_account",
            metadata={"first_account": False, "iban_last4": "7788"},
        )
    ]


def festive_payout(ts: datetime) -> list[Event]:
    """A real, larger-than-usual payout during a sale season."""
    return [
        make_event(
            EventType.PAYOUT_REQUESTED,
            "EMP-SUPPORT-01",
            ts,
            resource_id="payouts/55",
            resource_type="payout",
            metadata={"amount_minor": 480000, "currency": "EUR"},
        )
    ]


def benign_searches(ts: datetime) -> list[Event]:
    """Harmless searches, including a name with an apostrophe (looks a little like SQLi)."""
    out = []
    for i, q in enumerate(["O'Brien refund", "men's shoes", "order #4821"]):
        out.append(
            make_event(
                EventType.WEB_REQUEST,
                "EMP-SUPPORT-01",
                ts + timedelta(minutes=i),
                resource_id="/search",
                resource_type="endpoint",
                metadata={"query": f"q={q}", "status": 200},
            )
        )
    return out


def password_spray(ts: datetime, accounts: int = 15) -> list[Event]:
    """One attacker IP tries ONE password against MANY accounts (one failure each)."""
    out = []
    for i in range(accounts):
        out.append(
            make_event(
                EventType.LOGIN_FAILED,
                f"EMP-STAFF-{i:02d}",
                ts + timedelta(seconds=i * 5),
                ip="203.0.113.66",
                device_id="DEV-SPRAY",
                country="BR",
                metadata={"reason": "bad_credentials"},
            )
        )
    return out


def impossible_travel_attack(ts: datetime, user_id: str = "EMP-ADMIN-01") -> list[Event]:
    """One account seen in two far-apart countries minutes apart (shared/stolen login).

    The first login looks completely normal (home country, usual device). Only
    the travel-time check links it to the second, far-country login: no human
    could be in NL and then BR twenty minutes later.
    """
    return [
        make_event(EventType.LOGIN, user_id, ts, country="NL"),
        make_event(
            EventType.LOGIN,
            user_id,
            ts + timedelta(minutes=20),
            country="BR",
            ip="203.0.113.90",
            device_id="DEV-IMP",
        ),
    ]


def _tag(dataset: LabeledDataset, events: list[Event], scenario: str) -> None:
    dataset.scenarios.add(scenario)
    for e in events:
        dataset.attack_labels[e.event_id] = scenario
    dataset.events.extend(events)


def build_dataset(seed: int = 7) -> LabeledDataset:
    """Three clean past days to learn profiles, then one busy test day with attacks mixed in."""
    base = datetime(2026, 12, 1, 9, 0, 0)

    clean = []
    for d in range(3):
        clean.extend(normal_day(base + timedelta(days=d), seed=seed + d))

    ds = LabeledDataset(clean_history=clean, events=[])
    test_day = base + timedelta(days=7)

    # --- normal traffic on the test day (should produce NO incidents) ---
    ds.events.extend(normal_day(test_day, seed=seed + 99))
    ds.events.extend(travelling_employee(test_day.replace(hour=14)))
    ds.events.extend(employee_new_phone(test_day.replace(hour=12)))
    ds.events.extend(genuine_bank_change(test_day.replace(hour=13)))
    ds.events.extend(festive_payout(test_day.replace(hour=13, minute=5)))
    ds.events.extend(benign_searches(test_day.replace(hour=14)))

    # --- attacks mixed in (each tagged as ground truth) ---
    _tag(ds, account_takeover(test_day.replace(hour=15)), "account_takeover")
    _tag(ds, brute_force_attack(test_day.replace(hour=15, minute=30)), "brute_force")
    _tag(ds, sql_injection_attack(test_day.replace(hour=16)), "sql_injection")
    _tag(ds, xss_attack(test_day.replace(hour=16, minute=10)), "xss")
    _tag(ds, path_traversal_attack(test_day.replace(hour=16, minute=20)), "path_traversal")
    _tag(ds, scanner_attack(test_day.replace(hour=16, minute=30)), "scanner")
    _tag(ds, password_spray(test_day.replace(hour=17)), "password_spray")
    _tag(ds, impossible_travel_attack(test_day.replace(hour=10)), "impossible_travel")

    ds.events.sort(key=lambda e: e.timestamp)
    return ds
