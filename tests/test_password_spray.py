from datetime import datetime, timedelta

from detection_engine.rules import detect_password_spray
from evaluation.dataset import password_spray
from event_pipeline.schema import EventType

DAY = datetime(2026, 10, 14)


def _failed_login(user_id, ts, ip):
    from attack_simulator.generator import make_event

    return make_event(
        EventType.LOGIN_FAILED,
        user_id,
        ts,
        ip=ip,
        metadata={"reason": "bad_credentials"},
    )


def test_one_ip_many_accounts_raises_password_spray():
    # The shared benign dataset spray: one IP, 15 different accounts.
    events = password_spray(DAY.replace(hour=11))

    alerts = detect_password_spray(events)

    assert len(alerts) == 1
    assert alerts[0].alert_type == "PASSWORD_SPRAY"


def test_brute_force_shape_does_not_raise_spray():
    # Many failures but all against ONE account: that is brute force, not spray.
    events = [
        _failed_login(
            "EMP-DEV-01", DAY.replace(hour=11) + timedelta(seconds=i * 5), ip="198.51.100.9"
        )
        for i in range(10)
    ]

    assert detect_password_spray(events) == []


def test_few_accounts_do_not_raise_spray():
    # Only 3 accounts from the IP: below the distinct-user threshold.
    events = [
        _failed_login(
            f"EMP-STAFF-{i:02d}", DAY.replace(hour=11) + timedelta(seconds=i * 5), ip="198.51.100.9"
        )
        for i in range(3)
    ]

    assert detect_password_spray(events) == []


def test_spray_spread_over_hours_does_not_raise():
    # 15 accounts but one per hour from the same IP: too slow to be a spray burst.
    events = [
        _failed_login(
            f"EMP-STAFF-{i:02d}", DAY.replace(hour=0) + timedelta(hours=i), ip="198.51.100.9"
        )
        for i in range(15)
    ]

    assert detect_password_spray(events) == []
