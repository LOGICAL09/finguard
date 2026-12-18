from datetime import datetime

from attack_simulator.generator import make_event
from detection_engine.geo import min_travel_hours
from detection_engine.rules import detect_impossible_travel
from event_pipeline.schema import EventType

DAY = datetime(2026, 10, 14)


def _login(user_id, ts, country, device_id="DEV-X"):
    return make_event(EventType.LOGIN, user_id, ts, country=country, device_id=device_id)


def test_two_far_countries_minutes_apart_raise_alert():
    events = [
        _login("U1", DAY.replace(hour=10), "NL"),
        _login("U1", DAY.replace(hour=10, minute=20), "BR"),
    ]

    alerts = detect_impossible_travel(events)

    assert len(alerts) == 1
    assert alerts[0].alert_type == "IMPOSSIBLE_TRAVEL"


def test_nearby_countries_hours_apart_do_not_raise():
    # NL -> DE with a 4-hour gap is an easy, plausible trip.
    events = [
        _login("U1", DAY.replace(hour=9), "NL"),
        _login("U1", DAY.replace(hour=13), "DE"),
    ]

    assert detect_impossible_travel(events) == []


def test_same_country_never_raises():
    # New device, same country: not a travel question at all.
    events = [
        _login("U1", DAY.replace(hour=9), "NL", device_id="DEV-A"),
        _login("U1", DAY.replace(hour=9, minute=5), "NL", device_id="DEV-B"),
    ]

    assert detect_impossible_travel(events) == []


def test_unknown_country_is_skipped():
    # If we cannot place a country on the map, we do not guess.
    events = [
        _login("U1", DAY.replace(hour=10), "NL"),
        _login("U1", DAY.replace(hour=10, minute=1), "XX"),
    ]

    assert detect_impossible_travel(events) == []


def test_min_travel_hours_basics():
    assert min_travel_hours("NL", "NL") == 0.0
    assert min_travel_hours("NL", "ZZ") is None  # unknown country
    # Farther apart must need more time than closer together.
    assert min_travel_hours("NL", "BR") > min_travel_hours("NL", "DE")
