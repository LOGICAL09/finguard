from datetime import datetime, timedelta

from attack_simulator.generator import scanner_attack, web_request
from correlation_engine.correlate import correlate
from detection_engine.rules import detect_scanner
from risk_engine.score import calculate_risk, severity_label

DAY = datetime(2026, 10, 14)


def test_scanner_is_flagged():
    events = scanner_attack(DAY.replace(hour=17, minute=0))

    alerts = detect_scanner(events)

    assert len(alerts) == 1
    assert alerts[0].alert_type == "SCANNER_ACTIVITY"


def test_a_few_broken_links_are_not_a_scanner():
    # A normal visitor hits 3 broken links over time
    events = []
    for i, path in enumerate(["/old-page", "/missing", "/typo"]):
        events.append(
            web_request(
                DAY.replace(hour=11) + timedelta(minutes=i * 5),
                "198.51.100.30",
                path,
                "",
                status=404,
            )
        )

    assert detect_scanner(events) == []


def test_refreshing_one_broken_page_is_not_a_scanner():
    # 12 requests, but all for the SAME missing page
    events = []
    for i in range(12):
        events.append(
            web_request(
                DAY.replace(hour=11) + timedelta(seconds=i * 2),
                "198.51.100.31",
                "/missing",
                "",
                status=404,
            )
        )

    assert detect_scanner(events) == []


def test_scanner_is_an_incident():
    alerts = detect_scanner(scanner_attack(DAY.replace(hour=17, minute=0)))

    incidents = correlate(alerts)
    score, _ = calculate_risk(incidents[0])

    assert len(incidents) == 1
    assert score == 40  # scanner is a strong single signal: it alerts on its own
    assert severity_label(score) == "MEDIUM"
