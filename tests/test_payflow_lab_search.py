import pytest
from fastapi.testclient import TestClient
from payflow_helpers import api_key, register_and_login

from payflow_lab import app as app_module
from payflow_lab.app import create_app


def two_merchants_with_payments(c):
    """Merchant B creates a secret payment, then merchant A logs in."""
    other = {"business_name": "Shop B", "email": "b@example.com", "password": "x" * 12}
    c.post("/auth/register", json=other)
    c.post("/auth/login", json={"email": other["email"], "password": other["password"]})
    c.post(
        "/v1/payments",
        json={"amount_minor": 999, "description": "B secret order"},
        headers=api_key(c),
    )
    c.post("/auth/logout")
    register_and_login(c)
    c.post("/v1/payments", json={"amount_minor": 100, "description": "A order"}, headers=api_key(c))


def test_vulnerable_route_is_off_by_default(client):
    c, _ = client
    register_and_login(c)
    assert c.get("/lab/search", params={"q": "x"}).status_code == 404


def test_safe_search_ignores_injection(client):
    c, _ = client
    two_merchants_with_payments(c)
    results = c.get("/search", params={"q": "' OR 1=1 --"}).json()
    assert results == []


def test_vulnerable_search_really_leaks_other_merchants_data(tmp_path, client):
    """Documents the bug on purpose: this is the hole you will attack in the lab."""
    c, _ = client
    c.app.include_router(app_module.lab_search.vulnerable_router)
    two_merchants_with_payments(c)
    normal = c.get("/lab/search", params={"q": "order"}).json()
    assert [r["description"] for r in normal] == ["A order"]
    # The payload must fit the context: we are inside LIKE '%...%', so close the quote,
    # add OR 1=1, and comment out the rest of the query with --
    injected = c.get("/lab/search", params={"q": "' OR 1=1 --"}).json()
    assert "B secret order" in [r["description"] for r in injected]


def test_app_refuses_to_start_vulnerable_in_production(monkeypatch):
    monkeypatch.setattr(app_module, "settings", app_module.settings.__class__(env="production"))
    with pytest.raises(RuntimeError):
        create_app(lab_vulnerable=True, run_init_db=False)
    with pytest.raises(RuntimeError):  # default IBAN pepper is also refused
        create_app(lab_vulnerable=False, run_init_db=False)


def test_vulnerable_flag_registers_the_route(tmp_path):
    app = create_app(event_log_path=tmp_path / "e.jsonl", run_init_db=False, lab_vulnerable=True)
    with TestClient(app) as c:
        # 401 (needs login) instead of 404 (does not exist): the route is there
        assert c.get("/lab/search").status_code == 401


def test_finguard_detects_the_attack_from_real_lab_logs(client):
    """The full loop: attack the lab -> the lab logs it -> FinGuard's rule fires."""
    from payflow_helpers import events_of

    from detection_engine.rules import run_rules

    c, _ = client
    c.app.include_router(app_module.lab_search.vulnerable_router)
    register_and_login(c)
    c.get("/lab/search", params={"q": "' OR 1=1 --"})
    alerts = [a for e in events_of(c) for a in run_rules(e, {})]
    assert "SQL_INJECTION_ATTEMPT" in [a.alert_type for a in alerts]
