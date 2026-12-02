"""Replay attacks against a RUNNING PayFlow lab with real HTTP requests.

Usage (lab running on localhost:8000):
    python -m attack_simulator.replay takeover
    python -m attack_simulator.replay spray
    python -m attack_simulator.replay sqli        (needs LAB_VULNERABLE=1 on the lab)

Every scenario also appends one line to logs/labels.jsonl saying who the attacker was
and when the attack ran. FinGuard's rules never read that file; the evaluation in week 4
uses it to check whether the rules caught the attack (ground truth).

LAB ONLY: never point this at a system you do not own.
"""

import argparse
import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pyotp

DEFAULT_BASE_URL = "http://localhost:8000"
VICTIM_IBAN = "NL91ABNA0417164300"
MULE_IBAN = "DE89370400440532013000"

# Each person gets a stable "fingerprint" sent through the lab-only headers.
MERCHANT_HOME = {
    "x-lab-client-ip": "198.51.100.10",
    "x-device-id": "DEV-HOME",
    "x-geo-country": "NL",
}
ATTACKER = {"x-lab-client-ip": "203.0.113.66", "x-device-id": "DEV-EVIL", "x-geo-country": "BR"}

ClientFactory = Callable[[dict], httpx.Client]


def http_client_factory(base_url: str) -> ClientFactory:
    """A separate client per person = separate cookies, like separate browsers."""
    return lambda headers: httpx.Client(base_url=base_url, headers=headers, timeout=10)


def _check(response: httpx.Response, step: str) -> dict:
    if response.status_code >= 400:
        raise RuntimeError(f"{step} failed: {response.status_code} {response.text}")
    return response.json() if response.content else {}


def _label(labels_path: Path | None, record: dict) -> None:
    if labels_path is None:
        return
    labels_path.parent.mkdir(parents=True, exist_ok=True)
    with labels_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def setup_victim(make_client: ClientFactory) -> dict:
    """A normal merchant with history: account, API key, payments and a payout account."""
    email = f"shop-{uuid.uuid4().hex[:8]}@example.com"
    password = "victim password 2026"  # nosec B105  # gitleaks:allow (synthetic lab account)
    merchant = make_client(MERCHANT_HOME)
    _check(
        merchant.post(
            "/auth/register",
            json={"business_name": "Victim Shop", "email": email, "password": password},
        ),
        "register",
    )
    _check(merchant.post("/auth/login", json={"email": email, "password": password}), "login")
    key = _check(merchant.post("/api-keys", json={"mode": "live"}), "api key")["key"]
    integration = make_client({**MERCHANT_HOME, "Authorization": f"Bearer {key}"})
    for amount in (12_000, 25_500, 8_250):
        _check(integration.post("/v1/payments", json={"amount_minor": amount}), "payment")
    _check(
        merchant.put(
            "/payout-account", json={"iban": VICTIM_IBAN, "holder_name": "Victim Shop BV"}
        ),
        "first payout account",
    )
    merchant.post("/auth/logout")
    return {"email": email, "password": password}


def takeover(make_client: ClientFactory, labels_path: Path | None = None) -> dict:
    """The full chain from docs/threat-model.md: login -> MFA -> API key -> IBAN -> payout."""
    victim = setup_victim(make_client)
    started = datetime.now(UTC).isoformat()
    attacker = make_client(ATTACKER)

    # Step 2: a couple of guesses, then the stolen password works, from a new device/country
    for guess in ("Summer2026!", "victim password"):
        attacker.post("/auth/login", json={"email": victim["email"], "password": guess})
    _check(
        attacker.post(
            "/auth/login", json={"email": victim["email"], "password": victim["password"]}
        ),
        "attacker login",
    )
    # Step 3: attacker enrols their own MFA app, locking the owner out
    secret = _check(attacker.post("/auth/mfa/setup"), "mfa setup")["secret"]
    _check(attacker.post("/auth/mfa/enable", json={"code": pyotp.TOTP(secret).now()}), "mfa enable")
    # Step 4: a hidden second door
    _check(attacker.post("/api-keys", json={"mode": "live"}), "attacker api key")
    # Step 5: send future payouts to a mule account
    _check(
        attacker.put(
            "/payout-account",
            json={
                "iban": MULE_IBAN,
                "holder_name": "Victim Shop BV",
                "mfa_code": pyotp.TOTP(secret).now(),
            },
        ),
        "iban change",
    )
    # Step 6: cash out everything
    balance = _check(attacker.get("/balance"), "balance")["balance_minor"]
    payout = _check(attacker.post("/payouts", json={"amount_minor": balance}), "payout")

    result = {
        "scenario": "takeover_to_payout",
        "started": started,
        "ended": datetime.now(UTC).isoformat(),
        "attacker": ATTACKER,
        "victim_email_domain": victim["email"].split("@")[1],
        "payout_id": payout["id"],
        "amount_minor": balance,
    }
    _label(labels_path, result)
    return result


def spray(make_client: ClientFactory, labels_path: Path | None = None, accounts: int = 12) -> dict:
    """Password spraying: ONE common password against MANY accounts from one IP.
    Each account sees only one failure, so the 5-failure lockout never triggers."""
    started = datetime.now(UTC).isoformat()
    attacker = make_client(ATTACKER)
    for i in range(accounts):
        attacker.post(
            "/auth/login",
            json={"email": f"user{i}@example.com", "password": "Winter2026!"},  # nosec B105
        )
    result = {
        "scenario": "password_spray",
        "started": started,
        "ended": datetime.now(UTC).isoformat(),
        "attacker": ATTACKER,
        "attempts": accounts,
    }
    _label(labels_path, result)
    return result


SQLI_PAYLOADS = ["' OR 1=1 --", "' UNION SELECT id, email FROM users --", "shoes"]


def sqli(make_client: ClientFactory, labels_path: Path | None = None) -> dict:
    """Probe the deliberately vulnerable /lab/search endpoint (LAB_VULNERABLE=1)."""
    victim = setup_victim(make_client)
    started = datetime.now(UTC).isoformat()
    attacker = make_client(ATTACKER)
    _check(
        attacker.post(
            "/auth/login", json={"email": victim["email"], "password": victim["password"]}
        ),
        "login",
    )
    statuses = [attacker.get("/lab/search", params={"q": p}).status_code for p in SQLI_PAYLOADS]
    if 404 in statuses:
        raise RuntimeError("/lab/search not found: start the lab with LAB_VULNERABLE=1")
    result = {
        "scenario": "sqli_probe",
        "started": started,
        "ended": datetime.now(UTC).isoformat(),
        "attacker": ATTACKER,
        "payloads": SQLI_PAYLOADS,
    }
    _label(labels_path, result)
    return result


SCENARIOS = {"takeover": takeover, "spray": spray, "sqli": sqli}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Replay attacks against the PayFlow lab.")
    parser.add_argument("scenario", choices=sorted(SCENARIOS))
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--labels", default="logs/labels.jsonl")
    args = parser.parse_args(argv)

    result = SCENARIOS[args.scenario](http_client_factory(args.base_url), Path(args.labels))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
