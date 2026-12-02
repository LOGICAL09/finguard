"""Turns what happens in PayFlow into FinGuard events (one JSON line per event).

This is the bridge between the lab app and FinGuard: every request, login, MFA change
and API key creation becomes an `Event` in the same schema the detection engine reads.

Privacy rules (enforced by tests):
- request bodies are never logged (they can contain passwords, codes, IBANs)
- sensitive query parameters are replaced by [REDACTED]
- unknown login emails are logged only as a short hash, never in plain text
"""

import hashlib
import json
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

from fastapi import Request

from event_pipeline.schema import Actor, Event, EventType, Source, Target
from payflow_lab.models import utcnow

SENSITIVE_PARAMS = {"password", "token", "code", "mfa_code", "api_key", "secret", "iban"}

# LAB ONLY: IP, device and country can come from request headers so that tests and
# attack replays can simulate many attackers from one laptop. In production these must
# come from a trusted source (the real connection, device fingerprinting, GeoIP at the
# edge), never from headers the client controls.
IP_HEADER = "x-lab-client-ip"
DEVICE_HEADER = "x-device-id"
COUNTRY_HEADER = "x-geo-country"


def redact_query(raw_query: str) -> str:
    pairs = parse_qsl(raw_query, keep_blank_values=True)
    safe = [(k, "[REDACTED]" if k.lower() in SENSITIVE_PARAMS else v) for k, v in pairs]
    return urlencode(safe)


def anonymous_id(email: str) -> str:
    """A stable, non-reversible id for an email that is not a registered user."""
    digest = hashlib.sha256(email.lower().encode()).hexdigest()[:12]
    return f"unknown:{digest}"


def source_of(request: Request) -> Source:
    return Source(
        ip=request.headers.get(IP_HEADER) or (request.client.host if request.client else "unknown"),
        device_id=request.headers.get(DEVICE_HEADER, "unknown"),
        country=request.headers.get(COUNTRY_HEADER, "XX"),
    )


class EventLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, event: Event) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(event.model_dump_json() + "\n")

    def read(self) -> list[Event]:
        if not self.path.exists():
            return []
        with self.path.open(encoding="utf-8") as f:
            return [Event.model_validate(json.loads(line)) for line in f if line.strip()]

    def emit(
        self,
        request: Request,
        event_type: EventType,
        user_id: str,
        resource_id: str,
        resource_type: str = "service",
        role: str = "merchant",
        metadata: dict | None = None,
    ) -> None:
        self.write(
            Event(
                event_id=uuid.uuid4().hex,
                event_type=event_type,
                timestamp=utcnow(),
                actor=Actor(user_id=user_id, role=role),
                source=source_of(request),
                target=Target(resource_id=resource_id, resource_type=resource_type),
                metadata=metadata or {},
            )
        )


def get_event_log(request: Request) -> EventLog:
    return request.app.state.event_log
