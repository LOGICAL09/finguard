from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


# ---------- 1. Allowed actions (a fixed list) ----------
# Only these actions are allowed.
class EventType(StrEnum):
    LOGIN = "LOGIN"
    LOGIN_FAILED = "LOGIN_FAILED"
    MFA_CHANGED = "MFA_CHANGED"  # TWO STEP LOGGIN CHANGED
    API_KEY_CREATED = "API_KEY_CREATED"
    ROLE_CHANGED = "ROLE_CHANGED"
    RESOURCE_ACCESS = "RESOURCE_ACCESS"  # DATABASE OPENED
    PAYMENT = "PAYMENT"
    REFUND = "REFUND"
    PAYOUT_ACCOUNT_CHANGED = "PAYOUT_ACCOUNT_CHANGED"  # payout bank account (IBAN) changed
    PAYOUT_REQUESTED = "PAYOUT_REQUESTED"
    WEB_REQUEST = "WEB_REQUEST"


# ---------- 2. WHO did it? ----------
class Actor(BaseModel):
    user_id: str
    role: str


# ---------- 3. WHERE did it come from? ----------
class Source(BaseModel):
    ip: str
    device_id: str
    country: str


# ---------- 4. WHAT was touched? ----------
class Target(BaseModel):
    resource_id: str  # name of the file
    resource_type: str  # its datatype like db or api


# ---------- 5. The full diary line ----------
class Event(BaseModel):
    event_id: str
    event_type: EventType  # from the list of allowed actions
    actor: Actor
    source: Source
    target: Target
    timestamp: datetime
    metadata: dict = Field(
        default_factory=dict
    )  # extra information about the event, like payment amount, or db name
