"""MFA with time-based one-time codes (TOTP), the 6-digit codes of Google Authenticator.

Flow: setup (get a secret) -> enable (prove you can generate codes) -> login needs a code.
Note: the secret is stored as plain text in the lab database. V3 encrypts it (SEC-17).
"""

import pyotp
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field

from event_pipeline.schema import EventType
from payflow_lab.auth import CurrentUser, DbSession, Events, actor_id

router = APIRouter(prefix="/auth/mfa", tags=["mfa"])

ISSUER = "PayFlow Europe (lab)"


class CodeRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


@router.post("/setup")
def setup(user: CurrentUser, db: DbSession):
    if user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA already enabled")
    user.mfa_secret = pyotp.random_base32()
    db.commit()
    uri = pyotp.TOTP(user.mfa_secret).provisioning_uri(name=user.email, issuer_name=ISSUER)
    # The secret is shown exactly once, so the user can add it to an authenticator app.
    return {"secret": user.mfa_secret, "otpauth_uri": uri}


@router.post("/enable")
def enable(body: CodeRequest, request: Request, user: CurrentUser, db: DbSession, events: Events):
    if not user.mfa_secret or user.mfa_enabled:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "run MFA setup first")
    if not pyotp.TOTP(user.mfa_secret).verify(body.code, valid_window=1):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid code")
    user.mfa_enabled = True
    db.commit()
    events.emit(
        request, EventType.MFA_CHANGED, actor_id(user), "auth/mfa", metadata={"action": "enabled"}
    )
    return {"mfa_enabled": True}


@router.post("/disable")
def disable(body: CodeRequest, request: Request, user: CurrentUser, db: DbSession, events: Events):
    # Turning MFA off needs a valid code, so a stolen session alone cannot remove it.
    if not user.mfa_enabled or not pyotp.TOTP(user.mfa_secret).verify(body.code, valid_window=1):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid code")
    user.mfa_enabled = False
    user.mfa_secret = None
    db.commit()
    events.emit(
        request, EventType.MFA_CHANGED, actor_id(user), "auth/mfa", metadata={"action": "disabled"}
    )
    return {"mfa_enabled": False}
