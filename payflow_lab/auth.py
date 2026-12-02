"""Register, login (with optional MFA), logout and "who am I" for PayFlow merchants."""

from datetime import timedelta
from typing import Annotated

import pyotp
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from event_pipeline.schema import EventType
from payflow_lab.config import settings
from payflow_lab.db import get_db
from payflow_lab.event_log import EventLog, anonymous_id, get_event_log
from payflow_lab.models import LoginSession, Merchant, User, utcnow
from payflow_lab.security import as_utc, hash_password, hash_token, new_token, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])

DbSession = Annotated[Session, Depends(get_db)]
Events = Annotated[EventLog, Depends(get_event_log)]
SessionCookie = Annotated[str | None, Cookie()]

SESSION_COOKIE = "payflow_session"
# One message for every login failure, so attackers cannot tell which part was wrong.
INVALID_LOGIN = "invalid email or password"


def actor_id(user: User) -> str:
    return f"user-{user.id}"


class RegisterRequest(BaseModel):
    business_name: str = Field(min_length=2, max_length=200)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)
    mfa_code: str | None = Field(default=None, max_length=10)


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, db: DbSession):
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "email already registered")

    merchant = Merchant(name=body.business_name)
    db.add(merchant)
    db.flush()  # gives the merchant an id
    user = User(merchant_id=merchant.id, email=email, password_hash=hash_password(body.password))
    db.add(user)
    db.commit()
    return {"merchant_id": merchant.id, "user_id": user.id}


def _record_failure(db: Session, user: User) -> None:
    user.failed_logins += 1
    if user.failed_logins >= settings.max_failed_logins:
        user.locked_until = utcnow() + timedelta(minutes=settings.lockout_minutes)
        user.failed_logins = 0
    db.commit()


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response, db: DbSession, events: Events):
    email = body.email.lower()
    user = db.scalar(select(User).where(User.email == email))
    who = actor_id(user) if user else anonymous_id(email)

    def fail(reason: str, code: int = status.HTTP_401_UNAUTHORIZED, detail: str = INVALID_LOGIN):
        events.emit(request, EventType.LOGIN_FAILED, who, "auth/login", metadata={"reason": reason})
        raise HTTPException(code, detail)

    if user and user.locked_until and as_utc(user.locked_until) > utcnow():
        fail("locked", status.HTTP_423_LOCKED, "account temporarily locked")

    if not verify_password(user.password_hash if user else None, body.password):
        if user:
            _record_failure(db, user)
        fail("bad_credentials")

    if user.mfa_enabled:
        code = body.mfa_code or ""
        if not pyotp.TOTP(user.mfa_secret).verify(code, valid_window=1):
            _record_failure(db, user)
            fail("mfa_failed", detail="valid MFA code required")

    user.failed_logins = 0
    user.locked_until = None
    token = new_token()
    db.add(
        LoginSession(
            token_hash=hash_token(token),
            user_id=user.id,
            expires_at=utcnow() + timedelta(minutes=settings.session_minutes),
        )
    )
    db.commit()
    events.emit(request, EventType.LOGIN, who, "auth/login", metadata={"mfa": user.mfa_enabled})
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,  # JavaScript cannot read it (limits XSS damage)
        samesite="lax",  # not sent on most cross-site requests (limits CSRF)
        secure=settings.is_production,  # HTTPS only in production
        max_age=settings.session_minutes * 60,
    )
    return {"status": "logged in"}


def current_user(request: Request, db: DbSession, payflow_session: SessionCookie = None) -> User:
    """FastAPI dependency: the logged-in user, or 401."""
    if not payflow_session:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not logged in")
    session = db.scalar(
        select(LoginSession).where(LoginSession.token_hash == hash_token(payflow_session))
    )
    if not session or as_utc(session.expires_at) <= utcnow():
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired")
    user = db.get(User, session.user_id)
    request.state.actor_id = actor_id(user)  # lets the request log name the user
    return user


CurrentUser = Annotated[User, Depends(current_user)]


@router.post("/logout")
def logout(response: Response, db: DbSession, payflow_session: SessionCookie = None):
    if payflow_session:
        session = db.scalar(
            select(LoginSession).where(LoginSession.token_hash == hash_token(payflow_session))
        )
        if session:
            db.delete(session)
            db.commit()
    response.delete_cookie(SESSION_COOKIE)
    return {"status": "logged out"}


@router.get("/me")
def me(user: CurrentUser):
    return {
        "user_id": user.id,
        "merchant_id": user.merchant_id,
        "email": user.email,
        "mfa_enabled": user.mfa_enabled,
    }
