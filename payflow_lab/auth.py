"""Register, login, logout and "who am I" for PayFlow merchants."""

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Cookie, Depends, HTTPException, Response, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from payflow_lab.config import settings
from payflow_lab.db import get_db
from payflow_lab.models import LoginSession, Merchant, User, utcnow
from payflow_lab.security import as_utc, hash_password, hash_token, new_token, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])

DbSession = Annotated[Session, Depends(get_db)]
SessionCookie = Annotated[str | None, Cookie()]

SESSION_COOKIE = "payflow_session"
# One message for every login failure, so attackers cannot tell which part was wrong.
INVALID_LOGIN = "invalid email or password"


class RegisterRequest(BaseModel):
    business_name: str = Field(min_length=2, max_length=200)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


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


@router.post("/login")
def login(body: LoginRequest, response: Response, db: DbSession):
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    now = utcnow()

    if user and user.locked_until and as_utc(user.locked_until) > now:
        raise HTTPException(status.HTTP_423_LOCKED, "account temporarily locked")

    if not verify_password(user.password_hash if user else None, body.password):
        if user:
            user.failed_logins += 1
            if user.failed_logins >= settings.max_failed_logins:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                user.failed_logins = 0
            db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, INVALID_LOGIN)

    user.failed_logins = 0
    user.locked_until = None
    token = new_token()
    db.add(
        LoginSession(
            token_hash=hash_token(token),
            user_id=user.id,
            expires_at=now + timedelta(minutes=settings.session_minutes),
        )
    )
    db.commit()
    response.set_cookie(
        SESSION_COOKIE,
        token,
        httponly=True,  # JavaScript cannot read it (limits XSS damage)
        samesite="lax",  # not sent on most cross-site requests (limits CSRF)
        secure=settings.is_production,  # HTTPS only in production
        max_age=settings.session_minutes * 60,
    )
    return {"status": "logged in"}


def current_user(db: DbSession, payflow_session: SessionCookie = None) -> User:
    """FastAPI dependency: the logged-in user, or 401."""
    if not payflow_session:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not logged in")
    session = db.scalar(
        select(LoginSession).where(LoginSession.token_hash == hash_token(payflow_session))
    )
    if not session or as_utc(session.expires_at) <= utcnow():
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired")
    return db.get(User, session.user_id)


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


CurrentUser = Annotated[User, Depends(current_user)]


@router.get("/me")
def me(user: CurrentUser):
    return {"user_id": user.id, "merchant_id": user.merchant_id, "email": user.email}
