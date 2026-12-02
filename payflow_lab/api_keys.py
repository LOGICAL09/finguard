"""API keys let a merchant's own software talk to PayFlow without a browser login.

- The full key is shown once, at creation. PayFlow stores only its SHA-256 hash.
- Keys start with test_ or live_ so a leaked key is easy to recognise (and to scan for).
- A merchant can only see and revoke its own keys (no IDOR).
"""

import secrets
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy import select

from event_pipeline.schema import EventType
from payflow_lab.auth import CurrentUser, DbSession, Events, actor_id
from payflow_lab.models import ApiKey, utcnow
from payflow_lab.security import hash_token

router = APIRouter(tags=["api keys"])


class CreateKeyRequest(BaseModel):
    mode: Literal["test", "live"] = "test"


@router.post("/api-keys", status_code=status.HTTP_201_CREATED)
def create_key(
    body: CreateKeyRequest, request: Request, user: CurrentUser, db: DbSession, events: Events
):
    raw_key = f"{body.mode}_{secrets.token_urlsafe(32)}"
    key = ApiKey(
        merchant_id=user.merchant_id,
        created_by=user.id,
        mode=body.mode,
        prefix=raw_key[:12],
        key_hash=hash_token(raw_key),
    )
    db.add(key)
    db.commit()
    events.emit(
        request,
        EventType.API_KEY_CREATED,
        actor_id(user),
        f"api-keys/{key.id}",
        resource_type="api_key",
        metadata={"mode": body.mode, "prefix": key.prefix},
    )
    return {"id": key.id, "key": raw_key, "warning": "store this key now; it is shown only once"}


@router.get("/api-keys")
def list_keys(user: CurrentUser, db: DbSession):
    keys = db.scalars(select(ApiKey).where(ApiKey.merchant_id == user.merchant_id)).all()
    return [
        {
            "id": k.id,
            "prefix": k.prefix,
            "mode": k.mode,
            "created_at": k.created_at,
            "revoked": k.revoked_at is not None,
        }
        for k in keys
    ]


@router.delete("/api-keys/{key_id}")
def revoke_key(key_id: int, user: CurrentUser, db: DbSession):
    key = db.get(ApiKey, key_id)
    # Same 404 for "does not exist" and "belongs to someone else": no information leak.
    if not key or key.merchant_id != user.merchant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "key not found")
    key.revoked_at = utcnow()
    db.commit()
    return {"id": key.id, "revoked": True}


# A security scheme (not a plain header) so the /docs page shows an "Authorize" button
# and really sends the key. auto_error=False lets us return our own clear 401 message.
bearer_scheme = HTTPBearer(
    auto_error=False, description="Paste your API key (test_... or live_...)"
)
BearerCredentials = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)]


def api_key_merchant(request: Request, db: DbSession, credentials: BearerCredentials) -> int:
    """FastAPI dependency: the merchant behind a valid 'Authorization: Bearer <key>' header."""
    if credentials is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "API key required")
    key = db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_token(credentials.credentials)))
    if not key or key.revoked_at is not None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid API key")
    request.state.actor_id = f"apikey-{key.id}"
    return key.merchant_id


ApiKeyMerchant = Annotated[int, Depends(api_key_merchant)]


@router.get("/v1/ping")
def ping(merchant_id: ApiKeyMerchant):
    """Smallest API-key endpoint; payments and payouts join it in week 3."""
    return {"merchant_id": merchant_id, "status": "ok"}
