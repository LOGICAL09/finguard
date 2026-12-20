"""Balance, payout bank account (IBAN) and payout requests: the attacker's real target.

Both the IBAN change and the payout request become FinGuard events, because together
they are the last two steps of the takeover-to-payout chain in docs/threat-model.md.
"""

import pyotp
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from event_pipeline.schema import EventType
from payflow_lab import iban
from payflow_lab.auth import CurrentUser, DbSession, Events, actor_id
from payflow_lab.models import Payment, Payout, PayoutAccount

router = APIRouter(tags=["payouts"])


def balance_minor(db: Session, merchant_id: int) -> int:
    """Money in (payments minus refunds) minus money already requested as payouts."""
    paid = db.scalar(
        select(func.coalesce(func.sum(Payment.amount_minor - Payment.refunded_minor), 0)).where(
            Payment.merchant_id == merchant_id
        )
    )
    paid_out = db.scalar(
        select(func.coalesce(func.sum(Payout.amount_minor), 0)).where(
            Payout.merchant_id == merchant_id, Payout.status != "rejected"
        )
    )
    return paid - paid_out


def active_account(db: Session, merchant_id: int) -> PayoutAccount | None:
    return db.scalar(
        select(PayoutAccount).where(
            PayoutAccount.merchant_id == merchant_id, PayoutAccount.active.is_(True)
        )
    )


class PayoutAccountRequest(BaseModel):
    iban: str = Field(min_length=15, max_length=42)
    holder_name: str = Field(min_length=2, max_length=200)
    mfa_code: str | None = Field(default=None, max_length=10)


class PayoutRequest(BaseModel):
    amount_minor: int = Field(gt=0)


@router.get("/balance")
def get_balance(user: CurrentUser, db: DbSession):
    return {"currency": "EUR", "balance_minor": balance_minor(db, user.merchant_id)}


@router.get("/payout-account")
def get_payout_account(user: CurrentUser, db: DbSession):
    account = active_account(db, user.merchant_id)
    if not account:
        return {"payout_account": None}
    return {"holder_name": account.holder_name, "iban_last4": account.iban_last4}


@router.put("/payout-account")
def set_payout_account(
    body: PayoutAccountRequest, request: Request, user: CurrentUser, db: DbSession, events: Events
):
    # Changing where money goes is the most dangerous setting, so it needs the MFA code
    # again (step-up authentication), even inside a logged-in session.
    if user.mfa_enabled and not pyotp.TOTP(user.mfa_secret).verify(
        body.mfa_code or "", valid_window=1
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "valid MFA code required")
    if not iban.is_valid(body.iban):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid IBAN")

    previous = active_account(db, user.merchant_id)
    if previous:
        previous.active = False
    normalised = iban.normalise(body.iban)
    account = PayoutAccount(
        merchant_id=user.merchant_id,
        holder_name=body.holder_name,
        iban_hash=iban.fingerprint(normalised),
        iban_last4=normalised[-4:],
    )
    db.add(account)
    db.commit()
    events.emit(
        request,
        EventType.PAYOUT_ACCOUNT_CHANGED,
        actor_id(user),
        f"merchants/{user.merchant_id}/payout-account",
        resource_type="payout_account",
        metadata={
            "merchant_id": user.merchant_id,
            "iban_hash": account.iban_hash,
            "iban_last4": account.iban_last4,
            "first_account": previous is None,
        },
    )
    return {"holder_name": account.holder_name, "iban_last4": account.iban_last4}


@router.post("/payouts", status_code=status.HTTP_201_CREATED)
def request_payout(
    body: PayoutRequest, request: Request, user: CurrentUser, db: DbSession, events: Events
):
    account = active_account(db, user.merchant_id)
    if not account:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "add a payout account first")
    if body.amount_minor > balance_minor(db, user.merchant_id):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "amount larger than balance")

    payout = Payout(
        merchant_id=user.merchant_id, payout_account_id=account.id, amount_minor=body.amount_minor
    )
    db.add(payout)
    db.commit()
    events.emit(
        request,
        EventType.PAYOUT_REQUESTED,
        actor_id(user),
        f"payouts/{payout.id}",
        resource_type="payout",
        metadata={
            "merchant_id": user.merchant_id,
            "amount_minor": payout.amount_minor,
            "currency": payout.currency,
            "iban_hash": account.iban_hash,
        },
    )
    return {"id": payout.id, "status": payout.status, "amount_minor": payout.amount_minor}


@router.get("/payouts")
def list_payouts(user: CurrentUser, db: DbSession):
    rows = db.scalars(select(Payout).where(Payout.merchant_id == user.merchant_id)).all()
    return [
        {"id": p.id, "amount_minor": p.amount_minor, "status": p.status, "created_at": p.created_at}
        for p in rows
    ]


# --- Week 7: security holds on the money path ---------------------------------
# These change payout state directly in the database. They are meant for the
# incident-response automation (which has privileged backend access), NOT for
# the merchant API: a merchant can never hold or release their own payout.


def hold_pending_payouts(db: Session, merchant_id: int) -> int:
    """Put all of a merchant's not-yet-paid payouts on hold so money cannot leave.

    Returns how many payouts were held. This is the action that actually stops a
    fraudulent payout mid-chain once an analyst approves it.
    """
    rows = db.scalars(
        select(Payout).where(Payout.merchant_id == merchant_id, Payout.status == "pending")
    ).all()
    for payout in rows:
        payout.status = "held"
    db.commit()
    return len(rows)


def release_payout(db: Session, payout_id: int) -> bool:
    """Let a held payout proceed after review. held -> released."""
    payout = db.get(Payout, payout_id)
    if payout is None or payout.status != "held":
        return False
    payout.status = "released"
    db.commit()
    return True


def reject_payout(db: Session, payout_id: int) -> bool:
    """Cancel a pending or held payout for good. -> rejected."""
    payout = db.get(Payout, payout_id)
    if payout is None or payout.status not in ("pending", "held"):
        return False
    payout.status = "rejected"
    db.commit()
    return True
