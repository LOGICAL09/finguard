"""Payments and refunds, created by a merchant's own software with an API key.

In the lab a payment is "paid" as soon as it is created: we simulate the customer side.
"""

from typing import Literal

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field

from event_pipeline.schema import EventType
from payflow_lab.api_keys import ApiKeyMerchant
from payflow_lab.auth import DbSession, Events
from payflow_lab.models import Payment

router = APIRouter(prefix="/v1/payments", tags=["payments"])

MAX_PAYMENT_MINOR = 100_000_00  # 100,000.00 EUR per payment in the lab


class PaymentRequest(BaseModel):
    amount_minor: int = Field(gt=0, le=MAX_PAYMENT_MINOR)
    currency: Literal["EUR"] = "EUR"
    description: str = Field(default="", max_length=200)


class RefundRequest(BaseModel):
    amount_minor: int = Field(gt=0)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_payment(
    body: PaymentRequest,
    request: Request,
    merchant_id: ApiKeyMerchant,
    db: DbSession,
    events: Events,
):
    payment = Payment(
        merchant_id=merchant_id,
        amount_minor=body.amount_minor,
        currency=body.currency,
        description=body.description,
    )
    db.add(payment)
    db.commit()
    events.emit(
        request,
        EventType.PAYMENT,
        request.state.actor_id,
        f"payments/{payment.id}",
        resource_type="payment",
        role="integration",
        metadata={
            "merchant_id": merchant_id,
            "amount_minor": payment.amount_minor,
            "currency": payment.currency,
        },
    )
    return {"id": payment.id, "status": "paid", "amount_minor": payment.amount_minor}


@router.post("/{payment_id}/refund")
def refund(
    payment_id: int,
    body: RefundRequest,
    request: Request,
    merchant_id: ApiKeyMerchant,
    db: DbSession,
    events: Events,
):
    payment = db.get(Payment, payment_id)
    if not payment or payment.merchant_id != merchant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "payment not found")
    remaining = payment.amount_minor - payment.refunded_minor
    if body.amount_minor > remaining:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "refund larger than what is left")
    payment.refunded_minor += body.amount_minor
    db.commit()
    events.emit(
        request,
        EventType.REFUND,
        request.state.actor_id,
        f"payments/{payment.id}",
        resource_type="payment",
        role="integration",
        metadata={"merchant_id": merchant_id, "amount_minor": body.amount_minor},
    )
    return {"id": payment.id, "refunded_minor": payment.refunded_minor}
