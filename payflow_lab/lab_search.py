"""Payment search, in two versions: one safe, one DELIBERATELY VULNERABLE.

/search      -> parameterised query (the right way)
/lab/search  -> SQL built by pasting user input into a string (SQL injection on purpose)

The vulnerable route exists only so you can attack your own app with Burp Suite and
watch FinGuard detect it. It is registered only when LAB_VULNERABLE=1, and the app
refuses to start with that flag in production (see app.py and SECURITY.md).
"""

from fastapi import APIRouter
from sqlalchemy import select, text

from payflow_lab.auth import CurrentUser, DbSession
from payflow_lab.models import Payment

safe_router = APIRouter(tags=["search"])
vulnerable_router = APIRouter(prefix="/lab", tags=["lab (vulnerable on purpose)"])


@safe_router.get("/search")
def search(user: CurrentUser, db: DbSession, q: str = ""):
    rows = db.execute(
        select(Payment.id, Payment.description).where(
            Payment.merchant_id == user.merchant_id, Payment.description.contains(q)
        )
    ).all()
    return [{"id": r.id, "description": r.description} for r in rows]


@vulnerable_router.get("/search")
def vulnerable_search(user: CurrentUser, db: DbSession, q: str = ""):
    # WRONG ON PURPOSE: user input goes straight into the SQL text.
    # Try q = ' OR 1=1 --   and you will see other merchants' payments.
    where = f"merchant_id = {user.merchant_id} AND description LIKE '%{q}%'"
    sql = "SELECT id, description FROM payments WHERE " + where  # nosec B608
    rows = db.execute(text(sql)).all()
    return [{"id": r[0], "description": r[1]} for r in rows]
