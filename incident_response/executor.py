"""Carry out the human-approved response steps for real against the PayFlow lab.

run_playbook (part 1) only DECIDES and records steps; the dangerous ones sit as
PENDING_APPROVAL. Here, once a human approves specific actions, we actually make
the change in the lab's database. The response engine runs with privileged
backend access, so it changes payout state directly -- it never acts as the
merchant.

Only HOLD_PAYOUT is automated so far (the money path, which matters most). Other
approved actions are marked APPROVED_MANUAL: a human approved them, but there is
no automated hook yet, so an operator does them by hand.
"""

from sqlalchemy.orm import Session

from payflow_lab.payouts import hold_pending_payouts

# Actions this module can perform automatically against the lab.
AUTOMATED_ACTIONS = {"HOLD_PAYOUT"}


def execute_approved(audit_log, approved_actions, db: Session, merchant_id: int):
    """Run the steps a human approved. Mutates the audit log in place.

    - approved + automated      -> EXECUTED (with a result note)
    - approved but not automated -> APPROVED_MANUAL (an operator must do it)
    - not approved               -> left as PENDING_APPROVAL (still waiting)

    Safe steps that were already EXECUTED in part 1 are left untouched.
    """
    for entry in audit_log:
        if entry["status"] != "PENDING_APPROVAL":
            continue
        action = entry["action"]
        if action not in approved_actions:
            continue  # still waiting for a human

        if action == "HOLD_PAYOUT":
            held = hold_pending_payouts(db, merchant_id)
            entry["status"] = "EXECUTED"
            entry["result"] = f"held {held} pending payout(s) for merchant {merchant_id}"
        else:
            entry["status"] = "APPROVED_MANUAL"
            entry["result"] = "approved, but no automated executor yet; needs a human to action"

    return audit_log
