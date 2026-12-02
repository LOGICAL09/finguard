"""IBAN checks and safe storage.

Validation uses the real ISO 13616 check: move the first 4 characters to the end,
turn letters into numbers (A=10 ... Z=35), and the result modulo 97 must be 1.
That catches almost every typo before money goes to the wrong account.
"""

import hashlib
import hmac
import re

from payflow_lab.config import settings

_IBAN_SHAPE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$")


def normalise(iban: str) -> str:
    return iban.replace(" ", "").upper()


def is_valid(iban: str) -> bool:
    iban = normalise(iban)
    if not _IBAN_SHAPE.match(iban):
        return False
    rearranged = iban[4:] + iban[:4]
    digits = "".join(str(int(ch, 36)) for ch in rearranged)  # int("A", 36) == 10
    return int(digits) % 97 == 1


def fingerprint(iban: str) -> str:
    """HMAC-SHA256 with a secret pepper: the same IBAN always gives the same value (so
    FinGuard can spot one mule account used by many merchants), but a leaked database
    cannot be turned back into IBANs without the pepper."""
    return hmac.new(
        settings.iban_pepper.encode(), normalise(iban).encode(), hashlib.sha256
    ).hexdigest()
