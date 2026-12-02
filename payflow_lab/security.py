"""Password hashing and token helpers."""

import hashlib
import secrets
from datetime import UTC, datetime

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_hasher = PasswordHasher()  # Argon2id with safe default cost settings

# Used when the email does not exist, so a wrong email takes as long as a wrong password.
# Otherwise an attacker could learn which emails are registered by timing the response.
_DUMMY_HASH = _hasher.hash("dummy-password-for-timing")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and bool(password_hash)
    except (VerificationError, InvalidHashError):
        return False


def new_token() -> str:
    """A random, unguessable token (secrets, not random: this one IS security)."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Tokens are stored only as SHA-256 hashes, so a leaked database cannot be replayed."""
    return hashlib.sha256(token.encode()).hexdigest()


def as_utc(value: datetime) -> datetime:
    """SQLite forgets time zones; treat stored times as UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)
