"""Settings come from environment variables, never from code (12-factor style)."""

import os
from dataclasses import dataclass

DEV_PEPPER = "dev-only-pepper-change-me"


@dataclass(frozen=True)
class Settings:
    env: str = os.getenv("FINGUARD_ENV", "development")
    database_url: str = os.getenv("PAYFLOW_DATABASE_URL", "sqlite:///./payflow.db")
    session_minutes: int = int(os.getenv("PAYFLOW_SESSION_MINUTES", "60"))
    max_failed_logins: int = int(os.getenv("PAYFLOW_MAX_FAILED_LOGINS", "5"))
    lockout_minutes: int = int(os.getenv("PAYFLOW_LOCKOUT_MINUTES", "15"))
    event_log_path: str = os.getenv("PAYFLOW_EVENT_LOG", "logs/events.jsonl")
    # Turns on the deliberately vulnerable /lab/search endpoint. Never in production.
    lab_vulnerable: bool = os.getenv("LAB_VULNERABLE", "0") == "1"
    # Secret mixed into IBAN hashes. Production must set a real value.
    iban_pepper: str = os.getenv("IBAN_PEPPER", DEV_PEPPER)

    @property
    def is_production(self) -> bool:
        return self.env == "production"


settings = Settings()
