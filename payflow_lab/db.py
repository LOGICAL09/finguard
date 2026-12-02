"""Database connection. SQLAlchemy builds parameterised SQL, so user input is never
pasted into a query string (this is what prevents SQL injection)."""

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from payflow_lab.config import settings

engine = create_engine(settings.database_url, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False)


class Base(DeclarativeBase):
    pass


def get_db():
    """FastAPI dependency: one database session per request, always closed."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db(bind=engine):
    from payflow_lab import models  # noqa: F401  (registers the tables)

    Base.metadata.create_all(bind=bind)
