"""
db/session.py — SQLAlchemy engine + session factory.

DATABASE_URL is read from the environment (or .env via python-dotenv).
Defaults to a local SQLite file: phishguard.db


"""
import os

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, Session
from dotenv import load_dotenv

from db.models import Base

load_dotenv()

DATABASE_URL: str = os.getenv("DATABASE_URL")

# SQLite-specific: enable WAL mode and foreign keys on every new connection
_is_sqlite = DATABASE_URL.startswith("sqlite")

engine = create_engine(
    DATABASE_URL,
    # SQLite needs check_same_thread=False when used with FastAPI's thread pool
    connect_args={"check_same_thread": False} if _is_sqlite else {},
    echo=False,          # set True to log all SQL statements
)

if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_conn, _):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")   # better concurrent reads
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

SessionLocal: sessionmaker[Session] = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
)


def init_db() -> None:
    """Create all tables if they don't exist. Safe to call on every startup."""
    Base.metadata.create_all(bind=engine)


def get_db():
    """
    FastAPI dependency that yields a DB session and guarantees cleanup.

    Usage:
        @app.post("/analyze")
        def analyze(db: Session = Depends(get_db)):
            ...
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
