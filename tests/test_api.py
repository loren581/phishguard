"""
tests/test_api.py — Unit tests for api/server.py (FastAPI endpoints)

Uses FastAPI's TestClient with an in-memory SQLite DB so tests are
isolated and don't touch the real phishguard.db.
"""
import os
import pytest
from unittest.mock import patch, MagicMock

# ── Ensure env vars are set BEFORE any app imports ────────────────────────────
os.environ.setdefault("DATABASE_URL", "sqlite:///phishguard.db")
os.environ["PHISHGUARD_SECRET"] = "test-secret-123"

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from db.models import Base
from api.server import app
from db.session import get_db

# ── In-memory DB for tests ────────────────────────────────────────────────────
# StaticPool re-uses a single connection so the in-memory DB isn't lost between
# the create_all call and the actual test queries.

_test_engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)

@event.listens_for(_test_engine, "connect")
def _pragmas(dbapi_conn, _):
    cursor = dbapi_conn.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

_TestSession = sessionmaker(bind=_test_engine, autocommit=False, autoflush=False)

def _override_get_db():
    db = _TestSession()
    try:
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = _override_get_db

HEADERS = {"X-PhishGuard-Secret": "test-secret-123"}


@pytest.fixture(autouse=True)
def setup_db():
    """Create tables before each test, drop after."""
    Base.metadata.create_all(bind=_test_engine)
    yield
    Base.metadata.drop_all(bind=_test_engine)


client = TestClient(app, raise_server_exceptions=False)


# ── Auth ──────────────────────────────────────────────────────────────────────

class TestAuth:
    def test_missing_secret_rejected(self):
        resp = client.get("/health")
        assert resp.status_code == 401

    def test_wrong_secret_rejected(self):
        resp = client.get("/health", headers={"X-PhishGuard-Secret": "wrong"})
        assert resp.status_code == 401

    def test_correct_secret_accepted(self):
        resp = client.get("/health", headers=HEADERS)
        assert resp.status_code == 200


# ── GET /health ───────────────────────────────────────────────────────────────

class TestHealth:
    def test_returns_ok(self):
        resp = client.get("/health", headers=HEADERS)
        data = resp.json()
        assert data["status"] == "ok"
        assert "scan_stats" in data
        assert "blocked_count" in data


# ── Blocked senders CRUD ─────────────────────────────────────────────────────

class TestBlocked:
    def test_empty_blocklist(self):
        resp = client.get("/blocked", headers=HEADERS)
        assert resp.json()["count"] == 0

    def test_add_blocked(self):
        resp = client.post("/blocked", headers=HEADERS, json={"email": "bad@evil.com", "note": "spam"})
        assert resp.status_code == 201
        assert resp.json()["email"] == "bad@evil.com"

    def test_list_blocked(self):
        client.post("/blocked", headers=HEADERS, json={"email": "a@b.com"})
        resp = client.get("/blocked", headers=HEADERS)
        assert resp.json()["count"] == 1

    def test_remove_blocked(self):
        client.post("/blocked", headers=HEADERS, json={"email": "a@b.com"})
        resp = client.delete("/blocked/a@b.com", headers=HEADERS)
        assert resp.status_code == 200
        assert resp.json()["removed"] == "a@b.com"

    def test_remove_nonexistent_blocked(self):
        resp = client.delete("/blocked/nobody@x.com", headers=HEADERS)
        assert resp.status_code == 404

    def test_duplicate_block_idempotent(self):
        client.post("/blocked", headers=HEADERS, json={"email": "dup@x.com"})
        client.post("/blocked", headers=HEADERS, json={"email": "dup@x.com"})
        resp = client.get("/blocked", headers=HEADERS)
        assert resp.json()["count"] == 1


# ── Trusted senders CRUD ─────────────────────────────────────────────────────

class TestTrusted:
    def test_empty_trusted(self):
        resp = client.get("/trusted", headers=HEADERS)
        assert resp.json()["count"] == 0

    def test_add_trusted(self):
        resp = client.post("/trusted", headers=HEADERS, json={"email": "friend@good.com"})
        assert resp.status_code == 201
        assert resp.json()["email"] == "friend@good.com"

    def test_add_trusted_with_expiration(self):
        resp = client.post("/trusted", headers=HEADERS,
                           json={"email": "temp@good.com", "days_valid": 30})
        assert resp.status_code == 201
        assert resp.json()["expires_at"] is not None

    def test_add_trusted_no_expiration(self):
        resp = client.post("/trusted", headers=HEADERS,
                           json={"email": "perm@good.com", "days_valid": 0})
        assert resp.status_code == 201
        assert resp.json()["expires_at"] is None

    def test_remove_trusted(self):
        client.post("/trusted", headers=HEADERS, json={"email": "a@b.com"})
        resp = client.delete("/trusted/a@b.com", headers=HEADERS)
        assert resp.status_code == 200

    def test_remove_nonexistent_trusted(self):
        resp = client.delete("/trusted/nobody@x.com", headers=HEADERS)
        assert resp.status_code == 404


# ── History ───────────────────────────────────────────────────────────────────

class TestHistory:
    def test_empty_history(self):
        resp = client.get("/history", headers=HEADERS)
        assert resp.json()["count"] == 0

    def test_clear_history(self):
        resp = client.delete("/history", headers=HEADERS)
        assert resp.status_code == 200
        assert "deleted" in resp.json()


# ── POST /analyze ─────────────────────────────────────────────────────────────

class TestAnalyze:
    def _mock_orchestrator_run(self, payload):
        from models.results import AnalysisResult, Verdict
        return AnalysisResult(score=0, verdict=Verdict.SAFE, signals=[], domain="test.com", summary="Safe.")

    def test_blocked_sender_fast_path(self):
        client.post("/blocked", headers=HEADERS, json={"email": "blocked@evil.com"})
        resp = client.post("/analyze", headers=HEADERS, json={
            "sender_email": "blocked@evil.com",
            "subject": "Hi",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["verdict"] == "BLOCKED"
        assert data["score"] == 100

    def test_trusted_sender_fast_path(self):
        client.post("/trusted", headers=HEADERS, json={"email": "trusted@good.com"})
        resp = client.post("/analyze", headers=HEADERS, json={
            "sender_email": "trusted@good.com",
            "subject": "Hi",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["verdict"] == "SAFE"
        assert data["score"] == 0

    @patch("api.server._orchestrator")
    def test_normal_analysis(self, mock_orch):
        from models.results import AnalysisResult, Verdict
        mock_orch.run.return_value = AnalysisResult(
            score=0, verdict=Verdict.SAFE, signals=[], domain="legit.com", summary="Clean.",
        )
        resp = client.post("/analyze", headers=HEADERS, json={
            "sender_email": "user@legit.com",
            "subject": "Meeting tomorrow",
            "body": "See you at 10am.",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert data["verdict"] == "SAFE"

    @patch("api.server._orchestrator")
    def test_analysis_persists_to_history(self, mock_orch):
        from models.results import AnalysisResult, Verdict
        mock_orch.run.return_value = AnalysisResult(
            score=30, verdict=Verdict.SUSPICIOUS, signals=[], domain="shady.com", summary="Shady.",
        )
        client.post("/analyze", headers=HEADERS, json={
            "sender_email": "user@shady.com",
            "subject": "You won!",
        })
        resp = client.get("/history", headers=HEADERS)
        assert resp.json()["count"] >= 1

    def test_missing_sender_email(self):
        resp = client.post("/analyze", headers=HEADERS, json={})
        # Pydantic requires sender_email
        assert resp.status_code == 422
