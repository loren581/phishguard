"""
PhishGuard Analysis Server
--------------------------
FastAPI server with SQLite persistence for scan history and blocked senders.

Endpoints:
  POST /analyze                — full email analysis
  GET  /health                 — liveness + DB stats

  GET  /history                — recent scan history  (newest first)
  GET  /history/sender/{email} — history for one specific sender
  DELETE /history              — clear all history

  GET  /blocked                — list all blocked senders
  POST /blocked                — add a sender to the blacklist
  DELETE /blocked/{email}      — remove a sender from the blacklist

Run:
  uvicorn api.server:app --reload --port 8000
"""
import os
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session

from db.session import get_db, init_db
from db.repository import BlockedSenderRepository, ScanHistoryRepository, TrustedSenderRepository
from orchestrator import AnalysisOrchestrator

# ── App setup ─────────────────────────────────────────────────────────────────

app = FastAPI(
    title       = "PhishGuard Analysis API",
    description = "Email threat intelligence backend for the PhishGuard Gmail Add-on",
    version     = "2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins = ["*"],
    allow_methods = ["*"],
    allow_headers = ["*"],
)

@app.on_event("startup")
def on_startup():
    """Create tables on first run — safe to call every startup."""
    init_db()


# ── Shared config ─────────────────────────────────────────────────────────────

_vt_api_key   = os.getenv("VT_API_KEY", "")
_api_secret   = os.getenv("PHISHGUARD_SECRET", "")
_orchestrator = AnalysisOrchestrator(vt_api_key=_vt_api_key)


def _check_secret(secret: Optional[str] = Header(default=None, alias="X-PhishGuard-Secret")):
    """FastAPI dependency — validates the shared secret if one is configured."""
    if _api_secret and secret != _api_secret:
        raise HTTPException(status_code=401, detail="Invalid secret")


# ── Request schemas ───────────────────────────────────────────────────────────

class AttachmentInput(BaseModel):
    filename:    str
    mime_type:   str = ""
    content_b64: str = ""


class AnalyzeRequest(BaseModel):
    sender_email: str
    display_name: str = ""
    auth_results: str = ""
    reply_to:     str = ""
    subject:      str = ""
    body:         str = ""
    attachments:  list[AttachmentInput] = []


class BlockRequest(BaseModel):
    email: str
    note:  str = ""


class TrustRequest(BaseModel):
    email:      str
    note:       str = ""
    days_valid: int = 0  # 0 = never expires, >0 = expires after N days


# ── POST /analyze ─────────────────────────────────────────────────────────────

@app.post("/analyze", dependencies=[Depends(_check_secret)])
def analyze(body: AnalyzeRequest, db: Session = Depends(get_db)):
    sender = body.sender_email.lower().strip()

    # Fast-path 1: trusted sender — skip all analysis
    if TrustedSenderRepository(db).is_trusted(sender):
        return {
            "verdict":     "SAFE",
            "score":       0,
            "summary":     f"{sender} is on your trusted list.",
            "signals":     [],
            "attachments": [],
        }

    # Fast-path 2: blocked sender — skip all analysis
    if BlockedSenderRepository(db).is_blocked(sender):
        return {
            "verdict":     "BLOCKED",
            "score":       100,
            "summary":     f"{sender} is on your blacklist.",
            "signals":     [],
            "attachments": [],
        }

    # Full analysis pipeline
    try:
        result      = _orchestrator.run(body.model_dump())
        result_dict = result.to_dict()
        result_dict["subject"] = body.subject   # carry through for history
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {e}")

    # Persist to DB
    ScanHistoryRepository(db).save(sender, result_dict)

    return result_dict


# ── GET /health ───────────────────────────────────────────────────────────────

@app.get("/health", dependencies=[Depends(_check_secret)])
def health(db: Session = Depends(get_db)):
    return {
        "status":        "ok",
        "vt_configured": bool(_vt_api_key),
        "scan_stats":    ScanHistoryRepository(db).get_stats(),
        "blocked_count": BlockedSenderRepository(db).count(),
    }


# ── History ───────────────────────────────────────────────────────────────────

@app.get("/history", dependencies=[Depends(_check_secret)])
def get_history(limit: int = 20, db: Session = Depends(get_db)):
    rows = ScanHistoryRepository(db).get_recent(limit=limit)
    return {"history": [r.to_dict() for r in rows], "count": len(rows)}


@app.get("/history/sender/{email}", dependencies=[Depends(_check_secret)])
def get_history_by_sender(email: str, db: Session = Depends(get_db)):
    rows = ScanHistoryRepository(db).get_by_sender(email)
    return {"history": [r.to_dict() for r in rows], "count": len(rows)}


@app.delete("/history", dependencies=[Depends(_check_secret)])
def clear_history(db: Session = Depends(get_db)):
    deleted = ScanHistoryRepository(db).clear()
    return {"deleted": deleted}


# ── Blocked senders ───────────────────────────────────────────────────────────

@app.get("/blocked", dependencies=[Depends(_check_secret)])
def get_blocked(db: Session = Depends(get_db)):
    rows = BlockedSenderRepository(db).get_all()
    return {"blocked": [r.to_dict() for r in rows], "count": len(rows)}


@app.post("/blocked", status_code=201, dependencies=[Depends(_check_secret)])
def add_blocked(body: BlockRequest, db: Session = Depends(get_db)):
    row = BlockedSenderRepository(db).block(body.email, note=body.note)
    return row.to_dict()


@app.delete("/blocked/{email}", dependencies=[Depends(_check_secret)])
def remove_blocked(email: str, db: Session = Depends(get_db)):
    if not BlockedSenderRepository(db).unblock(email):
        raise HTTPException(status_code=404, detail=f"{email} not in blacklist")
    return {"removed": email}


# ── Trusted senders ───────────────────────────────────────────────────────────

@app.get("/trusted", dependencies=[Depends(_check_secret)])
def get_trusted(db: Session = Depends(get_db)):
    rows = TrustedSenderRepository(db).get_all()
    return {"trusted": [r.to_dict() for r in rows], "count": len(rows)}


@app.post("/trusted", status_code=201, dependencies=[Depends(_check_secret)])
def add_trusted(body: TrustRequest, db: Session = Depends(get_db)):
    from datetime import datetime, timedelta
    
    # Calculate expires_at based on days_valid
    expires_at = None
    if body.days_valid > 0:
        expires_at = datetime.utcnow() + timedelta(days=body.days_valid)
    
    row = TrustedSenderRepository(db).trust(body.email, note=body.note, expires_at=expires_at)
    return row.to_dict()


@app.delete("/trusted/{email}", dependencies=[Depends(_check_secret)])
def remove_trusted(email: str, db: Session = Depends(get_db)):
    if not TrustedSenderRepository(db).untrust(email):
        raise HTTPException(status_code=404, detail=f"{email} not in whitelist")
    return {"removed": email}
