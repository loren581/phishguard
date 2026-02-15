"""
db/repository.py — Repository pattern: one class per table.

Each repository receives a SQLAlchemy Session and exposes only the
operations the rest of the app actually needs. No raw SQL leaks out.

Usage:
    with SessionLocal() as db:
        repo = ScanHistoryRepository(db)
        repo.save(sender, analysis)
        history = repo.get_recent(limit=20)
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from db.models import BlockedSender, ReportedEmail, ScanHistory, TrustedSender


# ── 1. Scan History ───────────────────────────────────────────────────────────

class ScanHistoryRepository:

    def __init__(self, db: Session):
        self._db = db

    def save(self, sender_email: str, analysis: dict) -> ScanHistory:
        """Persist one scan result. analysis is the dict from AnalysisResult.to_dict()."""
        row = ScanHistory(
            sender_email  = sender_email.lower().strip(),
            sender_domain = analysis.get("domain", ""),
            subject       = analysis.get("subject", ""),
            verdict       = analysis.get("verdict", ""),
            score         = analysis.get("score", 0),
            summary       = analysis.get("summary", ""),
            signals       = analysis.get("signals", []),
            attachments   = analysis.get("attachments", []),
            scanned_at    = datetime.utcnow(),
        )
        self._db.add(row)
        self._db.commit()
        self._db.refresh(row)
        return row

    def get_recent(self, limit: int = 20) -> list[ScanHistory]:
        return (
            self._db.query(ScanHistory)
            .order_by(desc(ScanHistory.scanned_at))
            .limit(limit)
            .all()
        )

    def get_by_sender(self, email: str, limit: int = 50) -> list[ScanHistory]:
        return (
            self._db.query(ScanHistory)
            .filter(ScanHistory.sender_email == email.lower().strip())
            .order_by(desc(ScanHistory.scanned_at))
            .limit(limit)
            .all()
        )

    def get_stats(self) -> dict:
        """Quick dashboard counts."""
        total     = self._db.query(func.count(ScanHistory.id)).scalar()
        malicious = self._db.query(func.count(ScanHistory.id)).filter(ScanHistory.verdict == "MALICIOUS").scalar()
        suspicious= self._db.query(func.count(ScanHistory.id)).filter(ScanHistory.verdict == "SUSPICIOUS").scalar()
        safe      = self._db.query(func.count(ScanHistory.id)).filter(ScanHistory.verdict == "SAFE").scalar()
        return {
            "total":      total,
            "malicious":  malicious,
            "suspicious": suspicious,
            "safe":       safe,
        }

    def clear(self) -> int:
        """Delete all history rows. Returns number of deleted rows."""
        count = self._db.query(ScanHistory).delete()
        self._db.commit()
        return count


# ── 2. Blocked Senders ────────────────────────────────────────────────────────

class BlockedSenderRepository:

    def __init__(self, db: Session):
        self._db = db

    def is_blocked(self, email: str) -> bool:
        return self._db.query(BlockedSender).filter(
            BlockedSender.email == email.lower().strip()
        ).first() is not None

    def block(self, email: str, note: str = "", auto: bool = False) -> BlockedSender:
        """Add to blacklist. No-op (returns existing) if already present."""
        email = email.lower().strip()
        existing = self._db.query(BlockedSender).filter(BlockedSender.email == email).first()
        if existing:
            return existing
        row = BlockedSender(email=email, note=note, auto_blocked=auto)
        self._db.add(row)
        self._db.commit()
        self._db.refresh(row)
        return row

    def unblock(self, email: str) -> bool:
        """Remove from blacklist. Returns True if a row was deleted."""
        email = email.lower().strip()
        row = self._db.query(BlockedSender).filter(BlockedSender.email == email).first()
        if row:
            self._db.delete(row)
            self._db.commit()
            return True
        return False

    def get_all(self) -> list[BlockedSender]:
        return self._db.query(BlockedSender).order_by(desc(BlockedSender.blocked_at)).all()

    def count(self) -> int:
        return self._db.query(func.count(BlockedSender.id)).scalar()


# ── 3. Trusted Senders ────────────────────────────────────────────────────────

class TrustedSenderRepository:

    def __init__(self, db: Session):
        self._db = db

    def is_trusted(self, email: str) -> bool:
        """Check if sender is trusted and not expired."""
        email = email.lower().strip()
        row = self._db.query(TrustedSender).filter(TrustedSender.email == email).first()
        if not row:
            return False
        # Check if expired
        if row.expires_at and row.expires_at < datetime.utcnow():
            # Auto-remove expired entry
            self._db.delete(row)
            self._db.commit()
            return False
        return True

    def trust(self, email: str, note: str = "", expires_at: Optional[datetime] = None) -> TrustedSender:
        """Add to whitelist with optional expiration. Updates existing if present."""
        email = email.lower().strip()
        existing = self._db.query(TrustedSender).filter(TrustedSender.email == email).first()
        if existing:
            # Update expiration if provided
            if expires_at is not None:
                existing.expires_at = expires_at
                existing.note = note if note else existing.note
                self._db.commit()
                self._db.refresh(existing)
            return existing
        row = TrustedSender(email=email, note=note, expires_at=expires_at)
        self._db.add(row)
        self._db.commit()
        self._db.refresh(row)
        return row

    def untrust(self, email: str) -> bool:
        email = email.lower().strip()
        row = self._db.query(TrustedSender).filter(TrustedSender.email == email).first()
        if row:
            self._db.delete(row)
            self._db.commit()
            return True
        return False

    def get_all(self) -> list[TrustedSender]:
        """Get all trusted senders, excluding expired ones."""
        now = datetime.utcnow()
        return self._db.query(TrustedSender).filter(
            (TrustedSender.expires_at.is_(None)) | (TrustedSender.expires_at > now)
        ).order_by(desc(TrustedSender.trusted_at)).all()

    def count(self) -> int:
        """Count active (non-expired) trusted senders."""
        now = datetime.utcnow()
        return self._db.query(func.count(TrustedSender.id)).filter(
            (TrustedSender.expires_at.is_(None)) | (TrustedSender.expires_at > now)
        ).scalar()


# ── 4. Reported Emails ────────────────────────────────────────────────────────

class ReportedEmailRepository:

    def __init__(self, db: Session):
        self._db = db

    def report(
        self,
        sender_email: str,
        subject:      Optional[str] = None,
        verdict:      Optional[str] = None,
        score:        Optional[int] = None,
    ) -> ReportedEmail:
        row = ReportedEmail(
            sender_email = sender_email.lower().strip(),
            subject      = subject,
            verdict      = verdict,
            score        = score,
            reported_at  = datetime.utcnow(),
        )
        self._db.add(row)
        self._db.commit()
        self._db.refresh(row)
        return row

    def get_all(self, limit: int = 100) -> list[ReportedEmail]:
        return (
            self._db.query(ReportedEmail)
            .order_by(desc(ReportedEmail.reported_at))
            .limit(limit)
            .all()
        )

    def count(self) -> int:
        return self._db.query(func.count(ReportedEmail.id)).scalar()
