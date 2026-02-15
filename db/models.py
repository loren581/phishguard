"""
db/models.py — SQLAlchemy ORM table definitions.

Tables:
  scan_history    — every email analysed, with full signal JSON
  blocked_senders — user blacklist
  trusted_senders — user whitelist
  reported_emails — phishing reports submitted by the user

Switching from SQLite to PostgreSQL later:
  Change DATABASE_URL in db/session.py to:
    "postgresql://user:password@localhost/phishguard"
  Everything else stays the same.
"""
from datetime import datetime

from sqlalchemy import (
    Boolean, Column, DateTime, Integer, JSON, String, Text, Index
)
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


# ── 1. Scan History ───────────────────────────────────────────────────────────

class ScanHistory(Base):
    """
    One row per analysed email.
    Signals and attachment results are stored as JSON so the full
    breakdown is available without extra joins.
    """
    __tablename__ = "scan_history"

    id            = Column(Integer, primary_key=True, autoincrement=True)
    sender_email  = Column(String(320), nullable=False, index=True)
    sender_domain = Column(String(253), nullable=False, index=True)
    subject       = Column(Text,        nullable=True)
    verdict       = Column(String(20),  nullable=False)      # SAFE / SUSPICIOUS / MALICIOUS
    score         = Column(Integer,     nullable=False)
    summary       = Column(Text,        nullable=True)
    signals       = Column(JSON,        nullable=False, default=list)
    attachments   = Column(JSON,        nullable=False, default=list)
    scanned_at    = Column(DateTime,    nullable=False, default=datetime.utcnow)

    __table_args__ = (
        Index("ix_scan_history_scanned_at", "scanned_at"),
    )

    def to_dict(self) -> dict:
        return {
            "id":            self.id,
            "sender_email":  self.sender_email,
            "sender_domain": self.sender_domain,
            "subject":       self.subject,
            "verdict":       self.verdict,
            "score":         self.score,
            "summary":       self.summary,
            "signals":       self.signals,
            "attachments":   self.attachments,
            "scanned_at":    self.scanned_at.isoformat() if self.scanned_at else None,
        }


# ── 2. Blocked Senders ────────────────────────────────────────────────────────

class BlockedSender(Base):
    """
    User blacklist. Matching a sender here short-circuits all analysis
    and immediately returns a BLOCKED verdict.
    """
    __tablename__ = "blocked_senders"

    id           = Column(Integer,  primary_key=True, autoincrement=True)
    email        = Column(String(320), nullable=False, unique=True, index=True)
    note         = Column(Text,     nullable=True)   # optional reason
    blocked_at   = Column(DateTime, nullable=False, default=datetime.utcnow)
    auto_blocked = Column(Boolean,  nullable=False, default=False)  # True if blocked from score

    def to_dict(self) -> dict:
        return {
            "id":           self.id,
            "email":        self.email,
            "note":         self.note,
            "blocked_at":   self.blocked_at.isoformat() if self.blocked_at else None,
            "auto_blocked": self.auto_blocked,
        }


# ── 3. Trusted Senders ────────────────────────────────────────────────────────

class TrustedSender(Base):
    """
    User whitelist. Matching a sender here skips analysis entirely
    and returns a SAFE / TRUSTED verdict.
    Optional expires_at allows temporary trust (e.g., 30 days).
    """
    __tablename__ = "trusted_senders"

    id         = Column(Integer,     primary_key=True, autoincrement=True)
    email      = Column(String(320), nullable=False, unique=True, index=True)
    note       = Column(Text,        nullable=True)
    trusted_at = Column(DateTime,    nullable=False, default=datetime.utcnow)
    expires_at = Column(DateTime,    nullable=True)  # None = never expires

    def to_dict(self) -> dict:
        return {
            "id":         self.id,
            "email":      self.email,
            "note":       self.note,
            "trusted_at": self.trusted_at.isoformat() if self.trusted_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }


# ── 4. Reported Emails ────────────────────────────────────────────────────────

class ReportedEmail(Base):
    """
    Phishing reports explicitly submitted by the user.
    Could be forwarded to a SIEM or threat-intel feed in production.
    """
    __tablename__ = "reported_emails"

    id           = Column(Integer,     primary_key=True, autoincrement=True)
    sender_email = Column(String(320), nullable=False, index=True)
    subject      = Column(Text,        nullable=True)
    verdict      = Column(String(20),  nullable=True)   # verdict at time of report
    score        = Column(Integer,     nullable=True)
    reported_at  = Column(DateTime,    nullable=False, default=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "id":           self.id,
            "sender_email": self.sender_email,
            "subject":      self.subject,
            "verdict":      self.verdict,
            "score":        self.score,
            "reported_at":  self.reported_at.isoformat() if self.reported_at else None,
        }
