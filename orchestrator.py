"""
AnalysisOrchestrator — composes all analyzers and produces a final AnalysisResult.

This is the single entry-point the API layer calls. It owns:
  - instantiation of each analyzer
  - aggregation of signals from all analyzers
  - score capping and verdict mapping
"""
from typing import List, Optional

from analyzers.attachment import AttachmentAnalyzer
from analyzers.content_analyzer import ContentAnalyzer
from analyzers.domain import DomainAnalyzer
from analyzers.header_analyzer import HeaderAnalyzer
from models.results import AnalysisResult, Signal, Verdict


# ── Verdict thresholds ────────────────────────────────────────────────────────
# Raised from 60→70 so a single weak signal combination can't reach MALICIOUS.
_MALICIOUS_THRESHOLD  = 70
_SUSPICIOUS_THRESHOLD = 25


def _compute_verdict(score: int) -> Verdict:
    if score >= _MALICIOUS_THRESHOLD:
        return Verdict.MALICIOUS
    if score >= _SUSPICIOUS_THRESHOLD:
        return Verdict.SUSPICIOUS
    return Verdict.SAFE


def _build_summary(signals: List[Signal], verdict: Verdict) -> str:
    if not signals:
        return "No threat indicators found. This email appears safe."
    n = len(signals)
    return f"{n} threat indicator{'s' if n > 1 else ''} detected. Verdict: {verdict.value}."


class AnalysisOrchestrator:
    """
    Coordinates HeaderAnalyzer, ContentAnalyzer, DomainAnalyzer, and
    AttachmentAnalyzer. Aggregates signals into a single AnalysisResult.

    Usage:
        orchestrator = AnalysisOrchestrator(vt_api_key="...")
        result = orchestrator.run(payload)
    """

    def __init__(self, vt_api_key: Optional[str] = None):
        self._header_analyzer     = HeaderAnalyzer()
        self._content_analyzer    = ContentAnalyzer()
        self._domain_analyzer     = DomainAnalyzer(api_key=vt_api_key)
        self._attachment_analyzer = AttachmentAnalyzer(api_key=vt_api_key)

    def run(self, payload: dict) -> AnalysisResult:
        """
        payload keys:
            sender_email   str   – e.g. "attacker@evil.com"
            display_name   str   – display part of From header
            auth_results   str   – raw Authentication-Results header value
            reply_to       str   – raw Reply-To header value
            subject        str   – email subject
            body           str   – plain-text body
            attachments    list  – [{"filename": str, "content_b64": str, "mime_type": str}]
        """
        sender_email = payload.get("sender_email", "")
        domain       = sender_email.split("@")[1].lower() if "@" in sender_email else ""

        # ── Run all analyzers ─────────────────────────────────────────────────
        header_signals = self._header_analyzer.analyze(
            auth_results = payload.get("auth_results", ""),
            sender_email = sender_email,
            display_name = payload.get("display_name", ""),
            reply_to     = payload.get("reply_to", ""),
        )

        content_signals = self._content_analyzer.analyze(
            subject      = payload.get("subject", ""),
            body         = payload.get("body", ""),
            sender_email = sender_email,
        )

        domain_signals = self._domain_analyzer.analyze(
            sender_email = sender_email,
        )

        # Attachment analyzer returns per-file results; also provides flat signals
        att_results = self._attachment_analyzer.analyze_attachments(
            payload.get("attachments", [])
        )
        att_signals = [sig for r in att_results for sig in r.signals]

        # ── Aggregate ─────────────────────────────────────────────────────────
        all_signals: List[Signal] = (
            header_signals + content_signals + domain_signals + att_signals
        )

        raw_score    = sum(s.score for s in all_signals)
        capped_score = min(raw_score, 100)
        verdict      = _compute_verdict(capped_score)

        return AnalysisResult(
            score       = capped_score,
            verdict     = verdict,
            signals     = all_signals,
            attachments = att_results,
            domain      = domain,
            summary     = _build_summary(all_signals, verdict),
        )
