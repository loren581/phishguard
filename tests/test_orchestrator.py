"""
tests/test_orchestrator.py — Unit tests for orchestrator.py

Covers: verdict thresholds, score capping, summary generation,
        full pipeline with mocked analyzers.
"""
import pytest
from unittest.mock import patch, MagicMock

from orchestrator import AnalysisOrchestrator, _compute_verdict, _build_summary
from models.results import Signal, SignalKey, Verdict


# ── _compute_verdict ─────────────────────────────────────────────────────────

class TestComputeVerdict:
    def test_safe(self):
        assert _compute_verdict(0) == Verdict.SAFE
        assert _compute_verdict(24) == Verdict.SAFE

    def test_suspicious(self):
        assert _compute_verdict(25) == Verdict.SUSPICIOUS
        assert _compute_verdict(69) == Verdict.SUSPICIOUS

    def test_malicious(self):
        assert _compute_verdict(70) == Verdict.MALICIOUS
        assert _compute_verdict(100) == Verdict.MALICIOUS

    def test_boundary_25(self):
        assert _compute_verdict(25) == Verdict.SUSPICIOUS

    def test_boundary_70(self):
        assert _compute_verdict(70) == Verdict.MALICIOUS


# ── _build_summary ───────────────────────────────────────────────────────────

class TestBuildSummary:
    def test_no_signals(self):
        s = _build_summary([], Verdict.SAFE)
        assert "safe" in s.lower()

    def test_one_signal(self):
        sig = Signal(key=SignalKey.SPF_FAIL, score=25, label="SPF failed")
        s = _build_summary([sig], Verdict.SUSPICIOUS)
        assert "1 threat indicator" in s
        assert "SUSPICIOUS" in s

    def test_multiple_signals(self):
        sigs = [
            Signal(key=SignalKey.SPF_FAIL, score=25, label="SPF"),
            Signal(key=SignalKey.DKIM_FAIL, score=25, label="DKIM"),
        ]
        s = _build_summary(sigs, Verdict.SUSPICIOUS)
        assert "2 threat indicators" in s


# ── AnalysisOrchestrator.run() ────────────────────────────────────────────────

class TestOrchestratorRun:
    @patch("orchestrator.AttachmentAnalyzer")
    @patch("orchestrator.DomainAnalyzer")
    @patch("orchestrator.ContentAnalyzer")
    @patch("orchestrator.HeaderAnalyzer")
    def test_safe_email_no_signals(self, MockHeader, MockContent, MockDomain, MockAttach):
        MockHeader.return_value.analyze.return_value = []
        MockContent.return_value.analyze.return_value = []
        MockDomain.return_value.analyze.return_value = []
        MockAttach.return_value.analyze_attachments.return_value = []

        orch = AnalysisOrchestrator()
        result = orch.run({
            "sender_email": "friend@legit.com",
            "subject": "Hello",
            "body": "How are you?",
        })
        assert result.score == 0
        assert result.verdict == Verdict.SAFE
        assert result.signals == []

    @patch("orchestrator.AttachmentAnalyzer")
    @patch("orchestrator.DomainAnalyzer")
    @patch("orchestrator.ContentAnalyzer")
    @patch("orchestrator.HeaderAnalyzer")
    def test_suspicious_email(self, MockHeader, MockContent, MockDomain, MockAttach):
        MockHeader.return_value.analyze.return_value = [
            Signal(key=SignalKey.SPF_FAIL, score=25, label="SPF failed"),
        ]
        MockContent.return_value.analyze.return_value = []
        MockDomain.return_value.analyze.return_value = []
        MockAttach.return_value.analyze_attachments.return_value = []

        orch = AnalysisOrchestrator()
        result = orch.run({"sender_email": "user@shady.com"})
        assert result.score == 25
        assert result.verdict == Verdict.SUSPICIOUS

    @patch("orchestrator.AttachmentAnalyzer")
    @patch("orchestrator.DomainAnalyzer")
    @patch("orchestrator.ContentAnalyzer")
    @patch("orchestrator.HeaderAnalyzer")
    def test_malicious_email(self, MockHeader, MockContent, MockDomain, MockAttach):
        MockHeader.return_value.analyze.return_value = [
            Signal(key=SignalKey.SPF_FAIL, score=25, label="SPF"),
            Signal(key=SignalKey.DKIM_FAIL, score=25, label="DKIM"),
            Signal(key=SignalKey.DMARC_FAIL, score=25, label="DMARC"),
        ]
        MockContent.return_value.analyze.return_value = []
        MockDomain.return_value.analyze.return_value = []
        MockAttach.return_value.analyze_attachments.return_value = []

        orch = AnalysisOrchestrator()
        result = orch.run({"sender_email": "attacker@phish.com"})
        assert result.score == 75
        assert result.verdict == Verdict.MALICIOUS

    @patch("orchestrator.AttachmentAnalyzer")
    @patch("orchestrator.DomainAnalyzer")
    @patch("orchestrator.ContentAnalyzer")
    @patch("orchestrator.HeaderAnalyzer")
    def test_score_capped_at_100(self, MockHeader, MockContent, MockDomain, MockAttach):
        MockHeader.return_value.analyze.return_value = [
            Signal(key=SignalKey.SPF_FAIL, score=25, label="SPF"),
            Signal(key=SignalKey.DKIM_FAIL, score=25, label="DKIM"),
        ]
        MockContent.return_value.analyze.return_value = [
            Signal(key=SignalKey.GEMINI_CONTENT, score=90, label="Phishing"),
        ]
        MockDomain.return_value.analyze.return_value = []
        MockAttach.return_value.analyze_attachments.return_value = []

        orch = AnalysisOrchestrator()
        result = orch.run({"sender_email": "evil@phish.com"})
        # 25 + 25 + 90 = 140 → capped to 100
        assert result.score == 100
        assert result.verdict == Verdict.MALICIOUS

    @patch("orchestrator.AttachmentAnalyzer")
    @patch("orchestrator.DomainAnalyzer")
    @patch("orchestrator.ContentAnalyzer")
    @patch("orchestrator.HeaderAnalyzer")
    def test_domain_extracted(self, MockHeader, MockContent, MockDomain, MockAttach):
        MockHeader.return_value.analyze.return_value = []
        MockContent.return_value.analyze.return_value = []
        MockDomain.return_value.analyze.return_value = []
        MockAttach.return_value.analyze_attachments.return_value = []

        orch = AnalysisOrchestrator()
        result = orch.run({"sender_email": "user@example.com"})
        assert result.domain == "example.com"

    @patch("orchestrator.AttachmentAnalyzer")
    @patch("orchestrator.DomainAnalyzer")
    @patch("orchestrator.ContentAnalyzer")
    @patch("orchestrator.HeaderAnalyzer")
    def test_empty_payload(self, MockHeader, MockContent, MockDomain, MockAttach):
        MockHeader.return_value.analyze.return_value = []
        MockContent.return_value.analyze.return_value = []
        MockDomain.return_value.analyze.return_value = []
        MockAttach.return_value.analyze_attachments.return_value = []

        orch = AnalysisOrchestrator()
        result = orch.run({})
        assert result.score == 0
        assert result.verdict == Verdict.SAFE
        assert result.domain == ""
