"""
tests/test_models.py — Unit tests for models/results.py

Covers: Signal, AttachmentResult (score capping), AnalysisResult.to_dict(),
        Verdict enum, SignalKey enum.
"""
import pytest
from models.results import (
    AnalysisResult, AttachmentResult, Signal, SignalKey, Verdict,
)


# ── Verdict enum ──────────────────────────────────────────────────────────────

class TestVerdict:
    def test_values(self):
        assert Verdict.SAFE == "SAFE"
        assert Verdict.SUSPICIOUS == "SUSPICIOUS"
        assert Verdict.MALICIOUS == "MALICIOUS"

    def test_is_string(self):
        assert isinstance(Verdict.SAFE, str)


# ── SignalKey enum ────────────────────────────────────────────────────────────

class TestSignalKey:
    def test_has_core_keys(self):
        expected = {
            "SPF_FAIL", "DKIM_FAIL", "DMARC_FAIL",
            "VT_MALICIOUS", "VT_SUSPICIOUS", "NEWBORN_DOMAIN",
            "DOUBLE_EXT", "DANGEROUS_EXT", "GEMINI_CONTENT",
        }
        actual = {k.value for k in SignalKey}
        assert expected.issubset(actual)


# ── Signal dataclass ─────────────────────────────────────────────────────────

class TestSignal:
    def test_create_signal(self):
        sig = Signal(key=SignalKey.SPF_FAIL, score=25, label="SPF failed")
        assert sig.key == SignalKey.SPF_FAIL
        assert sig.score == 25
        assert sig.detail == ""

    def test_signal_with_detail(self):
        sig = Signal(key=SignalKey.VT_MALICIOUS, score=40, label="VT", detail="evil.com (3 vendors)")
        assert sig.detail == "evil.com (3 vendors)"


# ── AttachmentResult ─────────────────────────────────────────────────────────

class TestAttachmentResult:
    def test_score_empty_signals(self):
        att = AttachmentResult(filename="test.pdf", size=1024, mime_type="application/pdf", sha256="abc")
        assert att.score == 0

    def test_score_sums_signals(self):
        att = AttachmentResult(
            filename="evil.docm", size=2048, mime_type="application/octet-stream", sha256="def",
            signals=[
                Signal(key=SignalKey.MACRO_DOC, score=30, label="Macro"),
                Signal(key=SignalKey.ATT_OFFICE_MACRO, score=60, label="VBA"),
            ],
        )
        assert att.score == 90

    def test_score_capped_at_100(self):
        att = AttachmentResult(
            filename="bad.exe", size=4096, mime_type="application/octet-stream", sha256="ghi",
            signals=[
                Signal(key=SignalKey.DANGEROUS_EXT, score=50, label="EXE"),
                Signal(key=SignalKey.ATT_VT_MALICIOUS, score=90, label="VT hit"),
            ],
        )
        # 50 + 90 = 140 → capped to 100
        assert att.score == 100


# ── AnalysisResult.to_dict() ─────────────────────────────────────────────────

class TestAnalysisResult:
    def test_to_dict_basic(self):
        result = AnalysisResult(
            score=25,
            verdict=Verdict.SUSPICIOUS,
            signals=[Signal(key=SignalKey.SPF_FAIL, score=25, label="SPF failed")],
            domain="evil.com",
            summary="1 threat indicator detected.",
        )
        d = result.to_dict()
        assert d["score"] == 25
        assert d["verdict"] == "SUSPICIOUS"
        assert d["domain"] == "evil.com"
        assert len(d["signals"]) == 1
        assert d["signals"][0]["key"] == "SPF_FAIL"
        assert d["attachments"] == []

    def test_to_dict_with_attachments(self):
        att = AttachmentResult(
            filename="file.pdf", size=100, mime_type="application/pdf", sha256="abc123",
            signals=[Signal(key=SignalKey.ATT_PDF_JS, score=40, label="JS in PDF")],
        )
        result = AnalysisResult(
            score=40,
            verdict=Verdict.SUSPICIOUS,
            signals=[Signal(key=SignalKey.ATT_PDF_JS, score=40, label="JS in PDF")],
            attachments=[att],
        )
        d = result.to_dict()
        assert len(d["attachments"]) == 1
        assert d["attachments"][0]["filename"] == "file.pdf"
        assert d["attachments"][0]["sha256"] == "abc123"
        assert d["attachments"][0]["score"] == 40

    def test_to_dict_empty(self):
        result = AnalysisResult(score=0, verdict=Verdict.SAFE, signals=[])
        d = result.to_dict()
        assert d["score"] == 0
        assert d["verdict"] == "SAFE"
        assert d["signals"] == []
