"""
tests/test_header_analyzer.py — Unit tests for HeaderAnalyzer

Covers: SPF/DKIM/DMARC detection, display-name spoofing, reply-to mismatch,
        trusted domain bypass, same-org reply-to bypass.
"""
import pytest
from analyzers.header_analyzer import HeaderAnalyzer
from models.results import SignalKey


@pytest.fixture
def analyzer():
    return HeaderAnalyzer()


# ── Authentication-Results checks ─────────────────────────────────────────────

class TestAuthChecks:
    def test_spf_fail(self, analyzer):
        signals = analyzer.analyze(auth_results="spf=fail; dkim=pass; dmarc=pass")
        keys = {s.key for s in signals}
        assert SignalKey.SPF_FAIL in keys
        assert SignalKey.DKIM_FAIL not in keys

    def test_dkim_fail(self, analyzer):
        signals = analyzer.analyze(auth_results="spf=pass; dkim=fail; dmarc=pass")
        keys = {s.key for s in signals}
        assert SignalKey.DKIM_FAIL in keys

    def test_dmarc_fail(self, analyzer):
        signals = analyzer.analyze(auth_results="spf=pass; dkim=pass; dmarc=fail")
        keys = {s.key for s in signals}
        assert SignalKey.DMARC_FAIL in keys

    def test_all_fail(self, analyzer):
        signals = analyzer.analyze(auth_results="spf=fail; dkim=fail; dmarc=fail")
        keys = {s.key for s in signals}
        assert {SignalKey.SPF_FAIL, SignalKey.DKIM_FAIL, SignalKey.DMARC_FAIL} == keys

    def test_all_pass(self, analyzer):
        signals = analyzer.analyze(auth_results="spf=pass; dkim=pass; dmarc=pass")
        assert len(signals) == 0

    def test_empty_auth_results(self, analyzer):
        signals = analyzer.analyze(auth_results="")
        assert len(signals) == 0


# ── Display-name spoofing ────────────────────────────────────────────────────

class TestDisplayNameSpoof:
    def test_brand_from_untrusted_domain(self, analyzer):
        signals = analyzer.analyze(
            sender_email="attacker@evil.com",
            display_name="PayPal Support",
        )
        keys = {s.key for s in signals}
        assert SignalKey.DISPLAY_NAME_SPOOF in keys

    def test_brand_from_trusted_domain(self, analyzer):
        """Real Google email should NOT trigger spoof detection."""
        signals = analyzer.analyze(
            sender_email="noreply@accounts.google.com",
            display_name="Google Security",
        )
        keys = {s.key for s in signals}
        assert SignalKey.DISPLAY_NAME_SPOOF not in keys

    def test_no_brand_in_display_name(self, analyzer):
        signals = analyzer.analyze(
            sender_email="user@evil.com",
            display_name="John Doe",
        )
        assert len(signals) == 0

    def test_empty_display_name(self, analyzer):
        signals = analyzer.analyze(
            sender_email="user@evil.com",
            display_name="",
        )
        assert len(signals) == 0


# ── Reply-To mismatch ────────────────────────────────────────────────────────

class TestReplyToMismatch:
    def test_different_domain(self, analyzer):
        signals = analyzer.analyze(
            sender_email="noreply@company.com",
            reply_to="<attacker@evil.com>",
        )
        keys = {s.key for s in signals}
        assert SignalKey.REPLY_TO_MISMATCH in keys

    def test_same_email(self, analyzer):
        signals = analyzer.analyze(
            sender_email="user@company.com",
            reply_to="user@company.com",
        )
        keys = {s.key for s in signals}
        assert SignalKey.REPLY_TO_MISMATCH not in keys

    def test_same_org_different_subdomain(self, analyzer):
        """appleid@id.apple.com → do_not_reply@apple.com should NOT trigger."""
        signals = analyzer.analyze(
            sender_email="appleid@id.apple.com",
            reply_to="<do_not_reply@apple.com>",
        )
        keys = {s.key for s in signals}
        assert SignalKey.REPLY_TO_MISMATCH not in keys

    def test_empty_reply_to(self, analyzer):
        signals = analyzer.analyze(
            sender_email="user@company.com",
            reply_to="",
        )
        assert len(signals) == 0


# ── Score values ──────────────────────────────────────────────────────────────

class TestScoreValues:
    def test_spf_fail_score(self, analyzer):
        signals = analyzer.analyze(auth_results="spf=fail")
        assert signals[0].score == 25

    def test_display_name_spoof_score(self, analyzer):
        signals = analyzer.analyze(
            sender_email="x@evil.com",
            display_name="Amazon",
        )
        spoof = [s for s in signals if s.key == SignalKey.DISPLAY_NAME_SPOOF]
        assert spoof[0].score == 20
