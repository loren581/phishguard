"""
tests/test_domain.py — Unit tests for analyzers/domain/

Covers: DomainAgeChecker (mocked RDAP), DomainAnalyzer (mocked VT + RDAP),
        TTL cache, trusted domain skip.
"""
import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime, timezone, timedelta

from analyzers.domain.domain_age_checker import DomainAgeChecker
from analyzers.domain.domain_analyzer import DomainAnalyzer
from analyzers.domain._cache import TTLCache
from models.results import SignalKey


# ── TTLCache ──────────────────────────────────────────────────────────────────

class TestTTLCache:
    def test_set_and_get(self):
        cache = TTLCache(ttl=60)
        cache.set("key1", "value1")
        assert cache.get("key1") == "value1"

    def test_miss_returns_none(self):
        cache = TTLCache(ttl=60)
        assert cache.get("nonexistent") is None

    def test_expired_entry(self):
        cache = TTLCache(ttl=0)  # 0-second TTL = always expired
        cache.set("key", "val")
        # With ttl=0, the entry is immediately expired
        import time
        time.sleep(0.01)
        assert cache.get("key") is None


# ── DomainAgeChecker ─────────────────────────────────────────────────────────

class TestDomainAgeChecker:
    def setup_method(self):
        # Clear the class-level cache between tests
        DomainAgeChecker._cache = TTLCache(ttl=0)

    @patch("analyzers.domain.domain_age_checker.requests.get")
    def test_newborn_domain_flagged(self, mock_get):
        """Domain registered 5 days ago → NEWBORN_DOMAIN signal."""
        reg_date = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
        mock_get.return_value = MagicMock(
            status_code=200,
            json=lambda: {"events": [{"eventAction": "registration", "eventDate": reg_date}]},
        )
        checker = DomainAgeChecker()
        signals = checker.check("newdomain.com")
        assert len(signals) == 1
        assert signals[0].key == SignalKey.NEWBORN_DOMAIN
        assert signals[0].score == 25

    @patch("analyzers.domain.domain_age_checker.requests.get")
    def test_old_domain_no_signal(self, mock_get):
        """Domain registered 500 days ago → no signal."""
        reg_date = (datetime.now(timezone.utc) - timedelta(days=500)).isoformat()
        mock_get.return_value = MagicMock(
            status_code=200,
            json=lambda: {"events": [{"eventAction": "registration", "eventDate": reg_date}]},
        )
        checker = DomainAgeChecker()
        signals = checker.check("olddomain.com")
        assert signals == []

    @patch("analyzers.domain.domain_age_checker.requests.get")
    def test_rdap_error_no_crash(self, mock_get):
        mock_get.side_effect = Exception("network error")
        checker = DomainAgeChecker()
        signals = checker.check("broken.com")
        assert signals == []

    @patch("analyzers.domain.domain_age_checker.requests.get")
    def test_rdap_404_no_signal(self, mock_get):
        mock_get.return_value = MagicMock(status_code=404)
        checker = DomainAgeChecker()
        signals = checker.check("unknown.com")
        assert signals == []


# ── DomainAnalyzer ────────────────────────────────────────────────────────────

class TestDomainAnalyzer:
    def setup_method(self):
        DomainAnalyzer._cache = TTLCache(ttl=0)
        DomainAgeChecker._cache = TTLCache(ttl=0)

    def test_trusted_domain_skipped(self):
        """google.com should be skipped entirely — no API calls."""
        analyzer = DomainAnalyzer(api_key="fake-key")
        signals = analyzer.analyze(sender_email="user@google.com")
        assert signals == []

    def test_trusted_subdomain_skipped(self):
        analyzer = DomainAnalyzer(api_key="fake-key")
        signals = analyzer.analyze(sender_email="user@accounts.google.com")
        assert signals == []

    @patch("requests.get")
    def test_malicious_domain(self, mock_get):
        """VT reports 3 malicious, 0 harmless → VT_MALICIOUS signal."""
        def route(url, **kwargs):
            if "virustotal.com" in url:
                return MagicMock(
                    status_code=200,
                    json=lambda: {
                        "data": {"attributes": {"last_analysis_stats": {
                            "malicious": 3, "suspicious": 0,
                            "harmless": 2, "undetected": 60,
                        }}}
                    },
                )
            return MagicMock(status_code=404)  # RDAP
        mock_get.side_effect = route
        analyzer = DomainAnalyzer(api_key="fake-key")
        signals = analyzer.analyze(sender_email="user@evil-phish.com")
        keys = {s.key for s in signals}
        assert SignalKey.VT_MALICIOUS in keys

    @patch("requests.get")
    def test_suspicious_domain(self, mock_get):
        """VT reports 1 malicious → VT_SUSPICIOUS (below threshold for MALICIOUS)."""
        def route(url, **kwargs):
            if "virustotal.com" in url:
                return MagicMock(
                    status_code=200,
                    json=lambda: {
                        "data": {"attributes": {"last_analysis_stats": {
                            "malicious": 1, "suspicious": 0,
                            "harmless": 10, "undetected": 50,
                        }}}
                    },
                )
            return MagicMock(status_code=404)  # RDAP
        mock_get.side_effect = route
        analyzer = DomainAnalyzer(api_key="fake-key")
        signals = analyzer.analyze(sender_email="user@shady-site.net")
        keys = {s.key for s in signals}
        assert SignalKey.VT_SUSPICIOUS in keys

    @patch("requests.get")
    def test_harmless_domain_false_positive_guard(self, mock_get):
        """VT: 2 malicious but 90% harmless → NOT flagged (false-positive guard)."""
        def route(url, **kwargs):
            if "virustotal.com" in url:
                return MagicMock(
                    status_code=200,
                    json=lambda: {
                        "data": {"attributes": {"last_analysis_stats": {
                            "malicious": 2, "suspicious": 0,
                            "harmless": 90, "undetected": 5,
                        }}}
                    },
                )
            return MagicMock(status_code=404)  # RDAP
        mock_get.side_effect = route
        analyzer = DomainAnalyzer(api_key="fake-key")
        signals = analyzer.analyze(sender_email="user@mostly-safe.com")
        keys = {s.key for s in signals}
        # harmless ratio > 0.85 → VT_MALICIOUS should NOT fire
        assert SignalKey.VT_MALICIOUS not in keys

    def test_no_api_key_no_crash(self):
        """No VT key → only age check runs, no crash."""
        analyzer = DomainAnalyzer(api_key="")
        with patch("analyzers.domain.domain_age_checker.requests.get") as mock_rdap:
            mock_rdap.return_value = MagicMock(status_code=404)
            signals = analyzer.analyze(sender_email="user@random.com")
        assert isinstance(signals, list)

    def test_empty_email(self):
        analyzer = DomainAnalyzer(api_key="fake")
        signals = analyzer.analyze(sender_email="")
        assert signals == []
