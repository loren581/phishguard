"""
tests/test_utils.py — Unit tests for analyzers/utils.py

Covers: registered_domain(), is_trusted_domain(), domain_from_email()
"""
import pytest
from analyzers.utils import registered_domain, is_trusted_domain, domain_from_email


# ── registered_domain ─────────────────────────────────────────────────────────

class TestRegisteredDomain:
    def test_subdomain(self):
        assert registered_domain("accounts.google.com") == "google.com"

    def test_bare_domain(self):
        assert registered_domain("evil.com") == "evil.com"

    def test_deep_subdomain(self):
        assert registered_domain("a.b.c.microsoft.com") == "microsoft.com"

    def test_cctld(self):
        # co.uk is a public suffix
        assert registered_domain("mail.yahoo.co.uk") == "yahoo.co.uk"

    def test_empty_string(self):
        result = registered_domain("")
        assert isinstance(result, str)


# ── is_trusted_domain ────────────────────────────────────────────────────────

class TestIsTrustedDomain:
    @pytest.mark.parametrize("domain", [
        "google.com",
        "accounts.google.com",
        "mail.yahoo.com",
        "id.apple.com",
        "github.com",
        "linkedin.com",
    ])
    def test_trusted_domains(self, domain):
        assert is_trusted_domain(domain) is True

    @pytest.mark.parametrize("domain", [
        "evil.com",
        "phishing-google.com",
        "g00gle.com",
        "randomsite.org",
    ])
    def test_untrusted_domains(self, domain):
        assert is_trusted_domain(domain) is False


# ── domain_from_email ─────────────────────────────────────────────────────────

class TestDomainFromEmail:
    def test_normal_email(self):
        assert domain_from_email("user@example.com") == "example.com"

    def test_uppercase(self):
        assert domain_from_email("User@EXAMPLE.COM") == "example.com"

    def test_no_at_sign(self):
        assert domain_from_email("not-an-email") == ""

    def test_empty_string(self):
        assert domain_from_email("") == ""

    def test_multiple_at_signs(self):
        # Only split on first @, but Python split returns 3 parts
        assert domain_from_email("a@b@c") == ""
