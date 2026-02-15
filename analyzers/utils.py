"""
analyzers/utils.py — Shared helpers used across multiple analyzers.

Provides subdomain-aware trusted-domain checking and domain normalization
so that e.g. accounts.google.com is recognised as part of google.com.
"""
import tldextract

# Well-known domains whose subdomains should also be trusted.
# Only the *registered domain* (eTLD+1) needs to be listed here.
TRUSTED_REGISTERED_DOMAINS = {
    "gmail.com",
    "google.com",
    "googlemail.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "outlook.com",
    "live.com",
    "hotmail.com",
    "yahoo.com",
    "icloud.com",
    "netflix.com",
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "paypal.com",
    "github.com",
}


def registered_domain(raw_domain: str) -> str:
    """
    Extract the registered domain (eTLD+1) from a full domain string.

    Examples:
        accounts.google.com  →  google.com
        mail.yahoo.co.uk     →  yahoo.co.uk
        evil.com             →  evil.com
    """
    ext = tldextract.extract(raw_domain)
    reg = ext.registered_domain.lower()
    return reg if reg else raw_domain.lower()


def is_trusted_domain(raw_domain: str) -> bool:
    """
    Return True if *raw_domain* (or its registered parent) is in the
    trusted set.  Handles subdomains automatically.

    Examples:
        is_trusted_domain("accounts.google.com")  →  True
        is_trusted_domain("evil.com")              →  False
    """
    return registered_domain(raw_domain) in TRUSTED_REGISTERED_DOMAINS


def domain_from_email(email: str) -> str:
    """Extract domain part from an email address, or return empty string."""
    parts = email.split("@")
    return parts[1].lower() if len(parts) == 2 else ""
