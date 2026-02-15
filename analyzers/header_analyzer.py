"""
HeaderAnalyzer — inspects email authentication headers and envelope metadata.

Signals produced:
  SPF_FAIL, DKIM_FAIL, DMARC_FAIL,
  DISPLAY_NAME_SPOOF, FREE_MAILER_SPOOF, REPLY_TO_MISMATCH
"""
import re
from typing import List, Optional

from analyzers.base import BaseAnalyzer
from analyzers.utils import domain_from_email, is_trusted_domain
from models.results import Signal, SignalKey


# Brands that should never originate from free mailers or random domains
BRAND_PATTERN = re.compile(
    r"paypal|amazon|google|microsoft|apple|netflix|facebook|bank|instagram|linkedin",
    re.IGNORECASE,
)
FREE_MAILERS = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com"}

_WEIGHTS: dict[SignalKey, tuple[int, str]] = {
    SignalKey.SPF_FAIL:           (25, "⚠️ SPF authentication failed"),
    SignalKey.DKIM_FAIL:          (25, "⚠️ DKIM signature invalid"),
    SignalKey.DMARC_FAIL:         (25, "⚠️ DMARC policy violation"),
    SignalKey.DISPLAY_NAME_SPOOF: (20, "⚠️ Display-name brand spoofing detected"),
    SignalKey.FREE_MAILER_SPOOF:  (10, "⚠️ Free mailer impersonating a known brand"),
    SignalKey.REPLY_TO_MISMATCH:  (15, "⚠️ Reply-To address differs from sender"),
}


def _make_signal(key: SignalKey, detail: str = "") -> Signal:
    score, label = _WEIGHTS[key]
    return Signal(key=key, score=score, label=label, detail=detail)


class HeaderAnalyzer(BaseAnalyzer):
    """
    Analyses:
      - Authentication-Results header (SPF / DKIM / DMARC)
      - From display-name vs sender domain
      - Reply-To vs From mismatch
    """

    def analyze(
        self,
        auth_results: str = "",
        sender_email: str = "",
        display_name: str = "",
        reply_to: str = "",
        **_,
    ) -> List[Signal]:
        return self._safe_run(self._run, auth_results, sender_email, display_name, reply_to)

    # ── internals ────────────────────────────────────────────────────────────

    def _run(self, auth_results: str, sender_email: str, display_name: str, reply_to: str) -> List[Signal]:
        signals: List[Signal] = []

        signals.extend(self._check_auth(auth_results))
        signals.extend(self._check_sender(sender_email, display_name))
        signals.extend(self._check_reply_to(sender_email, reply_to))

        return signals

    def _check_auth(self, auth_results: str) -> List[Signal]:
        signals = []
        ar = auth_results.lower()
        if "spf=fail"   in ar: signals.append(_make_signal(SignalKey.SPF_FAIL))
        if "dkim=fail"  in ar: signals.append(_make_signal(SignalKey.DKIM_FAIL))
        if "dmarc=fail" in ar: signals.append(_make_signal(SignalKey.DMARC_FAIL))
        return signals

    def _check_sender(self, sender_email: str, display_name: str) -> List[Signal]:
        signals = []
        if not display_name:
            return signals

        domain = self._domain(sender_email)
        if BRAND_PATTERN.search(display_name):
            # Subdomain-aware check: accounts.google.com → trusted
            if domain and not is_trusted_domain(domain):
                signals.append(_make_signal(SignalKey.DISPLAY_NAME_SPOOF, f"'{display_name}' from {domain}"))
            if domain in FREE_MAILERS and not is_trusted_domain(domain):
                signals.append(_make_signal(SignalKey.FREE_MAILER_SPOOF, domain))

        return signals

    def _check_reply_to(self, sender_email: str, reply_to: str) -> List[Signal]:
        if not reply_to:
            return []
        reply_email = self._extract_email(reply_to)
        if not reply_email or reply_email.lower() == sender_email.lower():
            return []

        # Same registered domain → same organisation → not suspicious.
        # e.g. appleid@id.apple.com vs do_not_reply@apple.com → both apple.com
        from analyzers.utils import registered_domain, domain_from_email
        sender_reg = registered_domain(domain_from_email(sender_email))
        reply_reg  = registered_domain(domain_from_email(reply_email))
        if sender_reg and sender_reg == reply_reg:
            return []

        return [_make_signal(SignalKey.REPLY_TO_MISMATCH, f"reply goes to {reply_email}")]

    @staticmethod
    def _extract_email(raw: str) -> Optional[str]:
        m = re.search(r"<([^>]+)>", raw)
        return m.group(1).strip() if m else raw.strip()

    @staticmethod
    def _domain(email: str) -> Optional[str]:
        parts = email.split("@")
        return parts[1].lower() if len(parts) == 2 else None
