"""
DomainAnalyzer — queries VirusTotal v3 for domain reputation.

Signals produced:
  VT_MALICIOUS, VT_SUSPICIOUS, NEWBORN_DOMAIN (via DomainAgeChecker)

Caches results in an in-process TTL dict so the server doesn't hammer
the free-tier rate limit (4 req/min, 500 req/day).
"""
import os
import requests
from typing import List, Optional

from analyzers.base import BaseAnalyzer
from analyzers.domain._cache import TTLCache
from analyzers.domain.domain_age_checker import DomainAgeChecker
from analyzers.utils import domain_from_email, is_trusted_domain, registered_domain
from models.results import Signal, SignalKey

_WEIGHTS: dict[SignalKey, tuple[int, str]] = {
    SignalKey.VT_MALICIOUS:  (40, "🚨 Domain flagged malicious by multiple threat vendors"),
    SignalKey.VT_SUSPICIOUS: (15, "⚠️ Domain flagged by a small number of threat vendors"),
}

_VT_URL = "https://www.virustotal.com/api/v3/domains/{domain}"


def _make_signal(key: SignalKey, detail: str = "") -> Signal:
    score, label = _WEIGHTS[key]
    return Signal(key=key, score=score, label=label, detail=detail)


class DomainAnalyzer(BaseAnalyzer):
    """
    Looks up the sender domain against VirusTotal's domain endpoint.
    Skips well-known trusted domains to conserve quota.

    Constructor args:
        api_key  – VT API key (falls back to VT_API_KEY env var)
        timeout  – HTTP timeout in seconds (default 5)
    """

    _cache = TTLCache(ttl=6 * 3600)   # shared across all instances

    def __init__(self, api_key: Optional[str] = None, timeout: int = 5):
        self._api_key = api_key or os.getenv("VT_API_KEY", "")
        self._timeout = timeout
        self._age_checker = DomainAgeChecker()

    def analyze(self, sender_email: str = "", **_) -> List[Signal]:
        return self._safe_run(self._run, sender_email)

    # ── internals ─────────────────────────────────────────────────────────────

    def _run(self, sender_email: str) -> List[Signal]:
        raw_domain = domain_from_email(sender_email)
        if not raw_domain or is_trusted_domain(raw_domain):
            return []

        query_domain = registered_domain(raw_domain)
        signals: List[Signal] = []

        # ── Domain age (RDAP — free, no API key) ─────────────────────────
        signals.extend(self._age_checker.check(query_domain))

        # ── VirusTotal reputation ────────────────────────────────────────
        if not self._api_key:
            return signals

        stats = self._fetch(query_domain)
        if stats is None:
            return signals

        malicious  = stats.get("malicious",  0)
        suspicious = stats.get("suspicious", 0)
        harmless   = stats.get("harmless",   0)
        total      = malicious + suspicious + harmless + stats.get("undetected", 0)

        # Guard: if the vast majority of vendors say harmless, a single
        # malicious flag is almost certainly a false positive.
        harmless_ratio = harmless / max(total, 1)

        if malicious >= 2 and harmless_ratio < 0.85:
            # Two or more vendors agree — high confidence
            signals.append(_make_signal(SignalKey.VT_MALICIOUS, f"{query_domain} ({malicious} vendors)"))
        elif malicious >= 1 or suspicious >= 2:
            # Single vendor or low suspicious count — treat as suspicious
            detail = f"{query_domain} ({malicious} mal / {suspicious} sus)"
            signals.append(_make_signal(SignalKey.VT_SUSPICIOUS, detail))

        return signals

    def _fetch(self, domain: str) -> Optional[dict]:
        cached = self._cache.get(domain)
        if cached is not None:
            return cached

        try:
            resp = requests.get(
                _VT_URL.format(domain=domain),
                headers={"x-apikey": self._api_key},
                timeout=self._timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                print(f"[DomainAnalyzer] VirusTotal response for {domain}: {stats}")
                self._cache.set(domain, stats)
                return stats
            if resp.status_code == 429:
                print(f"[DomainAnalyzer] VirusTotal rate limit hit for: {domain}")
            elif resp.status_code == 404:
                self._cache.set(domain, {})
                return {}
        except requests.RequestException as e:
            print(f"[DomainAnalyzer] request error: {e}")

        return None

    @staticmethod
    def _domain(email: str) -> str:
        """Kept for backward compat — delegates to shared util."""
        return domain_from_email(email)
