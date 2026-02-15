"""
DomainAgeChecker — flags newly-registered domains via RDAP.

RDAP (Registration Data Access Protocol) is free and requires no API key.
Domains younger than 30 days are flagged as NEWBORN_DOMAIN (+25 pts).
"""
import requests
from datetime import datetime, timezone
from typing import List, Optional

from models.results import Signal, SignalKey
from analyzers.domain._cache import TTLCache


_NEWBORN_DAYS = 30          # domains younger than this are suspicious
_WEIGHT       = (25, "⚠️ Domain was registered very recently")


class DomainAgeChecker:
    """
    Queries RDAP (https://rdap.org) for a domain's registration date
    and returns a NEWBORN_DOMAIN signal if it was created less than
    30 days ago.
    """

    _cache = TTLCache(ttl=6 * 3600)

    def check(self, domain: str) -> List[Signal]:
        """Return [NEWBORN_DOMAIN signal] if the domain is < 30 days old, else []."""
        age_days = self._get_age(domain)
        if age_days is not None and age_days < _NEWBORN_DAYS:
            score, label = _WEIGHT
            return [Signal(
                key=SignalKey.NEWBORN_DOMAIN,
                score=score,
                label=label,
                detail=f"{domain} registered {age_days} day(s) ago",
            )]
        return []

    # ── internals ─────────────────────────────────────────────────────────────

    def _get_age(self, domain: str) -> Optional[int]:
        cached = self._cache.get(f"age:{domain}")
        if cached is not None:
            return cached if cached != -1 else None

        age = self._query_rdap(domain)
        self._cache.set(f"age:{domain}", age if age is not None else -1)
        return age

    @staticmethod
    def _query_rdap(domain: str) -> Optional[int]:
        """Fetch the registration date from RDAP and return age in days."""
        try:
            resp = requests.get(
                f"https://rdap.org/domain/{domain}",
                timeout=4,
                headers={"Accept": "application/rdap+json"},
            )
            if resp.status_code != 200:
                return None

            data = resp.json()
            for event in data.get("events", []):
                if event.get("eventAction") == "registration":
                    reg_str = event["eventDate"]
                    reg_date = datetime.fromisoformat(
                        reg_str.replace("Z", "+00:00")
                    )
                    age = (datetime.now(timezone.utc) - reg_date).days
                    print(f"[DomainAgeChecker] RDAP: {domain} registered {age} day(s) ago")
                    return age
        except Exception as e:
            print(f"[DomainAgeChecker] RDAP error for {domain}: {e}")
        return None
