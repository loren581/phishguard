"""HashChecker — SHA-256 computation + VirusTotal file-hash lookup."""
import hashlib
import os
from typing import List, Optional, Tuple

import requests

from models.results import Signal, SignalKey
from analyzers.attachment._common import make_signal

_VT_FILE_URL = "https://www.virustotal.com/api/v3/files/{hash}"


class HashChecker:
    """Computes SHA-256 and queries VirusTotal file lookup."""

    def __init__(self, api_key: Optional[str] = None, timeout: int = 8):
        self._api_key = api_key or os.getenv("VT_API_KEY", "")
        self._timeout = timeout
        self._cache: dict = {}

    def compute_sha256(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def check(self, data: bytes) -> Tuple[str, List[Signal]]:
        sha256 = self.compute_sha256(data)
        signals: List[Signal] = []

        if not self._api_key:
            return sha256, signals

        if sha256 in self._cache:
            malicious = self._cache[sha256]
        else:
            malicious = self._query_vt(sha256)
            self._cache[sha256] = malicious

        if malicious and malicious > 0:
            signals.append(make_signal(SignalKey.ATT_VT_MALICIOUS,
                                       f"SHA256 {sha256[:16]}… ({malicious} vendors)"))
        return sha256, signals

    def _query_vt(self, sha256: str) -> Optional[int]:
        try:
            resp = requests.get(
                _VT_FILE_URL.format(hash=sha256),
                headers={"x-apikey": self._api_key},
                timeout=self._timeout,
            )
            if resp.status_code == 200:
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                return stats.get("malicious", 0)
            if resp.status_code == 404:
                return 0  # unknown hash — not necessarily malicious
            if resp.status_code == 429:
                print("[HashChecker] VT rate limit hit")
        except requests.RequestException as e:
            print(f"[HashChecker] request error: {e}")
        return None
