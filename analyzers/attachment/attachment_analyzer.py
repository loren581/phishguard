"""
AttachmentAnalyzer — orchestrates all attachment sub-checkers.

Sub-checkers (each in its own file):
  • ExtensionChecker  — dangerous / double-extension detection
  • MimeChecker       — MIME type vs declared extension mismatch
  • HashChecker       — SHA-256 → VirusTotal file lookup
  • PdfAnalyzer       — JavaScript, /Launch actions, encryption in PDFs
  • OfficeAnalyzer    — macro code and external relationships in Office docs
"""
import base64
import os
from typing import List, Optional

from analyzers.base import BaseAnalyzer
from analyzers.attachment._common import PDF_EXTS, OFFICE_EXTS
from analyzers.attachment.extension_checker import ExtensionChecker
from analyzers.attachment.mime_checker import MimeChecker
from analyzers.attachment.hash_checker import HashChecker
from analyzers.attachment.pdf_analyzer import PdfAnalyzer
from analyzers.attachment.office_analyzer import OfficeAnalyzer
from models.results import AttachmentResult, Signal


class AttachmentAnalyzer(BaseAnalyzer):
    """
    Orchestrates all attachment sub-analysers.

    Input per attachment:
        filename     – original filename
        content_b64  – base64-encoded file bytes (as sent by Gmail Add-on)
        mime_type    – declared MIME type

    Returns a list of AttachmentResult (one per attachment).
    """

    def __init__(self, api_key: Optional[str] = None):
        key = api_key or os.getenv("VT_API_KEY", "")
        self._ext_checker     = ExtensionChecker()
        self._mime_checker    = MimeChecker()
        self._hash_checker    = HashChecker(api_key=key)
        self._pdf_analyzer    = PdfAnalyzer()
        self._office_analyzer = OfficeAnalyzer()

    def analyze(self, attachments: Optional[List[dict]] = None, **_) -> List[Signal]:
        """
        Returns a flat list of signals aggregated across all attachments.
        Call analyze_attachments() for per-file detail.
        """
        results = self.analyze_attachments(attachments or [])
        return [sig for r in results for sig in r.signals]

    def analyze_attachments(self, attachments: List[dict]) -> List[AttachmentResult]:
        results = []
        for att in attachments:
            try:
                results.append(self._process_one(att))
            except Exception as e:
                print(f"[AttachmentAnalyzer] skipping attachment due to error: {e}")
        return results

    def _process_one(self, att: dict) -> AttachmentResult:
        filename  = att.get("filename", "unknown")
        mime_type = att.get("mime_type", "")
        raw_b64   = att.get("content_b64", "")

        data = base64.b64decode(raw_b64) if raw_b64 else b""

        signals: List[Signal] = []

        # 1. Extension check
        signals.extend(self._ext_checker.check(filename))

        # 2. MIME mismatch
        signals.extend(self._mime_checker.check(filename, mime_type))

        # Content-level checks need the actual bytes
        sha256 = ""
        if data:
            # 3. Hash → VirusTotal
            sha256, hash_signals = self._hash_checker.check(data)
            signals.extend(hash_signals)

            ext = "." + filename.lower().rsplit(".", 1)[-1] if "." in filename else ""

            # 4. PDF deep-scan
            if ext in PDF_EXTS:
                signals.extend(self._pdf_analyzer.check(data))

            # 5. Office deep-scan
            if ext in OFFICE_EXTS:
                signals.extend(self._office_analyzer.check(data, filename))

        return AttachmentResult(
            filename  = filename,
            size      = len(data),
            mime_type = mime_type,
            sha256    = sha256,
            signals   = signals,
        )
