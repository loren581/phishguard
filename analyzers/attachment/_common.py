"""
Shared constants and helpers for the attachment sub-analyzers.
"""
import re
from typing import Tuple

from models.results import Signal, SignalKey


# ── Weight table ──────────────────────────────────────────────────────────────

WEIGHTS: dict[SignalKey, Tuple[int, str]] = {
    SignalKey.DOUBLE_EXT:        (80, "🚨 Double-extension attachment (e.g. file.pdf.exe)"),
    SignalKey.DANGEROUS_EXT:     (50, "⚠️ Dangerous executable file type"),
    SignalKey.MACRO_DOC:         (30, "⚠️ Macro-enabled Office document"),
    SignalKey.ATT_VT_MALICIOUS:  (90, "🚨 File hash flagged malicious by VirusTotal"),
    SignalKey.ATT_MIME_MISMATCH: (25, "⚠️ MIME type does not match file extension"),
    SignalKey.ATT_PDF_JS:        (40, "🚨 PDF contains embedded JavaScript"),
    SignalKey.ATT_PDF_LAUNCH:    (50, "🚨 PDF contains /Launch action (can execute programs)"),
    SignalKey.ATT_PDF_ENCRYPT:   (15, "⚠️ PDF is encrypted / password-protected"),
    SignalKey.ATT_OFFICE_MACRO:  (60, "🚨 VBA macro code detected in Office document"),
    SignalKey.ATT_OFFICE_EXT_REL:(30, "⚠️ Office document contains external relationships"),
}

# ── File-type sets ────────────────────────────────────────────────────────────

DANGEROUS_EXTS = {".exe", ".bat", ".cmd", ".scr", ".pif", ".vbs", ".wsf", ".hta",
                  ".jar", ".ps1", ".msi", ".com", ".reg"}
MACRO_EXTS     = {".docm", ".xlsm", ".pptm", ".xltm", ".dotm"}
OFFICE_EXTS    = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
                  ".xltm", ".dotm", ".doc", ".xls", ".ppt"}
PDF_EXTS       = {".pdf"}


def make_signal(key: SignalKey, detail: str = "") -> Signal:
    """Create a Signal from the weight table."""
    score, label = WEIGHTS[key]
    return Signal(key=key, score=score, label=label, detail=detail)
