"""
Shared data-transfer objects used across all analysers and the API layer.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class Verdict(str, Enum):
    SAFE       = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS  = "MALICIOUS"


class SignalKey(str, Enum):
    # Auth
    SPF_FAIL           = "SPF_FAIL"
    DKIM_FAIL          = "DKIM_FAIL"
    DMARC_FAIL         = "DMARC_FAIL"
    # Sender
    DISPLAY_NAME_SPOOF = "DISPLAY_NAME_SPOOF"
    REPLY_TO_MISMATCH  = "REPLY_TO_MISMATCH"
    FREE_MAILER_SPOOF  = "FREE_MAILER_SPOOF"
    # Domain reputation
    VT_MALICIOUS       = "VT_MALICIOUS"
    VT_SUSPICIOUS      = "VT_SUSPICIOUS"
    NEWBORN_DOMAIN     = "NEWBORN_DOMAIN"
    # Attachment — extension
    DOUBLE_EXT         = "DOUBLE_EXT"
    DANGEROUS_EXT      = "DANGEROUS_EXT"
    MACRO_DOC          = "MACRO_DOC"
    # Attachment — content
    ATT_VT_MALICIOUS   = "ATT_VT_MALICIOUS"
    ATT_MIME_MISMATCH  = "ATT_MIME_MISMATCH"
    ATT_PDF_JS         = "ATT_PDF_JS"
    ATT_PDF_LAUNCH     = "ATT_PDF_LAUNCH"
    ATT_PDF_ENCRYPT    = "ATT_PDF_ENCRYPT"
    ATT_OFFICE_MACRO   = "ATT_OFFICE_MACRO"
    ATT_OFFICE_EXT_REL = "ATT_OFFICE_EXT_REL"
    # Content
    CREDENTIAL_PHISH   = "CREDENTIAL_PHISH"
    URGENT_KEYWORDS    = "URGENT_KEYWORDS"
    SUSPICIOUS_LINK    = "SUSPICIOUS_LINK"
    EXCESSIVE_URGENCY  = "EXCESSIVE_URGENCY"
    # Content — LLM-based
    GEMINI_CONTENT     = "GEMINI_CONTENT"


@dataclass
class Signal:
    key:    SignalKey
    score:  int
    label:  str
    detail: str = ""


@dataclass
class AttachmentResult:
    filename:  str
    size:      int
    mime_type: str
    sha256:    str
    signals:   List[Signal] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(sum(s.score for s in self.signals), 100)


@dataclass
class AnalysisResult:
    score:       int
    verdict:     Verdict
    signals:     List[Signal]
    attachments: List[AttachmentResult] = field(default_factory=list)
    domain:      str = ""
    summary:     str = ""

    def to_dict(self) -> dict:
        return {
            "domain":     self.domain,
            "score":   self.score,
            "verdict": self.verdict.value,
            "summary": self.summary,
            "signals": [
                {"key": s.key.value, "score": s.score, "label": s.label, "detail": s.detail}
                for s in self.signals
            ],
            "attachments": [
                {
                    "filename":  a.filename,
                    "size":      a.size,
                    "mime_type": a.mime_type,
                    "sha256":    a.sha256,
                    "score":     a.score,
                    "signals": [
                        {"key": s.key.value, "score": s.score, "label": s.label, "detail": s.detail}
                        for s in a.signals
                    ],
                }
                for a in self.attachments
            ],
        }
