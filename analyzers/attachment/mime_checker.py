"""MimeChecker — MIME type vs declared extension mismatch."""
from typing import List

from models.results import Signal, SignalKey
from analyzers.attachment._common import make_signal


class MimeChecker:
    """
    Detects MIME type vs extension mismatches.
    A PDF claiming to be an image, or an EXE with a .txt extension, are red flags.
    """

    _EXT_TO_MIME: dict[str, str] = {
        ".pdf":  "application/pdf",
        ".exe":  "application/x-msdownload",
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ".zip":  "application/zip",
        ".jpg":  "image/jpeg",
        ".png":  "image/png",
    }

    def check(self, filename: str, declared_mime: str) -> List[Signal]:
        ext = "." + filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
        expected = self._EXT_TO_MIME.get(ext)
        if not expected:
            return []
        declared = (declared_mime or "").split(";")[0].strip().lower()
        if declared and declared != expected:
            return [make_signal(SignalKey.ATT_MIME_MISMATCH,
                                f"extension '{ext}' but MIME is '{declared}'")]
        return []
