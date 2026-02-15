"""PdfAnalyzer — static inspection of raw PDF bytes for high-risk features."""
import re
from typing import List

from models.results import Signal, SignalKey
from analyzers.attachment._common import make_signal


class PdfAnalyzer:
    """
    Parses raw PDF bytes for high-risk features WITHOUT executing anything.

    Checks:
      /JS or /JavaScript — embedded JavaScript
      /Launch            — can execute external programs
      /Encrypt           — password-protected (obfuscated content)
    """

    def check(self, data: bytes) -> List[Signal]:
        signals = []

        # PDFs are binary but action keywords appear as plain ASCII tokens
        text = data.decode("latin-1", errors="replace")  # latin-1 preserves all bytes 1:1

        if re.search(r"/JS\b|/JavaScript\b", text):
            signals.append(make_signal(SignalKey.ATT_PDF_JS))

        if re.search(r"/Launch\b", text):
            signals.append(make_signal(SignalKey.ATT_PDF_LAUNCH))

        if re.search(r"/Encrypt\b", text):
            signals.append(make_signal(SignalKey.ATT_PDF_ENCRYPT))

        return signals
