"""ExtensionChecker — dangerous / double-extension detection."""
import re
from typing import List

from models.results import Signal, SignalKey
from analyzers.attachment._common import DANGEROUS_EXTS, MACRO_EXTS, make_signal


class ExtensionChecker:
    """Checks filename for dangerous or double extensions."""

    def check(self, filename: str) -> List[Signal]:
        signals = []
        name = filename.lower()

        # Double extension: something.pdf.exe
        if re.search(r"\.[a-z]{2,4}\.(exe|bat|cmd|scr|pif|vbs|ps1)$", name):
            signals.append(make_signal(SignalKey.DOUBLE_EXT, filename))
        else:
            ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
            if ext in DANGEROUS_EXTS:
                signals.append(make_signal(SignalKey.DANGEROUS_EXT, filename))
            elif ext in MACRO_EXTS:
                signals.append(make_signal(SignalKey.MACRO_DOC, filename))

        return signals
