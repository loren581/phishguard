"""OfficeAnalyzer — macro and external-relationship detection in Office docs."""
import io
import re
import zipfile
from typing import List

from models.results import Signal, SignalKey
from analyzers.attachment._common import OFFICE_EXTS, make_signal


class OfficeAnalyzer:
    """
    Inspects OOXML (.docx/.xlsx/.pptx family) and legacy Office files.

    Modern Office files are ZIP archives. We read the XML inside without
    executing anything.

    Checks:
      - VBA macro streams (vbaProject.bin present in ZIP)
      - External relationships (externalLinks/, oleObjects with external targets)
    """

    def check(self, data: bytes, filename: str) -> List[Signal]:
        signals = []
        ext = "." + filename.lower().rsplit(".", 1)[-1] if "." in filename else ""

        if ext in OFFICE_EXTS:
            signals.extend(self._check_ooxml(data, filename))

        return signals

    def _check_ooxml(self, data: bytes, filename: str) -> List[Signal]:
        signals = []
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()

                # VBA macros — the binary stream is always vbaProject.bin
                if any("vbaproject.bin" in n.lower() for n in names):
                    signals.append(make_signal(SignalKey.ATT_OFFICE_MACRO, filename))

                # External relationships
                for name in names:
                    if "_rels" in name and name.endswith(".rels"):
                        try:
                            rels_xml = zf.read(name).decode("utf-8", errors="replace")
                            if re.search(r'TargetMode\s*=\s*["\']External["\']', rels_xml, re.IGNORECASE):
                                if re.search(r'\.(exe|dll|bat|ps1|cmd)\b', rels_xml, re.IGNORECASE):
                                    signals.append(make_signal(SignalKey.ATT_OFFICE_EXT_REL, name))
                                    break
                        except Exception:
                            pass

        except zipfile.BadZipFile:
            pass
        except Exception as e:
            print(f"[OfficeAnalyzer] error reading {filename}: {e}")

        return signals
