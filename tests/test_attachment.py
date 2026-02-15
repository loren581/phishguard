"""
tests/test_attachment.py — Unit tests for analyzers/attachment/

Covers: ExtensionChecker, MimeChecker, PdfAnalyzer, OfficeAnalyzer,
        HashChecker (mocked VT), AttachmentAnalyzer integration.
"""
import base64
import io
import zipfile
import pytest
from unittest.mock import patch, MagicMock

from analyzers.attachment.extension_checker import ExtensionChecker
from analyzers.attachment.mime_checker import MimeChecker
from analyzers.attachment.pdf_analyzer import PdfAnalyzer
from analyzers.attachment.office_analyzer import OfficeAnalyzer
from analyzers.attachment.hash_checker import HashChecker
from analyzers.attachment import AttachmentAnalyzer
from models.results import SignalKey


# ── ExtensionChecker ─────────────────────────────────────────────────────────

class TestExtensionChecker:
    def setup_method(self):
        self.checker = ExtensionChecker()

    def test_double_extension(self):
        signals = self.checker.check("invoice.pdf.exe")
        assert len(signals) == 1
        assert signals[0].key == SignalKey.DOUBLE_EXT
        assert signals[0].score == 80

    def test_dangerous_exe(self):
        signals = self.checker.check("setup.exe")
        assert signals[0].key == SignalKey.DANGEROUS_EXT
        assert signals[0].score == 50

    def test_dangerous_bat(self):
        signals = self.checker.check("script.bat")
        assert signals[0].key == SignalKey.DANGEROUS_EXT

    def test_dangerous_ps1(self):
        signals = self.checker.check("payload.ps1")
        assert signals[0].key == SignalKey.DANGEROUS_EXT

    def test_macro_docm(self):
        signals = self.checker.check("report.docm")
        assert signals[0].key == SignalKey.MACRO_DOC
        assert signals[0].score == 30

    def test_macro_xlsm(self):
        signals = self.checker.check("data.xlsm")
        assert signals[0].key == SignalKey.MACRO_DOC

    def test_safe_pdf(self):
        signals = self.checker.check("document.pdf")
        assert signals == []

    def test_safe_docx(self):
        signals = self.checker.check("letter.docx")
        assert signals == []

    def test_safe_jpg(self):
        signals = self.checker.check("photo.jpg")
        assert signals == []

    def test_no_extension(self):
        signals = self.checker.check("README")
        assert signals == []

    def test_case_insensitive(self):
        signals = self.checker.check("PAYLOAD.EXE")
        assert signals[0].key == SignalKey.DANGEROUS_EXT


# ── MimeChecker ──────────────────────────────────────────────────────────────

class TestMimeChecker:
    def setup_method(self):
        self.checker = MimeChecker()

    def test_pdf_correct_mime(self):
        signals = self.checker.check("doc.pdf", "application/pdf")
        assert signals == []

    def test_pdf_wrong_mime(self):
        signals = self.checker.check("doc.pdf", "image/jpeg")
        assert len(signals) == 1
        assert signals[0].key == SignalKey.ATT_MIME_MISMATCH

    def test_exe_wrong_mime(self):
        signals = self.checker.check("app.exe", "text/plain")
        assert signals[0].key == SignalKey.ATT_MIME_MISMATCH

    def test_unknown_extension(self):
        signals = self.checker.check("data.xyz", "application/octet-stream")
        assert signals == []

    def test_empty_mime(self):
        signals = self.checker.check("doc.pdf", "")
        assert signals == []

    def test_mime_with_charset(self):
        signals = self.checker.check("doc.pdf", "image/jpeg; charset=utf-8")
        assert signals[0].key == SignalKey.ATT_MIME_MISMATCH


# ── PdfAnalyzer ──────────────────────────────────────────────────────────────

class TestPdfAnalyzer:
    def setup_method(self):
        self.analyzer = PdfAnalyzer()

    def test_pdf_with_javascript(self):
        pdf_bytes = b"%PDF-1.4 /JS (alert('xss')) endobj"
        signals = self.analyzer.check(pdf_bytes)
        keys = {s.key for s in signals}
        assert SignalKey.ATT_PDF_JS in keys

    def test_pdf_with_javascript_keyword(self):
        pdf_bytes = b"%PDF-1.4 /JavaScript endobj"
        signals = self.analyzer.check(pdf_bytes)
        keys = {s.key for s in signals}
        assert SignalKey.ATT_PDF_JS in keys

    def test_pdf_with_launch(self):
        pdf_bytes = b"%PDF-1.4 /Launch /Action endobj"
        signals = self.analyzer.check(pdf_bytes)
        keys = {s.key for s in signals}
        assert SignalKey.ATT_PDF_LAUNCH in keys

    def test_pdf_with_encrypt(self):
        pdf_bytes = b"%PDF-1.4 /Encrypt /Standard endobj"
        signals = self.analyzer.check(pdf_bytes)
        keys = {s.key for s in signals}
        assert SignalKey.ATT_PDF_ENCRYPT in keys

    def test_clean_pdf(self):
        pdf_bytes = b"%PDF-1.4 /Page /Contents stream Hello endstream endobj"
        signals = self.analyzer.check(pdf_bytes)
        assert signals == []

    def test_all_red_flags(self):
        pdf_bytes = b"%PDF-1.4 /JS /Launch /Encrypt endobj"
        signals = self.analyzer.check(pdf_bytes)
        assert len(signals) == 3


# ── OfficeAnalyzer ───────────────────────────────────────────────────────────

class TestOfficeAnalyzer:
    def setup_method(self):
        self.analyzer = OfficeAnalyzer()

    def _make_docx(self, entries: dict[str, bytes]) -> bytes:
        """Create a minimal OOXML ZIP in memory."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, content in entries.items():
                zf.writestr(name, content)
        return buf.getvalue()

    def test_macro_detected(self):
        data = self._make_docx({"word/vbaProject.bin": b"\x00" * 100})
        signals = self.analyzer.check(data, "report.docm")
        keys = {s.key for s in signals}
        assert SignalKey.ATT_OFFICE_MACRO in keys

    def test_external_rel_detected(self):
        rels_xml = '''<?xml version="1.0" encoding="UTF-8"?>
        <Relationships>
            <Relationship TargetMode="External" Target="http://evil.com/payload.exe"/>
        </Relationships>'''
        data = self._make_docx({"word/_rels/document.xml.rels": rels_xml.encode()})
        signals = self.analyzer.check(data, "report.docx")
        keys = {s.key for s in signals}
        assert SignalKey.ATT_OFFICE_EXT_REL in keys

    def test_clean_docx(self):
        data = self._make_docx({
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<document>Hello</document>",
        })
        signals = self.analyzer.check(data, "letter.docx")
        assert signals == []

    def test_non_office_extension_skipped(self):
        data = self._make_docx({"word/vbaProject.bin": b"\x00" * 100})
        signals = self.analyzer.check(data, "photo.jpg")
        assert signals == []

    def test_bad_zip_no_crash(self):
        signals = self.analyzer.check(b"not a zip file", "report.docx")
        assert signals == []


# ── HashChecker ──────────────────────────────────────────────────────────────

class TestHashChecker:
    def test_sha256_computation(self):
        checker = HashChecker(api_key="")
        sha = checker.compute_sha256(b"hello world")
        assert sha == "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"

    def test_no_api_key_returns_hash_only(self):
        checker = HashChecker(api_key="")
        sha, signals = checker.check(b"test data")
        assert len(sha) == 64
        assert signals == []

    @patch("analyzers.attachment.hash_checker.requests.get")
    def test_vt_malicious_hit(self, mock_get):
        mock_get.return_value = MagicMock(
            status_code=200,
            json=lambda: {"data": {"attributes": {"last_analysis_stats": {"malicious": 5}}}},
        )
        checker = HashChecker(api_key="fake-key")
        sha, signals = checker.check(b"malware bytes")
        assert len(signals) == 1
        assert signals[0].key == SignalKey.ATT_VT_MALICIOUS

    @patch("analyzers.attachment.hash_checker.requests.get")
    def test_vt_clean_file(self, mock_get):
        mock_get.return_value = MagicMock(
            status_code=200,
            json=lambda: {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}},
        )
        checker = HashChecker(api_key="fake-key")
        sha, signals = checker.check(b"clean bytes")
        assert signals == []

    @patch("analyzers.attachment.hash_checker.requests.get")
    def test_vt_404_no_signal(self, mock_get):
        mock_get.return_value = MagicMock(status_code=404)
        checker = HashChecker(api_key="fake-key")
        sha, signals = checker.check(b"unknown bytes")
        assert signals == []


# ── AttachmentAnalyzer (integration) ─────────────────────────────────────────

class TestAttachmentAnalyzerIntegration:
    def test_dangerous_extension_detected(self):
        analyzer = AttachmentAnalyzer(api_key="")
        results = analyzer.analyze_attachments([
            {"filename": "virus.exe", "mime_type": "application/x-msdownload", "content_b64": ""},
        ])
        assert len(results) == 1
        keys = {s.key for s in results[0].signals}
        assert SignalKey.DANGEROUS_EXT in keys

    def test_pdf_with_js_detected(self):
        pdf_data = b"%PDF-1.4 /JS (evil) endobj"
        b64 = base64.b64encode(pdf_data).decode()
        analyzer = AttachmentAnalyzer(api_key="")
        results = analyzer.analyze_attachments([
            {"filename": "invoice.pdf", "mime_type": "application/pdf", "content_b64": b64},
        ])
        keys = {s.key for s in results[0].signals}
        assert SignalKey.ATT_PDF_JS in keys

    def test_clean_attachment(self):
        data = b"Just some text content"
        b64 = base64.b64encode(data).decode()
        analyzer = AttachmentAnalyzer(api_key="")
        results = analyzer.analyze_attachments([
            {"filename": "readme.txt", "mime_type": "text/plain", "content_b64": b64},
        ])
        assert results[0].signals == []

    def test_empty_attachments(self):
        analyzer = AttachmentAnalyzer(api_key="")
        results = analyzer.analyze_attachments([])
        assert results == []

    def test_analyze_returns_flat_signals(self):
        analyzer = AttachmentAnalyzer(api_key="")
        signals = analyzer.analyze(attachments=[
            {"filename": "danger.bat", "mime_type": "", "content_b64": ""},
        ])
        assert len(signals) >= 1
        assert signals[0].key == SignalKey.DANGEROUS_EXT
