"""
tests/test_content_analyzer.py — Unit tests for ContentAnalyzer

Tests the Gemini response parser directly (no API calls).
The actual Gemini API is mocked to avoid rate limits and API key requirements.
"""
import json
import pytest
from unittest.mock import patch, MagicMock

from analyzers.content_analyzer import ContentAnalyzer
from models.results import SignalKey


# ── _parse_response (static method — no mocking needed) ─────────────────────

class TestParseResponse:
    def test_high_score_phishing(self):
        raw = json.dumps({
            "score": 85,
            "reasons": [
                {"label": "Urgency", "detail": "Act now or lose access"},
                {"label": "Credential harvesting", "detail": "Asks for password"},
            ],
        })
        signals = ContentAnalyzer._parse_response(raw)
        assert len(signals) == 1
        assert signals[0].key == SignalKey.GEMINI_CONTENT
        assert signals[0].score == 85
        assert "Urgency" in signals[0].detail

    def test_zero_score_safe(self):
        raw = json.dumps({"score": 0, "reasons": []})
        signals = ContentAnalyzer._parse_response(raw)
        assert signals == []

    def test_low_score_safe(self):
        raw = json.dumps({"score": 5, "reasons": [{"label": "Minor", "detail": "Slightly odd"}]})
        signals = ContentAnalyzer._parse_response(raw)
        assert len(signals) == 1
        assert signals[0].score == 5

    def test_score_100(self):
        raw = json.dumps({"score": 100, "reasons": [{"label": "Obvious phishing", "detail": "All indicators"}]})
        signals = ContentAnalyzer._parse_response(raw)
        assert signals[0].score == 100

    def test_json_in_markdown_fences(self):
        raw = '```json\n{"score": 42, "reasons": []}\n```'
        signals = ContentAnalyzer._parse_response(raw)
        assert len(signals) == 1
        assert signals[0].score == 42

    def test_invalid_json(self):
        signals = ContentAnalyzer._parse_response("this is not json at all")
        assert signals == []

    def test_missing_score_field(self):
        raw = json.dumps({"reasons": [{"label": "Something", "detail": "bad"}]})
        signals = ContentAnalyzer._parse_response(raw)
        # score defaults to 0 → returns empty
        assert signals == []

    def test_reasons_truncated_to_five(self):
        reasons = [{"label": f"R{i}", "detail": f"detail {i}"} for i in range(10)]
        raw = json.dumps({"score": 50, "reasons": reasons})
        signals = ContentAnalyzer._parse_response(raw)
        # Detail string should only contain first 5 reasons
        assert signals[0].detail.count(";") <= 4  # at most 4 separators = 5 items

    def test_negative_score_treated_as_zero(self):
        raw = json.dumps({"score": -10, "reasons": []})
        signals = ContentAnalyzer._parse_response(raw)
        assert signals == []


# ── Full analyze() with mocked Gemini API ────────────────────────────────────

class TestContentAnalyzerWithMock:
    def test_analyze_returns_signal_on_phishing(self):
        mock_response = MagicMock()
        mock_response.text = json.dumps({
            "score": 72,
            "reasons": [{"label": "Fake urgency", "detail": "Account will be closed"}],
        })

        analyzer = ContentAnalyzer()
        analyzer._client = MagicMock()
        analyzer._client.models.generate_content.return_value = mock_response

        signals = analyzer.analyze(subject="Urgent: verify now", body="Click here immediately")
        assert len(signals) == 1
        assert signals[0].key == SignalKey.GEMINI_CONTENT
        assert signals[0].score == 72

    def test_analyze_no_client(self):
        """No API key → no signals, no crash."""
        analyzer = ContentAnalyzer()
        analyzer._client = None
        signals = analyzer.analyze(subject="Test", body="Hello")
        assert signals == []

    def test_analyze_api_error_returns_empty(self):
        analyzer = ContentAnalyzer()
        analyzer._client = MagicMock()
        analyzer._client.models.generate_content.side_effect = Exception("rate limit")

        signals = analyzer.analyze(subject="Test", body="Hello")
        assert signals == []
