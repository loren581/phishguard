"""
ContentAnalyzer — uses Gemini 2.5 Flash to score email content for phishing.

Instead of hard-coded regexes, the full subject + body are sent to
Google's Gemini 2.5 Flash model with a structured prompt that asks
for a phishing-content score (0-100) and a list of reasons.

The model returns JSON which is parsed into Signal objects.

Requires env var  GEMINI_API_KEY.
"""
import json
import os
import re
from typing import List

from dotenv import load_dotenv
from google import genai

from analyzers.base import BaseAnalyzer
from models.results import Signal, SignalKey

# ── Load .env so GEMINI_API_KEY is available ──────────────────────────────────
load_dotenv()

_GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

_SYSTEM_PROMPT = """\
You are PhishGuard, an expert email-phishing analyst.

You will be given the SUBJECT and BODY of an email.
Analyse the content for phishing indicators such as:
  • Credential-harvesting language (verify account, confirm password, etc.)
  • Urgency / pressure tactics (act now, account suspended, final notice)
  • Suspicious URLs (bare IPs, URL shorteners, plain HTTP, look-alike domains)
  • Excessive capitalisation or punctuation in the subject
  • Impersonation of well-known brands
  • Requests for sensitive information (SSN, credit card, etc.)
  • Emotional manipulation (fear, greed, curiosity)

Return ONLY a JSON object (no markdown, no explanation) with exactly this schema:
{
  "score": <int 0-100>,
  "reasons": [
    {"label": "<short human-readable label>", "detail": "<one-sentence evidence>"},
    ...
  ]
}

Scoring guidelines:
  0-10   = clearly legitimate / benign content
  11-30  = minor suspicious traits but likely safe
  31-60  = moderately suspicious, several phishing markers
  61-85  = highly suspicious, strong phishing language
  86-100 = almost certainly phishing, many clear indicators

Be strict: legitimate password-reset emails from real companies (Apple, Google, etc.)
should score 0-10.  Obvious phishing with fake urgency + suspicious URLs should
score 70+.

Return between 0 and 5 reasons. If score is 0, reasons can be an empty list.
"""

_JSON_RE = re.compile(r"\{[\s\S]*\}")  # extract first JSON object from response


class ContentAnalyzer(BaseAnalyzer):
    """
    Sends the email subject + body to Gemini 1.5 Flash and converts
    the model's structured response into a list of Signal objects.
    """

    def __init__(self):
        if _GEMINI_API_KEY:
            self._client = genai.Client(api_key=_GEMINI_API_KEY)
        else:
            self._client = None

    # ── public API (matches BaseAnalyzer contract) ────────────────────────────

    def analyze(self, subject: str = "", body: str = "", sender_email: str = "", **_) -> List[Signal]:
        return self._safe_run(self._run, subject, body)

    # ── internals ─────────────────────────────────────────────────────────────

    def _run(self, subject: str, body: str) -> List[Signal]:
        if not self._client:
            print("[ContentAnalyzer] GEMINI_API_KEY not set — skipping LLM analysis")
            return []

        user_msg = f"SUBJECT: {subject}\n\nBODY:\n{body}"

        try:
            response = self._client.models.generate_content(
                model="gemini-2.5-flash",
                contents=user_msg,
                config={
                    "system_instruction": _SYSTEM_PROMPT,
                    "temperature": 0.0,
                    "response_mime_type": "application/json",
                },
            )
            raw_text = response.text.strip()
        except Exception as e:
            print(f"[ContentAnalyzer] Gemini API error: {e}")
            return []

        return self._parse_response(raw_text)

    @staticmethod
    def _parse_response(raw_text: str) -> List[Signal]:
        """Parse Gemini's JSON response into Signal objects."""
        # Extract JSON object from potential markdown fences
        m = _JSON_RE.search(raw_text)
        if not m:
            print(f"[ContentAnalyzer] Could not find JSON in response: {raw_text[:200]}")
            return []

        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError as e:
            print(f"[ContentAnalyzer] JSON parse error: {e} — raw: {raw_text[:200]}")
            return []

        score = int(data.get("score", 0))
        reasons = data.get("reasons", [])

        if score <= 0:
            return []

        # Pass the raw Gemini score straight through (0-100).
        # The orchestrator already caps the total at 100.
        capped_score = min(max(score, 0), 100)

        # Build a single GEMINI_CONTENT signal with the LLM's score
        # and pack the reasons into the detail string.
        reason_lines = "; ".join(
            f"{r.get('label', '?')}: {r.get('detail', '')}"
            for r in reasons[:5]
        )

        return [Signal(
            key=SignalKey.GEMINI_CONTENT,
            score=capped_score,
            label=f"content analysis (score {score}/100)",
            detail=reason_lines[:300] if reason_lines else "Phishing indicators detected",
        )]

