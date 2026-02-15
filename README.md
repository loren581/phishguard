# 🛡️ PhishGuard

**AI-powered phishing detection as a Gmail Add-on.** Opens alongside any email and delivers an instant maliciousness score with a full explanation — no switching tabs, no copy-pasting.

---

## How It Works

```
Gmail (GAS Add-on)  ──HTTPS──▶  FastAPI Backend (:8000)
  • Extracts headers,              • HeaderAnalyzer  → SPF/DKIM/DMARC
    body & attachments             • ContentAnalyzer → Gemini 2.5 Flash
  • Renders verdict card           • DomainAnalyzer  → VirusTotal + RDAP
  • Block / Trust actions          • AttachAnalyzer  → VT hash + static scan
                                   • SQLite          → history, lists
```

1. You open an email → the add-on fires automatically.
2. Headers, body, and attachments are POSTed to `/analyze`.
3. Four analyzers run, each emitting weighted **Signals**.
4. Scores sum (capped at 100) and map to a verdict:

| Score | Verdict |
|---|---|
| 0 – 24 | ✅ SAFE |
| 25 – 69 | ⚠️ SUSPICIOUS |
| 70 – 100 | 🚨 MALICIOUS |

---

## Key Features

- **LLM content analysis** — Gemini 2.5 Flash replaces brittle regex; generalises to novel phishing patterns and returns a plain-English explanation.
- **Attachment deep-scan** — double extensions, dangerous file types, MIME mismatches, PDF embedded JS/Launch actions, Office VBA macros, SHA-256 VirusTotal lookup.
- **Domain intelligence** — VirusTotal reputation + RDAP newborn-domain detection (< 30 days).
- **Full explainability** — every signal shows its key, point value, and a human-readable detail string in the Gmail card.
- **Block / Trust lists** — one-click actions from the verdict card; persisted server-side for cross-device consistency.
- **Scan history** — every result stored in SQLite; browsable with per-sender filtering from inside Gmail.

---

## External APIs

| API | Purpose |
|---|---|
| **VirusTotal v3** | Domain reputation & file hash lookup |
| **Gemini 2.5 Flash** | LLM phishing analysis of subject + body |
| **RDAP** (rdap.org) | Domain registration date (newborn detection) |
| **Gmail API** via GAS | Read headers, body, attachments |

---

## Quickstart

### 1 — Backend

```bash
# Clone and configure
cd phishguard
cat > .env << 'EOF'
VT_API_KEY=<your_key>
GEMINI_API_KEY=<your_key>
PHISHGUARD_SECRET=<your_secret>
DATABASE_URL=sqlite:///phishguard.db
EOF

pip install -r requirements.txt
uvicorn api.server:app --reload --port 8000

# Expose publicly (required by Gmail)
ngrok http 8000
```

### 2 — Gmail Add-on

1. Open [script.google.com](https://script.google.com) → new project.
2. Paste the add-on source code.
3. Set the `appsscript.json` manifest (see `/docs`).
4. **Deploy → Test Deployments → Install for your account.**
5. Open the add-on's **Settings** card inside Gmail and enter your ngrok URL + secret.

---

## API Reference

All endpoints require `X-PhishGuard-Secret`.

| Method | Path | Description |
|---|---|---|
| `POST` | `/analyze` | Full email analysis |
| `GET` | `/health` | Liveness + scan stats |
| `GET` | `/history` | Recent scan history |
| `GET` | `/history/sender/{email}` | Per-sender history |
| `GET/POST/DELETE` | `/blocked` | Blocklist CRUD |
| `GET/POST/DELETE` | `/trusted` | Trusted-sender CRUD |

---

## Project Layout

```
phishguard/
├── api/server.py              # FastAPI endpoints & auth
├── orchestrator.py            # Aggregates signals → verdict
├── analyzers/
│   ├── header_analyzer.py     # SPF / DKIM / DMARC / spoofing
│   ├── content_analyzer.py    # Gemini LLM integration
│   ├── domain/                # VirusTotal + RDAP
│   └── attachment/            # Extension, MIME, hash, PDF, Office
├── db/                        # SQLAlchemy models & repositories
├── models/results.py          # Signal / AnalysisResult DTOs
└── tests/                     # pytest suite — 148 tests
    ├── test_models.py          # DTOs
    ├── test_utils.py           # domain helpers
    ├── test_header_analyzer.py # SPF / DKIM / DMARC / spoofing
    ├── test_content_analyzer.py# Gemini parse + mocked analyze
    ├── test_domain.py          # TTLCache, age checker, VT
    ├── test_attachment.py      # extension, MIME, PDF, Office, hash
    ├── test_orchestrator.py    # verdict logic, full pipeline
    └── test_api.py             # all endpoints (in-memory SQLite)
```

---

## Tests

148 tests cover every layer — models, utilities, all four analyzers, the orchestrator, and every API endpoint.

```bash
python -m pytest tests/ -v
```
