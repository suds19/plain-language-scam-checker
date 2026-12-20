
# Plain-Language Scam Checker

## Project
A plain-language scam checker for parents and elderly users in India.

Languages: English (en), Bengali (bn), Hindi (hi).

## Technology

Frontend:
- Python
- Streamlit
- gTTS
- requests

Backend:
- Python
- FastAPI
- SQLite
- Cloudflare Workers AI REST API
- requests

## API

Base URL: http://127.0.0.1:8000

### GET /health

Response:
{
  "status": "ok",
  "mock_mode": true
}

### POST /analyze

Content-Type: multipart/form-data

Fields:
- message: optional string
- language: optional en, bn or hi; default en
- file: optional JPEG, PNG or WEBP image

At least one of message or file is required.
Maximum image size: 5 MB.

Successful response:
{
  "verdict": "SCAM",
  "summary": "This message is pretending to be your bank.",
  "red_flags": [
    "It threatens to block your account.",
    "It asks you to click an unfamiliar link."
  ],
  "next_steps": [
    "Do not click the link or share any OTP.",
    "Contact your bank through its official app."
  ],
  "language": "en",
  "masked_preview": "Your bank account XXXXXX will be blocked...",
  "seen_count": 2,
  "source": "rules"
}

verdict: SAFE, SKETCHY or SCAM.
next_steps: exactly two actionable instructions.
source: ai, rules or mock.
seen_count: previous matching submissions, excluding current.

### GET /recent

Query parameter:
limit (default 10, minimum 1, maximum 50)

Response:
{
  "items": [
    {
      "masked_preview": "Your electricity connection...",
      "verdict": "SCAM",
      "language": "en",
      "seen_count": 1,
      "created_at": "2026-12-20T10:30:00"
    }
  ],
  "count": 1
}

Never return original unmasked messages.

## Database

Location: backend/scams.db

Store:
- ID
- Template hash
- Masked preview
- Verdict
- Language
- Previous matching submission count
- Timestamp

Never store original unmasked messages.

Mask all standalone sequences of 4+ digits as XXXXXX.
Also mask phone numbers and email addresses.

Generate SHA-256 hashes from normalized, PII-masked templates.

## Cloudflare AI

Environment variables:

MOCK_MODE=true
CLOUDFLARE_ACCOUNT_ID=
CLOUDFLARE_API_TOKEN=
TEXT_MODEL_ID=
VISION_MODEL_ID=

MOCK_MODE=true:
- No Cloudflare API calls.
- Deterministic Python detection rules.
- Return source=mock.

MOCK_MODE=false:
- TEXT_MODEL_ID handles text analysis.
- VISION_MODEL_ID extracts screenshot text.
- Validate AI JSON responses.
- On timeout, failure or invalid JSON, fall back to
  deterministic rules and return source=rules.

In MOCK_MODE, image-only requests return a clear
recoverable error explaining that screenshot reading
requires live AI mode or pasted text.

## Error handling

400: Missing message and file.
413: Image exceeds 5 MB.
415: Unsupported image type.
422: Image unreadable and no usable message exists.

Recoverable AI failures must not cause HTTP 500.

## Frontend

The Streamlit frontend must provide:
- English, Bengali and Hindi selector.
- Text input and screenshot upload.
- Giant SAFE / SKETCHY / SCAM verdict.
- Plain-language red flags.
- Exactly two next steps.
- gTTS audio readout.
- Repeat-scam counter.
- WhatsApp sharing link.

Use Python requests to communicate with FastAPI.

Never share unmasked original messages through WhatsApp.

## Constraints

- 100% Python.
- No JavaScript, React or Node.js.
- No custom HTML.
- No CORS setup.

Backend: 127.0.0.1:8000
Frontend: port 8501

Cloudflare Tunnel exposes only the frontend.

## File ownership

Codex:
- backend/main.py
- backend/rules.py
- backend/cf_client.py
- backend/db.py

Antigravity:
- frontend/app.py

Neither agent may modify files outside its assigned folder.

SPEC.md is the shared API contract.
