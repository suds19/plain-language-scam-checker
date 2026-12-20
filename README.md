# 🛡️ Plain-Language Scam Checker

A simple, multilingual safety checker that helps parents and older adults in India understand suspicious SMS messages, WhatsApp messages, and emails before they reply, click a link, share a code, or send money.

The project turns common warning signs into a clear verdict, a plain-language explanation, and two practical next steps.

> **Current implementation:** The demo uses deterministic Python rules and runs without an AI API key. It is a prototype and cannot guarantee that a message is safe or identify every scam.

## Features

- **Three verdicts:** `SAFE`, `SKETCHY`, and `SCAM`.
- **Three languages:** English, Bengali, and Hindi.
- **Plain-language results:** A short summary, detected warning signs, and exactly two suggested next steps.
- **Privacy-conscious history:** Email addresses, phone-like strings, and standalone digit sequences of four or more digits are masked before previews are saved.
- **Repeat-message indicator:** A SHA-256 hash of a normalized, masked message template is used to count earlier matching submissions.
- **Audio readout:** Generate a spoken version of the result with gTTS.
- **Safer WhatsApp sharing:** The share link includes the verdict, summary, next steps, and masked preview—not the original pasted message.
- **Recent checks:** Review recent results from the local SQLite database.

## How it works

1. Paste the text of a suspicious message into the Streamlit interface.
2. Choose English, Bengali, or Hindi.
3. The Streamlit frontend sends the message to the local FastAPI backend.
4. In the default demo configuration, Python rules inspect links and suspicious terms and produce a `SAFE`, `SKETCHY`, or `SCAM` result.
5. The backend masks selected personal details and saves a masked preview and normalized template hash in SQLite.
6. The frontend displays the result, warning signs, two next steps, repeat count, audio option, WhatsApp share link, and recent history.

### Important detection note

The current demo is **rule-based, not a trained machine-learning model or a live LLM-based detector**. It uses keyword and URL heuristics. A message classified as `SAFE` may still be fraudulent, and a suspicious-looking message may be legitimate. Always verify requests through an official app, website, or phone number that you find independently.

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | Python, Streamlit |
| Backend | Python, FastAPI, Uvicorn |
| Communication | HTTP requests, multipart form data |
| Database | SQLite |
| Audio | gTTS |
| Privacy utilities | Python regular expressions, SHA-256 hashing |

The application is built with Python and native Streamlit components. The frontend does not require React, Node.js, or custom JavaScript.

## Project structure

```text
plain-language-scam-checker/
├── backend/
│   ├── main.py          # FastAPI application and API endpoints
│   ├── rules.py         # Rule-based checks, masking, and template hashing
│   ├── db.py            # SQLite persistence and recent-history queries
│   ├── cf_client.py     # Optional AI-provider client (unused in default demo)
│   └── scams.db         # Created locally at runtime; not committed
├── frontend/
│   └── app.py           # Streamlit user interface
├── .env                 # Local environment configuration; do not commit
├── .gitignore
├── SPEC.md              # API and project specification
└── README.md
```

## Run locally

### 1. Requirements

- Python 3.10 or later
- `pip`
- Two terminal windows

### 2. Clone the repository

```bash
git clone https://github.com/suds19/plain-language-scam-checker.git
cd plain-language-scam-checker
```

### 3. Create and activate a virtual environment

**Linux / WSL / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows PowerShell:**

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

Run from the project root:

```bash
python -m pip install --upgrade pip
pip install fastapi "uvicorn[standard]" requests python-dotenv python-multipart pillow streamlit gTTS
```

### 5. Configure demo mode

Create a `.env` file in the project root containing:

```env
MOCK_MODE=true
```

This is the recommended demo setting. It uses the built-in Python rules and does not make live AI API calls. Keep `.env` and any credentials out of Git.

### 6. Start the FastAPI backend

In **Terminal 1**, from the project root with the virtual environment activated:

```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

The API will be available at `http://127.0.0.1:8000`.

### 7. Start the Streamlit frontend

Open **Terminal 2**, activate the same virtual environment, go to the project root, and run:

```bash
streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8501
```

Open `http://127.0.0.1:8501` in your browser.

Both terminals must remain running while you use the local application. The frontend currently accepts **pasted message text**; screenshot upload is not part of the current UI.

## API endpoints

The FastAPI backend exposes the following endpoints at `http://127.0.0.1:8000`.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Check backend health and demo-mode status. |
| `POST` | `/analyze` | Analyze message text. Accepts `message` and `language` (`en`, `bn`, or `hi`) as multipart form fields. |
| `GET` | `/recent` | Retrieve recent masked checks. Supports `limit` from 1 to 50. |

### Example request

```bash
curl -X POST "http://127.0.0.1:8000/analyze" \
  -F "message=Your bank account 123456 will be blocked. Share your OTP immediately." \
  -F "language=en"
```

### Example health check

```bash
curl http://127.0.0.1:8000/health
```

### Example recent history

```bash
curl "http://127.0.0.1:8000/recent?limit=10"
```

## Privacy and data handling

- The original, unmasked message is processed for analysis but is not stored as a database field.
- Before saving a preview, the backend masks email addresses, phone-like strings, and standalone digit sequences containing four or more digits.
- A normalized, masked template is hashed with SHA-256 to count earlier matching submissions.
- SQLite stores the template hash, masked preview, verdict, language, repeat count, and timestamp.
- WhatsApp sharing uses the masked preview and result information rather than the original pasted message.
- The SQLite database is local to the machine running the backend. Do not expose it publicly or commit it to the repository.
- gTTS audio generation requires an internet connection.

Masking is a privacy precaution, not a guarantee that every possible personal detail will be removed. Avoid entering passwords, OTPs, payment credentials, or other secrets.

## Limitations

- Rule-based checks can produce false positives and false negatives.
- `SAFE` means that the current rules did not find obvious warning signs; it does **not** mean a message has been verified.
- The current Streamlit interface is text-only.
- The local demo uses SQLite and is intended for development and demonstrations, not as a production multi-user service.
- Audio generation depends on internet access and the availability of the gTTS service.

## Safety reminder

Never share an OTP, PIN, password, or payment credential with someone who contacts you unexpectedly. Do not rely on a message's links or phone numbers to verify its claims. Find the organisation's official contact details independently before taking action.

---

Built as a Python project focused on making digital-safety guidance easier to understand and act on.
