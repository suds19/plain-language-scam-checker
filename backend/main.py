"""FastAPI application for the Plain-Language Scam Checker."""

import os
import logging
from io import BytesIO
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile

# Resolve .env from the project root regardless of the process working directory.
load_dotenv(Path(__file__).resolve().parents[1] / ".env", override=False)

try:
    from PIL import Image, UnidentifiedImageError
except ImportError:  # Pillow is optional; the declared core stack does not require it.
    Image = None
    UnidentifiedImageError = OSError

from . import cf_client, db, rules

MAX_IMAGE_BYTES = 5 * 1024 * 1024
ALLOWED_IMAGES = {"image/jpeg", "image/png", "image/webp"}
app = FastAPI()
logger = logging.getLogger(__name__)


def mock_mode() -> bool:
    return os.getenv("MOCK_MODE", "true").strip().lower() in {"1", "true", "yes", "on"}


@app.on_event("startup")
def startup() -> None:
    db.initialize()


@app.get("/health")
def health() -> dict[str, object]:
    return {"status": "ok", "mock_mode": mock_mode()}


@app.post("/analyze")
async def analyze(message: Optional[str] = Form(None), language: str = Form("en"), file: Optional[UploadFile] = File(None)) -> dict:
    if language not in {"en", "bn", "hi"}:
        raise HTTPException(status_code=422, detail="language must be en, bn or hi")
    clean_message = (message or "").strip()
    image_bytes: bytes | None = None
    mime_type = ""
    if file is not None:
        mime_type = (file.content_type or "").lower()
        if mime_type not in ALLOWED_IMAGES:
            raise HTTPException(status_code=415, detail="Only JPEG, PNG or WEBP images are supported")
        image_bytes = await file.read(MAX_IMAGE_BYTES + 1)
        if len(image_bytes) > MAX_IMAGE_BYTES:
            raise HTTPException(status_code=413, detail="Image exceeds the 5 MB limit")
        if not image_bytes:
            raise HTTPException(status_code=422, detail="Image is unreadable and no usable message exists")
        if Image is not None:
            try:
                with Image.open(BytesIO(image_bytes)) as image:
                    image.verify()
            except (UnidentifiedImageError, OSError, ValueError):
                if not clean_message:
                    raise HTTPException(status_code=422, detail="Image is unreadable and no usable message exists")

    if not clean_message and image_bytes is None:
        raise HTTPException(status_code=400, detail="Provide a message or image file")
    if mock_mode() and image_bytes is not None and not clean_message:
        raise HTTPException(status_code=422, detail="Screenshot reading requires live AI mode or pasted text.")

    source = "mock" if mock_mode() else "rules"
    analysis = None
    if not mock_mode():
        try:
            if image_bytes is not None:
                extracted = cf_client.extract_image(image_bytes, mime_type, language)
                if not extracted.strip() and not clean_message:
                    raise HTTPException(status_code=422, detail="Image is unreadable and no usable message exists")
                clean_message = (clean_message + "\n" + extracted).strip() if clean_message else extracted
            analysis = cf_client.analyze_text(clean_message, language)
            source = "ai"
        except HTTPException:
            raise
        except cf_client.CloudflareError as exc:
            logger.warning(
                "Cloudflare AI failure: category=%s status=%s code=%s message=%s",
                exc.category,
                exc.status if exc.status is not None else "unavailable",
                exc.code if exc.code is not None else "unavailable",
                str(exc)[:120],
            )
            if image_bytes is not None and not clean_message:
                raise HTTPException(status_code=422, detail="Image is unreadable and no usable message exists")
            source = "rules"
    if analysis is None:
        analysis = rules.analyze_rules(clean_message, language)

    masked = rules.mask_pii(clean_message)
    preview = masked[:240]
    digest = rules.template_hash(clean_message)
    db.initialize()
    seen_count = db.add_submission(digest, preview, analysis["verdict"], language)
    return {
        "verdict": analysis["verdict"],
        "summary": analysis["summary"],
        "red_flags": analysis["red_flags"],
        "next_steps": analysis["next_steps"][:2],
        "language": language,
        "masked_preview": preview,
        "seen_count": seen_count,
        "source": source,
    }


@app.get("/recent")
def get_recent(limit: int = 10) -> dict:
    if limit < 1 or limit > 50:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 50")
    db.initialize()
    items = db.recent(limit)
    return {"items": items, "count": len(items)}
