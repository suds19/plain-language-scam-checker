"""Small Cloudflare Workers AI REST client."""

import base64
import json
import os
from typing import Any

import requests

from .rules import validate_analysis

TIMEOUT_SECONDS = 20


class CloudflareError(Exception):
    """Configuration, network, API or response validation failure."""

    def __init__(self, message: str, *, category: str = "invalid response", status: int | None = None,
                 code: int | None = None):
        super().__init__(message)
        self.category = category
        self.status = status
        self.code = code


def _cloudflare_error_code(body: Any) -> int | None:
    if not isinstance(body, dict) or not isinstance(body.get("errors"), list):
        return None
    for error in body["errors"]:
        if isinstance(error, dict) and type(error.get("code")) is int:
            return error["code"]
    return None


def _failure_category(status: int | None, code: int | None) -> str:
    if status == 401 or code in {10000, 10001}:
        return "authentication"
    if status == 403:
        return "permission"
    if status == 404:
        return "invalid model"
    if status == 429:
        return "rate limit"
    if status in {400, 422}:
        return "invalid payload"
    return "invalid response"


def _configuration(model_id: str) -> tuple[str, str]:
    account = os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip()
    token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    if not account or not token or not model_id:
        raise CloudflareError("Cloudflare configuration is incomplete")
    return f"https://api.cloudflare.com/client/v4/accounts/{account}/ai/run/{model_id}", token


def _post(model_id: str, payload: dict[str, Any]) -> Any:
    url, token = _configuration(model_id)
    try:
        response = requests.post(url, headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                                 json=payload, timeout=TIMEOUT_SECONDS)
    except requests.Timeout as exc:
        raise CloudflareError("Cloudflare request timed out", category="timeout") from exc
    except requests.RequestException as exc:
        raise CloudflareError("Cloudflare request failed", category="invalid response") from exc
    status = response.status_code
    try:
        body = response.json()
    except ValueError as exc:
        category = _failure_category(status, None) if status >= 400 else "invalid response JSON"
        raise CloudflareError("Cloudflare returned invalid response JSON", category=category, status=status) from exc
    code = _cloudflare_error_code(body)
    if status >= 400:
        category = _failure_category(status, code)
        raise CloudflareError("Cloudflare rejected the request", category=category, status=status, code=code)
    if not isinstance(body, dict) or body.get("success") is not True:
        code = _cloudflare_error_code(body)
        raise CloudflareError("Cloudflare returned an unsuccessful response",
                              category=_failure_category(status, code), status=status, code=code)
    if "result" not in body:
        raise CloudflareError("Cloudflare returned an incomplete response", status=status)
    return body["result"]


def _parse_json_object(text: str) -> dict[str, Any]:
    text = text.strip()
    if text.startswith("```"):
        text = text[3:]
        if text.lstrip().lower().startswith("json"):
            text = text.lstrip()[4:]
        if "```" in text:
            text = text.split("```", 1)[0]
        text = text.strip()
    decoder = json.JSONDecoder()
    try:
        value = json.loads(text)
        if isinstance(value, dict):
            return value
    except (TypeError, ValueError):
        pass
    # Models sometimes wrap the JSON object in a short preface or trailing note.
    for index, char in enumerate(text):
        if char != "{":
            continue
        try:
            value, _ = decoder.raw_decode(text[index:])
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    raise CloudflareError("Cloudflare output parsing failed: no JSON object found", category="invalid response JSON")


def _extract_json(result: Any) -> dict[str, Any]:
    candidate = result
    if isinstance(result, dict) and "choices" in result:
        choices = result["choices"]
        if not isinstance(choices, list) or not choices:
            raise CloudflareError("Cloudflare result has empty or invalid choices")
        first = choices[0]
        if not isinstance(first, dict) or not isinstance(first.get("message"), dict):
            raise CloudflareError("Cloudflare result has unexpected choice structure")
        if "content" not in first["message"]:
            raise CloudflareError("Cloudflare choice message is missing content")
        candidate = first["message"]["content"]
    elif isinstance(result, dict) and "response" in result:
        candidate = result["response"]
    elif isinstance(result, dict) and "text" in result:
        candidate = result["text"]
    if isinstance(candidate, str):
        candidate = _parse_json_object(candidate)
    elif not isinstance(candidate, dict):
        raise CloudflareError("Cloudflare output parsing failed: unexpected result structure")

    missing = [field for field in ("verdict", "summary", "red_flags", "next_steps") if field not in candidate]
    if missing:
        raise CloudflareError(f"Cloudflare analysis missing fields: {', '.join(missing)}")
    verdict = candidate["verdict"]
    summary = candidate["summary"]
    flags = candidate["red_flags"]
    steps = candidate["next_steps"]
    invalid = []
    if not isinstance(verdict, str) or verdict not in {"SAFE", "SKETCHY", "SCAM"}:
        invalid.append("verdict")
    if not isinstance(summary, str) or not summary.strip():
        invalid.append("summary")
    if not isinstance(flags, list) or not all(isinstance(item, str) for item in flags):
        invalid.append("red_flags")
    if not isinstance(steps, list) or len(steps) != 2 or not all(isinstance(item, str) and item.strip() for item in steps):
        invalid.append("next_steps")
    if invalid:
        raise CloudflareError(f"Cloudflare analysis has invalid fields: {', '.join(invalid)}")
    validated = validate_analysis(candidate)
    if validated is None:
        raise CloudflareError("Cloudflare analysis has unexpected structure")
    return validated


def analyze_text(text: str, language: str) -> dict[str, Any]:
    result = _post(os.getenv("TEXT_MODEL_ID", "").strip(), {
        "messages": [
            {"role": "system", "content": "Assess scam risk. Return ONE valid JSON object only, with no markdown and no explanation outside the JSON. Include verdict (SAFE, SKETCHY, or SCAM), summary, red_flags array of strings, and exactly two actionable next_steps strings. SAFE is not a guarantee. Use plain language."},
            {"role": "user", "content": f"Language: {language}\nMessage:\n{text}"},
        ],
        "max_tokens": 500,
    })
    return _extract_json(result)


def extract_image(image: bytes, mime_type: str, language: str) -> str:
    encoded = base64.b64encode(image).decode("ascii")
    result = _post(os.getenv("VISION_MODEL_ID", "").strip(), {
        "messages": [
            {"role": "system", "content": "Extract only the readable text from this screenshot. Return plain text."},
            {"role": "user", "content": [
                {"type": "text", "text": f"Read the screenshot text. Language hint: {language}"},
                {"type": "image_url", "image_url": {"url": f"data:{mime_type};base64,{encoded}"}},
            ]},
        ],
        "max_tokens": 1000,
    })
    if isinstance(result, dict):
        result = result.get("response", result.get("text", ""))
    if not isinstance(result, str) or not result.strip():
        raise CloudflareError("Cloudflare returned no screenshot text")
    return result.strip()[:10000]
