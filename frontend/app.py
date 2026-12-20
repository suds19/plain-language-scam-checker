"""Plain-Language Scam Checker - Streamlit Frontend.

Communicates with the local FastAPI backend defined in SPEC.md.
Uses only native Streamlit components (no custom HTML, JavaScript, or React).
"""

from datetime import datetime
import io
from typing import Any
from urllib.parse import quote

import requests
import streamlit as st

try:
    from gtts import gTTS
except ImportError:  # pragma: no cover - handled gracefully at runtime
    gTTS = None  # type: ignore[assignment]


BACKEND_URL = "http://127.0.0.1:8000"
HEALTH_TIMEOUT_SECONDS = 5
ANALYZE_TIMEOUT_SECONDS = 30
RECENT_TIMEOUT_SECONDS = 8
MAX_IMAGE_BYTES = 5 * 1024 * 1024
ALLOWED_EXTENSIONS = ["jpg", "jpeg", "png", "webp"]
ALLOWED_MIME_TYPES = {
    "image/jpeg": "image/jpeg",
    "image/jpg": "image/jpeg",
    "image/png": "image/png",
    "image/webp": "image/webp",
}
EXTENSION_MIME_FALLBACK = {
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "webp": "image/webp",
}

LANGUAGE_OPTIONS = {
    "en": "English",
    "bn": "বাংলা (Bengali)",
    "hi": "हिन्दी (Hindi)",
}

VERDICT_STYLES = {
    "SCAM": {
        "icon": "🚨",
        "en": "SCAM — Likely Fraud",
        "bn": "প্রতারণা (SCAM) — সাবধান থাকুন",
        "hi": "धोखाधड़ी (SCAM) — सावधान रहें",
    },
    "SKETCHY": {
        "icon": "⚠️",
        "en": "SKETCHY — Be Very Careful",
        "bn": "সন্দেহজনক (SKETCHY) — খুব সতর্ক থাকুন",
        "hi": "संदिग्ध (SKETCHY) — बहुत सावधान रहें",
    },
    "SAFE": {
        "icon": "✅",
        "en": "SAFE — No Obvious Scam Signs Found",
        "bn": "নিরাপদ মনে হচ্ছে (SAFE) — স্পষ্ট প্রতারণার লক্ষণ মেলেনি",
        "hi": "सुरक्षित दिख रहा है (SAFE) — कोई स्पष्ट ठगी का संकेत नहीं मिला",
    },
}

SOURCE_LABELS = {
    "en": {
        "ai": "AI analysis",
        "rules": "Built-in safety rules (AI fallback)",
        "mock": "Demo mode safety rules (no live AI calls)",
    },
    "bn": {
        "ai": "AI বিশ্লেষণ",
        "rules": "অন্তর্নির্মিত নিরাপত্তা নিয়ম (AI ফলব্যাক)",
        "mock": "ডেমো মোড নিরাপত্তা নিয়ম (লাইভ AI ছাড়াই)",
    },
    "hi": {
        "ai": "AI विश्लेषण",
        "rules": "अंतर्निर्मित सुरक्षा नियम (AI फ़ॉलबैक)",
        "mock": "डेमो मोड सुरक्षा नियम (लाइव AI के बिना)",
    },
}

DEFAULT_NEXT_STEPS = {
    "en": [
        "Do not share any OTP, PIN, or password.",
        "Confirm directly with the official organization or a trusted family member.",
    ],
    "bn": [
        "কোনও OTP, PIN বা পাসওয়ার্ড কারও সঙ্গে শেয়ার করবেন না।",
        "সরাসরি অফিসিয়াল সংস্থা বা বিশ্বস্ত পরিবারের সদস্যের সঙ্গে যাচাই করুন।",
    ],
    "hi": [
        "किसी के साथ कोई OTP, PIN या पासवर्ड साझा न करें।",
        "सीधे आधिकारिक संस्था या किसी विश्वसनीय परिवारजन से पुष्टि करें।",
    ],
}

UI_TEXT: dict[str, dict[str, str]] = {
    "en": {
        "title": "Plain-Language Scam Checker",
        "subtitle": (
            "Paste a suspicious message or upload a screenshot to get a clear, "
            "calm explanation before you reply, click, or pay."
        ),
        "privacy_note": (
            "Privacy: Sensitive digits, phone numbers, and email addresses are masked "
            "before saving or sharing."
        ),
        "language_label": "Choose your language",
        "status_connected": "Checker service is ready.",
        "status_mock": (
            "Demo mode (MOCK_MODE) is active: text messages are checked using built-in "
            "safety rules. Screenshot reading requires live AI mode or pasted text."
        ),
        "status_offline": (
            "Cannot reach the backend service at http://127.0.0.1:8000. "
            "Please start the FastAPI server and try again."
        ),
        "input_heading": "Check a Message or Screenshot",
        "message_label": "Paste the SMS, WhatsApp message, or email text here",
        "message_placeholder": (
            "Example: Your bank account 123456 will be blocked today. Click this link..."
        ),
        "upload_label": "Or upload a screenshot (JPEG, PNG, or WEBP, max 5 MB)",
        "upload_preview_caption": "Uploaded screenshot preview",
        "analyze_button": "Check This Message",
        "clear_button": "Clear",
        "analyzing_spinner": "Checking calmly for warning signs...",
        "missing_input_error": "Please paste a message or upload a screenshot before checking.",
        "file_too_large_error": "This image is larger than 5 MB. Please upload a smaller screenshot.",
        "unsupported_file_error": "Unsupported image type. Please upload a JPEG, PNG, or WEBP image.",
        "results_heading": "Result",
        "safe_caution": (
            "Important: No checker can guarantee a message is 100% safe. "
            "Never share an OTP, PIN, or password, and stay alert if money or links are involved."
        ),
        "summary_label": "Plain-Language Summary",
        "red_flags_label": "Warning Signs (Red Flags)",
        "no_red_flags": "No obvious warning signs were listed, but always verify before acting.",
        "next_steps_label": "Your Two Next Steps",
        "masked_preview_label": "Masked Preview (Safe to View & Share)",
        "seen_count_label": "Repeat-Scam Counter",
        "seen_count_help": (
            "Counts previous matching submissions stored in local history, excluding this current check."
        ),
        "seen_count_zero": "This is the first time a matching message was checked here (0 previous matches).",
        "seen_count_one": "A matching message was checked 1 time before (excluding this check).",
        "seen_count_many": "A matching message was checked {count} times before (excluding this check).",
        "source_label": "Checked using",
        "audio_label": "Listen Out Loud",
        "audio_button": "Generate Audio Readout",
        "audio_spinner": "Preparing voice readout...",
        "audio_unavailable": "Audio readout could not be generated right now. Your written result above is still ready.",
        "whatsapp_label": "Share Safely With Family on WhatsApp",
        "whatsapp_note": (
            "Only the masked preview and verdict are included. Your original message is never shared."
        ),
        "whatsapp_button": "Share Masked Warning on WhatsApp",
        "history_heading": "Recent Masked Checks",
        "history_limit_label": "Show latest checks",
        "history_refresh": "Refresh History",
        "history_empty": "No previous checks have been saved yet.",
        "history_error": "Could not load recent checks right now.",
        "history_previous_matches": "Previous matches",
    },
    "bn": {
        "title": "সহজ ভাষায় প্রতারণা যাচাইকারী",
        "subtitle": (
            "কোনও সন্দেহজনক মেসেজ পেস্ট করুন বা স্ক্রিনশট আপলোড করুন। "
            "উত্তর দেওয়া, লিংকে ক্লিক করা বা টাকা পাঠানোর আগে সহজ ভাষায় বুঝে নিন।"
        ),
        "privacy_note": (
            "গোপনীয়তা: সংরক্ষণ বা শেয়ার করার আগে সংবেদনশীল সংখ্যা, ফোন নম্বর "
            "এবং ইমেইল ঠিকানা ঢেকে (মাস্ক) দেওয়া হয়।"
        ),
        "language_label": "আপনার ভাষা নির্বাচন করুন",
        "status_connected": "যাচাইকারী পরিষেবা প্রস্তুত আছে।",
        "status_mock": (
            "ডেমো মোড (MOCK_MODE) চালু আছে: টেক্সট মেসেজগুলো অন্তর্নির্মিত নিরাপত্তা নিয়মে "
            "যাচাই করা হচ্ছে। স্ক্রিনশট পড়ার জন্য লাইভ AI মোড বা পেস্ট করা টেক্সট প্রয়োজন।"
        ),
        "status_offline": (
            "ব্যাকএন্ড পরিষেবার (http://127.0.0.1:8000) সঙ্গে সংযোগ করা যাচ্ছে না। "
            "অনুগ্রহ করে FastAPI সার্ভার চালু করে আবার চেষ্টা করুন।"
        ),
        "input_heading": "মেসেজ বা স্ক্রিনশট যাচাই করুন",
        "message_label": "SMS, WhatsApp মেসেজ বা ইমেইল টেক্সট এখানে পেস্ট করুন",
        "message_placeholder": (
            "উদাহরণ: আপনার ব্যাংক অ্যাকাউন্ট 123456 আজই বন্ধ হয়ে যাবে। এই লিংকে ক্লিক করুন..."
        ),
        "upload_label": "অথবা একটি স্ক্রিনশট আপলোড করুন (JPEG, PNG বা WEBP, সর্বোচ্চ ৫ MB)",
        "upload_preview_caption": "আপলোড করা স্ক্রিনশটের প্রিভিউ",
        "analyze_button": "মেসেজটি যাচাই করুন",
        "clear_button": "মুছে ফেলুন",
        "analyzing_spinner": "সতর্কতার চিহ্নগুলো যাচাই করা হচ্ছে...",
        "missing_input_error": "যাচাই করার আগে অনুগ্রহ করে একটি মেসেজ পেস্ট করুন বা স্ক্রিনশট আপলোড করুন।",
        "file_too_large_error": "ছবিটি ৫ MB-এর চেয়ে বড়। অনুগ্রহ করে ছোট আকারের স্ক্রিনশট আপলোড করুন।",
        "unsupported_file_error": "অসমর্থিত ছবির ধরন। অনুগ্রহ করে JPEG, PNG বা WEBP ছবি আপলোড করুন।",
        "results_heading": "ফলাফল",
        "safe_caution": (
            "গুরুত্বপূর্ণ: কোনও যাচাইকারীই ১০০% নিরাপত্তার নিশ্চয়তা দিতে পারে না। "
            "কখনও OTP, PIN বা পাসওয়ার্ড শেয়ার করবেন না এবং টাকা বা লিংক থাকলে সতর্ক থাকুন।"
        ),
        "summary_label": "সহজ ভাষায় সারসংক্ষেপ",
        "red_flags_label": "সতর্কতার লক্ষণসমূহ",
        "no_red_flags": "কোনও স্পষ্ট সতর্কতার লক্ষণ পাওয়া যায়নি, তবে পদক্ষেপ নেওয়ার আগে যাচাই করুন।",
        "next_steps_label": "আপনার পরবর্তী দুটি করণীয়",
        "masked_preview_label": "মাস্ক করা প্রিভিউ (দেখা ও শেয়ার করার জন্য নিরাপদ)",
        "seen_count_label": "পুনরাবৃত্তি প্রতারণার গণনা",
        "seen_count_help": (
            "বর্তমান যাচাই বাদ দিয়ে আগে কতবার একই ধরনের মেসেজ জমা দেওয়া হয়েছে তার সংখ্যা।"
        ),
        "seen_count_zero": "এই ধরনের মেসেজ এখানে প্রথমবার যাচাই করা হচ্ছে (আগে ০ বার)।",
        "seen_count_one": "একই ধরনের মেসেজ আগে ১ বার যাচাই করা হয়েছে (এই যাচাই বাদে)।",
        "seen_count_many": "একই ধরনের মেসেজ আগে {count} বার যাচাই করা হয়েছে (এই যাচাই বাদে)।",
        "source_label": "যাচাইয়ের মাধ্যম",
        "audio_label": "শুনুন",
        "audio_button": "অডিও শুনুন",
        "audio_spinner": "অডিও তৈরি করা হচ্ছে...",
        "audio_unavailable": "এই মুহূর্তে অডিও তৈরি করা যায়নি। উপরের লিখিত ফলাফল ব্যবহার করতে পারেন।",
        "whatsapp_label": "পরিবারের সঙ্গে WhatsApp-এ নিরাপদে শেয়ার করুন",
        "whatsapp_note": (
            "শুধুমাত্র মাস্ক করা প্রিভিউ ও ফলাফল শেয়ার হবে। আপনার মূল মেসেজ কখনও শেয়ার হবে না।"
        ),
        "whatsapp_button": "WhatsApp-এ নিরাপদ সতর্কবার্তা শেয়ার করুন",
        "history_heading": "সাম্প্রতিক মাস্ক করা যাচাই",
        "history_limit_label": "সর্বশেষ যাচাই দেখান",
        "history_refresh": "তালিকা রিফ্রেশ করুন",
        "history_empty": "এখনও কোনও আগের যাচাই সংরক্ষণ করা হয়নি।",
        "history_error": "এই মুহূর্তে সাম্প্রতিক যাচাইগুলো লোড করা যায়নি।",
        "history_previous_matches": "আগের মিল",
    },
    "hi": {
        "title": "आसान भाषा में स्कैम चेकर",
        "subtitle": (
            "कोई भी संदिग्ध मैसेज पेस्ट करें या स्क्रीनशॉट अपलोड करें। "
            "जवाब देने, लिंक पर क्लिक करने या पैसे भेजने से पहले आसान भाषा में समझें।"
        ),
        "privacy_note": (
            "गोपनीयता: सेव करने या शेयर करने से पहले संवेदनशील अंक, फ़ोन नंबर और "
            "ईमेल पते छिपा (मास्क) दिए जाते हैं।"
        ),
        "language_label": "अपनी भाषा चुनें",
        "status_connected": "चेकर सेवा तैयार है।",
        "status_mock": (
            "डेमो मोड (MOCK_MODE) चालू है: टेक्स्ट मैसेज की जांच अंतर्निर्मित सुरक्षा नियमों से "
            "होती है। स्क्रीनशॉट पढ़ने के लिए लाइव AI मोड या पेस्ट किया हुआ टेक्स्ट ज़रूरी है।"
        ),
        "status_offline": (
            "बैकएंड सेवा (http://127.0.0.1:8000) से संपर्क नहीं हो पा रहा है। "
            "कृपया FastAPI सर्वर चालू करके फिर से प्रयास करें।"
        ),
        "input_heading": "मैसेज या स्क्रीनशॉट जांचें",
        "message_label": "SMS, WhatsApp मैसेज या ईमेल का टेक्स्ट यहाँ पेस्ट करें",
        "message_placeholder": (
            "उदाहरण: आपका बैंक खाता 123456 आज बंद हो जाएगा। इस लिंक पर क्लिक करें..."
        ),
        "upload_label": "या एक स्क्रीनशॉट अपलोड करें (JPEG, PNG या WEBP, अधिकतम 5 MB)",
        "upload_preview_caption": "अपलोड किए गए स्क्रीनशॉट का प्रीव्यू",
        "analyze_button": "इस मैसेज की जांच करें",
        "clear_button": "साफ़ करें",
        "analyzing_spinner": "चेतावनी के संकेतों की शांति से जांच हो रही है...",
        "missing_input_error": "जांच से पहले कृपया कोई मैसेज पेस्ट करें या स्क्रीनशॉट अपलोड करें।",
        "file_too_large_error": "यह इमेज 5 MB से बड़ी है। कृपया छोटा स्क्रीनशॉट अपलोड करें।",
        "unsupported_file_error": "असमर्थित इमेज प्रकार। कृपया JPEG, PNG या WEBP इमेज अपलोड करें।",
        "results_heading": "परिणाम",
        "safe_caution": (
            "महत्वपूर्ण: कोई भी चेकर किसी मैसेज के 100% सुरक्षित होने की गारंटी नहीं दे सकता। "
            "कभी भी OTP, PIN या पासवर्ड साझा न करें, और पैसे या लिंक के मामले में सतर्क रहें।"
        ),
        "summary_label": "आसान भाषा में सारांश",
        "red_flags_label": "चेतावनी के संकेत (Red Flags)",
        "no_red_flags": "कोई स्पष्ट चेतावनी संकेत नहीं मिला, लेकिन कोई भी कदम उठाने से पहले पुष्टि ज़रूर करें।",
        "next_steps_label": "आपके अगले दो कदम",
        "masked_preview_label": "मास्क किया गया प्रीव्यू (देखने और शेयर करने के लिए सुरक्षित)",
        "seen_count_label": "दोहराए गए स्कैम की गिनती",
        "seen_count_help": (
            "यह संख्या बताती है कि इस जांच को छोड़कर, इससे पहले कितनी बार ऐसा ही मैसेज जांचा गया है।"
        ),
        "seen_count_zero": "ऐसा मैसेज यहाँ पहली बार जांचा गया है (पहले 0 बार)।",
        "seen_count_one": "ऐसा मैसेज पहले 1 बार जांचा जा चुका है (इस जांच को छोड़कर)।",
        "seen_count_many": "ऐसा मैसेज पहले {count} बार जांचा जा चुका है (इस जांच को छोड़कर)।",
        "source_label": "जांच का माध्यम",
        "audio_label": "बोलकर सुनें",
        "audio_button": "ऑडियो चलाएं",
        "audio_spinner": "ऑडियो तैयार किया जा रहा है...",
        "audio_unavailable": "अभी ऑडियो तैयार नहीं हो सका। आप ऊपर लिखा परिणाम पढ़ सकते हैं।",
        "whatsapp_label": "परिवार के साथ WhatsApp पर सुरक्षित शेयर करें",
        "whatsapp_note": (
            "केवल मास्क किया गया प्रीव्यू और परिणाम भेजा जाएगा। आपका असली मैसेज कभी शेयर नहीं होगा।"
        ),
        "whatsapp_button": "WhatsApp पर सुरक्षित चेतावनी शेयर करें",
        "history_heading": "हाल की मास्क की गई जांचें",
        "history_limit_label": "हाल की जांचें दिखाएं",
        "history_refresh": "सूची रीफ़्रेश करें",
        "history_empty": "अभी तक कोई पिछली जांच सेव नहीं की गई है।",
        "history_error": "अभी हाल की जांचें लोड नहीं हो सकीं।",
        "history_previous_matches": "पिछले मिलान",
    },
}


def t(lang: str, key: str) -> str:
    """Return localized UI copy with English fallback."""
    return UI_TEXT.get(lang, UI_TEXT["en"]).get(key, UI_TEXT["en"][key])


def format_timestamp(raw_timestamp: str | None) -> str:
    """Format an ISO timestamp into a readable date and time."""
    if not raw_timestamp:
        return "Unknown time"
    try:
        parsed = datetime.fromisoformat(str(raw_timestamp).replace("Z", "+00:00"))
        return parsed.strftime("%d %b %Y, %I:%M %p")
    except ValueError:
        return str(raw_timestamp)


def extract_error_detail(response: requests.Response) -> str:
    """Extract a readable detail message from a FastAPI error response."""
    try:
        payload = response.json()
    except ValueError:
        text = response.text.strip()
        return text[:300] if text else f"HTTP {response.status_code}"

    if isinstance(payload, dict):
        detail = payload.get("detail")
        if isinstance(detail, str) and detail.strip():
            return detail.strip()
        if isinstance(detail, list) and detail:
            return "; ".join(str(item) for item in detail[:3])
        message = payload.get("message")
        if isinstance(message, str) and message.strip():
            return message.strip()
    return f"HTTP {response.status_code}"


def check_backend_health() -> tuple[bool, dict[str, Any] | None, str | None]:
    """Query GET /health on the FastAPI backend."""
    try:
        response = requests.get(
            f"{BACKEND_URL}/health",
            timeout=HEALTH_TIMEOUT_SECONDS,
        )
        if response.ok:
            data = response.json()
            if isinstance(data, dict) and data.get("status") == "ok":
                return True, data, None
            return False, None, "Backend responded with an unexpected health payload."
        return False, None, extract_error_detail(response)
    except requests.ConnectionError:
        return False, None, "connection_error"
    except requests.Timeout:
        return False, None, "Backend health check timed out."
    except (requests.RequestException, ValueError) as exc:
        return False, None, f"Could not check backend status: {exc}"


def resolve_image_mime(uploaded_file: Any) -> str | None:
    """Return a validated JPEG/PNG/WEBP MIME type or None if unsupported."""
    reported_type = (getattr(uploaded_file, "type", "") or "").lower().strip()
    if reported_type in ALLOWED_MIME_TYPES:
        return ALLOWED_MIME_TYPES[reported_type]

    filename = (getattr(uploaded_file, "name", "") or "").lower()
    if "." in filename:
        ext = filename.rsplit(".", 1)[-1]
        return EXTENSION_MIME_FALLBACK.get(ext)
    return None


def analyze_submission(
    message: str,
    language: str,
    uploaded_file: Any | None,
    lang_for_errors: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Send POST /analyze as multipart/form-data, omitting empty fields."""
    data: dict[str, str] = {}
    cleaned_message = (message or "").strip()
    if cleaned_message:
        data["message"] = cleaned_message
    if language in LANGUAGE_OPTIONS:
        data["language"] = language

    files: dict[str, tuple[str, bytes, str]] | None = None
    if uploaded_file is not None:
        file_bytes = uploaded_file.getvalue()
        if len(file_bytes) > MAX_IMAGE_BYTES:
            return None, t(lang_for_errors, "file_too_large_error")
        mime_type = resolve_image_mime(uploaded_file)
        if not mime_type:
            return None, t(lang_for_errors, "unsupported_file_error")
        filename = getattr(uploaded_file, "name", "screenshot.png") or "screenshot.png"
        files = {"file": (filename, file_bytes, mime_type)}

    if "message" not in data and files is None:
        return None, t(lang_for_errors, "missing_input_error")

    try:
        response = requests.post(
            f"{BACKEND_URL}/analyze",
            data=data,
            files=files,
            timeout=ANALYZE_TIMEOUT_SECONDS,
        )
    except requests.ConnectionError:
        return None, t(lang_for_errors, "status_offline")
    except requests.Timeout:
        return None, "The check took too long to respond. Please try again in a moment."
    except requests.RequestException as exc:
        return None, f"Could not send your check to the backend: {exc}"

    if not response.ok:
        detail = extract_error_detail(response)
        if response.status_code == 400:
            return None, f"Please provide a message or screenshot. ({detail})"
        if response.status_code == 413:
            return None, f"{t(lang_for_errors, 'file_too_large_error')} ({detail})"
        if response.status_code == 415:
            return None, f"{t(lang_for_errors, 'unsupported_file_error')} ({detail})"
        if response.status_code == 422:
            return None, (
                f"The screenshot could not be read automatically. {detail}"
            )
        return None, f"The checker returned an error (HTTP {response.status_code}): {detail}"

    try:
        result = response.json()
    except ValueError:
        return None, "The backend returned an unreadable response. Please try again."

    if not isinstance(result, dict):
        return None, "The backend returned an unexpected response format."

    return result, None


def fetch_recent_submissions(limit: int = 10) -> tuple[list[dict[str, Any]], str | None]:
    """Query GET /recent with limit clamped to SPEC bounds (1..50)."""
    safe_limit = max(1, min(50, int(limit)))
    try:
        response = requests.get(
            f"{BACKEND_URL}/recent",
            params={"limit": safe_limit},
            timeout=RECENT_TIMEOUT_SECONDS,
        )
    except requests.ConnectionError:
        return [], "connection_error"
    except requests.Timeout:
        return [], "Timed out while loading recent checks."
    except requests.RequestException as exc:
        return [], f"Request failed: {exc}"

    if not response.ok:
        return [], extract_error_detail(response)

    try:
        payload = response.json()
    except ValueError:
        return [], "Invalid JSON received from /recent."

    if not isinstance(payload, dict):
        return [], "Unexpected response format from /recent."

    items = payload.get("items", [])
    if not isinstance(items, list):
        return [], "Unexpected items list from /recent."
    return [item for item in items if isinstance(item, dict)], None


def normalize_next_steps(raw_steps: Any, lang: str) -> list[str]:
    """Ensure exactly two plain-language next steps are displayed."""
    steps: list[str] = []
    if isinstance(raw_steps, list):
        steps = [str(item).strip() for item in raw_steps if str(item).strip()]
    defaults = DEFAULT_NEXT_STEPS.get(lang, DEFAULT_NEXT_STEPS["en"])
    while len(steps) < 2:
        steps.append(defaults[len(steps)])
    return steps[:2]


def verdict_display_text(verdict: str, lang: str) -> tuple[str, str]:
    """Return icon and localized verdict label."""
    normalized = (verdict or "SKETCHY").upper()
    style = VERDICT_STYLES.get(normalized, VERDICT_STYLES["SKETCHY"])
    label = style.get(lang, style["en"])
    return style["icon"], label


def format_seen_count_text(seen_count: int, lang: str) -> str:
    """Return plain-language explanation for repeat-scam counter."""
    count = max(0, int(seen_count))
    if count == 0:
        return t(lang, "seen_count_zero")
    if count == 1:
        return t(lang, "seen_count_one")
    return t(lang, "seen_count_many").format(count=count)


def build_audio_script(result: dict[str, Any], lang: str) -> str:
    """Compose a calm spoken readout of verdict, summary, red flags, and next steps."""
    verdict = str(result.get("verdict", "SKETCHY")).upper()
    _, verdict_label = verdict_display_text(verdict, lang)
    summary = str(result.get("summary", "")).strip()
    red_flags = [
        str(item).strip()
        for item in (result.get("red_flags") or [])
        if str(item).strip()
    ]
    next_steps = normalize_next_steps(result.get("next_steps"), lang)

    parts = [f"{t(lang, 'results_heading')}: {verdict_label}."]
    if summary:
        parts.append(summary)
    if verdict == "SAFE":
        parts.append(t(lang, "safe_caution"))
    if red_flags:
        parts.append(f"{t(lang, 'red_flags_label')}: " + ". ".join(red_flags) + ".")
    else:
        parts.append(t(lang, "no_red_flags"))
    parts.append(
        f"{t(lang, 'next_steps_label')}: 1. {next_steps[0]} 2. {next_steps[1]}"
    )
    return " ".join(parts)


def generate_tts_audio(text: str, lang: str) -> tuple[bytes | None, str | None]:
    """Generate MP3 audio bytes in memory using gTTS."""
    if gTTS is None:
        return None, "gTTS library is not installed."
    tts_lang = lang if lang in ("en", "bn", "hi") else "en"
    try:
        buffer = io.BytesIO()
        tts = gTTS(text=text, lang=tts_lang, slow=False)
        tts.write_to_fp(buffer)
        buffer.seek(0)
        return buffer.getvalue(), None
    except Exception as exc:  # pragma: no cover - network/TTS errors must not break UI
        return None, str(exc)


def build_whatsapp_share_url(result: dict[str, Any], lang: str) -> str:
    """Create a URL-encoded WhatsApp share link using ONLY masked data."""
    verdict = str(result.get("verdict", "SKETCHY")).upper()
    icon, verdict_label = verdict_display_text(verdict, lang)
    masked_preview = str(result.get("masked_preview", "")).strip()
    seen_count = max(0, int(result.get("seen_count", 0) or 0))
    summary = str(result.get("summary", "")).strip()
    next_steps = normalize_next_steps(result.get("next_steps"), lang)

    lines = [
        f"{icon} {t(lang, 'title')}",
        f"{t(lang, 'results_heading')}: {verdict_label}",
    ]
    if summary:
        lines.append(summary)
    if masked_preview:
        lines.append(f"{t(lang, 'masked_preview_label')}: {masked_preview}")
    lines.append(f"{t(lang, 'seen_count_label')}: {format_seen_count_text(seen_count, lang)}")
    lines.append(f"1. {next_steps[0]}")
    lines.append(f"2. {next_steps[1]}")
    if verdict == "SAFE":
        lines.append(t(lang, "safe_caution"))

    encoded_text = quote("\n".join(lines), safe="")
    return f"https://wa.me/?text={encoded_text}"


def render_verdict_banner(verdict: str, lang: str) -> None:
    """Render a prominent, high-contrast native Streamlit verdict banner."""
    normalized = (verdict or "SKETCHY").upper()
    icon, label = verdict_display_text(normalized, lang)
    banner_text = f"{icon} {label}"
    if normalized == "SCAM":
        st.error(banner_text)
    elif normalized == "SAFE":
        st.success(banner_text)
    else:
        st.warning(banner_text)


def render_result_section(result: dict[str, Any], ui_lang: str) -> None:
    """Display analysis results cleanly using native Streamlit components."""
    result_lang = str(result.get("language", ui_lang))
    display_lang = result_lang if result_lang in LANGUAGE_OPTIONS else ui_lang
    verdict = str(result.get("verdict", "SKETCHY")).upper()
    summary = str(result.get("summary", "")).strip()
    red_flags = [
        str(item).strip()
        for item in (result.get("red_flags") or [])
        if str(item).strip()
    ]
    next_steps = normalize_next_steps(result.get("next_steps"), display_lang)
    masked_preview = str(result.get("masked_preview", "")).strip()
    seen_count = max(0, int(result.get("seen_count", 0) or 0))
    source = str(result.get("source", "rules")).lower()
    source_desc = SOURCE_LABELS.get(display_lang, SOURCE_LABELS["en"]).get(
        source, source
    )

    st.divider()
    st.header(t(ui_lang, "results_heading"))

    with st.container(border=True):
        st.subheader(f"{verdict}")
        render_verdict_banner(verdict, display_lang)

        if verdict == "SAFE":
            st.info(t(display_lang, "safe_caution"))

        if summary:
            st.subheader(t(ui_lang, "summary_label"))
            st.write(summary)

        st.subheader(t(ui_lang, "red_flags_label"))
        if red_flags:
            for flag in red_flags:
                st.markdown(f"- {flag}")
        else:
            st.write(t(ui_lang, "no_red_flags"))

        st.subheader(t(ui_lang, "next_steps_label"))
        st.markdown(f"1. **{next_steps[0]}**")
        st.markdown(f"2. **{next_steps[1]}**")

        if masked_preview:
            st.subheader(t(ui_lang, "masked_preview_label"))
            st.code(masked_preview, language=None)

        st.divider()
        col_count, col_source = st.columns(2)
        with col_count:
            st.metric(
                label=t(ui_lang, "seen_count_label"),
                value=seen_count,
                help=t(ui_lang, "seen_count_help"),
            )
            st.caption(format_seen_count_text(seen_count, ui_lang))
        with col_source:
            st.caption(t(ui_lang, "source_label"))
            st.write(f"**{source}** — {source_desc}")

    # Audio readout (gTTS)
    st.subheader(t(ui_lang, "audio_label"))
    audio_script = build_audio_script(result, display_lang)
    audio_cache_key = f"{verdict}|{display_lang}|{masked_preview}|{seen_count}|{summary}"
    cached_key = st.session_state.get("audio_cache_key")
    cached_bytes = st.session_state.get("audio_cache_bytes")

    if st.button(t(ui_lang, "audio_button"), use_container_width=True):
        with st.spinner(t(ui_lang, "audio_spinner")):
            audio_bytes, tts_error = generate_tts_audio(audio_script, display_lang)
        if audio_bytes is not None:
            st.session_state["audio_cache_key"] = audio_cache_key
            st.session_state["audio_cache_bytes"] = audio_bytes
            st.session_state["audio_cache_error"] = None
            cached_key = audio_cache_key
            cached_bytes = audio_bytes
        else:
            st.session_state["audio_cache_key"] = audio_cache_key
            st.session_state["audio_cache_bytes"] = None
            st.session_state["audio_cache_error"] = tts_error

    if cached_key == audio_cache_key and cached_bytes:
        st.audio(cached_bytes, format="audio/mp3")
    elif (
        cached_key == audio_cache_key
        and st.session_state.get("audio_cache_error") is not None
    ):
        st.warning(t(ui_lang, "audio_unavailable"))
        st.caption(f"Details: {st.session_state['audio_cache_error']}")

    # WhatsApp sharing (masked content only)
    st.subheader(t(ui_lang, "whatsapp_label"))
    st.caption(t(ui_lang, "whatsapp_note"))
    whatsapp_url = build_whatsapp_share_url(result, display_lang)
    st.link_button(
        t(ui_lang, "whatsapp_button"),
        url=whatsapp_url,
        use_container_width=True,
    )


def render_history_section(ui_lang: str) -> None:
    """Display recent masked checks from GET /recent."""
    st.divider()
    st.header(t(ui_lang, "history_heading"))

    col_limit, col_refresh = st.columns([2, 1])
    with col_limit:
        limit = st.selectbox(
            t(ui_lang, "history_limit_label"),
            options=[5, 10, 20],
            index=1,
        )
    with col_refresh:
        st.write("")
        st.button(t(ui_lang, "history_refresh"), use_container_width=True)

    items, error = fetch_recent_submissions(limit=limit)
    if error:
        if error == "connection_error":
            st.warning(t(ui_lang, "status_offline"))
        else:
            st.warning(f"{t(ui_lang, 'history_error')} ({error})")
        return

    if not items:
        st.info(t(ui_lang, "history_empty"))
        return

    for item in items:
        verdict = str(item.get("verdict", "SKETCHY")).upper()
        icon, _ = verdict_display_text(verdict, ui_lang)
        item_lang = str(item.get("language", "en"))
        lang_name = LANGUAGE_OPTIONS.get(item_lang, item_lang)
        masked_preview = str(item.get("masked_preview", "")).strip()
        seen_count = max(0, int(item.get("seen_count", 0) or 0))
        created_at = format_timestamp(item.get("created_at"))

        with st.container(border=True):
            header_col, meta_col = st.columns([2, 2])
            with header_col:
                st.write(f"**{icon} {verdict}** ({lang_name})")
            with meta_col:
                st.caption(
                    f"{created_at} • {t(ui_lang, 'history_previous_matches')}: {seen_count}"
                )
            st.write(masked_preview if masked_preview else "(No preview text)")


def clear_all_state() -> None:
    """Clear input text, last result, errors, and cached audio before rerun."""
    st.session_state["message_input"] = ""
    st.session_state.pop("last_result", None)
    st.session_state.pop("last_error", None)
    st.session_state.pop("audio_cache_key", None)
    st.session_state.pop("audio_cache_bytes", None)
    st.session_state.pop("audio_cache_error", None)


def main() -> None:
    """Main Streamlit app entrypoint."""
    st.set_page_config(
        page_title="Plain-Language Scam Checker",
        page_icon="🛡️",
        layout="centered",
    )

    if "selected_language" not in st.session_state:
        st.session_state["selected_language"] = "en"
    if "message_input" not in st.session_state:
        st.session_state["message_input"] = ""

    # Language selector at the top for immediate accessibility
    selected_lang = st.radio(
        "Language / ভাষা / भाषा",
        options=list(LANGUAGE_OPTIONS.keys()),
        format_func=lambda code: LANGUAGE_OPTIONS[code],
        horizontal=True,
        key="selected_language",
    )

    st.title(f"🛡️ {t(selected_lang, 'title')}")
    st.write(t(selected_lang, "subtitle"))
    st.caption(t(selected_lang, "privacy_note"))

    # Backend health status
    is_healthy, health_data, health_error = check_backend_health()
    mock_mode = False
    if is_healthy and health_data is not None:
        mock_mode = bool(health_data.get("mock_mode", False))
        if mock_mode:
            st.info(f"ℹ️ {t(selected_lang, 'status_mock')}")
        else:
            st.success(f"🟢 {t(selected_lang, 'status_connected')}")
    else:
        if health_error == "connection_error":
            st.error(t(selected_lang, "status_offline"))
        else:
            st.warning(f"{t(selected_lang, 'status_offline')} ({health_error})")

    st.divider()
    st.header(t(selected_lang, "input_heading"))

    message_text = st.text_area(
        label=t(selected_lang, "message_label"),
        placeholder=t(selected_lang, "message_placeholder"),
        height=180,
        key="message_input",
    )

    uploaded_file = st.file_uploader(
        label=t(selected_lang, "upload_label"),
        type=ALLOWED_EXTENSIONS,
        accept_multiple_files=False,
    )

    if uploaded_file is not None:
        if len(uploaded_file.getvalue()) > MAX_IMAGE_BYTES:
            st.error(t(selected_lang, "file_too_large_error"))
        elif resolve_image_mime(uploaded_file) is None:
            st.error(t(selected_lang, "unsupported_file_error"))
        else:
            st.image(
                uploaded_file,
                caption=t(selected_lang, "upload_preview_caption"),
                use_container_width=True,
            )

    btn_check, btn_clear = st.columns([3, 1])
    with btn_check:
        analyze_clicked = st.button(
            t(selected_lang, "analyze_button"),
            type="primary",
            use_container_width=True,
        )
    with btn_clear:
        st.button(
            t(selected_lang, "clear_button"),
            use_container_width=True,
            on_click=clear_all_state,
        )

    if analyze_clicked:
        st.session_state.pop("audio_cache_key", None)
        st.session_state.pop("audio_cache_bytes", None)
        st.session_state.pop("audio_cache_error", None)
        with st.spinner(t(selected_lang, "analyzing_spinner")):
            result, error = analyze_submission(
                message=message_text,
                language=selected_lang,
                uploaded_file=uploaded_file,
                lang_for_errors=selected_lang,
            )
        if error:
            st.session_state["last_error"] = error
            st.session_state.pop("last_result", None)
        else:
            st.session_state["last_result"] = result
            st.session_state.pop("last_error", None)

    if st.session_state.get("last_error"):
        st.error(st.session_state["last_error"])

    if st.session_state.get("last_result"):
        render_result_section(st.session_state["last_result"], selected_lang)

    render_history_section(selected_lang)


if __name__ == "__main__":
    main()
