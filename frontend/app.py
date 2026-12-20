"""Plain-Language Scam Checker - Streamlit Frontend.

Polished, elderly-friendly digital safety application.
Communicates with the local FastAPI backend defined in SPEC.md.
Uses strictly native Streamlit components (no custom HTML, CSS, or JavaScript).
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

LANGUAGE_OPTIONS = {
    "en": "English",
    "bn": "বাংলা (Bengali)",
    "hi": "हिन्दी (Hindi)",
}

VERDICT_STYLES = {
    "SCAM": {
        "icon": "🚨",
        "dot": "🔴",
        "en": "SCAM — Likely Fraud",
        "bn": "প্রতারণা (SCAM) — সাবধান থাকুন",
        "hi": "धोखाधड़ी (SCAM) — सावधान रहें",
    },
    "SKETCHY": {
        "icon": "⚠️",
        "dot": "🟡",
        "en": "SKETCHY — Be Very Careful",
        "bn": "সন্দেহজনক (SKETCHY) — খুব সতর্ক থাকুন",
        "hi": "संदिग्ध (SKETCHY) — बहुत सावधान रहें",
    },
    "SAFE": {
        "icon": "✅",
        "dot": "🟢",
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
            "Paste any suspicious SMS, WhatsApp message, or email to get a calm, "
            "plain-language safety check before you reply, click, or pay."
        ),
        "privacy_badge": (
            "Privacy protected: phone numbers, emails, and 4+ digit numbers are "
            "masked before saving or sharing."
        ),
        "status_connected": "Service ready — Live safety check active.",
        "status_mock": (
            "Demo mode (MOCK_MODE) is active: messages are analyzed using built-in "
            "safety rules without live AI calls."
        ),
        "status_offline": (
            "Cannot reach the backend service at http://127.0.0.1:8000. "
            "Please start the FastAPI server and try again."
        ),
        "input_heading": "Analyze a Message",
        "input_caption": "Paste the full message text below. No personal details are saved unmasked.",
        "message_label": "Suspicious message text",
        "message_placeholder": (
            "Example: Your bank account 123456 will be blocked today. "
            "Click this link immediately to complete KYC..."
        ),
        "analyze_button": "Analyze Message",
        "clear_button": "Clear",
        "status_analyzing": "Checking message for warning signs...",
        "status_sending": "Sending message securely to local checker...",
        "status_done": "Safety check complete.",
        "status_failed": "Could not complete the check.",
        "toast_cleared": "Input and previous result cleared.",
        "toast_audio_ready": "Audio readout is ready to play.",
        "toast_history_refreshed": "Recent checks refreshed.",
        "missing_input_error": "Please paste a message before clicking Analyze.",
        "results_heading": "Safety Verdict",
        "safe_caution": (
            "Important: No automated checker can guarantee a message is 100% safe. "
            "Never share an OTP, PIN, or password, and verify money or link requests directly."
        ),
        "summary_label": "Plain-Language Summary",
        "red_flags_label": "Warning Signs Found",
        "no_red_flags": "No obvious warning signs were detected, but always double-check before acting.",
        "next_steps_label": "Your Two Next Steps",
        "step_label": "Step {num}",
        "masked_preview_label": "Masked Preview (Safe to View & Share)",
        "seen_count_label": "Previous Matching Checks",
        "seen_count_help": (
            "Number of earlier matching messages stored in local history, excluding this current check."
        ),
        "seen_count_zero": "First time seen in local history (0 previous matches).",
        "seen_count_one": "Seen 1 time before in local history (excluding this check).",
        "seen_count_many": "Seen {count} times before in local history (excluding this check).",
        "source_label": "Analysis Source",
        "listen_share_heading": "Listen & Share Safely",
        "audio_label": "Audio Readout",
        "audio_caption": "Hear the verdict, summary, warning signs, and next steps read aloud.",
        "audio_button": "Generate Audio Readout",
        "audio_spinner": "Preparing voice readout...",
        "audio_unavailable": "Audio readout is unavailable right now. Your written safety report above is unaffected.",
        "whatsapp_label": "Share on WhatsApp",
        "whatsapp_note": (
            "Shares only the verdict, summary, next steps, and masked preview. "
            "Your original message is never shared."
        ),
        "whatsapp_button": "Share Masked Warning",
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
            "কোনও সন্দেহজনক SMS, WhatsApp মেসেজ বা ইমেইল এখানে পেস্ট করুন। "
            "উত্তর দেওয়া, লিংকে ক্লিক করা বা টাকা পাঠানোর আগে সহজ ভাষায় বুঝে নিন।"
        ),
        "privacy_badge": (
            "গোপনীয়তা সুরক্ষিত: সংরক্ষণ বা শেয়ার করার আগে ফোন নম্বর, ইমেইল ও "
            "৪ বা তার বেশি সংখ্যার নম্বর মাস্ক করা হয়।"
        ),
        "status_connected": "পরিষেবা প্রস্তুত — লাইভ নিরাপত্তা যাচাই চালু আছে।",
        "status_mock": (
            "ডেমো মোড (MOCK_MODE) চালু আছে: লাইভ AI ছাড়াই অন্তর্নির্মিত নিরাপত্তা নিয়মে "
            "মেসেজ যাচাই করা হচ্ছে।"
        ),
        "status_offline": (
            "ব্যাকএন্ড পরিষেবার (http://127.0.0.1:8000) সঙ্গে সংযোগ করা যাচ্ছে না। "
            "অনুগ্রহ করে FastAPI সার্ভার চালু করে আবার চেষ্টা করুন।"
        ),
        "input_heading": "মেসেজ যাচাই করুন",
        "input_caption": "নিচে সম্পূর্ণ মেসেজটি পেস্ট করুন। কোনও ব্যক্তিগত তথ্য অ-মাস্ক অবস্থায় সংরক্ষিত হয় না।",
        "message_label": "সন্দেহজনক মেসেজ টেক্সট",
        "message_placeholder": (
            "উদাহরণ: আপনার ব্যাংক অ্যাকাউন্ট 123456 আজই বন্ধ হয়ে যাবে। "
            "KYC সম্পূর্ণ করতে এই লিংকে ক্লিক করুন..."
        ),
        "analyze_button": "মেসেজ বিশ্লেষণ করুন",
        "clear_button": "মুছে ফেলুন",
        "status_analyzing": "সতর্কতার লক্ষণগুলো যাচাই করা হচ্ছে...",
        "status_sending": "স্থানীয় যাচাইকারীতে নিরাপদে পাঠানো হচ্ছে...",
        "status_done": "নিরাপত্তা যাচাই সম্পন্ন হয়েছে।",
        "status_failed": "যাচাই সম্পন্ন করা যায়নি।",
        "toast_cleared": "ইনপুট ও আগের ফলাফল মুছে ফেলা হয়েছে।",
        "toast_audio_ready": "অডিও শোনার জন্য প্রস্তুত।",
        "toast_history_refreshed": "সাম্প্রতিক তালিকা আপডেট করা হয়েছে।",
        "missing_input_error": "বিশ্লেষণ করার আগে অনুগ্রহ করে একটি মেসেজ পেস্ট করুন।",
        "results_heading": "নিরাপত্তা ফলাফল",
        "safe_caution": (
            "গুরুত্বপূর্ণ: কোনও যাচাইকারীই ১০০% নিরাপত্তার নিশ্চয়তা দিতে পারে না। "
            "কখনও OTP, PIN বা পাসওয়ার্ড শেয়ার করবেন না এবং টাকা বা লিংকের অনুরোধ সরাসরি যাচাই করুন।"
        ),
        "summary_label": "সহজ ভাষায় সারসংক্ষেপ",
        "red_flags_label": "পাওয়া সতর্কতার লক্ষণসমূহ",
        "no_red_flags": "কোনও স্পষ্ট সতর্কতার লক্ষণ পাওয়া যায়নি, তবে পদক্ষেপ নেওয়ার আগে যাচাই করুন।",
        "next_steps_label": "আপনার পরবর্তী দুটি করণীয়",
        "step_label": "ধাপ {num}",
        "masked_preview_label": "মাস্ক করা প্রিভিউ (দেখা ও শেয়ার করার জন্য নিরাপদ)",
        "seen_count_label": "আগের মিলের সংখ্যা",
        "seen_count_help": (
            "বর্তমান যাচাই বাদ দিয়ে আগে কতবার একই ধরনের মেসেজ স্থানীয় ইতিহাসে সংরক্ষিত হয়েছে।"
        ),
        "seen_count_zero": "এই ধরনের মেসেজ প্রথমবার দেখা যাচ্ছে (আগে ০ বার)।",
        "seen_count_one": "একই ধরনের মেসেজ আগে ১ বার দেখা গেছে (এই যাচাই বাদে)।",
        "seen_count_many": "একই ধরনের মেসেজ আগে {count} বার দেখা গেছে (এই যাচাই বাদে)।",
        "source_label": "বিশ্লেষণের উৎস",
        "listen_share_heading": "শুনুন ও নিরাপদে শেয়ার করুন",
        "audio_label": "অডিও পাঠ",
        "audio_caption": "ফলাফল, সারসংক্ষেপ, সতর্কতার লক্ষণ ও করণীয় জোরে শুনুন।",
        "audio_button": "অডিও তৈরি করুন",
        "audio_spinner": "অডিও তৈরি করা হচ্ছে...",
        "audio_unavailable": "এই মুহূর্তে অডিও তৈরি করা যায়নি। উপরের লিখিত ফলাফল অক্ষুণ্ণ রয়েছে।",
        "whatsapp_label": "WhatsApp-এ শেয়ার করুন",
        "whatsapp_note": (
            "শুধুমাত্র ফলাফল, সারসংক্ষেপ, করণীয় ও মাস্ক করা প্রিভিউ শেয়ার হবে। "
            "আপনার মূল মেসেজ কখনও শেয়ার হবে না।"
        ),
        "whatsapp_button": "মাস্ক করা সতর্কবার্তা শেয়ার করুন",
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
            "कोई भी संदिग्ध SMS, WhatsApp मैसेज या ईमेल यहाँ पेस्ट करें। "
            "जवाब देने, लिंक पर क्लिक करने या पैसे भेजने से पहले आसान भाषा में जांचें।"
        ),
        "privacy_badge": (
            "गोपनीयता सुरक्षित: सेव या शेयर करने से पहले फ़ोन नंबर, ईमेल और "
            "4+ अंकों की संख्याएँ मास्क की जाती हैं।"
        ),
        "status_connected": "सेवा तैयार — लाइव सुरक्षा जांच चालू है।",
        "status_mock": (
            "डेमो मोड (MOCK_MODE) चालू है: लाइव AI के बिना अंतर्निर्मित सुरक्षा नियमों "
            "से मैसेज जांचे जा रहे हैं।"
        ),
        "status_offline": (
            "बैकएंड सेवा (http://127.0.0.1:8000) से संपर्क नहीं हो पा रहा है। "
            "कृपया FastAPI सर्वर चालू करके फिर से प्रयास करें।"
        ),
        "input_heading": "मैसेज की जांच करें",
        "input_caption": "नीचे पूरा मैसेज पेस्ट करें। कोई भी निजी जानकारी बिना मास्क किए सेव नहीं होती।",
        "message_label": "संदिग्ध मैसेज टेक्स्ट",
        "message_placeholder": (
            "उदाहरण: आपका बैंक खाता 123456 आज बंद हो जाएगा। "
            "KYC पूरा करने के लिए तुरंत इस लिंक पर क्लिक करें..."
        ),
        "analyze_button": "मैसेज का विश्लेषण करें",
        "clear_button": "साफ़ करें",
        "status_analyzing": "चेतावनी के संकेतों की जांच हो रही है...",
        "status_sending": "स्थानीय चेकर को सुरक्षित रूप से भेजा जा रहा है...",
        "status_done": "सुरक्षा जांच पूरी हुई।",
        "status_failed": "जांच पूरी नहीं हो सकी।",
        "toast_cleared": "इनपुट और पिछला परिणाम साफ़ कर दिया गया।",
        "toast_audio_ready": "ऑडियो सुनने के लिए तैयार है।",
        "toast_history_refreshed": "हाल की जांच सूची अपडेट हो गई।",
        "missing_input_error": "विश्लेषण से पहले कृपया कोई मैसेज पेस्ट करें।",
        "results_heading": "सुरक्षा परिणाम",
        "safe_caution": (
            "महत्वपूर्ण: कोई भी ऑटोमेटेड चेकर किसी मैसेज के 100% सुरक्षित होने की गारंटी नहीं दे सकता। "
            "कभी भी OTP, PIN या पासवर्ड साझा न करें, और पैसे या लिंक के अनुरोध की सीधे पुष्टि करें।"
        ),
        "summary_label": "आसान भाषा में सारांश",
        "red_flags_label": "पाए गए चेतावनी संकेत",
        "no_red_flags": "कोई स्पष्ट चेतावनी संकेत नहीं मिला, लेकिन कोई भी कदम उठाने से पहले पुष्टि ज़रूर करें।",
        "next_steps_label": "आपके अगले दो कदम",
        "step_label": "कदम {num}",
        "masked_preview_label": "मास्क किया गया प्रीव्यू (देखने और शेयर करने के लिए सुरक्षित)",
        "seen_count_label": "पिछले मिलान",
        "seen_count_help": (
            "इस जांच को छोड़कर, स्थानीय इतिहास में पहले कितनी बार ऐसा ही मैसेज सेव हुआ है।"
        ),
        "seen_count_zero": "यह मैसेज स्थानीय इतिहास में पहली बार देखा गया (पहले 0 बार)।",
        "seen_count_one": "ऐसा मैसेज पहले 1 बार देखा जा चुका है (इस जांच को छोड़कर)।",
        "seen_count_many": "ऐसा मैसेज पहले {count} बार देखा जा चुका है (इस जांच को छोड़कर)।",
        "source_label": "विश्लेषण स्रोत",
        "listen_share_heading": "सुनें और सुरक्षित शेयर करें",
        "audio_label": "ऑडियो पाठ",
        "audio_caption": "परिणाम, सारांश, चेतावनी संकेत और अगले कदम बोलकर सुनें।",
        "audio_button": "ऑडियो तैयार करें",
        "audio_spinner": "ऑडियो तैयार किया जा रहा है...",
        "audio_unavailable": "अभी ऑडियो उपलब्ध नहीं है। ऊपर दी गई लिखित रिपोर्ट सुरक्षित है।",
        "whatsapp_label": "WhatsApp पर शेयर करें",
        "whatsapp_note": (
            "केवल परिणाम, सारांश, अगले कदम और मास्क किया गया प्रीव्यू शेयर होगा। "
            "आपका असली मैसेज कभी शेयर नहीं होगा।"
        ),
        "whatsapp_button": "मास्क की गई चेतावनी शेयर करें",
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


def analyze_submission(
    message: str,
    language: str,
    lang_for_errors: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Send POST /analyze as multipart/form-data, omitting empty fields."""
    fields: list[tuple[str, tuple[None, str]]] = []
    cleaned_message = (message or "").strip()
    if not cleaned_message:
        return None, t(lang_for_errors, "missing_input_error")

    fields.append(("message", (None, cleaned_message)))
    if language in LANGUAGE_OPTIONS:
        fields.append(("language", (None, language)))

    try:
        response = requests.post(
            f"{BACKEND_URL}/analyze",
            files=fields,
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
            return None, f"Please provide a message to check. ({detail})"
        if response.status_code == 422:
            return None, f"The submitted message could not be processed. ({detail})"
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


def verdict_meta(verdict: str, lang: str) -> tuple[str, str, str]:
    """Return icon, dot indicator, and localized verdict label."""
    normalized = (verdict or "SKETCHY").upper()
    style = VERDICT_STYLES.get(normalized, VERDICT_STYLES["SKETCHY"])
    label = style.get(lang, style["en"])
    return style["icon"], style["dot"], label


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
    _, _, verdict_label = verdict_meta(verdict, lang)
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


WHATSAPP_TEXT: dict[str, dict[str, Any]] = {
    "en": {
        "header": "Plain-Language Scam Checker",
        "verdict_label": "Verdict",
        "verdict_descriptions": {
            "SCAM": "SCAM - Likely fraud. Do not reply, click links, or send money.",
            "SKETCHY": "SKETCHY - Suspicious message. Please verify before acting.",
            "SAFE": "SAFE - No obvious scam signs found, but stay careful.",
        },
        "summary_label": "Summary",
        "masked_preview_label": "Masked preview",
        "repeat_label": "Previous matching checks",
        "repeat_zero": "0 previous matches (first time seen).",
        "repeat_one": "1 previous match (excluding this check).",
        "repeat_many": "{count} previous matches (excluding this check).",
        "next_steps_label": "Next steps",
        "default_next_steps": [
            "Do not click unfamiliar links or share any OTP, PIN, or password.",
            "Verify directly with the official organization or a trusted family member.",
        ],
        "safe_caution": (
            "Note: No checker can guarantee a message is 100% safe. "
            "Never share an OTP, PIN, or password."
        ),
    },
    "bn": {
        "header": "সহজ ভাষায় প্রতারণা যাচাইকারী",
        "verdict_label": "ফলাফল",
        "verdict_descriptions": {
            "SCAM": "SCAM - সম্ভাব্য প্রতারণা। উত্তর দেবেন না, লিংকে ক্লিক করবেন না বা টাকা পাঠাবেন না।",
            "SKETCHY": "SKETCHY - সন্দেহজনক মেসেজ। কোনো পদক্ষেপ নেওয়ার আগে যাচাই করুন।",
            "SAFE": "SAFE - স্পষ্ট প্রতারণার লক্ষণ পাওয়া যায়নি, তবে সতর্ক থাকুন।",
        },
        "summary_label": "সারসংক্ষেপ",
        "masked_preview_label": "মাস্ক করা প্রিভিউ",
        "repeat_label": "আগের মিলের সংখ্যা",
        "repeat_zero": "আগে ০ বার দেখা গেছে (এই প্রথমবার)।",
        "repeat_one": "আগে ১ বার দেখা গেছে (এই যাচাই বাদে)।",
        "repeat_many": "আগে {count} বার দেখা গেছে (এই যাচাই বাদে)।",
        "next_steps_label": "পরবর্তী করণীয়",
        "default_next_steps": [
            "অচেনা লিংকে ক্লিক করবেন না এবং কোনো OTP, PIN বা পাসওয়ার্ড শেয়ার করবেন না।",
            "সরাসরি অফিসিয়াল সংস্থা বা বিশ্বস্ত পরিবারের সদস্যের সঙ্গে যাচাই করুন।",
        ],
        "safe_caution": (
            "দ্রষ্টব্য: কোনো যাচাইকারীই ১০০% নিরাপত্তার নিশ্চয়তা দিতে পারে না। "
            "কখনও OTP, PIN বা পাসওয়ার্ড শেয়ার করবেন না।"
        ),
    },
    "hi": {
        "header": "आसान भाषा में स्कैम चेकर",
        "verdict_label": "परिणाम",
        "verdict_descriptions": {
            "SCAM": "SCAM - संभावित धोखाधड़ी। जवाब न दें, लिंक पर क्लिक न करें और पैसे न भेजें।",
            "SKETCHY": "SKETCHY - संदिग्ध मैसेज। कोई भी कदम उठाने से पहले पुष्टि करें।",
            "SAFE": "SAFE - कोई स्पष्ट ठगी का संकेत नहीं मिला, फिर भी सावधान रहें।",
        },
        "summary_label": "सारांश",
        "masked_preview_label": "मास्क किया गया प्रीव्यू",
        "repeat_label": "पिछले मिलान",
        "repeat_zero": "पहले 0 बार देखा गया (पहली बार)।",
        "repeat_one": "पहले 1 बार देखा जा चुका है (इस जांच को छोड़कर)।",
        "repeat_many": "पहले {count} बार देखा जा चुका है (इस जांच को छोड़कर)।",
        "next_steps_label": "अगले कदम",
        "default_next_steps": [
            "अनजान लिंक पर क्लिक न करें और कोई OTP, PIN या पासवर्ड साझा न करें।",
            "सीधे आधिकारिक संस्था या किसी विश्वसनीय परिवारजन से पुष्टि करें।",
        ],
        "safe_caution": (
            "नोट: कोई भी चेकर किसी मैसेज के 100% सुरक्षित होने की गारंटी नहीं दे सकता। "
            "कभी भी OTP, PIN या पासवर्ड साझा न करें।"
        ),
    },
}


def build_whatsapp_share_url(result: dict[str, Any], lang: str) -> str:
    """Create a UTF-8 URL-encoded WhatsApp share link using ONLY masked data."""
    share_lang = lang if lang in WHATSAPP_TEXT else "en"
    copy = WHATSAPP_TEXT[share_lang]
    result_lang = str(result.get("language", share_lang)).strip().lower()
    same_language = result_lang == share_lang

    verdict = str(result.get("verdict", "SKETCHY")).upper()
    if verdict not in copy["verdict_descriptions"]:
        verdict = "SKETCHY"
    verdict_desc = str(copy["verdict_descriptions"][verdict])

    masked_preview = str(result.get("masked_preview", "")).strip()
    seen_count = max(0, int(result.get("seen_count", 0) or 0))
    if seen_count == 0:
        repeat_text = str(copy["repeat_zero"])
    elif seen_count == 1:
        repeat_text = str(copy["repeat_one"])
    else:
        repeat_text = str(copy["repeat_many"]).format(count=seen_count)

    if same_language:
        raw_summary = str(result.get("summary", "")).strip()
        next_steps = normalize_next_steps(result.get("next_steps"), share_lang)
    else:
        raw_summary = ""
        next_steps = list(copy["default_next_steps"])[:2]

    lines = [
        f"[{verdict}] {copy['header']}",
        f"{copy['verdict_label']}: {verdict_desc}",
    ]
    if raw_summary:
        lines.append(f"{copy['summary_label']}: {raw_summary}")
    if masked_preview:
        lines.append(f"{copy['masked_preview_label']}: {masked_preview}")
    lines.append(f"{copy['repeat_label']}: {repeat_text}")
    lines.append(f"{copy['next_steps_label']}:")
    lines.append(f"1. {next_steps[0]}")
    lines.append(f"2. {next_steps[1]}")
    if verdict == "SAFE":
        lines.append(str(copy["safe_caution"]))

    # Normalize line endings and exclude unsupported control characters for reliable UTF-8 sharing.
    share_text = "\n".join(line.replace("\r", " ").strip() for line in lines if line.strip())
    encoded_text = quote(share_text, safe="", encoding="utf-8")
    return f"https://wa.me/?text={encoded_text}"


def clear_all_state() -> None:
    """Reset message input, analysis results, errors, and cached audio."""
    st.session_state["message_input"] = ""
    st.session_state["pending_toast"] = "toast_cleared"
    st.session_state.pop("last_result", None)
    st.session_state.pop("last_error", None)
    st.session_state.pop("audio_cache_key", None)
    st.session_state.pop("audio_cache_bytes", None)
    st.session_state.pop("audio_cache_error", None)


def render_header(selected_lang: str) -> None:
    """Render shield branding, title, language selector, privacy badge, and health."""
    with st.container(border=True):
        top_brand, top_lang = st.columns([3, 2], vertical_alignment="center")
        with top_brand:
            st.title(f"🛡️ {t(selected_lang, 'title')}")
        with top_lang:
            st.caption("Language / ভাষা / भाषा")
            st.radio(
                "Language / ভাষা / भाषा",
                options=list(LANGUAGE_OPTIONS.keys()),
                format_func=lambda code: LANGUAGE_OPTIONS[code],
                horizontal=True,
                label_visibility="collapsed",
                key="selected_language",
            )

        active_lang = st.session_state["selected_language"]
        st.write(t(active_lang, "subtitle"))
        st.caption(f"🔒 {t(active_lang, 'privacy_badge')}")

    is_healthy, health_data, health_error = check_backend_health()
    if is_healthy and health_data is not None:
        mock_mode = bool(health_data.get("mock_mode", False))
        if not mock_mode:
            st.success(f"🟢 {t(active_lang, 'status_connected')}")
    else:
        if health_error == "connection_error":
            st.error(t(active_lang, "status_offline"))
        else:
            st.warning(f"{t(active_lang, 'status_offline')} ({health_error})")


def render_verdict_hero(
    verdict: str,
    summary: str,
    display_lang: str,
    ui_lang: str,
) -> None:
    """Render SAFE / SKETCHY / SCAM as the visual centerpiece."""
    icon, _, label = verdict_meta(verdict, display_lang)
    with st.container(border=True):
        st.caption(t(ui_lang, "results_heading"))
        st.header(f"{icon} {verdict}")
        if verdict == "SCAM":
            st.error(label)
        elif verdict == "SAFE":
            st.success(label)
            st.info(t(display_lang, "safe_caution"))
        else:
            st.warning(label)

        if summary:
            st.divider()
            st.subheader(t(ui_lang, "summary_label"))
            st.write(summary)


def render_result_section(result: dict[str, Any], ui_lang: str) -> None:
    """Display the polished safety report using native Streamlit containers."""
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
    render_verdict_hero(verdict, summary, display_lang, ui_lang)

    # Red flags section: each warning in its own readable native callout
    with st.container(border=True):
        st.subheader(f"🚩 {t(ui_lang, 'red_flags_label')}")
        if red_flags:
            for flag in red_flags:
                if verdict == "SCAM":
                    st.warning(f"⚠️ {flag}")
                else:
                    st.info(f"ℹ️ {flag}")
        else:
            st.info(t(ui_lang, "no_red_flags"))

    # Next steps: exactly two prominent numbered cards
    with st.container(border=True):
        st.subheader(f"🧭 {t(ui_lang, 'next_steps_label')}")
        step_col_1, step_col_2 = st.columns(2)
        with step_col_1:
            with st.container(border=True):
                st.caption(f"1️⃣ {t(ui_lang, 'step_label').format(num=1)}")
                st.write(f"**{next_steps[0]}**")
        with step_col_2:
            with st.container(border=True):
                st.caption(f"2️⃣ {t(ui_lang, 'step_label').format(num=2)}")
                st.write(f"**{next_steps[1]}**")

    # Repeat counter, analysis source, and masked preview
    with st.container(border=True):
        metric_col, source_col = st.columns([2, 2])
        with metric_col:
            st.metric(
                label=f"🔁 {t(ui_lang, 'seen_count_label')}",
                value=seen_count,
                help=t(ui_lang, "seen_count_help"),
            )
            st.caption(format_seen_count_text(seen_count, ui_lang))
        with source_col:
            st.caption(t(ui_lang, "source_label"))
            st.write(f"**{source.upper()}**")
            st.caption(source_desc)

        if masked_preview:
            st.divider()
            st.caption(f"🔒 {t(ui_lang, 'masked_preview_label')}")
            st.code(masked_preview, language=None)

    # Audio readout & WhatsApp sharing panel
    st.subheader(t(ui_lang, "listen_share_heading"))
    audio_col, share_col = st.columns(2)

    with audio_col:
        with st.container(border=True):
            st.write(f"**🔊 {t(ui_lang, 'audio_label')}**")
            st.caption(t(ui_lang, "audio_caption"))
            audio_script = build_audio_script(result, display_lang)
            audio_cache_key = (
                f"{verdict}|{display_lang}|{masked_preview}|{seen_count}|{summary}"
            )
            cached_key = st.session_state.get("audio_cache_key")
            cached_bytes = st.session_state.get("audio_cache_bytes")

            if st.button(
                t(ui_lang, "audio_button"),
                use_container_width=True,
                key="generate_audio_btn",
            ):
                with st.spinner(t(ui_lang, "audio_spinner")):
                    audio_bytes, tts_error = generate_tts_audio(
                        audio_script, display_lang
                    )
                if audio_bytes is not None:
                    st.session_state["audio_cache_key"] = audio_cache_key
                    st.session_state["audio_cache_bytes"] = audio_bytes
                    st.session_state["audio_cache_error"] = None
                    cached_key = audio_cache_key
                    cached_bytes = audio_bytes
                    st.toast(t(ui_lang, "toast_audio_ready"), icon="🔊")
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

    with share_col:
        with st.container(border=True):
            st.write(f"**💬 {t(ui_lang, 'whatsapp_label')}**")
            st.caption(t(ui_lang, "whatsapp_note"))
            whatsapp_url = build_whatsapp_share_url(result, ui_lang)
            st.link_button(
                t(ui_lang, "whatsapp_button"),
                url=whatsapp_url,
                use_container_width=True,
            )


def render_history_section(ui_lang: str) -> None:
    """Display polished recent masked submission cards from GET /recent."""
    st.divider()
    st.header(t(ui_lang, "history_heading"))

    ctrl_limit, ctrl_refresh = st.columns([3, 1], vertical_alignment="bottom")
    with ctrl_limit:
        limit = st.selectbox(
            t(ui_lang, "history_limit_label"),
            options=[5, 10, 20],
            index=1,
            key="history_limit",
        )
    with ctrl_refresh:
        if st.button(
            t(ui_lang, "history_refresh"),
            use_container_width=True,
            key="refresh_history_btn",
        ):
            st.toast(t(ui_lang, "toast_history_refreshed"), icon="🔄")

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
        _, dot, _ = verdict_meta(verdict, ui_lang)
        item_lang = str(item.get("language", "en"))
        lang_name = LANGUAGE_OPTIONS.get(item_lang, item_lang)
        masked_preview = str(item.get("masked_preview", "")).strip()
        seen_count = max(0, int(item.get("seen_count", 0) or 0))
        created_at = format_timestamp(item.get("created_at"))

        with st.container(border=True):
            col_title, col_time, col_repeat = st.columns(
                [2, 2, 1], vertical_alignment="center"
            )
            with col_title:
                st.write(f"**{dot} {verdict}**")
                st.caption(lang_name)
            with col_time:
                st.caption(created_at)
            with col_repeat:
                st.caption(t(ui_lang, "history_previous_matches"))
                st.write(f"**{seen_count}**")

            st.code(
                masked_preview if masked_preview else "(No preview text)",
                language=None,
            )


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

    pending_toast = st.session_state.pop("pending_toast", None)
    if pending_toast:
        st.toast(t(st.session_state["selected_language"], pending_toast), icon="🧹")

    render_header(st.session_state["selected_language"])
    selected_lang = st.session_state["selected_language"]

    # Input Panel (text-only MVP)
    with st.container(border=True):
        st.subheader(t(selected_lang, "input_heading"))
        st.caption(t(selected_lang, "input_caption"))

        message_text = st.text_area(
            label=t(selected_lang, "message_label"),
            placeholder=t(selected_lang, "message_placeholder"),
            height=200,
            key="message_input",
        )

        btn_analyze, btn_clear = st.columns([3, 1])
        with btn_analyze:
            analyze_clicked = st.button(
                f"🛡️ {t(selected_lang, 'analyze_button')}",
                type="primary",
                use_container_width=True,
                key="analyze_btn",
            )
        with btn_clear:
            st.button(
                t(selected_lang, "clear_button"),
                use_container_width=True,
                on_click=clear_all_state,
                key="clear_btn",
            )

    if analyze_clicked:
        st.session_state.pop("audio_cache_key", None)
        st.session_state.pop("audio_cache_bytes", None)
        st.session_state.pop("audio_cache_error", None)

        with st.status(t(selected_lang, "status_analyzing"), expanded=True) as status:
            st.write(t(selected_lang, "status_sending"))
            result, error = analyze_submission(
                message=message_text,
                language=selected_lang,
                lang_for_errors=selected_lang,
            )
            if error:
                status.update(
                    label=t(selected_lang, "status_failed"),
                    state="error",
                    expanded=False,
                )
                st.session_state["last_error"] = error
                st.session_state.pop("last_result", None)
            else:
                status.update(
                    label=t(selected_lang, "status_done"),
                    state="complete",
                    expanded=False,
                )
                st.session_state["last_result"] = result
                st.session_state.pop("last_error", None)
                st.toast(t(selected_lang, "status_done"), icon="✅")

    if st.session_state.get("last_error"):
        st.error(st.session_state["last_error"])

    if st.session_state.get("last_result"):
        render_result_section(st.session_state["last_result"], selected_lang)

    render_history_section(selected_lang)


if __name__ == "__main__":
    main()
