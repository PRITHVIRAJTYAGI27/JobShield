"""JobShield - fake job offer detection, built on Sarvam AI.

Sarvam products used:
  - Sarvam 105B      (chat completions)  POST /v1/chat/completions -> scam analysis of the offer
  - Saaras v4        (speech to text)    POST /speech-to-text       -> speak or play a voice-note offer
  - Language ID      (text-lid)          POST /text-lid             -> detect the language of the offer
  - Sarvam Translate (translation)       POST /translate            -> verdict & advice in the user's language
  - Bulbul           (text to speech)    POST /text-to-speech       -> read the verdict aloud

JobShield also runs its own rule-based checks (fees, free e-mail domains, OTP requests, ...)
and blends them with the AI score, so the result never depends on one model answer alone.
"""
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory

load_dotenv()

API_KEY = os.getenv("SARVAM_API_KEY", "")
BASE = "https://api.sarvam.ai"

STT_MODEL = os.getenv("STT_MODEL", "saaras:v4")
CHAT_MODEL = os.getenv("CHAT_MODEL", "sarvam-105b")
TRANSLATE_MODEL = os.getenv("TRANSLATE_MODEL", "sarvam-translate:v1")
TTS_MODEL = os.getenv("TTS_MODEL", "bulbul:v3")
TTS_SPEAKER = os.getenv("TTS_SPEAKER", "shubh")

LANGUAGES = {
    "en-IN": "English", "hi-IN": "Hindi", "kn-IN": "Kannada", "ta-IN": "Tamil", "te-IN": "Telugu",
    "ml-IN": "Malayalam", "mr-IN": "Marathi", "bn-IN": "Bengali", "gu-IN": "Gujarati",
}

app = Flask(__name__, static_folder="static", static_url_path="/static")


class SarvamError(Exception):
    def __init__(self, product, message, status=502):
        super().__init__(message)
        self.product, self.message, self.status = product, message, status


def _headers(json_body=True):
    h = {"api-subscription-key": API_KEY}
    if json_body:
        h["Content-Type"] = "application/json"
    return h


def _post(product, url, **kwargs):
    if not API_KEY:
        raise SarvamError("setup", "SARVAM_API_KEY is missing. Put it in the .env file and restart the server.", 500)
    start = time.time()
    try:
        r = requests.post(url, timeout=90, **kwargs)
    except requests.RequestException as e:
        raise SarvamError(product, f"Could not reach Sarvam: {e}")
    ms = int((time.time() - start) * 1000)
    if r.status_code >= 400:
        print(f"[{product}] HTTP {r.status_code}: {r.text[:500]}")
        raise SarvamError(product, f"{product} returned {r.status_code}: {r.text[:300]}")
    try:
        return r.json(), ms
    except ValueError:
        raise SarvamError(product, f"{product} sent a response that is not JSON")


def clean_llm_text(text):
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S)
    text = re.sub(r"^.*?</think>", "", text, flags=re.S)
    text = re.sub(r"[*#`_]+", "", text)
    return text.strip()


def chat(system, user, max_tokens=900, temperature=0.2):
    payload = {
        "model": CHAT_MODEL,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    data, ms = _post("Sarvam 105B", f"{BASE}/v1/chat/completions", headers=_headers(), json=payload)
    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise SarvamError("Sarvam 105B", "Chat response had no message content")
    text = clean_llm_text(content)
    if not text:
        raise SarvamError("Sarvam 105B", "Chat returned an empty answer. Try again.")
    return text, ms


def translate(text, target):
    payload = {"input": text, "source_language_code": "en-IN", "target_language_code": target, "model": TRANSLATE_MODEL}
    data, ms = _post("Sarvam Translate", f"{BASE}/translate", headers=_headers(), json=payload)
    out = data.get("translated_text")
    if not out:
        raise SarvamError("Sarvam Translate", "Translate response had no translated_text")
    return out, ms


def localise_many(texts, lang):
    """Translate English strings in parallel; keep English for any that fail."""
    if lang == "en-IN" or not texts:
        return list(texts), []

    def one(t):
        try:
            out, ms = translate(t, lang)
            return out, ms, True
        except SarvamError as e:
            print("Translate failed, keeping English:", e.message)
            return t, 0, False

    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(one, texts))
    ok = [r for r in results if r[2]]
    trace = []
    if ok:
        trace.append({"product": f"Sarvam Translate x{len(ok)}", "ms": max(r[1] for r in ok)})
    if len(ok) < len(results):
        trace.append({"product": "Sarvam Translate (some lines kept in English)", "ms": 0})
    return [r[0] for r in results], trace


# ---------------------------------------------------------------- rule-based checks
FREE_MAIL = r"(gmail|yahoo|ymail|outlook|hotmail|rediffmail|protonmail|live)\.(com|in)"
RULES = [
    ("fee", 35, "Asks you to pay money (registration, training, security deposit, kit or processing fee). Real employers never charge candidates.",
     r"(registration|security|training|processing|kit|laptop|uniform|joining|verification|refundable)\s*(fee|fees|deposit|charges?|amount)|"
     r"(pay|send|transfer|deposit)\s+(rs\.?|inr|₹)\s*\d|(rs\.?|₹)\s*\d[\d,]*\s*(as|for|towards)\s+(a\s+)?(fee|deposit|registration|security)"),
    ("sensitive", 25, "Asks for OTP, bank, card, PAN or Aadhaar details before any real hiring process.",
     r"\botp\b|\bcvv\b|\batm\s*pin\b|bank\s*(account|details)|account\s*number|aadhaar|aadhar|\bpan\s*card|upi\s*pin|card\s*(number|details)"),
    ("nointerview", 20, "Claims you are selected without a proper interview or test.",
     r"no\s+interview|without\s+(an\s+)?interview|directly\s+selected|you\s+(are|have\s+been)\s+(directly\s+)?(selected|shortlisted)|selected\s+without|100%\s*(placement|selection)"),
    ("contact", 15, "Pushes you to chat only on WhatsApp or Telegram instead of an official company channel.",
     r"telegram|whatsapp\s*(us|only|number|:)|contact\s+(hr|us)\s+on\s+whatsapp|wa\.me|t\.me"),
    ("money", 15, "Promises unusually high or guaranteed earnings for easy or part-time work.",
     r"(earn|income|salary)\D{0,25}(rs\.?|₹|inr)?\s*\d{1,3}[,]?\d{3}\D{0,20}(per\s+day|daily|per\s+week|weekly)|guaranteed\s+(income|salary|job)|easy\s+(work|money|income)|"
     r"work\s+from\s+home\D{0,30}(rs\.?|₹)\s*\d|daily\s+payout|typing\s+job|data\s+entry\D{0,30}(rs\.?|₹)"),
    ("task", 20, "Describes liking, rating or 'task' jobs or crypto or investment, a very common scam pattern.",
     r"like\s+(and\s+)?(subscribe|youtube|videos?)|rate\s+(products?|hotels?)|task\s+(based|job|completion)|crypto|bitcoin|usdt|investment\s+plan|prepaid\s+task"),
    ("urgency", 10, "Creates urgency (limited seats, reply within hours, last chance).",
     r"immediately|within\s+\d+\s*(hours?|hrs?|minutes?)|limited\s+(seats|slots|vacancies)|today\s+only|last\s+chance|hurry|urgent(ly)?\s+(hiring|required)"),
    ("shortlink", 10, "Contains a shortened or suspicious link.",
     r"bit\.ly|tinyurl|cutt\.ly|rb\.gy|shorturl|goo\.gl|is\.gd|\.(xyz|top|click|work|site)\b"),
]


def rule_checks(text):
    low = text.lower()
    flags, score = [], 0
    for key, weight, msg, pat in RULES:
        if re.search(pat, low, flags=re.I):
            flags.append({"key": key, "text": msg, "weight": weight})
            score += weight
    emails = [e.rstrip(".,;:)") for e in re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", text)]
    if any(re.search(FREE_MAIL + r"$", e.split("@")[1].lower()) for e in emails) and re.search(
        r"(pvt|ltd|limited|corp|technologies|solutions|infotech|services|company|hr|careers?|recruit)", low
    ):
        flags.append({"key": "freemail", "weight": 15,
                      "text": "A company offer sent from a free e-mail address (Gmail, Yahoo, Outlook). Genuine companies use their own domain."})
        score += 15
    return flags, min(score, 100), emails


ANALYST_PROMPT = (
    "You are JobShield, a fraud analyst who protects Indian job seekers (students and freshers) from fake job offers. "
    "Analyse the job offer message. Typical scam signs: asking for money or fees, OTP/bank/Aadhaar requests, no interview, "
    "WhatsApp/Telegram-only contact, free e-mail domains for a company, unrealistic pay for easy work, urgency, "
    "vague company details, spelling mistakes, task/like/crypto jobs. Typical safe signs: official company domain, clear role and "
    "location, a proper interview process, no payment demanded. "
    "Reply in EXACTLY this plain-text format with no markdown:\n"
    "Risk: <number 0-100>\n"
    "Summary: <one clear sentence for the job seeker>\n"
    "Red flags:\n- <flag>\n- <flag>\n(at most 5 lines starting with '- '; write '- none' if there are none)\n"
    "Safe signs:\n- <sign>\n(at most 3 lines; write '- none' if there are none)\n"
    "Actions:\n- <short action>\n(3 or 4 lines)"
)


def section(text, name, stops):
    m = re.search(rf"{name}\s*:\s*\n?(.*?)(?=\n\s*(?:{'|'.join(stops)})\s*:|\Z)", text, flags=re.S | re.I)
    if not m:
        return []
    items = [re.sub(r"^\s*[-•\d.)]+\s*", "", l).strip() for l in m.group(1).splitlines() if l.strip()]
    return [i for i in items if i and i.lower() not in ("none", "none.", "n/a")]


def parse_analysis(text):
    risk = None
    m = re.search(r"Risk\s*:\s*(\d{1,3})", text, flags=re.I)
    if m:
        risk = max(0, min(100, int(m.group(1))))
    sm = re.search(r"Summary\s*:\s*(.+)", text, flags=re.I)
    return {
        "risk": risk,
        "summary": sm.group(1).strip() if sm else "",
        "red_flags": section(text, "Red flags", ["Safe signs", "Actions"])[:5],
        "safe_signs": section(text, "Safe signs", ["Actions", "Red flags"])[:3],
        "actions": section(text, "Actions", ["Red flags", "Safe signs"])[:4],
    }


def verdict_for(risk):
    if risk >= 70:
        return "SCAM"
    if risk >= 40:
        return "SUSPICIOUS"
    return "LOOKS_SAFE"


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/api/health")
def health():
    return jsonify(ok=True, key_loaded=bool(API_KEY), languages=LANGUAGES)


@app.route("/api/transcribe", methods=["POST"])
def api_transcribe():
    f = request.files.get("audio")
    if not f:
        return jsonify(error="No audio received"), 400
    audio = f.read()
    if len(audio) < 1000:
        return jsonify(error="Recording was too short. Speak for a few seconds."), 400
    mime = (f.mimetype or "audio/webm").split(";")[0]
    data, ms = _post(
        "Saaras", f"{BASE}/speech-to-text", headers=_headers(json_body=False),
        files={"file": (f.filename or "speech.webm", audio, mime)},
        data={"model": STT_MODEL, "mode": "transcribe", "language_code": "unknown"},
    )
    return jsonify(transcript=data.get("transcript", ""), detected_language=data.get("language_code"),
                   trace={"product": "Saaras v4 (speech to text)", "ms": ms})


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    body = request.get_json(silent=True) or {}
    text = (body.get("text") or "").strip()
    lang = body.get("language", "en-IN")
    if lang not in LANGUAGES:
        lang = "en-IN"
    if len(text) < 25:
        return jsonify(error="Paste the full job offer message (at least a couple of sentences)."), 400
    text = text[:4000]
    trace = []

    # 1) language detection (nice-to-have; never blocks the analysis)
    detected = None
    try:
        d, ms = _post("Language ID", f"{BASE}/text-lid", headers=_headers(), json={"input": text[:500]})
        detected = d.get("language_code")
        trace.append({"product": "Sarvam Language ID", "ms": ms})
    except SarvamError as e:
        print("Language ID skipped:", e.message)

    # 2) own rule checks
    rule_flags, rule_score, emails = rule_checks(text)

    # 3) Sarvam 105B analysis
    ai = {"risk": None, "summary": "", "red_flags": [], "safe_signs": [], "actions": []}
    raw, ms = chat(ANALYST_PROMPT, "Job offer message:\n\"\"\"\n" + text + "\n\"\"\"", 900, 0.2)
    trace.append({"product": "Sarvam 105B (analysis)", "ms": ms})
    ai = parse_analysis(raw)

    # 4) blend: the AI judges context, the rules catch hard evidence
    if ai["risk"] is None:
        risk = rule_score
    else:
        risk = round(0.6 * ai["risk"] + 0.4 * rule_score)
        if rule_score >= 35:  # a hard evidence flag (e.g. a fee demand) should not be diluted
            risk = max(risk, 55)
    risk = max(0, min(100, risk))
    verdict = verdict_for(risk)

    # 5) combine flags (rules first, then AI flags that are not duplicates)
    flags_en = [f["text"] for f in rule_flags]
    for f in ai["red_flags"]:
        if not any(f.lower()[:25] in e.lower() for e in flags_en):
            flags_en.append(f)
    flags_en = flags_en[:8]
    summary_en = ai["summary"] or ("This message shows several scam warning signs." if risk >= 40 else "No strong scam signs found, but always verify the company.")
    actions_en = ai["actions"] or [
        "Never pay any money to get a job.",
        "Verify the company on its official website and LinkedIn.",
        "Report scams at cybercrime.gov.in or call 1930.",
    ]
    safe_en = ai["safe_signs"]

    # 6) translate everything the user will read
    pack = [summary_en] + flags_en + actions_en + safe_en
    shown, t = localise_many(pack, lang)
    trace += t
    i = 0
    summary = shown[i]; i += 1
    flags = shown[i:i + len(flags_en)]; i += len(flags_en)
    actions = shown[i:i + len(actions_en)]; i += len(actions_en)
    safe = shown[i:i + len(safe_en)]

    return jsonify(
        risk=risk, verdict=verdict, ai_risk=ai["risk"], rule_score=rule_score,
        summary=summary, red_flags=flags, actions=actions, safe_signs=safe,
        emails=emails, detected_language=detected, language=lang, trace=trace,
    )


@app.route("/api/speak", methods=["POST"])
def api_speak():
    body = request.get_json(silent=True) or {}
    text = (body.get("text") or "").strip()[:2500]
    lang = body.get("language", "en-IN")
    if not text:
        return jsonify(error="Nothing to read aloud"), 400
    if lang not in LANGUAGES:
        lang = "en-IN"
    payload = {"text": text, "language_code": lang, "model": TTS_MODEL, "speaker": TTS_SPEAKER}
    data, ms = _post("Bulbul", f"{BASE}/text-to-speech", headers=_headers(), json=payload)
    audios = data.get("audios") or []
    if not audios:
        raise SarvamError("Bulbul", "Text to speech returned no audio")
    return jsonify(audio=audios[0], mime="audio/wav", trace={"product": "Bulbul (text to speech)", "ms": ms})


@app.errorhandler(SarvamError)
def handle_sarvam_error(e):
    return jsonify(error=e.message, product=e.product), e.status


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    print(f"JobShield running at http://localhost:{port}  (API key loaded: {bool(API_KEY)})")
    app.run(host="127.0.0.1", port=port, debug=False)
