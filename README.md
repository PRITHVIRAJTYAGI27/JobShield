# JobShield 🛡️ - Fake Job Offer Detection System

Fake job offers on WhatsApp, Telegram and email cost Indian students and freshers money and personal data every day.
**JobShield** lets anyone paste or *speak* a job offer and instantly see a risk score, the red flags, and what to do,
in their own language and read aloud.

## How it works

1. **Input:** paste the offer, or speak / read it aloud (**Saaras** speech to text).
2. **Language detection:** **Sarvam Language ID** identifies the language of the offer.
3. **Two independent checks:**
   - **Sarvam 105B** analyses the message like a fraud analyst (context, tone, vague details).
   - JobShield's own **rule engine** catches hard evidence: fee demands, OTP/Aadhaar/bank requests, "no interview", free e-mail domains for companies, WhatsApp/Telegram-only contact, shortened links, task/crypto jobs, urgency.
4. **Blend:** the final risk score (0-100) combines both, so a clear fee demand can never be diluted by a lenient AI answer.
5. **Output in your language:** **Sarvam Translate** converts the verdict, red flags and actions; **Bulbul** reads them aloud.

## Sarvam products used

| Step | Sarvam product | Endpoint |
|---|---|---|
| Scam analysis | **Sarvam 105B** | `POST /v1/chat/completions` |
| Voice input | **Saaras v4** | `POST /speech-to-text` |
| Detect offer language | **Language Identification** | `POST /text-lid` |
| Result in the user's language | **Sarvam Translate** | `POST /translate` |
| Read result aloud | **Bulbul** | `POST /text-to-speech` |

A "Sarvam trace" panel shows every Sarvam call made for each check and its latency.

## Run it

```bash
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Mac / Linux
pip install -r requirements.txt
copy .env.example .env         # Windows   (Mac/Linux: cp .env.example .env)
# open .env and paste your Sarvam API key
python app.py
```

Open http://localhost:5000 in Chrome or Edge. Use the "Try a scam example" chip for a quick demo.

## Deploy (optional)
Render web service: build `pip install -r requirements.txt`, start `gunicorn app:app`, env var `SARVAM_API_KEY`.

## Notes
- The API key stays on the server; it is never sent to the browser or committed.
- JobShield is a guide, not a legal verdict. If you are a victim of a job scam, call **1930** or report at cybercrime.gov.in.

## Credits
All AI in this project is provided by [Sarvam AI](https://www.sarvam.ai).
