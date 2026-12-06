import re
from urllib.parse import urlparse

# This is an explainable starter rule engine, not a trained AI model.
# Its score is a heuristic risk indicator, not a probability or guarantee.

PATTERNS = [
    (r"\b(share|send|tell|provide)\s+(me\s+)?(your\s+)?(otp|one[- ]time password)\b", 35,
     "The message asks for an OTP. Never share an OTP with anyone."),
    (r"\b(password|pin|cvv|card number|bank details)\b", 25,
     "The message refers to sensitive login or banking information."),
    (r"\b(account (will be|is) (blocked|suspended|closed))\b", 20,
     "It uses an account-blocking warning that may pressure you to act quickly."),
    (r"\b(urgent|immediately|act now|limited time|within 24 hours)\b", 15,
     "It creates urgency or pressure to act quickly."),
    (r"\b(you (have )?won|winner|claim your prize|lottery|free gift)\b", 20,
     "It promises a prize or reward that you may not have entered to win."),
    (r"\b(registration fee|processing fee|security deposit|pay to get the job)\b", 30,
     "It asks for money in connection with a job or offer."),
    (r"\b(click here|click the link|verify now|update your account)\b", 15,
     "It encourages you to click a link or verify an account."),
    (r"\b(guaranteed job|selected for the job|no interview)\b", 15,
     "It makes a job-selection claim that should be independently verified."),
    (r"\b(gift card|crypto payment|wire transfer)\b", 20,
     "It mentions payment methods often abused in scams."),
]

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy"}
SUSPICIOUS_TLDS = {".zip", ".mov", ".click", ".top", ".xyz", ".work"}

def analyze_url(text):
    candidate = text.strip()
    if not re.match(r"^https?://", candidate, re.I):
        candidate = "http://" + candidate

    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    reasons = []
    score = 0

    if not host or "." not in host:
        reasons.append("The input does not look like a complete website address.")
        score += 20
        return score, reasons

    if parsed.scheme != "https":
        reasons.append("The URL does not use HTTPS. This alone does not prove a scam, but the connection may be less protected.")
        score += 10

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        reasons.append("The website uses an IP address instead of a typical domain name.")
        score += 25

    if host in SHORTENERS:
        reasons.append("This is a shortened URL, so the final destination is not obvious.")
        score += 20

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        reasons.append("The domain uses an extension that deserves extra checking.")
        score += 15

    if "@" in candidate:
        reasons.append("The URL contains an @ symbol, which can be used to disguise the actual destination.")
        score += 25

    if len(candidate) > 100:
        reasons.append("The URL is unusually long.")
        score += 10

    if host.count("-") >= 2:
        reasons.append("The domain contains several hyphens, which can sometimes be used in misleading addresses.")
        score += 10

    if not reasons:
        reasons.append("No obvious URL warning signs were found by these basic checks. This does not confirm that the site is safe.")

    return min(score, 100), reasons

def analyze_content(content, content_type="message"):
    text = content.strip()
    reasons = []
    score = 0

    if content_type == "url":
        score, reasons = analyze_url(text)
    else:
        lower = text.lower()
        for pattern, points, explanation in PATTERNS:
            if re.search(pattern, lower):
                score += points
                reasons.append(explanation)

        # Extra context for job-offer submissions
        if content_type == "job":
            if re.search(r"\b(job|hiring|vacancy|salary|interview|recruitment)\b", lower):
                score += 10
                reasons.append("This appears to be a recruitment-related message. Verify it using the company's official careers page.")
            if not re.search(r"\b(registration fee|processing fee|security deposit|pay to get the job)\b", lower):
                reasons.append("No job-related payment request was detected, but the employer and offer still need verification.")

        # Detect URLs embedded in messages without visiting them
        urls = re.findall(r"https?://\S+|www\.\S+", text, flags=re.I)
        if urls:
            reasons.append("The content includes a link. Do not open it until you independently verify the sender and destination.")
            score += 10

    score = min(score, 100)

    if score >= 60:
        status = "High Risk"
        advice = "Do not click links, send money, or share OTPs, passwords, or banking details. Verify through an official channel."
    elif score >= 25:
        status = "Medium Risk"
        advice = "Pause and verify the sender or offer using an official website or phone number you find independently."
    else:
        status = "Low Risk"
        advice = "No strong warning signs were detected by this basic checker. Stay cautious and verify important requests independently."

    if not reasons:
        reasons.append("No matching warning patterns were detected. Scams can use many different words and techniques.")

    return {
        "score": score,
        "status": status,
        "reasons": reasons,
        "recommendation": advice,
        "disclaimer": "This prototype uses basic rules, not a verified fraud-detection service. A low score does not prove content is safe."
    }
