from flask import Flask, render_template, request
from urllib.parse import urlparse
from difflib import SequenceMatcher
import os
import re

# =========================================================
# FLASK APP
# =========================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static")
)

# These domains are used only as a familiarity signal.
# A domain on this list is NOT guaranteed to be safe.
TRUSTED_DOMAINS = {
    "amazon.com", "amazon.in", "netflix.com", "meesho.com",
    "meesho.io", "google.com", "microsoft.com", "apple.com",
    "flipkart.com", "walmart.com", "paypal.com", "github.com",
    "linkedin.com", "youtube.com", "facebook.com", "instagram.com"
}

TRUSTED_BRANDS = [
    "amazon", "netflix", "meesho", "google", "microsoft",
    "apple", "flipkart", "walmart", "paypal", "github",
    "linkedin", "youtube", "facebook", "instagram"
]

SUSPICIOUS_KEYWORDS = [
    "urgent", "immediately", "verify", "verification", "password",
    "account suspended", "suspended account", "confirm your account",
    "click here", "update your account", "bank details", " otp ",
    "one time password", " prize ", "winner", "won a prize",
    "claim now", "limited time", "payment failed", "refund",
    "gift card", "login", "signin", "credential", "unlock account"
]

URL_PATTERN = re.compile(
    r'(?i)\b(?:https?://|www\.)[^\s<>"\']+|'
    r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
    r'[a-z]{2,}(?:/[^\s<>"\']*)?'
)
EMAIL_PATTERN = re.compile(r"^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$", re.I)


def make_result(score, detected, summary, recommendation, status=None):
    """Create a consistent result dictionary for the existing template."""
    score = max(0, min(int(score), 100))
    if status is None:
        if score >= 70:
            status = "PHISHING"
        elif score >= 30:
            status = "SUSPICIOUS"
        else:
            status = "SAFE"

    if not detected:
        detected = ["No obvious warning signs found by these basic checks"]

    return {
        "score": score,
        "status": status,
        "detected": detected,
        "reasons": detected,
        "summary": summary,
        "recommendation": recommendation
    }


def normalize_url(value):
    value = value.strip().strip(".,;:!?()[]{}<>")
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value
    return value


def analyze_url(value):
    """Basic, offline URL checks. This does not visit the website."""
    normalized = normalize_url(value)
    parsed = urlparse(normalized)
    hostname = parsed.hostname

    if not hostname or "." not in hostname:
        return make_result(
            75, ["Invalid or incomplete website address"],
            "The input does not look like a complete website URL.",
            "Check the spelling and enter a complete website address."
        )

    hostname = hostname.lower().rstrip(".")
    full_url = normalized.lower()
    score = 0
    reasons = []

    if parsed.scheme.lower() != "https":
        score += 15
        reasons.append("The link does not use HTTPS")

    if "@" in parsed.netloc:
        score += 70
        reasons.append("The URL contains an @ symbol in its address section")

    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", hostname):
        score += 45
        reasons.append("The website uses an IP address instead of a domain name")

    if "xn--" in hostname:
        score += 45
        reasons.append("The domain contains encoded characters (punycode)")

    if hostname.count("-") >= 2:
        score += 15
        reasons.append("The domain contains several hyphens")

    if len(hostname.split(".")) >= 4:
        score += 15
        reasons.append("The domain has an unusually large number of subdomains")

    keyword_hits = sorted({word for word in [
        "login", "signin", "verify", "verification", "account",
        "password", "secure", "bank", "payment", "wallet",
        "recover", "credential", "confirm", "update"
    ] if word in full_url})
    if keyword_hits:
        score += min(10 * len(keyword_hits), 25)
        reasons.append("The URL contains sensitive-action words: " + ", ".join(keyword_hits))

    # Detect brand names used in a different domain, e.g. brand-login.example.
    for brand in TRUSTED_BRANDS:
        if brand in hostname:
            matching_domain = any(
                hostname == domain or hostname.endswith("." + domain)
                for domain in TRUSTED_DOMAINS
                if domain.startswith(brand + ".")
            )
            if not matching_domain:
                score += 45
                reasons.append("The domain contains a known brand name but does not match its listed official domain")
                break

    # Similar-looking domain check.
    first_label = hostname.split(".")[0]
    for domain in TRUSTED_DOMAINS:
        trusted_label = domain.split(".")[0]
        similarity = SequenceMatcher(None, first_label, trusted_label).ratio()
        if first_label != trusted_label and similarity >= 0.84:
            score += 45
            reasons.append("The domain looks similar to a known website: " + domain)
            break

    if len(normalized) > 120:
        score += 10
        reasons.append("The URL is unusually long")

    if not reasons:
        reasons.append("No obvious URL warning signs were found by the basic checks")

    score = min(score, 100)
    if score >= 70:
        return make_result(
            score, reasons,
            "This URL has several strong warning signs.",
            "Avoid opening it and do not enter passwords, OTPs, or payment details."
        )
    if score >= 30:
        return make_result(
            score, reasons,
            "This URL has some characteristics that need checking.",
            "Verify the exact domain using an independent, trusted source before using it."
        )

    # A low score means no obvious warning signs, not a guarantee of safety.
    return make_result(
        score, reasons,
        "The basic checks found few warning signs. This does not prove the website is safe.",
        "Check the domain carefully and avoid entering sensitive information if you are unsure."
    )


def extract_urls(text):
    return [match.group(0).rstrip(".,;:!?)]}") for match in URL_PATTERN.finditer(text)]


def analyze_message(value, input_type):
    """Basic text/email/SMS indicators; no message is declared certainly safe."""
    lower = value.lower()
    reasons = []
    score = 0

    keyword_hits = [word.strip() for word in SUSPICIOUS_KEYWORDS if word in lower]
    if keyword_hits:
        score += min(15 * len(set(keyword_hits)), 45)
        reasons.append("Possible scam or urgency wording: " + ", ".join(sorted(set(keyword_hits))))

    urls = extract_urls(value)
    if urls:
        reasons.append(f"The message contains {len(urls)} web link(s)")
        for link in urls[:3]:
            url_result = analyze_url(link)
            if url_result["score"] >= 30:
                score += min(25, url_result["score"] // 2)
                reasons.append("A link in the message has warning signs: " + link)

    if re.search(r"\b(otp|one time password|password|pin)\b", lower) and re.search(
        r"\b(send|share|reply|provide|enter)\b", lower
    ):
        score += 35
        reasons.append("The message appears to ask the recipient to share a secret code or password")

    if re.search(r"\b(prize|winner|won|lottery|free gift)\b", lower) and re.search(
        r"\b(claim|pay|fee|click|register)\b", lower
    ):
        score += 25
        reasons.append("The message combines a prize claim with an action or payment request")

    if input_type == "EMAIL":
        addresses = re.findall(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", value, re.I)
        if addresses:
            reasons.append("Email address or sender text was found; address alone cannot prove sender identity")
        if not urls and not keyword_hits:
            reasons.append("No obvious message warning signs found; sender authenticity has not been verified")

    if not reasons:
        reasons.append("No obvious warning signs were found by these basic text checks")

    score = min(score, 100)
    if score >= 70:
        return make_result(
            score, reasons,
            f"This {input_type.lower()} contains multiple strong warning signs.",
            "Do not click its links or share passwords, OTPs, banking details, or personal information."
        )
    if score >= 30:
        return make_result(
            score, reasons,
            f"This {input_type.lower()} contains some suspicious indicators.",
            "Verify the sender through an official channel before responding or opening links."
        )
    return make_result(
        score, reasons,
        f"The basic checks found few warning signs in this {input_type.lower()}. This is not proof that it is genuine.",
        "Confirm the sender and context independently. Never share passwords or OTPs."
    )


def detect_input_type(value, selected_type="AUTO"):
    """Choose URL, EMAIL, SMS or TEXT. A user can also select a type."""
    selected_type = (selected_type or "AUTO").upper()
    if selected_type in {"URL", "EMAIL", "SMS", "TEXT"}:
        return selected_type

    stripped = value.strip()
    if EMAIL_PATTERN.fullmatch(stripped) or (
        "@" in stripped and ("\n" in stripped or "subject:" in stripped.lower())
    ):
        return "EMAIL"

    urls = extract_urls(stripped)
    if urls and len(urls) == 1 and urls[0].strip().rstrip("/") in stripped.strip().rstrip("/"):
        # Treat a URL-only input as a URL; messages containing links remain text.
        without_url = URL_PATTERN.sub("", stripped).strip(" \t\r\n.,;:!?")
        if not without_url:
            return "URL"

    if re.search(r"\b(otp|sms|text message|dear customer|claim|winner)\b", stripped, re.I):
        return "SMS"
    return "TEXT"


# =========================================================
# DASHBOARD ROUTE
# =========================================================

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")


# =========================================================
# LOGIN / ACCESS ROUTE
# =========================================================

@app.route("/login", methods=["POST"])
def login():
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")

    # Demo access only. Do not use this as real authentication.
    # Credentials are not stored.
    if not email:
        return render_template(
            "index.html", logged_in=False,
            login_error="Please enter your email.",
            result=None, url="", input_type="AUTO"
        )

    if not password:
        return render_template(
            "index.html", logged_in=False,
            login_error="Please enter your password.",
            result=None, url="", input_type="AUTO"
        )

    return render_template(
        "index.html", logged_in=True,
        user_email=email, result=None, url="", input_type="AUTO"
    )


# =========================================================
# HOME PAGE / MULTI-INPUT ANALYZER
# =========================================================

@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "GET":
        return render_template(
            "index.html",
            logged_in=False,
            result=None,
            url="",
            input_type="AUTO"
        )

    # Keep the old field name "url" so the current form continues to submit.
    # Newer templates may submit "input_text" or "content".
    entered_input = (
        request.form.get("input_text", "").strip()
        or request.form.get("content", "").strip()
        or request.form.get("message", "").strip()
        or request.form.get("url", "").strip()
        or request.form.get("email", "").strip()
    )
    selected_type = request.form.get("input_type", "AUTO")
    result = None
    detected_type = detect_input_type(entered_input, selected_type) if entered_input else "AUTO"

    if entered_input:
        if detected_type == "URL":
            result = analyze_url(entered_input)
        elif detected_type == "EMAIL":
            result = analyze_message(entered_input, "EMAIL")
        elif detected_type == "SMS":
            result = analyze_message(entered_input, "SMS")
        else:
            result = analyze_message(entered_input, "TEXT")
    else:
        result = make_result(
            0, ["No input was provided"],
            "Please enter a URL, email, SMS, or text to analyze.",
            "Enter content in the input box and try again.",
            status="SUSPICIOUS"
        )

    return render_template(
        "index.html",
        logged_in=True,
        user_email="",
        result=result,
        url=entered_input,          # keeps compatibility with the old template
        input_value=entered_input,
        input_type=detected_type
    )


# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
