from flask import Flask, render_template, request
from urllib.parse import urlparse
import re
from difflib import SequenceMatcher
import os


# =========================================================
# FLASK APP
# =========================================================

# app.py is inside src/
# templates/ and static/ are also inside src/

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static")
)


# =========================================================
# TRUSTED / OFFICIAL DOMAINS
# =========================================================

TRUSTED_DOMAINS = {
    "amazon.com",
    "amazon.in",
    "netflix.com",
    "meesho.com",
    "meesho.io",
    "google.com",
    "microsoft.com",
    "apple.com",
    "flipkart.com",
    "walmart.com",
    "paypal.com",
    "github.com",
    "linkedin.com",
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "example.com"
}


# =========================================================
# SUSPICIOUS KEYWORDS
# =========================================================

SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "update",
    "secure",
    "security",
    "password",
    "confirm",
    "bank",
    "payment",
    "wallet",
    "unlock",
    "recover",
    "credential"
]


# =========================================================
# TRUSTED BRANDS
# =========================================================

TRUSTED_BRANDS = [
    "amazon",
    "netflix",
    "meesho",
    "google",
    "microsoft",
    "apple",
    "flipkart",
    "walmart",
    "paypal",
    "github",
    "linkedin",
    "youtube",
    "facebook",
    "instagram"
]


# =========================================================
# ANALYZE URL
# =========================================================

def analyze_url(url):

    url = url.strip()

    # Add http if scheme is missing
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname

    # ---------------------------------------------------------
    # INVALID URL
    # ---------------------------------------------------------

    if not hostname:
        return {
            "score": 100,
            "status": "PHISHING",
            "detected": [
                "Invalid URL format"
            ],
            "recommendation":
                "Do not open this URL. The URL format is invalid."
        }

    hostname = hostname.lower().strip()
    full_url = url.lower()

    # Remove www. for comparison
    clean_hostname = hostname

    if clean_hostname.startswith("www."):
        clean_hostname = clean_hostname[4:]


    # =========================================================
    # EXACT TRUSTED DOMAIN CHECK
    # =========================================================

    exact_trusted = False

    for trusted in TRUSTED_DOMAINS:

        if (
            clean_hostname == trusted
            or clean_hostname.endswith("." + trusted)
        ):
            exact_trusted = True
            break


    # =========================================================
    # TRUSTED DOMAIN = SAFE
    # =========================================================

    if exact_trusted:

        return {
            "score": 0,
            "status": "SAFE",
            "detected": [
                "Verified trusted domain"
            ],
            "recommendation":
                "The URL belongs to a trusted official domain. "
                "The URL appears safe. Still verify the website "
                "before entering sensitive information."
        }


    # =========================================================
    # UNKNOWN / UNTRUSTED DOMAIN
    # =========================================================

    detected = []
    score = 0


    # =========================================================
    # HTTPS CHECK
    # =========================================================

    if parsed.scheme.lower() != "https":

        detected.append(
            "Website does not use HTTPS"
        )

        score += 25


    # =========================================================
    # IP ADDRESS CHECK
    # =========================================================

    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"

    if re.match(ip_pattern, hostname):

        detected.append(
            "IP address used instead of domain name"
        )

        score += 60


    # =========================================================
    # PUNYCODE CHECK
    # =========================================================

    if "xn--" in hostname:

        detected.append(
            "Punycode / suspicious encoded domain detected"
        )

        score += 60


    # =========================================================
    # MULTIPLE HYPHENS
    # =========================================================

    hyphen_count = hostname.count("-")

    if hyphen_count >= 2:

        detected.append(
            "Multiple hyphens in domain"
        )

        score += 30


    # =========================================================
    # MANY SUBDOMAINS
    # =========================================================

    parts = hostname.split(".")

    if len(parts) >= 4:

        detected.append(
            "Unusually many subdomains"
        )

        score += 30


    # =========================================================
    # SUSPICIOUS KEYWORDS
    # =========================================================

    found_keywords = []

    for keyword in SUSPICIOUS_KEYWORDS:

        if keyword in full_url:
            found_keywords.append(keyword)


    if found_keywords:

        detected.append(
            "Suspicious keyword detected: "
            + ", ".join(found_keywords)
        )

        score += min(
            len(found_keywords) * 15,
            40
        )


    # =========================================================
    # BRAND IMPERSONATION DETECTION
    # =========================================================

    for brand in TRUSTED_BRANDS:

        if brand in clean_hostname:

            detected.append(
                f"Possible impersonation of trusted brand: {brand}"
            )

            score = 100
            break


    # =========================================================
    # TYPO / LOOKALIKE DOMAIN DETECTION
    # =========================================================

    domain_without_tld = clean_hostname.split(".")[0]

    for trusted in TRUSTED_DOMAINS:

        trusted_name = trusted.split(".")[0]

        similarity = SequenceMatcher(
            None,
            domain_without_tld,
            trusted_name
        ).ratio()

        if (
            clean_hostname != trusted
            and domain_without_tld != trusted_name
            and similarity >= 0.80
        ):

            detected.append(
                f"Domain looks similar to trusted website: {trusted}"
            )

            score = 100
            break


    # =========================================================
    # COMMON FAKE LOOKALIKE PATTERNS
    # =========================================================

    fake_patterns = [

        "amaz0n",
        "arnazon",
        "amazonn",

        "amazon-login",
        "amazon-verify",
        "amazon-secure",

        "netflix-login",
        "netflix-verify",

        "meesho-login",
        "meesho-verify",

        "paypal-login",
        "paypal-verify",

        "google-login",
        "google-verify",

        "facebook-login",
        "facebook-verify"
    ]


    for pattern in fake_patterns:

        if pattern in clean_hostname:

            detected.append(
                "Look-alike / impersonation domain detected"
            )

            score = 100
            break


    # =========================================================
    # @ SYMBOL TRICK
    # =========================================================

    if "@" in url:

        detected.append(
            "Suspicious @ symbol detected in URL"
        )

        score = 100


    # =========================================================
    # VERY LONG URL
    # =========================================================

    if len(url) > 120:

        detected.append(
            "Unusually long URL"
        )

        score += 20


    # =========================================================
    # UNKNOWN DOMAIN
    # =========================================================

    if not detected:

        detected.append(
            "Domain is not in the trusted-domain list"
        )

        score = 50


    # =========================================================
    # LIMIT SCORE
    # =========================================================

    score = min(score, 100)


    # =========================================================
    # STATUS
    # =========================================================

    if score >= 80:

        status = "PHISHING"

        recommendation = (
            "High risk detected. Do not enter passwords, "
            "banking details, or other sensitive information."
        )

    elif score >= 40:

        status = "SUSPICIOUS"

        recommendation = (
            "Be careful. The URL contains suspicious "
            "characteristics. Verify the website before "
            "entering sensitive information."
        )

    else:

        status = "SAFE"

        recommendation = (
            "The URL appears to have low risk. Still verify "
            "the website before entering sensitive information."
        )


    # =========================================================
    # RETURN RESULT
    # =========================================================

    return {
        "score": score,
        "status": status,
        "detected": detected,
        "recommendation": recommendation
    }


# =========================================================
# DASHBOARD ROUTE
# =========================================================

@app.route("/dashboard")
def dashboard():

    return render_template(
        "dashboard.html"
    )


# =========================================================
# LOGIN / ACCESS ROUTE
# =========================================================

@app.route("/login", methods=["POST"])
def login():

    email = request.form.get(
        "email",
        ""
    ).strip()

    password = request.form.get(
        "password",
        ""
    )

    # Demo/MVP access only.
    # Credentials are NOT stored.

    if not email:

        return render_template(
            "index.html",
            logged_in=False,
            login_error="Please enter your email.",
            result=None,
            url=""
        )

    if not password:

        return render_template(
            "index.html",
            logged_in=False,
            login_error="Please enter your password.",
            result=None,
            url=""
        )

    return render_template(
        "index.html",
        logged_in=True,
        user_email=email,
        result=None,
        url=""
    )


# =========================================================
# HOME PAGE / URL ANALYZER
# =========================================================

@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    entered_url = ""

    # ---------------------------------------------------------
    # FIRST VISIT
    # ---------------------------------------------------------

    if request.method == "GET":

        return render_template(
            "index.html",
            logged_in=False,
            result=None,
            url=""
        )


    # ---------------------------------------------------------
    # URL ANALYSIS
    # ---------------------------------------------------------

    if request.method == "POST":

        entered_url = request.form.get(
            "url",
            ""
        ).strip()

        if entered_url:

            result = analyze_url(
                entered_url
            )


    return render_template(
        "index.html",
        logged_in=True,
        user_email="",
        result=result,
        url=entered_url
    )


# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )