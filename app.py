from flask import (
    Flask,
    render_template,
    request,
    jsonify
)

import re
import sqlite3

from datetime import datetime

from urllib.parse import urlparse


# =========================================================
# APPLICATION CONFIGURATION
# =========================================================

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

DATABASE = "phishguard.db"


# =========================================================
# SECURITY HEADERS
# =========================================================

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "SAMEORIGIN"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    return response


# =========================================================
# DATABASE
# =========================================================

def get_db_connection():

    connection = sqlite3.connect(DATABASE)

    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    connection = get_db_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_type TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            status TEXT NOT NULL,
            message TEXT,
            recommendation TEXT,
            content TEXT,
            sender TEXT,
            reply_to TEXT,
            subject TEXT,
            findings TEXT,
            created_at TEXT NOT NULL
        )
    """)

    connection.commit()

    connection.close()


# =========================================================
# DETECTION DATA
# =========================================================

URGENCY_PHRASES = [
    "act now",
    "immediately",
    "urgent action required",
    "within 24 hours",
    "within 48 hours",
    "expires today",
    "last chance",
    "final warning",
    "respond immediately",
    "as soon as possible"
]


THREAT_PHRASES = [
    "account suspended",
    "account locked",
    "account disabled",
    "access will be revoked",
    "your account will be closed",
    "legal action",
    "your account has been blocked",
    "avoid suspension",
    "avoid account closure"
]


CREDENTIAL_PHRASES = [
    "enter your password",
    "provide your password",
    "confirm your password",
    "verify your password",
    "submit your password",
    "enter your username and password",
    "login credentials",
    "provide your login details",
    "verify your login details",
    "enter your otp",
    "provide your otp",
    "verification code"
]


SENSITIVE_INFORMATION_PHRASES = [
    "bank account number",
    "credit card number",
    "debit card number",
    "social security number",
    "personal banking information",
    "security code",
    "card details"
]


REWARD_PHRASES = [
    "you have won",
    "claim your prize",
    "claim your reward",
    "congratulations you won",
    "lottery winner",
    "free money"
]


SUSPICIOUS_URL_WORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "password",
    "confirm",
    "signin",
    "credential",
    "authenticate"
]


SUSPICIOUS_DOMAIN_WORDS = [
    "-login",
    "-secure",
    "-security",
    "-verify",
    "-account",
    "-support",
    "-update",
    "-signin",
    "-password"
]


URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "shorturl.at"
]


KNOWN_BRANDS = {

    "paypal": [
        "paypal.com"
    ],

    "microsoft": [
        "microsoft.com",
        "microsoftonline.com",
        "office.com",
        "live.com"
    ],

    "google": [
        "google.com",
        "googleusercontent.com",
        "gmail.com"
    ],

    "amazon": [
        "amazon.com"
    ],

    "apple": [
        "apple.com",
        "icloud.com"
    ],

    "facebook": [
        "facebook.com",
        "fb.com"
    ],

    "instagram": [
        "instagram.com"
    ],

    "netflix": [
        "netflix.com"
    ],

    "linkedin": [
        "linkedin.com"
    ]
}


LOOKALIKE_PATTERNS = {

    "paypa1": "paypal",
    "paypai": "paypal",

    "micros0ft": "microsoft",
    "micr0soft": "microsoft",

    "g00gle": "google",
    "goog1e": "google",

    "amaz0n": "amazon",
    "arnazon": "amazon",

    "faceb00k": "facebook",

    "app1e": "apple",

    "netf1ix": "netflix"
}


FREE_EMAIL_DOMAINS = [
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "proton.me",
    "protonmail.com",
    "icloud.com"
]


# =========================================================
# GENERAL HELPERS
# =========================================================

def find_matches(text, phrases):

    matches = []

    text_lower = text.lower()

    for phrase in phrases:

        if phrase.lower() in text_lower:

            matches.append(phrase)

    return matches


def extract_urls(text):

    return re.findall(
        r"https?://[^\s<>()]+|www\.[^\s<>()]+",
        text,
        re.IGNORECASE
    )


def clean_url(url):

    return url.rstrip(
        ".,!?;:)]}>\"'"
    )


def get_domain(email):

    if "@" not in email:

        return ""

    return email.split("@")[-1].lower().strip()


def normalize_domain(domain):

    domain = domain.lower().strip()

    if domain.startswith("www."):

        domain = domain[4:]

    return domain


def is_ip_address(domain):

    return bool(
        re.fullmatch(
            r"\d{1,3}(\.\d{1,3}){3}",
            domain
        )
    )


def is_official_domain(domain, official_domains):

    domain = normalize_domain(domain)

    for official in official_domains:

        if (
            domain == official
            or domain.endswith("." + official)
        ):

            return True

    return False


def remove_duplicate_findings(findings):

    unique_findings = []

    seen = set()

    for finding in findings:

        if finding not in seen:

            unique_findings.append(finding)

            seen.add(finding)

    return unique_findings


# =========================================================
# DOMAIN ANALYSIS
# =========================================================

def analyze_domain(domain):

    score = 0

    findings = []

    domain = normalize_domain(domain)

    if not domain:

        return score, findings


    # -----------------------------------------------------
    # Lookalike domain detection
    # -----------------------------------------------------

    for suspicious, legitimate in LOOKALIKE_PATTERNS.items():

        if suspicious in domain:

            score += 35

            findings.append(
                f"Possible lookalike domain detected: "
                f"'{suspicious}' resembles '{legitimate}'."
            )

            break


    # -----------------------------------------------------
    # Brand impersonation detection
    # -----------------------------------------------------

    for brand, official_domains in KNOWN_BRANDS.items():

        if brand in domain:

            if not is_official_domain(
                domain,
                official_domains
            ):

                score += 25

                findings.append(
                    f"Possible brand impersonation: "
                    f"'{brand}' appears in a domain "
                    f"that is not recognized as official."
                )

            break


    # -----------------------------------------------------
    # Suspicious domain keywords
    # -----------------------------------------------------

    suspicious_pattern_found = False

    for pattern in SUSPICIOUS_DOMAIN_WORDS:

        if pattern in domain:

            score += 8

            findings.append(
                f"Domain contains a suspicious "
                f"pattern: '{pattern}'."
            )

            suspicious_pattern_found = True

            break


    # -----------------------------------------------------
    # Excessive hyphens
    # -----------------------------------------------------

    if domain.count("-") >= 3:

        score += 10

        findings.append(
            "Domain contains an unusually high "
            "number of hyphens."
        )


    # -----------------------------------------------------
    # Excessive subdomains
    # -----------------------------------------------------

    parts = domain.split(".")

    if len(parts) >= 5:

        score += 12

        findings.append(
            "Domain contains an unusually large "
            "number of subdomain levels."
        )

    elif len(parts) == 4:

        score += 6

        findings.append(
            "Domain contains multiple subdomain levels."
        )


    # -----------------------------------------------------
    # Excessive numbers
    # -----------------------------------------------------

    digit_count = sum(
        character.isdigit()
        for character in domain
    )

    if digit_count >= 4:

        score += 10

        findings.append(
            "Domain contains an unusual number "
            "of numeric characters."
        )


    # Prevent one domain from dominating the score
    score = min(score, 55)

    return score, findings


# =========================================================
# URL ANALYSIS
# =========================================================

def analyze_urls(urls):

    total_score = 0

    findings = []

    analyzed_domains = set()


    for original_url in urls:

        url = clean_url(original_url)


        if not url.startswith(
            ("http://", "https://")
        ):

            parsed_url = urlparse(
                "http://" + url
            )

        else:

            parsed_url = urlparse(url)


        domain = parsed_url.hostname or ""

        domain = normalize_domain(domain)


        url_score = 0


        # -------------------------------------------------
        # HTTP instead of HTTPS
        # -------------------------------------------------

        if parsed_url.scheme == "http":

            url_score += 5

            findings.append(
                "URL uses HTTP instead of HTTPS."
            )


        # -------------------------------------------------
        # IP address instead of normal domain
        # -------------------------------------------------

        if is_ip_address(domain):

            url_score += 25

            findings.append(
                "URL uses an IP address instead "
                "of a normal domain name."
            )


        # -------------------------------------------------
        # URL shortening service
        # -------------------------------------------------

        if domain in URL_SHORTENERS:

            url_score += 12

            findings.append(
                "URL uses a shortening service, "
                "which hides the final destination."
            )


        # -------------------------------------------------
        # @ symbol trick
        # -------------------------------------------------

        if "@" in url:

            url_score += 15

            findings.append(
                "URL contains '@', which can be "
                "used to disguise the real destination."
            )


        # -------------------------------------------------
        # Suspicious keywords in URL path
        # -------------------------------------------------

        url_lower = url.lower()

        keyword_matches = find_matches(
            url_lower,
            SUSPICIOUS_URL_WORDS
        )

        if len(keyword_matches) >= 3:

            url_score += 12

            findings.append(
                "URL contains multiple keywords "
                "commonly associated with login "
                "or account verification pages."
            )

        elif len(keyword_matches) >= 1:

            url_score += 4

            findings.append(
                f"URL contains a sensitive keyword: "
                f"'{keyword_matches[0]}'."
            )


        # -------------------------------------------------
        # Very long URL
        # -------------------------------------------------

        if len(url) > 150:

            url_score += 8

            findings.append(
                "URL is unusually long, which can "
                "be used to hide suspicious content."
            )


        # -------------------------------------------------
        # Domain analysis
        # -------------------------------------------------

        if domain and domain not in analyzed_domains:

            domain_score, domain_findings = (
                analyze_domain(domain)
            )

            url_score += domain_score

            findings.extend(domain_findings)

            analyzed_domains.add(domain)


        # Prevent one URL from creating an extreme score
        url_score = min(url_score, 70)

        total_score += url_score


    # Multiple URLs should not endlessly inflate score
    total_score = min(total_score, 80)

    return total_score, findings


# =========================================================
# EMAIL HEADER ANALYSIS
# =========================================================

def analyze_email_headers(
    sender,
    reply_to,
    subject
):

    score = 0

    findings = []


    sender = sender.strip().lower()

    reply_to = reply_to.strip().lower()

    subject = subject.strip()


    # -----------------------------------------------------
    # Sender validation
    # -----------------------------------------------------

    if sender:

        if "@" not in sender:

            score += 15

            findings.append(
                "Sender does not appear to contain "
                "a valid email address."
            )

        else:

            sender_domain = get_domain(sender)


            # Check organization impersonation through
            # consumer email providers
            for brand in KNOWN_BRANDS:

                if brand in sender:

                    if sender_domain in FREE_EMAIL_DOMAINS:

                        score += 20

                        findings.append(
                            "Sender appears to claim association "
                            f"with '{brand}' while using a "
                            "consumer email provider."
                        )

                    break


            domain_score, domain_findings = (
                analyze_domain(sender_domain)
            )

            score += domain_score

            findings.extend(domain_findings)


    # -----------------------------------------------------
    # Reply-To mismatch
    # -----------------------------------------------------

    if sender and reply_to:

        sender_domain = get_domain(sender)

        reply_domain = get_domain(reply_to)


        if (
            sender_domain
            and reply_domain
            and sender_domain != reply_domain
        ):

            score += 25

            findings.append(
                "Sender and Reply-To domains do not match."
            )


    # -----------------------------------------------------
    # Suspicious subject pressure
    # -----------------------------------------------------

    subject_lower = subject.lower()

    urgency_matches = find_matches(
        subject_lower,
        URGENCY_PHRASES
    )

    threat_matches = find_matches(
        subject_lower,
        THREAT_PHRASES
    )

    if urgency_matches:

        score += 5

        findings.append(
            "Urgency language detected in the subject."
        )


    if threat_matches:

        score += 8

        findings.append(
            "Threatening or account-pressure "
            "language detected in the subject."
        )


    # Header score cap
    score = min(score, 60)

    return score, findings


# =========================================================
# EMAIL BODY ANALYSIS
# =========================================================

def analyze_email_body(content):

    score = 0

    findings = []

    text = content.lower()


    # -----------------------------------------------------
    # Urgency analysis
    # -----------------------------------------------------

    urgency_matches = find_matches(
        text,
        URGENCY_PHRASES
    )

    if len(urgency_matches) >= 2:

        score += 10

        findings.append(
            "Multiple urgency phrases were detected."
        )

    elif urgency_matches:

        score += 5

        findings.append(
            "Urgency language detected."
        )


    # -----------------------------------------------------
    # Threat and pressure analysis
    # -----------------------------------------------------

    threat_matches = find_matches(
        text,
        THREAT_PHRASES
    )

    if threat_matches:

        score += 10

        findings.append(
            "Threatening or account-pressure "
            "language detected."
        )


    # -----------------------------------------------------
    # Credential request analysis
    # -----------------------------------------------------

    credential_matches = find_matches(
        text,
        CREDENTIAL_PHRASES
    )

    if credential_matches:

        score += 20

        findings.append(
            "Possible request for login credentials "
            "or authentication information detected."
        )


    # -----------------------------------------------------
    # Sensitive information analysis
    # -----------------------------------------------------

    sensitive_matches = find_matches(
        text,
        SENSITIVE_INFORMATION_PHRASES
    )

    if sensitive_matches:

        score += 15

        findings.append(
            "Possible request for sensitive "
            "financial or personal information detected."
        )


    # -----------------------------------------------------
    # Reward or prize scam analysis
    # -----------------------------------------------------

    reward_matches = find_matches(
        text,
        REWARD_PHRASES
    )

    if reward_matches:

        score += 12

        findings.append(
            "Prize, reward, or unexpected winnings "
            "language detected."
        )


    # -----------------------------------------------------
    # URLs inside email
    # -----------------------------------------------------

    urls = extract_urls(content)

    if urls:

        url_score, url_findings = analyze_urls(urls)

        # URLs contribute, but do not overwhelm
        score += min(url_score, 35)

        findings.extend(url_findings)


    # -----------------------------------------------------
    # Strong phishing combinations
    # -----------------------------------------------------

    if urgency_matches and credential_matches:

        score += 12

        findings.append(
            "High-risk combination detected: urgency "
            "combined with a request for credentials."
        )


    if threat_matches and credential_matches:

        score += 12

        findings.append(
            "High-risk combination detected: account "
            "pressure combined with a credential request."
        )


    if reward_matches and sensitive_matches:

        score += 10

        findings.append(
            "High-risk combination detected: reward "
            "claim combined with a request for sensitive information."
        )


    # Prevent keyword accumulation from reaching
    # unrealistic scores
    score = min(score, 80)

    return score, findings
# =========================================================
# RISK CLASSIFICATION
# =========================================================

def classify_risk(score):

    score = max(
        0,
        min(100, int(score))
    )


    if score >= 80:

        return (
            "Critical Risk",
            "🚨",
            "Multiple strong phishing indicators were detected.",
            "Do not click links, open attachments, reply to the sender, "
            "or provide personal information. Report the content "
            "through a trusted security channel."
        )


    if score >= 60:

        return (
            "High Risk",
            "🔴",
            "Several strong suspicious indicators were detected.",
            "Treat this content as potentially malicious. Do not interact "
            "with links or provide sensitive information until the sender "
            "and destination have been independently verified."
        )


    if score >= 35:

        return (
            "Medium Risk",
            "🟠",
            "Some suspicious indicators were detected.",
            "Proceed carefully. Verify the sender and destination through "
            "an independent and trusted channel before taking action."
        )


    if score >= 15:

        return (
            "Low Risk",
            "🟡",
            "A small number of suspicious indicators were detected.",
            "No immediate strong phishing pattern was identified, but you "
            "should still use normal security caution."
        )


    return (
        "Very Low Risk",
        "🟢",
        "No major phishing indicators were detected.",
        "The content appears to have a low level of suspicious activity. "
        "However, automated analysis cannot guarantee that any content "
        "is completely safe."
    )


# =========================================================
# SAVE SCAN
# =========================================================

def save_scan(
    analysis_type,
    risk_score,
    status,
    message,
    recommendation,
    content,
    sender,
    reply_to,
    subject,
    findings
):

    connection = get_db_connection()


    cursor = connection.execute(
        """
        INSERT INTO scans (
            analysis_type,
            risk_score,
            status,
            message,
            recommendation,
            content,
            sender,
            reply_to,
            subject,
            findings,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            analysis_type,
            risk_score,
            status,
            message,
            recommendation,
            content,
            sender,
            reply_to,
            subject,
            "\n".join(findings),
            datetime.utcnow().isoformat()
        )
    )


    connection.commit()

    scan_id = cursor.lastrowid

    connection.close()

    return scan_id


# =========================================================
# HOME PAGE
# =========================================================

@app.route("/")
def index():

    return render_template(
        "index.html"
    )


# =========================================================
# ANALYZE ENDPOINT
# =========================================================

@app.route(
    "/analyze",
    methods=["POST"]
)
def analyze():

    data = request.get_json(
        silent=True
    )


    if not isinstance(data, dict):

        return jsonify({
            "message":
                "Invalid request data."
        }), 400


    analysis_type = str(
        data.get(
            "type",
            "url"
        )
    ).lower().strip()


    if analysis_type not in [
        "url",
        "email"
    ]:

        return jsonify({
            "message":
                "Unsupported analysis type."
        }), 400


    sender = str(
        data.get(
            "sender",
            ""
        )
    ).strip()


    reply_to = str(
        data.get(
            "reply_to",
            ""
        )
    ).strip()


    subject = str(
        data.get(
            "subject",
            ""
        )
    ).strip()


    content = str(
        data.get(
            "content",
            ""
        )
    ).strip()


    if not content:

        return jsonify({
            "message":
                "No content was provided for analysis."
        }), 400


    # -----------------------------------------------------
    # URL ANALYSIS
    # -----------------------------------------------------

    if analysis_type == "url":

        urls = extract_urls(content)


        if not urls:

            urls = [
                content
            ]


        score, findings = analyze_urls(
            urls
        )


    # -----------------------------------------------------
    # EMAIL ANALYSIS
    # -----------------------------------------------------

    else:

        header_score, header_findings = (
            analyze_email_headers(
                sender,
                reply_to,
                subject
            )
        )


        body_score, body_findings = (
            analyze_email_body(
                content
            )
        )


        score = (
            header_score
            + body_score
        )


        findings = (
            header_findings
            + body_findings
        )


    # -----------------------------------------------------
    # CLEAN RESULTS
    # -----------------------------------------------------

    findings = remove_duplicate_findings(
        findings
    )


    score = max(
        0,
        min(
            100,
            int(score)
        )
    )


    status, icon, message, recommendation = (
        classify_risk(score)
    )


    # -----------------------------------------------------
    # SAVE RESULT
    # -----------------------------------------------------

    scan_id = save_scan(
        analysis_type,
        score,
        status,
        message,
        recommendation,
        content,
        sender,
        reply_to,
        subject,
        findings
    )


    return jsonify({

        "success": True,

        "scan_id": scan_id,

        "analysis_type":
            analysis_type,

        "risk_score":
            score,

        "status":
            status,

        "icon":
            icon,

        "message":
            message,

        "recommendation":
            recommendation,

        "findings":
            findings
    })


# =========================================================
# HISTORY ENDPOINT
# =========================================================

@app.route(
    "/history",
    methods=["GET"]
)
def history():

    connection = get_db_connection()


    rows = connection.execute(
        """
        SELECT
            id,
            analysis_type,
            risk_score,
            status,
            created_at
        FROM scans
        ORDER BY id DESC
        LIMIT 50
        """
    ).fetchall()


    connection.close()


    results = []


    for row in rows:

        results.append({

            "id":
                row["id"],

            "analysis_type":
                row["analysis_type"],

            "risk_score":
                row["risk_score"],

            "status":
                row["status"],

            "created_at":
                row["created_at"]
        })


    return jsonify(results)


# =========================================================
# INDIVIDUAL SCAN DETAILS
# =========================================================

@app.route(
    "/history/<int:scan_id>",
    methods=["GET"]
)
def scan_details(scan_id):

    connection = get_db_connection()


    row = connection.execute(
        """
        SELECT *
        FROM scans
        WHERE id = ?
        """,
        (scan_id,)
    ).fetchone()


    connection.close()


    if row is None:

        return jsonify({
            "message":
                "Scan not found."
        }), 404


    findings = []


    if row["findings"]:

        findings = [
            item
            for item in row["findings"].split("\n")
            if item.strip()
        ]


    status = row["status"]


    icon_map = {

        "Critical Risk": "🚨",
        "High Risk": "🔴",
        "Medium Risk": "🟠",
        "Low Risk": "🟡",
        "Very Low Risk": "🟢"
    }


    icon = icon_map.get(
        status,
        "🔎"
    )


    return jsonify({

        "id":
            row["id"],

        "analysis_type":
            row["analysis_type"],

        "risk_score":
            row["risk_score"],

        "status":
            status,

        "icon":
            icon,

        "message":
            row["message"],

        "recommendation":
            row["recommendation"],

        "content":
            row["content"],

        "sender":
            row["sender"],

        "reply_to":
            row["reply_to"],

        "subject":
            row["subject"],

        "findings":
            findings,

        "created_at":
            row["created_at"]
    })


# =========================================================
# STATISTICS ENDPOINT
# =========================================================

@app.route(
    "/statistics",
    methods=["GET"]
)
def statistics():

    connection = get_db_connection()


    total = connection.execute(
        """
        SELECT COUNT(*)
        FROM scans
        """
    ).fetchone()[0]


    high_risk = connection.execute(
        """
        SELECT COUNT(*)
        FROM scans
        WHERE status = 'High Risk'
        """
    ).fetchone()[0]


    critical_risk = connection.execute(
        """
        SELECT COUNT(*)
        FROM scans
        WHERE status = 'Critical Risk'
        """
    ).fetchone()[0]


    medium_risk = connection.execute(
        """
        SELECT COUNT(*)
        FROM scans
        WHERE status = 'Medium Risk'
        """
    ).fetchone()[0]


    low_risk = connection.execute(
        """
        SELECT COUNT(*)
        FROM scans
        WHERE status IN (
            'Low Risk',
            'Very Low Risk'
        )
        """
    ).fetchone()[0]


    average = connection.execute(
        """
        SELECT AVG(risk_score)
        FROM scans
        """
    ).fetchone()[0]


    connection.close()


    if average is None:

        average = 0


    return jsonify({

        "total_scans":
            total,

        "critical_risk":
            critical_risk,

        "high_risk":
            high_risk,

        "medium_risk":
            medium_risk,

        "low_risk":
            low_risk,

        "average_risk":
            round(
                float(average),
                1
            )
    })


# =========================================================
# HEALTH CHECK
# =========================================================

@app.route(
    "/health",
    methods=["GET"]
)
def health_check():

    return jsonify({
        "status": "healthy"
    })


# =========================================================
# REQUEST SIZE ERROR
# =========================================================

@app.errorhandler(413)
def request_too_large(error):

    return jsonify({

        "message":
            "The submitted content is too large. "
            "Please reduce the size and try again."

    }), 413


# =========================================================
# GENERAL ERROR HANDLER
# =========================================================

@app.errorhandler(500)
def internal_server_error(error):

    app.logger.error(
        "Internal server error: %s",
        error
    )


    return jsonify({

        "message":
            "The server encountered an error "
            "while processing your request."

    }), 500


# =========================================================
# INITIALIZE DATABASE
# =========================================================

initialize_database()


# =========================================================
# APPLICATION START
# =========================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
