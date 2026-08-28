from flask import (
    Flask,
    render_template,
    request,
    jsonify
)

import re
import sqlite3

from datetime import datetime

from urllib.parse import (
    urlparse
)


# =========================================================
# APPLICATION CONFIGURATION
# =========================================================

app = Flask(__name__)

# Limit incoming request bodies to 1 MB.
# This helps prevent unnecessarily large submissions.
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

    connection = sqlite3.connect(
        DATABASE
    )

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

SUSPICIOUS_PHRASES = [
    "urgent",
    "act now",
    "immediately",
    "verify your account",
    "verify your identity",
    "account suspended",
    "account locked",
    "click here",
    "confirm your account",
    "security alert",
    "unauthorized activity",
    "winner",
    "you have won",
    "claim your prize",
    "send money",
    "payment required",
    "gift card",
    "limited time",
    "final warning",
    "your access will be revoked"
]


CREDENTIAL_WORDS = [
    "username",
    "password",
    "pin",
    "otp",
    "verification code",
    "security code",
    "login details",
    "login credentials",
    "sign in",
    "passcode"
]


FINANCIAL_WORDS = [
    "bank account",
    "credit card",
    "debit card",
    "account number",
    "transfer",
    "payment",
    "money",
    "invoice",
    "refund",
    "bitcoin",
    "crypto",
    "wallet"
]


URGENCY_WORDS = [
    "urgent",
    "immediately",
    "right now",
    "within 24 hours",
    "act now",
    "last chance",
    "final warning",
    "expires today",
    "deadline",
    "as soon as possible"
]


IMPERSONATION_WORDS = [
    "admin",
    "administrator",
    "support team",
    "security team",
    "customer service",
    "ceo",
    "manager",
    "bank",
    "microsoft",
    "google",
    "paypal",
    "amazon",
    "apple",
    "netflix"
]


THREAT_WORDS = [
    "suspended",
    "blocked",
    "locked",
    "terminated",
    "disabled",
    "closed",
    "legal action",
    "penalty",
    "arrest",
    "fine"
]


REWARD_WORDS = [
    "winner",
    "won",
    "prize",
    "reward",
    "bonus",
    "lottery",
    "free money",
    "claim"
]


KNOWN_BRANDS = {

    "paypal": [
        "paypal.com"
    ],

    "microsoft": [
        "microsoft.com",
        "microsoftonline.com"
    ],

    "google": [
        "google.com",
        "googleusercontent.com"
    ],

    "amazon": [
        "amazon.com"
    ],

    "apple": [
        "apple.com"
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


# =========================================================
# GENERAL HELPERS
# =========================================================

def find_matches(
    text,
    word_list
):

    matches = []

    text_lower = text.lower()

    for word in word_list:

        if word.lower() in text_lower:

            matches.append(
                word
            )

    return matches


def extract_urls(text):

    return re.findall(
        r"https?://[^\s]+|www\.[^\s]+",
        text,
        re.IGNORECASE
    )


def get_domain(email):

    if "@" not in email:

        return ""

    return email.split(
        "@"
    )[-1].lower().strip()


def clean_url(url):

    return url.rstrip(
        ".,!?;:)]}>"
    )


# =========================================================
# DOMAIN ANALYSIS
# =========================================================

def analyze_domain(domain):

    score = 0

    findings = []

    domain = domain.lower().strip()


    if not domain:

        return score, findings


    if domain.startswith("www."):

        domain = domain[4:]


    # -----------------------------------------------------
    # Lookalike domains
    # -----------------------------------------------------

    for suspicious, legitimate in (
        LOOKALIKE_PATTERNS.items()
    ):

        if suspicious in domain:

            score += 30

            findings.append(
                f"Possible lookalike domain detected: "
                f"'{suspicious}' resembles "
                f"'{legitimate}'."
            )


    # -----------------------------------------------------
    # Brand impersonation
    # -----------------------------------------------------

    for brand, official_domains in (
        KNOWN_BRANDS.items()
    ):

        if brand in domain:

            if domain not in official_domains:

                score += 20

                findings.append(
                    f"Domain contains the brand name "
                    f"'{brand}' but does not match a "
                    f"known official domain."
                )

            break


    # -----------------------------------------------------
    # Suspicious domain patterns
    # -----------------------------------------------------

    for pattern in (
        SUSPICIOUS_DOMAIN_WORDS
    ):

        if pattern in domain:

            score += 8

            findings.append(
                f"Domain contains suspicious pattern: "
                f"'{pattern}'."
            )

            break


    # -----------------------------------------------------
    # Too many hyphens
    # -----------------------------------------------------

    if domain.count("-") >= 3:

        score += 10

        findings.append(
            "Domain contains an unusually high "
            "number of hyphens."
        )


    # -----------------------------------------------------
    # Multiple subdomains
    # -----------------------------------------------------

    parts = domain.split(".")

    if len(parts) >= 4:

        score += 10

        findings.append(
            "Domain contains multiple "
            "subdomain levels."
        )


    # -----------------------------------------------------
    # Suspicious numeric characters
    # -----------------------------------------------------

    digits = sum(
        character.isdigit()
        for character in domain
    )


    if digits >= 3:

        score += 8

        findings.append(
            "Domain contains an unusual number "
            "of numeric characters."
        )


    return score, findings


# =========================================================
# URL ANALYSIS
# =========================================================

def analyze_urls(urls):

    score = 0

    findings = []


    for original_url in urls:

        url = clean_url(
            original_url
        )


        parsed_url = urlparse(
            url
            if url.startswith(
                (
                    "http://",
                    "https://"
                )
            )
            else "http://" + url
        )


        domain = parsed_url.netloc.lower()

        domain = domain.split(
            ":"
        )[0]


        # -------------------------------------------------
        # HTTP instead of HTTPS
        # -------------------------------------------------

        if url.lower().startswith(
            "http://"
        ):

            score += 10

            findings.append(
                "URL uses HTTP instead of HTTPS."
            )


        # -------------------------------------------------
        # IP address instead of domain
        # -------------------------------------------------

        if re.match(
            r"^\d{1,3}(\.\d{1,3}){3}$",
            domain
        ):

            score += 20

            findings.append(
                "URL uses an IP address instead "
                "of a normal domain: "
                f"{domain}"
            )


        # -------------------------------------------------
        # @ symbol
        # -------------------------------------------------

        if "@" in url:

            score += 15

            findings.append(
                "URL contains '@', which can be "
                "used to disguise the destination."
            )


        # -------------------------------------------------
        # Suspicious URL keywords
        # -------------------------------------------------

        suspicious_url_words = [
            "login",
            "verify",
            "secure",
            "account",
            "update",
            "password",
            "confirm",
            "signin",
            "credential",
            "payment"
        ]


        for word in suspicious_url_words:

            if word in url.lower():

                score += 5

                findings.append(
                    f"URL contains suspicious "
                    f"keyword: '{word}'."
                )

                break


        # -------------------------------------------------
        # Domain analysis
        # -------------------------------------------------

        domain_score, domain_findings = (
            analyze_domain(domain)
        )


        score += domain_score

        findings.extend(
            domain_findings
        )


    return score, findings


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

            sender_domain = get_domain(
                sender
            )


            free_email_domains = [
                "gmail.com",
                "yahoo.com",
                "outlook.com",
                "hotmail.com",
                "proton.me"
            ]


            organization_names = [
                "bank",
                "paypal",
                "microsoft",
                "google",
                "amazon",
                "apple",
                "security",
                "support"
            ]


            sender_claims_organization = any(
                word in sender
                for word in organization_names
            )


            if (
                sender_claims_organization
                and sender_domain
                in free_email_domains
            ):

                score += 20

                findings.append(
                    "Sender appears to impersonate "
                    "an organization using a "
                    "consumer email provider."
                )


            domain_score, domain_findings = (
                analyze_domain(
                    sender_domain
                )
            )


            score += domain_score

            findings.extend(
                domain_findings
            )


    # -----------------------------------------------------
    # Reply-To mismatch
    # -----------------------------------------------------

    if sender and reply_to:

        sender_domain = get_domain(
            sender
        )

        reply_domain = get_domain(
            reply_to
        )


        if (
            sender_domain
            and reply_domain
            and sender_domain != reply_domain
        ):

            score += 25

            findings.append(
                "Sender and Reply-To domains "
                "do not match."
            )


    # -----------------------------------------------------
    # Subject analysis
    # -----------------------------------------------------

    subject_lower = subject.lower()


    subject_matches = find_matches(
        subject_lower,
        SUSPICIOUS_PHRASES
    )


    for phrase in subject_matches:

        score += 5

        findings.append(
            "Suspicious phrase detected in "
            f"subject: '{phrase}'."
        )


    urgency_matches = find_matches(
        subject_lower,
        URGENCY_WORDS
    )


    for word in urgency_matches:

        score += 5

        findings.append(
            "Urgency detected in subject: "
            f"'{word}'."
        )


    threat_matches = find_matches(
        subject_lower,
        THREAT_WORDS
    )


    if threat_matches:

        score += 10

        findings.append(
            "Threatening or account-pressure "
            "language detected in the subject."
        )


    return score, findings
# =========================================================
# EMAIL BODY ANALYSIS
# =========================================================

def analyze_email_body(content):

    score = 0

    findings = []

    text = content.lower()


    # -----------------------------------------------------
    # Suspicious phrases
    # -----------------------------------------------------

    phrase_matches = find_matches(
        text,
        SUSPICIOUS_PHRASES
    )


    for phrase in phrase_matches:

        score += 6

        findings.append(
            f"Suspicious phrase detected: "
            f"'{phrase}'."
        )


    # -----------------------------------------------------
    # Credential requests
    # -----------------------------------------------------

    credential_matches = find_matches(
        text,
        CREDENTIAL_WORDS
    )


    for word in credential_matches:

        score += 8

        findings.append(
            f"Possible credential request detected: "
            f"'{word}'."
        )


    # -----------------------------------------------------
    # Financial requests
    # -----------------------------------------------------

    financial_matches = find_matches(
        text,
        FINANCIAL_WORDS
    )


    for word in financial_matches:

        score += 5

        findings.append(
            f"Financial-related language detected: "
            f"'{word}'."
        )


    # -----------------------------------------------------
    # Urgency
    # -----------------------------------------------------

    urgency_matches = find_matches(
        text,
        URGENCY_WORDS
    )


    for word in urgency_matches:

        score += 5

        findings.append(
            f"Urgency language detected: "
            f"'{word}'."
        )


    # -----------------------------------------------------
    # Threatening language
    # -----------------------------------------------------

    threat_matches = find_matches(
        text,
        THREAT_WORDS
    )


    for word in threat_matches:

        score += 6

        findings.append(
            f"Threatening language detected: "
            f"'{word}'."
        )


    # -----------------------------------------------------
    # Impersonation language
    # -----------------------------------------------------

    impersonation_matches = find_matches(
        text,
        IMPERSONATION_WORDS
    )


    for word in impersonation_matches:

        score += 4

        findings.append(
            f"Possible impersonation indicator: "
            f"'{word}'."
        )


    # -----------------------------------------------------
    # Reward / prize language
    # -----------------------------------------------------

    reward_matches = find_matches(
        text,
        REWARD_WORDS
    )


    for word in reward_matches:

        score += 5

        findings.append(
            f"Prize or reward language detected: "
            f"'{word}'."
        )


    # -----------------------------------------------------
    # URLs inside email
    # -----------------------------------------------------

    urls = extract_urls(
        content
    )


    if urls:

        url_score, url_findings = analyze_urls(
            urls
        )

        score += url_score

        findings.extend(
            url_findings
        )


    # -----------------------------------------------------
    # Repeated suspicious phrases
    # -----------------------------------------------------

    for phrase in SUSPICIOUS_PHRASES:

        occurrences = text.count(
            phrase.lower()
        )


        if occurrences >= 2:

            score += 8

            findings.append(
                f"Repeated suspicious phrase "
                f"detected: '{phrase}'."
            )


    return score, findings


# =========================================================
# RISK CLASSIFICATION
# =========================================================

def classify_risk(score):

    score = max(
        0,
        min(
            100,
            int(score)
        )
    )


    if score >= 80:

        return (
            "Critical Risk",
            "🚨",
            "This content contains multiple "
            "strong indicators associated with "
            "phishing or malicious activity.",
            "Do not click links, open attachments, "
            "reply to the sender, or provide "
            "personal information. Report the "
            "content to your security team."
        )


    if score >= 60:

        return (
            "High Risk",
            "🔴",
            "Several suspicious indicators were "
            "detected.",
            "Treat this content as potentially "
            "malicious. Verify the sender through "
            "an independent trusted channel."
        )


    if score >= 35:

        return (
            "Medium Risk",
            "🟠",
            "Some suspicious indicators were "
            "detected.",
            "Proceed carefully and verify the "
            "source before interacting with "
            "links or providing information."
        )


    if score >= 20:

        return (
            "Low Risk",
            "🟡",
            "A small number of suspicious "
            "indicators were detected.",
            "Continue to exercise normal security "
            "caution."
        )


    return (
        "Very Low Risk",
        "🟢",
        "Very few suspicious indicators were "
        "detected.",
        "No obvious phishing indicators were "
        "identified, but automated analysis "
        "cannot guarantee that content is safe."
    )


# =========================================================
# REMOVE DUPLICATE FINDINGS
# =========================================================

def remove_duplicate_findings(
    findings
):

    unique_findings = []

    seen = set()


    for finding in findings:

        if finding not in seen:

            unique_findings.append(
                finding
            )

            seen.add(
                finding
            )


    return unique_findings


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


    if not isinstance(
        data,
        dict
    ):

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

        urls = extract_urls(
            content
        )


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
            score
        )
    )


    status, icon, message, recommendation = (
        classify_risk(
            score
        )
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


    return jsonify(
        results
    )


# =========================================================
# INDIVIDUAL SCAN
# =========================================================

@app.route(
    "/history/<int:scan_id>",
    methods=["GET"]
)
def scan_details(
    scan_id
):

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
            for item in
            row["findings"].split("\n")
            if item.strip()
        ]


    status = row["status"]


    icon = "🔎"


    if status == "Critical Risk":

        icon = "🚨"

    elif status == "High Risk":

        icon = "🔴"

    elif status == "Medium Risk":

        icon = "🟠"

    elif status == "Low Risk":

        icon = "🟡"

    elif status == "Very Low Risk":

        icon = "🟢"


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

        "high_risk":
            high_risk,

        "critical_risk":
            critical_risk,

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

@app.errorhandler(
    413
)
def request_too_large(error):

    return jsonify({

        "message":
            "The submitted content is too large. "
            "Please reduce the size and try again."

    }), 413


# =========================================================
# GENERAL ERROR HANDLER
# =========================================================

@app.errorhandler(
    500
)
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