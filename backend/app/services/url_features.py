import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = {
    "login", "verify", "update", "secure", "account",
    "wallet", "banking", "gift", "claim", "bonus",
}

def analyze_url(url: str) -> dict:
    candidate = url.strip()

    if not re.match(r"^https?://", candidate, re.IGNORECASE):
        candidate = "https://" + candidate

    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname
    except ValueError:
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "unknown",
            "findings": ["Malformed URL"],
        }

        if (
            not hostname
            or parsed.scheme not in {"http", "https"}
            or any(char.isspace() for char in hostname)
            or hostname.startswith(".")
            or hostname.endswith(".")
        ):
            return {
                "valid": False,
                "risk_score": 0,
                "risk_level": "unknown",
                "findings": ["Invalid URL structure"],
            }

    findings = []
    host = hostname.lower()

    if parsed.username or parsed.password:
        findings.append("URL contains embedded credentials")

    try:
        ipaddress.ip_address(host)
        findings.append("URL uses an IP address instead of a domain")
    except ValueError:
        pass

    if len(host) > 50:
        findings.append("Unusually long hostname")

    if host.startswith("xn--") or ".xn--" in host:
        findings.append("Internationalized hostname (punycode)")

    if host.count(".") >= 4:
        findings.append("Unusually many subdomains")

    matched_words = sorted(word for word in SUSPICIOUS_WORDS if word in host)
    if matched_words:
        findings.append("Suspicious hostname keywords: " + ", ".join(matched_words))

    if parsed.scheme == "http":
        findings.append("Connection does not use HTTPS")

    cat > backend/app/services/url_features.py <<'PY'
import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = {
    "login", "verify", "update", "secure", "account",
    "wallet", "banking", "gift", "claim", "bonus",
}


def analyze_url(url: str) -> dict:
    candidate = url.strip()

    if not re.match(r"^https?://", candidate, re.IGNORECASE):
        candidate = "https://" + candidate

    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname
    except ValueError:
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "unknown",
            "findings": ["Malformed URL"],
        }

    if (
        not hostname
        or parsed.scheme not in {"http", "https"}
        or any(char.isspace() for char in hostname)
        or hostname.startswith(".")
        or hostname.endswith(".")
    ):
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "unknown",
            "findings": ["Invalid URL structure"],
        }

    findings = []
    host = hostname.lower()

    if parsed.username or parsed.password:
        findings.append("URL contains embedded credentials")

    try:
        ipaddress.ip_address(host)
        findings.append("URL uses an IP address instead of a domain")
    except ValueError:
        pass

    if len(host) > 50:
        findings.append("Unusually long hostname")

    if host.startswith("xn--") or ".xn--" in host:
        findings.append("Internationalized hostname (punycode)")

    if host.count(".") >= 4:
        findings.append("Unusually many subdomains")

    matched_words = sorted(
        word for word in SUSPICIOUS_WORDS if word in host
    )

    if matched_words:
        findings.append(
            "Suspicious hostname keywords: " + ", ".join(matched_words)
        )

    if parsed.scheme == "http":
        findings.append("Connection does not use HTTPS")

    score = min(len(findings) * 15, 75)

    if score >= 45:
        level = "high"
    elif score >= 15:
        level = "suspicious"
    else:
        level = "low"

    return {
        "valid": True,
        "hostname": host,
        "risk_score": score,
        "risk_level": level,
        "findings": findings,
        "disclaimer": (
            "Heuristic indicators only. HTTPS does not prove legitimacy, "
            "and a low score does not mean a URL is safe."
        ),
    }
