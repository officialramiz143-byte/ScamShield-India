import ipaddress
from difflib import SequenceMatcher
import re
from urllib.parse import parse_qsl, urlparse

SUSPICIOUS_WORDS = {
    "login", "verify", "update", "secure", "account",
    "wallet", "banking", "gift", "claim", "bonus",
}


KNOWN_BRANDS = {
    "paypal", "google", "amazon", "microsoft", "apple",
    "sbi", "hdfc", "icici", "axis", "kotak",
    "paytm", "phonepe", "gpay",
}

MULTI_LABEL_SUFFIXES = {
    "co.in", "com.au", "co.uk", "co.nz",
    "com.br", "co.jp", "com.sg",
}


def has_brand_impersonation(host: str) -> bool:
    labels = host.lower().split(".")

    if len(labels) < 2:
        return False

    suffix = ".".join(labels[-2:])

    if suffix in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        registered_index = len(labels) - 3
    else:
        registered_index = len(labels) - 2

    subdomain_labels = labels[:registered_index]
    registered_label = labels[registered_index]

    def tokens(label: str) -> set[str]:
        return {
            token for token in re.split(r"[^a-z0-9]+", label)
            if token
        }

    subdomain_tokens = set()
    for label in subdomain_labels:
        subdomain_tokens.update(tokens(label))

    registered_tokens = tokens(registered_label)

    if KNOWN_BRANDS.intersection(subdomain_tokens):
        return True

    return bool(
        KNOWN_BRANDS.intersection(registered_tokens)
        and SUSPICIOUS_WORDS.intersection(registered_tokens)
    )



def has_lookalike_domain(host: str) -> bool:
    labels = host.lower().split(".")

    if len(labels) < 2:
        return False

    suffix = ".".join(labels[-2:])

    if suffix in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        registered_index = len(labels) - 3
    else:
        registered_index = len(labels) - 2

    domain_label = labels[registered_index]

    if domain_label in KNOWN_BRANDS:
        return False

    normalized = (
        domain_label
        .replace("rn", "m")
        .translate(str.maketrans({
            "0": "o",
            "1": "l",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
        }))
    )

    for brand in KNOWN_BRANDS:
        if normalized == brand:
            return True

        if abs(len(normalized) - len(brand)) <= 1:
            similarity = SequenceMatcher(
                None, normalized, brand
            ).ratio()

            if similarity >= 0.86:
                return True

    return False


URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
}


def is_url_shortener(host: str) -> bool:
    normalized_host = host.lower().rstrip(".")
    return normalized_host in URL_SHORTENERS


REDIRECT_PARAMETERS = {
    "redirect", "redirect_url", "redirect_uri",
    "return", "return_url", "continue",
    "next", "url", "target", "destination",
}
SENSITIVE_PARAMETERS = {
    "password", "passwd", "pwd",
    "otp", "one_time_password",
    "upi_pin", "pin",
    "card_number", "cardnumber",
    "cvv", "cvc",
    "access_token", "auth_token",
}


def has_external_redirect(parsed_url) -> bool:
    source_host = (parsed_url.hostname or "").lower().rstrip(".")

    if not source_host:
        return False

    for key, value in parse_qsl(parsed_url.query):
        if key.lower() not in REDIRECT_PARAMETERS:
            continue

        target = value.strip()

        if not target:
            continue

        if target.startswith("//"):
            destination = urlparse("https:" + target)
        elif re.match(r"^https?://", target, re.IGNORECASE):
            destination = urlparse(target)
        else:
            continue

        destination_host = (
            (destination.hostname or "").lower().rstrip(".")
        )

        if destination_host and destination_host != source_host:
            return True

    return False


def has_sensitive_parameters(parsed_url) -> bool:
    for key, _ in parse_qsl(parsed_url.query):
        if key.lower() in SENSITIVE_PARAMETERS:
            return True

    return False




def has_suspicious_path(parsed_url) -> bool:
    path_words = set(
        re.split(r"[^a-z0-9]+", parsed_url.path.lower())
    )

    matched_words = path_words.intersection(SUSPICIOUS_WORDS)

    return len(matched_words) >= 2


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

    host = hostname.lower() if hostname else ""

    try:
        parsed.port
    except ValueError:
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "unknown",
            "findings": ["Invalid URL port"],
        }

    try:
        ipaddress.ip_address(host)
        is_ip_address = True
    except ValueError:
        is_ip_address = False

    invalid_hostname = (
        not host
        or any(char.isspace() for char in host)
        or ".." in host
        or host.startswith(".")
        or host.endswith(".")
    )

    if not is_ip_address and not invalid_hostname:
        labels = host.split(".")
        invalid_hostname = any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label)
            for label in labels
        )

    if (
        parsed.scheme not in {"http", "https"}
        or invalid_hostname
    ):
        return {
            "valid": False,
            "risk_score": 0,
            "risk_level": "unknown",
            "findings": ["Invalid URL structure"],
        }

    findings = []
    host = hostname.lower()

    if has_suspicious_path(parsed):
        findings.append(
            "URL contains a suspicious path with multiple security-related keywords"
        )

    if has_sensitive_parameters(parsed):
        findings.append(
            "URL contains sensitive parameter names associated with private information"
        )

    if has_external_redirect(parsed):
        findings.append(
            "URL contains a possible external redirect destination"
        )

    if is_url_shortener(host):
        findings.append(
            "URL uses a known URL shortener; final destination is obscured"
        )

    if has_brand_impersonation(host):
        findings.append(
            "Possible brand impersonation in hostname"
        )

    if has_lookalike_domain(host):
        findings.append(
            "Possible lookalike domain impersonating a known brand"
        )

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
