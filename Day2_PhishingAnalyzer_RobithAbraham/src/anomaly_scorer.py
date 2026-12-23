import re
from email.utils import parseaddr
from urllib.parse import urlsplit
from email import policy
from email.parser import BytesParser

from header_analyzer import analyze_headers
from url_extractor import extract_urls


SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "zip",
    "tk", "ml", "ga", "cf", "gq",
    "work", "buzz", "me"
}

URGENCY_KEYWORDS = [
    "urgent",
    "immediately",
    "verify now",
    "act now",
    "account suspended",
    "expires today",
    "limited time",
    "expirando hoje",
    "urgente",
    "verifique agora",
    "bloqueado"
]

BRANDS = {
    "bradesco": "bradesco.com.br",
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "amazon": "amazon.com",
    "apple": "apple.com"
}


def get_domain(address):
    address = parseaddr(str(address))[1]
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def score_anomalies(filepath):
    headers = analyze_headers(filepath)
    urls = extract_urls(filepath)

    findings = []
    score = 0

    def flag(reason, points):
        nonlocal score
        findings.append({
            "reason": reason,
            "points": points
        })
        score += points

    sender = str(headers.get("From", ""))
    reply = str(headers.get("Reply-To", ""))
    return_path = str(headers.get("Return-Path", ""))

    sender_domain = get_domain(sender)
    return_domain = get_domain(return_path)

    sender_address = parseaddr(sender)[1].lower()
    reply_address = parseaddr(reply)[1].lower()

    if "@" in sender_address and "@" in reply_address:
        if sender_address != reply_address:
            flag("From/Reply-To mismatch", 20)

    if sender_domain and return_domain:
        if sender_domain != return_domain:
            flag("From/Return-Path domain mismatch", 15)

    suspicious_hosts = set()

    for url in urls:
        restored = url.replace("[.]", ".")
        restored = restored.replace("hxxps://", "https://", 1)
        restored = restored.replace("hxxp://", "http://", 1)

        if restored.startswith("www."):
            restored = "https://" + restored

        try:
            host = urlsplit(restored).hostname or ""
        except ValueError:
            continue

        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            suspicious_hosts.add(host.replace(".", "[.]"))

    if suspicious_hosts:
        flag(
            "Suspicious TLD: " + ", ".join(sorted(suspicious_hosts)),
            15
        )

    with open(filepath, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    content = str(headers.get("Subject", ""))

    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            if part.get_content_disposition() != "attachment":
                try:
                    content += " " + str(part.get_content())
                except Exception:
                    pass

    content = content.lower()

    matched = [
        word for word in URGENCY_KEYWORDS
        if word in content
    ]

    if matched:
        flag("Urgency keywords: " + ", ".join(matched), 20)

    display_name = parseaddr(sender)[0].lower()

    for brand, official_domain in BRANDS.items():
        if brand in display_name and sender_domain:
            if not (
                sender_domain == official_domain
                or sender_domain.endswith("." + official_domain)
            ):
                flag("Possible brand/display-name impersonation: " + brand, 15)
                break

    auth = " ".join(
        str(value) for value in
        msg.get_all("Authentication-Results", [])
    ).lower()

    authentication = {}

    for method in ("spf", "dkim", "dmarc"):
        match = re.search(
            rf"\b{method}\s*=\s*([a-z]+)",
            auth
        )

        result = match.group(1) if match else "not available"
        authentication[method.upper()] = result

        if result in ("fail", "softfail"):
            flag(
                method.upper() + " authentication failure",
                10 if method == "dkim" else 15
            )

        elif result == "temperror":
            flag(method.upper() + " temporary error", 5)

        elif method == "dkim" and result == "none":
            flag("DKIM signature not present", 10)

    score = min(score, 100)

    if score >= 75:
        risk = "CRITICAL"
    elif score >= 50:
        risk = "HIGH"
    elif score >= 25:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return {
        "score": score,
        "risk": risk,
        "findings": findings,
        "authentication": authentication
    }


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        sys.exit("Usage: python3 anomaly_scorer.py <email.eml>")

    result = score_anomalies(sys.argv[1])

    print("\n========== AUTHENTICATION ANALYSIS ==========")

    for method, status in result["authentication"].items():
        print(f"{method}: {status}")

    print("\n========== ANOMALY DETECTION ==========")

    for item in result["findings"]:
        print(f"[!] {item['reason']} (+{item['points']})")

    print("\n========== RISK ASSESSMENT ==========")
    print(f"Risk Score : {result['score']}/100")
    print(f"Risk Level : {result['risk']}")
