
from email import policy
from email.parser import BytesParser


def analyze_headers(filepath):
    """Extract important email headers from an EML file."""

    with open(filepath, "rb") as email_file:
        msg = BytesParser(policy=policy.default).parse(email_file)

    headers = {
        "From": msg.get("From", "Not Available"),
        "Reply-To": msg.get("Reply-To", "Not Available"),
        "Return-Path": msg.get("Return-Path", "Not Available"),
        "Subject": msg.get("Subject", "Not Available"),
        "Date": msg.get("Date", "Not Available"),
        "Authentication-Results": msg.get(
            "Authentication-Results", "Not Available"
        )
    }

    return headers


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python3 header_analyzer.py <email.eml>")
        sys.exit(1)

    results = analyze_headers(sys.argv[1])

    print("\n========== EMAIL HEADER ANALYSIS ==========")

    for key, value in results.items():
        print(f"{key}: {value}")
