
import re
from email import policy
from email.parser import BytesParser
from html import unescape


URL_PATTERN = re.compile(
    r"""(?i)\b(?:https?://|www\.)[^\s<>"']+"""
)


def defang_url(url):
    """Make URLs safer to display in reports."""

    url = url.rstrip(".,;:!?)]}")

    url = re.sub(r"(?i)^https://", "hxxps://", url)
    url = re.sub(r"(?i)^http://", "hxxp://", url)
    url = url.replace(".", "[.]")

    return url


def extract_urls(filepath):
    """Extract URLs from plain-text and HTML email bodies."""

    with open(filepath, "rb") as email_file:
        msg = BytesParser(policy=policy.default).parse(email_file)

    found_urls = []

    for part in msg.walk():

        if part.get_content_type() not in (
            "text/plain",
            "text/html"
        ):
            continue

        if part.get_content_disposition() == "attachment":
            continue

        try:
            content = part.get_content()
        except Exception:
            continue

        if isinstance(content, bytes):
            content = content.decode("utf-8", errors="replace")

        content = unescape(content)

        matches = URL_PATTERN.findall(content)

        for url in matches:
            if url not in found_urls:
                found_urls.append(url)

    return [defang_url(url) for url in found_urls]


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python3 url_extractor.py <email.eml>")
        sys.exit(1)

    urls = extract_urls(sys.argv[1])

    print("\n========== URL EXTRACTION ==========")

    if not urls:
        print("No URLs found.")

    for index, url in enumerate(urls, 1):
        print(f"{index}. {url}")

    print(f"\nTotal URLs found: {len(urls)}")
