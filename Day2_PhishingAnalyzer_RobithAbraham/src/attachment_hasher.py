import hashlib
from email import policy
from email.parser import BytesParser


def analyze_attachments(filepath):
    results = []

    with open(filepath, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    for part in msg.walk():
        filename = part.get_filename()

        if not filename and part.get_content_disposition() != "attachment":
            continue

        payload = part.get_payload(decode=True)

        if payload is None:
            continue

        results.append({
            "filename": filename or "unnamed_attachment",
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest()
        })

    return results


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        sys.exit("Usage: python3 attachment_hasher.py <email.eml>")

    attachments = analyze_attachments(sys.argv[1])

    print("\n========== ATTACHMENT ANALYSIS ==========")

    for item in attachments:
        print(f"Filename: {item['filename']}")
        print(f"Size: {item['size']} bytes")
        print(f"SHA256: {item['sha256']}\n")

    if not attachments:
        print("No attachments found.")

    print(f"\nTotal attachments: {len(attachments)}")
