import argparse
from pathlib import Path
from datetime import datetime

from header_analyzer import analyze_headers
from url_extractor import extract_urls
from attachment_hasher import analyze_attachments
from anomaly_scorer import score_anomalies


def safe_text(value):
    """Defang untrusted text for display."""
    value = str(value)
    value = value.replace("https://", "hxxps://")
    value = value.replace("http://", "hxxp://")
    value = value.replace(".", "[.]")
    return "".join(c for c in value if c.isprintable())


def generate_report(filepath):
    headers = analyze_headers(filepath)
    urls = extract_urls(filepath)
    attachments = analyze_attachments(filepath)
    result = score_anomalies(filepath)

    report = [
        "# Phishing Email Analysis Report",
        "",
        "Analyst: Robith Abraham",
        "Domain: Blue Team",
        "Mission: GraySentinel Day 2",
        f"Analysis Date: {datetime.now():%Y-%m-%d %H:%M:%S}",
        f"Sample: {safe_text(Path(filepath).name)}",
        "",
        "## 1. Email Header Analysis",
        ""
    ]

    for key, value in headers.items():
        report.append(f"- {key}: {safe_text(value)}")

    report.extend([
        "",
        "## 2. Authentication Analysis",
        ""
    ])

    for method, status in result["authentication"].items():
        report.append(f"- {method}: {status}")

    report.extend([
        "",
        "## 3. Extracted URLs",
        "",
        f"Total URLs: {len(urls)}",
        ""
    ])

    for url in urls:
        report.append(f"- {url}")

    if not urls:
        report.append("No URLs detected.")

    report.extend([
        "",
        "## 4. Attachment Analysis",
        "",
        f"Total attachments: {len(attachments)}",
        ""
    ])

    for item in attachments:
        report.append(f"- Filename: {safe_text(item['filename'])}")
        report.append(f"  - Size: {item['size']} bytes")
        report.append(f"  - SHA256: {item['sha256']}")

    if not attachments:
        report.append("No attachments detected.")

    report.extend([
        "",
        "## 5. Detected Anomalies",
        ""
    ])

    for finding in result["findings"]:
        report.append(
            f"- {finding['reason']} "
            f"(+{finding['points']} points)"
        )

    if not result["findings"]:
        report.append("No configured anomalies detected.")

    report.extend([
        "",
        "## 6. Risk Assessment",
        "",
        f"- Risk Score: {result['score']}/100",
        f"- Risk Level: {result['risk']}",
        "",
        "## 7. Recommendations",
        "",
        "- Do not open suspicious links.",
        "- Do not execute unknown attachments.",
        "- Verify the sender independently.",
        "- Escalate suspicious emails for SOC review.",
        "",
        "## 8. Limitations",
        "",
        "Risk scoring is heuristic and may produce false positives.",
        "Authentication headers are parsed, not independently verified.",
        "No external URLs are visited by this tool.",
        ""
    ])

    return "\n".join(report)


def main():
    parser = argparse.ArgumentParser(
        description="GraySentinel Phishing Email Analyzer"
    )

    parser.add_argument(
        "-f", "--file",
        required=True,
        help="Path to the EML email file"
    )

    parser.add_argument(
        "-o", "--output",
        default="reports/phishing_report.md",
        help="Output Markdown report path"
    )

    args = parser.parse_args()

    if not Path(args.file).is_file():
        parser.error("Email file does not exist.")

    print("=" * 55)
    print("       GRAYSENTINEL PHISHING EMAIL ANALYZER")
    print("              By Robith Abraham")
    print("=" * 55)

    try:
        report = generate_report(args.file)

        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(report, encoding="utf-8")

        print(report)
        print(f"\n[+] Report saved: {output}")
        print("[+] Analysis completed successfully.")

    except (OSError, ValueError) as error:
        parser.exit(1, f"[!] Error: {error}\n")


if __name__ == "__main__":
    main()
