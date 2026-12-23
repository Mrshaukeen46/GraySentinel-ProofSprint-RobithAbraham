# Phishing Email Analyzer

## 1. Tool Metadata

- Analyst: Robith Abraham
- Domain: Blue Team
- Date: December 23, 2026
- Mission: GraySentinel 3-Days Cybersecurity Proof Sprint
- Day: 2 - Tool Building
- Language: Python
- Platform: Kali Linux

## 2. Objective

Develop a modular command-line security tool that
automates phishing email analysis, extracts indicators
of compromise, identifies header anomalies and
generates a phishing risk assessment.

## 3. Features

- EML email parsing
- Email header extraction
- SPF, DKIM and DMARC result extraction
- URL extraction and safe defanging
- Attachment identification
- SHA-256 attachment hashing
- Sender and Reply-To mismatch detection
- Return-Path mismatch detection
- Suspicious TLD detection
- Urgency keyword detection
- Possible brand impersonation detection
- Automated phishing risk scoring
- Markdown report generation
- Command-line interface using argparse

## 4. Installation

Requires Python 3.10 or newer.

No external Python packages are required.

Check Python installation:

    python3 --version

## 5. Usage

Display help:

    python3 src/main.py --help

Analyze an email:

    python3 src/main.py -f samples/sample-1.eml

Generate a custom report:

    python3 src/main.py -f samples/sample-1.eml -o reports/phishing_report.md

Run individual modules:

    python3 src/header_analyzer.py samples/sample-1.eml
    python3 src/url_extractor.py samples/sample-1.eml
    python3 src/attachment_hasher.py samples/sample-1.eml
    python3 src/anomaly_scorer.py samples/sample-1.eml

## 6. Sample Output

Actual results obtained from sample-1.eml:

| Indicator | Result |
|---|---|
| SPF | temperror |
| DKIM | none |
| DMARC | temperror |
| Extracted URLs | 3 |
| Attachments | 0 |
| Detected anomalies | 7 |
| Risk score | 85/100 |
| Risk level | CRITICAL |

### Detected Anomalies

| Detection | Points |
|---|---:|
| Return-Path domain mismatch | 15 |
| Suspicious TLD | 15 |
| Urgency keywords | 20 |
| Possible brand impersonation | 15 |
| SPF temporary error | 5 |
| DKIM signature absent | 10 |
| DMARC temporary error | 5 |
| Total | 85 |

Full report: [Phishing Report](reports/phishing_report.md)

## 7. Test Target and Source

Sample file: sample-1.eml

Original public source URL: TO_BE_ADDED

The email was analyzed locally without visiting
embedded URLs or executing attachments.

Raw phishing emails are excluded from the repository
for safety. Obtain the sample from its original source.

## 8. Scoring Logic

| Detection Rule | Points |
|---|---:|
| From/Reply-To mismatch | 20 |
| Return-Path domain mismatch | 15 |
| Suspicious TLD | 15 |
| Urgency keywords | 20 |
| Possible brand impersonation | 15 |
| SPF failure | 15 |
| DKIM failure or absent signature | 10 |
| DMARC failure | 15 |
| Temporary authentication error | 5 per check |

The total score is capped at 100.

| Score | Risk Level |
|---|---|
| 0-24 | LOW |
| 25-49 | MEDIUM |
| 50-74 | HIGH |
| 75-100 | CRITICAL |

## 9. Project Structure

    Day2_PhishingAnalyzer_RobithAbraham/
    ├── src/
    │   ├── main.py
    │   ├── header_analyzer.py
    │   ├── url_extractor.py
    │   ├── attachment_hasher.py
    │   └── anomaly_scorer.py
    ├── samples/
    ├── reports/
    ├── screenshots/
    ├── requirements.txt
    ├── .gitignore
    └── README.md

## 10. Limitations

- Risk scoring is heuristic.
- False positives are possible.
- Authentication results are not independently verified.
- No live threat intelligence integration.
- URL extraction may miss obfuscated links.
- Complex embedded attachments may not be processed.
- Brand impersonation detection uses a limited brand list.

## 11. Future Improvements

- VirusTotal API integration
- URLhaus threat intelligence integration
- Improved HTML parsing
- Configurable scoring rules
- JSON and CSV report export
- Batch email analysis
- Automated unit testing
- SOC and SIEM integration

## 12. Conclusion

This project demonstrates automated phishing email
analysis using modular Python programming, MIME
parsing, IOC extraction, cryptographic hashing and
heuristic risk assessment.

The tested phishing sample received a risk score
of 85/100, classified as CRITICAL.

## 13. Ethical Disclaimer

This tool is intended for defensive cybersecurity,
SOC operations, educational research and authorized
email security investigations.

## Author

Robith Abraham
Blue Team - GraySentinel Cybersecurity Proof Sprint
