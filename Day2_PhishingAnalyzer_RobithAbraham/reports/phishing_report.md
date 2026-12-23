# Phishing Email Analysis Report

Analyst: Robith Abraham
Domain: Blue Team
Mission: GraySentinel Day 2
Analysis Date: 2026-12-23 15:23:30
Sample: sample-1[.]eml

## 1. Email Header Analysis

- From: BANCO DO BRADESCO LIVELO <banco[.]bradesco@atendimento[.]com[.]br>
- Reply-To: Not Available
- Return-Path: root@ubuntu-s-1vcpu-1gb-35gb-intel-sfo3-06
- Subject: CLIENTE PRIME - BRADESCO LIVELO: Seu cartão tem 92[.]990 pontos LIVELO expirando hoje!
- Date: Tue, 19 Sep 2023 18:35:49 +0000
- Authentication-Results: spf=temperror (sender IP is 137[.]184[.]34[.]4) smtp[.]mailfrom=ubuntu-s-1vcpu-1gb-35gb-intel-sfo3-06; dkim=none (message not signed) header[.]d=none;dmarc=temperror action=none header[.]from=atendimento[.]com[.]br;compauth=fail reason=001

## 2. Authentication Analysis

- SPF: temperror
- DKIM: none
- DMARC: temperror

## 3. Extracted URLs

Total URLs: 3

- hxxps://blog1seguimentmydomaine2bra[.]me/
- hxxps://fonts[.]gstatic[.]com
- hxxps://fonts[.]googleapis[.]com/css2?family=Signika:wght@300;500;700&display=swap

## 4. Attachment Analysis

Total attachments: 0

No attachments detected.

## 5. Detected Anomalies

- From/Return-Path domain mismatch (+15 points)
- Suspicious TLD: blog1seguimentmydomaine2bra[.]me (+15 points)
- Urgency keywords: expirando hoje (+20 points)
- Possible brand/display-name impersonation: bradesco (+15 points)
- SPF temporary error (+5 points)
- DKIM signature not present (+10 points)
- DMARC temporary error (+5 points)

## 6. Risk Assessment

- Risk Score: 85/100
- Risk Level: CRITICAL

## 7. Recommendations

- Do not open suspicious links.
- Do not execute unknown attachments.
- Verify the sender independently.
- Escalate suspicious emails for SOC review.

## 8. Limitations

Risk scoring is heuristic and may produce false positives.
Authentication headers are parsed, not independently verified.
No external URLs are visited by this tool.
