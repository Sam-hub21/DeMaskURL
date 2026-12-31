# DeMaskURL

A Python-based Kali Linux CLI tool for phishing URL detection, heuristic & WHOIS analysis, optional Gemini AI explanations, and educational URL masking demos.

**Developed by SAM**

## Demo

![DeMaskURL Scan Report](demo.png)

## Features

- **Multi-factor phishing detection** — checks HTTP/HTTPS, raw IP addresses, `@` masking symbols, suspicious keywords, and domain age via WHOIS.
- **Visual Risk Meter** — color-coded CLI risk score out of 100 (`SAFE`, `SUSPICIOUS`, `HIGH RISK`).
- **URL Masking Demo** — demonstrates how deceptive URLs are structured for educational and awareness purposes.
- **Optional AI Analysis** — integrates with Gemini AI (`--ai` flag) to summarize risk findings in plain bullet points.

## Installation

```bash
git clone [https://github.com/Sam-hub21/DeMaskURL
cd DeMaskURL
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

Scan a URL for phishing indicators:
Bash
python3 demaskurl.py scan "[http://paypal.com-verify-login](http://paypal.com-verify-login)@192.168.1.5/account"


Run the URL masking demo
python3 demaskurl.py mask "[https://example.com/promo](https://example.com/promo)" --fake "paypal.com" --keyword "verify"

Disclaimer
This tool is intended strictly for educational, defensive security, and awareness purposes. Do not use it against systems or links without authorization.
