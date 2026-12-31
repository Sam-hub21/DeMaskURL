import socket
from datetime import datetime, timezone
from urllib.parse import urlparse
import tldextract
import whois

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "verification", "update", "secure",
    "account", "bank", "paypal", "crypto", "wallet", "free", "bonus",
    "confirm", "password", "suspend", "alert", "support"
]
TUNNEL_DOMAINS = [
        "trycloudflare.com",
        "ngrok-free.app",
        "ngrok.io",
        "serveo.net",
        "localhost.run",
        "loca.lt",
        "cloudflareaccess.com",
        "pages.dev",
    ]

def _has_ip_address(hostname: str) -> bool:
    try:
        socket.inet_aton(hostname)
        return True
    except socket.error:
        return False

def _check_domain_age(domain: str):
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            if creation_date.tzinfo is None:
                creation_date = creation_date.replace(tzinfo=timezone.utc)
            return (datetime.now(timezone.utc) - creation_date).days
    except Exception:
        return None
    return None

def analyze_url(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    ext = tldextract.extract(url)
    domain = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
    hostname = parsed.hostname or ""

    score = 0
    findings = []

    if parsed.scheme != "https":
        score += 15
        findings.append("Uses insecure HTTP instead of HTTPS.")

    if _has_ip_address(hostname):
        score += 30
        findings.append("URL uses a raw IP address instead of a domain name.")

    if "@" in url:
        score += 25
        findings.append("Contains '@' symbol — common URL masking technique.")

    for tunnel in TUNNEL_DOMAINS:
        if hostname.lower() == tunnel or hostname.lower().endswith("." + tunnel):
            score += 45
            findings.append(f"Hosted on temporary tunneling/free service ({tunnel}) — frequently abused for phishing.")
            break

    if len(url) > 75:
        score += 10
        findings.append(f"Unusually long URL ({len(url)} characters).")

    subdomains = [s for s in ext.subdomain.split(".") if s]
    if len(subdomains) >= 3:
        score += 15
        findings.append(f"Excessive subdomains detected ({len(subdomains)}).")

    if domain.count("-") >= 2:
        score += 10
        findings.append("Multiple hyphens in domain name.")

    lower_url = url.lower()
    matched_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_url]
    if matched_kw:
        score += min(len(matched_kw) * 5, 20)
        findings.append(f"Suspicious keywords found: {', '.join(matched_kw)}")

    age_days = _check_domain_age(domain) if domain and not _has_ip_address(hostname) else None
    if age_days is not None:
        if age_days < 30:
            score += 25
            findings.append(f"Very new domain ({age_days} days old) — high phishing risk.")
        elif age_days < 180:
            score += 10
            findings.append(f"Relatively new domain ({age_days} days old).")
    else:
        findings.append("WHOIS domain age could not be verified.")

    score = min(score, 100)
    verdict = "HIGH RISK" if score >= 60 else ("SUSPICIOUS" if score >= 30 else "SAFE")

    return {
        "url": url,
        "domain": domain,
        "risk_score": score,
        "verdict": verdict,
        "domain_age_days": age_days,
        "findings": findings if findings else ["No obvious heuristic red flags detected."]
    }
