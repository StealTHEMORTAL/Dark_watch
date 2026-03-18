"""
.onion Site Deep Analyzer — Enhanced Edition.

Extracts EVERYTHING from a .onion site:
  - All links (categorized: onion / clearnet / mailto / tel / social / suspicious)
  - All emails (with risk tag)
  - All phone numbers
  - All crypto wallet addresses (BTC, ETH, XMR, LTC)
  - All forms + every input field (with per-field risk)
  - All scripts (inline + external) + obfuscation detection
  - All iframes
  - All images + clearnet src leak detection
  - All HTML comments (checks for leaked secrets)
  - Page metadata (title, description, keywords, og: tags)
  - Phishing phrase detection
  - Brand impersonation detection (Gmail, PayPal, Binance, etc.)
  - Per-item risk tagging
  - Final 0-100 risk score + verdict
"""

import re
import socket
import json
import os
from urllib.parse import urlparse, urljoin
from datetime import datetime
from core.banner import Colors, c, print_section, print_threat, print_result_box
from core.logger import log_event
from core.config import load_config


# ══════════════════════════════════════════════════════════════════════════════
#  TOR CONNECTIVITY
# ══════════════════════════════════════════════════════════════════════════════

def check_tor_running(port: int) -> bool:
    try:
        s = socket.socket()
        s.settimeout(2)
        s.connect(("127.0.0.1", port))
        s.close()
        return True
    except Exception:
        return False


def fetch_onion(url: str, tor_port: int = 9050) -> tuple:
    """Fetch .onion URL through Tor SOCKS5 proxy."""
    try:
        import requests
        proxies = {
            "http":  f"socks5h://127.0.0.1:{tor_port}",
            "https": f"socks5h://127.0.0.1:{tor_port}",
        }
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0",
            "Accept-Language": "en-US,en;q=0.5",
        }
        resp = requests.get(url, proxies=proxies, headers=headers, timeout=30, verify=False)
        return resp.status_code, resp.text, dict(resp.headers), resp.url
    except ImportError:
        raise RuntimeError("requests not installed. Run: pip install requests[socks]")
    except Exception as e:
        raise RuntimeError(f"Connection failed: {e}")


# ══════════════════════════════════════════════════════════════════════════════
#  EXTRACTION MODULES
# ══════════════════════════════════════════════════════════════════════════════

def extract_metadata(html: str) -> dict:
    meta = {}
    title = re.search(r'<title[^>]*>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
    meta["title"] = title.group(1).strip()[:120] if title else "(none)"
    for name in ["description", "keywords", "author", "generator", "robots"]:
        m = re.search(
            rf'<meta[^>]+name=["\']?{name}["\']?[^>]+content=["\']([^"\']*)["\']',
            html, re.IGNORECASE)
        if not m:
            m = re.search(
                rf'<meta[^>]+content=["\']([^"\']*)["\'][^>]+name=["\']?{name}["\']?',
                html, re.IGNORECASE)
        meta[name] = m.group(1).strip()[:120] if m else "(none)"
    og = {}
    for og_tag in re.finditer(
            r'<meta[^>]+property=["\']og:(\w+)["\'][^>]+content=["\']([^"\']*)["\']',
            html, re.IGNORECASE):
        og[og_tag.group(1)] = og_tag.group(2)[:80]
    if og:
        meta["open_graph"] = og
    return meta


SOCIAL_DOMAINS = [
    "t.me", "telegram.me", "twitter.com", "x.com", "reddit.com",
    "discord.gg", "discord.com", "instagram.com", "facebook.com",
    "youtube.com", "tiktok.com", "github.com", "linkedin.com",
]
SUSPICIOUS_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".live"]


def classify_link(link: str, base_domain: str) -> dict:
    if link.startswith("mailto:"):
        return {"url": link, "type": "email_link",  "risk": "INFO",   "reason": "Email link"}
    if link.startswith("tel:"):
        return {"url": link, "type": "phone_link",  "risk": "INFO",   "reason": "Phone link"}
    if link.startswith("javascript:"):
        return {"url": link, "type": "js_link",     "risk": "MEDIUM", "reason": "JavaScript execution link"}
    if re.match(r'^(bitcoin|ethereum|monero):', link):
        return {"url": link, "type": "crypto_link", "risk": "MEDIUM", "reason": "Direct crypto payment link"}
    parsed = urlparse(link)
    domain = parsed.netloc.lower()
    if ".onion" in link:
        if domain == base_domain:
            return {"url": link, "type": "onion",   "risk": "INFO",   "reason": "Internal .onion link"}
        return     {"url": link, "type": "onion",   "risk": "MEDIUM", "reason": "External .onion link"}
    if any(sd in domain for sd in SOCIAL_DOMAINS):
        return     {"url": link, "type": "social",  "risk": "MEDIUM", "reason": f"Social media link ({domain})"}
    if link.startswith("http"):
        reason = "Clearnet link — deanonymization risk"
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                reason += f" + suspicious TLD ({tld})"
        return     {"url": link, "type": "clearnet","risk": "HIGH",   "reason": reason}
    return         {"url": link, "type": "relative","risk": "INFO",   "reason": "Relative link"}


def extract_all_links(html: str, base_url: str) -> list:
    base_domain = urlparse(base_url).netloc
    raw = set(re.findall(r'href=["\']([^"\']{1,500})["\']', html, re.IGNORECASE) +
              re.findall(r'(?:src|action)=["\']([^"\']{1,500})["\']', html, re.IGNORECASE))
    seen, classified = set(), []
    for link in raw:
        link = link.strip()
        if not link or link.startswith("#") or link == "/":
            continue
        if not link.startswith(("http", "mailto:", "tel:", "bitcoin:", "ethereum:", "monero:", "javascript:")):
            link = urljoin(base_url, link)
        if link in seen:
            continue
        seen.add(link)
        classified.append(classify_link(link, base_domain))
    risk_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    classified.sort(key=lambda x: risk_order.get(x["risk"], 5))
    return classified


ANON_EMAIL_DOMAINS = ["protonmail", "tutanota", "cock.li", "mail2tor", "guerrillamail"]


def extract_emails(html: str) -> list:
    raw = re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', html)
    results, seen = [], set()
    for email in raw:
        email = email.lower()
        if email in seen: continue
        seen.add(email)
        domain = email.split("@")[-1]
        risk, reason = "INFO", "Standard email"
        if any(d in domain for d in ANON_EMAIL_DOMAINS):
            risk, reason = "MEDIUM", f"Anonymous email provider ({domain})"
        if domain.endswith(".onion"):
            risk, reason = "HIGH", ".onion email address"
        results.append({"email": email, "risk": risk, "reason": reason})
    return results


def extract_crypto_addresses(html: str) -> list:
    patterns = {
        "Bitcoin (BTC)":  r'\b(1[a-km-zA-HJ-NP-Z1-9]{25,34}|3[a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{6,87})\b',
        "Ethereum (ETH)": r'\b(0x[a-fA-F0-9]{40})\b',
        "Monero (XMR)":   r'\b(4[0-9AB][1-9A-HJ-NP-Za-km-z]{93})\b',
        "Litecoin (LTC)": r'\b([LM][a-km-zA-HJ-NP-Z1-9]{26,33})\b',
    }
    results, seen = [], set()
    for coin, pat in patterns.items():
        for m in re.finditer(pat, html):
            addr = m.group(0)
            if addr in seen: continue
            seen.add(addr)
            results.append({"type": coin, "address": addr, "risk": "HIGH",
                             "reason": f"{coin} wallet — payment/money laundering indicator"})
    return results


def extract_phones(html: str) -> list:
    text = re.sub(r'<[^>]+>', ' ', html)
    results, seen = [], set()
    for m in re.finditer(r'\+?[\d\s\-().]{10,18}', text):
        raw = m.group(0).strip()
        digits = re.sub(r'\D', '', raw)
        if not (7 <= len(digits) <= 15): continue
        if digits in seen: continue
        seen.add(digits)
        results.append({"number": raw, "risk": "MEDIUM", "reason": "Phone number"})
    return results[:20]


def extract_forms_deep(html: str, base_url: str) -> list:
    forms = []
    for block_m in re.finditer(r'(<form[\s\S]*?</form>)', html, re.IGNORECASE):
        fhtml = block_m.group(1)
        action_m = re.search(r'action=["\']([^"\']*)["\']', fhtml, re.IGNORECASE)
        method_m = re.search(r'method=["\'](\w+)["\']',  fhtml, re.IGNORECASE)
        action = action_m.group(1) if action_m else "(self)"
        method = method_m.group(1).upper() if method_m else "GET"
        if action and not action.startswith("http") and not action.startswith("mailto:"):
            action = urljoin(base_url, action)
        inputs = []
        for inp in re.finditer(r'<input([^>]*)>', fhtml, re.IGNORECASE):
            attrs = inp.group(1)
            itype  = re.search(r'type=["\'](\w+)["\']',         attrs, re.IGNORECASE)
            iname  = re.search(r'name=["\']([^"\']*)["\']',     attrs, re.IGNORECASE)
            iplace = re.search(r'placeholder=["\']([^"\']*)["\']', attrs, re.IGNORECASE)
            inputs.append({
                "type":        itype.group(1)  if itype  else "text",
                "name":        iname.group(1)  if iname  else "(unnamed)",
                "placeholder": iplace.group(1)[:60] if iplace else "",
            })
        for ta in re.finditer(r'<textarea[^>]*name=["\']([^"\']*)["\']', fhtml, re.IGNORECASE):
            inputs.append({"type": "textarea", "name": ta.group(1), "placeholder": ""})
        field_text = " ".join(i["name"].lower() + " " + i["placeholder"].lower() for i in inputs)
        risk, reasons = "LOW", []
        sensitive = ["password","passwd","pin","seed","mnemonic","private","wallet",
                     "credit","card","cvv","ssn","secret","key","token","auth"]
        found_s = [kw for kw in sensitive if kw in field_text]
        if found_s:
            risk = "CRITICAL"
            reasons.append(f"Sensitive field names: {', '.join(found_s)}")
        if any(i["type"] == "password" for i in inputs):
            risk = max(risk, "HIGH") if risk != "CRITICAL" else risk
            reasons.append("Password input field present")
        if action and "http" in action and ".onion" not in action:
            risk = "CRITICAL"
            reasons.append(f"Form submits to CLEARNET server: {action}")
        if method == "GET" and inputs:
            reasons.append("GET method — credentials may appear in server URL logs")
        forms.append({"action": action, "method": method, "inputs": inputs,
                       "risk": risk, "reasons": reasons})
    return forms


def extract_scripts(html: str) -> dict:
    external = []
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE):
        src = m.group(1)
        risk = "HIGH" if "http" in src and ".onion" not in src else "MEDIUM"
        external.append({"src": src, "risk": risk,
                          "reason": "External clearnet JS (tracking risk)" if risk == "HIGH" else "External .onion JS"})
    inline = re.findall(r'<script(?![^>]*src)[^>]*>([\s\S]*?)</script>', html, re.IGNORECASE)
    obfus_patterns = {
        "eval()":                r'\beval\s*\(',
        "document.write()":      r'document\.write\s*\(',
        "unescape()":            r'\bunescape\s*\(',
        "String.fromCharCode":   r'String\.fromCharCode',
        "Hex escape sequences":  r'\\x[0-9a-fA-F]{2}',
        "Base64 atob()":         r'\batob\s*\(',
        "Long encoded string":   r'["\'][A-Za-z0-9+/=]{200,}["\']',
        "setTimeout(string)":    r'setTimeout\s*\(\s*["\']',
    }
    obfus_hits, seen_patterns = [], set()
    for block in inline:
        for label, pat in obfus_patterns.items():
            if label not in seen_patterns and re.search(pat, block):
                seen_patterns.add(label)
                obfus_hits.append({"pattern": label, "risk": "HIGH",
                                    "reason": "JS obfuscation technique"})
    return {"external_scripts": external, "inline_count": len(inline), "obfuscation": obfus_hits}


def extract_iframes(html: str) -> list:
    iframes = []
    for m in re.finditer(r'<iframe([^>]*)>', html, re.IGNORECASE):
        src_m = re.search(r'src=["\']([^"\']+)["\']', m.group(1))
        src = src_m.group(1) if src_m else "(no src)"
        risk = "HIGH" if "http" in src and ".onion" not in src else "MEDIUM"
        iframes.append({"src": src, "risk": risk,
                         "reason": "Clearnet iframe — tracking/deanon risk" if risk == "HIGH" else "Onion iframe"})
    return iframes


def extract_images(html: str, base_url: str) -> list:
    images, seen = [], set()
    for m in re.finditer(r'<img([^>]*)>', html, re.IGNORECASE):
        attrs = m.group(1)
        src_m = re.search(r'src=["\']([^"\']+)["\']', attrs)
        alt_m = re.search(r'alt=["\']([^"\']*)["\']', attrs)
        src = src_m.group(1) if src_m else "(no src)"
        if src in seen: continue
        seen.add(src)
        if src and not src.startswith("http"):
            src = urljoin(base_url, src)
        risk = "HIGH" if "http" in src and ".onion" not in src else "INFO"
        images.append({
            "src":    src[:120],
            "alt":    alt_m.group(1)[:60] if alt_m else "",
            "risk":   risk,
            "reason": "Clearnet image — may leak real IP to remote server" if risk == "HIGH" else "Local image",
        })
    return images


def extract_comments(html: str) -> list:
    results = []
    for text in re.findall(r'<!--([\s\S]*?)-->', html):
        text = text.strip()
        if len(text) < 3: continue
        risk, reason = "LOW", "HTML comment"
        if re.search(r'(password|api.?key|secret|token|private|todo|debug|admin|hack|credential)',
                     text, re.IGNORECASE):
            risk, reason = "HIGH", "Possible sensitive data leaked in HTML comment"
        results.append({"text": text[:200], "risk": risk, "reason": reason})
    return results


KNOWN_BRANDS = {
    "gmail": "Google Gmail", "google": "Google", "paypal": "PayPal",
    "binance": "Binance Exchange", "coinbase": "Coinbase", "metamask": "MetaMask",
    "ledger": "Ledger Wallet", "trezor": "Trezor Wallet", "kraken": "Kraken",
    "bybit": "Bybit", "facebook": "Facebook", "microsoft": "Microsoft",
    "amazon": "Amazon", "apple": "Apple", "netflix": "Netflix",
    "instagram": "Instagram", "whatsapp": "WhatsApp", "telegram": "Telegram",
    "blockchain": "Blockchain.com", "exodus": "Exodus Wallet",
    "electrum": "Electrum", "trust wallet": "Trust Wallet",
    "police": "Law Enforcement Impersonation", "fbi": "FBI Impersonation",
    "interpol": "INTERPOL Impersonation",
}

PHISHING_PHRASES = [
    "enter your password", "verify your account", "confirm your identity",
    "your account has been suspended", "click here to unlock",
    "enter seed phrase", "enter mnemonic", "enter private key",
    "confirm your wallet", "login to continue", "account will be closed",
    "you have won", "claim your prize", "send btc to",
    "double your crypto", "guaranteed returns", "investment opportunity",
    "verify your bitcoin", "limited time offer", "act now",
]


def check_phishing_deep(html: str, url: str) -> dict:
    text = re.sub(r'<[^>]+>', ' ', html).lower()
    url_domain = urlparse(url).netloc.lower()
    brands, phrases = [], []
    for kw, name in KNOWN_BRANDS.items():
        if kw in text and kw not in url_domain:
            brands.append({"brand": name, "keyword": kw, "risk": "HIGH",
                            "reason": f"'{name}' mentioned but not in domain → impersonation"})
    for phrase in PHISHING_PHRASES:
        if phrase in text:
            phrases.append({"phrase": phrase, "risk": "CRITICAL",
                             "reason": "Classic phishing/scam language"})
    return {"brand_impersonation": brands, "phishing_phrases": phrases}


# ══════════════════════════════════════════════════════════════════════════════
#  RISK SCORE
# ══════════════════════════════════════════════════════════════════════════════

def calculate_total_risk(links, emails, crypto, forms, scripts, iframes, phishing, comments) -> tuple:
    score = 0
    for lk in links:
        if lk["risk"] == "HIGH":    score += 8
        elif lk["risk"] == "MEDIUM": score += 3
    score += len(crypto) * 12
    for f in forms:
        if f["risk"] == "CRITICAL": score += 25
        elif f["risk"] == "HIGH":   score += 15
        elif f["risk"] == "MEDIUM": score += 5
    score += len(scripts["external_scripts"]) * 8
    score += len(scripts["obfuscation"]) * 12
    for iframe in iframes:
        if iframe["risk"] == "HIGH": score += 10
    score += len(phishing["brand_impersonation"]) * 15
    score += len(phishing["phishing_phrases"]) * 20
    for comm in comments:
        if comm["risk"] == "HIGH": score += 8
    score = min(score, 100)
    if score >= 70:   sev = "CRITICAL"
    elif score >= 45: sev = "HIGH"
    elif score >= 20: sev = "MEDIUM"
    elif score > 0:   sev = "LOW"
    else:             sev = "CLEAN"
    return score, sev


# ══════════════════════════════════════════════════════════════════════════════
#  PRINT HELPERS
# ══════════════════════════════════════════════════════════════════════════════

RISK_COLOR = {
    "CRITICAL": Colors.RED, "HIGH": Colors.RED,
    "MEDIUM": Colors.YELLOW, "LOW": Colors.BLUE,
    "INFO": Colors.CYAN, "CLEAN": Colors.GREEN,
}


def _section(title: str, count: int, extra: str = ""):
    print(f"\n  {Colors.CYAN}{Colors.BOLD}{'─'*60}{Colors.RESET}")
    cnt_col = Colors.YELLOW if count > 0 else Colors.GRAY
    print(f"  {Colors.BOLD}{title}{Colors.RESET}  {cnt_col}[{count}]{Colors.RESET}  {Colors.GRAY}{extra}{Colors.RESET}")
    print(f"  {Colors.CYAN}{'─'*60}{Colors.RESET}")


def _item(risk: str, label: str, value: str, reason: str = ""):
    col = RISK_COLOR.get(risk, Colors.WHITE)
    print(f"  {col}[{risk:8}]{Colors.RESET}  {Colors.WHITE}{label:<16}{Colors.RESET} {value[:80]}")
    if reason:
        print(f"  {Colors.GRAY}{'':>28}↳ {reason}{Colors.RESET}")


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def analyze_onion(url: str, tor_port: int = 9050):
    print_section("🧅  DEEP .ONION SITE ANALYSIS")

    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    if ".onion" not in url:
        print(c("  [!] Warning: URL does not appear to be a .onion address.", Colors.YELLOW))

    print(f"  {Colors.CYAN}Target  :{Colors.RESET} {url}")
    print(f"  {Colors.CYAN}Tor Port:{Colors.RESET} {tor_port}")
    print(f"  {Colors.CYAN}Time    :{Colors.RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    # ── Tor check ─────────────────────────────────────────────────────────
    print(f"  {Colors.GRAY}[1/9] Checking Tor proxy...{Colors.RESET}")
    if not check_tor_running(tor_port):
        print_threat("HIGH", f"Tor not running on port {tor_port}.")
        print(f"  {Colors.GRAY}  ➜  sudo systemctl start tor   OR   launch Tor Browser{Colors.RESET}\n")
        return
    print(f"  {Colors.GREEN}[✓] Tor SOCKS5 proxy active on port {tor_port}{Colors.RESET}")

    # ── Fetch ─────────────────────────────────────────────────────────────
    print(f"\n  {Colors.GRAY}[2/9] Fetching site through Tor...{Colors.RESET}")
    try:
        status_code, html, headers, final_url = fetch_onion(url, tor_port)
    except RuntimeError as e:
        print_threat("HIGH", str(e))
        return

    redirect_note = f" (→ {final_url})" if final_url != url else ""
    print_result_box("HTTP Response", {
        "Status Code":   f"{status_code}{redirect_note}",
        "Content Size":  f"{len(html):,} chars",
        "Content-Type":  headers.get("Content-Type", "N/A")[:60],
        "Server":        headers.get("Server", "(hidden)"),
        "X-Powered-By":  headers.get("X-Powered-By", "(none)"),
        "Set-Cookie":    headers.get("Set-Cookie", "(none)")[:60],
    })

    # ── Metadata ─────────────────────────────────────────────────────────
    print(f"  {Colors.GRAY}[3/9] Extracting page metadata...{Colors.RESET}")
    metadata = extract_metadata(html)
    _section("📄  PAGE METADATA", len(metadata))
    for k, v in metadata.items():
        if k == "open_graph":
            for ok, ov in v.items():
                _item("INFO", f"og:{ok}", ov)
        else:
            _item("INFO", k, str(v))

    # ── All Links ─────────────────────────────────────────────────────────
    print(f"\n  {Colors.GRAY}[4/9] Classifying all links...{Colors.RESET}")
    all_links   = extract_all_links(html, url)
    onion_links = [l for l in all_links if l["type"] == "onion"]
    clearnet    = [l for l in all_links if l["type"] == "clearnet"]
    social      = [l for l in all_links if l["type"] == "social"]
    email_links = [l for l in all_links if l["type"] == "email_link"]
    js_links    = [l for l in all_links if l["type"] == "js_link"]
    crypto_lnks = [l for l in all_links if l["type"] == "crypto_link"]

    _section("🔗  ALL LINKS", len(all_links),
             f"onion:{len(onion_links)}  clearnet:{len(clearnet)}  social:{len(social)}")

    if clearnet:
        print(f"\n  {Colors.RED}{Colors.BOLD}  ⚠  CLEARNET LINKS (deanonymization risk):{Colors.RESET}")
        for lk in clearnet[:20]:
            _item(lk["risk"], "clearnet", lk["url"], lk["reason"])

    if social:
        print(f"\n  {Colors.YELLOW}  SOCIAL MEDIA LINKS:{Colors.RESET}")
        for lk in social[:15]:
            _item(lk["risk"], "social", lk["url"], lk["reason"])

    if onion_links:
        print(f"\n  {Colors.CYAN}  .ONION LINKS:{Colors.RESET}")
        for lk in onion_links[:25]:
            _item(lk["risk"], ".onion", lk["url"], lk["reason"])

    if email_links:
        print(f"\n  {Colors.CYAN}  EMAIL LINKS (mailto:):{Colors.RESET}")
        for lk in email_links:
            _item(lk["risk"], "mailto", lk["url"])

    if crypto_lnks:
        print(f"\n  {Colors.YELLOW}  DIRECT CRYPTO PAYMENT LINKS:{Colors.RESET}")
        for lk in crypto_lnks:
            _item(lk["risk"], "crypto", lk["url"], lk["reason"])

    if js_links:
        print(f"\n  {Colors.YELLOW}  JAVASCRIPT LINKS:{Colors.RESET}")
        for lk in js_links[:10]:
            _item(lk["risk"], "js:", lk["url"])

    # ── Emails ────────────────────────────────────────────────────────────
    print(f"\n  {Colors.GRAY}[5/9] Extracting email addresses...{Colors.RESET}")
    emails = extract_emails(html)
    _section("📧  EMAIL ADDRESSES", len(emails))
    if emails:
        for em in emails:
            _item(em["risk"], "email", em["email"], em["reason"])
    else:
        print(f"  {Colors.GRAY}  None found.{Colors.RESET}")

    # ── Crypto Wallets ────────────────────────────────────────────────────
    print(f"\n  {Colors.GRAY}[6/9] Scanning for crypto wallet addresses...{Colors.RESET}")
    crypto_addrs = extract_crypto_addresses(html)
    _section("₿  CRYPTO WALLET ADDRESSES", len(crypto_addrs))
    if crypto_addrs:
        for ca in crypto_addrs:
            _item(ca["risk"], ca["type"], ca["address"], ca["reason"])
    else:
        print(f"  {Colors.GRAY}  None found.{Colors.RESET}")

    # ── Forms ─────────────────────────────────────────────────────────────
    print(f"\n  {Colors.GRAY}[7/9] Analyzing forms and input fields...{Colors.RESET}")
    forms = extract_forms_deep(html, url)
    _section("📝  FORMS & INPUT FIELDS", len(forms))
    if forms:
        for i, form in enumerate(forms, 1):
            col = RISK_COLOR.get(form["risk"], Colors.WHITE)
            print(f"\n  {col}{Colors.BOLD}  Form #{i}  [{form['risk']}]  {form['method']} → {form['action'][:65]}{Colors.RESET}")
            for r in form["reasons"]:
                print(f"    {Colors.RED}  ⚠  {r}{Colors.RESET}")
            for inp in form["inputs"]:
                ic = Colors.RED if inp["type"] == "password" else Colors.GRAY
                ph = f"  placeholder='{inp['placeholder']}'" if inp["placeholder"] else ""
                print(f"    {ic}  ┣ [{inp['type']:10}]  name='{inp['name']}'{ph}{Colors.RESET}")
    else:
        print(f"  {Colors.GRAY}  No forms found.{Colors.RESET}")

    # ── Scripts ───────────────────────────────────────────────────────────
    print(f"\n  {Colors.GRAY}[8/9] Analyzing scripts, iframes, images, comments...{Colors.RESET}")
    scripts  = extract_scripts(html)
    iframes  = extract_iframes(html)
    images   = extract_images(html, url)
    phones   = extract_phones(html)
    comments = extract_comments(html)

    _section("⚙   SCRIPTS",
             len(scripts["external_scripts"]) + scripts["inline_count"],
             f"inline:{scripts['inline_count']}  external:{len(scripts['external_scripts'])}  obfuscation:{len(scripts['obfuscation'])}")
    if scripts["external_scripts"]:
        for sc in scripts["external_scripts"]:
            _item(sc["risk"], "ext src", sc["src"], sc["reason"])
    if scripts["obfuscation"]:
        print(f"\n  {Colors.RED}  Obfuscation detected:{Colors.RESET}")
        for ob in scripts["obfuscation"]:
            _item(ob["risk"], "pattern", ob["pattern"], ob["reason"])
    if not scripts["external_scripts"] and not scripts["obfuscation"]:
        print(f"  {Colors.GREEN}  No suspicious scripts.{Colors.RESET}")

    if iframes:
        _section("🖼   IFRAMES", len(iframes))
        for iframe in iframes:
            _item(iframe["risk"], "src", iframe["src"], iframe["reason"])

    if images:
        cl_imgs = [img for img in images if img["risk"] == "HIGH"]
        _section("🖼   IMAGES", len(images), f"{len(cl_imgs)} clearnet src (IP leak risk)")
        for img in images[:25]:
            _item(img["risk"], "src", img["src"], img["reason"])

    if phones:
        _section("📞  PHONE NUMBERS", len(phones))
        for ph in phones:
            _item(ph["risk"], "phone", ph["number"], ph["reason"])

    if comments:
        sens = [co for co in comments if co["risk"] == "HIGH"]
        _section("💬  HTML COMMENTS", len(comments), f"{len(sens)} with sensitive data")
        for co in comments:
            _item(co["risk"], "comment", co["text"][:80], co["reason"])

    # ── Phishing ──────────────────────────────────────────────────────────
    print(f"\n  {Colors.GRAY}[9/9] Phishing & brand impersonation checks...{Colors.RESET}")
    phishing = check_phishing_deep(html, url)
    _section("🎣  PHISHING ANALYSIS",
             len(phishing["brand_impersonation"]) + len(phishing["phishing_phrases"]))
    if phishing["brand_impersonation"]:
        print(f"  {Colors.RED}  Brand Impersonation:{Colors.RESET}")
        for bi in phishing["brand_impersonation"]:
            _item(bi["risk"], bi["brand"], f"keyword='{bi['keyword']}'", bi["reason"])
    if phishing["phishing_phrases"]:
        print(f"  {Colors.RED}  Phishing Phrases Detected:{Colors.RESET}")
        for pp in phishing["phishing_phrases"]:
            _item(pp["risk"], "phrase", f"'{pp['phrase']}'", pp["reason"])
    if not phishing["brand_impersonation"] and not phishing["phishing_phrases"]:
        print(f"  {Colors.GREEN}  No phishing indicators found.{Colors.RESET}")

    # ══ FINAL VERDICT ══════════════════════════════════════════════════════
    score, severity = calculate_total_risk(
        all_links, emails, crypto_addrs, forms, scripts, iframes, phishing, comments
    )
    sev_col  = RISK_COLOR.get(severity, Colors.WHITE)
    bar_len  = int(score / 5)
    bar      = "█" * bar_len + "░" * (20 - bar_len)

    print(f"\n  {Colors.CYAN}{'═'*60}{Colors.RESET}")
    print(f"  {Colors.BOLD}  SCAN COMPLETE — FINAL VERDICT{Colors.RESET}")
    print(f"  {Colors.CYAN}{'═'*60}{Colors.RESET}\n")
    print(f"  {sev_col}{Colors.BOLD}  RISK SCORE   :  {score}/100   [{bar}]")
    print(f"  THREAT LEVEL :  {severity}{Colors.RESET}\n")

    rows = [
        ("Total links found",      len(all_links),   False),
        ("Clearnet links ⚠",       len(clearnet),     True),
        ("Social media links",     len(social),       True),
        ("Email addresses",        len(emails),       True),
        ("Crypto wallet addresses",len(crypto_addrs), True),
        ("Forms found",            len(forms),        True),
        ("External scripts",       len(scripts["external_scripts"]), True),
        ("JS obfuscation patterns",len(scripts["obfuscation"]),      True),
        ("Iframes",                len(iframes),      True),
        ("Phone numbers",          len(phones),       True),
        ("Brand impersonation",    len(phishing["brand_impersonation"]), True),
        ("Phishing phrases",       len(phishing["phishing_phrases"]),    True),
        ("Sensitive HTML comments",len([co for co in comments if co["risk"] == "HIGH"]), True),
    ]
    for label, val, is_threat in rows:
        vc = (Colors.RED if val > 0 and is_threat else Colors.GREEN if val == 0 else Colors.WHITE)
        flag = f" {Colors.RED}⚠{Colors.RESET}" if val > 0 and is_threat else ""
        print(f"  {Colors.GRAY}{label:<30}{Colors.RESET} {vc}{val}{Colors.RESET}{flag}")

    print(f"\n  {Colors.CYAN}{'═'*60}{Colors.RESET}\n")

    if severity in ("CRITICAL", "HIGH"):
        print(c("  ⛔  HIGH RISK — extreme caution advised.", Colors.RED))
    elif severity == "MEDIUM":
        print(c("  ⚠   Moderate risk — proceed carefully.", Colors.YELLOW))
    else:
        print(c("  ✓   Site appears relatively low-risk (static analysis only).", Colors.GREEN))
    print()

    # Log event
    log_event("ONION_SCAN", severity, url, {
        "status_code": status_code,
        "title":       metadata.get("title", ""),
        "risk_score":  score,
        "total_links": len(all_links),
        "clearnet":    len(clearnet),
        "emails":      len(emails),
        "crypto":      len(crypto_addrs),
        "forms":       len(forms),
        "ext_scripts": len(scripts["external_scripts"]),
        "obfuscation": len(scripts["obfuscation"]),
        "phishing_brands":  len(phishing["brand_impersonation"]),
        "phishing_phrases": len(phishing["phishing_phrases"]),
        "findings": (
            [f"clearnet: {l['url']}" for l in clearnet[:5]] +
            [f"email: {e['email']}" for e in emails[:5]] +
            [f"crypto: {ca['address'][:20]}" for ca in crypto_addrs[:3]] +
            [f"phishing: {p['phrase']}" for p in phishing["phishing_phrases"][:3]]
        ),
    })
