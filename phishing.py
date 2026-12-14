"""Offline analysis of reported email messages and phishing indicators."""
# AI-assisted (ChatGPT); review the implementation and verify every result before submission.
import csv
import glob
import os
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
import sec_utils

TRUSTED = "sembaruthi.example"
BRAND = "sembaruthi"
URL_RE = re.compile(r'https?://[^\s"\'<>]+', re.I)


def load_email(path):
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def auth_results(msg):
    result = {"spf": "none", "dkim": "none", "dmarc": "none"}
    for header in msg.get_all("Authentication-Results", []):
        for key in result:
            matches = re.findall(r'(?:^|[;\s])' + key + r'=([a-zA-Z]+)', str(header), re.I)
            if matches:
                result[key] = matches[-1].lower()
    return result


def _address_domain(value):
    if not value:
        return None
    addr = parseaddr(str(value))[1]
    return addr.rsplit("@", 1)[1].lower() if "@" in addr else None


def sender_domains(msg):
    return {"from": _address_domain(msg.get("From")),
            "return_path": _address_domain(msg.get("Return-Path")),
            "reply_to": _address_domain(msg.get("Reply-To"))}


def body_texts(msg):
    parts = msg.walk() if msg.is_multipart() else [msg]
    out = []
    for part in parts:
        if part.get_content_disposition() == "attachment" or part.get_filename():
            continue
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            try: text = part.get_content()
            except (LookupError, UnicodeDecodeError, KeyError):
                raw = part.get_payload(decode=True) or b""
                text = raw.decode(part.get_content_charset() or "utf-8", errors="replace")
            out.append((ctype, str(text)))
    return out


def extract_urls(msg):
    urls = set()
    for _, text in body_texts(msg):
        for url in URL_RE.findall(text):
            urls.add(url.rstrip(".,)"))
    return sorted(urls)


class _AnchorParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.links = []; self.href = None; self.text = []
    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self.href = dict(attrs).get("href"); self.text = []
    def handle_data(self, data):
        if self.href is not None: self.text.append(data)
    def handle_endtag(self, tag):
        if tag.lower() == "a" and self.href is not None:
            self.links.append(("".join(self.text).strip(), self.href)); self.href = None; self.text = []


def link_mismatches(msg):
    mismatches = []
    for ctype, text in body_texts(msg):
        if ctype == "text/html":
            parser = _AnchorParser(); parser.feed(text)
            for visible, href in parser.links:
                if visible.lower().startswith("http") and sec_utils.url_domain(visible) != sec_utils.url_domain(href):
                    mismatches.append((visible, href))
    return mismatches


def attachments(msg):
    out = []
    for part in msg.walk() if msg.is_multipart() else [msg]:
        filename = part.get_filename()
        if filename:
            data = part.get_payload(decode=True) or b""
            out.append({"filename": str(filename), "size": len(data), "sha256": sec_utils.sha256_hex(data)})
    return out


def originating_ip(msg):
    received = msg.get_all("Received", [])
    for header in reversed(received):
        found = re.findall(r'\[([0-9a-fA-F:.]+)\]', str(header))
        for candidate in found:
            try:
                import ipaddress
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    return None


def _registered(domain):
    if not domain: return None
    labels = domain.lower().strip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else domain.lower()


def is_lookalike(domain):
    if not domain: return False
    registered = _registered(domain)
    if registered == TRUSTED: return False
    first = registered.split(".")[0]
    return any(sec_utils.levenshtein(part, BRAND) <= 2 for part in first.split("-"))


def score_email(msg):
    score, reasons = 0, []
    auth, domains = auth_results(msg), sender_domains(msg)
    def add(condition, points, reason):
        nonlocal score
        if condition: score += points; reasons.append(reason)
    add(auth["spf"] != "pass", 2, "SPF did not pass")
    add(auth["dkim"] != "pass", 1, "DKIM did not pass")
    add(auth["dmarc"] == "fail", 2, "DMARC failed")
    add(bool(domains["reply_to"] and domains["reply_to"] != domains["from"]), 2, "Reply-To domain differs from From")
    add(bool(domains["return_path"] and domains["return_path"] != domains["from"]), 1, "Return-Path domain differs from From")
    add(is_lookalike(domains["from"]), 3, "From domain is a look-alike")
    mismatches = link_mismatches(msg)
    add(bool(mismatches), 3, "Visible link and destination domains differ")
    urls = extract_urls(msg)
    add(any(is_lookalike(sec_utils.url_domain(u)) for u in urls), 2, "A URL uses a look-alike domain")
    add(any(u.lower().startswith("http://") for u in urls), 1, "A URL uses unencrypted HTTP")
    dangerous = (".html", ".htm", ".exe", ".js", ".zip", ".iso", ".scr", ".vbs")
    add(any(a["filename"].lower().endswith(dangerous) for a in attachments(msg)), 2, "Potentially dangerous attachment")
    subject = str(msg.get("Subject", "")).lower()
    words = ("urgent", "suspend", "overdue", "immediately", "verify", "won", "winner", "prize", "gift", "today", "confidential")
    add(any(w in subject for w in words), 1, "Urgent or enticing subject wording")
    body = " ".join(t.lower() for _, t in body_texts(msg))
    add(any(w in body for w in ("bank transfer", "wire transfer", "gift card", "upi")), 2, "Requests transfer, gift card or UPI payment")
    return score, reasons


def verdict(score):
    return "phishing" if score >= 6 else "suspicious" if score >= 3 else "clean"


def analyse(path):
    msg = load_email(path); score, reasons = score_email(msg)
    return {"file": os.path.basename(path), "from": str(msg.get("From", "")), "subject": str(msg.get("Subject", "")),
            "auth": auth_results(msg), "score": score, "verdict": verdict(score), "reasons": reasons}


def iocs(path):
    msg = load_email(path); source = os.path.basename(path); rows = []
    ip = originating_ip(msg)
    if ip: rows.append(("ip", sec_utils.defang(ip), source))
    domains = set()
    for d in sender_domains(msg).values():
        if d and _registered(d) != TRUSTED: domains.add(d)
    for u in extract_urls(msg):
        d = sec_utils.url_domain(u)
        if d and _registered(d) != TRUSTED: domains.add(d)
    for d in sorted(domains): rows.append(("domain", sec_utils.defang(d), source))
    for u in extract_urls(msg):
        if _registered(sec_utils.url_domain(u)) != TRUSTED:
            rows.append(("url", sec_utils.defang(u), source))
    for a in attachments(msg): rows.append(("sha256", a["sha256"], source))
    return rows


def write_iocs(rows, path="out/iocs.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["type", "value", "source"]); w.writerows(rows)
    return path


def main(argv=None):
    files = sorted(glob.glob("data/emails/*.eml")); rows = []
    for path in files:
        a = analyse(path); au = a["auth"]
        print(f'{a["file"]}: score {a["score"]} -> {a["verdict"]} (spf={au["spf"]} dkim={au["dkim"]} dmarc={au["dmarc"]})')
        if a["verdict"] == "phishing": rows.extend(iocs(path))
    # Keep rows unique while preserving their first occurrence.
    rows = list(dict.fromkeys(rows))
    write_iocs(rows)
    print(f"IOCs: {len(rows)} saved to out/iocs.csv")
    return 0

if __name__ == "__main__":
    sys.exit(main())
