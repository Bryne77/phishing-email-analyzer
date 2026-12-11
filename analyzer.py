"""
Phishing Email Analyzer - Week 1: Parse an email
Usage: python analyzer.py path/to/email.eml
"""

import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

URL_PATTERN = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)


def load_email(path):
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def get_basic_info(msg):
    from_name, from_addr = parseaddr(msg.get("From", ""))
    _, reply_to = parseaddr(msg.get("Reply-To", ""))
    return {
        "from_name": from_name,
        "from_address": from_addr,
        "reply_to": reply_to or "(none)",
        "subject": msg.get("Subject", "(no subject)"),
        "date": msg.get("Date", "(unknown)"),
    }


def get_body_text(msg):
    parts = []
    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                parts.append(part.get_content())
            except Exception:
                payload = part.get_payload(decode=True) or b""
                parts.append(payload.decode("utf-8", errors="ignore"))
    return "\n".join(parts)


def get_links(msg):
    links = URL_PATTERN.findall(get_body_text(msg))
    return sorted(set(link.rstrip(".,;") for link in links))


def get_attachments(msg):
    attachments = []
    for part in msg.iter_attachments():
        payload = part.get_payload(decode=True) or b""
        attachments.append({
            "filename": part.get_filename() or "(unnamed)",
            "type": part.get_content_type(),
            "size_bytes": len(payload),
        })
    return attachments


def print_report(info, links, attachments):
    print("=" * 50)
    print(" PHISHING EMAIL ANALYZER - Basic Report")
    print("=" * 50)
    print(f"From:      {info['from_name']} <{info['from_address']}>")
    print(f"Reply-To:  {info['reply_to']}")
    print(f"Subject:   {info['subject']}")
    print(f"Date:      {info['date']}")

    print(f"\nLinks found: {len(links)}")
    for link in links:
        print(f"  - {link}")

    print(f"\nAttachments found: {len(attachments)}")
    for a in attachments:
        print(f"  - {a['filename']} ({a['type']}, {a['size_bytes']} bytes)")
    print("=" * 50)


def main():
    if len(sys.argv) != 2:
        print("Usage: python analyzer.py path/to/email.eml")
        sys.exit(1)

    msg = load_email(sys.argv[1])
    print_report(get_basic_info(msg), get_links(msg), get_attachments(msg))


if __name__ == "__main__":
    main()
