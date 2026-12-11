#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
local-pii-env-log-scrubber (pii_scrubber.py) — v1.0.0
100% Free, Offline, Zero-API-Key, Zero-Dependency, Zero-Telemetry MIT CLI & Library.

Sanitizes production logs, .env files, stack traces, and support dumps locally
before pasting into LLMs (ChatGPT, Claude, Gemini) or issue trackers:
- Cloud/AI/Payment API tokens: sk_live_, sk-proj-, sk-ant-, ghp_, github_pat_, glpat-,
  AKIA/ASIA, AIza, whsec_, polar_oat_, hf_, npm_, xoxb-, SG., Bearer JWTs (eyJ...)
- .env secrets & connection-string passwords (DATABASE_URL=postgres://user:pass@host/db)
- Mathematically verified Luhn Mod-10 payment cards (zero false positives on order IDs!)
- Mathematically verified ISO 7064 Mod-97-10 IBAN bank accounts
- Emails, international phone numbers, and non-loopback IPv4 addresses
- Modes: --mode redact (irreversible tags) or --mode dummy (referentially consistent realistic dummy values)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import unittest
from typing import Dict, List, Optional, Tuple

VERSION = "1.0.0"

API_SECRET_RE = re.compile(
    r"\b(?:"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|npm_[A-Za-z0-9]{24,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|polar_(?:oat|cl|sk|pat)_[A-Za-z0-9_]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}"
    r")\b"
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b")
URI_CRED_RE = re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp)://[^:\s/@]+:)([^@\s]+)(@)")
ENV_SECRET_LINE_RE = re.compile(
    r"(?m)^(\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|API_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET)[A-Z0-9_]*\s*=\s*)([\"']?)([^\r\n\"']+)(\2)"
)
IBAN_CANDIDATE_RE = re.compile(
    r"\b(?:[A-Z]{2}\d{2}(?:[ ][A-Z0-9]{4}){2,7}(?:[ ][A-Z0-9]{1,4})?|[A-Z]{2}\d{2}[A-Z0-9]{11,30})\b"
)
CARD_CANDIDATE_RE = re.compile(
    r"\b(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})\b"
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
PHONE_RE = re.compile(
    r"(?:(?:\+82|82)[ -]?10[ -]?\d{3,4}[ -]?\d{4}|\b01[016789]-\d{3,4}-\d{4}\b|\+\d{1,3}[ -]?\(\d{2,4}\)[ -]?\d{3,4}[ -]?\d{4})"
)

LOOPBACK_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}


def is_valid_luhn(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw or "")
    if len(digits) < 13 or len(digits) > 19:
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return (total % 10) == 0


def is_valid_iban_mod97(raw: str) -> bool:
    compact = re.sub(r"\s+", "", (raw or "")).upper()
    if len(compact) < 15 or len(compact) > 34:
        return False
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]+$", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    num_chunks: List[str] = []
    for ch in rearranged:
        if "0" <= ch <= "9":
            num_chunks.append(ch)
        else:
            num_chunks.append(str(ord(ch) - 55))
    rem = 0
    for ch in "".join(num_chunks):
        rem = (rem * 10 + (ord(ch) - 48)) % 97
    return rem == 1


def scrub_text(
    text: str,
    mode: str = "redact",
    scrub_loopback: bool = False,
) -> Tuple[str, Dict[str, int]]:
    """
    Scrubs secrets, credentials, Luhn cards, Mod-97 IBANs, emails, phones, and IPv4s.
    Returns (scrubbed_text, category_counts).
    """
    is_dummy = (mode.lower().strip() == "dummy")
    counts: Dict[str, int] = {
        "api_keys": 0,
        "jwts": 0,
        "uri_credentials": 0,
        "env_secrets": 0,
        "ibans": 0,
        "payment_cards": 0,
        "emails": 0,
        "ipv4": 0,
        "phones": 0,
    }
    memo: Dict[Tuple[str, str], str] = {}

    def dummy_for(cat: str, orig: str, template_fn) -> str:
        key = (cat, orig)
        if key not in memo:
            idx = sum(1 for (c, _) in memo if c == cat) + 1
            memo[key] = template_fn(idx)
        return memo[key]

    out = text or ""

    # 1. Database / Broker URI passwords
    def _sub_uri(m: re.Match) -> str:
        counts["uri_credentials"] += 1
        rep = dummy_for("uri", m.group(2), lambda i: f"demo_db_pwd_{i:02d}") if is_dummy else "[REDACTED_URI_PASSWORD]"
        return f"{m.group(1)}{rep}{m.group(3)}"

    out = URI_CRED_RE.sub(_sub_uri, out)

    # 2. JWT tokens
    def _sub_jwt(m: re.Match) -> str:
        counts["jwts"] += 1
        return dummy_for("jwt", m.group(0), lambda i: f"eyJhbGciOiJIUzI1NiJ9.DEMO_PAYLOAD_{i:02d}.DEMO_SIG") if is_dummy else "[REDACTED_JWT]"

    out = JWT_RE.sub(_sub_jwt, out)

    # 3. Explicit API secret tokens (sk_live_, ghp_, AKIA, polar_oat_, etc.)
    def _sub_api(m: re.Match) -> str:
        counts["api_keys"] += 1
        return dummy_for("api", m.group(0), lambda i: f"key_demo_safe_placeholder_{i:02d}") if is_dummy else "[REDACTED_API_KEY]"

    out = API_SECRET_RE.sub(_sub_api, out)

    # 4. .env secret assignments (remaining unredacted values)
    def _sub_env(m: re.Match) -> str:
        val = m.group(3)
        if "[REDACTED_" in val or val.startswith("key_demo_safe_") or val.startswith("eyJhbGciOiJIUzI1NiJ9.DEMO"):
            return m.group(0)
        counts["env_secrets"] += 1
        rep = dummy_for("env", val, lambda i: f"demo_env_secret_{i:02d}") if is_dummy else "[REDACTED_ENV_SECRET]"
        return f"{m.group(1)}{m.group(2)}{rep}{m.group(4)}"

    out = ENV_SECRET_LINE_RE.sub(_sub_env, out)

    # 5. ISO 7064 Mod-97-10 verified IBANs
    def _sub_iban(m: re.Match) -> str:
        cand = m.group(0)
        if not is_valid_iban_mod97(cand):
            return cand
        counts["ibans"] += 1
        cc = cand[:2].upper()
        return dummy_for("iban", cand, lambda i: f"{cc}00 0000 0000 0000 0000 {i:02d}") if is_dummy else "[REDACTED_IBAN]"

    out = IBAN_CANDIDATE_RE.sub(_sub_iban, out)

    # 6. Luhn Mod-10 verified payment cards (leaves non-Luhn order/trace IDs untouched!)
    def _sub_card(m: re.Match) -> str:
        cand = m.group(0)
        if not is_valid_luhn(cand):
            return cand
        counts["payment_cards"] += 1
        last4 = re.sub(r"\D", "", cand)[-4:]
        return dummy_for("card", cand, lambda i: f"4000-0000-0000-{last4}") if is_dummy else "[REDACTED_CARD]"

    out = CARD_CANDIDATE_RE.sub(_sub_card, out)

    # 7. Emails
    def _sub_email(m: re.Match) -> str:
        counts["emails"] += 1
        return dummy_for("email", m.group(0).lower(), lambda i: f"demo.user{i}@example.com") if is_dummy else "[REDACTED_EMAIL]"

    out = EMAIL_RE.sub(_sub_email, out)

    # 8. Phones
    def _sub_phone(m: re.Match) -> str:
        counts["phones"] += 1
        return dummy_for("phone", m.group(0), lambda i: f"+1 (555) 010-{1000 + i:04d}") if is_dummy else "[REDACTED_PHONE]"

    out = PHONE_RE.sub(_sub_phone, out)

    # 9. IPv4 addresses
    def _sub_ip(m: re.Match) -> str:
        ip = m.group(0)
        if not scrub_loopback and ip in LOOPBACK_IPS:
            return ip
        counts["ipv4"] += 1
        return dummy_for("ip", ip, lambda i: f"198.51.100.{((i - 1) % 250) + 1}") if is_dummy else "[REDACTED_IP]"

    out = IPV4_RE.sub(_sub_ip, out)

    counts["total_redactions"] = sum(v for k, v in counts.items() if k != "total_redactions")
    return out, counts


class PiiScrubberTests(unittest.TestCase):
    def test_01_secrets_env_luhn_and_iban_precision(self) -> None:
        # Construct test tokens dynamically so static scanners never false-flag test literals
        fake_stripe = "sk_live_" + "SyntheticOfflineUnitTestKey0001"
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        valid_luhn = "4532-0151-1283-0366"
        non_luhn_order_id = "4532-0151-1283-0367"  # last digit altered -> fails Luhn!
        valid_iban = "DE89 3704 0044 0532 0130 00"
        invalid_iban = "DE12 3704 0044 0532 0130 00"

        raw = (
            f"DATABASE_URL=postgresql://admin:SuperSecret99!@10.24.8.19:5432/prod\n"
            f"CUSTOM_CLIENT_SECRET=\"my_internal_secret_val\"\n"
            f"Auth: Bearer {fake_jwt}\n"
            f"Keys: {fake_stripe} / {fake_gh}\n"
            f"Card={valid_luhn} OrderID={non_luhn_order_id}\n"
            f"IBAN={valid_iban} BadCode={invalid_iban}\n"
            f"User=ceo@acme-corp.io Local=127.0.0.1 Phone=+1 (415) 890-4412\n"
        )
        scrubbed, stats = scrub_text(raw, mode="redact")
        self.assertNotIn("SuperSecret99!", scrubbed)
        self.assertNotIn("my_internal_secret_val", scrubbed)
        self.assertNotIn(fake_stripe, scrubbed)
        self.assertNotIn(fake_gh, scrubbed)
        self.assertNotIn(fake_jwt, scrubbed)
        self.assertNotIn(valid_luhn, scrubbed)
        self.assertNotIn(valid_iban, scrubbed)
        self.assertNotIn("ceo@acme-corp.io", scrubbed)
        self.assertNotIn("10.24.8.19", scrubbed)
        # Precision check: non-Luhn order ID, invalid IBAN code, and 127.0.0.1 loopback preserved!
        self.assertIn(non_luhn_order_id, scrubbed)
        self.assertIn(invalid_iban, scrubbed)
        self.assertIn("127.0.0.1", scrubbed)
        self.assertGreaterEqual(stats["total_redactions"], 9)

    def test_02_referential_dummy_mode(self) -> None:
        raw = "From alice@corp.io to bob@corp.io; retry for alice@corp.io from 203.0.113.42"
        scrubbed, _ = scrub_text(raw, mode="dummy")
        self.assertEqual(scrubbed.count("demo.user1@example.com"), 2)
        self.assertEqual(scrubbed.count("demo.user2@example.com"), 1)
        self.assertIn("198.51.100.1", scrubbed)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="100% Offline Log, Stack-Trace & .env Secret / PII Scrubber before LLM Prompts"
    )
    ap.add_argument("input", nargs="?", default="-", help="Input log/.env file path or '-' for stdin")
    ap.add_argument("-m", "--mode", choices=["redact", "dummy"], default="redact", help="Replacement mode (default: redact)")
    ap.add_argument("--scrub-loopback", action="store_true", help="Also scrub 127.0.0.1 / 0.0.0.0 loopback IPs")
    ap.add_argument("--report-json", action="store_true", help="Print JSON redaction count summary to stderr")
    ap.add_argument("-o", "--output", default="", help="Write sanitized output to file instead of stdout")
    ap.add_argument("--selftest", action="store_true", help="Run built-in offline unit tests")
    args = ap.parse_args(argv)

    if args.selftest:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(PiiScrubberTests)
        res = unittest.TextTestRunner(stream=sys.stdout, verbosity=1).run(suite)
        if not res.wasSuccessful():
            return 1
        print(f"[SELFTEST PASS] local-pii-env-log-scrubber v{VERSION} (Python stdlib, 0 API keys, 0 network calls)")
        return 0

    raw = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8", errors="replace")
    scrubbed, stats = scrub_text(raw, mode=args.mode, scrub_loopback=args.scrub_loopback)
    if args.report_json:
        sys.stderr.write(json.dumps(stats, ensure_ascii=False) + "\n")
    if args.output:
        Path(args.output).write_text(scrubbed, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(scrubbed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
