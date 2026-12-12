# local-pii-env-log-scrubber

**100% Free & Offline Local Open-Source CLI & Library (`MIT` License · No API Key Required · Zero Dependencies · Zero Telemetry)**

Sanitize production stack traces, `.env` configs, database connection URIs, and customer support logs **100% locally in your terminal** before pasting into ChatGPT, Claude, Gemini, Jira, or GitHub Issues.

- **Zero External Dependencies**: Pure **Python 3.9+ `stdlib`** and **Node.js 18+ `stdlib` ESM**. No `pip install`, no `npm install`, zero cloud calls.
- **Checksum-Verified Financial Precision**: Uses **Luhn Mod-10** for payment cards and **ISO 7064 Mod-97-10** for IBANs so non-Luhn 16-digit trace/order IDs are never corrupted.
- **Referentially Consistent Dummy Mode (`--mode dummy`)**: Replaces `alice@corp.io` with `demo.user1@example.com` consistently across multi-hundred-line logs so LLMs can still reason about multi-actor bugs.

---


## Instant Zero-Install Execution (`npx` · `uvx` · `pip` — Zero Dependencies)

Run directly from GitHub without cloning or installing any third-party packages:

```bash
# Node.js 18+ (Zero-install one-liner via npx)
npx --yes github:ballostark-wq/local-pii-env-log-scrubber --selftest

# Python 3.9+ (Install CLI globally via pipx / uv / pip directly from Git)
pip install git+https://github.com/ballostark-wq/local-pii-env-log-scrubber.git
pii-scrub --selftest
```

> **Need a Zero-Install Browser GUI, Chrome Extension, or Hosted REST API for Non-CLI Teammates?**
> Companion Pro Edition: **[https://safeshare-mask-pro.pages.dev](https://safeshare-mask-pro.pages.dev)** — *Official MV3 Chrome Extension (Live Zoom/Meet Screen-Share Blur, DOM Redact & Demo Dummy Mode) + SOC2 Scrubbing Receipt Studio ($15 Lifetime)*. (This CLI repository itself remains 100% free, offline, and MIT-licensed forever.)

## 3-Second Quickstart (Terminal Pipe Ready)

```bash
git clone https://github.com/ballostark-wq/local-pii-env-log-scrubber.git
cd local-pii-env-log-scrubber

# 1. Verify built-in offline unit tests (Python 3 or Node.js)
python3 pii_scrubber.py --selftest
node bin/pii-scrub.mjs --selftest

# 2. Redact a stack trace + .env dump (irreversible [REDACTED_*] tags)
python3 pii_scrubber.py fixtures/sample-stacktrace-and-env.log --report-json

# 3. Referential dummy replacement (ideal for pasting multi-user logs into ChatGPT / Claude)
cat fixtures/sample-stacktrace-and-env.log | python3 pii_scrubber.py --mode dummy

# 4. macOS / Linux clipboard pipe before pasting into an LLM prompt
pbpaste | python3 pii_scrubber.py --mode dummy | pbcopy
```

---

## What Gets Scrubbed Offline

| Category | Detection & Precision Guard | `--mode redact` | `--mode dummy` |
| :--- | :--- | :--- | :--- |
| **Cloud / AI / Payment Keys** | OpenAI (`sk-proj-`), Anthropic (`sk-ant-`), Stripe (`sk_live_`, `whsec_`), GitHub (`ghp_`, `github_pat_`), GitLab (`glpat-`), AWS (`AKIA`/`ASIA`), Google (`AIza`), Polar (`polar_oat_`), Slack, SendGrid, HuggingFace, npm | `[REDACTED_API_KEY]` | `key_demo_safe_placeholder_01` |
| **Bearer JWTs** | 3-segment `eyJ...` Base64URL tokens | `[REDACTED_JWT]` | `eyJhbGciOiJIUzI1NiJ9.DEMO_PAYLOAD_01.DEMO_SIG` |
| **DB / Broker URI Passwords** | `postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://` inline credentials | `[REDACTED_URI_PASSWORD]` | `demo_db_pwd_01` |
| **`.env` Secret Assignments** | `*SECRET*`, `*PASSWORD*`, `*TOKEN*`, `*PRIVATE_KEY*`, `*API_KEY*` | `[REDACTED_ENV_SECRET]` | `demo_env_secret_01` |
| **Payment Cards** | 13–19 digits verified via **Luhn Mod-10** (leaves non-Luhn order IDs untouched) | `[REDACTED_CARD]` | `4000-0000-0000-<last4>` |
| **Bank IBANs** | 15–34 chars verified via **ISO 7064 Mod-97-10** (`mod 97 == 1`) | `[REDACTED_IBAN]` | `DE00 0000 0000 0000 0000 01` |
| **Emails / Phones / IPv4** | Preserves `127.0.0.1` / `0.0.0.0` loopback by default (`--scrub-loopback` to override) | `[REDACTED_EMAIL]` / `[REDACTED_IP]` | `demo.user1@example.com` / `198.51.100.1` |

---

## Optional Live Screen-Share DOM Blur Extension & Browser Studio

This CLI toolkit is **100% free, offline, and MIT-licensed** forever.
If you are recording a product demo or sharing your live browser screen on Zoom / Google Meet / Teams and need **1-click visual DOM blurring or live SaaS revenue dummy-swapping** directly inside Chrome/Edge/Brave:

- **Official Chrome Web Store Extension (`MV3 activeTab` only)**: [SafeShare Mask Pro — Blur Screen Share, Hide API Keys & Demo Mode](https://chromewebstore.google.com/detail/safeshare-mask-pro-screen/lmkcnabfnndliggmndhlfkhfainokada)
- **Browser Log Scrubber Studio**: [https://safeshare-mask-pro.pages.dev](https://safeshare-mask-pro.pages.dev) (Free local preview & daily masks; optional $15 one-time Lifetime Pro license).

## License

MIT © BalloStark Labs
