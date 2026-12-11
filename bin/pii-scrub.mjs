#!/usr/bin/env node
/**
 * local-pii-env-log-scrubber (bin/pii-scrub.mjs) — v1.0.0
 * 100% Offline, Zero-Dependency Node.js ESM CLI & Library (MIT License).
 * Zero API keys, zero npm dependencies, zero network calls.
 */

import fs from "node:fs";
import assert from "node:assert/strict";

export const VERSION = "1.0.0";

const API_SECRET_RE = /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{24,}|AIza[0-9A-Za-z_-]{35}|(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|polar_(?:oat|cl|sk|pat)_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,})\b/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/g;
const URI_CRED_RE = /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^:\s/@]+:)([^@\s]+)(@)/g;
const ENV_SECRET_LINE_RE = /^(\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|API_KEY|ACCESS_KEY|AUTH_KEY|CLIENT_SECRET)[A-Z0-9_]*\s*=\s*)(["']?)([^\r\n"']+)(\2)/gm;
const IBAN_CANDIDATE_RE = /\b(?:[A-Z]{2}\d{2}(?:[ ][A-Z0-9]{4}){2,7}(?:[ ][A-Z0-9]{1,4})?|[A-Z]{2}\d{2}[A-Z0-9]{11,30})\b/g;
const CARD_CANDIDATE_RE = /\b(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})\b/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const PHONE_RE = /(?:(?:\+82|82)[ -]?10[ -]?\d{3,4}[ -]?\d{4}|\b01[016789]-\d{3,4}-\d{4}\b|\+\d{1,3}[ -]?\(\d{2,4}\)[ -]?\d{3,4}[ -]?\d{4})/g;

const LOOPBACK_IPS = new Set(["127.0.0.1", "0.0.0.0", "255.255.255.255"]);

export function isValidLuhn(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  if (new Set(digits).size === 1) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (alt) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function isValidIbanMod97(raw) {
  const compact = String(raw || "").replace(/\s+/g, "").toUpperCase();
  if (compact.length < 15 || compact.length > 34) return false;
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(compact)) return false;
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let numStr = "";
  for (const ch of rearranged) {
    numStr += ch >= "0" && ch <= "9" ? ch : String(ch.charCodeAt(0) - 55);
  }
  let rem = 0;
  for (let i = 0; i < numStr.length; i++) {
    rem = (rem * 10 + (numStr.charCodeAt(i) - 48)) % 97;
  }
  return rem === 1;
}

export function scrubText(input, { mode = "redact", scrubLoopback = false } = {}) {
  const isDummy = mode.toLowerCase() === "dummy";
  const counts = {
    api_keys: 0,
    jwts: 0,
    uri_credentials: 0,
    env_secrets: 0,
    ibans: 0,
    payment_cards: 0,
    emails: 0,
    ipv4: 0,
    phones: 0,
    total_redactions: 0,
  };
  const memo = new Map();
  const catSeq = new Map();
  const dummyFor = (cat, orig, fn) => {
    const k = `${cat}:${orig}`;
    if (!memo.has(k)) {
      const idx = (catSeq.get(cat) || 0) + 1;
      catSeq.set(cat, idx);
      memo.set(k, fn(idx));
    }
    return memo.get(k);
  };

  let out = String(input || "");
  out = out.replace(URI_CRED_RE, (_, p1, pwd, p3) => {
    counts.uri_credentials++;
    return `${p1}${isDummy ? dummyFor("uri", pwd, (i) => `demo_db_pwd_0${i}`) : "[REDACTED_URI_PASSWORD]"}${p3}`;
  });
  out = out.replace(JWT_RE, (m) => {
    counts.jwts++;
    return isDummy ? dummyFor("jwt", m, (i) => `eyJhbGciOiJIUzI1NiJ9.DEMO_PAYLOAD_0${i}.DEMO_SIG`) : "[REDACTED_JWT]";
  });
  out = out.replace(API_SECRET_RE, (m) => {
    counts.api_keys++;
    return isDummy ? dummyFor("api", m, (i) => `key_demo_safe_placeholder_0${i}`) : "[REDACTED_API_KEY]";
  });
  out = out.replace(ENV_SECRET_LINE_RE, (full, prefix, q, val, q2) => {
    if (val.includes("[REDACTED_") || val.startsWith("key_demo_safe_") || val.startsWith("eyJhbGciOiJIUzI1NiJ9.DEMO")) {
      return full;
    }
    counts.env_secrets++;
    return `${prefix}${q}${isDummy ? dummyFor("env", val, (i) => `demo_env_secret_0${i}`) : "[REDACTED_ENV_SECRET]"}${q2}`;
  });
  out = out.replace(IBAN_CANDIDATE_RE, (m) => {
    if (!isValidIbanMod97(m)) return m;
    counts.ibans++;
    const cc = m.slice(0, 2).toUpperCase();
    return isDummy ? dummyFor("iban", m, (i) => `${cc}00 0000 0000 0000 0000 0${i}`) : "[REDACTED_IBAN]";
  });
  out = out.replace(CARD_CANDIDATE_RE, (m) => {
    if (!isValidLuhn(m)) return m;
    counts.payment_cards++;
    const last4 = m.replace(/\D/g, "").slice(-4);
    return isDummy ? dummyFor("card", m, () => `4000-0000-0000-${last4}`) : "[REDACTED_CARD]";
  });
  out = out.replace(EMAIL_RE, (m) => {
    counts.emails++;
    return isDummy ? dummyFor("email", m.toLowerCase(), (i) => `demo.user${i}@example.com`) : "[REDACTED_EMAIL]";
  });
  out = out.replace(PHONE_RE, (m) => {
    counts.phones++;
    return isDummy ? dummyFor("phone", m, (i) => `+1 (555) 010-${1000 + i}`) : "[REDACTED_PHONE]";
  });
  out = out.replace(IPV4_RE, (m) => {
    if (!scrubLoopback && LOOPBACK_IPS.has(m)) return m;
    counts.ipv4++;
    return isDummy ? dummyFor("ip", m, (i) => `198.51.100.${((i - 1) % 250) + 1}`) : "[REDACTED_IP]";
  });

  counts.total_redactions =
    counts.api_keys +
    counts.jwts +
    counts.uri_credentials +
    counts.env_secrets +
    counts.ibans +
    counts.payment_cards +
    counts.emails +
    counts.ipv4 +
    counts.phones;
  return { text: out, counts };
}

function runSelfTest() {
  const fakeStripe = "sk_live_" + "SyntheticOfflineUnitTestKey0001";
  const fakeGh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6";
  const validLuhn = "4532-0151-1283-0366";
  const nonLuhnOrder = "4532-0151-1283-0367";
  const validIban = "DE89 3704 0044 0532 0130 00";
  const raw = [
    "DATABASE_URL=postgres://app:ProdPwd123@10.0.4.15:5432/main",
    `KEY1=${fakeStripe} KEY2=${fakeGh}`,
    `CARD=${validLuhn} ORDER=${nonLuhnOrder} IBAN=${validIban}`,
    "USER=ops@enterprise.io LOCAL=127.0.0.1",
  ].join("\n");
  const { text, counts } = scrubText(raw, { mode: "redact" });
  assert.ok(!text.includes("ProdPwd123"));
  assert.ok(!text.includes(fakeStripe));
  assert.ok(!text.includes(fakeGh));
  assert.ok(!text.includes(validLuhn));
  assert.ok(!text.includes(validIban));
  assert.ok(!text.includes("ops@enterprise.io"));
  assert.ok(text.includes(nonLuhnOrder));
  assert.ok(text.includes("127.0.0.1"));
  assert.ok(counts.total_redactions >= 7);
  console.log(`[SELFTEST PASS] local-pii-env-log-scrubber v${VERSION} (Node.js ESM stdlib, 0 deps, 0 API keys)`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  if (args.includes("--selftest")) {
    runSelfTest();
    process.exit(0);
  }
  let mode = "redact";
  let scrubLoopback = false;
  let reportJson = false;
  let inputPath = "-";
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if ((a === "-m" || a === "--mode") && args[i + 1]) mode = args[++i];
    else if (a === "--scrub-loopback") scrubLoopback = true;
    else if (a === "--report-json") reportJson = true;
    else if (!a.startsWith("-")) inputPath = a;
  }
  const raw = inputPath === "-" ? fs.readFileSync(0, "utf-8") : fs.readFileSync(inputPath, "utf-8");
  const { text, counts } = scrubText(raw, { mode, scrubLoopback });
  if (reportJson) process.stderr.write(JSON.stringify(counts) + "\n");
  process.stdout.write(text);
}
