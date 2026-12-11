# Pre-LLM Terminal Log & `.env` Scrubbing Specification

## Solving the Regex False-Positive Problem in Production Stack Traces
Naive regex scrubbers corrupt 16-digit trace IDs, build timestamps, and non-IBAN alphanumeric hashes, making scrubbed stack traces unusable when debugging with LLMs.

`pii_scrubber.py` and `bin/pii-scrub.mjs` combine pattern matching with deterministic mathematical checksums:
1. **Luhn Mod-10 Verification (`is_valid_luhn`)**: 13–19 digit sequences are scrubbed as `[REDACTED_CARD]` **only** when they pass the ISO/IEC 7812 Luhn checksum. Non-Luhn 16-digit order codes (e.g., `4532-0151-1283-0367`) remain intact for debugging.
2. **ISO 7064 Mod-97-10 IBAN Verification (`is_valid_iban_mod97`)**: Candidate international bank account strings are converted via `A=10..Z=35` rearrangement and scrubbed **only** when `iban mod 97 == 1`.
3. **Referential Dummy Mode (`--mode dummy`)**: Maps each unique email, IP, token, or IBAN to a session-consistent placeholder (`demo.user1@example.com`, `198.51.100.1`) so multi-service interaction graphs remain readable to an LLM or external support engineer without leaking production PII.
